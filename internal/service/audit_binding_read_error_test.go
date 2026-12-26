package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
)

// lookupCluster is a cluster client that reads over the network, like the
// Agent: its LookupPlacement can fail. PlacementOf is counted so a test can
// show the binding check no longer asks it.
type lookupCluster struct {
	*cluster.Noop
	mu           sync.Mutex
	err          error
	placements   map[string]cluster.Placement
	lookups      int
	placementOfs int
	// block, when set, holds each read until it is closed; started gets
	// one signal per read that reached the hold.
	block   chan struct{}
	started chan struct{}
}

func newLookupCluster(self string) *lookupCluster {
	return &lookupCluster{Noop: cluster.NewNoop(self, "http://"+self, ""), placements: map[string]cluster.Placement{}}
}

// LookupPlacement honours its context, as the Agent's network read does: a
// read on a context that has ended fails with that context's error. So a
// read tied to the request fails for a hung-up sender (#2073 review, round 3).
func (c *lookupCluster) LookupPlacement(ctx context.Context, id string) (cluster.Placement, bool, error) {
	c.mu.Lock()
	c.lookups++
	block, started := c.block, c.started
	c.mu.Unlock()
	if block != nil {
		select {
		case started <- struct{}{}:
		default:
		}
		<-block
	}
	if err := ctx.Err(); err != nil {
		return cluster.Placement{}, false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return cluster.Placement{}, false, c.err
	}
	p, ok := c.placements[id]
	return p, ok, nil
}

func (c *lookupCluster) PlacementOf(string) (cluster.Placement, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.placementOfs++
	return cluster.Placement{}, false
}

func (c *lookupCluster) set(err error, placements ...cluster.Placement) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
	for _, p := range placements {
		c.placements[p.SandboxID] = p
	}
}

func (c *lookupCluster) counts() (lookups, placementOfs int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lookups, c.placementOfs
}

// The three ways a placement read fails on a worker node, plus a cut (no
// cell node in view). Each must keep the record: an error, so the ingest
// answers 503 and the worker spills it. Before #2054 each one leased "not
// owned" for 15 s, and the worker dropped every record on the 401.
var placementReadFailures = []struct {
	name string
	err  error
}{
	{"read timeout", fmt.Errorf("placement read: %w", context.DeadlineExceeded)},
	{"5xx", errors.New("cluster agent: control plane GET /internal/placement/sb: 503 Service Unavailable")},
	{"connection error", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
	{"cut", fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable)},
}

func TestEgressAuditBindingReadErrorIsNotALease(t *testing.T) {
	for _, tc := range placementReadFailures {
		t.Run(tc.name, func(t *testing.T) {
			const id = "sb-read"
			cl := newLookupCluster("node-a")
			cl.set(tc.err)
			svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}

			err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1")
			if err == nil || errors.Is(err, errAuditIngestBindingStale) {
				t.Fatalf("binding error = %v, want an unavailable error, not a stale binding", err)
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("binding error = %v, want it to wrap the read error", err)
			}
			// What the failure leaves is its error, for a moment: never a
			// "not owned" answer.
			if lease, ok, _ := svc.ownershipLeases().observe(id, time.Now()); ok && (lease.readErr == nil || lease.ownedBySelf) {
				t.Fatalf("a failed read left a lease behind: %+v", lease)
			}

			// The read recovers: the first record after the short window is
			// checked again and accepted. No lease from the failure stands
			// in the way.
			cl.set(nil, cluster.Placement{SandboxID: id, OwnerNodeID: "node-a", IncarnationID: "inc-1"})
			endReadErrorWindow(svc, id)
			if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); err != nil {
				t.Fatalf("binding after the read recovered: %v", err)
			}
			if lookups, placementOfs := cl.counts(); lookups != 2 || placementOfs != 0 {
				t.Fatalf("lookups = %d, PlacementOf calls = %d, want 2 and 0", lookups, placementOfs)
			}
		})
	}
}

// A 404 is a settled answer and stays leased: a fenced worker retrying a
// stale capability is refused without a read per record.
func TestEgressAuditBindingMissingPlacementStillLeases(t *testing.T) {
	cl := newLookupCluster("node-a")
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
	for i := range 3 {
		if err := svc.validateEgressAuditBinding(context.Background(), "sb-gone", "inc-1"); !errors.Is(err, errAuditIngestBindingStale) {
			t.Fatalf("record %d: error = %v, want a stale binding", i, err)
		}
	}
	if lookups, _ := cl.counts(); lookups != 1 {
		t.Fatalf("lookups = %d for 3 records, want 1 (the miss is leased)", lookups)
	}
	if lease, ok, _ := svc.ownershipLeases().observe("sb-gone", time.Now()); !ok || lease.ownedBySelf {
		t.Fatalf("lease = %+v, %v; want a leased not-owned answer", lease, ok)
	}
}

// endReadErrorWindow ends a sandbox's failed-read memo now, as if
// auditBindingReadErrorTTL had passed.
func endReadErrorWindow(svc *Service, id string) {
	l := svc.ownershipLeases()
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[id]; ok && e.readErr != nil {
		e.expiresAt = time.Now().Add(-time.Nanosecond)
		l.entries[id] = e
	}
}

// While reads fail, the records of one sandbox cost one read per short
// window, not one each (#2073 review P2): in a leader or quorum loss every
// server answers the read 503 fast, and a read per record landed on servers
// that were already failing. Each record still gets the error, so the
// ingest answers 503 and the worker spills it. The first record after the
// window reads again; a read that has recovered is accepted; a lifecycle
// boundary ends the memo at once.
func TestEgressAuditBindingRemembersAFailedReadBriefly(t *testing.T) {
	const id = "sb-outage"
	readErr := errors.New("cluster agent: control plane GET /internal/placement/sb-outage: 503 Service Unavailable")
	cl := newLookupCluster("node-a")
	cl.set(readErr)
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
	// The window is the servers' own Retry-After for that 503, far shorter
	// than a lease: a longer one would refuse records past the outage.
	if got, want := svc.ownershipLeases().errTTL, time.Duration(cluster.LeaderChangeRetryAfterSeconds)*time.Second; got != want || got >= auditOwnershipLeaseTTL {
		t.Fatalf("failed-read window = %v, want %v (the servers' Retry-After), under the %v lease", got, want, auditOwnershipLeaseTTL)
	}
	// A long window, so a slow host cannot end it mid-test.
	svc.ownershipLeases().errTTL = time.Hour

	const records = 1000
	for i := range records {
		err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1")
		if !errors.Is(err, readErr) || errors.Is(err, errAuditIngestBindingStale) {
			t.Fatalf("record %d: error = %v, want the read error (a 503), never a stale binding", i, err)
		}
	}
	// Many senders at once, as a busy worker posts: still no new read.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); !errors.Is(err, readErr) {
					t.Errorf("concurrent record: error = %v, want the read error", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if lookups, _ := cl.counts(); lookups != 1 {
		t.Fatalf("lookups = %d for %d records in one window, want 1", lookups, records+800)
	}
	// The ingest answers a remembered failure the same 503.
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	if rec := postEgressRecord(t, ing, scopedAuditCapability(t, "master-key", id, "inc-1")); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ingest status in the window = %d (%s), want 503", rec.Code, rec.Body.String())
	}

	// After the window the first record reads again; still failing, it
	// starts a new window.
	endReadErrorWindow(svc, id)
	for range 3 {
		if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); !errors.Is(err, readErr) {
			t.Fatalf("after the window: error = %v, want the read error", err)
		}
	}
	if lookups, _ := cl.counts(); lookups != 2 {
		t.Fatalf("lookups = %d, want 2 (one per window)", lookups)
	}

	// The read recovers: the first record after the window is accepted.
	cl.set(nil, cluster.Placement{SandboxID: id, OwnerNodeID: "node-a", IncarnationID: "inc-1"})
	endReadErrorWindow(svc, id)
	if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); err != nil {
		t.Fatalf("after the read recovered: %v", err)
	}

	// A lifecycle boundary ends a memo at once: the next record reads.
	cl.set(readErr)
	svc.invalidateAuditOwnershipLease(id)
	if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); !errors.Is(err, readErr) {
		t.Fatalf("after the boundary: error = %v, want the read error", err)
	}
	svc.invalidateAuditOwnershipLease(id)
	cl.set(nil)
	// The read works again and still finds the placement: accepted at once.
	if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); err != nil {
		t.Fatalf("a boundary left the memo standing: error = %v, want the fresh read's acceptance", err)
	}
	if lookups, _ := cl.counts(); lookups != 5 {
		t.Fatalf("lookups = %d, want 5", lookups)
	}

	// Another sandbox has its own window: one memo never answers for it.
	cl.set(readErr)
	if err := svc.validateEgressAuditBinding(context.Background(), "sb-other", "inc-1"); !errors.Is(err, readErr) {
		t.Fatalf("other sandbox: %v", err)
	}
	if lookups, _ := cl.counts(); lookups != 6 {
		t.Fatalf("lookups = %d, want 6 (the other sandbox read)", lookups)
	}
}

// readErrorEntry is a sandbox's remembered failed read, if any.
func readErrorEntry(svc *Service, id string) (auditOwnershipLease, bool) {
	l := svc.ownershipLeases()
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[id]
	return e, ok && e.readErr != nil
}

// The memo lasts auditBindingReadErrorTTL from the failed read, not a
// lease's 15 s: past the window, a record must read again.
func TestEgressAuditBindingRemembersAFailedReadForItsWindowOnly(t *testing.T) {
	cl := newLookupCluster("node-a")
	readErr := errors.New("cluster agent: control plane GET /internal/placement/sb-window: 503 Service Unavailable")
	cl.set(readErr)
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
	before := time.Now()
	if err := svc.validateEgressAuditBinding(context.Background(), "sb-window", "inc-1"); !errors.Is(err, readErr) {
		t.Fatalf("error = %v, want the read error", err)
	}
	after := time.Now()
	e, ok := readErrorEntry(svc, "sb-window")
	if !ok {
		t.Fatal("the failed read was not remembered")
	}
	if e.expiresAt.Before(before.Add(auditBindingReadErrorTTL)) || e.expiresAt.After(after.Add(auditBindingReadErrorTTL)) {
		t.Fatalf("memo ends %v after the read, want %v (not the %v lease)", e.expiresAt.Sub(before), auditBindingReadErrorTTL, auditOwnershipLeaseTTL)
	}
}

// A lifecycle boundary that lands while a failing read is in flight wins:
// the memo goes through put's epoch fence, so a failure read for the old
// lifetime is not remembered past it, and the new lifetime's first record
// reads again.
func TestEgressAuditBindingFailedReadDoesNotOutliveABoundary(t *testing.T) {
	const id = "sb-fence"
	readErr := errors.New("cluster agent: control plane GET /internal/placement/sb-fence: 503 Service Unavailable")
	cl := newLookupCluster("node-a")
	cl.set(readErr)
	cl.block, cl.started = make(chan struct{}), make(chan struct{}, 1)
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
	svc.ownershipLeases().errTTL = time.Hour

	first := make(chan error, 1)
	go func() { first <- svc.validateEgressAuditBinding(context.Background(), id, "inc-1") }()
	select {
	case <-cl.started:
	case <-time.After(2 * time.Second):
		t.Fatal("the placement read never started")
	}
	svc.invalidateAuditOwnershipLease(id)
	close(cl.block)
	if err := <-first; !errors.Is(err, readErr) {
		t.Fatalf("in-flight record: %v, want the read error", err)
	}
	if e, ok := readErrorEntry(svc, id); ok {
		t.Fatalf("a failed read from before the boundary is remembered after it: %+v", e)
	}

	cl.mu.Lock()
	cl.block = nil
	cl.mu.Unlock()
	cl.set(nil, cluster.Placement{SandboxID: id, OwnerNodeID: "node-a", IncarnationID: "inc-1"})
	if err := svc.validateEgressAuditBinding(context.Background(), id, "inc-1"); err != nil {
		t.Fatalf("the first record after the boundary: %v, want accepted", err)
	}
	if lookups, _ := cl.counts(); lookups != 2 {
		t.Fatalf("lookups = %d, want 2 (the record after the boundary read again)", lookups)
	}
}

// A sender that hangs up says nothing about the cell: its end is never
// remembered, so the sandbox's next record, from a sender still there, is
// not refused for the window (#2073 review, round 2). In standalone mode
// the row read runs apart from the request, so a hung-up first sender does
// not fail the read for the others in its flight either.
func TestEgressAuditBindingDoesNotRememberTheCallersOwnEnd(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("cluster", func(t *testing.T) {
		cl := newLookupCluster("node-a")
		cl.set(context.Canceled)
		svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
		svc.ownershipLeases().errTTL = time.Hour
		if err := svc.validateEgressAuditBinding(gone, "sb-gone", "inc-1"); !errors.Is(err, context.Canceled) {
			t.Fatalf("hung-up sender: %v, want context.Canceled", err)
		}
		if e, ok := readErrorEntry(svc, "sb-gone"); ok {
			t.Fatalf("the caller's own cancel was remembered: %+v", e)
		}
		cl.set(nil, cluster.Placement{SandboxID: "sb-gone", OwnerNodeID: "node-a", IncarnationID: "inc-1"})
		if err := svc.validateEgressAuditBinding(context.Background(), "sb-gone", "inc-1"); err != nil {
			t.Fatalf("next sender: %v, want accepted", err)
		}
		if lookups, _ := cl.counts(); lookups != 2 {
			t.Fatalf("lookups = %d, want 2", lookups)
		}
	})

	// The placement read itself runs apart from the request: a hung-up
	// sender's record is still judged, from a placement read that succeeds.
	t.Run("cluster, placement read", func(t *testing.T) {
		cl := newLookupCluster("node-a")
		cl.set(nil, cluster.Placement{SandboxID: "sb-live", OwnerNodeID: "node-a", IncarnationID: "inc-1"})
		if _, _, err := cl.LookupPlacement(gone, "sb-live"); !errors.Is(err, context.Canceled) {
			t.Fatalf("the fake on an ended context: %v, want context.Canceled", err)
		}
		svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
		if err := svc.validateEgressAuditBinding(gone, "sb-live", "inc-1"); err != nil {
			t.Fatalf("hung-up sender: %v, want accepted (the placement read is not tied to the request)", err)
		}
		if lookups, _ := cl.counts(); lookups != 2 {
			t.Fatalf("lookups = %d, want 2 (the fake's own check, then the binding's read)", lookups)
		}
	})

	// A sandbox made while cut off (#2078) is bound by its open journal
	// row, read before the placement and apart from the request too.
	t.Run("cluster, held", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		svc.cfg.EnableCluster = true
		cl := newLookupCluster("node-a")
		cl.set(cluster.ErrOrchestratorUnreachable)
		svc.AttachCluster(cl)
		holdID(t, st, "sb-cut", "inc-cut")
		if err := svc.validateEgressAuditBinding(gone, "sb-cut", "inc-cut"); err != nil {
			t.Fatalf("hung-up sender: %v, want accepted (the journal read is not tied to the request)", err)
		}
		if lookups, _ := cl.counts(); lookups != 0 {
			t.Fatalf("lookups = %d, want 0: the journal row answers before the placement read", lookups)
		}
	})

	t.Run("standalone", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "state.db")
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if err := st.Create(context.Background(), &models.Sandbox{
			ID: "sb-local", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1",
		}); err != nil {
			t.Fatal(err)
		}
		svc := &Service{cfg: config.Config{DBPath: dbPath}, store: st}
		if err := svc.validateEgressAuditBinding(gone, "sb-local", "inc-1"); err != nil {
			t.Fatalf("hung-up sender: %v, want accepted (the row read is not tied to the request)", err)
		}
		if e, ok := readErrorEntry(svc, "sb-local"); ok {
			t.Fatalf("a failed read was remembered: %+v", e)
		}
		if err := svc.validateEgressAuditBinding(context.Background(), "sb-local", "inc-1"); err != nil {
			t.Fatalf("next sender: %v, want accepted", err)
		}
	})
}

// Each local store read in the binding check (the cut-off journal row in
// cluster mode, the sandbox row in standalone mode) runs apart from the
// request, yet has its own bound: auditBindingStoreReadTimeout, the agent's
// placement-read bound. With no bound, a stuck read would hold every record
// in its single flight (#2073 review, round 3).
func TestEgressAuditBindingStoreReadsAreBoundedApartFromTheRequest(t *testing.T) {
	if auditBindingStoreReadTimeout != 5*time.Second {
		t.Fatalf("auditBindingStoreReadTimeout = %v, want 5s (the placement read's bound)", auditBindingStoreReadTimeout)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name    string
		cluster bool
	}{
		{"cluster, journal read", true},
		{"standalone, row read", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			if tc.cluster {
				svc.cfg.EnableCluster = true
				cl := newLookupCluster("node-a")
				cl.set(nil, cluster.Placement{SandboxID: "sb-bound", OwnerNodeID: "node-a", IncarnationID: "inc-1"})
				svc.AttachCluster(cl)
			} else if err := st.Create(context.Background(), &models.Sandbox{
				ID: "sb-bound", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1",
			}); err != nil {
				t.Fatal(err)
			}
			type seen struct {
				err      error
				deadline time.Time
				ok       bool
			}
			var reads []seen
			svc.ownershipLeases().storeReadHook = func(ctx context.Context) {
				dl, ok := ctx.Deadline()
				reads = append(reads, seen{err: ctx.Err(), deadline: dl, ok: ok})
			}
			before := time.Now()
			if err := svc.validateEgressAuditBinding(gone, "sb-bound", "inc-1"); err != nil {
				t.Fatalf("hung-up sender: %v, want accepted", err)
			}
			after := time.Now()
			if len(reads) != 1 {
				t.Fatalf("store reads = %d, want 1", len(reads))
			}
			r := reads[0]
			if r.err != nil {
				t.Fatalf("the store read's context had ended (%v): it is tied to the request", r.err)
			}
			if !r.ok {
				t.Fatal("the store read has no deadline: a stuck read would hold its whole flight")
			}
			if r.deadline.Before(before.Add(auditBindingStoreReadTimeout)) || r.deadline.After(after.Add(auditBindingStoreReadTimeout)) {
				t.Fatalf("store read deadline = %v after the call, want %v", r.deadline.Sub(before), auditBindingStoreReadTimeout)
			}
		})
	}
}

// The ingest answers a failed read with 503, never 401, because the worker
// treats a 4xx as final and spills only a 5xx.
func TestAuditIngestAnswersAFailedPlacementRead503(t *testing.T) {
	for _, tc := range placementReadFailures {
		t.Run(tc.name, func(t *testing.T) {
			cl := newLookupCluster("node-a")
			cl.set(tc.err)
			svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
			ing := &auditIngestServer{svc: svc, token: "master-key"}
			before, lostBefore := auditIngestUnverifiedTotal.Value(), auditIngestUnverifiedLostTotal.Value()
			rec := postEgressRecord(t, ing, scopedAuditCapability(t, "master-key", "sb-read", "inc-1"))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
			}
			if got := auditIngestUnverifiedTotal.Value() - before; got != 1 {
				t.Fatalf("aerolvm_audit_ingest_unverified_total delta = %d, want 1", got)
			}
			// Single mode: the worker has a spill folder, so nothing is lost.
			if got := auditIngestUnverifiedLostTotal.Value() - lostBefore; got != 0 {
				t.Fatalf("aerolvm_audit_ingest_unverified_lost_total delta in single mode = %d, want 0", got)
			}
		})
	}
}

// A 503 is a lost record only when the worker has no spill folder: it says
// "0" on auditIngestHeaderSpill. A worker that says "1" spills it, and the
// drain keeps it (#2056). A worker from before the header says nothing: in
// split mode the helper started it with no spill folder, in single mode
// sandboxd gave it one. The counter feeds SandboxdAuditEgressRecordsLost,
// the only trace of the loss.
func TestAuditIngestCountsUnverifiedAsLostOnlyWithoutASpillFolder(t *testing.T) {
	for _, tc := range []struct {
		mode  privmode.Mode
		spill string
		lost  int64
	}{
		{privmode.Split, "1", 0},
		{privmode.Split, "0", 1},
		{privmode.Split, "", 1},
		{privmode.Split, "yes", 1},
		{privmode.Single, "1", 0},
		{privmode.Single, "0", 1},
		{privmode.Single, "", 0},
		{"", "", 0},
	} {
		t.Run(fmt.Sprintf("%s/%q", tc.mode, tc.spill), func(t *testing.T) {
			cl := newLookupCluster("node-a")
			cl.set(cluster.ErrOrchestratorUnreachable)
			svc := &Service{cfg: config.Config{EnableCluster: true, PrivilegeMode: tc.mode}, cluster: cl}
			ing := &auditIngestServer{svc: svc, token: "master-key"}
			before, lostBefore := auditIngestUnverifiedTotal.Value(), auditIngestUnverifiedLostTotal.Value()
			rec := postEgressRecordSpill(t, ing, scopedAuditCapability(t, "master-key", "sb-spill", "inc-1"), tc.spill)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
			}
			if got := auditIngestUnverifiedTotal.Value() - before; got != 1 {
				t.Fatalf("aerolvm_audit_ingest_unverified_total delta = %d, want 1", got)
			}
			if got := auditIngestUnverifiedLostTotal.Value() - lostBefore; got != tc.lost {
				t.Fatalf("aerolvm_audit_ingest_unverified_lost_total delta = %d, want %d", got, tc.lost)
			}
		})
	}
}

// A worker from before the spill header, in split mode, where the helper
// started it with no spill folder: a 503 is a record lost.
func TestAuditIngestCountsSplitModeUnverifiedAsLost(t *testing.T) {
	cl := newLookupCluster("node-a")
	cl.set(cluster.ErrOrchestratorUnreachable)
	svc := &Service{cfg: config.Config{EnableCluster: true, PrivilegeMode: privmode.Split}, cluster: cl}
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	before, lostBefore := auditIngestUnverifiedTotal.Value(), auditIngestUnverifiedLostTotal.Value()
	rec := postEgressRecord(t, ing, scopedAuditCapability(t, "master-key", "sb-split", "inc-1"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d (%s), want 503", rec.Code, rec.Body.String())
	}
	if got := auditIngestUnverifiedTotal.Value() - before; got != 1 {
		t.Fatalf("aerolvm_audit_ingest_unverified_total delta = %d, want 1", got)
	}
	if got := auditIngestUnverifiedLostTotal.Value() - lostBefore; got != 1 {
		t.Fatalf("aerolvm_audit_ingest_unverified_lost_total delta = %d, want 1", got)
	}

	// A settled answer is not a loss to count, in either mode.
	cl.set(nil)
	endReadErrorWindow(svc, "sb-split")
	lostBefore = auditIngestUnverifiedLostTotal.Value()
	if rec := postEgressRecord(t, ing, scopedAuditCapability(t, "master-key", "sb-split", "inc-1")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing placement: status = %d, want 401", rec.Code)
	}
	if got := auditIngestUnverifiedLostTotal.Value() - lostBefore; got != 0 {
		t.Fatalf("lost counter moved on a 401: delta = %d", got)
	}
}

// In a cut every placement read on a worker fails. Every WASM sandbox's
// records must survive it: the ingest answers 503 for each, the worker
// spills each (pkg/wasm/worker, TestPostOrSpillWorkerEgressSpillsWhenUnverified),
// and the drain writes each to the log under its own sandbox and
// incarnation. Before #2054 all of them were dropped once their leases
// ended.
func TestEgressAuditCutKeepsEveryWasmSandboxRecord(t *testing.T) {
	cl := newLookupCluster("node-a")
	cl.set(cluster.ErrOrchestratorUnreachable)
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
	ing := &auditIngestServer{svc: svc, token: drainTestSpillKey}

	sink := newDrainTestSink(t)
	ids := []string{"sb-1", "sb-2", "sb-3", "sb-4", "sb-5"}
	var spilled []auditlog.SpillRecord
	for _, id := range ids {
		capability := mintDrainTestCapability(t, id, "inc-"+id, time.Now().Add(time.Hour))
		rec := postEgressRecord(t, ing, capability)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: status = %d, want 503 so the worker spills it", id, rec.Code)
		}
		// What the worker writes on a 5xx: the event and its capability.
		spilled = append(spilled, auditlog.SpillRecord{
			Event: SecretAuditEvent{
				Time: time.Now().UTC(), EventID: "ev-" + id, Kind: secretAuditKindEgress,
				Destination: "example.com:443", Network: "tcp",
			},
			Capability: capability,
		})
	}
	if err := os.WriteFile(sink.spillPath, spillLines(t, spilled...), 0o600); err != nil {
		t.Fatal(err)
	}
	requireSpillDrained(t, sink, "drain of the cut's spill")

	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	got, marked := map[string]string{}, map[string]int64{}
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		switch ev.Kind {
		case secretAuditKindEgress:
			got[ev.SandboxID] = ev.IncarnationID
		case secretAuditKindEgressUnverified:
			if ev.IncarnationID != "inc-"+ev.SandboxID {
				t.Fatalf("marker %+v names the wrong incarnation", ev)
			}
			marked[ev.SandboxID] += ev.Dropped
		default:
			t.Fatalf("drain wrote a %q record, want only egress records and their markers:\n%s", ev.Kind, raw)
		}
	}
	for _, id := range ids {
		if got[id] != "inc-"+id {
			t.Fatalf("sandbox %s: incarnation in the log = %q, want %q (log:\n%s)", id, got[id], "inc-"+id, raw)
		}
		if marked[id] != 1 {
			t.Fatalf("sandbox %s: egress_unverified count = %d, want 1", id, marked[id])
		}
	}
	if len(got) != len(ids) {
		t.Fatalf("log holds %d sandboxes, want %d", len(got), len(ids))
	}
}

// Every egress record the drain writes skipped the binding check, so each
// (sandbox, incarnation) in a batch gets one egress_unverified record that
// counts them. It counts only what was written (not records the budget
// refused), is itself never refused, and carries the sandbox's owner so a
// tenant reading its own history sees it. Its id is stable for the same
// batch, so a batch written twice after a crash repeats it.
func TestDrainMarksSpilledEgressUnverified(t *testing.T) {
	now := time.Now().UTC()
	record := func(id, inc, eventID string) auditlog.SpillRecord {
		return auditlog.SpillRecord{
			Event:      SecretAuditEvent{Time: now, EventID: eventID, Kind: secretAuditKindEgress, Destination: "example.com:443", Network: "tcp"},
			Capability: mintDrainTestCapability(t, id, inc, now.Add(time.Hour)),
		}
	}
	lines := spillLines(t,
		record("sb-a", "inc-a", "ev-a1"),
		record("sb-b", "inc-b", "ev-b1"),
		record("sb-a", "inc-a", "ev-a2"),
		record("sb-a", "inc-a2", "ev-a3"), // a later lifetime of the same id
		record("sb-a", "inc-a", "ev-a4"),
	)
	drain := func(t *testing.T, q *egressAuditQuota) []SecretAuditEvent {
		t.Helper()
		sink := newDrainTestSink(t)
		sink.egressQuota = q
		if err := os.WriteFile(sink.spillPath, lines, 0o600); err != nil {
			t.Fatal(err)
		}
		requireSpillDrained(t, sink, "drain")
		raw, err := os.ReadFile(sink.path)
		if err != nil {
			t.Fatal(err)
		}
		var markers []SecretAuditEvent
		for _, line := range nonEmptyLines(string(raw)) {
			var ev SecretAuditEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatal(err)
			}
			if ev.Kind == secretAuditKindEgressUnverified {
				markers = append(markers, ev)
			}
		}
		if _, _, err := RecomputeChainHead(sink.path); err != nil {
			t.Fatalf("chain after the drain: %v", err)
		}
		return markers
	}

	before := auditSpillEgressUnverifiedTotal.Value()
	first := drain(t, nil)
	want := []struct {
		sandbox, inc string
		count        int64
	}{{"sb-a", "inc-a", 3}, {"sb-b", "inc-b", 1}, {"sb-a", "inc-a2", 1}}
	if len(first) != len(want) {
		t.Fatalf("markers = %+v, want %d", first, len(want))
	}
	for i, w := range want {
		m := first[i]
		if m.SandboxID != w.sandbox || m.IncarnationID != w.inc || m.Dropped != w.count ||
			m.Result != secretAuditResultSuccess || m.Reason != secretAuditReasonBindingNotChecked ||
			m.OwnerRef != "acct-"+w.sandbox || m.Actor != "node-self" || m.EventID == "" {
			t.Fatalf("marker %d = %+v, want %s/%s counting %d", i, m, w.sandbox, w.inc, w.count)
		}
	}
	if got := auditSpillEgressUnverifiedTotal.Value() - before; got != 5 {
		t.Fatalf("aerolvm_audit_spill_egress_unverified_total delta = %d, want 5", got)
	}
	again := drain(t, nil)
	for i := range first {
		if again[i].EventID != first[i].EventID {
			t.Fatalf("marker %d id = %q on a second drain of the same batch, want %q", i, again[i].EventID, first[i].EventID)
		}
	}

	// A budget of one record per sandbox: the marker counts what was
	// written, and is not refused itself.
	q := newEgressAuditQuota(0.001, 1, time.Hour)
	limited := drain(t, q)
	for _, m := range limited {
		if m.Dropped != 1 {
			t.Fatalf("marker under the budget = %+v, want a count of 1 (only the written record)", m)
		}
	}
	if len(limited) != 2 {
		t.Fatalf("markers under the budget = %d, want 2 (sb-a's second lifetime is the same sandbox's budget)", len(limited))
	}
}

// A marker's id comes from its batch's content: the same batch written
// again after a crash repeats it, and two batches of one sandbox lifetime
// get two markers, so the second never reads as a copy of the first.
func TestUnverifiedEgressMarkerIDsFollowTheBatch(t *testing.T) {
	sink := &fileAuditSink{}
	now := time.Now().UTC()
	batch := func(ids ...string) []SecretAuditEvent {
		out := make([]SecretAuditEvent, 0, len(ids))
		for _, id := range ids {
			out = append(out, SecretAuditEvent{EventID: id, SandboxID: "sb-1", IncarnationID: "inc-1", Kind: secretAuditKindEgress})
		}
		return out
	}
	id := func(evs []SecretAuditEvent) string {
		t.Helper()
		m := sink.unverifiedEgressMarkers(evs, now)
		if len(m) != 1 {
			t.Fatalf("markers = %d, want 1", len(m))
		}
		return m[0].EventID
	}
	first := id(batch("ev-1", "ev-2"))
	if again := id(batch("ev-1", "ev-2")); again != first {
		t.Fatalf("the same batch got two ids: %s, %s", first, again)
	}
	for name, other := range map[string][]SecretAuditEvent{
		"another batch":       batch("ev-3", "ev-4"),
		"same first, more":    batch("ev-1", "ev-2", "ev-5"),
		"another incarnation": {{EventID: "ev-1", SandboxID: "sb-1", IncarnationID: "inc-2", Kind: secretAuditKindEgress}},
		"another sandbox":     {{EventID: "ev-1", SandboxID: "sb-2", IncarnationID: "inc-1", Kind: secretAuditKindEgress}},
	} {
		if got := id(other); got == first {
			t.Fatalf("%s: marker id %s repeats the first batch's", name, got)
		}
	}
}

// Only the drain writes egress_unverified. A worker that spills a line of
// that kind, even with a valid capability, gets a malformed-line gap
// instead, so a worker cannot forge or inflate a sandbox's count.
func TestDrainRefusesASpilledUnverifiedMarker(t *testing.T) {
	now := time.Now().UTC()
	sink := newDrainTestSink(t)
	forged := auditlog.SpillRecord{
		Event: SecretAuditEvent{
			Time: now, EventID: "ev-forged", Kind: secretAuditKindEgressUnverified,
			Result: secretAuditResultSuccess, Reason: secretAuditReasonBindingNotChecked, Dropped: 1000,
		},
		Capability: mintDrainTestCapability(t, "sb-f", "inc-f", now.Add(time.Hour)),
	}
	if err := os.WriteFile(sink.spillPath, spillLines(t, forged), 0o600); err != nil {
		t.Fatal(err)
	}
	requireSpillDrained(t, sink, "drain")
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	lines := nonEmptyLines(string(raw))
	if len(lines) != 1 {
		t.Fatalf("log holds %d records, want 1 gap:\n%s", len(lines), raw)
	}
	var ev SecretAuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Kind != secretAuditKindGap || ev.Result != secretAuditResultGap || ev.SandboxID != "" {
		t.Fatalf("a spilled egress_unverified line became %+v, want a malformed-line gap", ev)
	}
}

func postEgressRecord(t *testing.T, ing *auditIngestServer, capability string) *httptest.ResponseRecorder {
	t.Helper()
	return postEgressRecordSpill(t, ing, capability, "")
}

// postEgressRecordSpill is postEgressRecord from a worker that says whether
// it spills (auditIngestHeaderSpill); "" is a worker from before the header.
func postEgressRecordSpill(t *testing.T, ing *auditIngestServer, capability, spill string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewReader([]byte(`{"destination":"example.com:443","network":"tcp"}`)))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(auditIngestHeaderCap, capability)
	if spill != "" {
		req.Header.Set(auditIngestHeaderSpill, spill)
	}
	rec := httptest.NewRecorder()
	ing.handleEgress(rec, req)
	return rec
}

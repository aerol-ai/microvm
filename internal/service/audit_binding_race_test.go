package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// #2058: a binding read that a lifecycle boundary crossed is no answer for
// the records waiting on it. They used to get errAuditIngestBindingStale,
// the ingest's 401, and the worker dropped them for good, though their
// dials may have come before the boundary, under a good capability. Now
// they get errAuditIngestBindingRaced (the ingest's 503: the worker spills
// them). Both callers a flight can have across a boundary are covered: the
// one that started it before the boundary, and one that joined it after.
// The next record re-resolves, and a settled "not owned" stays a refusal.
func TestEgressAuditBindingBoundaryRaceIsNotARefusal(t *testing.T) {
	// Whether the second caller joins the open read, or comes too late
	// and reads for itself, is up to the scheduler. A late one is seen (a
	// second read) and the run is tried again, so the test does not hang
	// on a sleep being long enough.
	for attempt := 1; ; attempt++ {
		if boundaryRaceOnce(t, fmt.Sprintf("sb-race-%d", attempt)) {
			return
		}
		if attempt == 20 {
			t.Fatal("the second caller never joined the open read in 20 runs")
		}
	}
}

// boundaryRaceOnce runs one race and reports whether the second caller
// joined the first one's read.
func boundaryRaceOnce(t *testing.T, sandboxID string) bool {
	t.Helper()
	cl := newBindingCluster("node-a")
	cl.placement = cluster.Placement{SandboxID: sandboxID, OwnerNodeID: "node-a", IncarnationID: "inc-1"}
	cl.present = true
	cl.block = make(chan struct{})
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}

	started := make(chan error, 1)
	go func() { started <- svc.validateEgressAuditBinding(context.Background(), sandboxID, "inc-1") }()
	waitForBindingRead(t, cl)
	// The sandbox is destroyed while the read is out: its placement goes,
	// and the delete fences the lease.
	cl.mu.Lock()
	cl.present = false
	cl.mu.Unlock()
	svc.invalidateAuditOwnershipLease(sandboxID)
	joined := make(chan error, 1)
	go func() { joined <- svc.validateEgressAuditBinding(context.Background(), sandboxID, "inc-1") }()
	time.Sleep(20 * time.Millisecond)
	close(cl.block)

	errs := map[string]error{}
	for _, tc := range []struct {
		name string
		got  <-chan error
	}{
		{"the caller that started the read before the boundary", started},
		{"a caller that joined the read after the boundary", joined},
	} {
		select {
		case errs[tc.name] = <-tc.got:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the check never returned", tc.name)
		}
	}
	if cl.readCount() != 1 {
		return false
	}
	for name, err := range errs {
		if !errors.Is(err, errAuditIngestBindingRaced) || errors.Is(err, errAuditIngestBindingStale) {
			t.Fatalf("%s: err = %v, want errAuditIngestBindingRaced and not a refusal", name, err)
		}
	}
	// A record after the boundary is checked against the lifetime after
	// it: the sandbox is gone, which is a settled refusal.
	if err := svc.validateEgressAuditBinding(context.Background(), sandboxID, "inc-1"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("after the boundary: err = %v, want errAuditIngestBindingStale", err)
	}
	return true
}

// The ingest answers the race 503, which a worker spills, and counts it as
// unverified; a settled "not owned" is still 401.
func TestAuditIngestAnswersABoundaryRace503(t *testing.T) {
	const sandboxID = "sb-race-ingest"
	cl := newBindingCluster("node-a")
	cl.placement = cluster.Placement{SandboxID: sandboxID, OwnerNodeID: "node-a", IncarnationID: "inc-1"}
	cl.present = true
	cl.block = make(chan struct{})
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cl}
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	capability := scopedAuditCapability(t, "master-key", sandboxID, "inc-1")

	before, lostBefore := auditIngestUnverifiedTotal.Value(), auditIngestUnverifiedLostTotal.Value()
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- postEgressRecordSpill(t, ing, capability, "1") }()
	waitForBindingRead(t, cl)
	cl.mu.Lock()
	cl.present = false
	cl.mu.Unlock()
	svc.invalidateAuditOwnershipLease(sandboxID)
	close(cl.block)

	var rec *httptest.ResponseRecorder
	select {
	case rec = <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("the ingest never answered")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a record whose binding read crossed a lifecycle boundary: status = %d (%s), want 503: a worker drops a 4xx for good", rec.Code, rec.Body.String())
	}
	if got := auditIngestUnverifiedTotal.Value() - before; got != 1 {
		t.Fatalf("aerolvm_audit_ingest_unverified_total delta = %d, want 1", got)
	}
	if got := auditIngestUnverifiedLostTotal.Value() - lostBefore; got != 0 {
		t.Fatalf("aerolvm_audit_ingest_unverified_lost_total delta = %d, want 0: the worker spills it", got)
	}
	if rec := postEgressRecordSpill(t, ing, capability, "1"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a record after the boundary, for a sandbox that is gone: status = %d, want 401", rec.Code)
	}
}

// Cluster mode, before the daemon attaches its cluster client: the ingest
// is already up, and the service still holds the Noop from New, which
// finds no placement. That was leased as "not owned" for
// auditOwnershipLeaseTTL, so the sandbox's records were answered 401 and
// dropped until the lease ran out, after the cluster was attached too. Now
// it is an error: 503 while it lasts, and the sandbox's records are
// accepted once the cluster is attached and the short error window ends.
func TestEgressAuditBindingWaitsForTheClusterClient(t *testing.T) {
	const sandboxID = "sb-boot"
	sink := &memSecretAuditSink{}
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: cluster.NewNoop("node-a", "http://node-a", ""), secretAudit: sink}
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	capability := scopedAuditCapability(t, "master-key", sandboxID, "inc-1")

	if err := svc.validateEgressAuditBinding(context.Background(), sandboxID, "inc-1"); !errors.Is(err, errAuditIngestClusterPending) {
		t.Fatalf("before the cluster is attached: err = %v, want errAuditIngestClusterPending", err)
	}
	endReadErrorWindow(svc, sandboxID)
	if rec := postEgressRecordSpill(t, ing, capability, "1"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("before the cluster is attached: status = %d (%s), want 503", rec.Code, rec.Body.String())
	}

	cl := newBindingCluster("node-a")
	cl.placement = cluster.Placement{SandboxID: sandboxID, OwnerNodeID: "node-a", IncarnationID: "inc-1"}
	cl.present = true
	svc.AttachCluster(cl)
	endReadErrorWindow(svc, sandboxID)
	if err := svc.validateEgressAuditBinding(context.Background(), sandboxID, "inc-1"); err != nil {
		t.Fatalf("after the cluster is attached: err = %v, want the record accepted", err)
	}
	if n := len(sink.Events()); n != 0 {
		t.Fatalf("%d records written before the cluster was attached, want 0", n)
	}
	if rec := postEgressRecordSpill(t, ing, capability, "1"); rec.Code != http.StatusAccepted {
		t.Fatalf("after the cluster is attached: status = %d (%s), want 202", rec.Code, rec.Body.String())
	}
	if n := len(sink.Events()); n != 1 {
		t.Fatalf("%d records written after the cluster was attached, want 1", n)
	}
}

// TestEgressAuditBindingPendingClusterKeepsItsChecks pins where the Noop
// check of #2058 sits in resolveAuditBinding (#2409 review):
//   - cluster on, still the Noop: a sandbox with an open cut-off journal
//     row is bound by the row, which is read first; without a row the
//     record is pending (503) in every error window, never leased "not
//     owned" (401);
//   - cluster off: the Noop is the real client, the store answers, and
//     nothing is pending: a live row is accepted, no row is stale.
func TestEgressAuditBindingPendingClusterKeepsItsChecks(t *testing.T) {
	ctx := context.Background()
	t.Run("cluster on, a journal row under the Noop", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		svc.cfg.EnableCluster = true
		svc.AttachCluster(cluster.NewNoop("node-a", "http://node-a", ""))
		holdID(t, st, "sb-cut", "inc-cut")
		if err := svc.validateEgressAuditBinding(ctx, "sb-cut", "inc-cut"); err != nil {
			t.Fatalf("an open journal row: err = %v, want the record accepted (the journal is read first)", err)
		}
		for round := range 3 {
			if err := svc.validateEgressAuditBinding(ctx, "sb-other", "inc-1"); !errors.Is(err, errAuditIngestClusterPending) || errors.Is(err, errAuditIngestBindingStale) {
				t.Fatalf("no journal row, round %d: err = %v, want errAuditIngestClusterPending", round, err)
			}
			endReadErrorWindow(svc, "sb-other")
		}
	})
	t.Run("cluster off, the Noop attached", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		svc.cfg.EnableCluster = false
		svc.AttachCluster(cluster.NewNoop("standalone", "", ""))
		if err := st.Create(ctx, &models.Sandbox{
			ID: "sb-local", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1",
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.validateEgressAuditBinding(ctx, "sb-local", "inc-1"); err != nil {
			t.Fatalf("a live row: err = %v, want the record accepted", err)
		}
		if err := svc.validateEgressAuditBinding(ctx, "sb-missing", "inc-1"); !errors.Is(err, errAuditIngestBindingStale) {
			t.Fatalf("no row: err = %v, want errAuditIngestBindingStale (401), never pending", err)
		}
	})
}

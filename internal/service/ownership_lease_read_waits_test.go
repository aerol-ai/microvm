package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// heldCluster answers like leaseCluster, but its first read waits for
// release (after closing entered), so a test can hold a read in flight
// while creates line up behind it. With failSecond, the read after that
// one fails: the leader lost in the middle of a burst. It keeps every
// read's ids.
type heldCluster struct {
	*leaseCluster
	entered    chan struct{}
	release    chan struct{}
	failSecond bool
	calls      atomic.Int32
	mu         sync.Mutex
	batches    [][]string
}

func newHeldCluster(lc *leaseCluster) *heldCluster {
	return &heldCluster{leaseCluster: lc, entered: make(chan struct{}), release: make(chan struct{})}
}

func (c *heldCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	n := c.calls.Add(1)
	c.mu.Lock()
	c.batches = append(c.batches, slices.Clone(ids))
	c.mu.Unlock()
	if n == 1 {
		close(c.entered)
		select {
		case <-c.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if n == 2 && c.failSecond {
		return nil, errors.New("cluster: the leader stepped down")
	}
	return c.leaseCluster.AuthoritativePlacementsByIDs(ctx, ids)
}

func (c *heldCluster) batch(n int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > len(c.batches) {
		return nil
	}
	return c.batches[n-1]
}

// readWaitCount is how many creates are registered for a read.
func readWaitCount(svc *Service) int {
	svc.ownership.mu.Lock()
	defer svc.ownership.mu.Unlock()
	return len(svc.ownership.readWaits)
}

func waitForReadWaits(t *testing.T, svc *Service, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for readWaitCount(svc) != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d creates registered for a read, want %d", readWaitCount(svc), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// holdARead starts a read that carries only sb-holder and waits until the
// leader has it, so it holds the action lock; the caller closes
// hc.release to let it end.
func holdARead(t *testing.T, svc *Service, hc *heldCluster) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = svc.readOwnershipSent(context.Background(), time.Now(), "sb-holder")
	}()
	select {
	case <-hc.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the held read never reached the leader")
	}
	return done
}

// podLeaseServiceWith is a pod-mode lease service whose leader is hc. The
// node has no read yet, so every recreate-policy create must read.
func podLeaseServiceWith(t *testing.T) (*Service, *leaseCluster, *heldCluster) {
	t.Helper()
	svc, _, lc := newLeaseService(t, newFreezeRuntime())
	hc := newHeldCluster(lc)
	svc.AttachCluster(hc)
	svc.OnOwnershipRead(func() {})
	return svc, lc, hc
}

type gateResult struct {
	id  string
	err error
}

// startCreates runs requireOwnershipToStart for each id, each with its
// own context from ctxFor (nil: background), and returns their results.
func startCreates(svc *Service, ids []string, ctxFor func(id string) context.Context) <-chan gateResult {
	out := make(chan gateResult, len(ids))
	recreate := &models.Failover{Policy: models.FailoverPolicyRecreate}
	for _, id := range ids {
		go func() {
			ctx := context.Background()
			if ctxFor != nil {
				if c := ctxFor(id); c != nil {
					ctx = c
				}
			}
			done, err := svc.requireOwnershipToStart(ctx, id, "", recreate)
			done()
			out <- gateResult{id, err}
		}()
	}
	return out
}

func collect(t *testing.T, results <-chan gateResult, n int) map[string]error {
	t.Helper()
	got := make(map[string]error, n)
	for range n {
		select {
		case r := <-results:
			got[r.id] = r.err
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d creates returned", len(got), n)
		}
	}
	return got
}

// Review of #2350, P3-2: a burst of recreate-policy creates on a node with
// no recent read sent one read each, one after another (10 creates took
// 389 ms at a 37 ms leader). Now the creates that line up behind a read in
// flight share the next one: it carries all their ids, and each create
// still needs the leader's answer for its own sandbox, so the one the
// leader gave to another node is refused.
func TestBurstOfCreatesSharesOneRead(t *testing.T) {
	svc, lc, hc := podLeaseServiceWith(t)
	ids := make([]string, 10)
	placed := []cluster.Placement{selfPlacement("sb-holder")}
	for i := range ids {
		ids[i] = fmt.Sprintf("sb-burst-%d", i)
		placed = append(placed, selfPlacement(ids[i]))
	}
	placed[8] = reservedFor(ids[7], "worker-b", "")
	lc.up(placed...)
	held := holdARead(t, svc, hc)

	results := startCreates(svc, ids, nil)
	waitForReadWaits(t, svc, len(ids))
	close(hc.release)
	<-held
	got := collect(t, results, len(ids))

	if n := hc.calls.Load(); n != 2 {
		t.Fatalf("%d reads (the held one included); want 2: the burst shares one", n)
	}
	if b := hc.batch(2); len(b) != len(ids) || !carriesAll(b, ids) {
		t.Fatalf("the burst's read carried %v; want all %d ids", b, len(ids))
	}
	for _, id := range ids {
		err := got[id]
		if id == ids[7] {
			if !errors.Is(err, ErrOwnershipFenced) || !strings.Contains(err.Error(), "worker-b") {
				t.Fatalf("%s, which the leader gave to worker-b: %v; want refused, naming worker-b", id, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v; want it to start on the burst's read", id, err)
		}
	}
	if n := readWaitCount(svc); n != 0 {
		t.Fatalf("%d creates still registered after the burst", n)
	}
}

func carriesAll(have, want []string) bool {
	for _, id := range want {
		if !slices.Contains(have, id) {
			return false
		}
	}
	return true
}

// A create that registers after the read in flight took its ids is not in
// that read, so that read's answer is not its own: it sends one, with its
// id, and the leader's answer for it decides.
func TestLateCreateSendsItsOwnRead(t *testing.T) {
	svc, lc, hc := podLeaseServiceWith(t)
	lc.up(selfPlacement("sb-first"), selfPlacement("sb-late"))
	first := startCreates(svc, []string{"sb-first"}, nil)
	select {
	case <-hc.entered: // sb-first's own read has its ids, and waits
	case <-time.After(5 * time.Second):
		t.Fatal("sb-first never read")
	}
	late := startCreates(svc, []string{"sb-late"}, nil)
	waitForReadWaits(t, svc, 2)
	close(hc.release)
	if err := collect(t, first, 1)["sb-first"]; err != nil {
		t.Fatalf("sb-first: %v", err)
	}
	if err := collect(t, late, 1)["sb-late"]; err != nil {
		t.Fatalf("sb-late: %v; want it to start on a read of its own", err)
	}
	if n := hc.calls.Load(); n != 2 {
		t.Fatalf("%d reads; want 2: sb-first's, then sb-late's own", n)
	}
	if b := hc.batch(1); slices.Contains(b, "sb-late") {
		t.Fatalf("setup: the first read carried sb-late: %v", b)
	}
	if b := hc.batch(2); !slices.Contains(b, "sb-late") {
		t.Fatalf("sb-late's read carried %v; want sb-late", b)
	}
}

// The read a burst shares fails (the leader steps down): every create it
// carried is refused at once, with no read of its own, though the next
// read would have worked. A burst in an outage costs one read's wait, not
// one each.
func TestFailedSharedReadRefusesTheBurst(t *testing.T) {
	svc, lc, hc := podLeaseServiceWith(t)
	hc.failSecond = true
	ids := []string{"sb-out-0", "sb-out-1", "sb-out-2", "sb-out-3", "sb-out-4"}
	placed := []cluster.Placement{selfPlacement("sb-holder")}
	for _, id := range ids {
		placed = append(placed, selfPlacement(id))
	}
	lc.up(placed...)
	held := holdARead(t, svc, hc)
	results := startCreates(svc, ids, nil)
	waitForReadWaits(t, svc, len(ids))
	close(hc.release)
	<-held
	got := collect(t, results, len(ids))
	for _, id := range ids {
		if err := got[id]; !errors.Is(err, ErrOwnershipFenced) || !strings.Contains(err.Error(), "stepped down") {
			t.Fatalf("%s: %v; want refused with the shared read's error", id, err)
		}
	}
	if n := hc.calls.Load(); n != 2 {
		t.Fatalf("%d reads; want 2: the held one, then the shared one that failed", n)
	}
	if n := readWaitCount(svc); n != 0 {
		t.Fatalf("%d creates still registered", n)
	}
}

// An answer is a create's own only while it is within the bound: an older
// one (its read waited a long time on the lock) is not taken, and the
// create sends a read.
func TestReadWaitTakesNoAnswerOlderThanTheBound(t *testing.T) {
	ctx := context.Background()
	svc, _, lc := newLeaseService(t, newFreezeRuntime())
	const within = 3 * time.Second
	lc.up(selfPlacement("sb-a"))
	moved := map[string]cluster.Placement{"sb-a": reservedFor("sb-a", "worker-b", "")}

	w, unregister := svc.waitForRead("sb-a")
	defer unregister()
	svc.answerReadWaits([]*readWait{w}, time.Now().Add(-within-time.Second), moved, nil)
	reads := lc.readCount()
	p, ok, err := svc.readOwnershipFor(ctx, time.Now(), within, w)
	if err != nil || !ok || p.OwnerNodeID != "worker-a" || lc.readCount() != reads+1 {
		t.Fatalf("an answer older than the bound: owner %q (%v, %v), %d reads; want a new read naming worker-a",
			p.OwnerNodeID, ok, err, lc.readCount()-reads)
	}

	// Within the bound, the answer stands, and no read goes out.
	w2, unregister2 := svc.waitForRead("sb-a")
	defer unregister2()
	svc.answerReadWaits([]*readWait{w2}, time.Now(), moved, nil)
	reads = lc.readCount()
	p, ok, err = svc.readOwnershipFor(ctx, time.Now(), within, w2)
	if err != nil || !ok || p.OwnerNodeID != "worker-b" || lc.readCount() != reads {
		t.Fatalf("a recent answer: owner %q (%v, %v), %d reads; want worker-b's, no read", p.OwnerNodeID, ok, err, lc.readCount()-reads)
	}

	// A create whose context ended while it waited takes nothing, not even
	// a recent answer that gives it the sandbox.
	w3, unregister3 := svc.waitForRead("sb-a")
	defer unregister3()
	svc.answerReadWaits([]*readWait{w3}, time.Now(), map[string]cluster.Placement{"sb-a": selfPlacement("sb-a")}, nil)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	reads = lc.readCount()
	if _, ok, err := svc.readOwnershipFor(ended, time.Now(), within, w3); !errors.Is(err, context.Canceled) || ok || lc.readCount() != reads {
		t.Fatalf("a create that is gone: %v, %v, %d reads; want its context's error and no read", ok, err, lc.readCount()-reads)
	}
}

// Every way out of the gate removes the create from the read registry: a
// start, a refusal, a context ended while it waited.
func TestReadWaitsEmptyAfterAMixedBurst(t *testing.T) {
	svc, lc, hc := podLeaseServiceWith(t)
	ids := []string{"sb-mix-0", "sb-mix-1", "sb-mix-2", "sb-mix-3", "sb-mix-moved", "sb-mix-gone"}
	placed := []cluster.Placement{selfPlacement("sb-holder"), reservedFor("sb-mix-moved", "worker-b", ""), selfPlacement("sb-mix-gone")}
	for _, id := range ids[:4] {
		placed = append(placed, selfPlacement(id))
	}
	lc.up(placed...)
	held := holdARead(t, svc, hc)
	gone, cancel := context.WithCancel(context.Background())
	results := startCreates(svc, ids, func(id string) context.Context {
		if id == "sb-mix-gone" {
			return gone
		}
		return nil
	})
	waitForReadWaits(t, svc, len(ids))
	cancel()
	close(hc.release)
	<-held
	got := collect(t, results, len(ids))
	for _, id := range ids[:4] {
		if got[id] != nil {
			t.Fatalf("%s: %v", id, got[id])
		}
	}
	if err := got["sb-mix-moved"]; !errors.Is(err, ErrOwnershipFenced) {
		t.Fatalf("sb-mix-moved: %v; want refused", err)
	}
	if err := got["sb-mix-gone"]; !errors.Is(err, context.Canceled) && !strings.Contains(fmt.Sprint(err), "context canceled") {
		t.Fatalf("sb-mix-gone: %v; want its ended context", err)
	}
	if n := readWaitCount(svc); n != 0 {
		t.Fatalf("%d creates still registered after the burst; want none", n)
	}
}

// Review of #2350, P3-3: a read that could not list this node's own
// sandboxes sent nothing, yet the loop logged it as a control-plane
// failure and no counter took it. Now it is a local fault: its own error,
// counter and WARN, and not in the read failures.
func TestOwnershipReadLocalListError(t *testing.T) {
	ctx := context.Background()
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
	lc.up(selfPlacement("sb-ha"))
	failures, local := ownershipReadFailures.Value(), ownershipReadLocalErrors.Value()

	// A caller that gave up is not a fault.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := svc.readOwnershipSent(ended, time.Now()); err == nil || errors.Is(err, errOwnershipLocalList) {
		t.Fatalf("a read whose context ended: %v; want its context's error, not a local fault", err)
	}
	if ownershipReadLocalErrors.Value() != local {
		t.Fatal("a read whose context ended was counted as a local fault")
	}

	_ = st.Close()
	_, sent, err := svc.readOwnershipSent(ctx, time.Now())
	if !errors.Is(err, errOwnershipLocalList) || sent || lc.readCount() != 0 {
		t.Fatalf("store closed: sent %v, %d reads, %v; want a local fault and no read", sent, lc.readCount(), err)
	}
	if got := ownershipReadLocalErrors.Value() - local; got != 1 {
		t.Fatalf("%d local faults counted, want 1", got)
	}
	if got := ownershipReadFailures.Value() - failures; got != 0 {
		t.Fatalf("%d read failures counted for a read that never went out, want 0", got)
	}

	var buf bytes.Buffer
	var run podReadRun
	run.note(slog.New(slog.NewTextHandler(&buf, nil)), time.Now(), time.Now(), false, err)
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "cannot list this node's sandboxes") ||
		strings.Contains(out, "to the control plane are failing") {
		t.Fatalf("the WARN for a local fault:\n%s", out)
	}
}

// waitsForCtx is a leader that has every read wait until its caller gives
// up, after saying it has one.
type waitsForCtx struct {
	*leaseCluster
	entered chan struct{}
	once    sync.Once
}

func (c *waitsForCtx) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.once.Do(func() { close(c.entered) })
	<-ctx.Done()
	return nil, ctx.Err()
}

// Review of #2350, P3-4: a shutdown while a pod read was out logged a
// WARN that reads were failing, with "context canceled". The loop now
// ends before it notes that read.
func TestPodReadLoopShutdownMidReadLogsNoWarn(t *testing.T) {
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
	held := &waitsForCtx{leaseCluster: lc, entered: make(chan struct{})}
	svc.AttachCluster(held)
	svc.OnOwnershipRead(func() {})
	var buf bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&buf, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.runPodOwnershipReads(ctx)
	}()
	select {
	case <-held.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop never read")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end")
	}
	if strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("a shutdown mid-read logged:\n%s", buf.String())
	}
}

// The pod read tests run with the owner cache off (the zero Config). This
// is the production default instead: SB_CLUSTER_OWNER_CACHE on, on a
// worker, so a read covers every live local sandbox. The v0.8.0 rehearsal
// replayed: the last recreate-policy sandbox goes, a plain one stays. The
// loop's next read still goes out (it carries the plain one), so a create
// right after needs no read of its own, and its grant is full. With no
// sandbox at all, the loop's read is skipped, and a create reads.
func TestPodModeOwnerCacheOnRehearsal(t *testing.T) {
	ctx := context.Background()
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	svc.cfg.NodeRole = "worker"
	svc.cfg.ClusterOwnerCache = true
	if !svc.ownerFastPathEnabled() {
		t.Fatal("setup: the owner cache is off")
	}
	svc.cfg.ClusterDeadOwnerGrace = 120 * time.Second
	lease := cluster.OwnershipLease(svc.cfg)
	every, _, _ := podReadTimes(lease)
	svc.OnOwnershipRead(func() {})
	recreate := &models.Failover{Policy: models.FailoverPolicyRecreate}
	seedLeaseRow(t, st, "sb-old", true, models.SandboxStatusStarted)
	seedLeaseRow(t, st, "sb-plain", false, models.SandboxStatusStarted)
	lc.up(selfPlacement("sb-old"), selfPlacement("sb-plain"), selfPlacement("sb-new"), selfPlacement("sb-new2"))
	now := time.Now()
	if err := svc.confirmOwnership(ctx, now.Add(-16*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, "sb-old"); err != nil {
		t.Fatal(err)
	}
	reads := lc.readCount()
	if _, sent, err := svc.readOwnershipSent(ctx, now.Add(-4*time.Second)); err != nil || !sent || lc.readCount() != reads+1 {
		t.Fatalf("a plain sandbox left: sent %v (%d reads), %v; want one read", sent, lc.readCount()-reads, err)
	}
	reads = lc.readCount()
	done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
	if err != nil {
		t.Fatal(err)
	}
	done()
	if lc.readCount() != reads {
		t.Fatalf("the create sent %d reads on a 4 s old read; want none", lc.readCount()-reads)
	}
	if end, ok := svc.PodLeaseEnd("sb-new"); !ok || time.Until(end) < lease-every {
		t.Fatalf("grant %s, want at least %s", time.Until(end), lease-every)
	}

	if err := st.Delete(ctx, "sb-plain"); err != nil {
		t.Fatal(err)
	}
	if _, sent, err := svc.readOwnershipSent(ctx, time.Now()); err != nil || sent {
		t.Fatalf("no sandbox: sent %v, %v; want the read skipped", sent, err)
	}
	svc.ownership.mu.Lock()
	svc.ownership.read = time.Now().Add(-13 * time.Second)
	svc.ownership.mu.Unlock()
	reads = lc.readCount()
	done, err = svc.requireOwnershipToStart(ctx, "sb-new2", "", recreate)
	if err != nil {
		t.Fatal(err)
	}
	done()
	if lc.readCount() != reads+1 {
		t.Fatalf("the create sent %d reads on a 13 s old read; want 1", lc.readCount()-reads)
	}
}

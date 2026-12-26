package service

import (
	"context"
	"errors"
	"expvar"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// The restore hold's release pass (plans/cell-generation-id.md, section
// 11.3): each row ends with its proof or keeps its reason, and a failure
// leaves rows pending for the next pass.

// The clients of nodes that hold sandboxes run the pass; Noop does not.
var (
	_ restoreReleaseClient = (*cluster.Agent)(nil)
	_ restoreReleaseClient = (*cluster.Cluster)(nil)
)

// releaseCluster is a restoreReleaseClient over a fixed restored cell.
type releaseCluster struct {
	*cluster.Noop
	mu         sync.Mutex
	gen        string
	events     chan cluster.CellGenerationEvent
	stopped    chan struct{}
	supported  bool
	placed     map[string]cluster.Placement
	deleted    map[string]string // sandbox → the incarnation of its delete record
	readErr    error
	aclErr     error
	confirmErr error
	reads      int
	aclReads   int
	subs       int
	confirms   [][]cluster.RestoredPlacementRow
}

func newReleaseCluster(gen string) *releaseCluster {
	return &releaseCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		gen:       gen,
		events:    make(chan cluster.CellGenerationEvent, 4),
		stopped:   make(chan struct{}),
		supported: true,
		placed:    map[string]cluster.Placement{},
		deleted:   map[string]string{},
	}
}

func (c *releaseCluster) CellGeneration() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

func (c *releaseCluster) SubscribeCellGeneration() (<-chan cluster.CellGenerationEvent, func()) {
	c.mu.Lock()
	c.subs++
	c.mu.Unlock()
	return c.events, func() { close(c.stopped) }
}

func (c *releaseCluster) subscribed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.subs
}

func (c *releaseCluster) RestoredConfirmSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.supported
}

func (c *releaseCluster) RestoreReleasePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	if c.readErr != nil {
		return nil, c.readErr
	}
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if p, ok := c.placed[id]; ok {
			out[id] = p
		}
	}
	return out, nil
}

func (c *releaseCluster) RestoreReleaseAuditACL(_ context.Context, id, _ string) (cluster.AuditACL, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.aclReads++
	if c.aclErr != nil {
		return cluster.AuditACL{}, false, c.aclErr
	}
	inc, ok := c.deleted[id]
	return cluster.AuditACL{SandboxID: id, IncarnationID: inc}, ok, nil
}

func (c *releaseCluster) ConfirmRestoredPlacements(_ context.Context, gen string, rows []cluster.RestoredPlacementRow) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.confirmErr != nil {
		return c.confirmErr
	}
	if gen != c.gen {
		return errors.New("a confirm under another id")
	}
	c.confirms = append(c.confirms, rows)
	return nil
}

func (c *releaseCluster) readCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

func restoreMetric(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

var (
	genA = strings.Repeat("a", 32)
	genB = strings.Repeat("b", 32)
	genC = strings.Repeat("c", 32)
)

// holdAfterReset seeds rows (sandbox → incarnation) and confirms a reset
// from genA to genB, which holds each live row.
func holdAfterReset(t *testing.T, st *store.Store, rows map[string]string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	for id, inc := range rows {
		seedReplayRow(t, st, id, inc, now)
	}
	if _, err := st.ConfirmCellGeneration(ctx, genA, "none", now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGenerationReset(ctx, genB, "none", now, store.CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
}

func requireHold(t *testing.T, st *store.Store, id, state, reason string) {
	t.Helper()
	h, ok, err := st.RestoreHoldFor(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("hold of %s: %v, %v", id, ok, err)
	}
	got := h.Reason
	if state != store.RestoreHoldOpen {
		got = h.CloseReason
	}
	if h.State != state || got != reason {
		t.Fatalf("hold of %s = %s/%q (reason %q), want %s/%q", id, h.State, h.CloseReason, h.Reason, state, reason)
	}
}

// TestRestoreHoldReleasePass walks every row kind through one pass, after
// a pass that waits for the control plane's build.
func TestRestoreHoldReleasePass(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{
		"sb-same": "inc-same", "sb-del": "inc-del", "sb-other": "inc-other",
		"sb-else": "inc-else", "sb-gone": "inc-gone", "sb-none": "inc-none", "sb-noinc": "",
		"sb-noinc-here": "",
	})
	c := newReleaseCluster(genB)
	c.placed = map[string]cluster.Placement{
		"sb-same":  {SandboxID: "sb-same", OwnerNodeID: "node-a", IncarnationID: "inc-same", Version: 5},
		"sb-del":   {SandboxID: "sb-del", OwnerNodeID: "node-a", IncarnationID: "inc-del", Version: 6, State: cluster.PlacementStateDeleting},
		"sb-other": {SandboxID: "sb-other", OwnerNodeID: "node-a", IncarnationID: "inc-new", Version: 7},
		"sb-else":  {SandboxID: "sb-else", OwnerNodeID: "node-z", IncarnationID: "inc-else", Version: 8},
		// Placed here, with no incarnation on either side: nothing proves
		// it is the same sandbox, and a confirm row with no incarnation
		// would make the leader refuse the whole batch.
		"sb-noinc-here": {SandboxID: "sb-noinc-here", OwnerNodeID: "node-a", Version: 9},
	}
	c.deleted = map[string]string{"sb-gone": "inc-gone", "sb-none": "inc-older"}

	// A control plane that does not apply the confirm yet: nothing is read,
	// every row stays pending.
	c.supported = false
	version := restoreMetric(restoreReleaseFailures, "version")
	if !svc.restoreHoldReleasePass(ctx, c) || c.readCount() != 0 || restoreMetric(restoreReleaseFailures, "version") != version+1 {
		t.Fatalf("an old control plane: reads %d", c.readCount())
	}
	requireHold(t, st, "sb-same", store.RestoreHoldOpen, store.RestoreHoldPending)

	c.supported = true
	placedBefore := restoreMetric(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)
	if svc.restoreHoldReleasePass(ctx, c) {
		t.Fatal("a pass with every row decided asks to go again")
	}
	if len(c.confirms) != 1 || len(c.confirms[0]) != 1 || c.confirms[0][0] != (cluster.RestoredPlacementRow{SandboxID: "sb-same", IncarnationID: "inc-same", Version: 5}) {
		t.Fatalf("confirms %+v", c.confirms)
	}
	requireHold(t, st, "sb-same", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	requireHold(t, st, "sb-del", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	requireHold(t, st, "sb-gone", store.RestoreHoldReleased, store.RestoreHoldReleasedDeleteRecord)
	requireHold(t, st, "sb-other", store.RestoreHoldOpen, store.RestoreHoldOtherIncarnation)
	requireHold(t, st, "sb-else", store.RestoreHoldOpen, store.RestoreHoldPlacedElsewhere)
	requireHold(t, st, "sb-none", store.RestoreHoldOpen, store.RestoreHoldUnplaced)
	requireHold(t, st, "sb-noinc", store.RestoreHoldOpen, store.RestoreHoldUnplaced)
	if got := restoreMetric(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - placedBefore; got != 2 {
		t.Fatalf("released{placed} moved by %d, want 2", got)
	}
	if v, ok := restoreHoldsGauge.Get(store.RestoreHoldUnplaced).(*expvar.Int); !ok || v.Value() != 2 {
		t.Fatalf("gauge{unplaced} = %v", restoreHoldsGauge.Get(store.RestoreHoldUnplaced))
	}
	if st.CellHeld("sb-same") || !st.CellHeld("sb-none") || !st.CellHeld("sb-noinc-here") {
		t.Fatal("the cell hold set does not follow the release")
	}

	// Nothing pending: no read. A row with a reason stays held; time does
	// not end it.
	reads := c.readCount()
	if svc.restoreHoldReleasePass(ctx, c) || c.readCount() != reads {
		t.Fatalf("a pass with nothing pending read the cell: %d", c.readCount()-reads)
	}
	// No id yet, or holds of an older id than the client's: nothing to do.
	c.gen = ""
	if svc.restoreHoldReleasePass(ctx, c) {
		t.Fatal("no id")
	}
}

// TestRestoreHoldReleaseFailures: a failed read, audit read, confirm or
// store read leaves the rows pending and asks for another pass; a confirm
// that fails releases none of its rows.
func TestRestoreHoldReleaseFailures(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-same": "inc-same", "sb-gone": "inc-gone"})
	c := newReleaseCluster(genB)
	c.placed = map[string]cluster.Placement{"sb-same": {SandboxID: "sb-same", OwnerNodeID: "node-a", IncarnationID: "inc-same", Version: 5}}

	c.deleted = map[string]string{"sb-gone": "inc-gone"}
	step := func(cause string) {
		t.Helper()
		before := restoreMetric(restoreReleaseFailures, cause)
		if !svc.restoreHoldReleasePass(ctx, c) || restoreMetric(restoreReleaseFailures, cause) != before+1 {
			t.Fatalf("%s: the pass did not ask to go again", cause)
		}
	}
	c.readErr = errors.New("cut")
	step("read")
	requireHold(t, st, "sb-same", store.RestoreHoldOpen, store.RestoreHoldPending)
	requireHold(t, st, "sb-gone", store.RestoreHoldOpen, store.RestoreHoldPending)
	c.readErr = nil
	// The audit read fails too, so sb-gone stays for the last step.
	c.confirmErr, c.aclErr = errors.New("cut"), errors.New("cut")
	step("confirm")
	requireHold(t, st, "sb-same", store.RestoreHoldOpen, store.RestoreHoldPending)
	c.confirmErr = nil
	// A failed audit read keeps its row; the rest of the batch goes on.
	step("audit")
	requireHold(t, st, "sb-gone", store.RestoreHoldOpen, store.RestoreHoldPending)
	requireHold(t, st, "sb-same", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	c.aclErr = nil
	// A cancelled pass stops before its batch.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	reads := c.readCount()
	if !svc.restoreHoldReleasePass(cancelled, c) || c.readCount() != reads {
		t.Fatal("a cancelled pass read the cell")
	}
	// Holds of an older id wait for the newer one's confirm.
	c.gen = genC
	if svc.restoreHoldReleasePass(ctx, c) || c.readCount() != reads {
		t.Fatal("a pass read holds of another id")
	}
	c.gen = genB

	before := restoreMetric(restoreReleaseFailures, "store")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if !svc.restoreHoldReleasePass(ctx, c) || restoreMetric(restoreReleaseFailures, "store") != before+1 {
		t.Fatal("a failed store read did not ask to go again")
	}
}

// TestRestoreHoldReleaseAuditStopsTheBatch: the first failed delete-record
// read ends the batch's reads, most often a server at its bound, and the
// pass with it; the rows already proved still go (C1 review, P3-2).
func TestRestoreHoldReleaseAuditStopsTheBatch(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-same": "inc-same", "sb-g1": "inc-g1", "sb-g2": "inc-g2", "sb-g3": "inc-g3"})
	c := newReleaseCluster(genB)
	c.placed = map[string]cluster.Placement{"sb-same": {SandboxID: "sb-same", OwnerNodeID: "node-a", IncarnationID: "inc-same", Version: 5}}
	c.aclErr = errors.New("503: too many restore release reads")
	open, err := st.OpenRestoreHolds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ok, stop := svc.restoreHoldReleaseBatch(ctx, c, genB, "node-a", open)
	if ok || !stop || c.aclReads != 1 {
		t.Fatalf("ok %v stop %v, %d audit reads; want a stop after one", ok, stop, c.aclReads)
	}
	requireHold(t, st, "sb-same", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	for _, id := range []string{"sb-g1", "sb-g2", "sb-g3"} {
		requireHold(t, st, id, store.RestoreHoldOpen, store.RestoreHoldPending)
	}
	// The pass ends after the batch and asks to go again.
	if !svc.restoreHoldReleasePass(ctx, c) || c.aclReads != 2 {
		t.Fatalf("pass: %d audit reads", c.aclReads)
	}
	c.aclErr = nil
	if svc.restoreHoldReleasePass(ctx, c) {
		t.Fatal("the rows did not get their reasons once the reads went through")
	}
	for _, id := range []string{"sb-g1", "sb-g2", "sb-g3"} {
		requireHold(t, st, id, store.RestoreHoldOpen, store.RestoreHoldUnplaced)
	}
}

// TestRestoreHoldReleaseStoreWriteFailure: the reads succeed but the store
// cannot record the outcome; the pass asks to go again.
func TestRestoreHoldReleaseStoreWriteFailure(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-same": "inc-same", "sb-none": "inc-none"})
	c := newReleaseCluster(genB)
	c.placed = map[string]cluster.Placement{"sb-same": {SandboxID: "sb-same", OwnerNodeID: "node-a", IncarnationID: "inc-same", Version: 5}}
	holds, err := st.OpenRestoreHolds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ok, stop := svc.restoreHoldReleaseBatch(ctx, c, genB, "node-a", holds)
	if ok || stop || len(c.confirms) != 1 {
		t.Fatalf("batch = ok %v stop %v, confirms %d", ok, stop, len(c.confirms))
	}
}

// TestRestoreHoldReleaseWithNothingToConfirm: a batch that proves no row
// placed here with the same incarnation sends no confirm. It still ends
// the holds a delete record proves and gives the rest their reasons.
func TestRestoreHoldReleaseWithNothingToConfirm(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-else": "inc-else", "sb-gone": "inc-gone"})
	c := newReleaseCluster(genB)
	c.placed = map[string]cluster.Placement{"sb-else": {SandboxID: "sb-else", OwnerNodeID: "node-b", IncarnationID: "inc-else", Version: 5}}
	c.deleted = map[string]string{"sb-gone": "inc-gone"}
	if svc.restoreHoldReleasePass(ctx, c) {
		t.Fatal("a pass that decided every row asked to go again")
	}
	if len(c.confirms) != 0 {
		t.Fatalf("confirms = %v, want none", c.confirms)
	}
	requireHold(t, st, "sb-else", store.RestoreHoldOpen, store.RestoreHoldPlacedElsewhere)
	requireHold(t, st, "sb-gone", store.RestoreHoldReleased, store.RestoreHoldReleasedDeleteRecord)
}

// TestStartRestoreHoldRelease: off outside cluster mode and on a client
// with no release; on a node that holds sandboxes it runs a pass at start,
// again after a reset, again after a pass that left rows pending, and stops
// with its context.
func TestStartRestoreHoldRelease(t *testing.T) {
	prevJitter, prevRetry := restoreReleaseJitterMax, restoreReleaseRetry
	t.Cleanup(func() { restoreReleaseJitterMax, restoreReleaseRetry = prevJitter, prevRetry })
	if d := restoreReleaseJitter(); d < 0 || d >= restoreReleaseJitterMax {
		t.Fatalf("jitter %v", d)
	}
	restoreReleaseJitterMax, restoreReleaseRetry = 0, 10*time.Millisecond

	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-same": "inc-same"})
	c := newReleaseCluster(genB)
	c.readErr = errors.New("no leader")
	svc.AttachCluster(c)

	(*Service)(nil).StartRestoreHoldRelease(context.Background())
	svc.cfg.EnableCluster = false
	svc.StartRestoreHoldRelease(context.Background())
	svc.cfg.EnableCluster = true
	svc.AttachCluster(cluster.NewNoop("node-a", "http://node-a", ""))
	svc.StartRestoreHoldRelease(context.Background())
	// No loop started: a read would come only after the loop's timer.
	if c.readCount() != 0 || c.subscribed() != 0 {
		t.Fatalf("a loop started with cluster mode off or no release client: reads %d, subscriptions %d", c.readCount(), c.subscribed())
	}

	svc.AttachCluster(c)
	cancel := startRestoreHoldLoops(t, svc)
	// A failed read retries on its own.
	waitRelease(t, func() bool { return c.readCount() >= 2 })
	c.mu.Lock()
	c.readErr = nil
	c.placed = map[string]cluster.Placement{"sb-same": {SandboxID: "sb-same", OwnerNodeID: "node-a", IncarnationID: "inc-same", Version: 5}}
	c.mu.Unlock()
	waitRelease(t, func() bool {
		h, _, _ := st.RestoreHoldFor(context.Background(), "sb-same")
		return h.State == store.RestoreHoldReleased
	})
	// An overflow may have hidden a reset, so it starts a pass too: a
	// second reset holds the row again under C, and only that pass ends it.
	genC := strings.Repeat("c", 32)
	if _, err := st.ConfirmCellGenerationReset(context.Background(), genC, "none", time.Now(), store.CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.gen = genC
	c.mu.Unlock()
	c.events <- cluster.CellGenerationEvent{ID: genC, Overflow: true}
	waitRelease(t, func() bool {
		h, _, _ := st.RestoreHoldFor(context.Background(), "sb-same")
		return h.State == store.RestoreHoldReleased && h.GenerationTo == genC
	})
	// A reset event starts a pass; with nothing pending it reads nothing.
	c.events <- cluster.CellGenerationEvent{ID: genB, Reset: true}
	c.events <- cluster.CellGenerationEvent{ID: genB}
	cancel()
	select {
	case <-c.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the release loop did not stop with its context")
	}

	// A closed event stream ends the loop too.
	c2 := newReleaseCluster(genB)
	svc.AttachCluster(c2)
	startRestoreHoldLoops(t, svc)
	close(c2.events)
	select {
	case <-c2.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the release loop did not stop when its events closed")
	}
}

// startRestoreHoldLoops starts the release pass's loops with a context the
// test ends. Its cleanup, registered after the test's own and so run before
// them, ends that context and waits for both loops to stop: a loop left
// running read restoreReleaseJitterMax while the next test wrote it.
func startRestoreHoldLoops(t *testing.T, svc *Service) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	svc.StartRestoreHoldRelease(ctx)
	t.Cleanup(func() {
		cancel()
		waitRestoreHoldLoops(t, svc)
	})
	return cancel
}

// waitRestoreHoldLoops waits for the loops StartRestoreHoldRelease started.
// Their end orders every read they made before the test's next step.
func waitRestoreHoldLoops(t *testing.T, svc *Service) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		svc.restoreHoldLoops.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the restore hold loops did not stop")
	}
}

// gatedHoldCluster holds the release loop in its placements read and the
// list loop in its version check until the test lets each go.
type gatedHoldCluster struct {
	*reportCluster
	releaseIn, listIn     chan struct{}
	releaseGate, listGate chan struct{}
	releaseOnce, listOnce sync.Once
}

func (c *gatedHoldCluster) RestoreReleasePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.releaseOnce.Do(func() { close(c.releaseIn) })
	<-c.releaseGate
	return c.reportCluster.RestoreReleasePlacementsByIDs(ctx, ids)
}

func (c *gatedHoldCluster) RestoreHoldReportSupported() bool {
	c.listOnce.Do(func() { close(c.listIn) })
	<-c.listGate
	return c.reportCluster.RestoreHoldReportSupported()
}

// TestRestoreHoldLoopsEndBeforeTheTestGoesOn: a test can wait for the
// loops themselves to end, not only for their context. A release loop that
// TestStartRestoreHoldReport left running read restoreReleaseJitterMax
// while TestStartRestoreHoldRelease wrote it, and go-race failed on main
// (run 51893081669). Here each loop is held in a call when the context ends;
// the wait must not return until both are let go, and the timings are
// written only after it, as the next test would.
func TestRestoreHoldLoopsEndBeforeTheTestGoesOn(t *testing.T) {
	prevJitter, prevRetry, prevEvery := restoreReleaseJitterMax, restoreReleaseRetry, restoreHoldReportEvery
	t.Cleanup(func() {
		restoreReleaseJitterMax, restoreReleaseRetry, restoreHoldReportEvery = prevJitter, prevRetry, prevEvery
	})
	// The release pass runs at once; neither loop ticks again by itself.
	restoreReleaseJitterMax, restoreReleaseRetry, restoreHoldReportEvery = 0, time.Hour, time.Hour

	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-1": "inc-1"})
	c := &gatedHoldCluster{
		reportCluster: newReportCluster(genB),
		releaseIn:     make(chan struct{}), listIn: make(chan struct{}),
		releaseGate: make(chan struct{}), listGate: make(chan struct{}),
	}
	svc.cfg.EnableCluster = true
	svc.AttachCluster(c)
	cancel := startRestoreHoldLoops(t, svc)
	// Run before the wait above if the test stops early: let both go.
	letGo := func(gate chan struct{}) {
		select {
		case <-gate:
		default:
			close(gate)
		}
	}
	t.Cleanup(func() { letGo(c.releaseGate); letGo(c.listGate) })

	for name, in := range map[string]chan struct{}{"release": c.releaseIn, "list": c.listIn} {
		select {
		case <-in:
		case <-time.After(5 * time.Second):
			t.Fatalf("the %s loop never reached the cluster", name)
		}
	}
	cancel()
	done := make(chan struct{})
	go func() {
		svc.restoreHoldLoops.Wait()
		close(done)
	}()
	for _, gate := range []chan struct{}{c.releaseGate, c.listGate} {
		select {
		case <-done:
			t.Fatal("the wait returned while a loop was still in a call")
		case <-time.After(100 * time.Millisecond):
		}
		letGo(gate)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loops did not end once let go")
	}
	restoreReleaseJitterMax, restoreReleaseRetry, restoreHoldReportEvery = time.Second, time.Second, time.Second
}

func waitRelease(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A restore hold is a cell hold like a cut-off grant: the ownership replay
// skips a restore-held row, so it neither destroys an old one nor places a
// young one by opPlace; once the hold is released the replay acts again.
func TestReplayClusterOwnershipSkipsARestoreHeldRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newDeletedLifecycleCluster(map[string]string{"sb-held": "inc-held"})
	svc.AttachCluster(c)
	holdAfterReset(t, st, map[string]string{"sb-held": "inc-held", "sb-young": "inc-young"})
	before := cellSkipCount(cellPathUnplacedRow)
	if _, err := svc.ReplayClusterOwnership(ctx); err != nil {
		t.Fatalf("ReplayClusterOwnership: %v", err)
	}
	for _, id := range []string{"sb-held", "sb-young"} {
		if _, err := st.Get(ctx, id); err != nil {
			t.Fatalf("the replay removed restore-held %s: %v", id, err)
		}
		if slices.Contains(rt.destroyIDs, id) || slices.Contains(c.assertedIDs(), id) {
			t.Fatalf("the replay touched restore-held %s: destroys=%v asserted=%v", id, rt.destroyIDs, c.assertedIDs())
		}
	}
	if got := cellSkipCount(cellPathUnplacedRow) - before; got != 2 {
		t.Fatalf("skips{key=%s} moved by %d, want 2", cellPathUnplacedRow, got)
	}
	if _, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-young": store.RestoreHoldReleasedPlaced}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReplayClusterOwnership(ctx); err != nil {
		t.Fatalf("ReplayClusterOwnership: %v", err)
	}
	if !slices.Contains(c.assertedIDs(), "sb-young") || slices.Contains(c.assertedIDs(), "sb-held") {
		t.Fatalf("after the release: asserted=%v", c.assertedIDs())
	}
}

// The one-server shortcut, per row (plans/cell-generation-id.md, 11.0,
// P3-12): after recover-quorum a sole Raft server places every old unplaced
// row, but never a restore-held one; a row the release ends is placed again
// as before.
func TestSoleServerShortcutSkipsARestoreHeldRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newDeletedLifecycleCluster(nil)
	c.sole = true
	svc.AttachCluster(c)
	old := time.Now().UTC().Add(-3 * time.Hour)
	seedReplayRow(t, st, "sb-held", "inc-held", old)
	seedReplayRow(t, st, "sb-free", "inc-free", old)
	now := time.Now().UTC()
	if _, err := st.ConfirmCellGeneration(ctx, genA, "none", now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGenerationReset(ctx, genB, "none", now, store.CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-free": store.RestoreHoldReleasedPlaced}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReplayClusterOwnership(ctx); err != nil {
		t.Fatalf("ReplayClusterOwnership: %v", err)
	}
	if slices.Contains(c.assertedIDs(), "sb-held") || slices.Contains(rt.destroyIDs, "sb-held") {
		t.Fatalf("the shortcut acted on a restore-held row: asserted=%v destroyed=%v", c.assertedIDs(), rt.destroyIDs)
	}
	if !slices.Contains(c.assertedIDs(), "sb-free") {
		t.Fatalf("the shortcut did not place a released row: asserted=%v", c.assertedIDs())
	}
}

// A create in flight when the reset ran is held, then its promote fails
// and its own destroy fails too (the leader is away right after a
// restore). Its mark ends the hold (MarkSandboxRollbackPending), so the
// rollback-pending sweep undoes it once the leader is back, as for any
// failed create: the client was told it failed (plan 11.1).
func TestRollbackOfACreateHeldByAReset(t *testing.T) {
	ctx := context.Background()
	svc, st, rt, fc := newRollbackHarness(t, "sb-inflight")
	now := time.Now().UTC()
	if _, err := st.ConfirmCellGeneration(ctx, genA, "none", now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGenerationReset(ctx, genB, "none", now, store.CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	if !st.CellHeld("sb-inflight") {
		t.Fatal("the reset did not hold the create in flight")
	}
	if err := svc.MarkRollbackPending(ctx, "sb-inflight"); err != nil {
		t.Fatal(err)
	}
	requireHold(t, st, "sb-inflight", store.RestoreHoldClosed, store.RestoreHoldClosedCreateUndo)
	fc.setReadErr(cluster.ErrNotLeader)
	svc.reconcileRollbackPending(ctx)
	if got, err := st.Get(ctx, "sb-inflight"); err != nil || !got.RollbackPending {
		t.Fatalf("row with no leader = %+v, %v; want it kept and marked", got, err)
	}
	fc.setReadErr(nil)
	svc.reconcileRollbackPending(ctx)
	if _, err := st.Get(ctx, "sb-inflight"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row after the sweep = %v, want ErrNotFound", err)
	}
	if !slices.Contains(rt.destroyIDs, "sb-inflight") {
		t.Fatalf("the failed create was not destroyed: %v", rt.destroyIDs)
	}
}

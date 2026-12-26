package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// lookupCountingCluster records post-delete record lookups and can fail them
// or report a replica that has not caught up after a restart.
type lookupCountingCluster struct {
	*deletedLifecycleCluster
	lookupErr   error
	lookups     []string
	notCaughtUp bool
}

func (c *lookupCountingCluster) AuditACLForSandbox(ctx context.Context, id, incarnationID string) (cluster.AuditACL, bool, error) {
	c.lookups = append(c.lookups, id+"/"+incarnationID)
	if c.lookupErr != nil {
		return cluster.AuditACL{}, false, c.lookupErr
	}
	return c.deletedLifecycleCluster.AuditACLForSandbox(ctx, id, incarnationID)
}

func (c *lookupCountingCluster) PlacementViewCaughtUp() bool { return !c.notCaughtUp }

// TestReplayClusterOwnershipUnplacedRowWithoutProof covers the replay steps
// that must neither place nor destroy a row with no placement: a failed
// record lookup and a replica that has not caught up. Both are reported so
// the boot replay retries. A row with a placement is replayed regardless, and
// a row with no incarnation is never looked up by id alone.
func TestReplayClusterOwnershipUnplacedRowWithoutProof(t *testing.T) {
	cases := []struct {
		name        string
		lookupErr   error
		notCaughtUp bool
		wantErr     error
		wantLookups int
	}{
		{name: "record lookup fails", lookupErr: errors.New("control plane unreachable"), wantLookups: 1},
		{name: "replica still catching up", notCaughtUp: true, wantErr: cluster.ErrNotCaughtUp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.EnableCluster = true
			// An old row and a live grace: without the lookup, this row
			// would be destroyed as unproven.
			svc.cfg.AuditDeletedGrace = time.Hour
			c := &lookupCountingCluster{
				deletedLifecycleCluster: newDeletedLifecycleCluster(map[string]string{"sb-unplaced": "inc-unplaced"}),
				lookupErr:               tc.lookupErr,
				notCaughtUp:             tc.notCaughtUp,
			}
			c.placements["sb-reserved"] = cluster.Placement{
				SandboxID: "sb-reserved", OwnerNodeID: "self", IncarnationID: "inc-reserved", State: cluster.PlacementStateReserved,
			}
			svc.AttachCluster(c)
			now := time.Now().UTC()
			seedReplayRow(t, st, "sb-unplaced", "inc-unplaced", now.Add(-2*time.Hour))
			seedReplayRow(t, st, "sb-reserved", "inc-reserved", now)

			_, err := svc.ReplayClusterOwnership(ctx)
			if err == nil {
				t.Fatal("a row the replay could not decide must be reported, so the boot replay retries")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReplayClusterOwnership = %v, want %v", err, tc.wantErr)
			}
			if tc.lookupErr != nil && !errors.Is(err, tc.lookupErr) {
				t.Fatalf("ReplayClusterOwnership = %v, want the lookup error", err)
			}
			if len(c.lookups) != tc.wantLookups {
				t.Fatalf("record lookups = %v, want %d", c.lookups, tc.wantLookups)
			}
			ids := c.assertedIDs()
			if slices.Contains(ids, "sb-unplaced") {
				t.Fatalf("an undecided row was handed to the cluster: asserted %v", ids)
			}
			if !slices.Contains(ids, "sb-reserved") {
				t.Fatalf("a row with a placement must still be replayed: asserted %v", ids)
			}
			if len(rt.destroyIDs) != 0 {
				t.Fatalf("an undecided row was destroyed: %v", rt.destroyIDs)
			}
			if _, err := st.Get(ctx, "sb-unplaced"); err != nil {
				t.Fatalf("an undecided row was removed: %v", err)
			}
		})
	}
}

func TestReplayClusterOwnershipNeverLooksUpWithoutIncarnation(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := &lookupCountingCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil)}
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-no-incarnation", "", time.Now().UTC())

	if _, err := svc.ReplayClusterOwnership(ctx); err != nil {
		t.Fatalf("ReplayClusterOwnership: %v", err)
	}
	if len(c.lookups) != 0 {
		t.Fatalf("looked up a record by id alone, which could match another lifetime: %v", c.lookups)
	}
	if !slices.Contains(c.assertedIDs(), "sb-no-incarnation") {
		t.Fatalf("row with no incarnation must go on to the cluster's rule: asserted %v", c.assertedIDs())
	}
}

// TestDestroyUnplacedLocalSandboxRechecksRow: the destroy reads the row
// again under the lifecycle lock and leaves it alone when it is gone or is
// another lifetime by then; a runtime failure keeps the row for the retry.
func TestDestroyUnplacedLocalSandboxRechecksRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.AttachCluster(newDeletedLifecycleCluster(nil))
	seedReplayRow(t, st, "sb-reused", "inc-new", time.Now().UTC())

	if err := svc.destroyUnplacedLocalSandbox(ctx, "sb-missing", "inc-missing", unplacedDestroyedDeleted); err != nil {
		t.Fatalf("missing row: %v", err)
	}
	if err := svc.destroyUnplacedLocalSandbox(ctx, "sb-reused", "inc-old", unplacedDestroyedDeleted); err != nil {
		t.Fatalf("reused row: %v", err)
	}
	if _, err := st.Get(ctx, "sb-reused"); err != nil {
		t.Fatalf("a newer lifetime of the same id was destroyed: %v", err)
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("runtime destroyed for a row that changed: %v", rt.destroyIDs)
	}

	rt.destroyErr = errors.New("runtime busy")
	if err := svc.destroyUnplacedLocalSandbox(ctx, "sb-reused", "inc-new", unplacedDestroyedUnproven); !errors.Is(err, rt.destroyErr) {
		t.Fatalf("destroy = %v, want the runtime error", err)
	}
	if _, err := st.Get(ctx, "sb-reused"); err != nil {
		t.Fatalf("a failed destroy must keep the row as the retry anchor: %v", err)
	}
	rt.destroyErr = nil
	if err := svc.destroyUnplacedLocalSandbox(ctx, "sb-reused", "inc-new", unplacedDestroyedUnproven); err != nil {
		t.Fatalf("retried destroy: %v", err)
	}
	if _, err := st.Get(ctx, "sb-reused"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retried destroy left the row: %v", err)
	}
}

// TestHoldUnprovenLocalSandboxRechecksRow: the remote cell's hold makes
// the destroy's checks under the same lock. A row that is gone, of
// another lifetime, or held by now is left alone; a failed read or write
// is reported for the replay's retry, and holds nothing; a lock another
// step holds is skipped, reported as busy, and holds nothing.
func TestHoldUnprovenLocalSandboxRechecksRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.ClusterOrchestratorRemote = true
	c := newDeletedLifecycleCluster(nil)
	c.gen = "gen-a"
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-reused", "inc-new", time.Now().UTC())
	seedReplayRow(t, st, "sb-journal", "inc-journal", time.Now().UTC())
	row := func(id string) *models.Sandbox { return &models.Sandbox{ID: id} }

	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-missing"), "inc-missing"); err != nil {
		t.Fatalf("missing row: %v", err)
	}
	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-reused"), "inc-old"); err != nil || st.CellHeld("sb-reused") {
		t.Fatalf("another lifetime: err=%v held=%v", err, st.CellHeld("sb-reused"))
	}
	// Held by now (a cut-off grant): left to that hold.
	if err := st.InsertCutoffJournalRow(ctx, store.CutoffJournalRow{SandboxID: "sb-journal", IncarnationID: "inc-journal", State: store.CutoffJournalPending}); err != nil {
		t.Fatal(err)
	}
	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-journal"), "inc-journal"); err != nil {
		t.Fatalf("held row: %v", err)
	}
	if h, ok, _ := st.RestoreHoldFor(ctx, "sb-journal"); ok {
		t.Fatalf("a row held by now got a second hold: %+v", h)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := svc.holdUnprovenLocalSandbox(cancelled, c, row("sb-reused"), "inc-new"); err == nil {
		t.Fatal("a cancelled context held the row")
	}
	// Another step holds the lock: skipped, reported as busy, and counted.
	release := holdLifecycleLock(t, svc, "sb-reused")
	skips := expvarMapValue(reconcileLockSkips, lockSkipUnprovenHold)
	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-reused"), "inc-new"); !errors.Is(err, errLifecycleLockBusy) || st.CellHeld("sb-reused") {
		t.Fatalf("a busy lock: err=%v held=%v", err, st.CellHeld("sb-reused"))
	}
	release()
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenHold) - skips; got != 1 {
		t.Fatalf("a busy lock counted %d skips, want 1", got)
	}
	// A create being undone: the store opens no hold on it, and that is
	// no error.
	seedReplayRow(t, st, "sb-undo", "inc-undo", time.Now().UTC())
	if err := st.MarkSandboxRollbackPending(ctx, "sb-undo"); err != nil {
		t.Fatal(err)
	}
	heldBefore := expvarMapValue(clusterUnplacedRows, unplacedHeldUnproven)
	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-undo"), "inc-undo"); err != nil || st.CellHeld("sb-undo") {
		t.Fatalf("a create being undone: err=%v held=%v", err, st.CellHeld("sb-undo"))
	}
	if got := expvarMapValue(clusterUnplacedRows, unplacedHeldUnproven) - heldBefore; got != 0 {
		t.Fatalf("a hold the store did not open was counted %d times", got)
	}
	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-reused"), "inc-new"); err != nil || !st.CellHeld("sb-reused") {
		t.Fatalf("hold: err=%v held=%v", err, st.CellHeld("sb-reused"))
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("the hold destroyed: %v", rt.destroyIDs)
	}

	// A closed store: the read fails, and nothing is held.
	seedReplayRow(t, st, "sb-late", "inc-late", time.Now().UTC())
	_ = st.Close()
	if err := svc.holdUnprovenLocalSandbox(ctx, c, row("sb-late"), "inc-late"); err == nil {
		t.Fatal("a closed store held a row")
	}
}

// TestHoldUnprovenLocalSandboxSkipsABusyLock: the hold runs under the
// sandbox's lifecycle lock, but does not wait for it (#2270). While a step
// holds the lock (a user's delete, a start), the hold returns at once,
// reports the row as busy, holds nothing and counts a skip, and the next
// pass holds the row. Two passes that race on the free lock open one hold
// between them: the second skips, or finds the row held.
func TestHoldUnprovenLocalSandboxSkipsABusyLock(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.ClusterOrchestratorRemote = true
	c := newDeletedLifecycleCluster(nil)
	c.gen = "gen-a"
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-race", "inc-race", time.Now().UTC())
	before := expvarMapValue(clusterUnplacedRows, unplacedHeldUnproven)

	release := holdLifecycleLock(t, svc, "sb-race")
	skips := expvarMapValue(reconcileLockSkips, lockSkipUnprovenHold)
	err := returnsWhileLocked(t, release, func() error {
		return svc.holdUnprovenLocalSandbox(ctx, c, &models.Sandbox{ID: "sb-race"}, "inc-race")
	})
	if !errors.Is(err, errLifecycleLockBusy) || st.CellHeld("sb-race") {
		t.Fatalf("a pass while another step holds the lock: err=%v held=%v", err, st.CellHeld("sb-race"))
	}
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenHold) - skips; got != 1 {
		t.Fatalf("the skip counted %d, want 1", got)
	}
	if got := svc.lifecycleLocks.refs("sb-race"); got != 1 {
		t.Fatalf("the skip left %d calls on the lock, want the holder's alone", got)
	}
	release()

	// The next pass, twice at once on the free lock.
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			errs <- svc.holdUnprovenLocalSandbox(ctx, c, &models.Sandbox{ID: "sb-race"}, "inc-race")
		}()
	}
	settled := 0
	for range 2 {
		switch err := <-errs; {
		case err == nil:
			settled++
		case !errors.Is(err, errLifecycleLockBusy):
			t.Fatal(err)
		}
	}
	if settled == 0 {
		t.Fatal("neither pass took the free lock")
	}
	h, ok, err := st.RestoreHoldFor(ctx, "sb-race")
	if err != nil || !ok || h.Reason != store.RestoreHoldUnproven || !st.CellHeld("sb-race") {
		t.Fatalf("hold = %+v %v %v, held=%v", h, ok, err, st.CellHeld("sb-race"))
	}
	if got := expvarMapValue(clusterUnplacedRows, unplacedHeldUnproven) - before; got != 1 {
		t.Fatalf("two racing passes counted %d holds, want 1", got)
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("the hold destroyed: %v", rt.destroyIDs)
	}
}

// TestReplayClusterOwnershipSkipsABusyLock: the replay does not wait for a
// lifecycle lock another step holds (#2270). Over each of the three paths
// that take the lock, the replay meets two rows with no placement, the
// first busy (store.List gives the newer first). The busy row is left as
// it is: not destroyed, not held, not handed to the cluster, one skip
// counted, and the replay's error wraps errLifecycleLockBusy, so the boot
// replay retries. The second row is settled in the same pass (review M1,
// M2, M2b). The next replay, with the lock free, settles the first.
func TestReplayClusterOwnershipSkipsABusyLock(t *testing.T) {
	cases := []struct {
		name    string
		remote  bool
		deleted bool   // the cell deleted both rows' lifetimes
		step    string // the skip's key
		outcome string // what each settled row counts in clusterUnplacedRows
	}{
		{"a deleted lifetime: destroyed", false, true, lockSkipUnplacedDestroy, unplacedDestroyedDeleted},
		{"an unproven row in a flat cluster: destroyed", false, false, lockSkipUnplacedDestroy, unplacedDestroyedUnproven},
		{"an unproven row in a remote cell: held", true, false, lockSkipUnprovenHold, unplacedHeldUnproven},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c := newRecheckHarness(t)
			svc.cfg.ClusterOrchestratorRemote = tc.remote
			// Both older than the grace (an hour), so neither may be placed.
			seedReplayRow(t, st, "sb-busy", "inc-busy", time.Now().Add(-2*time.Hour))
			seedReplayRow(t, st, "sb-next", "inc-next", time.Now().Add(-3*time.Hour))
			if tc.deleted {
				c.deleted = map[string]string{"sb-busy": "inc-busy", "sb-next": "inc-next"}
			}
			settled := func(id string) bool {
				if tc.outcome == unplacedHeldUnproven {
					h, ok, err := st.RestoreHoldFor(ctx, id)
					return err == nil && ok && h.Reason == store.RestoreHoldUnproven && st.CellHeld(id)
				}
				_, err := st.Get(ctx, id)
				return errors.Is(err, store.ErrNotFound) && slices.Contains(rt.destroyIDs, id)
			}
			skips := expvarMapValue(reconcileLockSkips, tc.step)
			counted := expvarMapValue(clusterUnplacedRows, tc.outcome)

			release := holdLifecycleLock(t, svc, "sb-busy")
			n := -1
			err := returnsWhileLocked(t, release, func() (err error) {
				n, err = svc.ReplayClusterOwnership(ctx)
				return err
			})
			if !errors.Is(err, errLifecycleLockBusy) || n != 0 {
				t.Fatalf("a replay while another step holds the lock = %d, %v; want 0 and the busy error", n, err)
			}
			if !settled("sb-next") {
				t.Fatal("the row after the busy one was not settled in the same pass")
			}
			if _, err := st.Get(ctx, "sb-busy"); err != nil || st.CellHeld("sb-busy") || slices.Contains(rt.destroyIDs, "sb-busy") {
				t.Fatalf("the busy row: err=%v held=%v destroyed=%v", err, st.CellHeld("sb-busy"), rt.destroyIDs)
			}
			if ids := c.assertedIDs(); len(ids) != 0 {
				t.Fatalf("handed to the cluster: %v", ids)
			}
			if got := expvarMapValue(reconcileLockSkips, tc.step) - skips; got != 1 {
				t.Fatalf("%s skips: %d, want 1", tc.step, got)
			}
			if got := expvarMapValue(clusterUnplacedRows, tc.outcome) - counted; got != 1 {
				t.Fatalf("%s: %d, want the second row's 1", tc.outcome, got)
			}
			release()

			if _, err := svc.ReplayClusterOwnership(ctx); err != nil {
				t.Fatalf("the next replay: %v", err)
			}
			if !settled("sb-busy") {
				t.Fatal("the next replay did not settle the row that was busy")
			}
			if ids := c.assertedIDs(); len(ids) != 0 {
				t.Fatalf("handed to the cluster: %v", ids)
			}
			if got := expvarMapValue(reconcileLockSkips, tc.step) - skips; got != 1 {
				t.Fatalf("the next replay skipped: %d in all", got)
			}
			if got := expvarMapValue(clusterUnplacedRows, tc.outcome) - counted; got != 2 {
				t.Fatalf("%s: %d after the next replay, want 2", tc.outcome, got)
			}
		})
	}
}

// failingCellCluster is a remote cell whose post-delete record lookup
// fails for the ids in lookupFails, and whose AssertOwnership fails with
// assertErr when set.
type failingCellCluster struct {
	*recheckCluster
	lookupFails map[string]error
	assertErr   error
}

func (c *failingCellCluster) AuditACLForSandbox(ctx context.Context, id, incarnationID string) (cluster.AuditACL, bool, error) {
	if err := c.lookupFails[id]; err != nil {
		return cluster.AuditACL{}, false, err
	}
	return c.recheckCluster.AuditACLForSandbox(ctx, id, incarnationID)
}

func (c *failingCellCluster) AssertOwnership(ctx context.Context, local []cluster.LocalSandboxState) error {
	if c.assertErr != nil {
		return c.assertErr
	}
	return c.recheckCluster.AssertOwnership(ctx, local)
}

// syncLog is a log sink a test reads while the service may still write.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestReconcileOwnershipAfterABusyRow (#2270, review M3 and P3-2), on a
// remote cell's Reconcile pass, with a busy row first:
//   - the unproven recheck still runs after the replay, so a hold the cell
//     now places here is closed in the same pass;
//   - the replay keeps a real failure over the busy row's error, in either
//     order, so a busy row never hides one;
//   - a pass whose only error is the busy row logs at Info, not Warn; any
//     real failure, AssertOwnership's included, still logs the Warn.
func TestReconcileOwnershipAfterABusyRow(t *testing.T) {
	lookupErr := errors.New("record lookup failed")
	assertErr := errors.New("assert failed")
	cases := []struct {
		name     string
		rows     []string // in the pass's order; sb-busy is the busy one
		fail     error    // sb-fail's lookup error
		assert   error    // AssertOwnership's error
		wantErr  error    // the replay's error wraps this
		wantBusy bool     // and also the busy error
		wantWarn bool
	}{
		{name: "busy only", rows: []string{"sb-busy"}, wantErr: errLifecycleLockBusy, wantBusy: true},
		{name: "busy, then a failed lookup", rows: []string{"sb-busy", "sb-fail"}, fail: lookupErr, wantErr: lookupErr, wantWarn: true},
		{name: "a failed lookup, then busy", rows: []string{"sb-fail", "sb-busy"}, fail: lookupErr, wantErr: lookupErr, wantWarn: true},
		{name: "busy, then a failed AssertOwnership", rows: []string{"sb-busy", "sb-young"}, assert: assertErr, wantErr: assertErr, wantBusy: true, wantWarn: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			// sb-held is an unproven hold the cell now places here.
			svc, st, _, rc := newRecheckHarness(t, "sb-held")
			rc.placeBoth(copyOf("sb-held", "self", "inc-sb-held"))
			c := &failingCellCluster{recheckCluster: rc, lookupFails: map[string]error{"sb-fail": tc.fail}, assertErr: tc.assert}
			svc.AttachCluster(c)
			logs := &syncLog{}
			svc.logger = slog.New(slog.NewTextHandler(logs, nil))
			old := time.Now().Add(-2 * time.Hour)
			seedReplayRow(t, st, "sb-busy", "inc-busy", old)
			seedReplayRow(t, st, "sb-fail", "inc-fail", old)
			// Young: inside the grace, so the replay hands it to the cluster.
			seedReplayRow(t, st, "sb-young", "inc-young", time.Now())
			rows := make([]*models.Sandbox, 0, len(tc.rows)+1)
			for _, id := range append(tc.rows, "sb-held") {
				sb, err := st.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				rows = append(rows, sb)
			}

			release := holdLifecycleLock(t, svc, "sb-busy")
			returnsWhileLocked(t, release, func() error {
				svc.reconcileLocalClusterOwnership(ctx, rows, nil)
				return nil
			})
			requireHold(t, st, "sb-held", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
			if st.CellHeld("sb-busy") {
				t.Fatal("the busy row was held")
			}
			out := logs.String()
			warned := strings.Contains(out, "level=WARN") && strings.Contains(out, "local ownership reconcile failed")
			if warned != tc.wantWarn {
				t.Fatalf("warned=%v, want %v; log:\n%s", warned, tc.wantWarn, out)
			}
			if !tc.wantWarn && !(strings.Contains(out, "level=INFO") && strings.Contains(out, "left sandboxes another step holds for the next pass")) {
				t.Fatalf("a busy-only pass did not log at Info; log:\n%s", out)
			}

			// The replay's own error, the lock still held.
			_, err := svc.assertClusterOwnership(ctx, rows, nil)
			if !errors.Is(err, tc.wantErr) || errors.Is(err, errLifecycleLockBusy) != tc.wantBusy {
				t.Fatalf("replay error %v: want %v, busy %v", err, tc.wantErr, tc.wantBusy)
			}
			release()
		})
	}
}

// TestReplayClusterOwnershipDestroyFailureIsReported: when the destroy of a
// deleted lifecycle fails, the replay reports it (the boot replay retries)
// and still does not hand the row to the cluster.
func TestReplayClusterOwnershipDestroyFailureIsReported(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{destroyErr: errors.New("runtime busy")}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	c := newDeletedLifecycleCluster(map[string]string{"sb-deleted": "inc-deleted"})
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-deleted", "inc-deleted", time.Now().UTC())

	if _, err := svc.ReplayClusterOwnership(ctx); !errors.Is(err, rt.destroyErr) {
		t.Fatalf("ReplayClusterOwnership = %v, want the destroy error", err)
	}
	if slices.Contains(c.assertedIDs(), "sb-deleted") {
		t.Fatalf("a deleted lifecycle was handed to the cluster after a failed destroy: %v", c.assertedIDs())
	}
}

// TestUnplacedRowPlaceable is the proof that lets a row with no placement and
// no post-delete record be placed instead of destroyed.
func TestUnplacedRowPlaceable(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		createdAt  time.Time
		grace      time.Duration
		soleServer bool
		want       bool
	}{
		{"sole server places an old row (a single node turned into a cluster)", now.Add(-48 * time.Hour), time.Hour, true, true},
		{"sole server places even with grace 0", now.Add(-48 * time.Hour), 0, true, true},
		{"young row: a delete would still have its record", now.Add(-10 * time.Minute), time.Hour, false, true},
		{"row just inside grace less clock skew", now.Add(-58*time.Minute + time.Second), time.Hour, false, true},
		{"row at grace less clock skew: no longer provable", now.Add(-59 * time.Minute), time.Hour, false, false},
		{"old row: its record may have expired", now.Add(-2 * time.Hour), time.Hour, false, false},
		{"grace 0 keeps no record, so nothing is provable", now.Add(-time.Second), 0, false, false},
		{"grace shorter than the clock skew allowance", now.Add(-time.Second), 30 * time.Second, false, false},
		{"unknown creation time counts as old", time.Time{}, time.Hour, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := unplacedRowPlaceable(tc.createdAt, now, tc.grace, tc.soleServer); got != tc.want {
				t.Fatalf("unplacedRowPlaceable(age=%s, grace=%s, sole=%v) = %v, want %v",
					now.Sub(tc.createdAt), tc.grace, tc.soleServer, got, tc.want)
			}
		})
	}
}

// TestDestroyUnplacedLocalSandboxNeedsCluster: without a placement client the
// destroy cannot confirm there is no placement, so it refuses.
func TestDestroyUnplacedLocalSandboxNeedsCluster(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	if err := svc.destroyUnplacedLocalSandbox(context.Background(), "sb-x", "inc-x", unplacedDestroyedUnproven); !errors.Is(err, ErrClusterFinalizationUnavailable) {
		t.Fatalf("destroy without a cluster = %v, want ErrClusterFinalizationUnavailable", err)
	}
}

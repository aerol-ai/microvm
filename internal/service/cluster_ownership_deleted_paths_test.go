package service

import (
	"context"
	"errors"
	"slices"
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
// another lifetime, or held by now is left alone; a failed lock, read or
// write is reported for the replay's retry, and holds nothing.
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
		t.Fatal("a cancelled lock wait held the row")
	}
	// The same, while another step holds the lock: the wait itself ends.
	unlock := svc.lifecycleLocks.lock("sb-reused")
	if err := svc.holdUnprovenLocalSandbox(cancelled, c, row("sb-reused"), "inc-new"); err == nil || st.CellHeld("sb-reused") {
		unlock()
		t.Fatalf("a cancelled wait for a held lock: err=%v held=%v", err, st.CellHeld("sb-reused"))
	}
	unlock()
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

// TestHoldUnprovenLocalSandboxWaitsForTheLifecycleLock: the hold runs
// under the sandbox's lifecycle lock, so it waits behind a step that holds
// the lock (a user's delete, a start), and two replay passes that race on
// one row open one hold between them: the second finds the row held.
func TestHoldUnprovenLocalSandboxWaitsForTheLifecycleLock(t *testing.T) {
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

	unlock := svc.lifecycleLocks.lock("sb-race")
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			errs <- svc.holdUnprovenLocalSandbox(ctx, c, &models.Sandbox{ID: "sb-race"}, "inc-race")
		}()
	}
	// Both passes wait on the key: three calls hold or wait for it. A pass
	// that ends first did not wait.
	deadline := time.Now().Add(10 * time.Second)
	for svc.lifecycleLocks.refs("sb-race") < 3 {
		select {
		case err := <-errs:
			unlock()
			t.Fatalf("a pass ended while another step held the lifecycle lock: err=%v held=%v", err, st.CellHeld("sb-race"))
		default:
		}
		if time.Now().After(deadline) {
			unlock()
			t.Fatalf("the passes did not wait for the lifecycle lock: %d calls on it", svc.lifecycleLocks.refs("sb-race"))
		}
		time.Sleep(time.Millisecond)
	}
	if st.CellHeld("sb-race") {
		unlock()
		t.Fatal("held while another step held the lifecycle lock")
	}
	unlock()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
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

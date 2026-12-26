package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// recheckCluster is a remote cell's client for the unproven hold recheck.
// PlacementsByIDs is the ordinary read (the hint); the strict read is
// AuthoritativePlacementsByIDs (cluster.StrictPlacementsByIDs falls back
// to it for a client with no strict read of its own), which answers from
// authoritative, or fails with authErr.
type recheckCluster struct {
	*deletedLifecycleCluster
	hint        map[string]cluster.Placement
	hintFails   bool
	hintReads   int
	strictReads int
	unconfirmed bool
	auditErr    error
	onHint      func()
	onStrict    func()
}

func newRecheckCluster() *recheckCluster {
	c := &recheckCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), hint: map[string]cluster.Placement{}}
	c.gen = genB
	c.authoritative = map[string]cluster.Placement{}
	return c
}

func (c *recheckCluster) PlacementsByIDs(ids []string) map[string]cluster.Placement {
	c.hintReads++
	if c.onHint != nil {
		c.onHint()
	}
	if c.hintFails {
		return nil
	}
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if p, ok := c.hint[id]; ok {
			out[id] = p
		}
	}
	return out
}

func (c *recheckCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.strictReads++
	if c.onStrict != nil {
		c.onStrict()
	}
	return c.deletedLifecycleCluster.AuthoritativePlacementsByIDs(ctx, ids)
}

func (c *recheckCluster) AuditACLForSandbox(ctx context.Context, id, incarnationID string) (cluster.AuditACL, bool, error) {
	if c.auditErr != nil {
		return cluster.AuditACL{}, false, c.auditErr
	}
	return c.deletedLifecycleCluster.AuditACLForSandbox(ctx, id, incarnationID)
}

func (c *recheckCluster) CellGenerationUnconfirmed() bool { return c.unconfirmed }

// placeBoth has the cell place p in both reads.
func (c *recheckCluster) placeBoth(p cluster.Placement) {
	c.hint[p.SandboxID] = p
	c.authoritative[p.SandboxID] = p
}

// newRecheckHarness is a remote cell's worker with an unproven hold on
// each of ids, opened under genB for the copy inc-<id>.
func newRecheckHarness(t *testing.T, ids ...string) (*Service, *store.Store, *recordingRuntime, *recheckCluster) {
	t.Helper()
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.ClusterOrchestratorRemote = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newRecheckCluster()
	svc.AttachCluster(c)
	for _, id := range ids {
		seedReplayRow(t, st, id, "inc-"+id, time.Now().Add(-2*time.Hour))
		if opened, err := st.HoldUnprovenCopy(ctx, id, "inc-"+id, genB, time.Now()); !opened || err != nil {
			t.Fatalf("hold %s = %v, %v", id, opened, err)
		}
	}
	return svc, st, rt, c
}

func copyOf(id, node, incarnationID string) cluster.Placement {
	return cluster.Placement{SandboxID: id, OwnerNodeID: node, IncarnationID: incarnationID, State: cluster.PlacementStatePlaced, Version: 7}
}

// TestRecheckUnprovenHoldsOutcomes is issue #2242's table: a Reconcile pass
// ends an unproven hold only when a strict read shows the cell places this
// very copy on this node, live. Every other answer, and every node the
// pass does not run on, leaves the hold open for the admin, and nothing is
// ever destroyed.
func TestRecheckUnprovenHoldsOutcomes(t *testing.T) {
	const id = "sb-1"
	here := copyOf(id, "self", "inc-"+id)
	ptr := func(p cluster.Placement) *cluster.Placement { return &p }
	with := func(p cluster.Placement, f func(*cluster.Placement)) *cluster.Placement { f(&p); return &p }
	cases := []struct {
		name        string
		hint        *cluster.Placement
		hintFails   bool
		strict      *cluster.Placement
		strictErr   error
		deleted     bool
		flat        bool
		off         bool
		noGen       bool
		olderHold   bool
		unconfirmed bool
		// reason, when set, is the hold's reason instead of unproven.
		reason      string
		wantClosed  bool
		wantHint    int
		wantStrict  int
		wantFailure bool
	}{
		{name: "placed here, same lifetime", hint: ptr(here), strict: ptr(here), wantClosed: true, wantHint: 1, wantStrict: 1},
		{name: "placed elsewhere", hint: ptr(copyOf(id, "node-z", "inc-"+id)), strict: ptr(copyOf(id, "node-z", "inc-"+id)), wantHint: 1},
		{name: "placed here, another lifetime", hint: ptr(copyOf(id, "self", "inc-later")), strict: ptr(copyOf(id, "self", "inc-later")), wantHint: 1},
		{name: "a delete record for this lifetime", deleted: true, wantHint: 1},
		{name: "no placement", wantHint: 1},
		{name: "the hint read fails", hintFails: true, strict: ptr(here), wantHint: 1, wantFailure: true},
		{name: "the strict read fails", hint: ptr(here), strictErr: errors.New("no leader"), wantHint: 1, wantStrict: 1, wantFailure: true},
		{name: "the hint places it here, the strict read shows none", hint: ptr(here), wantHint: 1, wantStrict: 1},
		{name: "the strict read shows it elsewhere by now", hint: ptr(here), strict: ptr(copyOf(id, "node-z", "inc-"+id)), wantHint: 1, wantStrict: 1},
		{name: "the strict read shows a reservation of this copy", hint: ptr(here),
			strict: with(here, func(p *cluster.Placement) { p.State = cluster.PlacementStateReserved }), wantHint: 1, wantStrict: 1},
		{name: "a delete in flight", hint: with(here, func(p *cluster.Placement) { p.State = cluster.PlacementStateDeleting }),
			strict: with(here, func(p *cluster.Placement) { p.State = cluster.PlacementStateDeleting }), wantHint: 1},
		{name: "an orphaned row that names this node", hint: with(here, func(p *cluster.Placement) { p.OwnerState = cluster.PlacementOwnerStateOrphaned }),
			strict: with(here, func(p *cluster.Placement) { p.OwnerState = cluster.PlacementOwnerStateOrphaned }), wantHint: 1},
		{name: "the hint shows none, the strict read would place it here", strict: ptr(here), wantHint: 1},
		{name: "a flat cluster", flat: true, hint: ptr(here), strict: ptr(here)},
		{name: "cluster mode off", off: true, hint: ptr(here), strict: ptr(here)},
		{name: "no cell id", noGen: true, hint: ptr(here), strict: ptr(here)},
		{name: "a hold under an older cell id", olderHold: true, hint: ptr(here), strict: ptr(here)},
		{name: "a restore hold still pending", reason: store.RestoreHoldPending, hint: ptr(here), strict: ptr(here)},
		{name: "a restore hold with its reason", reason: store.RestoreHoldPlacedElsewhere, hint: ptr(here), strict: ptr(here)},
		{name: "the cell id is not confirmed", unconfirmed: true, hint: ptr(here), strict: ptr(here)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c := newRecheckHarness(t, id)
			if tc.hint != nil {
				c.hint[id] = *tc.hint
			}
			if tc.strict != nil {
				c.authoritative[id] = *tc.strict
			}
			c.hintFails, c.authErr, c.unconfirmed = tc.hintFails, tc.strictErr, tc.unconfirmed
			if tc.deleted {
				c.deleted = map[string]string{id: "inc-" + id}
			}
			svc.cfg.ClusterOrchestratorRemote = !tc.flat
			svc.cfg.EnableCluster = !tc.off
			if tc.noGen {
				c.gen = ""
			}
			wantReason := store.RestoreHoldUnproven
			if tc.reason != "" {
				wantReason = tc.reason
				if err := st.SetRestoreHoldReasons(ctx, genB, map[string]string{id: tc.reason}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.olderHold {
				c.gen = genA
			}
			svc.publishRestoreHolds(ctx)
			releasedBefore := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)
			failuresBefore := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)

			svc.recheckUnprovenHolds(ctx)

			if c.hintReads != tc.wantHint || c.strictReads != tc.wantStrict {
				t.Fatalf("reads: hint %d strict %d, want %d and %d", c.hintReads, c.strictReads, tc.wantHint, tc.wantStrict)
			}
			if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - failuresBefore; got != map[bool]int64{true: 1}[tc.wantFailure] {
				t.Fatalf("failures counted = %d, want failure %v", got, tc.wantFailure)
			}
			released := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - releasedBefore
			if !tc.wantClosed {
				requireHold(t, st, id, store.RestoreHoldOpen, wantReason)
				if !st.CellHeld(id) || released != 0 {
					t.Fatalf("an open hold: held=%v, released counted %d", st.CellHeld(id), released)
				}
			} else {
				requireHold(t, st, id, store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
				if st.CellHeld(id) || released != 1 {
					t.Fatalf("a closed hold: held=%v, released counted %d", st.CellHeld(id), released)
				}
				if got := expvarMapValue(restoreHoldsGauge, store.RestoreHoldUnproven); got != 0 {
					t.Fatalf("the unproven gauge reads %d after the close, want 0", got)
				}
				// The admin's later keep finds the hold ended and says so; a
				// later delete finds no hold of this copy and destroys nothing.
				for action, want := range map[string]string{
					cluster.RestoreHoldActionKept:   cluster.RestoreHoldClosed,
					cluster.RestoreHoldActionDelete: cluster.RestoreHoldNotHeld,
				} {
					res, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: action, SandboxID: id, IncarnationID: "inc-" + id,
						Generation: genB, CallID: "call-" + action, Actor: "Ana (tok_1)", ActorKind: "token"})
					if err != nil || res.Outcome != want {
						t.Fatalf("the admin's %s after the close = %+v, %v; want %s", action, res, err, want)
					}
				}
			}
			if _, err := st.Get(ctx, id); err != nil || len(rt.destroyIDs) != 0 {
				t.Fatalf("the recheck destroyed: row %v, runtime %v", err, rt.destroyIDs)
			}
		})
	}
}

// TestReconcileOwnershipRechecksUnprovenHolds: the Reconcile pass runs the
// recheck after the replay, and runs it when the replay fails too: one
// row's failed record lookup says nothing about the holds.
func TestReconcileOwnershipRechecksUnprovenHolds(t *testing.T) {
	ctx := context.Background()
	svc, st, rt, c := newRecheckHarness(t, "sb-1")
	c.placeBoth(copyOf("sb-1", "self", "inc-sb-1"))
	// An old unheld row with no placement: the replay looks up its delete
	// record, and the lookup fails.
	seedReplayRow(t, st, "sb-lookup", "inc-sb-lookup", time.Now().Add(-2*time.Hour))
	c.auditErr = errors.New("control plane unreachable")
	rows, err := st.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.assertClusterOwnership(ctx, rows, nil); err == nil {
		t.Fatal("the replay must fail on the failed lookup for this test to mean anything")
	}

	svc.reconcileLocalClusterOwnership(ctx, rows, nil)

	requireHold(t, st, "sb-1", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	if _, err := st.Get(ctx, "sb-lookup"); err != nil || len(rt.destroyIDs) != 0 {
		t.Fatalf("the pass destroyed: row %v, runtime %v", err, rt.destroyIDs)
	}
}

// TestClosePlacedUnprovenHoldRechecksUnderTheLock: under the lifecycle lock
// the close reads the hold again and leaves it unless it is still this
// open unproven hold under this cell id; a lock another step holds is
// skipped, with no error and no read; a failed read is reported; and a
// keep that lands between the strict read and the release ends the hold
// once, counted once.
func TestClosePlacedUnprovenHoldRechecksUnderTheLock(t *testing.T) {
	ctx := context.Background()
	svc, st, _, c := newRecheckHarness(t, "sb-1", "sb-2", "sb-3", "sb-4")
	if err := st.SetRestoreHoldReasons(ctx, genB, map[string]string{"sb-4": store.RestoreHoldPending}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"sb-1", "sb-2", "sb-3", "sb-4"} {
		c.placeBoth(copyOf(id, "self", "inc-"+id))
	}
	hold := func(id, incarnationID string) store.RestoreHold {
		return store.RestoreHold{SandboxID: id, IncarnationID: incarnationID}
	}
	for _, tc := range []struct {
		name string
		gen  string
		h    store.RestoreHold
	}{
		{"another lifetime's hold", genB, hold("sb-1", "inc-other")},
		{"a hold under another cell id", genA, hold("sb-1", "inc-sb-1")},
		{"no hold", genB, hold("sb-none", "inc-sb-none")},
		{"a restore hold, not an unproven one", genB, hold("sb-4", "inc-sb-4")},
	} {
		if done, err := svc.closePlacedUnprovenHold(ctx, tc.gen, tc.h); done || err != nil {
			t.Fatalf("%s: done=%v err=%v", tc.name, done, err)
		}
	}
	if c.strictReads != 0 {
		t.Fatalf("a hold that changed was read strictly %d times", c.strictReads)
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)

	release := holdLifecycleLock(t, svc, "sb-1")
	skips, busyReads := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck), c.strictReads
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-1", "inc-sb-1")); done || err != nil || c.strictReads != busyReads {
		t.Fatalf("a busy lock: done=%v err=%v, strict reads %d -> %d", done, err, busyReads, c.strictReads)
	}
	release()
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck) - skips; got != 1 {
		t.Fatalf("a busy lock counted %d skips, want 1", got)
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)

	// The admin's keep lands after the strict read: the release finds the
	// hold ended, and the close counts nothing.
	before := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)
	c.onStrict = func() {
		if _, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-1": store.RestoreHoldReleasedAdminKeep}); err != nil {
			t.Error(err)
		}
	}
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-1", "inc-sb-1")); done || err != nil {
		t.Fatalf("a keep won the race: done=%v err=%v", done, err)
	}
	c.onStrict = nil
	requireHold(t, st, "sb-1", store.RestoreHoldReleased, store.RestoreHoldReleasedAdminKeep)
	if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - before; got != 0 {
		t.Fatalf("a close that ended nothing counted %d", got)
	}

	// A close, then the same close again: the second finds the hold ended
	// and reads nothing.
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-2", "inc-sb-2")); !done || err != nil {
		t.Fatalf("close: done=%v err=%v", done, err)
	}
	reads := c.strictReads
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-2", "inc-sb-2")); done || err != nil || c.strictReads != reads {
		t.Fatalf("a second close: done=%v err=%v, strict reads %d -> %d", done, err, reads, c.strictReads)
	}
	requireHold(t, st, "sb-2", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)

	// A closed store: the hold read fails, and is reported.
	_ = st.Close()
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-3", "inc-sb-3")); done || err == nil {
		t.Fatalf("a closed store: done=%v err=%v", done, err)
	}
}

// TestRecheckUnprovenHoldsSkipsABusyLock: while a step holds one
// sandbox's lifecycle lock (a user's delete, the admin's delete), the
// recheck does not wait for it (#2270). It leaves that hold open, reads
// nothing for it, counts a skip, and goes on to close the next hold. The
// next pass, with the lock free, closes the first.
func TestRecheckUnprovenHoldsSkipsABusyLock(t *testing.T) {
	ctx := context.Background()
	svc, st, _, c := newRecheckHarness(t, "sb-1", "sb-2")
	c.placeBoth(copyOf("sb-1", "self", "inc-sb-1"))
	c.placeBoth(copyOf("sb-2", "self", "inc-sb-2"))

	release := holdLifecycleLock(t, svc, "sb-1")
	skips := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck)
	returnsWhileLocked(t, release, func() error {
		svc.recheckUnprovenHolds(ctx)
		return nil
	})
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)
	requireHold(t, st, "sb-2", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	if c.strictReads != 1 {
		t.Fatalf("%d strict reads, want 1: none for the hold whose lock is busy", c.strictReads)
	}
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck) - skips; got != 1 {
		t.Fatalf("the skip counted %d, want 1", got)
	}
	release()

	svc.recheckUnprovenHolds(ctx)
	requireHold(t, st, "sb-1", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck) - skips; got != 1 {
		t.Fatalf("the next pass counted a skip: %d in all", got)
	}
}

// TestRecheckUnprovenHoldsBatches: the hint is read a batch at a time; a
// failed hint read or a failed strict read ends the pass, since the rest
// would meet the same answer; and a pass whose context ends stops before
// the next batch.
func TestRecheckUnprovenHoldsBatches(t *testing.T) {
	saved := unprovenRecheckBatch
	unprovenRecheckBatch = 2
	t.Cleanup(func() { unprovenRecheckBatch = saved })
	ids := []string{"sb-a", "sb-b", "sb-c"}
	cases := []struct {
		name       string
		set        func(c *recheckCluster, cancel context.CancelFunc)
		wantHint   int
		wantStrict int
		wantClosed int
	}{
		{name: "every batch is read", wantHint: 2, wantStrict: 3, wantClosed: 3},
		{name: "a failed hint read ends the pass", set: func(c *recheckCluster, _ context.CancelFunc) { c.hintFails = true }, wantHint: 1},
		{name: "a failed strict read ends the pass", set: func(c *recheckCluster, _ context.CancelFunc) { c.authErr = errors.New("no leader") },
			wantHint: 1, wantStrict: 1},
		{name: "an ended context stops before the next batch", set: func(c *recheckCluster, cancel context.CancelFunc) {
			// The first batch's hint shows nothing here, so the pass goes
			// on to the next batch, after its context ended.
			c.hint = map[string]cluster.Placement{}
			c.onHint = cancel
		}, wantHint: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			svc, st, _, c := newRecheckHarness(t, ids...)
			for _, id := range ids {
				c.placeBoth(copyOf(id, "self", "inc-"+id))
			}
			if tc.set != nil {
				tc.set(c, cancel)
			}
			svc.recheckUnprovenHolds(ctx)
			if c.hintReads != tc.wantHint || c.strictReads != tc.wantStrict {
				t.Fatalf("reads: hint %d strict %d, want %d and %d", c.hintReads, c.strictReads, tc.wantHint, tc.wantStrict)
			}
			closed := 0
			for _, id := range ids {
				if !st.CellHeld(id) {
					closed++
				}
			}
			if closed != tc.wantClosed {
				t.Fatalf("closed %d holds, want %d", closed, tc.wantClosed)
			}
		})
	}
}

// TestRecheckUnprovenHoldsStoreFailure: a failed read of the holds is
// counted and reported, and reads nothing of the cell.
func TestRecheckUnprovenHoldsStoreFailure(t *testing.T) {
	svc, st, _, c := newRecheckHarness(t, "sb-1")
	c.placeBoth(copyOf("sb-1", "self", "inc-sb-1"))
	before := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)
	_ = st.Close()
	svc.recheckUnprovenHolds(context.Background())
	if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - before; got != 1 || c.hintReads != 0 {
		t.Fatalf("failures counted %d, hint reads %d", got, c.hintReads)
	}
}

// TestRecheckUnprovenHoldsNeedsACellClient: a client that keeps no cell
// id, and the single-node Noop, whose id is empty, read nothing and end
// nothing.
func TestRecheckUnprovenHoldsNeedsACellClient(t *testing.T) {
	for name, c := range map[string]cluster.Client{
		"no cell id at all": struct{ cluster.Client }{cluster.NewNoop("self", "http://self", "")},
		"Noop":              cluster.NewNoop("self", "http://self", ""),
	} {
		t.Run(name, func(t *testing.T) {
			svc, st, _, _ := newRecheckHarness(t, "sb-1")
			svc.AttachCluster(c)
			svc.recheckUnprovenHolds(context.Background())
			requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)
		})
	}
}

func TestIgnoreNotFound(t *testing.T) {
	other := errors.New("disk full")
	for _, tc := range []struct{ in, want error }{
		{nil, nil},
		{store.ErrNotFound, nil},
		{fmt.Errorf("read row: %w", store.ErrNotFound), nil},
		{other, other},
	} {
		if got := ignoreNotFound(tc.in); got != tc.want {
			t.Fatalf("ignoreNotFound(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

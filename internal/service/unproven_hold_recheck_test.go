package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// recheckCluster is a remote cell's client for the unproven hold recheck.
// PlacementsByIDs is the ordinary read (the hint); the strict read is
// AuthoritativePlacementsByIDs (cluster.StrictPlacementsByIDs falls back
// to it for a client with no strict read of its own), which answers from
// authoritative, or fails with authErr. strictIDs keeps the ids of each
// strict read, in order.
type recheckCluster struct {
	*deletedLifecycleCluster
	hint        map[string]cluster.Placement
	hintFails   bool
	hintReads   int
	strictReads int
	strictIDs   [][]string
	unconfirmed bool
	auditErr    error
	auditReads  int
	// auditOtherLifetime answers every record read with a record that
	// names another lifetime, as a server that ignored the incarnation
	// would.
	auditOtherLifetime bool
	onHint             func()
	onStrict           func()
	// onSelf runs on each SelfNodeID call. The close asks for the node id
	// after it reads the hold and the row again and before it releases, so
	// a test can land a step there.
	onSelf func()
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
	c.strictIDs = append(c.strictIDs, slices.Clone(ids))
	if c.onStrict != nil {
		c.onStrict()
	}
	return c.deletedLifecycleCluster.AuthoritativePlacementsByIDs(ctx, ids)
}

func (c *recheckCluster) AuditACLForSandbox(ctx context.Context, id, incarnationID string) (cluster.AuditACL, bool, error) {
	c.auditReads++
	if c.auditErr != nil {
		return cluster.AuditACL{}, false, c.auditErr
	}
	if c.auditOtherLifetime {
		return cluster.AuditACL{SandboxID: id, IncarnationID: "inc-other"}, true, nil
	}
	return c.deletedLifecycleCluster.AuditACLForSandbox(ctx, id, incarnationID)
}

func (c *recheckCluster) CellGenerationUnconfirmed() bool { return c.unconfirmed }

func (c *recheckCluster) SelfNodeID() string {
	if c.onSelf != nil {
		c.onSelf()
	}
	return c.deletedLifecycleCluster.SelfNodeID()
}

// placeBoth has the cell place p in both reads.
func (c *recheckCluster) placeBoth(p cluster.Placement) {
	c.hint[p.SandboxID] = p
	c.authoritative[p.SandboxID] = p
}

// newRecheckHarness is a remote cell's worker with an unproven hold on
// each of ids, opened under genB for the copy inc-<id>.
func newRecheckHarness(t *testing.T, ids ...string) (*Service, *store.Store, *recordingRuntime, *recheckCluster) {
	t.Helper()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.ClusterOrchestratorRemote = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newRecheckCluster()
	svc.AttachCluster(c)
	holdUnprovenRows(t, st, ids...)
	return svc, st, rt, c
}

// holdUnprovenRows seeds a row for each id, older than the grace, and
// holds it as unproven under genB. A restore hold (holdAfterReset) goes
// first: a reset writes every open hold as pending.
func holdUnprovenRows(t *testing.T, st *store.Store, ids ...string) {
	t.Helper()
	for _, id := range ids {
		seedReplayRow(t, st, id, "inc-"+id, time.Now().Add(-2*time.Hour))
		if opened, err := st.HoldUnprovenCopy(context.Background(), id, "inc-"+id, genB, time.Now()); !opened || err != nil {
			t.Fatalf("hold %s = %v, %v", id, opened, err)
		}
	}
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
		// The hold stays open; the copy is stopped after one strict read
		// (#2272, TestStopDeletedUnprovenCopiesOutcomes).
		{name: "a delete record for this lifetime", deleted: true, wantHint: 1, wantStrict: 1},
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
			// A restore hold is opened by a reset, and the release pass
			// writes its reason only while it is pending (#2324).
			held := []string{id}
			if tc.reason != "" {
				held = nil
			}
			svc, st, rt, c := newRecheckHarness(t, held...)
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
				holdAfterReset(t, st, map[string]string{id: "inc-" + id})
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

// TestClosePlacedUnprovenHoldRechecksUnderTheLock: the close gets the
// strict read's answer from the pass and reads nothing of the cell itself.
// Under the lifecycle lock it reads the hold again and leaves it unless it
// is still this open unproven hold under this cell id; it leaves it unless
// the strict answer places this very copy here, live; a lock another step
// holds is skipped, with no error; a failed read is reported; and a keep
// that lands between the re-read and the release ends the hold once,
// counted once.
func TestClosePlacedUnprovenHoldRechecksUnderTheLock(t *testing.T) {
	ctx := context.Background()
	svc, st, _, c := newRecheckHarness(t)
	// sb-4 is a restore hold, still pending, as a reset leaves it.
	holdAfterReset(t, st, map[string]string{"sb-4": "inc-sb-4"})
	holdUnprovenRows(t, st, "sb-1", "sb-2", "sb-3")
	hold := func(id, incarnationID string) store.RestoreHold {
		return store.RestoreHold{SandboxID: id, IncarnationID: incarnationID}
	}
	here := copyOf("sb-1", "self", "inc-sb-1")
	with := func(f func(*cluster.Placement)) cluster.Placement { p := here; f(&p); return p }
	for _, tc := range []struct {
		name   string
		gen    string
		h      store.RestoreHold
		strict cluster.Placement
	}{
		{"another lifetime's hold", genB, hold("sb-1", "inc-other"), copyOf("sb-1", "self", "inc-other")},
		{"a hold under another cell id", genA, hold("sb-1", "inc-sb-1"), here},
		{"no hold", genB, hold("sb-none", "inc-sb-none"), copyOf("sb-none", "self", "inc-sb-none")},
		{"a restore hold, not an unproven one", genB, hold("sb-4", "inc-sb-4"), copyOf("sb-4", "self", "inc-sb-4")},
		{"no strict answer", genB, hold("sb-1", "inc-sb-1"), cluster.Placement{}},
		{"the strict answer places it elsewhere", genB, hold("sb-1", "inc-sb-1"), copyOf("sb-1", "node-z", "inc-sb-1")},
		{"the strict answer places another lifetime here", genB, hold("sb-1", "inc-sb-1"), copyOf("sb-1", "self", "inc-later")},
		{"the strict answer is a reservation", genB, hold("sb-1", "inc-sb-1"), with(func(p *cluster.Placement) { p.State = cluster.PlacementStateReserved })},
		{"the strict answer is a delete in flight", genB, hold("sb-1", "inc-sb-1"), with(func(p *cluster.Placement) { p.State = cluster.PlacementStateDeleting })},
		{"the strict answer is orphaned", genB, hold("sb-1", "inc-sb-1"), with(func(p *cluster.Placement) { p.OwnerState = cluster.PlacementOwnerStateOrphaned })},
	} {
		if done, err := svc.closePlacedUnprovenHold(ctx, tc.gen, tc.h, tc.strict); done || err != nil {
			t.Fatalf("%s: done=%v err=%v", tc.name, done, err)
		}
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)
	requireHold(t, st, "sb-4", store.RestoreHoldOpen, store.RestoreHoldPending)

	release := holdLifecycleLock(t, svc, "sb-1")
	skips := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck)
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-1", "inc-sb-1"), here); done || err != nil {
		t.Fatalf("a busy lock: done=%v err=%v", done, err)
	}
	release()
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenRecheck) - skips; got != 1 {
		t.Fatalf("a busy lock counted %d skips, want 1", got)
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)

	// The admin's keep lands after the re-read under the lock (it takes no
	// lifecycle lock): the release finds the hold ended, and the close
	// counts nothing.
	before := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)
	c.onSelf = func() {
		if _, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-1": store.RestoreHoldReleasedAdminKeep}); err != nil {
			t.Error(err)
		}
	}
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-1", "inc-sb-1"), here); done || err != nil {
		t.Fatalf("a keep won the race: done=%v err=%v", done, err)
	}
	c.onSelf = nil
	requireHold(t, st, "sb-1", store.RestoreHoldReleased, store.RestoreHoldReleasedAdminKeep)
	if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - before; got != 0 {
		t.Fatalf("a close that ended nothing counted %d", got)
	}

	// A close, then the same close again: the second finds the hold ended.
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-2", "inc-sb-2"), copyOf("sb-2", "self", "inc-sb-2")); !done || err != nil {
		t.Fatalf("close: done=%v err=%v", done, err)
	}
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-2", "inc-sb-2"), copyOf("sb-2", "self", "inc-sb-2")); done || err != nil {
		t.Fatalf("a second close: done=%v err=%v", done, err)
	}
	requireHold(t, st, "sb-2", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
	if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - before; got != 1 {
		t.Fatalf("one close counted %d", got)
	}
	// The close reads nothing of the cell: the pass's strict read is the
	// only one (#2271).
	if c.strictReads != 0 || c.hintReads != 0 {
		t.Fatalf("the close read the cell: strict %d, hint %d", c.strictReads, c.hintReads)
	}

	// A closed store: the hold read fails, and is reported.
	_ = st.Close()
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold("sb-3", "inc-sb-3"), copyOf("sb-3", "self", "inc-sb-3")); done || err == nil {
		t.Fatalf("a closed store: done=%v err=%v", done, err)
	}
}

// TestClosePlacedUnprovenHoldLeavesAHoldGivenAnotherReason is #2296's
// backstop: the close's release matches the reason. sandboxd never changes
// an open hold's reason under the same cell id (#2345), so the test does
// it by calling the store's ConfirmCellGenerationReset again under that
// id, which writes every open hold as pending. A write that lands after
// the close's re-read under the lock and before its release leaves the
// hold open, held, with the new reason, and counts no
// placed_same_incarnation release. The next close leaves it too: it is no
// longer an unproven hold.
func TestClosePlacedUnprovenHoldLeavesAHoldGivenAnotherReason(t *testing.T) {
	ctx := context.Background()
	svc, st, rt, c := newRecheckHarness(t, "sb-1")
	hold := store.RestoreHold{SandboxID: "sb-1", IncarnationID: "inc-sb-1"}
	here := copyOf("sb-1", "self", "inc-sb-1")
	before := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)
	c.onSelf = func() {
		if _, err := st.ConfirmCellGenerationReset(ctx, genB, "none", time.Now(), store.CellGenerationReset{Hold: true}); err != nil {
			t.Error(err)
		}
	}
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold, here); done || err != nil {
		t.Fatalf("a reason written after the re-read: done=%v err=%v", done, err)
	}
	c.onSelf = nil
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldPending)
	if !st.CellHeld("sb-1") {
		t.Fatal("the hold is open, but the guard lets the row go")
	}
	if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - before; got != 0 {
		t.Fatalf("a close that ended nothing counted %d", got)
	}
	if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold, here); done || err != nil {
		t.Fatalf("the next close: done=%v err=%v", done, err)
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldPending)
	if _, err := st.Get(ctx, "sb-1"); err != nil || len(rt.destroyIDs) != 0 {
		t.Fatalf("the close destroyed: row %v, runtime %v", err, rt.destroyIDs)
	}
}

// TestClosePlacedUnprovenHoldEndsThoughTheReleasePassWrites is #2324: the
// release pass writes reasons with no lifecycle lock, for holds it read as
// pending. Its write that lands after the close's re-read and before its
// release finds no pending hold, so the unproven hold keeps its reason
// and the close ends it, counted once. Before #2324 the write landed, and
// the hold then waited for the admin or the next reset.
func TestClosePlacedUnprovenHoldEndsThoughTheReleasePassWrites(t *testing.T) {
	for _, reason := range []string{store.RestoreHoldUnplaced, store.RestoreHoldPlacedElsewhere} {
		t.Run(reason, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c := newRecheckHarness(t, "sb-1")
			hold := store.RestoreHold{SandboxID: "sb-1", IncarnationID: "inc-sb-1"}
			here := copyOf("sb-1", "self", "inc-sb-1")
			before := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)
			c.onSelf = func() {
				if err := st.SetRestoreHoldReasons(ctx, genB, map[string]string{"sb-1": reason}); err != nil {
					t.Error(err)
				}
			}
			if done, err := svc.closePlacedUnprovenHold(ctx, genB, hold, here); !done || err != nil {
				t.Fatalf("a reason write after the re-read: done=%v err=%v", done, err)
			}
			c.onSelf = nil
			requireHold(t, st, "sb-1", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
			if st.CellHeld("sb-1") {
				t.Fatal("the hold ended, but the guard still holds the row")
			}
			if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - before; got != 1 {
				t.Fatalf("the close counted %d, want 1", got)
			}
			if _, err := st.Get(ctx, "sb-1"); err != nil || len(rt.destroyIDs) != 0 {
				t.Fatalf("the close destroyed: row %v, runtime %v", err, rt.destroyIDs)
			}
		})
	}
}

// TestRecheckUnprovenHoldsRereadsAfterTheStrictRead is why the strict read
// may run before the lock (#2271): a step that lands after the batch's
// strict read and before the close takes the lock leaves the hold as that
// step made it. The re-read under the lock sees the change. The release
// alone would not see every one: it matches the sandbox id, the cell id
// and the reason (#2296), but not the lifetime, so a new lifetime of the
// id, held again as unproven, would pass it.
// The other hold in the batch still closes, unless the step changed it too
// (a reset's confirm writes every open hold), and nothing is destroyed.
func TestRecheckUnprovenHoldsRereadsAfterTheStrictRead(t *testing.T) {
	cases := []struct {
		name  string
		step  func(ctx context.Context, st *store.Store) error
		check func(t *testing.T, ctx context.Context, st *store.Store)
		// both: the step changes sb-2's hold too, so it does not close.
		both bool
	}{
		{
			// The store's confirm called again under the same cell id, a
			// test-only path (#2345): it writes every open hold.
			name: "a reset's confirm writes it as pending",
			step: func(ctx context.Context, st *store.Store) error {
				_, err := st.ConfirmCellGenerationReset(ctx, genB, "none", time.Now(), store.CellGenerationReset{Hold: true})
				return err
			},
			check: func(t *testing.T, _ context.Context, st *store.Store) {
				requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldPending)
				requireHold(t, st, "sb-2", store.RestoreHoldOpen, store.RestoreHoldPending)
			},
			both: true,
		},
		{
			name: "the admin's keep",
			step: func(ctx context.Context, st *store.Store) error {
				_, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-1": store.RestoreHoldReleasedAdminKeep})
				return err
			},
			check: func(t *testing.T, _ context.Context, st *store.Store) {
				requireHold(t, st, "sb-1", store.RestoreHoldReleased, store.RestoreHoldReleasedAdminKeep)
			},
		},
		{
			name: "a user's delete",
			step: func(ctx context.Context, st *store.Store) error {
				return st.Delete(withCellLocalDecision(ctx, cellReasonUserDelete), "sb-1")
			},
			check: func(t *testing.T, ctx context.Context, st *store.Store) {
				if _, err := st.Get(ctx, "sb-1"); !errors.Is(err, store.ErrNotFound) || st.CellHeld("sb-1") {
					t.Fatalf("after the delete: row %v, held %v", err, st.CellHeld("sb-1"))
				}
			},
		},
		{
			name: "a new lifetime of the id, held in its turn",
			step: func(ctx context.Context, st *store.Store) error {
				if err := st.Delete(withCellLocalDecision(ctx, cellReasonUserDelete), "sb-1"); err != nil {
					return err
				}
				if err := st.Create(ctx, &models.Sandbox{ID: "sb-1", Image: "alpine", Status: models.SandboxStatusStarted,
					Runtime: models.RuntimeDocker, ContainerID: "ctr-sb-1b", AuditIncarnationID: "inc-new"}); err != nil {
					return err
				}
				_, err := st.HoldUnprovenCopy(ctx, "sb-1", "inc-new", genB, time.Now())
				return err
			},
			check: func(t *testing.T, ctx context.Context, st *store.Store) {
				requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)
				if h, _, err := st.RestoreHoldFor(ctx, "sb-1"); err != nil || h.IncarnationID != "inc-new" {
					t.Fatalf("the open hold = %+v, %v; want the new lifetime's", h, err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c := newRecheckHarness(t, "sb-1", "sb-2")
			c.placeBoth(copyOf("sb-1", "self", "inc-sb-1"))
			c.placeBoth(copyOf("sb-2", "self", "inc-sb-2"))
			c.onStrict = func() {
				if err := tc.step(ctx, st); err != nil {
					t.Error(err)
				}
			}
			before := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)

			svc.recheckUnprovenHolds(ctx)

			if c.strictReads != 1 {
				t.Fatalf("%d strict reads, want 1", c.strictReads)
			}
			tc.check(t, ctx, st)
			want := int64(1)
			if tc.both {
				want = 0
			} else {
				requireHold(t, st, "sb-2", store.RestoreHoldReleased, store.RestoreHoldReleasedPlaced)
			}
			if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - before; got != want {
				t.Fatalf("released counted %d, want %d (sb-2 only, unless the step changed it too)", got, want)
			}
			if len(rt.destroyIDs) != 0 {
				t.Fatalf("the recheck destroyed %v", rt.destroyIDs)
			}
		})
	}
}

// TestRecheckUnprovenHoldsSkipsABusyLock: while a step holds one
// sandbox's lifecycle lock (a user's delete, the admin's delete), the
// recheck does not wait for it (#2270). The batch's one strict read asks
// for both ids (#2271); then the pass leaves the busy hold open, counts a
// skip, and goes on to close the next hold. The next pass, with the lock
// free, closes the first.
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
	if c.strictReads != 1 || len(c.strictIDs[0]) != 2 {
		t.Fatalf("strict reads %v, want one for both ids", c.strictIDs)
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

// TestRecheckUnprovenHoldsBatches: the hint is read a batch at a time,
// and so is the strict read (#2271): one per batch, for the ids the hint
// places here, and none for a batch with no such id. A failed hint read or
// a failed strict read ends the pass and closes nothing, since the rest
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
		wantStrict [][]string
		wantClosed int
	}{
		{name: "every batch is read", wantHint: 2, wantStrict: [][]string{{"sb-a", "sb-b"}, {"sb-c"}}, wantClosed: 3},
		{name: "the strict read asks only for the ids the hint places here", set: func(c *recheckCluster, _ context.CancelFunc) {
			delete(c.hint, "sb-a")
		}, wantHint: 2, wantStrict: [][]string{{"sb-b"}, {"sb-c"}}, wantClosed: 2},
		{name: "a batch the hint places nowhere here has no strict read", set: func(c *recheckCluster, _ context.CancelFunc) {
			c.hint["sb-a"] = copyOf("sb-a", "node-z", "inc-sb-a")
			delete(c.hint, "sb-b")
		}, wantHint: 2, wantStrict: [][]string{{"sb-c"}}, wantClosed: 1},
		{name: "only the strict read closes", set: func(c *recheckCluster, _ context.CancelFunc) {
			delete(c.authoritative, "sb-a")
			c.authoritative["sb-b"] = copyOf("sb-b", "node-z", "inc-sb-b")
		}, wantHint: 2, wantStrict: [][]string{{"sb-a", "sb-b"}, {"sb-c"}}, wantClosed: 1},
		{name: "a failed hint read ends the pass", set: func(c *recheckCluster, _ context.CancelFunc) { c.hintFails = true }, wantHint: 1},
		{name: "a failed strict read ends the pass and closes nothing", set: func(c *recheckCluster, _ context.CancelFunc) {
			c.authErr = errors.New("no leader")
		}, wantHint: 1, wantStrict: [][]string{{"sb-a", "sb-b"}}},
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
			failures := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)
			svc.recheckUnprovenHolds(ctx)
			if c.hintReads != tc.wantHint || !slices.EqualFunc(c.strictIDs, tc.wantStrict, slices.Equal) {
				t.Fatalf("reads: hint %d strict %v, want %d and %v", c.hintReads, c.strictIDs, tc.wantHint, tc.wantStrict)
			}
			if c.authErr != nil {
				if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - failures; got != 1 {
					t.Fatalf("a failed strict read counted %d failures, want 1", got)
				}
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

// TestRecheckUnprovenHoldsStoreFailsAfterTheStrictRead: the store fails
// after the batch's strict read, so the close cannot read the hold again
// under the lock. The pass counts one failure and ends: it does not go on
// to the next hold, which would meet the same store, and it closes nothing.
func TestRecheckUnprovenHoldsStoreFailsAfterTheStrictRead(t *testing.T) {
	svc, st, _, c := newRecheckHarness(t, "sb-1", "sb-2")
	c.placeBoth(copyOf("sb-1", "self", "inc-sb-1"))
	c.placeBoth(copyOf("sb-2", "self", "inc-sb-2"))
	// The close asks for the node id only after it read the hold and the
	// row again; count that from the strict read on.
	var pastReread int
	c.onStrict = func() {
		_ = st.Close()
		c.onSelf = func() { pastReread++ }
	}
	before := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)
	released := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced)

	svc.recheckUnprovenHolds(context.Background())

	if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - before; got != 1 || c.strictReads != 1 {
		t.Fatalf("failures counted %d, strict reads %d; want 1 and 1", got, c.strictReads)
	}
	if got := expvarMapValue(restoreHoldsReleased, store.RestoreHoldReleasedPlaced) - released; got != 0 || pastReread != 0 {
		t.Fatalf("a failed store: released %d, closes that got past the re-read %d", got, pastReread)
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

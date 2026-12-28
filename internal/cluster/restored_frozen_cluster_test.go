package cluster

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// freezeCellRows applies a restore whose cut is the last entry so far, so
// every row written before this call is frozen (restored_frozen.go). It
// returns the new cell id.
func freezeCellRows(t *testing.T, c *Cluster) string {
	t.Helper()
	cur, ok := c.fsm.cellGenerationCurrent()
	if !ok {
		applyRaftCommand(t, c, genChangeCmd(genBoot(genID('a'))))
		cur, _ = c.fsm.cellGenerationCurrent()
	}
	next := genID('f')
	if cur.ID == next {
		next = genID('e')
	}
	applyRaftCommand(t, c, genChangeCmd(genRestore(next, cur.ID, c.raft.raft.LastIndex())))
	if got, _ := c.fsm.cellGenerationCurrent(); got.ID != next {
		t.Fatalf("the restore did not apply: current %+v", got)
	}
	return next
}

func placeOn(t *testing.T, c *Cluster, id, owner string, spec *models.CreateSandboxRequest) {
	t.Helper()
	applyRaftCommand(t, c, command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, OwnerAPIURL: "http://" + owner, IncarnationID: "inc-" + id, Spec: spec})
}

func frozenSkips(reason string) int64 {
	if v, ok := clusterRestoredFrozenSkips.Get(reason).(interface{ Value() int64 }); ok {
		return v.Value()
	}
	return 0
}

// TestEvictDeadOwnerLeavesAFrozenRecreateRow (section 11.7, frozen rows on
// the leader): a restored recreate-policy row on a node that is dead after
// the restore is not recreated anywhere and not orphaned, and is counted
// owner_gone; a restored row without the policy is orphaned (410), as when
// its worker dies; a row written after the restore fails over as normal.
func TestEvictDeadOwnerLeavesAFrozenRecreateRow(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "fz-leader")
	defer cleanup()
	placeOn(t, c, "sb-ha", "dead-node", recreateSpec())
	placeOn(t, c, "sb-plain", "dead-node", nil)
	freezeCellRows(t, c)
	placeOn(t, c, "sb-new", "dead-node", recreateSpec())
	before := frozenSkips(frozenReasonOwnerGone)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reassigned, orphaned, err := c.evictOwnerPlacements(ctx, "dead-node")
	if err != nil || reassigned != 1 || orphaned != 1 {
		t.Fatalf("evict = %d reassigned, %d orphaned, %v; want 1, 1", reassigned, orphaned, err)
	}
	if p, _ := c.fsm.get("sb-ha"); p.OwnerNodeID != "dead-node" || p.IsOrphaned() {
		t.Fatalf("the frozen recreate row moved: %+v", p)
	}
	if p, _ := c.fsm.get("sb-plain"); !p.IsOrphaned() {
		t.Fatalf("the frozen row without the policy was not orphaned: %+v", p)
	}
	if p, _ := c.fsm.get("sb-new"); p.OwnerNodeID != c.nodeID {
		t.Fatalf("the row from after the restore did not fail over: %+v", p)
	}
	if frozenSkips(frozenReasonOwnerGone) <= before {
		t.Fatal("the skip was not counted owner_gone")
	}

	// The owner's confirm ends the freeze, and failover works again.
	cur, _ := c.fsm.cellGenerationCurrent()
	p, _ := c.fsm.get("sb-ha")
	applyRaftCommand(t, c, restoredConfirmCmd("dead-node", cur.ID, RestoredPlacementRow{SandboxID: "sb-ha", IncarnationID: p.IncarnationID, Version: p.Version}))
	if _, _, err := c.evictOwnerPlacements(ctx, "dead-node"); err != nil {
		t.Fatal(err)
	}
	if p, _ := c.fsm.get("sb-ha"); p.OwnerNodeID != c.nodeID {
		t.Fatalf("the confirmed row did not fail over: %+v", p)
	}
}

// TestDeadOwnerLoopFinishesAFrozenOnlyNode (review of #2160, P2-1): the
// eviction leaves a dead node's frozen recreate-policy rows on it, and
// clears its mark. The loop must not mark it again for those rows: each
// round would be one more orphan write that changes nothing, and the brake
// would count the node dead for as long as an admin takes to decide them.
// A node that never owned more than frozen rows is never marked; one with
// a row to move is evicted once, and the brake forgets it after its window.
// A deleted (denied) node is marked by its own loop, which follows the same
// rule (#2213, N3).
func TestDeadOwnerLoopFinishesAFrozenOnlyNode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	const window = time.Second
	for _, tc := range []struct {
		name      string
		withNew   bool // a row placed after the restore, which fails over
		denied    bool // the node was deleted: a deny record names it
		evictions int
	}{
		{name: "frozen-only", withNew: false, evictions: 0},
		{name: "frozen-and-new", withNew: true, evictions: 1},
		{name: "denied-frozen-only", withNew: false, denied: true, evictions: 0},
		{name: "denied-frozen-and-new", withNew: true, denied: true, evictions: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cleanup := newEvictFenceClusterCfg(t, "fz-loop-"+tc.name, func(cfg *config.Config) {
				cfg.ClusterDeadOwnerGrace = 200 * time.Millisecond
				cfg.ClusterBrake = true
				cfg.ClusterBrakeShare = 0.99
				cfg.ClusterBrakeWindow = window
			})
			defer cleanup()
			self, _ := c.gossip.lookupMember(c.nodeID)
			members := []Member{self}
			for _, id := range []string{"wkr-1", "wkr-2", "wkr-3", "wkr-4"} {
				members = append(members, Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, APIURL: "http://" + id})
			}
			seedGossipView(t, c, members)
			placeOn(t, c, "sb-old", "gone-node", recreateSpec())
			freezeCellRows(t, c)
			if tc.withNew {
				placeOn(t, c, "sb-new", "gone-node", recreateSpec())
			}
			if tc.denied {
				denyNodeForTest(t, c, "gone-node")
			}
			var mu sync.Mutex
			orphans := 0
			c.evictDeadOwnerStepHook = func(step evictDeadOwnerStep, _ string) {
				if step == evictStepOrphan {
					mu.Lock()
					orphans++
					mu.Unlock()
				}
			}
			count := func() int {
				mu.Lock()
				defer mu.Unlock()
				return orphans
			}
			ctx := context.Background()
			// Many graces, and past the brake window after the eviction.
			deadline := time.Now().Add(10 * time.Second)
			var evictedAt time.Time
			for start := time.Now(); time.Now().Before(deadline); {
				c.reconcileDeadOwners(ctx)
				if evictedAt.IsZero() && count() > 0 {
					evictedAt = time.Now()
				}
				done := time.Since(start) > 2*time.Second && (tc.evictions == 0 || (!evictedAt.IsZero() && time.Since(evictedAt) > window+500*time.Millisecond))
				if done {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if got := count(); got != tc.evictions {
				t.Fatalf("orphan writes = %d, want %d", got, tc.evictions)
			}
			if _, marked := c.deadOwners.snapshot()["gone-node"]; marked {
				t.Fatal("the node is marked dead again for its frozen rows")
			}
			if p, _ := c.fsm.get("sb-old"); p.OwnerNodeID != "gone-node" || p.IsOrphaned() {
				t.Fatalf("the frozen row moved: %+v", p)
			}
			if tc.withNew {
				if p, _ := c.fsm.get("sb-new"); p.OwnerNodeID == "gone-node" {
					t.Fatalf("the row from after the restore stayed on the dead node: %+v", p)
				}
			}
			c.brake.mu.Lock()
			last := c.brake.last
			c.brake.mu.Unlock()
			if last.Dead != 0 || last.RecentDead != 0 || last.Unheard != 0 {
				t.Fatalf("the brake still counts the node: %+v", last)
			}
		})
	}
}

// TestDeadOwnerLoopWaitsForAPendingMarker (review of #2160, round 2):
// while a restore's marker is pending its cut is not written, so an
// eviction would orphan the restored rows past the cut, where they never
// freeze. A dead owner past its grace is not evicted then, and keeps its
// mark; once the marker lands, the next tick evicts it.
func TestDeadOwnerLoopWaitsForAPendingMarker(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceClusterCfg(t, "fz-marker", func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = 200 * time.Millisecond
	})
	defer cleanup()
	self, _ := c.gossip.lookupMember(c.nodeID)
	seedGossipView(t, c, []Member{self})
	placeOn(t, c, "sb-1", "gone-node", nil)
	var mu sync.Mutex
	orphans := 0
	c.evictDeadOwnerStepHook = func(step evictDeadOwnerStep, _ string) {
		if step == evictStepOrphan {
			mu.Lock()
			orphans++
			mu.Unlock()
		}
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return orphans
	}
	ctx := context.Background()
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('m'), CutIndex: c.raft.raft.LastIndex(), Reason: CellGenerationRestore})
	waits := deadOwnerMarkerWaits.Value()
	// Five graces with the marker pending.
	for start := time.Now(); time.Since(start) < time.Second; time.Sleep(50 * time.Millisecond) {
		c.reconcileDeadOwners(ctx)
	}
	if got := count(); got != 0 {
		t.Fatalf("orphan writes with a marker pending = %d", got)
	}
	if p, _ := c.fsm.get("sb-1"); p.OwnerNodeID != "gone-node" || p.IsOrphaned() {
		t.Fatalf("the row moved with a marker pending: %+v", p)
	}
	if _, marked := c.deadOwners.snapshot()["gone-node"]; !marked || deadOwnerMarkerWaits.Value() <= waits {
		t.Fatalf("marked %v, waits %d: the node must keep its mark and the wait be counted", marked, deadOwnerMarkerWaits.Value()-waits)
	}
	c.cellGen.marker.Store(nil)
	for deadline := time.Now().Add(5 * time.Second); count() == 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		c.reconcileDeadOwners(ctx)
	}
	if p, _ := c.fsm.get("sb-1"); count() == 0 || !p.IsOrphaned() {
		t.Fatalf("no eviction once the marker landed: %d orphan writes, %+v", count(), p)
	}
}

// TestBrakeIgnoresAnUnheardNodeWithOnlyFrozenRows (review of #2160,
// P2-1): an unheard node whose rows are all frozen and kept on it owns
// nothing the leader would move, released or not, so it does not hold the
// brake for the cell.
func TestBrakeIgnoresAnUnheardNodeWithOnlyFrozenRows(t *testing.T) {
	b := newBrakeCell(t, 4, true, func(cfg *config.Config) {
		cfg.ClusterBrakeShare = 0.99 // only the unheard rule is under test
	})
	for _, id := range []string{"w-1", "w-2"} {
		applyRaftCommand(t, b.c, command{Op: opOrphanOwner, NodeID: id})
		placeOn(t, b.c, "sb-ha-"+id, id, recreateSpec())
	}
	freezeCellRows(t, b.c)
	reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2") // gw-1's site is cut off
	}
	// Marked as a gossip leave would mark them: the dead-owner loop never
	// marks a node for frozen rows alone.
	for _, id := range []string{"w-1", "w-2"} {
		b.c.deadOwners.markUnheard(id, time.Now())
	}
	b.ticks()
	if st := b.c.BrakeStatus(); st.Held || st.Unheard != 0 || len(st.HeldNodes) != 0 {
		t.Fatalf("unheard nodes with only frozen rows hold the brake: %+v", st)
	}
	for _, id := range []string{"w-1", "w-2"} {
		if p, _ := b.c.fsm.get("sb-ha-" + id); p.OwnerNodeID != id || p.IsOrphaned() {
			t.Fatalf("a frozen row moved: %+v", p)
		}
	}
}

// TestEvictDeadOwnerRacedByARestore: the restore lands between the
// eviction's read and its reassign. Apply refuses the move; the eviction
// leaves the row, counts it, and goes on to the orphan write, which keeps
// it too.
func TestEvictDeadOwnerRacedByARestore(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "fz-raced")
	defer cleanup()
	placeOn(t, c, "sb-ha", "dead-node", recreateSpec())
	before := frozenSkips(frozenReasonOwnerGone)
	c.evictDeadOwnerStepHook = func(step evictDeadOwnerStep, id string) {
		if step == evictStepReassign && id == "sb-ha" {
			freezeCellRows(t, c)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reassigned, orphaned, err := c.evictOwnerPlacements(ctx, "dead-node")
	if err != nil || reassigned != 0 || orphaned != 0 {
		t.Fatalf("evict = %d reassigned, %d orphaned, %v; want 0, 0", reassigned, orphaned, err)
	}
	if p, _ := c.fsm.get("sb-ha"); p.OwnerNodeID != "dead-node" || p.IsOrphaned() {
		t.Fatalf("the row: %+v", p)
	}
	if frozenSkips(frozenReasonOwnerGone) <= before {
		t.Fatal("the raced skip was not counted")
	}
}

// TestOrphanRetryRacedByARestore (#2213, F12): the restore lands between
// the orphan retry's check and its move. Apply refuses the move. The retry
// leaves that row, as for a lost race, and the pass goes on to the next
// row: a frozen row is not a failure that ends the pass.
func TestOrphanRetryRacedByARestore(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "fz-orphan-raced")
	defer cleanup()
	quietOrphanLoop(c)
	ctx := context.Background()
	for _, id := range []string{"sb-raced-a", "sb-raced-b"} {
		placeOn(t, c, id, "gone-node", recreateSpec())
	}
	applyRaftCommand(t, c, command{Op: opOrphanOwner, NodeID: "gone-node"})
	if got := orphanedRecoveryIDs(c.fsm); !slices.Equal(got, []string{"sb-raced-a", "sb-raced-b"}) {
		t.Fatalf("backlog = %v", got)
	}
	var tried []string
	c.orphanRetryBeforeApply = func(id string) {
		tried = append(tried, id)
		if id != "sb-raced-a" {
			return
		}
		// The restore freezes both rows. b's spec update is a write in
		// the new history, which ends its freeze, so the pass can still
		// move b if it goes on.
		freezeCellRows(t, c)
		if err := c.UpsertSpec(ctx, "sb-raced-b", recreateSpec(), PlacementSecrets{}); err != nil {
			t.Fatalf("spec update: %v", err)
		}
	}
	if moved := c.retryOrphanedRecoveries(ctx); moved != 1 || !slices.Equal(tried, []string{"sb-raced-a", "sb-raced-b"}) {
		t.Fatalf("pass moved %d after trying %v, want 1 after a and b: the raced freeze ended the pass", moved, tried)
	}
	if p, _ := c.fsm.get("sb-raced-a"); !p.IsOrphaned() || !c.fsm.restoredFrozen(p) {
		t.Fatalf("the raced row moved or thawed: %+v", p)
	}
	if p, _ := c.fsm.get("sb-raced-b"); p.OwnerNodeID != c.nodeID {
		t.Fatalf("the next row was not moved: %+v", p)
	}
	if c.orphanRetry.after != (orphanKey{}) {
		t.Fatalf("the pass stopped at %+v, want the end of the backlog", c.orphanRetry.after)
	}
}

// TestFrozenRowInAMixedVersionCell: while a server still runs the build
// before the freeze (an active version below the gate), the leader still
// does not move a frozen row itself, but its orphan write carries no check,
// so the row is orphaned as before this change, which ends its freeze.
// The gap closes when the rollout finalizes; it is in the PR call-out.
func TestFrozenRowInAMixedVersionCell(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "fz-mixed")
	defer cleanup()
	placeOn(t, c, "sb-ha", "dead-node", recreateSpec())
	placeOn(t, c, "sb-orphan", "gone-node", recreateSpec())
	applyRaftCommand(t, c, command{Op: opOrphanOwner, NodeID: "gone-node"})
	placeOn(t, c, "sb-mine", c.nodeID, recreateSpec())
	freezeCellRows(t, c)
	prev := c.fsm.activeFV.Load()
	c.fsm.activeFV.Store(restoredFrozenFSMOpsVersion - 1)
	defer c.fsm.activeFV.Store(prev)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reassigned, orphaned, err := c.evictOwnerPlacements(ctx, "dead-node")
	if err != nil || reassigned != 0 || orphaned != 1 {
		t.Fatalf("evict = %d reassigned, %d orphaned, %v; want 0, 1", reassigned, orphaned, err)
	}
	if p, _ := c.fsm.get("sb-ha"); !p.IsOrphaned() || c.fsm.restoredFrozen(p) {
		t.Fatalf("the row: %+v (frozen %v)", p, c.fsm.restoredFrozen(p))
	}

	// The leader's own checks hold with no check in Apply.
	if moved, _ := c.retryOrphan(ctx, "sb-orphan", time.Now()); moved {
		t.Fatal("orphan recovery moved an orphan from the backup")
	}
	mine, _ := c.fsm.get("sb-mine")
	if err := c.tryReassignStuckPlacement(ctx, "sb-mine", mine); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("stuck reassign = %v", err)
	}
	if err := c.ReassignPlacement(ctx, "sb-mine", PlacementTarget{NodeID: c.nodeID}); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("user move = %v", err)
	}
	for _, id := range []string{"sb-orphan", "sb-mine"} {
		if p, _ := c.fsm.get(id); !c.fsm.restoredFrozen(p) {
			t.Fatalf("%s changed: %+v", id, p)
		}
	}
}

// TestLeaderMovesOfAFrozenRow: every other path that moves a row leaves a
// frozen one. Orphan recovery leaves an orphan from the backup; a stuck
// reassign and its hand-back refuse; a user move is refused (409); and a
// reassign proposed anyway is refused in Apply, with nothing changed.
func TestLeaderMovesOfAFrozenRow(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "fz-moves")
	defer cleanup()
	ctx := context.Background()
	placeOn(t, c, "sb-orphan", "gone-node", recreateSpec())
	applyRaftCommand(t, c, command{Op: opOrphanOwner, NodeID: "gone-node"})
	placeOn(t, c, "sb-mine", c.nodeID, recreateSpec())
	freezeCellRows(t, c)

	if moved, stop := c.retryOrphan(ctx, "sb-orphan", time.Now()); moved || stop {
		t.Fatalf("orphan recovery = %v, %v", moved, stop)
	}
	if p, _ := c.fsm.get("sb-orphan"); !p.IsOrphaned() {
		t.Fatalf("the orphan from the backup moved: %+v", p)
	}

	mine, _ := c.fsm.get("sb-mine")
	if err := c.tryReassignStuckPlacement(ctx, "sb-mine", mine); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("stuck reassign = %v", err)
	}
	if err := c.handBackRefusedPlacement(ctx, "sb-mine", mine); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("hand back = %v", err)
	}
	if err := c.ReassignStuckPlacement(ctx, c.nodeID, "sb-mine", mine.IncarnationID, true); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("a worker's stuck request = %v", err)
	}
	if err := c.ReassignPlacement(ctx, "sb-mine", PlacementTarget{NodeID: "w2"}); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("user move = %v", err)
	}
	raced := command{Op: opReassign, SandboxID: "sb-mine", OwnerNodeID: "w2", ExpectedIncarnationID: mine.IncarnationID}
	if err := c.applyCommand(ctx, raced); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("a raced reassign = %v", err)
	}
	if p, _ := c.fsm.get("sb-mine"); p.OwnerNodeID != c.nodeID || p.Version != mine.Version {
		t.Fatalf("the frozen row changed: %+v", p)
	}
}

// TestOwnerWatchersLeaveAFrozenRow: the server's owner watcher does not
// start a frozen row it owns, nor count it as a failure; the owned-recovery
// answer a worker reads leaves frozen rows out, and is not authoritative
// from a server on another cell id than the worker's.
func TestOwnerWatchersLeaveAFrozenRow(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "fz-watch")
	defer cleanup()
	rec := newRecordingRecreator()
	c.AttachRecreator(rec)
	placeOn(t, c, "sb-old", c.nodeID, failoverRecreateSpec())
	placeOn(t, c, "sb-wkr-old", "wkr-1", failoverRecreateSpec())
	gen := freezeCellRows(t, c)
	placeOn(t, c, "sb-young", c.nodeID, failoverRecreateSpec())
	placeOn(t, c, "sb-wkr-young", "wkr-1", failoverRecreateSpec())

	// Every start fails, so a row the watcher tried is counted.
	rec.setOutcome(true, errors.New("recreate failed"))
	c.recreateOwnedSandboxes(context.Background())
	if _, ok := rec.get("sb-old"); ok {
		t.Fatal("the owner watcher started a frozen row")
	}
	if _, ok := rec.get("sb-young"); !ok {
		t.Fatal("the owner watcher did not start a row from after the restore")
	}
	c.recreateFailures.mu.Lock()
	old, young := c.recreateFailures.counts["sb-old"], c.recreateFailures.counts["sb-young"]
	c.recreateFailures.mu.Unlock()
	if old != 0 || young != 1 {
		t.Fatalf("failures counted: frozen %d, young %d; want 0, 1", old, young)
	}

	ids := func(r OwnedRecoveryResponse) string {
		var out []string
		for _, p := range r.Placements {
			out = append(out, p.SandboxID)
		}
		return strings.Join(out, ",")
	}
	if got := c.OwnedRecoveryPlacements("wkr-1", 10, ""); !got.Authoritative || ids(got) != "sb-wkr-young" {
		t.Fatalf("owned recovery = %+v", got)
	}
	if got := c.OwnedRecoveryPlacementsAt("wkr-1", gen, 10, ""); !got.Authoritative || ids(got) != "sb-wkr-young" {
		t.Fatalf("owned recovery on the worker's id = %+v", got)
	}
	fenced := clusterOwnedRecoveryFenced.Value()
	if got := c.OwnedRecoveryPlacementsAt("wkr-1", genID('9'), 10, ""); got.Authoritative || len(got.Placements) != 0 {
		t.Fatalf("owned recovery on another id = %+v", got)
	}
	if clusterOwnedRecoveryFenced.Value() != fenced+1 {
		t.Fatal("the fenced answer was not counted")
	}
}

// TestEvacuateNodeLeavesFrozenRows: a decommission pass does not move a
// frozen row (its move releases the source's copy first), does not notice
// or stop it, counts it apart, and is not done while it is there. While a
// restore's marker is pending its cut is not written, so the FSM calls no
// row frozen, yet every row is from the backup: the pass's final count
// still counts them frozen (#2213, N11).
func TestEvacuateNodeLeavesFrozenRows(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, tc := range []struct {
		name   string
		freeze func(t *testing.T, c *Cluster)
	}{
		{"cut written", func(t *testing.T, c *Cluster) { freezeCellRows(t, c) }},
		{"marker pending", func(t *testing.T, c *Cluster) {
			c.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('m'), CutIndex: c.raft.raft.LastIndex(), Reason: CellGenerationRestore})
			t.Cleanup(func() { c.cellGen.marker.Store(nil) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cleanup := newTestClusterWithCfg(t, "fz-ev-"+strings.ReplaceAll(tc.name, " ", "-"), true, nil, func(cfg *config.Config) {
				cfg.NodeRole = config.NodeRoleMixed
			})
			defer cleanup()
			waitForLeader(t, c, 10*time.Second)
			ctx := context.Background()
			moves := &fakeMoves{}
			c.AttachMoveHandler(moves)
			room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true}
			self, _ := c.gossip.lookupMember(c.nodeID)
			self.Role = config.NodeRoleMixed
			seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room}})

			placeFailoverPlacement(t, c, "sb-frozen", c.nodeID)
			placeOn(t, c, "sb-frozen-stay", c.nodeID, nil)
			applyDrain(t, c, c.nodeID)
			tc.freeze(t, c)

			res, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{StopRemaining: true})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Moved) != 0 || res.Frozen != 2 || res.Remaining != 0 || res.RemainingMovable != 0 || res.Done {
				t.Fatalf("pass = %+v", res)
			}
			// Counted, not listed one by one: the drain shows the count.
			if len(res.Failed) != 0 {
				t.Fatalf("frozen rows listed as failed: %v", res.Failed)
			}
			if len(moves.released) != 0 || len(moves.noticed) != 0 || len(moves.stopped) != 0 {
				t.Fatalf("a frozen row was touched: released %v noticed %v stopped %v", moves.released, moves.noticed, moves.stopped)
			}
		})
	}
}

// TestSnapshotMoveSwapOfARowFrozenMidMove: a restore lands while the target
// imports, so Apply refuses the swap. It can never land, so the target's
// copy is dropped and the source runs the sandbox again, as for an aborted
// handoff; the row stays on the source.
func TestSnapshotMoveSwapOfARowFrozenMidMove(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, target, cleanup := resumingPair(t, "ldr-snap-frozen")
	defer cleanup()
	target.importErr = nil
	target.duringImport = func() {
		cur, ok := c.fsm.cellGenerationCurrent()
		if !ok {
			cur.ID = genID('a')
			if err := c.applyCommand(context.Background(), genChangeCmd(genBoot(cur.ID))); err != nil {
				t.Errorf("first id: %v", err)
			}
		}
		restore := genChangeCmd(genRestore(genID('f'), cur.ID, c.raft.raft.LastIndex()))
		if err := c.applyCommand(context.Background(), restore); err != nil {
			t.Errorf("restore: %v", err)
		}
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Failed["sb-vm"], "runs on its source again") {
		t.Fatalf("pass = %+v", res)
	}
	if n := source.countCalls("resume"); n != 1 {
		t.Fatalf("resumes = %d, want 1: %v", n, source.calls)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
		t.Fatalf("target calls: %s", got)
	}
	if p, _ := c.fsm.get("sb-vm"); p.OwnerNodeID != c.nodeID || !c.fsm.restoredFrozen(p) {
		t.Fatalf("the row: %+v", p)
	}
}

package cluster

import (
	"context"
	"errors"
	"strings"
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
	if got := c.OwnedRecoveryPlacementsAt("wkr-1", genID('9'), 10, ""); got.Authoritative || len(got.Placements) != 0 {
		t.Fatalf("owned recovery on another id = %+v", got)
	}
}

// TestEvacuateNodeLeavesFrozenRows: a decommission pass does not move a
// frozen row (its move releases the source's copy first), does not notice
// or stop it, counts it apart, and is not done while it is there.
func TestEvacuateNodeLeavesFrozenRows(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "fz-ev", true, nil, func(cfg *config.Config) {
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
	freezeCellRows(t, c)
	applyDrain(t, c, c.nodeID)

	res, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{StopRemaining: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Moved) != 0 || res.Frozen != 2 || res.Remaining != 0 || res.RemainingMovable != 0 || res.Done {
		t.Fatalf("pass = %+v", res)
	}
	for _, id := range []string{"sb-frozen", "sb-frozen-stay"} {
		if !strings.Contains(res.Failed[id], "before the cell's restore") {
			t.Fatalf("%s not listed as frozen: %q", id, res.Failed[id])
		}
	}
	if len(moves.released) != 0 || len(moves.noticed) != 0 || len(moves.stopped) != 0 {
		t.Fatalf("a frozen row was touched: released %v noticed %v stopped %v", moves.released, moves.noticed, moves.stopped)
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

package cluster

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// TestCellGenerationLoopMarker drives the leader's loop pass by hand on a
// one-server cell that already has its first id:
//   - with an older server in the cell (active version below the gate) a pending
//     marker stays pending and nothing is proposed: no replica may skip the
//     op (mixed versions);
//   - once the gate opens, the marker's op commits with the marker's nonce
//     and the marker goes;
//   - the same marker again (a crash after the commit, before the file
//     went) clears with no second id (replay safety);
//   - a marker older than the kept history is dropped, counted as stale,
//     and names no id: its parent is no longer known;
//   - a marker whose file cannot be removed stays pending after its op
//     commits, and the next pass clears it with no second op.
func TestCellGenerationLoopMarker(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-gen-loop", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	first := waitCellGeneration(t, c, 10*time.Second)
	ctx := context.Background()

	marker := &cellGenerationMarker{Nonce: genID('e'), CutIndex: first.Index, Reason: CellGenerationRestore}
	pass := func(m *cellGenerationMarker) {
		t.Helper()
		c.cellGen.marker.Store(m)
		c.cellGen.done.Store(false)
		if err := c.ensureCellGeneration(ctx); err != nil {
			t.Fatalf("pass: %v", err)
		}
	}

	c.fsm.activeFV.Store(cellGenerationFSMOpsVersion - 1)
	pass(marker)
	if !c.cellGenerationMarkerPending() || len(c.fsm.cellGenerationHistory()) != 1 || c.cellGen.done.Load() {
		t.Fatalf("gate closed: pending %v, history %+v", c.cellGenerationMarkerPending(), c.fsm.cellGenerationHistory())
	}

	c.fsm.activeFV.Store(cellGenerationFSMOpsVersion)
	pass(marker)
	hist := c.fsm.cellGenerationHistory()
	if c.cellGenerationMarkerPending() || len(hist) != 2 || !c.cellGen.done.Load() {
		t.Fatalf("gate open: pending %v, history %+v", c.cellGenerationMarkerPending(), hist)
	}
	if r := hist[1]; r.Nonce != marker.Nonce || r.From != first.ID || r.CutIndex != first.Index || r.Reason != CellGenerationRestore {
		t.Fatalf("restore record = %+v", r)
	}

	// The compare-and-set would refuse a second op too; the nonce check
	// means none is proposed at all (no lost race counted).
	raced := expvarMapValue(cellGenerationProposals, "lost_race")
	pass(marker)
	if again := c.fsm.cellGenerationHistory(); c.cellGenerationMarkerPending() || len(again) != 2 || again[1].ID != hist[1].ID {
		t.Fatalf("replayed marker: pending %v, history %+v", c.cellGenerationMarkerPending(), again)
	}
	if expvarMapValue(cellGenerationProposals, "lost_race") != raced {
		t.Fatal("a replayed marker proposed a second op")
	}

	// Fill the kept history, so the oldest record is past the marker's cut.
	for i := len(hist); i < maxCellGenerationHistory; i++ {
		cur, _ := c.fsm.cellGenerationCurrent()
		if _, err := c.proposeCellGeneration(ctx, CellGenerationChange{ID: newCellGenerationID(), From: cur.ID, CutIndex: cur.Index, Reason: CellGenerationRestore}); err != nil {
			t.Fatal(err)
		}
	}
	hist = c.fsm.cellGenerationHistory()
	stale := &cellGenerationMarker{Nonce: genID('f'), CutIndex: 1, Reason: CellGenerationRecoverQuorum}
	if hist[0].Index <= stale.CutIndex {
		t.Fatalf("history does not cover the cut: %+v", hist)
	}
	before := expvarMapValue(cellGenerationMarkerSkipped, "stale")
	pass(stale)
	after := c.fsm.cellGenerationHistory()
	if c.cellGenerationMarkerPending() || after[len(after)-1].ID != hist[len(hist)-1].ID {
		t.Fatalf("stale marker: pending %v, history %+v", c.cellGenerationMarkerPending(), after)
	}
	if expvarMapValue(cellGenerationMarkerSkipped, "stale") != before+1 {
		t.Fatal("the stale marker was not counted")
	}

	// The marker file cannot be removed (a directory with a file in it
	// stands in its place). The op commits and the pass fails; the marker
	// stays pending, so this server still refuses agents. Once the file
	// can go, the next pass clears it with no second op (its nonce is in
	// the history).
	path := cellGenerationMarkerPath(c.cfg.RaftDataDir)
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	cur, _ := c.fsm.cellGenerationCurrent()
	stuck := &cellGenerationMarker{Nonce: genID('s'), CutIndex: cur.Index, Reason: CellGenerationRestore}
	c.cellGen.marker.Store(stuck)
	c.cellGen.done.Store(false)
	if err := c.ensureCellGeneration(ctx); err == nil {
		t.Fatal("a marker that could not be removed passed")
	}
	stuckHist := c.fsm.cellGenerationHistory()
	if !c.cellGenerationMarkerPending() || stuckHist[len(stuckHist)-1].Nonce != stuck.Nonce {
		t.Fatalf("after the failed removal: pending %v, last %+v", c.cellGenerationMarkerPending(), stuckHist[len(stuckHist)-1])
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	pass(stuck)
	if again := c.fsm.cellGenerationHistory(); c.cellGenerationMarkerPending() || again[len(again)-1].ID != stuckHist[len(stuckHist)-1].ID {
		t.Fatalf("after the removal: pending %v, history %+v", c.cellGenerationMarkerPending(), again)
	}
}

// TestCellGenerationLeaderWakeAndHistory, on real Raft with two voters
// (review P3-7 on #2079, plants r and y):
//   - cellGenerationLeaderHistory is ErrNotLeader on a follower, refuses
//     a leader whose barrier has not returned, and gives the history
//     after it;
//   - a server that wins leadership proposes its pending marker on the
//     leadership event, not on the 5 s tick (here an hour).
func TestCellGenerationLeaderWakeAndHistory(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft/memberlist sockets")
	}
	old := cellGenerationTick
	cellGenerationTick = time.Hour
	t.Cleanup(func() { cellGenerationTick = old })

	leader, cleanupLeader := newTestCluster(t, "ldr-gen-wake", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)
	first := waitCellGeneration(t, leader, 10*time.Second)
	follower, cleanupFollower := newTestCluster(t, "fol-gen-wake", false, []string{leader.gossip.ml.LocalNode().Address()})
	defer cleanupFollower()
	waitForVoter(t, leader, follower.nodeID, 20*time.Second)
	waitCellGeneration(t, follower, 10*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := follower.cellGenerationLeaderHistory(ctx); !errors.Is(err, ErrNotLeader) || errors.Is(err, ErrLeaderReadNotReady) {
		t.Fatalf("follower history: %v, want ErrNotLeader", err)
	}
	// A leader whose term's barrier has not returned: refused, not served.
	leader.leaderReadTerm.Store(0)
	done, stop := context.WithCancel(ctx)
	stop()
	if _, err := leader.cellGenerationLeaderHistory(done); !errors.Is(err, ErrLeaderReadNotReady) {
		t.Fatalf("leader history before its barrier: %v, want ErrLeaderReadNotReady", err)
	}
	hist, err := leader.cellGenerationLeaderHistory(ctx)
	if err != nil || len(hist) != 1 || hist[0].ID != first.ID {
		t.Fatalf("leader history: %+v, %v", hist, err)
	}

	// The follower holds a marker, then wins leadership. Its loop wakes on
	// the leadership event and names the history.
	follower.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('w'), CutIndex: follower.fsm.currentVersion(), Reason: CellGenerationRestore})
	// A transfer raft timed out may still be won by the follower (#2123):
	// wait for that win before trying again.
	if err := transferAwaitingWin(transferLateWinWait, func() error {
		return leader.raft.raft.LeadershipTransferToServer(raft.ServerID(follower.nodeID), follower.raft.transport.LocalAddr()).Error()
	}, func() bool { return follower.raft.raft.State() == raft.Leader }, t.Logf); err != nil {
		t.Fatalf("leadership transfer: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for follower.cellGenerationMarkerPending() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if follower.cellGenerationMarkerPending() {
		t.Fatal("the new leader did not propose its marker on the leadership event")
	}
	if h := follower.fsm.cellGenerationHistory(); len(h) != 2 || h[1].From != first.ID || h[1].Nonce != genID('w') {
		t.Fatalf("history after the marker: %+v", h)
	}
}

// The cell-generation loops read their tick once, when they start, on the
// caller's goroutine (the loop audit after #2270). Nothing joins their
// goroutines: a stop cancels and does not wait. So a goroutine that read a
// package tick itself could read it while a later test sets it or puts it
// back, which -race reports. Each test below starts its loop with a short
// tick, then at once writes the package value, as a test's cleanup does,
// before anything syncs with the loop. Under -race, a loop that reads the
// value in its goroutine fails with a race. Then the test waits for the
// loop's first pass, and makes a change only a tick picks up: a loop on
// any other tick (the hour, or another loop's) misses the wait.

// TestCellGenerationLoopReadsItsTickOnce: the leader's loop keeps the tick
// it started with. With no leadership change to wake it, only that tick
// names a marker that is pending.
func TestCellGenerationLoopReadsItsTickOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	old := cellGenerationTick
	t.Cleanup(func() { cellGenerationTick = old })
	c, cleanup := newTestCluster(t, "ldr-gen-tick", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	first := waitCellGeneration(t, c, 10*time.Second)

	// A loop of this test's own, on a short tick, in place of New's, with
	// its latch open, so its first pass closes it.
	c.cellGen.stop()
	c.cellGen.done.Store(false)
	cellGenerationTick = 20 * time.Millisecond
	c.startCellGenerationLoop()
	cellGenerationTick = time.Hour

	// Wait for that first pass, so the marker below is named by a tick
	// and not by a first pass that ran late.
	deadline := time.Now().Add(5 * time.Second)
	for !c.cellGen.done.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !c.cellGen.done.Load() {
		t.Fatal("the loop's first pass did not close the latch")
	}
	// Open the latch with a marker pending: only the next tick names the
	// history.
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('t'), CutIndex: c.fsm.currentVersion(), Reason: CellGenerationRestore})
	c.cellGen.done.Store(false)
	deadline = time.Now().Add(5 * time.Second)
	for c.cellGenerationMarkerPending() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if c.cellGenerationMarkerPending() {
		t.Fatal("the loop did not tick at the value it started with")
	}
	if h := c.fsm.cellGenerationHistory(); len(h) != 2 || h[1].From != first.ID || h[1].Nonce != genID('t') {
		t.Fatalf("history after the tick: %+v", h)
	}
}

// TestClusterSelfConfirmReadsItsTickOnce: the self-confirm keeps the tick
// it started with. A marker that goes away is no FSM change, so only that
// tick confirms the id after it.
func TestClusterSelfConfirmReadsItsTickOnce(t *testing.T) {
	old := cellGenerationSelfConfirmTick
	t.Cleanup(func() {
		cellGenerationSelfConfirmTick = old
		cellGenerationUnconfirmedGauge.Set(0)
	})
	a := genID('a')
	c := &Cluster{fsm: newPlacementFSM(), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.cellNode, _ = loadNodeCellGeneration(context.Background(), nil)
	// The id is in the FSM before the loop subscribes, so no FSM change
	// wakes it; and a pending marker holds the first pass.
	applyDenyLogAt(t, c.fsm, 5, genChangeCmd(genBoot(a)))
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: "n", Reason: CellGenerationRestore})

	cellGenerationUnconfirmedGauge.Set(0)
	cellGenerationSelfConfirmTick = 20 * time.Millisecond
	c.startCellGenerationSelfConfirm()
	defer c.cellGenSelfStop()
	cellGenerationSelfConfirmTick = time.Hour

	// Wait for the first pass (it publishes the hold the marker arms), so
	// the id below is confirmed by a tick and not by a first pass that ran
	// late.
	deadline := time.Now().Add(2 * time.Second)
	for cellGenerationUnconfirmedGauge.Value() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if cellGenerationUnconfirmedGauge.Value() != 1 {
		t.Fatal("the self-confirm's first pass did not publish the hold")
	}
	c.cellGen.marker.Store(nil)
	deadline = time.Now().Add(2 * time.Second)
	for c.CellGeneration() != a && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if c.CellGeneration() != a {
		t.Fatal("the self-confirm did not tick at the value it started with")
	}
}

// TestCellGenerationFirstIDWaitsForEveryServer pins why a rolling upgrade
// from a build without ids raises no "no_header" refusals: the cell takes
// its first id only once every server can stamp it. With the active
// version below the gate, the leader's pass proposes no first id, so no
// worker or gateway can confirm one, and each takes every answer
// unstamped; once the gate opens, the next pass writes it.
func TestCellGenerationFirstIDWaitsForEveryServer(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-gen-first", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	waitCellGeneration(t, c, 10*time.Second)
	// The loop already wrote this cell's first id. Stop it and take the id
	// out of the copy, so the passes below run on a cell with none, as a
	// cell does mid-upgrade.
	c.cellGen.stop()
	c.fsm.mu.Lock()
	c.fsm.cellGen.History = nil
	c.fsm.mu.Unlock()
	ctx := context.Background()
	pass := func() {
		t.Helper()
		c.cellGen.done.Store(false)
		if err := c.ensureCellGeneration(ctx); err != nil {
			t.Fatalf("pass: %v", err)
		}
	}
	proposed := expvarMapValue(cellGenerationProposals, "bootstrap")

	c.fsm.activeFV.Store(cellGenerationFSMOpsVersion - 1)
	pass()
	if _, ok := c.fsm.cellGenerationCurrent(); ok || c.cellGen.done.Load() || expvarMapValue(cellGenerationProposals, "bootstrap") != proposed {
		t.Fatalf("gate closed: history %+v, done %v", c.fsm.cellGenerationHistory(), c.cellGen.done.Load())
	}

	c.fsm.activeFV.Store(cellGenerationFSMOpsVersion)
	pass()
	cur, ok := c.fsm.cellGenerationCurrent()
	if !ok || !validCellGenerationID(cur.ID) || cur.Reason != CellGenerationBootstrap || !c.cellGen.done.Load() ||
		expvarMapValue(cellGenerationProposals, "bootstrap") != proposed+1 {
		t.Fatalf("gate open: %+v, done %v", cur, c.cellGen.done.Load())
	}
}

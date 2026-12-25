package cluster

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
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

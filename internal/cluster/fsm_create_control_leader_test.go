package cluster

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCreateControlAcrossALeaderChange, on three in-memory Raft servers:
// five identical concurrent pauses write once and all answer the same
// record. After a leader change the new leader refuses a new create, and a
// local-only create's promote, before it proposes either. The old leader can
// no longer write the record. A resume on the new leader lets creates in,
// and every server ends with the same record. (Written by the #2090
// reviewer.)
func TestCreateControlAcrossALeaderChange(t *testing.T) {
	bc := newReserveTestCluster(t, 0, 4)
	ctx := context.Background()
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64}

	var wg sync.WaitGroup
	results := make([]any, 5)
	errs := make([]error, 5)
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = bc.leader.applyLeaderOnlyOp(ctx, ccCmd(0, true, "maintenance", nil))
		}()
	}
	wg.Wait()
	changed := 0
	var version uint64
	for i := range 5 {
		if errs[i] != nil {
			t.Fatalf("pause %d: %v", i, errs[i])
		}
		r := results[i].(createControlApplyResult)
		if r.Conflict {
			t.Fatalf("identical pause %d got a conflict: %+v", i, r)
		}
		if r.Changed {
			changed++
		}
		if version == 0 {
			version = r.Control.Version
		} else if r.Control.Version != version {
			t.Fatalf("pause %d answered version %d, another %d", i, r.Control.Version, version)
		}
	}
	if changed != 1 || version == 0 {
		t.Fatalf("five identical pauses: %d writes, version %d; want 1 write", changed, version)
	}

	oldIdx := -1
	for i, r := range bc.nodes {
		if r == bc.leader.raft.raft {
			oldIdx = i
		}
	}
	// Accept a late win of a transfer raft timed out (#2123).
	if err := transferAwaitingWin(transferLateWinWait, func() error { return bc.leader.raft.raft.LeadershipTransfer().Error() }, func() bool {
		for i, r := range bc.nodes {
			if i != oldIdx && r.State() == raft.Leader {
				return true
			}
		}
		return false
	}, t.Logf); err != nil {
		t.Fatalf("leadership transfer: %v", err)
	}
	newIdx := -1
	for deadline := time.Now().Add(10 * time.Second); newIdx < 0 && time.Now().Before(deadline); {
		for i, r := range bc.nodes {
			if i != oldIdx && r.State() == raft.Leader {
				newIdx = i
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if newIdx < 0 {
		t.Fatal("no new leader")
	}
	if err := bc.nodes[newIdx].Barrier(10 * time.Second).Error(); err != nil {
		t.Fatalf("barrier: %v", err)
	}
	worker := slotWorker("bench-worker", 4, containerAndFC)
	index := newGossipMemberIndex()
	index.replace([]Member{worker})
	nl := &Cluster{nodeID: bc.ids[newIdx], cfg: config.Config{}, raft: &raftNode{raft: bc.nodes[newIdx]}, fsm: bc.fsms[newIdx],
		gossip: &gossipNode{memberIndex: index}, commitTimeout: 10 * time.Second}
	if !nl.fsm.createsPaused() {
		t.Fatal("the new leader's FSM is not paused")
	}
	before := bc.nodes[newIdx].LastIndex()
	if err := nl.ReserveOnTarget(ctx, "sb-after-change", bc.target, spec, PlacementSecrets{}, time.Minute); !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a create on the new leader while paused = %v", err)
	}
	localSpec := &models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	if err := nl.RecordPlacement(WithTeamQuotaAdmission(ctx), "sb-local-after-change", localSpec,
		PlacementSecrets{IncarnationID: "inc-local"}); !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a local-only create's promote on the new leader while paused = %v", err)
	}
	// A new leader's first leader-path call adds a Raft barrier entry; only
	// a command entry would be a proposed create.
	for i, after := before+1, bc.nodes[newIdx].LastIndex(); i <= after; i++ {
		var l raft.Log
		if err := bc.stores[newIdx].GetLog(i, &l); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if l.Type == raft.LogCommand {
			desc := "undecodable"
			if cmd, err := decodeCommand(l.Data); err == nil {
				desc = "op " + strconv.Itoa(int(cmd.Op)) + " sandbox " + cmd.SandboxID
			}
			t.Fatalf("the new leader proposed a command for a refused create: entry %d %s", i, desc)
		}
	}
	if _, err := bc.leader.applyLeaderOnlyOp(ctx, ccCmd(version, false, "", nil)); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("the old leader's write = %v, want ErrNotLeader", err)
	}
	res, err := nl.applyLeaderOnlyOp(ctx, ccCmd(version, false, "", nil))
	if err != nil || !res.(createControlApplyResult).Changed {
		t.Fatalf("resume on the new leader = %+v, %v", res, err)
	}
	if err := nl.ReserveOnTarget(ctx, "sb-after-resume", bc.target, spec, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatalf("a create after the resume = %v", err)
	}
	want := nl.fsm.createControlRecord()
	for deadline := time.Now().Add(5 * time.Second); ; {
		same := true
		for _, f := range bc.fsms {
			if got := f.createControlRecord(); got.Version != want.Version || got.Paused != want.Paused || f.createsPaused() != want.Paused {
				same = false
			}
		}
		if same {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("servers disagree on the record; want %+v", want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

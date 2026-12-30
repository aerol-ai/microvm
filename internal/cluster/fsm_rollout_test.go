package cluster

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Regression tests for the active version and rollout ops
// (fsm_rollout.go): apply, compare-and-set, snapshot/restore, replay and
// the mixed-version rule (CLAUDE.md rule 6).

func newTestRollout(id, target string, nodes ...*RolloutNodeRecord) *RolloutRecord {
	r := &RolloutRecord{
		ID: id, TargetVersion: target, PreviousVersion: "v1", Source: upgradewire.SourceUpload, Caller: "pat:op",
		Batch: "10%", NodeTimeoutNanos: int64(10 * time.Minute),
		Files: map[string]string{"sandboxd_linux_amd64": strings.Repeat("a", 64), "toolboxd_linux_amd64": strings.Repeat("b", 64)},
		Nodes: map[string]*RolloutNodeRecord{},
	}
	for _, n := range nodes {
		r.Nodes[n.NodeID] = n
	}
	return r
}

func applyCmd(id, target string, nodes ...*RolloutNodeRecord) command {
	return command{Op: opRolloutCommand, StampUnixNano: 10, RolloutCmd: &RolloutCommand{Event: evApply, New: newTestRollout(id, target, nodes...), Target: target}}
}

func eventCmd(id, event string, stamp int64) command {
	return command{Op: opRolloutCommand, StampUnixNano: stamp, RolloutCmd: &RolloutCommand{Event: event, RolloutID: id}}
}

func nodeCmd(u RolloutNodeUpdate, stamp int64) command {
	return command{Op: opRolloutNode, StampUnixNano: stamp, RolloutNode: &u}
}

func activeCmd(fv, expect int, release string, stamp int64) command {
	return command{Op: opSetActiveVersion, StampUnixNano: stamp, ActiveVersion: &ActiveVersionCommand{FV: fv, ExpectFV: expect, Release: release}}
}

func rolloutRes(t *testing.T, v any) rolloutApplyResult {
	t.Helper()
	res, ok := v.(rolloutApplyResult)
	if !ok {
		t.Fatalf("apply returned %T %v", v, v)
	}
	return res
}

func twoNodes() []*RolloutNodeRecord {
	return []*RolloutNodeRecord{
		{NodeID: "s1", Tier: rolloutTierServer, Arch: "amd64", State: upgradewire.NodePending, Order: 1},
		{NodeID: "w1", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 2, Batch: 1},
	}
}

func TestFSMActiveVersionCompareAndSet(t *testing.T) {
	f := newPlacementFSM()
	if f.activeFVValue() != 0 {
		t.Fatal("a new FSM has an active version")
	}
	res := applyDenyLogAt(t, f, 1, activeCmd(12, 0, "v0.6.12", 100)).(activeVersionApplyResult)
	if !res.Changed || res.Active.FV != 12 || res.Active.SetUnixNano != 100 || f.activeFVValue() != 12 {
		t.Fatalf("first write = %+v", res)
	}
	// A stale compare-and-set, a lower version and a repeat change nothing.
	for _, cmd := range []command{activeCmd(13, 0, "x", 1), activeCmd(11, 12, "x", 1), activeCmd(12, 12, "v0.6.12", 1)} {
		if res := applyDenyLogAt(t, f, 2, cmd).(activeVersionApplyResult); res.Changed || res.Active.FV != 12 {
			t.Fatalf("write %+v = %+v, want unchanged", cmd.ActiveVersion, res)
		}
	}
	if res := applyDenyLogAt(t, f, 3, activeCmd(13, 12, "v0.7.0", 200)).(activeVersionApplyResult); !res.Changed || f.activeFVValue() != 13 {
		t.Fatalf("advance = %+v", res)
	}
	if a, ok := f.activeVersionView(); !ok || a.Release != "v0.7.0" {
		t.Fatalf("view = %+v %v", a, ok)
	}
	if err := asApplyErr(applyDenyLogAt(t, f, 4, command{Op: opSetActiveVersion})); err == nil {
		t.Fatal("an empty active-version write applied")
	}
	var nilFSM *placementFSM
	if nilFSM.activeFVValue() != 0 {
		t.Fatal("nil FSM active")
	}
}

func TestFSMRolloutLifecycle(t *testing.T) {
	f := newPlacementFSM()
	res := rolloutRes(t, applyDenyLogAt(t, f, 1, applyCmd("r1", "v2", twoNodes()...)))
	if !res.Changed || res.Verdict.Outcome != outcomeNew || res.Rollout.State != upgradewire.StateStaging || res.Rollout.CreatedUnixNano != 10 || res.Rollout.StateUnixNano != 10 {
		t.Fatalf("apply = %+v", res)
	}
	// The same apply again answers the existing rollout, writing nothing.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 2, applyCmd("r1-dup", "v2"))); res.Changed || res.Verdict.Outcome != outcomeExisting || res.Rollout.ID != "r1" {
		t.Fatalf("repeat apply = %+v", res)
	}
	// Another target is refused while it runs.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 3, applyCmd("r9", "v3"))); res.Changed || res.Verdict.Outcome != outcomeRefused {
		t.Fatalf("apply other = %+v", res)
	}
	// Nodes stage; a CAS on the wrong state and a move the table refuses
	// change nothing.
	for _, id := range []string{"s1", "w1"} {
		res := rolloutRes(t, applyDenyLogAt(t, f, 4, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: id, State: upgradewire.NodeStaged, ExpectState: upgradewire.NodePending,
			Version: "v1", Arch: "amd64", PrevFiles: map[string]string{"sandboxd_linux_amd64": "old-" + id}}, 20)))
		if !res.Changed || res.Rollout.Nodes[id].State != upgradewire.NodeStaged {
			t.Fatalf("stage %s = %+v", id, res)
		}
	}
	if got := f.rollout.PrevFiles["sandboxd_linux_amd64"]; got != "old-s1" {
		t.Fatalf("prev files = %v, want the first report to win", f.rollout.PrevFiles)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, ExpectState: upgradewire.NodePending}, 21))); res.Changed {
		t.Fatalf("CAS on the wrong state applied: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeSkipped}, 21))); !res.Changed {
		t.Fatalf("staged -> skipped refused: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeUpgrading}, 21))); res.Changed {
		t.Fatalf("skipped -> upgrading applied: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, Version: "v2"}, 22))); !res.Changed {
		t.Fatalf("skipped -> done refused: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "ghost", State: upgradewire.NodeDone}, 22))); res.Changed {
		t.Fatalf("unknown node applied: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "other", NodeID: "w1", State: upgradewire.NodeDone}, 22))); res.Changed {
		t.Fatalf("other rollout's node write applied: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 6, eventCmd("r1", evAllStaged, 30))); !res.Changed || res.Rollout.State != upgradewire.StateRunning {
		t.Fatalf("all staged = %+v", res)
	}
	// upgrading carries op, term and the deadline; done clears the deadline.
	res = rolloutRes(t, applyDenyLogAt(t, f, 7, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeUpgrading, Op: "op1", Term: 3, DeadlineUnixNano: 999, Error: "x"}, 31)))
	if n := res.Rollout.Nodes["w1"]; n.Op != "op1" || n.Term != 3 || n.DeadlineUnixNano != 999 || n.Error != "x" {
		t.Fatalf("upgrading = %+v", n)
	}
	if dl, ok := f.upgradingDeadline("w1"); !ok || dl.UnixNano() != 999 {
		t.Fatalf("upgrading deadline = %v %v", dl, ok)
	}
	res = rolloutRes(t, applyDenyLogAt(t, f, 8, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone, Version: "v2", ClearError: true}, 32)))
	if n := res.Rollout.Nodes["w1"]; n.DeadlineUnixNano != 0 || n.Error != "" || n.Version != "v2" {
		t.Fatalf("done = %+v", n)
	}
	if _, ok := f.upgradingDeadline("w1"); ok {
		t.Fatal("a done node still has a deadline")
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 9, eventCmd("r1", evAllDone, 40))); res.Rollout.State != upgradewire.StateDone {
		t.Fatalf("all done = %+v", res)
	}
	// Finalize moves the active version in the same entry.
	fin := eventCmd("r1", evFinalize, 50)
	fin.RolloutCmd.Active = &ActiveVersion{FV: 13, Release: "v2"}
	res = rolloutRes(t, applyDenyLogAt(t, f, 10, fin))
	if res.Rollout.State != upgradewire.StateFinalizing || f.activeFVValue() != 13 {
		t.Fatalf("finalize = %+v active %d", res, f.activeFVValue())
	}
	if a, _ := f.activeVersionView(); a.Release != "v2" || a.RolloutID != "r1" || a.SetUnixNano != 50 {
		t.Fatalf("active after finalize = %+v", a)
	}
	for _, id := range []string{"s1", "w1"} {
		applyDenyLogAt(t, f, 11, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: id, Migrated: true}, 51))
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 12, eventCmd("r1", evMigrated, 60))); res.Rollout.State != upgradewire.StateFinalized {
		t.Fatalf("migrated = %+v", res)
	}
	// A finalized rollout lets a new target in.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 13, applyCmd("r2", "v3", twoNodes()...))); res.Verdict.Outcome != outcomeNew || f.rollout.ID != "r2" {
		t.Fatalf("next rollout = %+v", res)
	}
	// A command for a replaced rollout is refused.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 14, eventCmd("r1", evStop, 70))); res.Changed || res.Verdict.Outcome != outcomeRefused {
		t.Fatalf("stale stop = %+v", res)
	}
	for _, bad := range []command{{Op: opRolloutCommand}, {Op: opRolloutNode}, {Op: opRolloutNode, RolloutNode: &RolloutNodeUpdate{RolloutID: "r2"}}} {
		if err := asApplyErr(applyDenyLogAt(t, f, 15, bad)); err == nil {
			t.Fatalf("bad rollout entry %+v applied", bad)
		}
	}
	// A new rollout without its record is an error, not an empty rollout.
	if err := asApplyErr(applyDenyLogAt(t, newPlacementFSM(), 1, command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evApply, Target: "zz"}})); err == nil {
		t.Fatal("an apply without its record applied")
	}
}

// stop, restage (apply again), rollback and the node resets they make.
func TestFSMRolloutStopRestageRollback(t *testing.T) {
	f := newPlacementFSM()
	applyDenyLogAt(t, f, 1, applyCmd("r1", "v2", twoNodes()...))
	applyDenyLogAt(t, f, 2, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone}, 11))
	applyDenyLogAt(t, f, 3, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeFailed, Error: "disk"}, 11))
	stop := eventCmd("r1", evStop, 12)
	stop.RolloutCmd.Error = "stopped by pat:op"
	if res := rolloutRes(t, applyDenyLogAt(t, f, 4, stop)); res.Rollout.State != upgradewire.StateStopped || res.Rollout.Error != "stopped by pat:op" {
		t.Fatalf("stop = %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, eventCmd("r1", evStop, 13))); res.Changed || res.Verdict.Outcome != outcomeNoop {
		t.Fatalf("second stop = %+v", res)
	}
	res := rolloutRes(t, applyDenyLogAt(t, f, 6, applyCmd("ignored", "v2")))
	if res.Verdict.Outcome != outcomeRestage || res.Rollout.ID != "r1" || res.Rollout.State != upgradewire.StateStaging || res.Rollout.Attempt != 1 {
		t.Fatalf("apply again = %+v", res)
	}
	if res.Rollout.Nodes["s1"].State != upgradewire.NodeDone || res.Rollout.Nodes["w1"].State != upgradewire.NodePending || res.Rollout.Nodes["w1"].Error != "" {
		t.Fatalf("restage nodes = %+v %+v", res.Rollout.Nodes["s1"], res.Rollout.Nodes["w1"])
	}
	applyDenyLogAt(t, f, 7, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeSkipped}, 14))
	applyDenyLogAt(t, f, 8, eventCmd("r1", evStop, 15))
	res = rolloutRes(t, applyDenyLogAt(t, f, 9, eventCmd("r1", evRollback, 16)))
	if res.Rollout.State != upgradewire.StateRollingBack || res.Rollout.Direction != upgradewire.DirectionRollback || res.Rollout.Attempt != 2 {
		t.Fatalf("rollback = %+v", res)
	}
	if res.Rollout.Nodes["s1"].State != upgradewire.NodePending || res.Rollout.Nodes["w1"].State != upgradewire.NodeSkipped {
		t.Fatalf("rollback nodes = %+v %+v", res.Rollout.Nodes["s1"], res.Rollout.Nodes["w1"])
	}
	// Apply the same target while rolling back is refused.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 10, applyCmd("x", "v2"))); res.Verdict.Outcome != outcomeRefused {
		t.Fatalf("apply during rollback = %+v", res)
	}
	applyDenyLogAt(t, f, 11, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone}, 17))
	if res := rolloutRes(t, applyDenyLogAt(t, f, 12, eventCmd("r1", evRolledBack, 18))); res.Rollout.State != upgradewire.StateRolledBack {
		t.Fatalf("rolled back = %+v", res)
	}
	// After a rollback the same target starts a new rollout.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 13, applyCmd("r3", "v2", twoNodes()...))); res.Verdict.Outcome != outcomeNew || res.Rollout.ID != "r3" {
		t.Fatalf("apply after rollback = %+v", res)
	}
}

func TestFSMRolloutAddNodeAndPause(t *testing.T) {
	f := newPlacementFSM()
	applyDenyLogAt(t, f, 1, applyCmd("r1", "v2", twoNodes()...))
	add := &RolloutNodeRecord{Tier: rolloutTierWorker, State: upgradewire.NodeDone, Order: 3}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 2, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w9", Add: add}, 5))); !res.Changed || res.Rollout.Nodes["w9"].NodeID != "w9" {
		t.Fatalf("add = %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 3, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w9", Add: &RolloutNodeRecord{}}, 6))); res.Changed {
		t.Fatalf("second add applied: %+v", res)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 4, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w8", Add: &RolloutNodeRecord{}}, 6))); res.Rollout.Nodes["w8"].State != upgradewire.NodePending {
		t.Fatalf("add without a state = %+v", res.Rollout.Nodes["w8"])
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 5, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", Pause: true, ManualCommand: "sudo x"}, 7))); !res.Rollout.Paused || res.Rollout.Nodes["w1"].ManualCommand != "sudo x" {
		t.Fatalf("pause mark = %+v", res.Rollout)
	}
}

// rolloutTestLog is a whole rollout: apply, staging, a pause, a node
// failure, apply again, done, finalize with the active version.
func rolloutTestLog() []command {
	nodes := twoNodes()
	nodes[0].State = upgradewire.NodePending
	fin := eventCmd("r1", evFinalize, 90)
	fin.RolloutCmd.Active = &ActiveVersion{FV: 13, Release: "v2"}
	return []command{
		activeCmd(12, 0, "v1", 1),
		applyCmd("r1", "v2", nodes...),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeStaged, Version: "v1", Arch: "amd64", PrevFiles: map[string]string{"sandboxd_linux_amd64": "p"}}, 20),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeStaged}, 21),
		eventCmd("r1", evAllStaged, 22),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeUpgrading, Op: "o", Term: 2, DeadlineUnixNano: 100}, 23),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, Version: "v2"}, 24),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeUpgrading, Op: "o", Term: 2}, 25),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeFailed, Error: "boom"}, 26),
		eventCmd("r1", evNodeFailed, 27),
		applyCmd("again", "v2"),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeStaged}, 30),
		eventCmd("r1", evAllStaged, 31),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeUpgrading, Op: "o2"}, 32),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone, Version: "v2"}, 33),
		eventCmd("r1", evAllDone, 34),
		fin,
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", Migrated: true}, 91),
	}
}

type rolloutFSMView struct {
	active  ActiveVersion
	rollout *RolloutRecord
	fv      int
}

func rolloutViewOf(f *placementFSM) rolloutFSMView {
	r, a := f.rolloutView()
	return rolloutFSMView{active: a, rollout: r, fv: f.activeFVValue()}
}

func TestFSMRolloutSnapshotReplay(t *testing.T) {
	log := rolloutTestLog()
	full := newPlacementFSM()
	for i, cmd := range log {
		if err := asApplyErr(applyDenyLogAt(t, full, uint64(i+1), cmd)); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	want := rolloutViewOf(full)
	if want.rollout.State != upgradewire.StateFinalizing || want.fv != 13 || !want.rollout.Nodes["s1"].Migrated {
		t.Fatalf("full replay = %+v", want.rollout)
	}
	for cut := 1; cut < len(log); cut++ {
		prefix := newPlacementFSM()
		for i := 0; i < cut; i++ {
			applyDenyLogAt(t, prefix, uint64(i+1), log[i])
		}
		snap, err := prefix.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sink := &memSnapshotSink{}
		if err := snap.Persist(sink); err != nil {
			t.Fatal(err)
		}
		snap.Release()
		resumed := newPlacementFSM()
		if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
			t.Fatal(err)
		}
		for i := cut; i < len(log); i++ {
			applyDenyLogAt(t, resumed, uint64(i+1), log[i])
		}
		if got := rolloutViewOf(resumed); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut at %d: resumed %+v\nwant %+v", cut, got.rollout, want.rollout)
		}
	}
	// A snapshot from before rollouts restores as "never written, none".
	old := newPlacementFSM()
	old.activeVersion = &ActiveVersion{FV: 1}
	old.rollout = &RolloutRecord{ID: "x"}
	old.restoreRolloutLocked(nil, nil)
	if old.activeFVValue() != 0 || old.rollout != nil {
		t.Fatal("restore of an older snapshot kept state")
	}
	old.restoreRolloutLocked(&ActiveVersion{FV: 13}, &RolloutRecord{ID: "y"})
	if old.activeFVValue() != 13 || old.rollout.Nodes == nil {
		t.Fatal("restore without nodes")
	}
}

// applyAsFV12 is a build without the rollout ops: they land on the default
// branch and fail as unknown.
func applyAsFV12(t *testing.T, f *placementFSM, index uint64, cmd command) any {
	t.Helper()
	if isRolloutOp(cmd.Op) {
		cmd.Op = opCode(253)
	}
	return applyDenyLogAt(t, f, index, cmd)
}

// Gated, an old and a new FSM reach the same placement state from the
// same log (the gate keeps rollout ops out until every server runs fv
// 14); ungated, the old one fails only the rollout ops.
func TestFSMRolloutMixedVersionDeterminism(t *testing.T) {
	base := []command{denyCmd("wkr-x", 5), {Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "node-a", OwnerAPIURL: "http://a", IncarnationID: "inc-1"}}
	oldFSM, newFSM := newPlacementFSM(), newPlacementFSM()
	for i, cmd := range base {
		if err := asApplyErr(applyAsFV12(t, oldFSM, uint64(i+1), cmd)); err != nil {
			t.Fatalf("old build: %v", err)
		}
		applyDenyLogAt(t, newFSM, uint64(i+1), cmd)
	}
	if !reflect.DeepEqual(joinViewOf(oldFSM).base.placements, joinViewOf(newFSM).base.placements) {
		t.Fatal("gated log diverged")
	}
	unknown := 0
	for i, cmd := range rolloutTestLog() {
		if err := asApplyErr(applyAsFV12(t, oldFSM, uint64(i+10), cmd)); err != nil {
			if !strings.Contains(err.Error(), "unknown op") {
				t.Fatalf("old build failed a rollout op with %v", err)
			}
			unknown++
		}
		applyDenyLogAt(t, newFSM, uint64(i+10), cmd)
	}
	if unknown != len(rolloutTestLog()) || oldFSM.rollout != nil || newFSM.rollout == nil {
		t.Fatalf("ungated: %d unknown, old rollout %v", unknown, oldFSM.rollout)
	}
	if !reflect.DeepEqual(joinViewOf(oldFSM).base.placements, joinViewOf(newFSM).base.placements) {
		t.Fatal("placements diverged outside the rollout state")
	}
}

func TestRolloutAPIViewAndFiles(t *testing.T) {
	if RolloutAPIView(nil, ActiveVersion{}) != nil {
		t.Fatal("view of no rollout")
	}
	r := newTestRollout("r1", "v2", twoNodes()...)
	r.State, r.Direction = upgradewire.StateRunning, upgradewire.DirectionUpgrade
	r.PrevFiles = map[string]string{"sandboxd_linux_amd64": "p"}
	v := RolloutAPIView(r, ActiveVersion{FV: 13, Release: "v1"})
	if v.ID != "r1" || v.NodeTimeout != "10m0s" || v.ActiveVersion != "v1" || v.ActiveFSMOpsVersion != 13 || len(v.Nodes) != 2 || v.Nodes[0].NodeID != "s1" {
		t.Fatalf("view = %+v", v)
	}
	keep := rolloutFileSet(r)
	if len(keep) != 3 || !keep["p"] || len(rolloutFileSet(nil)) != 0 {
		t.Fatalf("file set = %v", keep)
	}
	if !rolloutTerminal(nil) || rolloutTerminal(r) {
		t.Fatal("terminal")
	}
	if got := sortedKeys(map[string]string{"b": "", "a": ""}); got[0] != "a" {
		t.Fatalf("sortedKeys = %v", got)
	}
	if cloneRollout(nil) != nil || stateOf(nil) != stateNone {
		t.Fatal("nil helpers")
	}
	if !errors.Is(errRolloutOpNotForwardable, errRolloutOpNotForwardable) || !isRolloutOp(opRolloutNode) || isRolloutOp(opDenyNode) {
		t.Fatal("op helpers")
	}
}

// R4: a node mid-restart keeps state upgrading, its op and its deadline
// through a restage (apply again) and a rollback, so the dead-owner loop
// still skips it until the deadline. Nodes not mid-restart reset as before.
func TestFSMRolloutRestageAndRollbackKeepUpgradingNodes(t *testing.T) {
	for _, second := range []string{evApply, evRollback} {
		t.Run(second, func(t *testing.T) {
			f := newPlacementFSM()
			nodes := append(twoNodes(), &RolloutNodeRecord{NodeID: "w2", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 3, Batch: 1})
			log := []command{applyCmd("r1", "v2", nodes...)}
			for _, id := range []string{"s1", "w1", "w2"} {
				log = append(log, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: id, State: upgradewire.NodeStaged}, 11))
			}
			log = append(log,
				eventCmd("r1", evAllStaged, 12),
				nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeUpgrading, Op: "r1-u0", DeadlineUnixNano: 900}, 13),
				nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, Version: "v2"}, 14),
				nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeUpgrading, Op: "r1-u0", Term: 4, DeadlineUnixNano: 1000}, 15),
				nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w2", State: upgradewire.NodeUpgrading, Op: "r1-u0", DeadlineUnixNano: 1000}, 15),
				nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w2", State: upgradewire.NodeFailed, Error: "boom"}, 16),
				eventCmd("r1", evNodeFailed, 17),
			)
			if second == evApply {
				log = append(log, applyCmd("again", "v2"))
			} else {
				log = append(log, eventCmd("r1", evRollback, 18))
			}
			for i, cmd := range log {
				applyDenyLogAt(t, f, uint64(i+1), cmd)
			}
			r := f.rollout
			w1 := r.Nodes["w1"]
			if r.Attempt != 1 || w1.State != upgradewire.NodeUpgrading || w1.Op != "r1-u0" || w1.Term != 4 || w1.DeadlineUnixNano != 1000 || w1.UpdatedUnixNano != 15 {
				t.Fatalf("after %s the node mid-restart is %+v", second, w1)
			}
			if dl, ok := f.upgradingDeadline("w1"); !ok || dl.UnixNano() != 1000 {
				t.Fatalf("after %s the dead-owner loop sees no deadline: %v %v", second, dl, ok)
			}
			if r.Nodes["w2"].State != upgradewire.NodePending || r.Nodes["w2"].Error != "" {
				t.Fatalf("after %s the failed node is %+v", second, r.Nodes["w2"])
			}
			wantS1 := upgradewire.NodeDone // a restage keeps done nodes
			if second == evRollback {
				wantS1 = upgradewire.NodePending // a rollback takes them back
			}
			if r.Nodes["s1"].State != wantS1 {
				t.Fatalf("after %s s1 is %s, want %s", second, r.Nodes["s1"].State, wantS1)
			}
			// Once its old op ends, the node goes back to pending for this
			// pass: its op and deadline go with it.
			res := rolloutRes(t, applyDenyLogAt(t, f, 30, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodePending, ExpectState: upgradewire.NodeUpgrading}, 40)))
			if n := res.Rollout.Nodes["w1"]; !res.Changed || n.Op != "" || n.Term != 0 || n.DeadlineUnixNano != 0 {
				t.Fatalf("upgrading -> pending = %+v", n)
			}
		})
	}
}

// R12: staging, stop, a pause and a failure start no new restart (§6.6).
// The FSM refuses a node's move to upgrading then, so a leader that read
// "running" just before a stop landed cannot mark one. A node already
// upgrading is still followed to its result.
func TestFSMRolloutNoNewRestartOutsideRunning(t *testing.T) {
	f := newPlacementFSM()
	up := func(index uint64, id string) rolloutApplyResult {
		return rolloutRes(t, applyDenyLogAt(t, f, index, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: id, State: upgradewire.NodeUpgrading, Op: "r1-u0", DeadlineUnixNano: 500}, int64(index))))
	}
	applyDenyLogAt(t, f, 1, applyCmd("r1", "v2", twoNodes()...))
	if res := up(2, "s1"); res.Changed || res.Rollout.Nodes["s1"].State != upgradewire.NodePending {
		t.Fatalf("a restart started while staging: %+v", res.Rollout.Nodes["s1"])
	}
	for i, id := range []string{"s1", "w1"} {
		applyDenyLogAt(t, f, uint64(3+i), nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: id, State: upgradewire.NodeStaged}, 12))
	}
	applyDenyLogAt(t, f, 5, eventCmd("r1", evAllStaged, 13))
	if res := up(6, "s1"); !res.Changed || res.Rollout.Nodes["s1"].State != upgradewire.NodeUpgrading {
		t.Fatalf("running refused a restart: %+v", res.Rollout.Nodes["s1"])
	}
	applyDenyLogAt(t, f, 7, eventCmd("r1", evStop, 14))
	if res := up(8, "w1"); res.Changed || res.Rollout.Nodes["w1"].State != upgradewire.NodeStaged {
		t.Fatalf("a stopped rollout started a restart: %+v", res.Rollout.Nodes["w1"])
	}
	// The restart in flight is finished, not dropped.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 9, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, ExpectState: upgradewire.NodeUpgrading, Version: "v2"}, 15))); !res.Changed {
		t.Fatalf("the restart in flight could not finish: %+v", res.Verdict)
	}
}

// R3: a deleted node leaves the rollout (§5, §6.2). A skipped node then no
// longer holds finalize, a node deleted while finalizing no longer holds
// the migrations, and a node deleted before a rollout's apply or a join's
// add lands never enters it. The drop rides on opDenyNode, so a replay or a
// snapshot reaches the same record.
func TestFSMRolloutDeletedNodeLeavesTheRollout(t *testing.T) {
	f := newPlacementFSM()
	log := []command{
		applyCmd("r1", "v2", twoNodes()...),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeStaged}, 11),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeSkipped, Error: "down"}, 12),
		eventCmd("r1", evAllStaged, 13),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeUpgrading, Op: "r1-u0", DeadlineUnixNano: 99}, 14),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, Version: "v2"}, 15),
		eventCmd("r1", evAllDone, 16),
	}
	for i, cmd := range log {
		applyDenyLogAt(t, f, uint64(i+1), cmd)
	}
	if v := decideRollout(f.rollout, rolloutEvent{Kind: evFinalize}); v.Code != upgradewire.ErrCodeSkippedNodes {
		t.Fatalf("finalize with w1 skipped = %+v", v)
	}
	// aerolvm delete node w1: what the refusal's own hint says to do.
	applyDenyLogAt(t, f, 20, denyCmd("w1", 30))
	if _, still := f.rollout.Nodes["w1"]; still {
		t.Fatalf("a deleted node stayed in the rollout: %s", describeNodes(f.rollout))
	}
	if v := decideRollout(f.rollout, rolloutEvent{Kind: evFinalize}); v.Outcome != outcomeMove {
		t.Fatalf("finalize after deleting the skipped node = %+v", v)
	}
	// A replica that restores a snapshot taken after the delete holds the
	// same record.
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	snap.Release()
	back := newPlacementFSM()
	if err := back.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rolloutViewOf(back), rolloutViewOf(f)) {
		t.Fatalf("restored %s, want %s", describeNodes(back.rollout), describeNodes(f.rollout))
	}
	// A join cannot add it back while it is denied.
	if res := rolloutRes(t, applyDenyLogAt(t, f, 21, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", Add: &RolloutNodeRecord{}}, 31))); res.Changed || res.Rollout.Nodes["w1"] != nil {
		t.Fatalf("a denied node was added: %+v", res)
	}
	// Deleted while finalizing: the migrations no longer wait for it.
	g := newPlacementFSM()
	nodes := twoNodes()
	nodes[0].State, nodes[1].State = upgradewire.NodeDone, upgradewire.NodeDone
	fin := eventCmd("r2", evFinalize, 41)
	fin.RolloutCmd.Active = &ActiveVersion{FV: 13, Release: "v2"}
	for i, cmd := range []command{applyCmd("r2", "v2", nodes...), eventCmd("r2", evAllStaged, 40), eventCmd("r2", evAllDone, 40), fin,
		nodeCmd(RolloutNodeUpdate{RolloutID: "r2", NodeID: "s1", Migrated: true}, 42)} {
		applyDenyLogAt(t, g, uint64(i+1), cmd)
	}
	if g.rollout.State != upgradewire.StateFinalizing {
		t.Fatalf("setup: %s", g.rollout.State)
	}
	if v := decideRollout(g.rollout, rolloutEvent{Kind: evMigrated}); v.Outcome != outcomeRefused {
		t.Fatalf("migrated before the delete = %+v", v)
	}
	applyDenyLogAt(t, g, 10, denyCmd("w1", 50))
	if res := rolloutRes(t, applyDenyLogAt(t, g, 11, eventCmd("r2", evMigrated, 51))); res.Rollout.State != upgradewire.StateFinalized {
		t.Fatalf("a node deleted while finalizing still holds the rollout: %s %s", res.Rollout.State, describeNodes(res.Rollout))
	}
	// A rollout whose apply lands after the delete never holds the node.
	h := newPlacementFSM()
	applyDenyLogAt(t, h, 1, denyCmd("w1", 5))
	if res := rolloutRes(t, applyDenyLogAt(t, h, 2, applyCmd("r3", "v2", twoNodes()...))); res.Rollout.Nodes["w1"] != nil || res.Rollout.Nodes["s1"] == nil {
		t.Fatalf("new rollout over a deleted node: %s", describeNodes(res.Rollout))
	}
}

// forwardCmd is the same apply again, as the leader writes it after a
// failed or stopped rollback (ApplyRollout).
func forwardCmd() command {
	cmd := applyCmd("again", "v2")
	cmd.RolloutCmd.Forward = true
	return cmd
}

// Issue #1795: the same apply after a rollback failed. An entry with
// Forward turns the rollout toward its target and stages every node again,
// one mid-restart excepted. One without it (every entry written before the
// field) restages the rollback as it always did, so a replay applies an
// old log as it first applied. Forward on a restage that is already an
// upgrade changes nothing, and every cut of the log through a snapshot
// reaches the same record.
func TestFSMRolloutApplyAfterFailedRollback(t *testing.T) {
	nodes := append(twoNodes(), &RolloutNodeRecord{NodeID: "w2", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 3, Batch: 1})
	failedRollback := []command{applyCmd("r1", "v2", nodes...)}
	for _, id := range []string{"s1", "w1", "w2"} {
		failedRollback = append(failedRollback, nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: id, State: upgradewire.NodeDone, Version: "v2"}, 11))
	}
	failedRollback = append(failedRollback,
		eventCmd("r1", evStop, 12),
		eventCmd("r1", evRollback, 13),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeUpgrading, Op: "r1-b1", DeadlineUnixNano: 900}, 14),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w2", State: upgradewire.NodeUpgrading, Op: "r1-b1", DeadlineUnixNano: 900}, 14),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w2", State: upgradewire.NodeDone, Version: "v1"}, 15),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeFailed, Error: "boom"}, 16),
		eventCmd("r1", evNodeFailed, 17),
	)
	run := func(t *testing.T, log []command) *placementFSM {
		t.Helper()
		f := newPlacementFSM()
		for i, cmd := range log {
			if err := asApplyErr(applyDenyLogAt(t, f, uint64(i+1), cmd)); err != nil {
				t.Fatalf("entry %d: %v", i+1, err)
			}
		}
		return f
	}
	if r := run(t, failedRollback).rollout; r.State != upgradewire.StateFailed || r.Direction != upgradewire.DirectionRollback || r.Attempt != 1 {
		t.Fatalf("setup: %s %s attempt %d", r.State, r.Direction, r.Attempt)
	}

	t.Run("an entry from before Forward restages the rollback", func(t *testing.T) {
		r := run(t, append(append([]command(nil), failedRollback...), applyCmd("again", "v2"))).rollout
		if r.State != upgradewire.StateStaging || r.Direction != upgradewire.DirectionRollback || r.Attempt != 2 ||
			r.Nodes["w2"].State != upgradewire.NodeDone || r.Nodes["s1"].State != upgradewire.NodePending {
			t.Fatalf("old entry = %s %s attempt %d %s", r.State, r.Direction, r.Attempt, describeNodes(r))
		}
	})

	t.Run("Forward turns it toward the target", func(t *testing.T) {
		log := append(append([]command(nil), failedRollback...), forwardCmd())
		f := run(t, log)
		r := f.rollout
		if r.State != upgradewire.StateStaging || r.Direction != upgradewire.DirectionUpgrade || r.Attempt != 2 || r.Error != "" || r.TargetVersion != "v2" {
			t.Fatalf("forward = %s %s attempt %d error %q", r.State, r.Direction, r.Attempt, r.Error)
		}
		// w2 rolled back to v1 and s1 failed: both stage again. w1 is
		// still restarting: it keeps its op and deadline, so the
		// dead-owner loop never fails it over.
		for _, id := range []string{"s1", "w2"} {
			if n := r.Nodes[id]; n.State != upgradewire.NodePending || n.Error != "" || n.Op != "" {
				t.Fatalf("forward %s = %+v", id, n)
			}
		}
		if dl, ok := f.upgradingDeadline("w1"); !ok || dl.UnixNano() != 900 || r.Nodes["w1"].Op != "r1-b1" {
			t.Fatalf("forward lost w1's restart: %+v", r.Nodes["w1"])
		}
		// Its staging is what the node's fence takes now.
		stage := UpgradeStepRequest{RolloutID: "r1", Step: UpgradeStepStage, Direction: upgradewire.DirectionUpgrade, Version: "v2", Term: 3,
			Files: nodeFiles(r.Files, "amd64")}
		if err := checkUpgradeFence("s1", "w2", stage, UpgradeFence{Leader: "s1", Term: 3, Rollout: trimFence(r, "w2")}); err != nil {
			t.Fatalf("fence refuses the forward staging: %v", err)
		}
		// A retry of the apply (its answer lost) finds staging: no entry.
		if res := rolloutRes(t, applyDenyLogAt(t, f, uint64(len(log)+1), forwardCmd())); res.Changed || res.Verdict.Outcome != outcomeExisting {
			t.Fatalf("apply again while staging = %+v", res.Verdict)
		}

		want := rolloutViewOf(f)
		for cut := 1; cut < len(log); cut++ {
			prefix := run(t, log[:cut])
			snap, err := prefix.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			sink := &memSnapshotSink{}
			if err := snap.Persist(sink); err != nil {
				t.Fatal(err)
			}
			snap.Release()
			resumed := newPlacementFSM()
			if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
				t.Fatal(err)
			}
			for i := cut; i < len(log); i++ {
				applyDenyLogAt(t, resumed, uint64(i+1), log[i])
			}
			if got := rolloutViewOf(resumed); !reflect.DeepEqual(got, want) {
				t.Fatalf("cut at %d: resumed %+v\nwant %+v", cut, got.rollout, want.rollout)
			}
		}
	})

	t.Run("Forward on an upgrade restage changes nothing more", func(t *testing.T) {
		log := []command{
			applyCmd("r1", "v2", twoNodes()...),
			nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeDone, Version: "v2"}, 11),
			eventCmd("r1", evStop, 12),
		}
		plain, fwd := run(t, append(append([]command(nil), log...), applyCmd("again", "v2"))), run(t, append(log, forwardCmd()))
		if !reflect.DeepEqual(rolloutViewOf(plain), rolloutViewOf(fwd)) || fwd.rollout.Nodes["s1"].State != upgradewire.NodeDone {
			t.Fatalf("forward on an upgrade = %+v\nplain %+v", fwd.rollout, plain.rollout)
		}
	})
}

// drainCmd is one cordon write: the operator's (aerolvm cordon, uncordon,
// drain), or with rollout the rollout leader's own (rollout_driver.go).
func drainCmd(node string, drained, rollout bool, stamp int64) command {
	return command{Op: opSetNodeDrainState, NodeID: node, Drained: drained, RolloutDrain: rollout, StampUnixNano: stamp}
}

// cordonFSMView is what the cordon rule touches: the rollout, the drain
// map and the storage wipe jobs.
type cordonFSMView struct {
	rollout rolloutFSMView
	drained map[string]bool
	jobs    map[string]StorageObligation
}

func cordonViewOf(f *placementFSM) cordonFSMView {
	return cordonFSMView{rollout: rolloutViewOf(f), drained: f.drainedNodesSnapshot(), jobs: jobs(f)}
}

// cordonRuleLog is one rollout at active version fv, with the operator's
// and the rollout's own cordon writes mixed:
//
//	w1  the rollout cordons it for its restart, the operator cordons it
//	    too, then the rollout uncordons it after its step
//	w2  before its turn the operator cordons, uncordons and cordons it;
//	    then the rollout cordons and uncordons it
//	w3  only the rollout's own cordon and uncordon
//	w4  cordoned before the rollout (the leader read it); the operator
//	    uncordons it while the rollout runs
//	w5  the operator cordons it after the leader read the drain map, before
//	    the rollout's entry
//	w6  the same, for a node a join adds
//	x9  not in the rollout: the rollout's uncordon applies as always
//	w8  the rollout cordons it; the operator deletes it (it leaves the
//	    record, and the delete writes no cordon: it has one); then the
//	    rollout's uncordon, from before the delete, lands
//
// w1, w2 and w8 hold a sandbox's secret copy, so a cordon opens their
// storage wipe job.
func cordonRuleLog(fv int) []command {
	nodes := []*RolloutNodeRecord{{NodeID: "s1", Tier: rolloutTierServer, Arch: "amd64", State: upgradewire.NodePending, Order: 1}}
	for i := 1; i <= 5; i++ {
		nodes = append(nodes, &RolloutNodeRecord{NodeID: fmt.Sprintf("w%d", i), Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: i + 1, Batch: 1})
	}
	nodes[4].WasCordoned = true // w4
	nodes = append(nodes, &RolloutNodeRecord{NodeID: "w8", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 8, Batch: 1})
	join := &RolloutNodeRecord{Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 7, Batch: 2}
	return []command{
		activeCmd(fv, 0, "v1", 1),
		{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "w1", IncarnationID: "inc-1", Spec: &models.CreateSandboxRequest{Image: "alpine"}, SecretRecipients: []string{"w1", "w2", "w8"}},
		drainCmd("w4", true, false, 2),
		drainCmd("w5", true, false, 3),
		applyCmd("r1", "v2", nodes...),
		drainCmd("w1", true, true, 11),
		drainCmd("w1", true, false, 12),
		drainCmd("w1", false, true, 13),
		drainCmd("w2", true, false, 14),
		drainCmd("w2", false, false, 15),
		drainCmd("w2", true, false, 16),
		drainCmd("w2", true, true, 17),
		drainCmd("w2", false, true, 18),
		drainCmd("w3", true, true, 19),
		drainCmd("w3", false, true, 20),
		drainCmd("w4", false, false, 21),
		drainCmd("w6", true, false, 22),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w6", Add: join}, 23),
		drainCmd("x9", true, false, 24),
		drainCmd("x9", false, true, 25),
		drainCmd("w8", true, true, 26),
		denyCmd("w8", 27),
		drainCmd("w8", false, true, 28),
	}
}

// Issue #1795 (final comment, item 2). The drain map has no owner, so a
// cordon the operator adds while a rollout runs looked like the rollout's
// own, and the rollout took it off, with its storage wipe job. From
// cluster version 29 the FSM marks the operator's last cordon or uncordon
// on the node's record (WasCordoned) and refuses the rollout's uncordon of
// a node so marked, or of a deleted node (review of #1820). Below 29
// every entry applies as it did before: the rollout's mark changes
// nothing, so a log an older leader wrote, without the mark, gives the
// same state. Every cut of the log through a snapshot gives the same
// state too.
func TestFSMRolloutKeepsOperatorCordon(t *testing.T) {
	run := func(t *testing.T, log []command) *placementFSM {
		t.Helper()
		f := newPlacementFSM()
		for i, cmd := range log {
			if err := asApplyErr(applyDenyLogAt(t, f, uint64(i+1), cmd)); err != nil {
				t.Fatalf("entry %d: %v", i+1, err)
			}
		}
		return f
	}
	type want struct{ drained, mark, job bool }
	for _, tc := range []struct {
		fv    int
		nodes map[string]want
	}{
		// Before: every cordon the operator added is taken off with its
		// wipe job, and an uncordon of w4 is put back at its step. The
		// deleted w8 loses its cordon and wipe job too (the old bug).
		{rolloutForwardFSMOpsVersion, map[string]want{
			"w1": {}, "w2": {}, "w3": {}, "w4": {mark: true}, "w5": {drained: true}, "w6": {drained: true}, "x9": {}, "w8": {},
		}},
		{rolloutCordonFSMOpsVersion, map[string]want{
			"w1": {drained: true, mark: true, job: true}, "w2": {drained: true, mark: true, job: true}, "w3": {},
			"w4": {}, "w5": {drained: true, mark: true}, "w6": {drained: true, mark: true}, "x9": {}, "w8": {drained: true, job: true},
		}},
	} {
		t.Run(fmt.Sprintf("version %d", tc.fv), func(t *testing.T) {
			log := cordonRuleLog(tc.fv)
			f := run(t, log)
			got := cordonViewOf(f)
			for id, w := range tc.nodes {
				mark := false
				if n := got.rollout.rollout.Nodes[id]; n != nil {
					mark = n.WasCordoned
				}
				_, job := got.jobs[id]
				if got.drained[id] != w.drained || mark != w.mark || job != w.job {
					t.Errorf("%s: drained %v, marked %v, wipe job %v; want %+v", id, got.drained[id], mark, job, w)
				}
			}
			if v := RolloutAPIView(got.rollout.rollout, got.rollout.active); v.KeepsOperatorCordons != (tc.fv >= rolloutCordonFSMOpsVersion) {
				t.Errorf("API view keeps operator cordons = %v", v.KeepsOperatorCordons)
			}

			if tc.fv < rolloutCordonFSMOpsVersion {
				// An older leader wrote no mark: the same state.
				var old []command
				for _, cmd := range log {
					cmd.RolloutDrain = false
					old = append(old, cmd)
				}
				if again := cordonViewOf(run(t, old)); !reflect.DeepEqual(again, got) {
					t.Fatalf("a log without the rollout's mark = %+v\nwant %+v", again, got)
				}
			}
			for cut := 1; cut < len(log); cut++ {
				prefix := run(t, log[:cut])
				snap, err := prefix.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				sink := &memSnapshotSink{}
				if err := snap.Persist(sink); err != nil {
					t.Fatal(err)
				}
				snap.Release()
				resumed := newPlacementFSM()
				if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
					t.Fatal(err)
				}
				for i := cut; i < len(log); i++ {
					if err := asApplyErr(applyDenyLogAt(t, resumed, uint64(i+1), log[i])); err != nil {
						t.Fatalf("cut at %d, entry %d: %v", cut, i+1, err)
					}
				}
				if again := cordonViewOf(resumed); !reflect.DeepEqual(again, got) {
					t.Fatalf("cut at %d: resumed %+v\nwant %+v", cut, again, got)
				}
			}
		})
	}
}

// Review of #1820. From cluster version 29 the rollout's uncordon of a
// deleted node changes nothing (cordonRuleLog's w8). The operator's own
// uncordon of that node still applies: the refusal is for the rollout's
// writes only. The refusal lasts
// only while the deny record does: a fresh join under the same ID ends it.
// The node comes back cordoned (the delete's cordon; that was so before
// this version too), and from then on the rollout's writes apply to it as
// to any node.
func TestFSMRolloutUncordonOfADeletedNodeThatRejoins(t *testing.T) {
	l := newJoinLog(t)
	_, tok := testJoinToken(t, config.NodeRoleWorker, 1, 0, false)
	for _, cmd := range []command{
		activeCmd(rolloutCordonFSMOpsVersion, 0, "v1", 1),
		putTokenCmd(tok, 2),
		drainCmd("w8", true, false, 3),
		denyCmd("w8", 4),
		drainCmd("w8", false, true, 5),
	} {
		if err := asApplyErr(l.apply(cmd)); err != nil {
			t.Fatal(err)
		}
	}
	if !l.f.isNodeDrained("w8") {
		t.Fatal("the rollout uncordoned a deleted node")
	}
	// Only the rollout's own uncordon of a deleted node changes nothing.
	// The operator's still applies: the node is theirs to let go.
	if err := asApplyErr(l.apply(drainCmd("w8", false, false, 6))); err != nil {
		t.Fatal(err)
	}
	if l.f.isNodeDrained("w8") {
		t.Fatal("the operator's uncordon of a deleted node changed nothing")
	}
	if err := asApplyErr(l.apply(drainCmd("w8", true, false, 7))); err != nil {
		t.Fatal(err)
	}
	if err := asApplyErr(l.apply(admitCmd(tok.ID, "w8", config.NodeRoleWorker, testKey("w8-new"), 8))); err != nil {
		t.Fatal(err)
	}
	if l.f.isNodeDenied("w8") || !l.f.isNodeDrained("w8") {
		t.Fatalf("after the rejoin: denied %v, cordoned %v; want false, true", l.f.isNodeDenied("w8"), l.f.isNodeDrained("w8"))
	}
	if err := asApplyErr(l.apply(drainCmd("w8", false, true, 9))); err != nil {
		t.Fatal(err)
	}
	if l.f.isNodeDrained("w8") {
		t.Fatal("the rollout's uncordon of the rejoined node changed nothing")
	}
}

// scopedApplyCmd is apply's entry for a rollout of one scope.
func scopedApplyCmd(id, target, scope string, stamp int64, nodes ...*RolloutNodeRecord) command {
	cmd := applyCmd(id, target, nodes...)
	cmd.StampUnixNano = stamp
	cmd.RolloutCmd.New.Scope = scope
	return cmd
}

// finalizeCmd is finalize's entry, with the active version the leader
// computed.
func finalizeCmd(id string, fv int, stamp int64) command {
	cmd := eventCmd(id, evFinalize, stamp)
	cmd.RolloutCmd.Active = &ActiveVersion{FV: fv, Release: "v2"}
	return cmd
}

// scopeTestLog is a managed cell's upgrade in two halves, from active
// version base: a servers-only rollout to v2 runs to finalized (its
// finalize entry carries a version anyway), a worker's join is offered
// to it, then the data plane's rollout to the same target runs to
// finalized, and a servers-only apply lands while it is in flight.
func scopeTestLog(base int) []command {
	srv := func() *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: "s1", Tier: rolloutTierServer, Arch: "amd64", State: upgradewire.NodePending, Order: 1}
	}
	wkr := &RolloutNodeRecord{NodeID: "w1", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 1, Batch: 1}
	step := func(id, node, state string, stamp int64) command {
		return nodeCmd(RolloutNodeUpdate{RolloutID: id, NodeID: node, State: state, Version: "v2"}, stamp)
	}
	return []command{
		activeCmd(base, 0, "v1", 1),
		scopedApplyCmd("r1", "v2", upgradewire.ScopeServers, 10, srv()),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w9", Add: &RolloutNodeRecord{Tier: rolloutTierWorker, Arch: "amd64"}}, 11),
		step("r1", "s1", upgradewire.NodeStaged, 12),
		eventCmd("r1", evAllStaged, 13),
		step("r1", "s1", upgradewire.NodeUpgrading, 14),
		step("r1", "s1", upgradewire.NodeDone, 15),
		eventCmd("r1", evAllDone, 16),
		finalizeCmd("r1", base+1, 17),
		nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", Migrated: true}, 18),
		eventCmd("r1", evMigrated, 19),
		scopedApplyCmd("r2", "v2", upgradewire.ScopeDataPlane, 20, wkr),
		scopedApplyCmd("r3", "v2", upgradewire.ScopeServers, 21, srv()),
		step("r2", "w1", upgradewire.NodeStaged, 22),
		eventCmd("r2", evAllStaged, 23),
		step("r2", "w1", upgradewire.NodeUpgrading, 24),
		step("r2", "w1", upgradewire.NodeDone, 25),
		eventCmd("r2", evAllDone, 26),
		finalizeCmd("r2", base+1, 27),
	}
}

// The version floor and the scope rules (rolloutScopeFSMOpsVersion), on
// the FSM: from the version on, a servers-only finalize leaves the active
// version alone whatever its entry carries, a worker's join stays out of
// a servers-only rollout, the data plane's apply to the finalized target
// starts a new rollout, and an apply of another scope is refused while it
// runs. Below the version the same log applies as an older build applies
// it: one rollout of every node.
func TestFSMRolloutScope(t *testing.T) {
	type check struct {
		at      int // after this many entries
		id      string
		scope   string
		state   string
		nodes   string
		active  int
		outcome string // the verdict of entry at-1
	}
	on := rolloutScopeFSMOpsVersion
	below := rolloutScopeFSMOpsVersion - 2
	for _, tc := range []struct {
		name   string
		base   int
		checks []check
	}{
		{name: "from the version", base: on, checks: []check{
			{at: 2, id: "r1", scope: upgradewire.ScopeServers, state: upgradewire.StateStaging, nodes: "s1", active: on, outcome: outcomeNew},
			{at: 3, id: "r1", scope: upgradewire.ScopeServers, state: upgradewire.StateStaging, nodes: "s1", active: on, outcome: outcomeRefused},
			{at: 9, id: "r1", scope: upgradewire.ScopeServers, state: upgradewire.StateFinalizing, nodes: "s1", active: on, outcome: outcomeMove},
			{at: 11, id: "r1", scope: upgradewire.ScopeServers, state: upgradewire.StateFinalized, nodes: "s1", active: on, outcome: outcomeMove},
			{at: 12, id: "r2", scope: upgradewire.ScopeDataPlane, state: upgradewire.StateStaging, nodes: "w1", active: on, outcome: outcomeNew},
			{at: 13, id: "r2", scope: upgradewire.ScopeDataPlane, state: upgradewire.StateStaging, nodes: "w1", active: on, outcome: outcomeRefused},
			{at: 19, id: "r2", scope: upgradewire.ScopeDataPlane, state: upgradewire.StateFinalizing, nodes: "w1", active: on + 1, outcome: outcomeMove},
		}},
		// Below the version the scope is not read: the first rollout takes
		// the worker's join, which then holds it in staging (the worker
		// never stages), and the data plane's apply to the same target
		// answers with that rollout, as for any apply.
		{name: "below the version", base: below, checks: []check{
			{at: 2, id: "r1", scope: upgradewire.ScopeAll, state: upgradewire.StateStaging, nodes: "s1", active: below, outcome: outcomeNew},
			{at: 3, id: "r1", scope: upgradewire.ScopeAll, state: upgradewire.StateStaging, nodes: "w9 s1", active: below, outcome: outcomeMove},
			{at: 9, id: "r1", scope: upgradewire.ScopeAll, state: upgradewire.StateStaging, nodes: "w9 s1", active: below, outcome: outcomeRefused},
			{at: 12, id: "r1", scope: upgradewire.ScopeAll, state: upgradewire.StateStaging, nodes: "w9 s1", active: below, outcome: outcomeExisting},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			log := scopeTestLog(tc.base)
			var last any
			next := 0
			for i, cmd := range log {
				last = applyDenyLogAt(t, f, uint64(i+1), cmd)
				if err := asApplyErr(last); err != nil {
					t.Fatalf("entry %d: %v", i, err)
				}
				if next >= len(tc.checks) || tc.checks[next].at != i+1 {
					continue
				}
				want := tc.checks[next]
				next++
				r, _ := f.rolloutView()
				var ids []string
				for _, n := range r.sortedNodes() {
					ids = append(ids, n.NodeID)
				}
				res := rolloutRes(t, last)
				if r.ID != want.id || r.Scope != want.scope || r.State != want.state || strings.Join(ids, " ") != want.nodes ||
					f.activeFVValue() != want.active || res.Verdict.Outcome != want.outcome {
					t.Fatalf("after %d entries: rollout %s scope %q %s nodes %v, active %d, outcome %s; want %+v",
						i+1, r.ID, r.Scope, r.State, ids, f.activeFVValue(), res.Verdict.Outcome, want)
				}
			}
			if next != len(tc.checks) {
				t.Fatalf("%d checks never ran", len(tc.checks)-next)
			}
		})
	}
}

// A managed cell 2 releases ahead of a pinned data plane (the plan's pin,
// Phase 7 item 1): the servers take two servers-only rollouts in a row,
// each to a release that changes cluster state. The active version stays
// at the data plane's through both, so the data plane keeps taking
// creates, and the next upgrade, the data plane's own, starts and moves
// the version up to the servers'.
func TestFSMServersTwoReleasesAheadOfAPinnedDataPlane(t *testing.T) {
	base := rolloutScopeFSMOpsVersion
	srv := func() *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: "s1", Tier: rolloutTierServer, Arch: "amd64", State: upgradewire.NodePending, Order: 1}
	}
	wkr := &RolloutNodeRecord{NodeID: "w1", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 1, Batch: 1}
	run := func(id, target, scope, node string, fv int, stamp int64, rec *RolloutNodeRecord) []command {
		step := func(state string, at int64) command {
			return nodeCmd(RolloutNodeUpdate{RolloutID: id, NodeID: node, State: state, Version: target}, at)
		}
		cmds := []command{
			scopedApplyCmd(id, target, scope, stamp, rec),
			step(upgradewire.NodeStaged, stamp+1),
			eventCmd(id, evAllStaged, stamp+2),
			step(upgradewire.NodeUpgrading, stamp+3),
			step(upgradewire.NodeDone, stamp+4),
			eventCmd(id, evAllDone, stamp+5),
			finalizeCmd(id, fv, stamp+6),
		}
		if scope == upgradewire.ScopeServers {
			cmds = append(cmds, nodeCmd(RolloutNodeUpdate{RolloutID: id, NodeID: node, Migrated: true}, stamp+7), eventCmd(id, evMigrated, stamp+8))
		}
		return cmds
	}
	f := newPlacementFSM()
	index := uint64(0)
	apply := func(cmds []command) any {
		var last any
		for _, cmd := range cmds {
			index++
			last = applyDenyLogAt(t, f, index, cmd)
			if err := asApplyErr(last); err != nil {
				t.Fatalf("entry %d: %v", index, err)
			}
		}
		return last
	}
	takes := func(fv int) bool {
		return placementFilter{activeFV: f.activeFVValue()}.takesCreates(Member{NodeID: "w1", FSMOpsVersion: fv})
	}
	apply([]command{activeCmd(base, 0, "v1", 1)})
	for i, step := range []struct {
		id, target string
		fv         int
	}{{"r1", "v2", base + 1}, {"r2", "v3", base + 2}} {
		cmds := run(step.id, step.target, upgradewire.ScopeServers, "s1", step.fv, int64(10*(i+1)), srv())
		if res := rolloutRes(t, apply(cmds[:1])); res.Verdict.Outcome != outcomeNew {
			t.Fatalf("release %d ahead: the servers' apply is %s, want a new rollout", i+1, res.Verdict.Outcome)
		}
		apply(cmds[1:])
		r, _ := f.rolloutView()
		if r.ID != step.id || r.State != upgradewire.StateFinalized || f.activeFVValue() != base {
			t.Fatalf("release %d ahead: rollout %s %s, active %d; want %s finalized at active %d", i+1, r.ID, r.State, f.activeFVValue(), step.id, base)
		}
		if !takes(base) {
			t.Fatalf("release %d ahead: the pinned data plane takes no creates", i+1)
		}
	}
	cmds := run("r3", "v3", upgradewire.ScopeDataPlane, "w1", base+2, 40, wkr)
	if res := rolloutRes(t, apply(cmds[:1])); res.Verdict.Outcome != outcomeNew {
		t.Fatalf("the data plane's apply is %s, want a new rollout", res.Verdict.Outcome)
	}
	apply(cmds[1:])
	if r, _ := f.rolloutView(); r.ID != "r3" || f.activeFVValue() != base+2 || !takes(base+2) || takes(base) {
		t.Fatalf("after the data plane's rollout: rollout %s %s, active %d", r.ID, r.State, f.activeFVValue())
	}
}

// The version floor holds while the data plane is unheard (review of
// #2030): the finalize of a rollout of one half sets ActiveVersion.Scoped,
// and an opSetActiveVersion changes nothing while it is set, whatever
// rollout record comes after (a rolled-back rollout of every node leaves
// it). The data plane's finalize still moves the version; only the
// finalize of a rollout of every node clears it. Below the version the
// FSM reads no scope, so no entry sets it.
func TestFSMScopedFinalizeHoldsTheVersion(t *testing.T) {
	srv := func() *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: "s1", Tier: rolloutTierServer, Arch: "amd64", State: upgradewire.NodePending, Order: 1}
	}
	wkr := func() *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: "w1", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 2, Batch: 1}
	}
	// run takes a rollout to finalized; with no fv it is stopped and
	// rolled back after its apply instead.
	run := func(id, target, scope string, fv int, stamp int64, nodes ...*RolloutNodeRecord) []command {
		cmds := []command{scopedApplyCmd(id, target, scope, stamp, nodes...)}
		if fv == 0 {
			cmds = append(cmds, eventCmd(id, evStop, stamp+1), eventCmd(id, evRollback, stamp+2))
			for _, n := range nodes {
				cmds = append(cmds, nodeCmd(RolloutNodeUpdate{RolloutID: id, NodeID: n.NodeID, State: upgradewire.NodeDone}, stamp+3))
			}
			return append(cmds, eventCmd(id, evRolledBack, stamp+4))
		}
		for _, state := range []string{upgradewire.NodeStaged, upgradewire.NodeUpgrading, upgradewire.NodeDone} {
			for _, n := range nodes {
				cmds = append(cmds, nodeCmd(RolloutNodeUpdate{RolloutID: id, NodeID: n.NodeID, State: state, Version: target}, stamp+1))
			}
			if state == upgradewire.NodeStaged {
				cmds = append(cmds, eventCmd(id, evAllStaged, stamp+2))
			}
		}
		cmds = append(cmds, eventCmd(id, evAllDone, stamp+3), finalizeCmd(id, fv, stamp+4))
		for _, n := range nodes {
			cmds = append(cmds, nodeCmd(RolloutNodeUpdate{RolloutID: id, NodeID: n.NodeID, Migrated: true}, stamp+5))
		}
		return append(cmds, eventCmd(id, evMigrated, stamp+6))
	}
	on, below := rolloutScopeFSMOpsVersion, rolloutScopeFSMOpsVersion-3
	type step struct {
		name   string
		cmds   []command
		fv     int
		scoped bool
		state  string // the rollout's state after it; empty for a write
	}
	fin, back := upgradewire.StateFinalized, upgradewire.StateRolledBack
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{name: "from the version", steps: []step{
			{"the first write", []command{activeCmd(on, 0, "v1", 1)}, on, false, ""},
			{"the servers' finalize sets it", run("r1", "v2", upgradewire.ScopeServers, on+1, 10, srv()), on, true, fin},
			{"a write while it is set", []command{activeCmd(on+1, on, "v2", 20)}, on, true, ""},
			{"a rolled-back rollout of every node", run("r2", "v3", upgradewire.ScopeAll, 0, 30, srv(), wkr()), on, true, back},
			{"a write after it", []command{activeCmd(on+1, on, "v2", 40)}, on, true, ""},
			{"the data plane's finalize moves the version", run("r3", "v2", upgradewire.ScopeDataPlane, on+1, 50, wkr()), on + 1, true, fin},
			{"a write after the data plane's", []command{activeCmd(on+2, on+1, "v3", 60)}, on + 1, true, ""},
			{"a finalize of every node clears it", run("r4", "v3", upgradewire.ScopeAll, on+2, 70, srv(), wkr()), on + 2, false, fin},
			{"then a write moves the version", []command{activeCmd(on+3, on+2, "v4", 80)}, on + 3, false, ""},
		}},
		{name: "below the version", steps: []step{
			{"the first write", []command{activeCmd(below, 0, "v1", 1)}, below, false, ""},
			{"a servers-only apply runs as one of every node", run("r1", "v2", upgradewire.ScopeServers, below+1, 10, srv()), below + 1, false, fin},
			{"a write moves the version", []command{activeCmd(below+2, below+1, "v3", 20)}, below + 2, false, ""},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			index := uint64(0)
			for _, s := range tc.steps {
				for _, cmd := range s.cmds {
					index++
					if err := asApplyErr(applyDenyLogAt(t, f, index, cmd)); err != nil {
						t.Fatalf("%s, entry %d: %v", s.name, index, err)
					}
				}
				r, a := f.rolloutView()
				if a.FV != s.fv || a.Scoped != s.scoped {
					t.Fatalf("%s: active %+v, want fv %d scoped %v", s.name, a, s.fv, s.scoped)
				}
				if s.state != "" && (r == nil || r.State != s.state) {
					t.Fatalf("%s: rollout %+v, want %s", s.name, r, s.state)
				}
			}
		})
	}
}

// A log with scoped entries replays to the same state from any snapshot
// cut, and an older build (it drops the field) applies a log written
// below the version exactly as this one does. From the version on, no
// older build applies an entry: a server below the active version is kept
// out of Raft (removeObsoleteServers).
func TestFSMRolloutScopeReplayAndMixedVersion(t *testing.T) {
	log := scopeTestLog(rolloutScopeFSMOpsVersion)
	full := newPlacementFSM()
	for i, cmd := range log {
		applyDenyLogAt(t, full, uint64(i+1), cmd)
	}
	want := rolloutViewOf(full)
	if want.rollout.ID != "r2" || want.rollout.Scope != upgradewire.ScopeDataPlane || want.fv != rolloutScopeFSMOpsVersion+1 || !want.active.Scoped {
		t.Fatalf("full replay = %+v at %d", want.rollout, want.fv)
	}
	for cut := 1; cut < len(log); cut++ {
		prefix := newPlacementFSM()
		for i := 0; i < cut; i++ {
			applyDenyLogAt(t, prefix, uint64(i+1), log[i])
		}
		snap, err := prefix.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sink := &memSnapshotSink{}
		if err := snap.Persist(sink); err != nil {
			t.Fatal(err)
		}
		snap.Release()
		resumed := newPlacementFSM()
		if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
			t.Fatal(err)
		}
		for i := cut; i < len(log); i++ {
			applyDenyLogAt(t, resumed, uint64(i+1), log[i])
		}
		if got := rolloutViewOf(resumed); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut at %d: resumed %+v\nwant %+v", cut, got.rollout, want.rollout)
		}
	}
	// Below the version, with every finalize kept below it too: a new
	// build and an older one that drops the field reach the same state.
	below := scopeTestLog(rolloutScopeFSMOpsVersion - 3)
	newFSM, oldFSM := newPlacementFSM(), newPlacementFSM()
	for i, cmd := range below {
		applyDenyLogAt(t, newFSM, uint64(i+1), cmd)
		if cmd.RolloutCmd != nil && cmd.RolloutCmd.New != nil {
			old := *cmd.RolloutCmd
			rec := *old.New
			rec.Scope = ""
			old.New = &rec
			cmd.RolloutCmd = &old
		}
		applyDenyLogAt(t, oldFSM, uint64(i+1), cmd)
	}
	if got, old := rolloutViewOf(newFSM), rolloutViewOf(oldFSM); !reflect.DeepEqual(got, old) || got.fv >= rolloutScopeFSMOpsVersion {
		t.Fatalf("below the version: new %+v at %d\nold %+v at %d", got.rollout, got.fv, old.rollout, old.fv)
	}
}

// A rollout's finalize that raises the active version across
// storageCoverIndexFSMOpsVersion moves the deleted owners' storage
// reports to the orphaned ones in that entry, as opSetActiveVersion does;
// the entries before it move nothing (storage_cover_index.go, #2702).
func TestFSMRolloutFinalizeCrossesStorageCoverIndex(t *testing.T) {
	steps := scopeTestLog(storageCoverIndexFSMOpsVersion - 1)
	l := newIndexLog(t)
	l.apply(steps[0], ownerReport("w-gone", 1, 2, map[string]int{"n1": 2}), denyCmd("w-gone", 3))
	for _, cmd := range steps[1 : len(steps)-1] {
		l.apply(cmd)
	}
	if _, live := l.f.obligationReports["w-gone"]; !live || l.f.activeFVValue() != storageCoverIndexFSMOpsVersion-1 {
		t.Fatalf("before the finalize: active %d, report live %v", l.f.activeFVValue(), live)
	}
	l.apply(steps[len(steps)-1])
	if _, live := l.f.obligationReports["w-gone"]; live || l.f.activeFVValue() != storageCoverIndexFSMOpsVersion || len(l.f.orphanedReports) != 1 {
		t.Fatalf("after the finalize: active %d, live %v, orphaned %v", l.f.activeFVValue(), live, l.f.orphanedReports)
	}
}

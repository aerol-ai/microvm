package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A KVM sandbox's memory goes only to a node whose Firecracker loads the
// source's snapshot format (plans/firecracker-v1.18-kvm.md §4.5): the same
// format, or a newer minor of its major. A target that reports none is
// refused when the source reports one (unknown is refused). A source that
// reports none refuses no target, so two nodes of a build before the field
// (both none) move between each other as before. Any other sandbox ignores
// formats.
func TestSnapshotTargetFitsSnapshotFormat(t *testing.T) {
	node := func(id, format string) Member {
		snap := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, ConfidentialGuests: true, FirecrackerSnapshotFormat: format,
			Labels: map[string]string{CheckpointMovesLabel: CheckpointMovesSingle}}
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Capacity: snap, Arch: "amd64", Version: "v1"}
	}
	kvm := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	nitro := Placement{SandboxID: "sb", Confidential: true, Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}}
	gvisor := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeGvisor}}
	for _, tc := range []struct {
		name           string
		p              Placement
		source, target Member
		want           string // "" when it fits; else a part of why not
	}{
		{"the same format", kvm, node("src", "v9.0.0"), node("b", "v9.0.0"), ""},
		{"a patch apart", kvm, node("src", "v9.0.0"), node("b", "v9.0.3"), ""},
		{"a target of a newer minor loads an older one", kvm, node("src", "v9.0.0"), node("b", "v9.1.0"), ""},
		{"a target of an older minor", kvm, node("src", "v9.1.0"), node("b", "v9.0.0"), "target b's Firecracker writes snapshot format v9.0.0 and cannot load v9.1.0"},
		{"a target of a newer major", kvm, node("src", "v9.0.0"), node("b", "v12.0.0"), "cannot load v9.0.0"},
		{"a target of an older major", kvm, node("src", "v12.0.0"), node("b", "v9.0.0"), "cannot load v12.0.0"},
		{"a target that reports none (an older build, or its probe failed)", kvm, node("src", "v9.0.0"), node("b", ""), "target b reports no Firecracker snapshot format"},
		{"a target that reports a format this build cannot read", kvm, node("src", "v9.0.0"), node("b", "nine"), "cannot load v9.0.0"},
		{"a source that reports none", kvm, node("src", ""), node("b", "v9.0.0"), ""},
		{"an old heartbeat: neither reports one", kvm, node("src", ""), node("b", ""), ""},
		{"a Nitro disk ignores formats", nitro, node("src", "v9.0.0"), node("b", ""), ""},
		{"a gVisor checkpoint ignores formats", gvisor, node("src", "v9.0.0"), node("b", "v12.0.0"), ""},
		{"no spec", Placement{SandboxID: "sb"}, node("src", "v9.0.0"), node("b", "v12.0.0"), ""},
	} {
		why := snapshotTargetFits(tc.p, tc.source, tc.target)
		if (tc.want == "") != (why == "") || !strings.Contains(why, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, why, tc.want)
		}
	}
}

// A pass judges a KVM sandbox by the formats too: only workers that
// cannot load the source's format means it cannot move, and says why; a
// worker with no heartbeat yet counts as one of the source's format, as
// for KMS keys.
func TestSnapshotRestorersSnapshotFormat(t *testing.T) {
	node := func(id, format string) Member {
		snap := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, FirecrackerSnapshotFormat: format}
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Capacity: snap, Arch: "amd64", Version: "v1"}
	}
	kvm := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	stale := Member{NodeID: "s", Alive: true, Role: config.NodeRoleWorker, CapacityStale: true, Arch: "amd64", Version: "v1"}
	for _, tc := range []struct {
		name    string
		source  Member
		members []Member
		want    string
	}{
		{"a worker of the source's format", node("src", "v9.0.0"), []Member{node("b", "v12.0.0"), node("c", "v9.0.0")}, ""},
		{"only a newer minor", node("src", "v9.0.0"), []Member{node("b", "v9.1.0")}, ""},
		{"only another major", node("src", "v9.0.0"), []Member{node("b", "v12.0.0")},
			"no other worker can restore its memory (target b's Firecracker writes snapshot format v12.0.0 and cannot load v9.0.0)"},
		{"only an older build", node("src", "v9.0.0"), []Member{node("b", "")}, "target b reports no Firecracker snapshot format"},
		{"no heartbeat yet: like the source", node("src", "v9.0.0"), []Member{node("b", "v12.0.0"), stale}, ""},
		{"a source with none", node("src", ""), []Member{node("b", "v12.0.0")}, ""},
	} {
		r := &snapshotRestorers{source: tc.source, members: append([]Member{tc.source}, tc.members...), loaded: true}
		got := r.refusal(kvm)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// fleetWorker is one worker of formatFleet: its snapshot format, and
// whether it has more room than the rest (the pick favors it on room).
type fleetWorker struct {
	id, format string
	roomy      bool
}

// formatFleet is the leader, also the source (a mixed node whose
// Firecracker writes format src), with sb-vm, a KVM sandbox, drained;
// setWorkers seeds the workers named, each a fake with the snapshot half.
func formatFleet(t *testing.T, name, src string) (c *Cluster, source *fakeSnapshotMoves, setWorkers func(...fleetWorker) map[string]*fakeSnapshotMoves, cleanup func()) {
	t.Helper()
	c, cleanup = newTestClusterWithCfg(t, name, true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	waitForLeader(t, c, 10*time.Second)
	source = &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	self.Capacity = capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker}, FirecrackerSnapshotFormat: src}
	setWorkers = func(ws ...fleetWorker) map[string]*fakeSnapshotMoves {
		fakes := map[string]*fakeSnapshotMoves{}
		peers := map[string]MoveHandler{}
		members := []Member{self}
		for _, w := range ws {
			room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
				SupportedRuntimes: []string{models.RuntimeFirecracker}, FirecrackerSnapshotFormat: w.format}
			if w.roomy {
				room.HostCPUCores, room.HostMemoryTotalMB, room.CPUBudget, room.MemoryBudgetMB = 64, 262144, 64, 262144
			}
			members = append(members, Member{NodeID: w.id, Alive: true, Role: config.NodeRoleWorker, APIURL: "http://" + w.id, Capacity: room, Arch: self.Arch, Version: self.Version})
			fakes[w.id] = &fakeSnapshotMoves{}
			peers[w.id] = fakes[w.id]
		}
		c.moves.mu.Lock()
		c.moves.peers = peers
		c.moves.mu.Unlock()
		seedGossipView(t, c, members)
		return fakes
	}
	placeFirecracker(t, c, "sb-vm", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128})
	applyDrain(t, c, c.nodeID)
	return c, source, setWorkers, cleanup
}

// The pick takes a worker of the source's own format first, over a
// roomier one of a newer minor: a sandbox moved to a newer format could
// not come back. Only when none of those can take it does the second scan
// take any that loads it. A patch apart is the same format. No worker that
// loads it, or only workers that report none, is no target. Between nodes
// that report no format (a build before the field) the pick is as before.
func TestPickSnapshotTargetPrefersTheSameFormat(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, src := range []string{"v9.0.0", ""} {
		c, _, setWorkers, cleanup := formatFleet(t, "ldr-fmt-pick"+strings.ReplaceAll(src, ".", ""), src)
		p, ok := c.fsm.get("sb-vm")
		if !ok {
			cleanup()
			t.Fatal("no placement")
		}
		pick := func(ws ...fleetWorker) (string, error) {
			setWorkers(ws...)
			source, _ := c.gossip.lookupMember(c.nodeID)
			source.Capacity = c.heartbeatCapacity(source)
			target, tm, err := c.pickSnapshotTarget(p, source, nil)
			if err == nil && tm.NodeID != target.NodeID {
				t.Fatalf("target %s, member %s", target.NodeID, tm.NodeID)
			}
			return target.NodeID, err
		}
		if src == "" {
			got, err := pick(fleetWorker{"wkr-b", "", true}, fleetWorker{"wkr-c", "", false})
			if err != nil || got != "wkr-b" {
				t.Fatalf("an old heartbeat on both sides: %q %v, want the roomier wkr-b", got, err)
			}
			cleanup()
			continue
		}
		for _, tc := range []struct {
			name    string
			workers []fleetWorker
			want    string // the target, or "" for none
		}{
			{"the same format over a roomier newer minor", []fleetWorker{{"wkr-b", "v9.1.0", true}, {"wkr-c", "v9.0.0", false}}, "wkr-c"},
			{"a patch apart is the same format", []fleetWorker{{"wkr-b", "v9.1.0", true}, {"wkr-c", "v9.0.3", false}}, "wkr-c"},
			{"only a newer minor: the second scan", []fleetWorker{{"wkr-b", "v9.1.0", true}, {"wkr-c", "v12.0.0", true}}, "wkr-b"},
			{"no worker loads it", []fleetWorker{{"wkr-b", "v12.0.0", true}, {"wkr-c", "v8.0.0", false}}, ""},
			{"only workers that report none", []fleetWorker{{"wkr-b", "", true}}, ""},
		} {
			got, err := pick(tc.workers...)
			if tc.want == "" {
				if !errors.Is(err, ErrNoReassignTarget) {
					t.Errorf("%s: %q %v, want no target", tc.name, got, err)
				}
				continue
			}
			if err != nil || got != tc.want {
				t.Errorf("%s: %q %v, want %s", tc.name, got, err, tc.want)
			}
		}
		cleanup()
	}
}

// End to end: the release names the target's format, the move lands on the
// worker of the source's own format, and an old heartbeat (none on either
// side) moves as before, its release naming none.
func TestEvacuateNodeNamesTheTargetsSnapshotFormat(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorkers, cleanup := formatFleet(t, "ldr-fmt-name", "v9.0.0")
	defer cleanup()
	fakes := setWorkers(fleetWorker{"wkr-b", "v9.1.0", true}, fleetWorker{"wkr-c", "v9.0.0", false})
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("pass = %+v %v", res, err)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != "wkr-c" {
		t.Fatalf("owner = %s, want wkr-c", owner.NodeID)
	}
	if got := strings.Join(source.targetFormats, ","); got != "v9.0.0" {
		t.Fatalf("the release named target format %q", got)
	}
	if len(fakes["wkr-b"].calls) != 0 {
		t.Fatalf("wkr-b got %v", fakes["wkr-b"].calls)
	}

	old, oldSource, _, oldTarget := snapshotMovePair(t, "ldr-fmt-old")
	defer oldTarget()
	if res, err := old.EvacuateNode(context.Background(), old.nodeID, EvacuateRequest{}); err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("an old heartbeat pass = %+v %v", res, err)
	}
	if len(oldSource.targetFormats) != 1 || oldSource.targetFormats[0] != "" {
		t.Fatalf("an old heartbeat's release named %q", oldSource.targetFormats)
	}
}

// A sandbox older than its node (an old VM, or an old stop): the first
// target loads the node's format but not the sandbox's. The source stops
// nothing and answers needs_conversion with the sandbox's format; the
// leader picks again for that format and releases toward it once more,
// with the same handoff. The move lands on the worker that loads it.
func TestSnapshotMoveOfASandboxOlderThanItsNode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorkers, cleanup := formatFleet(t, "ldr-fmt-older", "v12.0.0")
	defer cleanup()
	source.ownFormats = map[string]string{"sb-vm": "v9.0.0"}
	fakes := setWorkers(fleetWorker{"wkr-b", "v12.0.0", true}, fleetWorker{"wkr-c", "v9.0.0", false})
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("pass = %+v %v", res, err)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != "wkr-c" {
		t.Fatalf("owner = %s, want wkr-c", owner.NodeID)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-vm for wkr-b; release sb-vm for wkr-c" {
		t.Fatalf("source calls: %s", got)
	}
	if got := strings.Join(source.targetFormats, ","); got != "v12.0.0,v9.0.0" {
		t.Fatalf("the releases named %s", got)
	}
	if len(fakes["wkr-b"].calls) != 0 || strings.Join(fakes["wkr-c"].calls, "; ") != "import sb-vm from "+c.nodeID+"; start sb-vm from alpine" {
		t.Fatalf("wkr-b got %v, wkr-c got %v", fakes["wkr-b"].calls, fakes["wkr-c"].calls)
	}
}

// The leader picks again at most once per move. A source that answers
// needs_conversion to the second release too (a leader and a source that
// disagree, or a heartbeat that changed) ends the move after two
// releases: nothing is stopped and nothing imported. Without the limit
// the leader would release again and again with no pause. The source
// here gives that answer to its first six releases, so a leader that
// loops stops at the seventh, which goes through, and the count shows it.
func TestSnapshotMoveRepicksOnlyOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorkers, cleanup := formatFleet(t, "ldr-fmt-once", "v12.0.0")
	defer cleanup()
	fakes := setWorkers(fleetWorker{"wkr-b", "v12.0.0", true}, fleetWorker{"wkr-c", "v9.0.0", false})
	source.mu.Lock()
	for range 6 {
		source.releaseAnswers = append(source.releaseAnswers, MoveNeedsConversionPrefix+"v9.0.0")
	}
	source.mu.Unlock()
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	source.mu.Lock()
	calls, stopped := strings.Join(source.calls, "; "), len(source.stopped)
	source.mu.Unlock()
	if calls != "release sb-vm for wkr-b; release sb-vm for wkr-c" || stopped != 0 {
		t.Fatalf("source calls %q, stopped %d; want two releases and no stop", calls, stopped)
	}
	if why := res.Failed["sb-vm"]; !strings.HasPrefix(why, "not moved: its snapshot is in format v9.0.0") || len(res.Moved) != 0 {
		t.Fatalf("pass = %+v", res)
	}
	if len(fakes["wkr-b"].calls) != 0 || len(fakes["wkr-c"].calls) != 0 {
		t.Fatalf("wkr-b got %v, wkr-c got %v", fakes["wkr-b"].calls, fakes["wkr-c"].calls)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != c.nodeID {
		t.Fatalf("owner = %s", owner.NodeID)
	}
}

// When no worker that can take it loads the sandbox's own format, or its
// format is unknown, it is not moved: one release, nothing stopped, the
// placement stays, and the pass says why. Each pass asks again; past the
// deadline it stops with the rest.
func TestSnapshotMoveThatNeedsConversion(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorkers, cleanup := formatFleet(t, "ldr-fmt-conv", "v12.0.0")
	defer cleanup()
	fakes := setWorkers(fleetWorker{"wkr-b", "v12.0.0", true})
	for _, tc := range []struct{ own, want string }{
		{"v9.0.0", "not moved: its snapshot is in format v9.0.0, which no worker that can take it now loads"},
		{MoveSnapshotFormatUnknown, "not moved: its snapshot's format is unknown"},
	} {
		// What the leader learned of the first format would spare the
		// second pass its release (snapshot_convert.go).
		forgetDecommission(c, c.nodeID)
		source.mu.Lock()
		source.calls, source.ownFormats = nil, map[string]string{"sb-vm": tc.own}
		source.mu.Unlock()
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if why := res.Failed["sb-vm"]; !strings.HasPrefix(why, tc.want) || !strings.Contains(why, "boot again on "+c.nodeID) {
			t.Fatalf("%s: why = %q", tc.own, why)
		}
		if len(res.Moved) != 0 || res.Stopped != 0 || res.RemainingMovable != 1 {
			t.Fatalf("%s: pass = %+v", tc.own, res)
		}
		if got := strings.Join(source.calls, "; "); got != "release sb-vm for wkr-b" || len(source.stopped) != 0 {
			t.Fatalf("%s: source calls %q, stopped %v", tc.own, got, source.stopped)
		}
		if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != c.nodeID {
			t.Fatalf("%s: owner = %s", tc.own, owner.NodeID)
		}
	}
	if len(fakes["wkr-b"].calls) != 0 {
		t.Fatalf("wkr-b got %v", fakes["wkr-b"].calls)
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{StopRemaining: true})
	if err != nil || res.Stopped != 1 || strings.Join(source.stopped, ",") != "sb-vm" {
		t.Fatalf("deadline pass = %+v %v, stopped %v", res, err, source.stopped)
	}
}

// A heartbeat is stale when the target's binary changed since its probe:
// it names the source's format, but the binary there now cannot load it.
// The target's import refuses (its driver checks the binary as it is,
// before the memory file), so the move fails as any refused import does:
// the target's copy is dropped and the placement stays on the source.
func TestSnapshotMoveStaleHeartbeatIsRefusedAtImport(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorkers, cleanup := formatFleet(t, "ldr-fmt-stale", "v9.0.0")
	defer cleanup()
	fakes := setWorkers(fleetWorker{"wkr-b", "v9.0.0", false})
	fakes["wkr-b"].importErr = errors.New("firecracker runtime: import sb-vm: this node's Firecracker writes snapshot format v12.0.0 and cannot load v9.0.0")
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Failed["sb-vm"], "cannot load v9.0.0") || len(res.Moved) != 0 {
		t.Fatalf("pass = %+v", res)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != c.nodeID {
		t.Fatalf("the placement moved on a refused import: %s", owner.NodeID)
	}
	if got := strings.Join(fakes["wkr-b"].calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
		t.Fatalf("target calls: %s", got)
	}
	if got := strings.Join(source.targetFormats, ","); got != "v9.0.0" {
		t.Fatalf("the release named %s", got)
	}
}

// Over the network, a move action carries what is left of the leader's
// deadline, as a duration (clocks differ); a call with no deadline sends
// none, and an in-process peer gets the context itself.
func TestMoveCallSendsTheTimeLeft(t *testing.T) {
	var got []MoveAction
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a MoveAction
		_ = json.NewDecoder(r.Body).Decode(&a)
		got = append(got, a)
		_ = json.NewEncoder(w).Encode(MoveActionResult{Results: map[string]string{"sb": "released"}})
	}))
	defer srv.Close()
	c := &Cluster{nodeID: "self", internalClient: &http.Client{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.peerClients.m.Store("peer", &http.Client{})
	peer := Member{NodeID: "peer", InternalURL: srv.URL}
	ctx, cancel := context.WithTimeout(context.Background(), moveStepTimeout)
	defer cancel()
	a := MoveAction{Action: "release-snapshot", IDs: []string{"sb"}, Target: "b", TargetSnapshotFormat: "v9.0.0"}
	if _, err := c.moveCall(ctx, peer, a); err != nil {
		t.Fatal(err)
	}
	if _, err := c.moveCall(context.Background(), peer, a); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("calls = %d", len(got))
	}
	if ms := got[0].TimeoutMillis; ms <= 0 || ms > moveStepTimeout.Milliseconds() {
		t.Fatalf("the time left sent = %d ms", ms)
	}
	if got[0].TargetSnapshotFormat != "v9.0.0" {
		t.Fatalf("the target format sent = %q", got[0].TargetSnapshotFormat)
	}
	if got[1].TimeoutMillis != 0 {
		t.Fatalf("a call with no deadline sent %d ms", got[1].TimeoutMillis)
	}
	if a.TimeoutMillis != 0 {
		t.Fatal("the caller's action was changed")
	}
}

// The worker runs a remote action within the leader's time: its stop and
// each guest wait see that deadline, not only the end of the request. A
// value past any leader's is capped, and none adds no deadline.
func TestRunMoveActionTakesTheLeadersTime(t *testing.T) {
	h := &fakeSnapshotMoves{}
	release := MoveAction{Action: "release-snapshot", IDs: []string{"sb"}, Target: "b"}
	for _, tc := range []struct {
		name string
		ms   int64
		want time.Duration // 0: no deadline
	}{
		{"the leader's time", 2_000, 2 * time.Second},
		{"a value past any leader's", int64(48 * time.Hour / time.Millisecond), maxMoveActionTimeout},
		{"none", 0, 0},
	} {
		a := release
		a.TimeoutMillis = tc.ms
		start := time.Now()
		if _, err := RunMoveAction(context.Background(), h, a); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		ctx := h.releaseCtx[len(h.releaseCtx)-1]
		dl, ok := ctx.Deadline()
		if tc.want == 0 {
			if ok {
				t.Fatalf("%s: a deadline %s away", tc.name, dl.Sub(start))
			}
			continue
		}
		if !ok || dl.Sub(start) > tc.want+time.Second || dl.Sub(start) < tc.want-time.Second {
			t.Fatalf("%s: deadline %v %s away, want about %s", tc.name, ok, dl.Sub(start), tc.want)
		}
		if ctx.Err() == nil {
			t.Fatalf("%s: the action's context outlives the action", tc.name)
		}
	}
	// A release names the target's format to the handler.
	a := release
	a.TargetSnapshotFormat = " v9.0.0 "
	if _, err := RunMoveAction(context.Background(), h, a); err != nil || h.targetFormats[len(h.targetFormats)-1] != "v9.0.0" {
		t.Fatalf("release = %v, format passed on %q", err, h.targetFormats)
	}
}

// Our own lease carries the snapshot format peers read from /v1/capacity,
// read on each refresh.
func TestRefreshLocalOverlaysSnapshotFormat(t *testing.T) {
	admitter := capacity.New(capacity.HostInfo{CPUCores: 2}, capacity.Limits{}, nil)
	cache := newCapacityLeaseCache("self", admitter, time.Second, nil)
	self := func() capacity.Snapshot {
		cache.refreshLocal(time.Now())
		cache.mu.RLock()
		defer cache.mu.RUnlock()
		return cache.leases["self"].snapshot
	}
	if got := self().FirecrackerSnapshotFormat; got != "" {
		t.Fatalf("a node without a provider reports %q", got)
	}
	format := "v9.0.0"
	c := &Cluster{capacityLeases: cache}
	c.SetLocalSnapshotFormatProvider(func() string { return format })
	if got := self().FirecrackerSnapshotFormat; got != "v9.0.0" {
		t.Fatalf("lease format = %q", got)
	}
	format = "v12.0.0"
	if got := self().FirecrackerSnapshotFormat; got != "v12.0.0" {
		t.Fatalf("a new format must show on the next refresh: %q", got)
	}
	(*Cluster)(nil).SetLocalSnapshotFormatProvider(nil)
	(&Cluster{}).SetLocalSnapshotFormatProvider(nil)
	(*capacityLeaseCache)(nil).SetLocalSnapshotFormatProvider(nil)
}

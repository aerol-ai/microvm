package cluster

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/raft"
)

// Tests for the leader's rollout loop (rollout_driver.go) against a fake
// cluster and fake nodes. The fake host applies every write through a real
// placementFSM, so the transition tables decide exactly as in production.

type fakeRolloutHost struct {
	mu      sync.Mutex
	self    string
	leader  bool
	termV   uint64
	fsm     *placementFSM
	index   uint64
	memberM map[string]Member
	voterL  []string
	servers map[string]bool
	drain   map[string]bool
	drains  []string
	applied uint64
	clock   time.Time
	// oldServer stands for a Raft server too old for the operator flag.
	oldServer bool
	// drainErr, when set, fails a cordon write it returns an error for.
	// It runs with mu held.
	drainErr func(id string, drained bool) error
	// beforeDrain, when set, runs first in every cordon write of the
	// rollout, without mu: a write of its own that lands between the
	// driver's read of the record and its cordon write.
	beforeDrain func(id string, drained bool)
	// log holds every entry applied, in order, for a replay.
	log [][]byte
	// finalFV is the version finalizeTarget answers; 0 is 13.
	finalFV int
}

func newFakeRolloutHost(fsm *placementFSM, self string) *fakeRolloutHost {
	return &fakeRolloutHost{self: self, leader: true, termV: 5, fsm: fsm, memberM: map[string]Member{},
		servers: map[string]bool{}, drain: map[string]bool{}, clock: time.Unix(1_000_000, 0)}
}

func (h *fakeRolloutHost) selfID() string { return h.self }
func (h *fakeRolloutHost) isLeader() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.leader
}
func (h *fakeRolloutHost) term() uint64            { return h.termV }
func (h *fakeRolloutHost) rollout() *RolloutRecord { r, _ := h.fsm.rolloutView(); return r }
func (h *fakeRolloutHost) members() map[string]Member {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]Member{}
	for k, v := range h.memberM {
		out[k] = v
	}
	return out
}
func (h *fakeRolloutHost) voters() []string            { return h.voterL }
func (h *fakeRolloutHost) isRaftServer(id string) bool { return h.servers[id] }
func (h *fakeRolloutHost) drained() map[string]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]bool{}
	for k, v := range h.drain {
		if v {
			out[k] = true
		}
	}
	return out
}
func (h *fakeRolloutHost) appliedIndex() uint64 { return h.applied }

// setDrain is the rollout's own cordon write, through the FSM marked as
// the rollout's, as clusterRolloutHost writes it.
func (h *fakeRolloutHost) setDrain(_ context.Context, id string, d bool) error {
	if h.beforeDrain != nil {
		h.beforeDrain(id, d)
	}
	h.mu.Lock()
	if h.drainErr != nil {
		if err := h.drainErr(id, d); err != nil {
			h.mu.Unlock()
			return err
		}
	}
	verb := "uncordon"
	if d {
		verb = "cordon"
	}
	h.drains = append(h.drains, verb+" "+id)
	h.mu.Unlock()
	return h.writeDrain(id, d, true)
}

// operatorDrain is aerolvm cordon (d) or uncordon on id: a write with no
// rollout mark.
func (h *fakeRolloutHost) operatorDrain(t *testing.T, id string, d bool) {
	t.Helper()
	if err := h.writeDrain(id, d, false); err != nil {
		t.Fatal(err)
	}
}

// writeDrain applies one cordon write through the FSM, then copies the
// FSM's mark into drain: a cordon the FSM keeps stays on.
func (h *fakeRolloutHost) writeDrain(id string, d, rollout bool) error {
	if _, err := h.apply(command{Op: opSetNodeDrainState, NodeID: id, Drained: d, RolloutDrain: rollout}); err != nil {
		return err
	}
	h.mu.Lock()
	h.drain[id] = h.fsm.isNodeDrained(id)
	h.mu.Unlock()
	return nil
}

// setActive writes the active cluster version, as a finalize would.
func (h *fakeRolloutHost) setActive(t *testing.T, fv int) {
	t.Helper()
	if _, err := h.apply(command{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: fv, ExpectFV: h.fsm.activeFVValue(), Release: "v1"}}); err != nil {
		t.Fatal(err)
	}
	if got := h.fsm.activeFVValue(); got != fv {
		t.Fatalf("active version = %d, want %d", got, fv)
	}
}
func (h *fakeRolloutHost) apply(cmd command) (rolloutApplyResult, error) {
	h.mu.Lock()
	h.index++
	idx := h.index
	h.mu.Unlock()
	cmd.StampUnixNano = h.now().UnixNano()
	data, err := encodeCommand(cmd)
	if err != nil {
		return rolloutApplyResult{}, err
	}
	h.mu.Lock()
	h.log = append(h.log, data)
	h.mu.Unlock()
	out := h.fsm.Apply(&raft.Log{Index: idx, Data: data})
	if e, ok := out.(error); ok {
		return rolloutApplyResult{}, e
	}
	res, _ := out.(rolloutApplyResult)
	return res, nil
}
func (h *fakeRolloutHost) nodeUpdate(_ context.Context, u RolloutNodeUpdate) (rolloutApplyResult, error) {
	if !h.isLeader() {
		return rolloutApplyResult{}, ErrNotLeader
	}
	return h.apply(command{Op: opRolloutNode, RolloutNode: &u})
}
func (h *fakeRolloutHost) event(_ context.Context, rc RolloutCommand) (rolloutApplyResult, error) {
	if !h.isLeader() {
		return rolloutApplyResult{}, ErrNotLeader
	}
	return h.apply(command{Op: opRolloutCommand, RolloutCmd: &rc})
}
func (h *fakeRolloutHost) operatorStepsAllowed() bool { return !h.oldServer }
func (h *fakeRolloutHost) finalizeTarget(r *RolloutRecord) (ActiveVersion, error) {
	if h.finalFV > 0 {
		return ActiveVersion{FV: h.finalFV, Release: r.TargetVersion}, nil
	}
	return ActiveVersion{FV: 13, Release: r.TargetVersion}, nil
}
func (h *fakeRolloutHost) now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.clock
}
func (h *fakeRolloutHost) advance(d time.Duration) {
	h.mu.Lock()
	h.clock = h.clock.Add(d)
	h.mu.Unlock()
}
func (h *fakeRolloutHost) setVersion(id, v string) {
	h.mu.Lock()
	m := h.memberM[id]
	m.Version = v
	h.memberM[id] = m
	h.mu.Unlock()
}
func (h *fakeRolloutHost) setAlive(id string, alive bool) {
	h.mu.Lock()
	m := h.memberM[id]
	m.Alive = alive
	h.memberM[id] = m
	h.mu.Unlock()
}

// fakeNode is one node's behaviour.
type fakeNode struct {
	version     string
	stageErr    error
	applyErr    error
	opFails     bool // the upgrader fails and reverts
	neverHealth bool // the new build never answers
	finalizeErr error
	op          string
	opVersion   string
	applies     int
	stages      int
	finalizes   int
	// applyCalls counts every apply call, refused ones too.
	applyCalls int
}

// fakeNodes is rolloutNodeClient over fakeNodes; an apply "restarts" the
// node at once: the next Status reports the new version and gossip shows it.
type fakeNodes struct {
	mu         sync.Mutex
	host       *fakeRolloutHost
	nodes      map[string]*fakeNode
	order      []string
	transfers  []string
	onTransfer func(to string)
	statusErr  error
}

func (f *fakeNodes) node(id string) *fakeNode {
	n := f.nodes[id]
	if n == nil {
		n = &fakeNode{}
		f.nodes[id] = n
	}
	return n
}

func (f *fakeNodes) Step(_ context.Context, m Member, req UpgradeStepRequest) (UpgradeStepResponse, error) {
	f.mu.Lock()
	n := f.node(m.NodeID)
	resp := UpgradeStepResponse{NodeID: m.NodeID, Step: req.Step, Version: n.version, Arch: "amd64"}
	switch req.Step {
	case UpgradeStepStage:
		n.stages++
		err := n.stageErr
		resp.State = UpgradeNodeStaged
		resp.Installed = map[string]string{"sandboxd": "prev-" + n.version, "toolboxd": "prevt-" + n.version}
		f.mu.Unlock()
		return resp, err
	case UpgradeStepApply:
		n.applyCalls++
		if n.applyErr != nil {
			err := n.applyErr
			f.mu.Unlock()
			return resp, err
		}
		if n.op == req.Op {
			resp.State = UpgradeNodeStarted
			f.mu.Unlock()
			return resp, nil
		}
		n.applies++
		n.op, n.opVersion = req.Op, req.Version
		f.order = append(f.order, req.Direction+":"+m.NodeID)
		resp.State, resp.Op = UpgradeNodeStarted, req.Op
		upgraded := !n.opFails && !n.neverHealth
		if upgraded {
			n.version = req.Version
		}
		f.mu.Unlock()
		if upgraded {
			f.host.setVersion(m.NodeID, req.Version)
		}
		return resp, nil
	default:
		n.finalizes++
		err := n.finalizeErr
		resp.State = UpgradeNodeMigrated
		f.mu.Unlock()
		return resp, err
	}
}

func (f *fakeNodes) Status(_ context.Context, m Member, op string) (UpgradeNodeStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return UpgradeNodeStatus{}, f.statusErr
	}
	n := f.node(m.NodeID)
	st := UpgradeNodeStatus{NodeID: m.NodeID, Version: n.version, AppliedIndex: f.host.appliedIndex(), Op: op}
	if op != "" && op == n.op {
		st.OpFound, st.OpVersion = true, n.opVersion
		st.OpPhase = string(nodeupgrade.PhaseDone)
		if n.opFails {
			st.OpPhase, st.OpError = string(nodeupgrade.PhaseFailed), "health check failed"
		}
		if n.neverHealth {
			st.OpPhase = string(nodeupgrade.PhaseStarting)
		}
	}
	return st, nil
}

func (f *fakeNodes) TransferLeadership(_ context.Context, to Member) error {
	f.mu.Lock()
	f.transfers = append(f.transfers, to.NodeID)
	cb := f.onTransfer
	f.mu.Unlock()
	if cb != nil {
		cb(to.NodeID)
	}
	return nil
}

func (f *fakeNodes) applyOrder() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.order...)
}

// rolloutRig is a cluster of servers, ingress nodes and workers on v1.
type rolloutRig struct {
	t      *testing.T
	fsm    *placementFSM
	host   *fakeRolloutHost
	nodes  *fakeNodes
	driver *rolloutDriver
}

func newRolloutRig(t *testing.T, servers, ingress, workers int) *rolloutRig {
	fsm := newPlacementFSM()
	host := newFakeRolloutHost(fsm, "s1")
	nodes := &fakeNodes{host: host, nodes: map[string]*fakeNode{}}
	add := func(id, role string, server bool) {
		host.memberM[id] = Member{NodeID: id, Role: role, Alive: true, Version: "v1", Arch: "amd64", InternalURL: "https://" + id}
		nodes.nodes[id] = &fakeNode{version: "v1"}
		if server {
			host.servers[id] = true
			host.voterL = append(host.voterL, id)
		}
	}
	for i := 1; i <= servers; i++ {
		add(fmt.Sprintf("s%d", i), "server", true)
	}
	for i := 1; i <= ingress; i++ {
		add(fmt.Sprintf("i%d", i), "ingress", false)
	}
	for i := 1; i <= workers; i++ {
		add(fmt.Sprintf("w%d", i), "worker", false)
	}
	d := newRolloutDriver(host, nodes, nil)
	d.inline = true
	d.applyResendAfter = time.Hour
	return &rolloutRig{t: t, fsm: fsm, host: host, nodes: nodes, driver: d}
}

// start writes a rollout to v2 the way ApplyRollout builds it.
func (g *rolloutRig) start(edit func(r *RolloutRecord)) *RolloutRecord {
	g.t.Helper()
	r := &RolloutRecord{
		ID: "r1", TargetVersion: "v2", PreviousVersion: "v1", Source: upgradewire.SourceUpload, Caller: "pat:op", Batch: "10%",
		NodeTimeoutNanos: int64(10 * time.Minute), AllowUnversioned: true,
		Files: map[string]string{"sandboxd_linux_amd64": strings.Repeat("a", 64), "toolboxd_linux_amd64": strings.Repeat("b", 64)},
		Nodes: map[string]*RolloutNodeRecord{},
	}
	if edit != nil {
		edit(r)
	}
	// As buildRollout does (TestBuildRolloutTakesEveryRaftServerButDeletedOnes
	// and TestBuildRolloutTakesTheScopesHalf pin it): a deleted node is
	// left out, so is a node outside the scope, and every Raft server
	// gossip no longer lists is added, as a server it knows nothing more
	// of.
	denied := g.fsm.deniedNodeSet()
	var members []rolloutMember
	for _, id := range sortedMemberIDs(g.host.memberM) {
		m := g.host.memberM[id]
		if tier := rolloutTierOf(m, g.host.servers[id]); !denied[id] && scopeHoldsTier(r.Scope, tier) {
			members = append(members, rolloutMember{Member: m, tier: tier})
		}
	}
	for _, id := range slices.Sorted(maps.Keys(g.host.servers)) {
		if _, ok := g.host.memberM[id]; !ok && !denied[id] && scopeHoldsTier(r.Scope, rolloutTierServer) {
			m := Member{NodeID: id, Role: "server"}
			members = append(members, rolloutMember{Member: m, tier: rolloutTierOf(m, true)})
		}
	}
	if err := orderRolloutNodes(r, members, g.host.self, len(g.host.voterL) == 1); err != nil {
		g.t.Fatal(err)
	}
	for id, n := range r.Nodes {
		n.WasCordoned = g.host.drain[id]
	}
	res, err := g.host.event(context.Background(), RolloutCommand{Event: evApply, New: r, Target: r.TargetVersion})
	if err != nil || res.Verdict.Outcome != outcomeNew {
		g.t.Fatalf("start = %+v %v", res, err)
	}
	return res.Rollout
}

// run ticks until the rollout reaches one of states, or fails the test.
func (g *rolloutRig) run(states ...string) *RolloutRecord {
	g.t.Helper()
	for i := 0; i < 200; i++ {
		g.driver.tick(context.Background())
		r := g.host.rollout()
		if r != nil && containsState(states, r.State) {
			return r
		}
	}
	r := g.host.rollout()
	g.t.Fatalf("rollout never reached %v: %s %s", states, r.State, describeNodes(r))
	return nil
}

func describeNodes(r *RolloutRecord) string {
	var parts []string
	for _, n := range r.sortedNodes() {
		parts = append(parts, fmt.Sprintf("%s=%s(%s)", n.NodeID, n.State, n.Error))
	}
	return strings.Join(parts, " ")
}

func TestRolloutDriverFullUpgradeWithLeaderHandOff(t *testing.T) {
	g := newRolloutRig(t, 3, 1, 5)
	g.host.drain["w3"] = true // cordoned by the operator before the rollout
	g.start(func(r *RolloutRecord) { r.Batch = "2"; r.Hold = true })
	// s1 is this leader: when only it is left among the servers it hands
	// off, and the new leader (s2, already upgraded) finishes the job.
	g.nodes.onTransfer = func(to string) {
		g.host.mu.Lock()
		g.host.leader = false
		g.host.mu.Unlock()
	}
	r := g.run(upgradewire.StateRunning)
	g.run(upgradewire.StateRunning)
	for i := 0; i < 30 && len(g.nodes.transfers) == 0; i++ {
		g.driver.tick(context.Background())
	}
	if len(g.nodes.transfers) != 1 || g.nodes.transfers[0] != "s2" {
		t.Fatalf("transfers = %v, want one hand-off to an upgraded server", g.nodes.transfers)
	}
	// The new leader resumes from the record alone.
	newHost := newFakeRolloutHost(g.fsm, "s2")
	newHost.memberM, newHost.voterL, newHost.servers, newHost.drain, newHost.index = g.host.memberM, g.host.voterL, g.host.servers, g.host.drain, g.host.index
	newHost.clock = g.host.clock
	g.nodes.host = newHost
	g.host = newHost
	g.driver = newRolloutDriver(newHost, g.nodes, nil)
	g.driver.inline = true
	r = g.run(upgradewire.StateDone)
	if describeNodes(r) == "" || len(r.nodesIn(upgradewire.NodeDone)) != 9 {
		t.Fatalf("done with %s", describeNodes(r))
	}
	want := []string{"upgrade:s2", "upgrade:s3", "upgrade:s1", "upgrade:i1", "upgrade:w1", "upgrade:w2", "upgrade:w3", "upgrade:w4", "upgrade:w5"}
	if got := g.nodes.applyOrder(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("apply order = %v\nwant %v", got, want)
	}
	for id, n := range g.nodes.nodes {
		if n.applies != 1 || n.stages != 1 {
			t.Fatalf("%s: %d applies, %d stages, want one each", id, n.applies, n.stages)
		}
	}
	// Batches of 2; every worker cordoned before its restart, and given its
	// own mark back after: w3 stays cordoned.
	if r.Nodes["w1"].Batch != 1 || r.Nodes["w3"].Batch != 2 || r.Nodes["w5"].Batch != 3 {
		t.Fatalf("batches %d %d %d", r.Nodes["w1"].Batch, r.Nodes["w3"].Batch, r.Nodes["w5"].Batch)
	}
	if !g.host.drain["w3"] || g.host.drain["w1"] || g.host.drain["w5"] {
		t.Fatalf("cordon marks after the rollout = %v", g.host.drain)
	}
	if r.PrevFiles["sandboxd_linux_amd64"] != "prev-v1" {
		t.Fatalf("prev files = %v", r.PrevFiles)
	}
	// Held: done stays done until finalize.
	for i := 0; i < 3; i++ {
		g.driver.tick(context.Background())
	}
	if g.host.rollout().State != upgradewire.StateDone {
		t.Fatal("a held rollout finalized by itself")
	}
}

func TestRolloutDriverWorkerCordonedBeforeRestart(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.host.voterL = []string{"s1", "x", "y"} // three voters, so s1 is not alone
	g.host.memberM["x"] = Member{NodeID: "x", Alive: true, Role: "server", Version: "v2"}
	g.host.memberM["y"] = Member{NodeID: "y", Alive: true, Role: "server", Version: "v2"}
	g.host.servers["x"], g.host.servers["y"] = true, true
	g.start(func(r *RolloutRecord) { r.Batch = "100%" })
	g.nodes.onTransfer = func(to string) { g.host.self = to }
	g.run(upgradewire.StateRunning)
	for i := 0; i < 20 && g.nodes.nodes["w1"].applies == 0; i++ {
		g.driver.tick(context.Background())
	}
	got := strings.Join(g.host.drains, ",")
	if !strings.Contains(got, "cordon w1") || !strings.Contains(got, "cordon w2") {
		t.Fatalf("drains = %s, want the batch cordoned", got)
	}
}

func TestRolloutDriverAutoFinalize(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true })
	r := g.run(upgradewire.StateFinalized)
	if g.fsm.activeFVValue() != 13 {
		t.Fatalf("active fv = %d", g.fsm.activeFVValue())
	}
	for id, n := range g.nodes.nodes {
		if n.finalizes != 1 || !r.Nodes[id].Migrated {
			t.Fatalf("%s finalized %d times, migrated %v", id, n.finalizes, r.Nodes[id].Migrated)
		}
	}
	// One voter: ingress and workers first, the server last (eng D8).
	if got := g.nodes.applyOrder(); got[len(got)-1] != "upgrade:s1" {
		t.Fatalf("one-voter order = %v", got)
	}
}

// A managed cell in two halves on the leader's walk
// (rolloutScopeFSMOpsVersion): the servers-only rollout restarts no
// worker, adopts no worker that joins meanwhile, and its finalize leaves
// the active version alone; then the data plane's rollout to the same
// target walks the workers only, adopts no server, and its finalize
// commits the version.
func TestRolloutDriverWalksOneHalf(t *testing.T) {
	g := newRolloutRig(t, 1, 1, 2)
	g.host.setActive(t, rolloutScopeFSMOpsVersion)
	g.host.finalFV = rolloutScopeFSMOpsVersion + 1
	join := func(id, role string, server bool) {
		g.host.memberM[id] = Member{NodeID: id, Role: role, Alive: true, Version: "v1", Arch: "amd64", InternalURL: "https://" + id}
		g.nodes.nodes[id] = &fakeNode{version: "v1"}
		if server {
			g.host.servers[id] = true
		}
	}
	g.start(func(r *RolloutRecord) { r.Scope, r.AllowDowntime = upgradewire.ScopeServers, true })
	join("w9", "worker", false)
	r := g.run(upgradewire.StateFinalized)
	if got := describeNodes(r); r.Nodes["w9"] != nil || len(r.Nodes) != 1 {
		t.Fatalf("servers-only rollout holds %s", got)
	}
	// The leader never offers the worker at all: the FSM would refuse it,
	// but each offer is a Raft entry, one per tick for as long as the
	// rollout runs.
	for _, raw := range g.host.log {
		if cmd, err := decodeCommand(raw); err == nil && cmd.RolloutNode != nil && cmd.RolloutNode.Add != nil && cmd.RolloutNode.NodeID == "w9" {
			t.Fatalf("the leader offered the worker to a servers-only rollout: %+v", cmd.RolloutNode)
		}
	}
	for _, id := range []string{"i1", "w1", "w2", "w9"} {
		if n := g.nodes.nodes[id]; n.applies != 0 || n.version != "v1" {
			t.Fatalf("%s was moved by a servers-only rollout: %+v", id, n)
		}
	}
	if a, _ := g.fsm.activeVersionView(); a.FV != rolloutScopeFSMOpsVersion || a.RolloutID != "" {
		t.Fatalf("a servers-only finalize moved the active version: %+v", a)
	}

	// The data plane's half, to the target the servers already run.
	res, err := g.host.event(context.Background(), RolloutCommand{Event: evApply, Target: "v2", New: &RolloutRecord{
		ID: "r2", TargetVersion: "v2", PreviousVersion: "v1", Source: upgradewire.SourceUpload, Caller: "pat:op", Batch: "100%",
		NodeTimeoutNanos: int64(10 * time.Minute), AllowUnversioned: true, Scope: upgradewire.ScopeDataPlane, Files: r.Files,
		Nodes: map[string]*RolloutNodeRecord{
			"i1": {NodeID: "i1", Tier: rolloutTierIngress, Arch: "amd64", State: upgradewire.NodePending, Order: 1},
			"w1": {NodeID: "w1", Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodePending, Order: 2, Batch: 1},
		},
	}})
	if err != nil || res.Verdict.Outcome != outcomeNew {
		t.Fatalf("data-plane apply = %+v %v", res, err)
	}
	join("s9", "server", true)
	r = g.run(upgradewire.StateFinalized)
	if r.ID != "r2" || r.Nodes["s9"] != nil || r.Nodes["w9"] == nil || r.Nodes["w2"] == nil {
		t.Fatalf("data-plane rollout holds %s", describeNodes(r))
	}
	if n := g.nodes.nodes["s9"]; n.applies != 0 {
		t.Fatalf("a data-plane rollout moved a server: %+v", n)
	}
	if a, _ := g.fsm.activeVersionView(); a.FV != rolloutScopeFSMOpsVersion+1 || a.RolloutID != "r2" {
		t.Fatalf("the data plane's finalize did not commit the version: %+v", a)
	}
}

func TestRolloutDriverStageFailureStopsBeforeAnyRestart(t *testing.T) {
	g := newRolloutRig(t, 3, 1, 3)
	g.nodes.nodes["w2"].stageErr = &UpgradeStepError{Status: http.StatusUnprocessableEntity, Reason: "not enough free space"}
	g.start(nil)
	r := g.run(upgradewire.StateFailed)
	if r.Nodes["w2"].State != upgradewire.NodeFailed || !strings.Contains(r.Error, "not enough free space") {
		t.Fatalf("failed rollout = %+v %s", r.Error, describeNodes(r))
	}
	if got := g.nodes.applyOrder(); len(got) != 0 {
		t.Fatalf("nodes restarted after a stage failure: %v", got)
	}
	// Servers staged first: every server's stage ran before any worker's.
	if g.nodes.nodes["s1"].stages != 1 || g.nodes.nodes["w1"].stages > 1 {
		t.Fatal("stage counts")
	}
	// Fixed, apply again: back to staging, and it finishes.
	g.nodes.nodes["w2"].stageErr = nil
	res, _ := g.host.event(context.Background(), RolloutCommand{Event: evApply, Target: "v2"})
	if res.Verdict.Outcome != outcomeRestage {
		t.Fatalf("apply again = %+v", res.Verdict)
	}
	g.nodes.onTransfer = func(to string) { g.host.self = to }
	g.run(upgradewire.StateFinalized)
}

func TestRolloutDriverPauseAfterAndResume(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 5)
	g.start(func(r *RolloutRecord) { r.PauseAfter = 2; r.Batch = "3"; r.AllowDowntime = true; r.Hold = true })
	r := g.run(upgradewire.StatePaused)
	if r.workersDone() != 2 || r.Nodes["w1"].Batch != 1 || r.Nodes["w3"].Batch != 2 {
		t.Fatalf("paused after %d workers, batches %s", r.workersDone(), describeNodes(r))
	}
	for i := 0; i < 5; i++ {
		g.driver.tick(context.Background())
	}
	if r := g.host.rollout(); r.workersDone() != 2 {
		t.Fatalf("a paused rollout kept going: %s", describeNodes(r))
	}
	if res, _ := g.host.event(context.Background(), RolloutCommand{Event: evResume, RolloutID: "r1"}); res.Rollout.State != upgradewire.StateRunning {
		t.Fatalf("resume = %+v", res.Verdict)
	}
	r = g.run(upgradewire.StateDone)
	if r.workersDone() != 5 || !r.Paused {
		t.Fatalf("after resume %s", describeNodes(r))
	}
}

func TestRolloutDriverStopFinishesInFlightOnly(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.nodes.nodes["w1"].neverHealth = true
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
	g.run(upgradewire.StateRunning)
	for i := 0; i < 10 && g.nodes.nodes["w1"].applies == 0; i++ {
		g.driver.tick(context.Background())
	}
	g.host.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "r1"})
	g.nodes.mu.Lock()
	g.nodes.nodes["w1"].neverHealth = false
	g.nodes.nodes["w1"].version = "v2"
	g.nodes.mu.Unlock()
	g.host.setVersion("w1", "v2")
	for i := 0; i < 5; i++ {
		g.driver.tick(context.Background())
	}
	r := g.host.rollout()
	if r.State != upgradewire.StateStopped || r.Nodes["w1"].State != upgradewire.NodeDone || g.nodes.nodes["w2"].applies != 0 {
		t.Fatalf("stopped rollout: %s, w2 applies %d", describeNodes(r), g.nodes.nodes["w2"].applies)
	}
}

func TestRolloutDriverDownWorkerSkippedThenCaughtUp(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 3)
	g.host.setAlive("w2", false)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true })
	r := g.run(upgradewire.StateDone)
	if r.Nodes["w2"].State != upgradewire.NodeSkipped || !g.host.drain["w2"] {
		t.Fatalf("down worker: %s, cordoned %v", describeNodes(r), g.host.drain["w2"])
	}
	// Not finalized while it is skipped.
	for i := 0; i < 3; i++ {
		g.driver.tick(context.Background())
	}
	if g.host.rollout().State != upgradewire.StateDone {
		t.Fatal("finalized with a skipped node")
	}
	if v := decideRollout(g.host.rollout(), rolloutEvent{Kind: evFinalize}); v.Code != upgradewire.ErrCodeSkippedNodes {
		t.Fatalf("finalize = %+v", v)
	}
	// It comes back: staged, upgraded, uncordoned, then auto-finalize.
	g.host.setAlive("w2", true)
	r = g.run(upgradewire.StateFinalized)
	if g.nodes.nodes["w2"].applies != 1 || g.host.drain["w2"] {
		t.Fatalf("caught up %d times, cordoned %v", g.nodes.nodes["w2"].applies, g.host.drain["w2"])
	}
	_ = r
}

func TestRolloutDriverQuorumBlocksServerRestart(t *testing.T) {
	g := newRolloutRig(t, 3, 0, 1)
	g.host.setAlive("s3", false)
	g.start(nil)
	r := g.run(upgradewire.StateFailed)
	if !strings.Contains(r.Error, "s3") || r.Nodes["s2"].State != upgradewire.NodeFailed || r.Nodes["s3"].State != upgradewire.NodeSkipped {
		t.Fatalf("quorum failure: %q %s", r.Error, describeNodes(r))
	}
	if got := g.nodes.applyOrder(); len(got) != 0 {
		t.Fatalf("a server restarted without a majority: %v", got)
	}
}

func TestRolloutDriverNodeTimeoutFailsRollout(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.nodes.nodes["w1"].neverHealth = true
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.NodeTimeoutNanos = int64(time.Minute) })
	g.run(upgradewire.StateRunning)
	for i := 0; i < 10 && g.nodes.nodes["w1"].applies == 0; i++ {
		g.driver.tick(context.Background())
	}
	g.driver.tick(context.Background())
	if g.host.rollout().State != upgradewire.StateRunning {
		t.Fatal("failed before the deadline")
	}
	g.host.advance(2 * time.Minute)
	r := g.run(upgradewire.StateFailed)
	if !strings.Contains(r.Nodes["w1"].Error, "within 1m0s") {
		t.Fatalf("timeout error = %q", r.Nodes["w1"].Error)
	}
}

func TestRolloutDriverUpgraderFailureAndRollback(t *testing.T) {
	g := newRolloutRig(t, 1, 1, 2)
	g.nodes.nodes["w2"].opFails = true
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
	r := g.run(upgradewire.StateFailed)
	if r.Nodes["w2"].State != upgradewire.NodeFailed || !strings.Contains(r.Nodes["w2"].Error, "put the previous files back") {
		t.Fatalf("w2 = %+v", r.Nodes["w2"])
	}
	if g.host.drain["w2"] {
		t.Fatal("a failed node stays cordoned")
	}
	res, _ := g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"})
	if res.Rollout.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback = %+v", res.Verdict)
	}
	r = g.run(upgradewire.StateRolledBack)
	got := g.nodes.applyOrder()
	// Workers first, then ingress; nodes still on v1 need no restart.
	back := []string{}
	for _, s := range got {
		if strings.HasPrefix(s, "rollback:") {
			back = append(back, s)
		}
	}
	if strings.Join(back, ",") != "rollback:w1,rollback:i1" {
		t.Fatalf("rollback restarts = %v (all %v)", back, got)
	}
	for _, n := range r.sortedNodes() {
		if n.State != upgradewire.NodeDone {
			t.Fatalf("after rollback %s", describeNodes(r))
		}
	}
	for id, m := range g.host.memberM {
		if m.Version != "v1" {
			t.Fatalf("%s runs %s after the rollback", id, m.Version)
		}
	}
}

func TestRolloutDriverRollbackOrderReverse(t *testing.T) {
	g := newRolloutRig(t, 1, 1, 2)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true })
	g.run(upgradewire.StateDone)
	g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"})
	g.run(upgradewire.StateRolledBack)
	var back []string
	for _, s := range g.nodes.applyOrder() {
		if strings.HasPrefix(s, "rollback:") {
			back = append(back, strings.TrimPrefix(s, "rollback:"))
		}
	}
	if strings.Join(back, ",") != "w1,w2,i1,s1" {
		t.Fatalf("rollback order = %v, want workers, ingress, then the server", back)
	}
}

func TestRolloutDriverRemoteUpgradeOffIsManual(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.nodes.nodes["w1"].stageErr = &UpgradeStepError{Status: http.StatusConflict, Code: upgradewire.ErrCodeRemoteUpgradeDisabled, Reason: "off"}
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true })
	g.run(upgradewire.StateRunning)
	for i := 0; i < 10; i++ {
		g.driver.tick(context.Background())
	}
	r := g.host.rollout()
	n := r.Nodes["w1"]
	if n.State != upgradewire.NodeManual || !strings.Contains(n.ManualCommand, "sudo sandboxd upgrade node v2") || !strings.Contains(n.ManualCommand, "--sha256") {
		t.Fatalf("manual node = %+v", n)
	}
	if r.State == upgradewire.StateDone {
		t.Fatal("done while a node is manual")
	}
	// Waiting on the operator writes nothing: all_done is refused by the
	// transition function before it becomes a Raft entry.
	writes := g.host.index
	for i := 0; i < 5; i++ {
		g.driver.tick(context.Background())
	}
	if g.host.index != writes {
		t.Fatalf("a rollout waiting on a manual node wrote %d entries in 5 ticks", g.host.index-writes)
	}
	g.driver.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "an-old-rollout"})
	if g.host.index != writes {
		t.Fatal("an event for a replaced rollout was written")
	}
	// The operator runs the command: the node reports v2 and is done.
	g.host.setVersion("w1", "v2")
	g.run(upgradewire.StateDone)
}

func TestRolloutDriverNewLeaderNeverUpgradesTwice(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.nodes.nodes["w1"].neverHealth = true
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true })
	g.run(upgradewire.StateRunning)
	for i := 0; i < 10 && g.nodes.nodes["w1"].applies == 0; i++ {
		g.driver.tick(context.Background())
	}
	// A new leader with no memory of the call: the node reports its op, so
	// it is followed, never started again.
	d2 := newRolloutDriver(g.host, g.nodes, nil)
	d2.inline, d2.applyResendAfter = true, 0
	for i := 0; i < 5; i++ {
		d2.tick(context.Background())
	}
	if g.nodes.nodes["w1"].applies != 1 {
		t.Fatalf("w1 applies = %d", g.nodes.nodes["w1"].applies)
	}
	// An op that never reached the node (the old leader died between the
	// record and the call) is sent again, with the same op ID.
	g.nodes.mu.Lock()
	g.nodes.nodes["w1"].op = ""
	g.nodes.nodes["w1"].neverHealth = false
	g.nodes.mu.Unlock()
	g.host.advance(time.Second)
	d2.tick(context.Background())
	g.driver = d2
	g.run(upgradewire.StateFinalized)
	if g.nodes.nodes["w1"].applies != 2 || g.nodes.nodes["w1"].op != rolloutOpID(g.host.rollout()) {
		t.Fatalf("resent apply: %+v", g.nodes.nodes["w1"])
	}
}

func TestRolloutDriverAdoptsJoinedNode(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true })
	g.host.memberM["w7"] = Member{NodeID: "w7", Role: "worker", Alive: true, Version: "v1"}
	g.host.memberM["w8"] = Member{NodeID: "w8", Role: "worker", Alive: true, Version: "v2"}
	g.nodes.nodes["w7"] = &fakeNode{version: "v1"}
	g.nodes.nodes["w8"] = &fakeNode{version: "v2"}
	g.driver.tick(context.Background())
	r := g.host.rollout()
	if r.Nodes["w7"] == nil || r.Nodes["w7"].State != upgradewire.NodePending || r.Nodes["w8"].State != upgradewire.NodeDone || !g.host.drain["w7"] {
		t.Fatalf("adopted: %s", describeNodes(r))
	}
	r = g.run(upgradewire.StateDone)
	if g.nodes.nodes["w7"].applies != 1 || g.nodes.nodes["w8"].applies != 0 || g.host.drain["w7"] {
		t.Fatalf("joined nodes: %s", describeNodes(r))
	}
}

// R9: a node whose one-way migrations fail stays cordoned and shows the
// error, and the rollout stays finalizing. The leader retries it with a
// growing wait and writes only what changed, not about three Raft entries
// per failing node every two-second tick; once the node succeeds it gets
// its own cordon mark back.
func TestRolloutDriverFinalizeMigrationFailure(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.nodes.nodes["w1"].finalizeErr = &UpgradeStepError{Status: http.StatusInternalServerError, Reason: "disk I/O"}
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true })
	g.run(upgradewire.StateFinalizing)
	g.driver.tick(context.Background())
	writes, cordons := g.host.index, len(g.host.drains)
	for i := 0; i < 10; i++ {
		g.driver.tick(context.Background())
	}
	r := g.host.rollout()
	if r.State != upgradewire.StateFinalizing || !strings.Contains(r.Nodes["w1"].Error, "disk I/O") || !g.host.drain["w1"] {
		t.Fatalf("finalize failure: %s cordon %v", describeNodes(r), g.host.drain["w1"])
	}
	if g.host.index != writes || len(g.host.drains) != cordons || g.nodes.nodes["w1"].finalizes != 1 {
		t.Fatalf("10 more ticks wrote %d entries and %d cordons, and ran the migrations %d times; want none, none and once",
			g.host.index-writes, len(g.host.drains)-cordons, g.nodes.nodes["w1"].finalizes)
	}
	// The retry waits grow: 10 s, then 20 s.
	g.host.advance(11 * time.Second)
	g.driver.tick(context.Background())
	g.host.advance(11 * time.Second)
	g.driver.tick(context.Background())
	if n := g.nodes.nodes["w1"].finalizes; n != 2 || g.host.index != writes {
		t.Fatalf("after the first wait: %d runs, %d new writes; want 2 runs and no write (same error)", n, g.host.index-writes)
	}
	g.nodes.nodes["w1"].finalizeErr = nil
	g.host.advance(10 * time.Second)
	r = g.run(upgradewire.StateFinalized)
	if g.host.drain["w1"] || r.Nodes["w1"].Error != "" {
		t.Fatalf("a node that later succeeded: cordoned %v, %s", g.host.drain["w1"], describeNodes(r))
	}
}

func TestRolloutDriverStagingTimeout(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.nodes.nodes["w1"].stageErr = errors.New("connection refused")
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.NodeTimeoutNanos = int64(time.Minute) })
	for i := 0; i < 5; i++ {
		g.driver.tick(context.Background())
	}
	if g.host.rollout().State != upgradewire.StateStaging {
		t.Fatal("a retryable stage error failed staging early")
	}
	g.host.advance(2 * time.Minute)
	r := g.run(upgradewire.StateFailed)
	if !strings.Contains(r.Nodes["w1"].Error, "did not stage") {
		t.Fatalf("w1 = %+v", r.Nodes["w1"])
	}
}

func TestRolloutDriverIdleAndNotLeader(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.driver.tick(context.Background()) // no rollout: nothing
	g.start(nil)
	g.host.leader = false
	g.driver.tick(context.Background())
	if g.nodes.nodes["s1"].stages != 0 {
		t.Fatal("a follower drove the rollout")
	}
}

func TestRolloutDriverHelpers(t *testing.T) {
	if !stepRetryable(errors.New("dial tcp")) || stepRetryable(nil) || stepRetryable(&UpgradeStepError{Status: 422}) ||
		!stepRetryable(&UpgradeStepError{Status: 503}) || !stepRetryable(&UpgradeStepError{Code: upgradeCodeNotLeader}) {
		t.Fatal("stepRetryable")
	}
	if stepCode(errors.New("x")) != "" || stepCode(&UpgradeStepError{Code: "c"}) != "c" {
		t.Fatal("stepCode")
	}
	if prevFiles(nil, "amd64", nil) != nil || prevFiles(map[string]string{"a": "b"}, "", nil) != nil {
		t.Fatal("prevFiles")
	}
	// Only binaries the target replaces count for a rollback.
	got := prevFiles(map[string]string{"sandboxd": "s", "toolboxd": "t", "caddy": "c"}, "arm64",
		map[string]string{"sandboxd_linux_arm64": "x", "toolboxd": "y", "release.json": "z"})
	if len(got) != 2 || got["sandboxd_linux_arm64"] != "s" || got["toolboxd_linux_arm64"] != "t" || got["caddy_linux_arm64"] != "" {
		t.Fatalf("prevFiles = %v", got)
	}
	if prevFiles(map[string]string{"caddy": "c"}, "amd64", map[string]string{"sandboxd": "x"}) != nil {
		t.Fatal("prevFiles kept a binary the target does not replace")
	}
	if !majorityUp([]string{"a", "b", "c"}, "b", "a", map[string]Member{"c": {Alive: true}}) ||
		majorityUp([]string{"a", "b", "c"}, "b", "a", map[string]Member{}) {
		t.Fatal("majorityUp")
	}
	r := &RolloutRecord{ID: "r", Attempt: 2, Direction: upgradewire.DirectionRollback}
	if rolloutOpID(r) != "r-b2" || targetOf(&RolloutRecord{TargetVersion: "t", PreviousVersion: "p", Direction: upgradewire.DirectionRollback}) != "p" {
		t.Fatal("op id / target")
	}
	ids := sortedMemberIDs(map[string]Member{"b": {}, "a": {}})
	if !sort.StringsAreSorted(ids) {
		t.Fatal("sorted member ids")
	}
	d := newRolloutDriver(nil, nil, nil)
	d.logf("x")
	d.warnf("x")
	if !d.claim("n") || d.claim("n") || !d.busy("n") {
		t.Fatal("claim")
	}
	d.release("n")
}

// upgradingNode runs the rig until id is upgrading and its upgrader runs
// without an end (neverHealth).
func (g *rolloutRig) upgradingNode(id string) {
	g.t.Helper()
	g.nodes.nodes[id].neverHealth = true
	g.run(upgradewire.StateRunning)
	for i := 0; i < 20 && g.nodes.nodes[id].applies == 0; i++ {
		g.driver.tick(context.Background())
	}
	if r := g.host.rollout(); r.Nodes[id].State != upgradewire.NodeUpgrading {
		g.t.Fatalf("%s never upgraded: %s", id, describeNodes(r))
	}
}

// finishUpgrade makes id's upgrader end: on v2, or reverted to v1.
func (g *rolloutRig) finishUpgrade(id string, ok bool) {
	g.nodes.mu.Lock()
	n := g.nodes.nodes[id]
	n.neverHealth = false
	n.opFails = !ok
	if ok {
		n.version = "v2"
	}
	g.nodes.mu.Unlock()
	if ok {
		g.host.setVersion(id, "v2")
	}
}

// R4: apply again after a stop keeps a node that is mid-restart upgrading,
// with its deadline, so the dead-owner loop never fails it over; the new
// pass follows its old op to the end and never restarts it a second time.
func TestRolloutDriverRestageFollowsNodeStillUpgrading(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
	g.upgradingNode("w1")
	g.host.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "r1"})
	if res, _ := g.host.event(context.Background(), RolloutCommand{Event: evApply, Target: "v2"}); res.Verdict.Outcome != outcomeRestage {
		t.Fatalf("apply again = %+v", res.Verdict)
	}
	for i := 0; i < 5; i++ {
		g.driver.tick(context.Background())
	}
	r := g.host.rollout()
	if _, ok := g.fsm.upgradingDeadline("w1"); !ok || r.State != upgradewire.StateStaging {
		t.Fatalf("restage lost w1's restart: %s %s", r.State, describeNodes(r))
	}
	g.finishUpgrade("w1", true)
	r = g.run(upgradewire.StateFinalized)
	if g.nodes.nodes["w1"].applies != 1 || r.Nodes["w1"].State != upgradewire.NodeDone || g.host.drain["w1"] {
		t.Fatalf("w1 restarted %d times, %s, cordoned %v", g.nodes.nodes["w1"].applies, describeNodes(r), g.host.drain["w1"])
	}
}

// R4: a rollback keeps a node that is mid-upgrade upgrading. While its
// upgrader runs, the node still answers on the old version, which is the
// rollback's target; it must not count as rolled back then. Once the
// upgrade ends on the new version, the node is rolled back like the rest.
func TestRolloutDriverRollbackFollowsNodeStillUpgrading(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
	g.upgradingNode("w1")
	g.host.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "r1"})
	if res, _ := g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback = %+v", res.Verdict)
	}
	for i := 0; i < 5; i++ {
		g.driver.tick(context.Background())
	}
	r := g.host.rollout()
	if _, ok := g.fsm.upgradingDeadline("w1"); !ok || r.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback lost w1's restart: %s %s", r.State, describeNodes(r))
	}
	g.finishUpgrade("w1", true)
	r = g.run(upgradewire.StateRolledBack)
	if g.nodes.nodes["w1"].applies != 2 || g.host.memberM["w1"].Version != "v1" {
		t.Fatalf("w1: %d restarts, runs %s; want the upgrade then the rollback (%s)", g.nodes.nodes["w1"].applies, g.host.memberM["w1"].Version, describeNodes(r))
	}
}

// R4 with R12: a restart the leader marked but that never started (the
// stop landed first, so the node refused it) goes back to pending once the
// leader is sure nothing runs, with its own cordon mark back.
func TestRolloutDriverStopReturnsUnstartedRestart(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.nodes.nodes["w1"].applyErr = &UpgradeStepError{Status: http.StatusConflict, Code: upgradewire.ErrCodeRolloutConflict, Reason: "stopped"}
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
	g.run(upgradewire.StateRunning)
	for i := 0; i < 20 && g.host.rollout().Nodes["w1"].State != upgradewire.NodeUpgrading; i++ {
		g.driver.tick(context.Background())
	}
	g.host.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "r1"})
	g.driver.tick(context.Background())
	if n := g.host.rollout().Nodes["w1"]; n.State != upgradewire.NodeUpgrading {
		t.Fatalf("w1 left upgrading before the leader could be sure: %+v", n)
	}
	g.host.advance(3 * time.Minute)
	g.driver.tick(context.Background())
	r := g.host.rollout()
	if n := r.Nodes["w1"]; n.State != upgradewire.NodePending || n.Op != "" || g.host.drain["w1"] || g.nodes.nodes["w1"].applies != 0 {
		t.Fatalf("unstarted restart after stop: %+v, cordoned %v", n, g.host.drain["w1"])
	}
	// apply again: it is staged and upgraded in the new pass.
	g.nodes.nodes["w1"].applyErr = nil
	g.host.event(context.Background(), RolloutCommand{Event: evApply, Target: "v2"})
	g.run(upgradewire.StateFinalized)
	if g.nodes.nodes["w1"].applies != 1 {
		t.Fatalf("w1 applies = %d", g.nodes.nodes["w1"].applies)
	}
}

// R5a: with two voters, restarting one leaves one of two up, which is no
// majority, even though no voter is down. Without allow_downtime no server
// restarts; with it, the restart goes ahead.
func TestRolloutDriverTwoVotersNeedAllowDowntime(t *testing.T) {
	g := newRolloutRig(t, 2, 0, 1)
	g.start(nil)
	r := g.run(upgradewire.StateFailed)
	if r.Nodes["s2"].State != upgradewire.NodeFailed || !strings.Contains(r.Nodes["s2"].Error, "1 of 2") || !strings.Contains(r.Error, "allow_downtime") {
		t.Fatalf("two voters without allow_downtime: %q %s", r.Error, describeNodes(r))
	}
	if got := g.nodes.applyOrder(); len(got) != 0 {
		t.Fatalf("a server restarted without a majority: %v", got)
	}

	g = newRolloutRig(t, 2, 0, 1)
	g.nodes.onTransfer = func(to string) { g.host.self = to }
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true })
	g.run(upgradewire.StateFinalized)
	if got := strings.Join(g.nodes.applyOrder(), ","); !strings.HasPrefix(got, "upgrade:s2,upgrade:s1") {
		t.Fatalf("apply order with allow_downtime = %s", got)
	}
}

// R5b: a new leader that finds a server marked upgrading whose call never
// reached it sends the call again. That resend is a server restart too: it
// passes the same quorum check, so it never restarts a voter while another
// voter is down.
func TestRolloutDriverResendKeepsQuorum(t *testing.T) {
	g := newRolloutRig(t, 3, 0, 1)
	g.nodes.nodes["s2"].applyErr = errors.New("connection reset")
	g.start(nil)
	g.run(upgradewire.StateRunning)
	for i := 0; i < 10 && g.host.rollout().Nodes["s2"].State != upgradewire.NodeUpgrading; i++ {
		g.driver.tick(context.Background())
	}
	if n := g.host.rollout().Nodes["s2"]; n.State != upgradewire.NodeUpgrading || g.nodes.nodes["s2"].applies != 0 {
		t.Fatalf("setup: s2 = %+v", n)
	}
	// The call is lost; then s3 goes down. Restarting s2 now would leave one
	// voter of three.
	g.nodes.nodes["s2"].applyErr = nil
	g.host.setAlive("s3", false)
	g.driver.applyResendAfter = 0
	g.host.advance(time.Second)
	r := g.run(upgradewire.StateFailed)
	if g.nodes.nodes["s2"].applies != 0 || r.Nodes["s2"].State != upgradewire.NodeFailed || !strings.Contains(r.Nodes["s2"].Error, "s3") {
		t.Fatalf("resend without a majority: s2 applies %d, %s", g.nodes.nodes["s2"].applies, describeNodes(r))
	}
}

// R12: the leader read "running", then a stop landed before it marked the
// next node. The FSM refuses the mark, so no restart starts, and the cordon
// set for that restart goes back.
func TestRolloutDriverStopBetweenReadAndMarkLeavesNoCordon(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
	read := g.run(upgradewire.StateRunning)
	g.host.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "r1"})
	g.driver.startUpgrade(context.Background(), read, read.Nodes["w1"], g.host.members()["w1"])
	r := g.host.rollout()
	if r.Nodes["w1"].State != upgradewire.NodeStaged || g.host.drain["w1"] || g.nodes.nodes["w1"].applies != 0 || g.driver.busy("w1") {
		t.Fatalf("after a refused mark: %s, cordoned %v, applies %d", describeNodes(r), g.host.drain["w1"], g.nodes.nodes["w1"].applies)
	}
}

// hookedNodes runs onApply inside a node's apply call, before it answers.
type hookedNodes struct {
	*fakeNodes
	onApply func(m Member) error
}

func (h *hookedNodes) Step(ctx context.Context, m Member, req UpgradeStepRequest) (UpgradeStepResponse, error) {
	if req.Step == UpgradeStepApply && h.onApply != nil {
		if err := h.onApply(m); err != nil {
			return UpgradeStepResponse{}, err
		}
	}
	return h.fakeNodes.Step(ctx, m, req)
}

// R4 with R12: a stop and a rollback land while an apply call is out. The
// node's answer (a refusal because the record moved on, or a real error)
// then belongs to a pass that is over: it fails nothing, and the node is
// followed from the record and rolled back.
func TestRolloutDriverApplyAnswerAfterRollbackFailsNothing(t *testing.T) {
	for name, answer := range map[string]error{
		"refused, the record moved on": &UpgradeStepError{Status: http.StatusForbidden, Code: upgradeCodeNotInRecord, Reason: "rollout r1 is a rollback"},
		"a real error":                 &UpgradeStepError{Status: http.StatusUnprocessableEntity, Reason: "get sandboxd: no server holds it"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRolloutRig(t, 1, 0, 2)
			hooked := &hookedNodes{fakeNodes: g.nodes}
			hooked.onApply = func(m Member) error {
				if m.NodeID != "w1" || g.host.rollout().Direction == upgradewire.DirectionRollback {
					return nil
				}
				g.host.event(context.Background(), RolloutCommand{Event: evStop, RolloutID: "r1"})
				g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"})
				return answer
			}
			g.driver = newRolloutDriver(g.host, hooked, nil)
			g.driver.inline, g.driver.applyResendAfter = true, time.Hour
			g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "1" })
			g.run(upgradewire.StateRollingBack)
			if n := g.host.rollout().Nodes["w1"]; n.State != upgradewire.NodeUpgrading {
				t.Fatalf("the answer of an earlier pass moved w1: %+v", n)
			}
			g.host.advance(3 * time.Minute)
			r := g.run(upgradewire.StateRolledBack)
			if g.nodes.nodes["w1"].applies != 0 || r.Nodes["w1"].State != upgradewire.NodeDone {
				t.Fatalf("w1: %d applies, %s", g.nodes.nodes["w1"].applies, describeNodes(r))
			}
		})
	}
}

// gatedNodes holds every worker's stage call until gate closes, and counts
// the calls in flight.
type gatedNodes struct {
	*fakeNodes
	gate      chan struct{}
	mu        sync.Mutex
	now, peak int
}

func (g *gatedNodes) Step(ctx context.Context, m Member, req UpgradeStepRequest) (UpgradeStepResponse, error) {
	if req.Step == UpgradeStepStage && strings.HasPrefix(m.NodeID, "w") {
		g.mu.Lock()
		g.now++
		g.peak = max(g.peak, g.now)
		g.mu.Unlock()
		<-g.gate
		g.mu.Lock()
		g.now--
		g.mu.Unlock()
	}
	return g.fakeNodes.Step(ctx, m, req)
}

func (g *gatedNodes) counts() (now, peak int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now, g.peak
}

// R11: staging 40 workers opens at most maxCalls calls at once (64 by
// default), not one per node; the rest go out on later ticks as slots free.
func TestRolloutDriverBoundsNodeCalls(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 40)
	gated := &gatedNodes{fakeNodes: g.nodes, gate: make(chan struct{})}
	d := newRolloutDriver(g.host, gated, nil)
	d.maxCalls, d.applyResendAfter = 8, time.Hour
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true })
	ctx := context.Background()
	d.tick(ctx) // the server stages first
	d.wg.Wait()
	d.tick(ctx) // the workers' turn
	d.tick(ctx) // a second tick while every slot is taken
	deadline := time.Now().Add(5 * time.Second)
	for now, _ := gated.counts(); now < 8 && time.Now().Before(deadline); now, _ = gated.counts() {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // room for any call over the bound to show
	if now, peak := gated.counts(); now != 8 || peak != 8 {
		t.Fatalf("calls in flight = %d (peak %d), want 8", now, peak)
	}
	close(gated.gate)
	for i := 0; i < 50 && g.host.rollout().State == upgradewire.StateStaging; i++ {
		d.wg.Wait()
		d.tick(ctx)
	}
	d.wg.Wait()
	r := g.host.rollout()
	if _, peak := gated.counts(); peak != 8 || r.State == upgradewire.StateStaging {
		t.Fatalf("peak %d, rollout %s %s", peak, r.State, describeNodes(r))
	}
}

// slowStatus answers each status read after a pause and counts the reads in
// flight.
type slowStatus struct {
	*fakeNodes
	delay     time.Duration
	mu        sync.Mutex
	now, peak int
}

func (s *slowStatus) Status(ctx context.Context, m Member, op string) (UpgradeNodeStatus, error) {
	s.mu.Lock()
	s.now++
	s.peak = max(s.peak, s.now)
	s.mu.Unlock()
	time.Sleep(s.delay)
	s.mu.Lock()
	s.now--
	s.mu.Unlock()
	return s.fakeNodes.Status(ctx, m, op)
}

// R11: the leader reads its upgrading nodes side by side, at most maxCalls
// at a time, so a few dead hosts (each read waits up to 10 s) no longer
// stall a tick for minutes.
func TestRolloutDriverReadsUpgradingNodesSideBySide(t *testing.T) {
	const workers = 12
	g := newRolloutRig(t, 1, 0, workers)
	for id, n := range g.nodes.nodes {
		if strings.HasPrefix(id, "w") {
			n.neverHealth = true
		}
	}
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Batch = "100%" })
	g.run(upgradewire.StateRunning)
	for i := 0; i < 10 && len(g.host.rollout().nodesIn(upgradewire.NodeUpgrading)) < workers; i++ {
		g.driver.tick(context.Background())
	}
	if n := len(g.host.rollout().nodesIn(upgradewire.NodeUpgrading)); n != workers {
		t.Fatalf("setup: %d upgrading", n)
	}
	slow := &slowStatus{fakeNodes: g.nodes, delay: 50 * time.Millisecond}
	d := newRolloutDriver(g.host, slow, nil)
	d.inline, d.maxCalls, d.applyResendAfter = true, 4, time.Hour
	start := time.Now()
	d.tick(context.Background())
	took := time.Since(start)
	if slow.peak != 4 || took >= workers*slow.delay {
		t.Fatalf("%d reads at most at once, tick took %s; want 4 at once, well under %s", slow.peak, took, workers*slow.delay)
	}
}

// deleteNode writes the deny record `aerolvm delete node` writes, and the
// node leaves gossip.
func (g *rolloutRig) deleteNode(id string) {
	g.t.Helper()
	g.host.mu.Lock()
	g.host.index++
	idx := g.host.index
	delete(g.host.memberM, id)
	g.host.mu.Unlock()
	data, err := encodeCommand(command{Op: opDenyNode, StampUnixNano: g.host.now().UnixNano(), NodeDeny: &NodeDenyRecord{NodeID: id}})
	if err != nil {
		g.t.Fatal(err)
	}
	if e, ok := g.fsm.Apply(&raft.Log{Index: idx, Data: data}).(error); ok {
		g.t.Fatal(e)
	}
}

// R3: a node deleted while the leader's gossip view still shows it alive is
// refused by the FSM when the leader tries to adopt it, and nothing else
// happens: it is not cordoned and not counted as joined.
func TestRolloutDriverDoesNotAdoptADeletedNode(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 1)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true })
	g.host.memberM["w7"] = Member{NodeID: "w7", Role: "worker", Alive: true, Version: "v1"}
	g.nodes.nodes["w7"] = &fakeNode{version: "v1"}
	g.deleteNode("w7")
	g.host.memberM["w7"] = Member{NodeID: "w7", Role: "worker", Alive: true, Version: "v1"} // gossip lags the delete
	if g.driver.adoptMembers(context.Background(), g.host.rollout(), g.host.members()) {
		t.Fatal("a deleted node counted as joined")
	}
	if r := g.host.rollout(); r.Nodes["w7"] != nil || g.host.drain["w7"] {
		t.Fatalf("deleted node adopted: %s, cordoned %v", describeNodes(r), g.host.drain["w7"])
	}
}

// R3: the finalize refusal tells the operator to delete a skipped node;
// once it is deleted, the rollout finalizes by itself.
func TestRolloutDriverDeletedSkippedNodeLetsFinalizeRun(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 3)
	g.host.setAlive("w2", false)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true })
	r := g.run(upgradewire.StateDone)
	if r.Nodes["w2"].State != upgradewire.NodeSkipped {
		t.Fatalf("w2 = %s", describeNodes(r))
	}
	g.deleteNode("w2")
	r = g.run(upgradewire.StateFinalized)
	if r.Nodes["w2"] != nil {
		t.Fatalf("finalized with a deleted node: %s", describeNodes(r))
	}
}

// fencedNodes is fakeNodes behind each node's own fence (checkUpgradeFence),
// read from the committed record as a server serves it (trimFence): a step
// the record does not hold is refused as a real node refuses it.
type fencedNodes struct{ *fakeNodes }

func (f fencedNodes) Step(ctx context.Context, m Member, req UpgradeStepRequest) (UpgradeStepResponse, error) {
	h := f.host
	fence := UpgradeFence{Leader: h.self, Term: h.term(), Rollout: trimFence(h.rollout(), m.NodeID)}
	if err := checkUpgradeFence(h.self, m.NodeID, req, fence); err != nil {
		return UpgradeStepResponse{NodeID: m.NodeID, Step: req.Step}, err
	}
	return f.fakeNodes.Step(ctx, m, req)
}

// Issue #1795: a rollback that fails on a node tells the operator to run
// the same apply again (aerolvm upgrade apply --wait). That apply restages
// the rollout, and it must go forward to the target from there. Before,
// the restage kept the rollback direction while staging sent upgrade steps,
// so every node's fence refused them (not_in_record) and the rollout failed
// again at once.
func TestRolloutDriverApplyAfterFailedRollbackGoesForward(t *testing.T) {
	ctx := context.Background()
	g := newRolloutRig(t, 1, 0, 3)
	fenced := fencedNodes{g.nodes}
	g.driver.nodes = fenced
	start := g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
	g.run(upgradewire.StateDone)

	// The rollback restarts the workers together (one batch): w3 goes back
	// to v1, w1 is still restarting when w2's upgrader fails, and that fails
	// the rollback before it reaches the server.
	g.nodes.mu.Lock()
	g.nodes.nodes["w1"].neverHealth = true
	g.nodes.nodes["w2"].opFails = true
	g.nodes.mu.Unlock()
	if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback = %+v", res.Verdict)
	}
	r := g.run(upgradewire.StateFailed)
	if r.Direction != upgradewire.DirectionRollback || r.Nodes["w2"].State != upgradewire.NodeFailed ||
		r.Nodes["w1"].State != upgradewire.NodeUpgrading || r.Nodes["w3"].State != upgradewire.NodeDone || r.Nodes["s1"].State != upgradewire.NodePending {
		t.Fatalf("failed rollback = %s %s", r.Direction, describeNodes(r))
	}

	// The operator fixes w2 and runs the same apply again: the entry
	// ApplyRollout writes, with the header validateApply builds.
	g.nodes.mu.Lock()
	g.nodes.nodes["w2"].opFails = false
	g.nodes.mu.Unlock()
	again := RolloutCommand{Event: evApply, Target: "v2", Forward: true, New: &RolloutRecord{
		TargetVersion: "v2", Source: start.Source, Batch: start.Batch, NodeTimeoutNanos: start.NodeTimeoutNanos,
		Hold: true, AllowDowntime: true, AllowUnversioned: true, Files: start.Files}}
	res, err := g.host.event(ctx, again)
	if err != nil || res.Verdict.Outcome != outcomeRestage {
		t.Fatalf("apply again = %+v %v", res.Verdict, err)
	}

	// Staging follows w1's rollback to its end, keeping its deadline, and
	// fails nothing meanwhile.
	for i := 0; i < 5; i++ {
		g.driver.tick(ctx)
	}
	r = g.host.rollout()
	if _, ok := g.fsm.upgradingDeadline("w1"); !ok || r.State != upgradewire.StateStaging || len(r.nodesIn(upgradewire.NodeFailed)) > 0 {
		t.Fatalf("apply again: %s %s (error %q)", r.State, describeNodes(r), r.Error)
	}
	if r.Direction != upgradewire.DirectionUpgrade || r.Nodes["s1"].State != upgradewire.NodeDone || r.Nodes["w2"].State != upgradewire.NodeDone ||
		r.Nodes["w3"].State != upgradewire.NodeStaged {
		t.Fatalf("apply again did not turn forward: %s %s", r.Direction, describeNodes(r))
	}
	// w1's rollback ends, back on v1.
	g.nodes.mu.Lock()
	g.nodes.nodes["w1"].neverHealth, g.nodes.nodes["w1"].version = false, "v1"
	g.nodes.mu.Unlock()
	g.host.setVersion("w1", "v1")

	// A new leader with no memory of the calls finishes the rollout.
	d2 := newRolloutDriver(g.host, fenced, nil)
	d2.inline, d2.applyResendAfter = true, time.Hour
	g.driver = d2
	r = g.run(upgradewire.StateDone)
	for _, n := range r.sortedNodes() {
		if n.State != upgradewire.NodeDone || g.host.memberM[n.NodeID].Version != "v2" {
			t.Fatalf("after apply again: %s; %s runs %s", describeNodes(r), n.NodeID, g.host.memberM[n.NodeID].Version)
		}
	}
	// Each restart once per pass: w1 and w3 up, back and up again; w2 up
	// and its failed rollback (it still ran v2, so staging found it done);
	// s1 up only (the rollback never reached it).
	for id, want := range map[string]int{"w1": 3, "w2": 2, "w3": 3, "s1": 1} {
		if got := g.nodes.nodes[id].applies; got != want {
			t.Fatalf("%s restarted %d times, want %d (order %v)", id, got, want, g.nodes.applyOrder())
		}
	}
	if order := g.nodes.applyOrder(); strings.Join(order[len(order)-2:], ",") != "upgrade:w1,upgrade:w3" {
		t.Fatalf("restarts = %v, want w1 and w3 upgraded again last", order)
	}
	// Every replica that applies the same log reaches the same record.
	replay := newPlacementFSM()
	for i, data := range g.host.log {
		if e, ok := replay.Apply(&raft.Log{Index: uint64(i + 1), Data: data}).(error); ok {
			t.Fatalf("replay entry %d: %v", i+1, e)
		}
	}
	if got, _ := replay.rolloutView(); !reflect.DeepEqual(got, g.host.rollout()) {
		t.Fatalf("replay = %+v\nwant %+v", got, g.host.rollout())
	}
}

// countDrains counts the cordon writes equal to want ("uncordon w3").
func countDrains(drains []string, want string) int {
	n := 0
	for _, d := range drains {
		if d == want {
			n++
		}
	}
	return n
}

// Issue #1795 (comment 7658130543, item 1). A rollback does not wait for a
// node that is down: it skips it, and the node stays cordoned. Rolled back
// is final, so before this nothing ever took that cordon off. Now the
// leader lets a skipped node back in once it is back on the version the
// cluster went back to: it takes off the rollout's cordon, then marks the
// node done. A node still down, or back on the target, stays cordoned, and
// so does a cordon that was on when the rollout began.
func TestRolloutDriverRolledBackLetsSkippedNodesBackIn(t *testing.T) {
	ctx := context.Background()
	g := newRolloutRig(t, 1, 0, 4)
	g.host.drain["w4"] = true // the operator's own cordon, from before the rollout
	g.host.setAlive("w3", false)
	g.host.setAlive("w4", false)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
	r := g.run(upgradewire.StateDone)
	if r.Nodes["w3"].State != upgradewire.NodeSkipped || r.Nodes["w4"].State != upgradewire.NodeSkipped || !g.host.drain["w3"] {
		t.Fatalf("upgrade = %s, cordons %v", describeNodes(r), g.host.drain)
	}

	// w2 runs v2 and is down when the rollback reaches it. The rollback
	// ends without waiting, and takes off no cordon of a node that is down.
	g.host.setAlive("w2", false)
	if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback = %+v", res.Verdict)
	}
	r = g.run(upgradewire.StateRolledBack)
	if r.Nodes["w2"].State != upgradewire.NodeSkipped || !g.host.drain["w2"] || !g.host.drain["w3"] || !g.host.drain["w4"] {
		t.Fatalf("rolled back: %s, cordons %v", describeNodes(r), g.host.drain)
	}
	entries, drains := len(g.host.log), len(g.host.drains)
	for i := 0; i < 5; i++ {
		g.driver.tick(ctx)
	}
	if len(g.host.log) != entries || len(g.host.drains) != drains {
		t.Fatalf("wrote %d entries and %d cordon changes while the skipped nodes are down: %v", len(g.host.log)-entries, len(g.host.drains)-drains, g.host.drains[drains:])
	}

	// w3 never ran v2 and comes back on v1. Its first uncordon fails (this
	// leader is losing its lead): w3 stays skipped and cordoned.
	g.host.drainErr = func(id string, drained bool) error {
		if id == "w3" && !drained {
			return ErrNotLeader
		}
		return nil
	}
	g.host.setAlive("w3", true)
	for i := 0; i < 5; i++ {
		g.driver.tick(ctx)
	}
	if r = g.host.rollout(); r.Nodes["w3"].State != upgradewire.NodeSkipped || !g.host.drain["w3"] {
		t.Fatalf("with w3's uncordon failing: %s, cordons %v", describeNodes(r), g.host.drain)
	}
	// Then the uncordon commits, but the leader loses its lead before it
	// marks w3 done.
	g.host.drainErr = func(id string, drained bool) error {
		if id == "w3" && !drained {
			g.host.leader = false // setDrain holds h.mu
		}
		return nil
	}
	g.driver.tick(ctx)
	if r = g.host.rollout(); r.Nodes["w3"].State != upgradewire.NodeSkipped || g.host.drain["w3"] {
		t.Fatalf("after w3's uncordon, leader lost: %s, cordons %v", describeNodes(r), g.host.drain)
	}
	// The next leader marks it done, without writing the uncordon again.
	g.host.drainErr = nil
	g.host.leader = true
	d2 := newRolloutDriver(g.host, g.nodes, nil)
	d2.inline, d2.applyResendAfter = true, time.Hour
	g.driver = d2
	g.driver.tick(ctx)
	if r = g.host.rollout(); r.State != upgradewire.StateRolledBack || r.Nodes["w3"].State != upgradewire.NodeDone || r.Nodes["w3"].Version != "v1" || g.host.drain["w3"] {
		t.Fatalf("w3 back on v1: %s %s, cordons %v", r.State, describeNodes(r), g.host.drain)
	}

	// w4 comes back on v1: done, and the operator's cordon stays.
	g.host.setAlive("w4", true)
	g.driver.tick(ctx)
	if r = g.host.rollout(); r.Nodes["w4"].State != upgradewire.NodeDone || !g.host.drain["w4"] {
		t.Fatalf("w4 back on v1: %s, cordons %v", describeNodes(r), g.host.drain)
	}

	// w2 comes back still on v2, the build the cluster went back from: it
	// stays skipped and cordoned until it is rolled back by hand.
	g.host.setAlive("w2", true)
	for i := 0; i < 5; i++ {
		g.driver.tick(ctx)
	}
	if r = g.host.rollout(); r.Nodes["w2"].State != upgradewire.NodeSkipped || !g.host.drain["w2"] {
		t.Fatalf("w2 back on v2: %s, cordons %v", describeNodes(r), g.host.drain)
	}
	g.host.setVersion("w2", "v1") // sandboxd upgrade node v1 --rollback, on w2
	g.driver.tick(ctx)
	if r = g.host.rollout(); r.Nodes["w2"].State != upgradewire.NodeDone || g.host.drain["w2"] {
		t.Fatalf("w2 rolled back by hand: %s, cordons %v", describeNodes(r), g.host.drain)
	}

	// Done is final: a cordon put on w3 now is the operator's, and stays.
	g.host.operatorDrain(t, "w3", true)
	for i := 0; i < 5; i++ {
		g.driver.tick(ctx)
	}
	if !g.host.drain["w3"] {
		t.Fatalf("a cordon put on w3 after it was let in was taken off: %v", g.host.drains)
	}
	// Since the rollback ended: one uncordon each for w2 and w3, none for w4.
	for _, c := range []struct {
		write string
		want  int
	}{{"uncordon w2", 1}, {"uncordon w3", 1}, {"uncordon w4", 0}} {
		if got := countDrains(g.host.drains[drains:], c.write); got != c.want {
			t.Fatalf("%q written %d times, want %d: %v", c.write, got, c.want, g.host.drains[drains:])
		}
	}

	// Every replica that applies the same log reaches the same record.
	replay := newPlacementFSM()
	for i, data := range g.host.log {
		if e, ok := replay.Apply(&raft.Log{Index: uint64(i + 1), Data: data}).(error); ok {
			t.Fatalf("replay entry %d: %v", i+1, e)
		}
	}
	if got, _ := replay.rolloutView(); !reflect.DeepEqual(got, g.host.rollout()) {
		t.Fatalf("replay = %+v\nwant %+v", got, g.host.rollout())
	}
}

// placeHolder writes a sandbox whose secret copy the nodes hold, so a
// cordon of one of them opens its storage wipe job.
func (h *fakeRolloutHost) placeHolder(t *testing.T, holders ...string) {
	t.Helper()
	if _, err := h.apply(command{Op: opPlace, SandboxID: "sb-held", OwnerNodeID: holders[0], IncarnationID: "inc-held",
		Spec: &models.CreateSandboxRequest{Image: "alpine"}, SecretRecipients: holders}); err != nil {
		t.Fatal(err)
	}
}

// replayCordons applies the host's log to a new FSM and checks that it
// reaches the same rollout, cordons and wipe jobs.
func (g *rolloutRig) replayCordons() {
	g.t.Helper()
	replay := newPlacementFSM()
	for i, data := range g.host.log {
		if e, ok := replay.Apply(&raft.Log{Index: uint64(i + 1), Data: data}).(error); ok {
			g.t.Fatalf("replay entry %d: %v", i+1, e)
		}
	}
	if got, want := cordonViewOf(replay), cordonViewOf(g.fsm); !reflect.DeepEqual(got, want) {
		g.t.Fatalf("replay = %+v\nwant %+v", got, want)
	}
}

// Review of #1813 (P2-1), and issue #1795 (final comment, item 2). The
// operator cordons w3 after the rollout began, and stops it: maintenance,
// or a retirement, where the cordon also keeps the node's storage wipe
// job. The rollback skips w3 and ends; while w3 is down nothing takes its
// cordon off. Below cluster version 29 the drain map has no owner, so once
// w3 is back on v1 its cordon is taken off like the rollout's own, with
// the wipe job. From 29 the FSM marks the cordon as the operator's, so w3
// is let back in (done) and keeps it.
func TestRolloutDriverRolledBackOperatorCordonAddedAfterStart(t *testing.T) {
	for _, tc := range []struct {
		fv   int
		kept bool
	}{{rolloutForwardFSMOpsVersion, false}, {rolloutCordonFSMOpsVersion, true}} {
		t.Run(fmt.Sprintf("version %d", tc.fv), func(t *testing.T) {
			ctx := context.Background()
			g := newRolloutRig(t, 1, 0, 4)
			g.host.setActive(t, tc.fv)
			g.host.placeHolder(t, "w1", "w3")
			g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
			g.host.operatorDrain(t, "w3", true) // aerolvm cordon w3
			g.host.setAlive("w3", false)
			g.run(upgradewire.StateDone)
			if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
				t.Fatalf("rollback = %+v", res.Verdict)
			}
			g.run(upgradewire.StateRolledBack)
			for i := 0; i < 5; i++ {
				g.driver.tick(ctx)
			}
			if r := g.host.rollout(); r.Nodes["w3"].State != upgradewire.NodeSkipped || r.Nodes["w3"].WasCordoned != tc.kept || !g.host.drain["w3"] ||
				countDrains(g.host.drains, "uncordon w3") != 0 || jobs(g.fsm)["w3"].NodeID != "w3" {
				t.Fatalf("w3 down after the rollback: %s, cordons %v, writes %v, wipe jobs %v", describeNodes(r), g.host.drain, g.host.drains, jobs(g.fsm))
			}

			g.host.setAlive("w3", true)
			g.driver.tick(ctx)
			_, job := jobs(g.fsm)["w3"]
			if r := g.host.rollout(); r.Nodes["w3"].State != upgradewire.NodeDone || g.host.drain["w3"] != tc.kept || g.fsm.isNodeDrained("w3") != tc.kept || job != tc.kept {
				t.Fatalf("w3 back on v1: %s, cordoned %v, wipe job %v; want both %v", describeNodes(r), g.fsm.isNodeDrained("w3"), job, tc.kept)
			}
			g.replayCordons()
		})
	}
}

// Issue #1795 (final comment, item 2), on the walk. From cluster version
// 29 the rollout keeps every cordon the operator gives a node while it
// runs, and drops one the operator takes off. The FSM holds the mark, so a
// new leader keeps it too. Below 29 the rollout restores each node to its
// cordon from the start, as before:
//
//	w1  the operator cordons it just as the leader uncordons it after its
//	    restart, after the leader read the record
//	w2  the operator cordons, uncordons and cordons it before its turn
//	w3  no operator write: the rollout's own cordon comes off
//	w4  cordoned before the rollout; the operator uncordons it before its
//	    turn
//
// w1 and w2 hold a secret copy: a cordon the rollout keeps keeps its wipe
// job too.
func TestRolloutDriverKeepsOperatorCordonAddedMidRollout(t *testing.T) {
	for _, tc := range []struct {
		fv      int
		drained map[string]bool
	}{
		{rolloutForwardFSMOpsVersion, map[string]bool{"w4": true}},
		{rolloutCordonFSMOpsVersion, map[string]bool{"w1": true, "w2": true}},
	} {
		t.Run(fmt.Sprintf("version %d", tc.fv), func(t *testing.T) {
			ctx := context.Background()
			g := newRolloutRig(t, 1, 0, 4)
			g.host.setActive(t, tc.fv)
			g.host.placeHolder(t, "w1", "w2")
			g.host.operatorDrain(t, "w4", true)
			g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "1" })
			for _, d := range []bool{true, false, true} {
				g.host.operatorDrain(t, "w2", d)
			}
			g.host.operatorDrain(t, "w4", false)
			raced := false
			g.host.beforeDrain = func(id string, drained bool) {
				if id == "w1" && !drained && !raced {
					raced = true
					g.host.operatorDrain(t, "w1", true)
				}
			}
			for i := 0; i < 200 && g.host.rollout().Nodes["w1"].State != upgradewire.NodeDone; i++ {
				g.driver.tick(ctx)
			}
			if !raced {
				t.Fatalf("the leader never uncordoned w1: %s", describeNodes(g.host.rollout()))
			}
			// A new leader, with nothing in memory, finishes the walk.
			d2 := newRolloutDriver(g.host, g.nodes, nil)
			d2.inline, d2.applyResendAfter = true, time.Hour
			g.driver = d2
			r := g.run(upgradewire.StateDone)
			for _, id := range []string{"s1", "w1", "w2", "w3", "w4"} {
				_, job := jobs(g.fsm)[id]
				holder := id == "w1" || id == "w2"
				if r.Nodes[id].State != upgradewire.NodeDone || g.fsm.isNodeDrained(id) != tc.drained[id] || job != (holder && tc.drained[id]) {
					t.Errorf("%s: %s, cordoned %v, wipe job %v; want cordoned %v", id, r.Nodes[id].State, g.fsm.isNodeDrained(id), job, tc.drained[id])
				}
			}
			g.replayCordons()
		})
	}
}

// A node that joins during the rollout is caught up before it takes work:
// the leader cordons it unless it has a cordon of its own. From cluster
// version 29 that is the cordon as the FSM applies the join, not as the
// leader read it: here the operator took w7's cordon off in between, so
// the leader cordons it for its catch-up and takes the cordon off after.
// Below 29 the leader's earlier read decides, as before: w7 joins with no
// cordon, and gets the stale one back after its step.
func TestRolloutDriverAdoptTakesTheCordonTheFSMSees(t *testing.T) {
	for _, tc := range []struct {
		fv          int
		mark, after bool
	}{{rolloutForwardFSMOpsVersion, true, true}, {rolloutCordonFSMOpsVersion, false, false}} {
		t.Run(fmt.Sprintf("version %d", tc.fv), func(t *testing.T) {
			g := newRolloutRig(t, 1, 0, 1)
			g.host.setActive(t, tc.fv)
			g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true })
			g.host.memberM["w7"] = Member{NodeID: "w7", Role: "worker", Alive: true, Version: "v1"}
			g.nodes.nodes["w7"] = &fakeNode{version: "v1"}
			g.host.drain["w7"] = true // the leader's read, before the operator's uncordon applied
			g.driver.tick(context.Background())
			if r := g.host.rollout(); r.Nodes["w7"] == nil || r.Nodes["w7"].WasCordoned != tc.mark || g.fsm.isNodeDrained("w7") == tc.mark {
				t.Fatalf("adopted w7: %+v, cordoned %v", r.Nodes["w7"], g.fsm.isNodeDrained("w7"))
			}
			// The leader's view catches up with the FSM.
			g.host.mu.Lock()
			g.host.drain["w7"] = g.fsm.isNodeDrained("w7")
			g.host.mu.Unlock()
			g.run(upgradewire.StateDone)
			if g.nodes.nodes["w7"].applies != 1 || g.fsm.isNodeDrained("w7") != tc.after {
				t.Fatalf("w7 after its step: %d applies, cordoned %v", g.nodes.nodes["w7"].applies, g.fsm.isNodeDrained("w7"))
			}
		})
	}
}

// Issue #1795 (final comment, item 3). tickRolledBack's done write expects
// the node still skipped. Here another write moves w3 after the tick read
// the record and before that write (a write from a leader that just lost
// its lead): the done write changes nothing, and the record keeps what the
// other write said. The uncordon before it has applied: w3 runs v1.
func TestRolloutDriverRolledBackDoneWriteExpectsSkipped(t *testing.T) {
	ctx := context.Background()
	g := newRolloutRig(t, 1, 0, 3)
	g.host.setAlive("w3", false)
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
	g.run(upgradewire.StateDone)
	if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback = %+v", res.Verdict)
	}
	if r := g.run(upgradewire.StateRolledBack); r.Nodes["w3"].State != upgradewire.NodeSkipped || !g.host.drain["w3"] {
		t.Fatalf("rolled back: %s, cordons %v", describeNodes(r), g.host.drain)
	}
	g.host.beforeDrain = func(id string, drained bool) {
		if id == "w3" && !drained {
			if res, err := g.host.apply(command{Op: opRolloutNode, RolloutNode: &RolloutNodeUpdate{RolloutID: "r1", NodeID: "w3",
				State: upgradewire.NodePending, ExpectState: upgradewire.NodeSkipped, ClearError: true}}); err != nil || !res.Changed {
				t.Fatalf("the other write = %+v %v", res, err)
			}
		}
	}
	g.host.setAlive("w3", true)
	g.driver.tick(ctx)
	if r := g.host.rollout(); r.State != upgradewire.StateRolledBack || r.Nodes["w3"].State != upgradewire.NodePending || g.host.drain["w3"] {
		t.Fatalf("w3 moved before the done write: %s, cordons %v", describeNodes(r), g.host.drain)
	}
}

// Review of #1820: an old bug, fixed under cluster version 29. The
// operator deletes w3, which the rollback skipped, while the leader lets
// it back in: the delete lands after the tick read the record and before
// its uncordon. The delete takes w3 out of the record and writes no cordon
// (w3 has one). Below 29 the late uncordon then takes off w3's cordon and
// the wipe job its retirement needs. From 29 the FSM refuses a rollout
// uncordon of a deleted node, so both stay.
func TestRolloutDriverRolledBackRacesADelete(t *testing.T) {
	for _, tc := range []struct {
		fv   int
		kept bool
	}{{rolloutForwardFSMOpsVersion, false}, {rolloutCordonFSMOpsVersion, true}} {
		t.Run(fmt.Sprintf("version %d", tc.fv), func(t *testing.T) {
			ctx := context.Background()
			g := newRolloutRig(t, 1, 0, 3)
			g.host.setActive(t, tc.fv)
			g.host.placeHolder(t, "w1", "w3")
			g.host.setAlive("w3", false)
			g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
			g.run(upgradewire.StateDone)
			if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
				t.Fatalf("rollback = %+v", res.Verdict)
			}
			if r := g.run(upgradewire.StateRolledBack); r.Nodes["w3"].State != upgradewire.NodeSkipped || !g.fsm.isNodeDrained("w3") || jobs(g.fsm)["w3"].NodeID != "w3" {
				t.Fatalf("rolled back: %s, cordons %v, wipe jobs %v", describeNodes(r), g.host.drain, jobs(g.fsm))
			}

			deleted := false
			g.host.beforeDrain = func(id string, drained bool) {
				if id == "w3" && !drained && !deleted {
					deleted = true
					if _, err := g.host.apply(denyCmd("w3", 0)); err != nil { // aerolvm delete node w3
						t.Fatal(err)
					}
				}
			}
			g.host.setAlive("w3", true)
			for i := 0; i < 3; i++ {
				g.driver.tick(ctx)
			}
			_, job := jobs(g.fsm)["w3"]
			if r := g.host.rollout(); !deleted || r.State != upgradewire.StateRolledBack || r.Nodes["w3"] != nil ||
				g.fsm.isNodeDrained("w3") != tc.kept || job != tc.kept {
				t.Fatalf("after the delete: %s, cordoned %v, wipe job %v; want both %v", describeNodes(r), g.fsm.isNodeDrained("w3"), job, tc.kept)
			}
			g.replayCordons()
		})
	}
}

// Issue #1795 (final comment, item 3). The operator applies v2 again while
// the leader lets w3, which the rollback skipped, back in: the new
// rollout's entry lands after the tick read the old record and before its
// writes. The new rollout read w3's cordon (the old rollout's) as the
// operator's, so it never takes it off: w3 stays cordoned, the safe side.
// The old rollout's done write is refused (the rollout changed). From
// cluster version 29 the uncordon is refused too, so w3 is never
// uncordoned and its wipe job never dropped. Below 29 the uncordon
// applies, and drops the wipe job, until the new rollout cordons w3 again
// at its step.
func TestRolloutDriverRolledBackRacesANewApply(t *testing.T) {
	for _, tc := range []struct {
		fv   int
		kept bool
	}{{rolloutForwardFSMOpsVersion, false}, {rolloutCordonFSMOpsVersion, true}} {
		t.Run(fmt.Sprintf("version %d", tc.fv), func(t *testing.T) {
			ctx := context.Background()
			g := newRolloutRig(t, 1, 0, 3)
			g.host.setActive(t, tc.fv)
			g.host.placeHolder(t, "w1", "w3")
			g.host.setAlive("w3", false)
			g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
			g.run(upgradewire.StateDone)
			if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
				t.Fatalf("rollback = %+v", res.Verdict)
			}
			if r := g.run(upgradewire.StateRolledBack); r.Nodes["w3"].State != upgradewire.NodeSkipped || !g.fsm.isNodeDrained("w3") || jobs(g.fsm)["w3"].NodeID != "w3" {
				t.Fatalf("rolled back: %s, cordons %v, wipe jobs %v", describeNodes(r), g.host.drain, jobs(g.fsm))
			}

			applied := false
			g.host.beforeDrain = func(id string, drained bool) {
				if id == "w3" && !drained && !applied {
					applied = true
					g.start(func(r *RolloutRecord) { r.ID = "r2"; r.AllowDowntime = true; r.Hold = true; r.Batch = "100%" })
				}
			}
			g.host.setAlive("w3", true)
			g.driver.tick(ctx)
			r := g.host.rollout()
			_, job := jobs(g.fsm)["w3"]
			if !applied || r.ID != "r2" || r.Nodes["w3"].State != upgradewire.NodePending || !r.Nodes["w3"].WasCordoned ||
				g.fsm.isNodeDrained("w3") != tc.kept || job != tc.kept {
				t.Fatalf("after the race: %s %s (w3 %+v), cordoned %v, wipe job %v; want both %v", r.ID, describeNodes(r), r.Nodes["w3"], g.fsm.isNodeDrained("w3"), job, tc.kept)
			}

			g.host.beforeDrain = nil
			r = g.run(upgradewire.StateDone)
			_, job = jobs(g.fsm)["w3"]
			if r.Nodes["w3"].State != upgradewire.NodeDone || !g.fsm.isNodeDrained("w3") || !job {
				t.Fatalf("after the new rollout: %s, cordoned %v, wipe job %v", describeNodes(r), g.fsm.isNodeDrained("w3"), job)
			}
			g.replayCordons()
		})
	}
}

// Review of #1813 (P2-2). w2's host dies right after it swapped in v2's
// files, so at the deadline the leader fails it with the record still
// saying v1. The operator rolls back while w2 is down; the rollback skips
// it. Then w2 boots, and boot recovery finds every new file and finishes
// the upgrade (nodeupgrade's recover), so it runs v2, the build the
// operator rejected. It must stay cordoned until it is rolled back by
// hand.
func TestRolloutDriverRolledBackNodeBackOnTarget(t *testing.T) {
	ctx := context.Background()
	g := newRolloutRig(t, 1, 0, 4)
	g.nodes.nodes["w2"].neverHealth = true
	g.start(func(r *RolloutRecord) { r.AllowDowntime = true; r.Hold = true; r.Batch = "1" })
	for i := 0; i < 200; i++ {
		g.driver.tick(ctx)
		if g.host.rollout().Nodes["w2"].State == upgradewire.NodeUpgrading {
			break
		}
	}
	if r := g.host.rollout(); r.Nodes["w2"].State != upgradewire.NodeUpgrading || !g.host.drain["w2"] {
		t.Fatalf("w2 not upgrading and cordoned: %s, cordons %v", describeNodes(r), g.host.drain)
	}
	g.host.setAlive("w2", false)
	g.host.advance(11 * time.Minute)
	r := g.run(upgradewire.StateFailed)
	if r.Nodes["w2"].State != upgradewire.NodeFailed || r.Nodes["w2"].Version == "v2" {
		t.Fatalf("w2 after its deadline: %s, last report %q", describeNodes(r), r.Nodes["w2"].Version)
	}
	if res, _ := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); res.Rollout == nil || res.Rollout.State != upgradewire.StateRollingBack {
		t.Fatalf("rollback = %+v", res.Verdict)
	}
	r = g.run(upgradewire.StateRolledBack)
	if r.Nodes["w2"].State != upgradewire.NodeSkipped || !g.host.drain["w2"] {
		t.Fatalf("rolled back: %s, cordons %v", describeNodes(r), g.host.drain)
	}

	// w2 boots on v2.
	g.nodes.nodes["w2"].neverHealth, g.nodes.nodes["w2"].version = false, "v2"
	g.host.setVersion("w2", "v2")
	g.host.setAlive("w2", true)
	entries, drains := len(g.host.log), len(g.host.drains)
	for i := 0; i < 5; i++ {
		g.driver.tick(ctx)
	}
	if r = g.host.rollout(); r.Nodes["w2"].State != upgradewire.NodeSkipped || !g.host.drain["w2"] || len(g.host.log) != entries || len(g.host.drains) != drains {
		t.Fatalf("w2 back on v2: %s, cordons %v, %d entries and %d cordon changes written", describeNodes(r), g.host.drain, len(g.host.log)-entries, len(g.host.drains)-drains)
	}

	// Rolled back by hand: the leader lets it in.
	g.host.setVersion("w2", "v1")
	g.driver.tick(ctx)
	if r = g.host.rollout(); r.Nodes["w2"].State != upgradewire.NodeDone || g.host.drain["w2"] {
		t.Fatalf("w2 rolled back by hand: %s, cordons %v", describeNodes(r), g.host.drain)
	}
}

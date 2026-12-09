package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// defaultWorker is a roomy worker that offers runtimes and fills in def for
// a create that names none (Snapshot.DefaultRuntime; "" is an older build
// that reports none).
func defaultWorker(nodeID string, offered []string, def string) Member {
	m := heteroWorker(nodeID, offered)
	m.Capacity.DefaultRuntime = def
	return m
}

func defaultRuntimeCluster(runtime string, members ...Member) *Cluster {
	index := newGossipMemberIndex()
	index.replace(append([]Member{{NodeID: "server-a", APIURL: "http://server-a", Alive: true, Role: config.NodeRoleServer}}, members...))
	return &Cluster{
		nodeID: "server-a",
		apiURL: "http://server-a",
		cfg:    config.Config{Runtime: runtime},
		fsm:    newPlacementFSM(),
		gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

var (
	gvisorPool  = []string{models.RuntimeGvisor}
	runcPool    = []string{models.RuntimeDocker}
	bothRuntime = []string{models.RuntimeDocker, models.RuntimeGvisor}
)

// A create that names no runtime is judged by the default each node fills
// in, held to the placing node's default (the floor), never as docker. On
// main a gVisor-only worker did not fit at all and a runc worker always did.
func TestNoRuntimeCreateFitsByTheWorkersDefault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		m     Member
		floor string
		want  bool
	}{
		{"gVisor-only pool, runc floor", defaultWorker("g", gvisorPool, models.RuntimeGvisor), models.RuntimeDocker, true},
		{"gVisor-only pool, no floor", defaultWorker("g", gvisorPool, models.RuntimeGvisor), "", true},
		{"gVisor-only pool, gVisor floor", defaultWorker("g", gvisorPool, models.RuntimeGvisor), models.RuntimeGvisor, true},
		{"runc pool, runc floor", defaultWorker("r", runcPool, models.RuntimeDocker), models.RuntimeDocker, true},
		// The serious one: never a weaker wall than the operator's default.
		{"runc pool, gVisor floor", defaultWorker("r", runcPool, models.RuntimeDocker), models.RuntimeGvisor, false},
		{"both offered, runc default, gVisor floor", defaultWorker("b", bothRuntime, models.RuntimeDocker), models.RuntimeGvisor, false},
		{"both offered, gVisor default, gVisor floor", defaultWorker("b", bothRuntime, models.RuntimeGvisor), models.RuntimeGvisor, true},
		// A default it does not offer: its own admitter would refuse it.
		{"default not offered", defaultWorker("x", gvisorPool, models.RuntimeDocker), models.RuntimeDocker, false},
		// A WASM-only node must not take a container create
		// (TestNormalizeCreateRuntimeForPlacementPreservesHostDefault).
		{"WASM-only node", defaultWorker("w", []string{models.RuntimeWasm}, models.RuntimeDocker), models.RuntimeDocker, false},
		// An older build reports no default and is judged by what it
		// offers (olderWorkerDefault). One that offers docker and gvisor
		// keeps the guess placement made before (docker, any floor) until
		// it reports its default, so an upgraded gateway never refuses it.
		{"older build offering both, runc floor", defaultWorker("o", bothRuntime, ""), models.RuntimeDocker, true},
		{"older build offering both, gVisor floor", defaultWorker("o", bothRuntime, ""), models.RuntimeGvisor, true},
		{"older build with no list, gVisor floor", defaultWorker("o", nil, ""), models.RuntimeGvisor, true},
		// One that offers a single runtime that can be a default runs it,
		// held to the floor like a reported default.
		{"older runc-only build, runc floor", defaultWorker("o", runcPool, ""), models.RuntimeDocker, true},
		{"older runc-only build, gVisor floor", defaultWorker("o", runcPool, ""), models.RuntimeGvisor, false},
		{"older gVisor-only build, runc floor", defaultWorker("o", gvisorPool, ""), models.RuntimeDocker, true},
		{"older gVisor-only build, gVisor floor", defaultWorker("o", gvisorPool, ""), models.RuntimeGvisor, true},
		{"older WASM-only build", defaultWorker("o", []string{models.RuntimeWasm}, ""), models.RuntimeDocker, false},
		{"older Firecracker-only build", defaultWorker("o", []string{models.RuntimeFirecracker}, ""), models.RuntimeDocker, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
			if req.Runtime != "" {
				t.Fatalf("a create that names no runtime is placed as %q, want the worker's own default", req.Runtime)
			}
			req.DefaultRuntimeFloor = tc.floor
			if got := nodeFits(tc.m, req, capacity.Request{}); got != tc.want {
				t.Fatalf("fits = %v, want %v", got, tc.want)
			}
		})
	}
}

// Effect 2: every pool runs gVisor only (the chart's own example). A create
// that names no runtime is placed, from a gateway whose default is runc
// (control pods set none) or gVisor; on main it got 503 "no placement
// target".
func TestSelectPlacementNoRuntimeOnGVisorOnlyPools(t *testing.T) {
	c := defaultRuntimeCluster("",
		defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor),
		defaultWorker("gvisor-b", gvisorPool, models.RuntimeGvisor))
	for _, floor := range []string{models.RuntimeDocker, models.RuntimeGvisor} {
		req := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
		req.DefaultRuntimeFloor = floor
		target, err := c.SelectPlacement(req)
		if err != nil || !strings.HasPrefix(target.NodeID, "gvisor-") {
			t.Fatalf("floor %q: target=%+v err=%v, want a gVisor worker", floor, target, err)
		}
	}
}

// Effect 1: a runc pool next to a gVisor pool, the operator's default
// gVisor. A create that names no runtime never lands on runc; with the
// gVisor pool full it is "at capacity" and waits, and with no gVisor pool
// at all it is refused. On main it always went to runc.
func TestSelectPlacementNoRuntimeNeverWeakerThanTheDefault(t *testing.T) {
	req := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
	req.DefaultRuntimeFloor = models.RuntimeGvisor

	c := defaultRuntimeCluster(models.RuntimeGvisor,
		defaultWorker("runc-a", runcPool, models.RuntimeDocker),
		defaultWorker("runc-b", runcPool, models.RuntimeDocker),
		defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor))
	for i := range 200 {
		target, err := c.SelectPlacement(req)
		if err != nil || target.NodeID != "gvisor-a" {
			t.Fatalf("iter %d: target=%+v err=%v, want gvisor-a", i, target, err)
		}
	}

	full := defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor)
	full.Capacity.ReservedCPU = full.Capacity.CPUBudget
	c = defaultRuntimeCluster(models.RuntimeGvisor, defaultWorker("runc-a", runcPool, models.RuntimeDocker), full)
	if target, err := c.SelectPlacement(req); !errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("gVisor pool full: target=%+v err=%v, want ErrClusterAtCapacity (never the runc pool)", target, err)
	}

	c = defaultRuntimeCluster(models.RuntimeGvisor, defaultWorker("runc-a", runcPool, models.RuntimeDocker))
	_, err := c.SelectPlacement(req)
	if !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("no gVisor pool: err=%v, want ErrNoPlacementTarget, not at capacity", err)
	}
}

// The leader checks each reservation again before it commits it. A
// create that named no runtime, reserved on a gVisor-only worker, passes
// that check; on main the leader read it as docker and refused it.
func TestAdmitReservationCommandsTakesNoRuntimeOnTheWorkersDefault(t *testing.T) {
	members := []Member{defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor)}
	spec := &models.CreateSandboxRequest{CPU: 1, MemoryMB: 128}
	if err := admitReservationCommands(members, nil, nil, nil, 32, []reservationCommand{
		{SandboxID: "sb1", OwnerNodeID: "gvisor-a", Spec: spec},
	}); err != nil {
		t.Fatalf("no-runtime reservation on a gVisor-only worker: %v", err)
	}
	// A WASM-only node still cannot take a container create.
	members = []Member{defaultWorker("wasm-a", []string{models.RuntimeWasm}, models.RuntimeDocker)}
	if err := admitReservationCommands(members, nil, nil, nil, 32, []reservationCommand{
		{SandboxID: "sb1", OwnerNodeID: "wasm-a", Spec: spec},
	}); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("no-runtime reservation on a WASM-only node = %v, want ErrCapacityExceeded", err)
	}
}

// A failover recreate of a spec that names no runtime (an older spec, or
// one promoted without the runtime it ran) is held to this server's own
// default, like a create; a spec that names its runtime is placed by it.
func TestRecreateNoRuntimeSpecNeverWeakerThanTheDefault(t *testing.T) {
	c := defaultRuntimeCluster(models.RuntimeGvisor,
		defaultWorker("runc-a", runcPool, models.RuntimeDocker),
		defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor))
	noRuntime := Placement{SandboxID: "sb-1", Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128}}
	for range 50 {
		target, err := c.selectRecreationTargetFor(noRuntime)
		if err != nil || target.NodeID != "gvisor-a" {
			t.Fatalf("no-runtime recreate: target=%+v err=%v, want gvisor-a", target, err)
		}
	}
	if req := c.recreateRequestFromSpec(noRuntime.Spec); req.DefaultRuntimeFloor != models.RuntimeGvisor || req.Runtime != "" {
		t.Fatalf("recreate request = %+v, want no runtime and the gVisor floor", req)
	}
	named := Placement{SandboxID: "sb-2", Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeDocker}}
	if req := c.recreateRequestFromSpec(named.Spec); req.DefaultRuntimeFloor != "" {
		t.Fatalf("a spec that names its runtime carries no floor: %+v", req)
	}
	target, err := c.selectRecreationTargetFor(named)
	if err != nil || target.NodeID != "runc-a" {
		t.Fatalf("docker recreate: target=%+v err=%v, want runc-a", target, err)
	}
	// With a runc default here, any default is at least as strong.
	c.cfg.Runtime = models.RuntimeDocker
	if _, err := c.selectRecreationTargetFor(noRuntime); err != nil {
		t.Fatalf("runc floor: %v", err)
	}
}

// A create in flight that named no runtime is counted, until its owner's
// heartbeat shows it, against the slot pool of the default that owner fills
// in. Without it a gVisor pool's last slots were handed out twice.
func TestSlotsCountNoRuntimeReservationsAgainstTheDefault(t *testing.T) {
	m := defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor)
	m.Capacity.SlotPools = []capacity.SlotPool{{Name: "netns", Runtimes: gvisorPool, Total: 4, Free: 2}}
	noRuntime := capacity.Request{CPU: 1, MemoryMB: 100}
	if !slotsFit(m, noRuntime, map[string]int{"": 1}) {
		t.Fatal("one slot left after one pending create: must fit")
	}
	if slotsFit(m, noRuntime, map[string]int{"": 2}) {
		t.Fatal("two pending no-runtime creates took both free slots: must not fit")
	}
	if slotsFit(m, capacity.Request{CPU: 1, MemoryMB: 100, Runtime: models.RuntimeGvisor}, map[string]int{"": 2}) {
		t.Fatal("a named gVisor create sees the pending no-runtime creates too")
	}
	free, total, ok := freeSlotsAfterPending(m, noRuntime, map[string]int{"": 1, models.RuntimeGvisor: 1})
	if !ok || free != 0 || total != 4 {
		t.Fatalf("free=%d total=%d ok=%v, want 0 of 4", free, total, ok)
	}
	// A pending no-runtime create on a runc node is not this pool's.
	runc := defaultWorker("runc-a", runcPool, models.RuntimeDocker)
	runc.Capacity.SlotPools = []capacity.SlotPool{{Name: "gvisor-only", Runtimes: gvisorPool, Total: 4, Free: 1}}
	if !slotsFit(runc, capacity.Request{Runtime: models.RuntimeGvisor}, map[string]int{"": 3}) {
		t.Fatal("pending creates that run runc took a gVisor slot")
	}
}

// An agent sends a create that names no runtime with its own default as the
// floor. An older control plane ignores the floor and places it on any node,
// so an agent whose floor is not runc fails closed unless the answer says
// the floor was checked; under a runc floor any answer is safe.
func TestAgentSelectPlacementDefaultRuntimeFloor(t *testing.T) {
	target := PlacementTarget{NodeID: "worker-x"}
	cases := []struct {
		name    string
		req     capacity.Request
		resp    SelectPlacementResponse
		wantErr error
	}{
		{name: "old control plane, gVisor floor, fails closed",
			req: capacity.Request{CPU: 1, DefaultRuntimeFloor: models.RuntimeGvisor}, resp: SelectPlacementResponse{Target: target},
			wantErr: ErrDefaultRuntimePlacementUnsupported},
		{name: "current control plane, gVisor floor",
			req: capacity.Request{CPU: 1, DefaultRuntimeFloor: models.RuntimeGvisor}, resp: SelectPlacementAnswer(capacity.Request{CPU: 1}, SelectPlacementResponse{Target: target})},
		{name: "old control plane, runc floor",
			req: capacity.Request{CPU: 1, DefaultRuntimeFloor: models.RuntimeDocker}, resp: SelectPlacementResponse{Target: target}},
		{name: "old control plane, named runtime",
			req: capacity.Request{CPU: 1, Runtime: models.RuntimeGvisor}, resp: SelectPlacementResponse{Target: target}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capture := &agentControlPlaneCapture{}
			agent := newAgentControlPlaneHarness(t, capture.handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPost || r.URL.Path != PublicInternalSelectPlacementPath {
					return false
				}
				var req SelectPlacementRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatalf("decode: %v", err)
				}
				capture.appendSelectRequest(req)
				_ = json.NewEncoder(w).Encode(tc.resp)
				return true
			}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
			got, err := agent.SelectPlacement(tc.req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !errors.Is(err, ErrNoPlacementTarget) {
					t.Fatalf("err = %v, want %v (a retryable no-target)", err, tc.wantErr)
				}
				return
			}
			if err != nil || got.NodeID != "worker-x" {
				t.Fatalf("target=%+v err=%v", got, err)
			}
			if reqs := capture.selectRequestsSnapshot(); len(reqs) != 1 || reqs[0].Request.DefaultRuntimeFloor != tc.req.DefaultRuntimeFloor {
				t.Fatalf("the floor must reach the control plane: %+v", reqs)
			}
		})
	}
	if !SelectPlacementAnswer(capacity.Request{}, SelectPlacementResponse{}).DefaultRuntimeChecked {
		t.Fatal("a current control plane says it checked a create that names no runtime")
	}
	if SelectPlacementAnswer(capacity.Request{Runtime: models.RuntimeDocker}, SelectPlacementResponse{}).DefaultRuntimeChecked {
		t.Fatal("a named runtime needs no default check")
	}
}

// placeMany places n creates of req and counts where they went; any error
// fails the test (an outage).
func placeMany(t *testing.T, c *Cluster, req capacity.Request, n int) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for i := range n {
		target, err := c.SelectPlacement(req)
		if err != nil {
			t.Fatalf("create %d of %d refused: %v", i+1, n, err)
		}
		counts[target.NodeID]++
	}
	return counts
}

func onlyOn(t *testing.T, counts map[string]int, want ...string) {
	t.Helper()
	for node := range counts {
		if !slices.Contains(want, node) {
			t.Fatalf("placed on %s, want only %v (counts %v)", node, want, counts)
		}
	}
	for _, node := range want {
		if counts[node] == 0 {
			t.Fatalf("%s took none, so the others took all (counts %v)", node, counts)
		}
	}
}

// P1: a rolling upgrade walks servers (leader last), then gateways, then
// workers in batches (operator upgrade.go, `aerolvm upgrade`). At every
// phase a create that names no runtime is placed, on the runtime it got
// before the upgrade or the install's default, never weaker, and spread
// over every worker that qualifies rather than piled on the few upgraded
// ones.
func TestRollingUpgradeWalkPlacesNoRuntimeCreates(t *testing.T) {
	noRuntime := func(floor string) capacity.Request {
		req := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
		req.DefaultRuntimeFloor = floor
		return req
	}
	// An older gateway names docker for a create that names none (its
	// CapacityRequestFromCreate).
	olderGateway := capacity.Request{CPU: 1, MemoryMB: 100, Runtime: models.RuntimeDocker}
	type phase struct {
		name    string
		workers []Member
		req     capacity.Request
		want    []string
	}
	for _, layout := range []struct {
		name   string
		phases []phase
	}{
		{"runc pool + gVisor pool, default gvisor (operator pools)", []phase{
			{"servers new, gateways and workers old", []Member{
				defaultWorker("runc-a", runcPool, ""), defaultWorker("gvisor-a", gvisorPool, ""), defaultWorker("gvisor-b", gvisorPool, "")},
				olderGateway, []string{"runc-a"}},
			{"gateways new, workers old", []Member{
				defaultWorker("runc-a", runcPool, ""), defaultWorker("gvisor-a", gvisorPool, ""), defaultWorker("gvisor-b", gvisorPool, "")},
				noRuntime(models.RuntimeGvisor), []string{"gvisor-a", "gvisor-b"}},
			{"workers partly new", []Member{
				defaultWorker("runc-a", runcPool, models.RuntimeDocker), defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor), defaultWorker("gvisor-b", gvisorPool, "")},
				noRuntime(models.RuntimeGvisor), []string{"gvisor-a", "gvisor-b"}},
			{"all new", []Member{
				defaultWorker("runc-a", runcPool, models.RuntimeDocker), defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor), defaultWorker("gvisor-b", gvisorPool, models.RuntimeGvisor)},
				noRuntime(models.RuntimeGvisor), []string{"gvisor-a", "gvisor-b"}},
		}},
		{"every worker offers both, default gvisor (chart host mode)", []phase{
			{"gateways new, workers old", []Member{
				defaultWorker("w-a", bothRuntime, ""), defaultWorker("w-b", bothRuntime, "")},
				noRuntime(models.RuntimeGvisor), []string{"w-a", "w-b"}},
			{"workers partly new", []Member{
				defaultWorker("w-a", bothRuntime, models.RuntimeGvisor), defaultWorker("w-b", bothRuntime, "")},
				noRuntime(models.RuntimeGvisor), []string{"w-a", "w-b"}},
			{"all new", []Member{
				defaultWorker("w-a", bothRuntime, models.RuntimeGvisor), defaultWorker("w-b", bothRuntime, models.RuntimeGvisor)},
				noRuntime(models.RuntimeGvisor), []string{"w-a", "w-b"}},
		}},
		{"runc pool + gVisor pool, no default set (runc floor)", []phase{
			{"gateways new, workers old", []Member{
				defaultWorker("runc-a", runcPool, ""), defaultWorker("runc-b", runcPool, ""), defaultWorker("gvisor-a", gvisorPool, "")},
				noRuntime(models.RuntimeDocker), []string{"runc-a", "runc-b"}},
			{"workers partly new", []Member{
				defaultWorker("runc-a", runcPool, models.RuntimeDocker), defaultWorker("runc-b", runcPool, ""), defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor)},
				noRuntime(models.RuntimeDocker), []string{"runc-a", "runc-b"}},
			{"all new", []Member{
				defaultWorker("runc-a", runcPool, models.RuntimeDocker), defaultWorker("runc-b", runcPool, models.RuntimeDocker), defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor)},
				noRuntime(models.RuntimeDocker), []string{"runc-a", "runc-b"}},
		}},
	} {
		for _, ph := range layout.phases {
			t.Run(layout.name+"/"+ph.name, func(t *testing.T) {
				c := defaultRuntimeCluster(ph.req.DefaultRuntimeFloor, ph.workers...)
				onlyOn(t, placeMany(t, c, ph.req, 200), ph.want...)
			})
		}
	}
}

// P2-1: under a runc floor (no install default), a create that names no
// runtime stays on runc-default workers whenever one could run it, so the
// same call keeps the same runtime; on the sampled path of a large fleet
// too. It takes a stronger default only when no such worker exists, waits
// (at capacity) when they are only full, and the answer "none" is
// remembered briefly so a gVisor-only fleet does not pay a full scan per
// create.
func TestRuncFloorPrefersRuncDefaults(t *testing.T) {
	noRuntime := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
	for _, floor := range []string{"", models.RuntimeDocker} {
		req := noRuntime
		req.DefaultRuntimeFloor = floor
		c := defaultRuntimeCluster(floor,
			defaultWorker("runc-a", runcPool, models.RuntimeDocker), defaultWorker("runc-b", runcPool, models.RuntimeDocker),
			defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor), defaultWorker("both-g", bothRuntime, models.RuntimeGvisor))
		onlyOn(t, placeMany(t, c, req, 200), "runc-a", "runc-b")
	}

	req := noRuntime
	req.DefaultRuntimeFloor = models.RuntimeDocker
	// A large fleet decides on a sample (placement_sampled.go); past ten
	// live nodes it needs its own ingress tier (LargeClusterTopologyError).
	fleet := []Member{{NodeID: "ingress-a", APIURL: "http://ingress-a", Alive: true, Role: config.NodeRoleIngress}}
	for i := range 40 {
		fleet = append(fleet, defaultWorker("runc-"+strconv.Itoa(i), runcPool, models.RuntimeDocker),
			defaultWorker("gvisor-"+strconv.Itoa(i), gvisorPool, models.RuntimeGvisor))
	}
	c := defaultRuntimeCluster(models.RuntimeDocker, fleet...)
	before := placementSampledDecisions.Value()
	for node := range placeMany(t, c, req, 200) {
		if !strings.HasPrefix(node, "runc-") {
			t.Fatalf("sampled path placed on %s under a runc floor with runc workers free", node)
		}
	}
	if placementSampledDecisions.Value() == before {
		t.Fatal("the large fleet never took the sampled path")
	}

	// Runc workers only full: wait, never spill to gVisor.
	full := defaultWorker("runc-a", runcPool, models.RuntimeDocker)
	full.Capacity.ReservedCPU = full.Capacity.CPUBudget
	c = defaultRuntimeCluster(models.RuntimeDocker, full, defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor))
	if _, err := c.SelectPlacement(req); !errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("runc workers full = %v, want ErrClusterAtCapacity", err)
	}

	// No runc default anywhere: a stronger default takes it, and the
	// answer is remembered.
	c = defaultRuntimeCluster(models.RuntimeDocker,
		defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor), defaultWorker("gvisor-b", gvisorPool, models.RuntimeGvisor))
	if c.runcDefaults.noneRecently(time.Now()) {
		t.Fatal("a fresh cluster remembers nothing")
	}
	onlyOn(t, placeMany(t, c, req, 100), "gvisor-a", "gvisor-b")
	if !c.runcDefaults.noneRecently(time.Now()) || c.runcDefaults.noneRecently(time.Now().Add(runcDefaultMemoTTL+time.Second)) {
		t.Fatal("the answer is remembered for runcDefaultMemoTTL, then forgotten")
	}
	var nilMemo *runcDefaultMemo
	nilMemo.markNone(time.Now())
	if nilMemo.noneRecently(time.Now()) {
		t.Fatal("a nil memo remembers nothing")
	}
	// A gVisor floor, or a bound create, never narrows to runc.
	if wantsRuncDefault(capacity.Request{DefaultRuntimeFloor: models.RuntimeGvisor}) ||
		wantsRuncDefault(capacity.Request{RequiredNodeID: "w"}) || wantsRuncDefault(capacity.Request{Runtime: models.RuntimeDocker}) {
		t.Fatal("wantsRuncDefault is only for a free create with no runtime under a runc floor")
	}
}

// P2-2: a create that names no runtime and is bound to one node (a built
// image; builds pick any docker worker) whose default is weaker than the
// floor is refused for good, naming that node's default, not a retryable
// "no target". Under a runc floor, or on an older worker still on the
// docker guess, it is placed there.
func TestBoundCreateOnAWeakerDefaultIsRefusedForGood(t *testing.T) {
	bound := func(floor, node string) capacity.Request {
		req := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
		req.DefaultRuntimeFloor, req.RequiredNodeID = floor, node
		return req
	}
	c := defaultRuntimeCluster(models.RuntimeGvisor,
		defaultWorker("runc-a", runcPool, models.RuntimeDocker), defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor),
		defaultWorker("old-both", bothRuntime, ""))
	_, err := c.SelectPlacement(bound(models.RuntimeGvisor, "runc-a"))
	if !errors.Is(err, models.ErrDefaultRuntimeTooWeak) || errors.Is(err, ErrNoPlacementTarget) {
		t.Fatalf("bound to runc-a under a gVisor floor = %v, want ErrDefaultRuntimeTooWeak and no retryable no-target", err)
	}
	for _, want := range []string{`that node uses "docker"`, `default is "gvisor"`, `runtime: "docker"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q does not name %s", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "runc-a") {
		t.Fatalf("%q names the node; tenants never see node names", err.Error())
	}
	for _, tc := range []struct{ floor, node string }{
		{models.RuntimeDocker, "runc-a"}, {"", "runc-a"}, {models.RuntimeGvisor, "gvisor-a"}, {models.RuntimeGvisor, "old-both"},
	} {
		if target, err := c.SelectPlacement(bound(tc.floor, tc.node)); err != nil || target.NodeID != tc.node {
			t.Fatalf("bound to %s under floor %q: target=%+v err=%v", tc.node, tc.floor, target, err)
		}
	}
	// The answer an agent gets carries the refusal as itself.
	resp := SelectPlacementErrorResponse(err)
	if !resp.DefaultRuntimeTooWeak || !resp.DefaultRuntimeChecked {
		t.Fatalf("error response = %+v, want the too-weak flag", resp)
	}
}

// The agent turns a server's too-weak refusal back into the sentinel the
// API answers 409 to, with the server's words.
func TestAgentSelectPlacementDefaultRuntimeTooWeak(t *testing.T) {
	refusal := models.DefaultRuntimeTooWeakError(models.RuntimeDocker, models.RuntimeGvisor)
	agent := newAgentControlPlaneHarness(t, (&agentControlPlaneCapture{}).handler(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != PublicInternalSelectPlacementPath {
			return false
		}
		_ = json.NewEncoder(w).Encode(SelectPlacementErrorResponse(refusal))
		return true
	}), Member{NodeID: "gw", Alive: true, Role: config.NodeRoleIngress})
	_, err := agent.SelectPlacement(capacity.Request{CPU: 1, DefaultRuntimeFloor: models.RuntimeGvisor, RequiredNodeID: "runc-a"})
	if !errors.Is(err, models.ErrDefaultRuntimeTooWeak) || err.Error() != refusal.Error() || strings.Count(err.Error(), models.ErrDefaultRuntimeTooWeak.Error()) != 1 {
		t.Fatalf("agent err = %v, want the server's too-weak refusal, once", err)
	}
}

// P3: a refusal for the default is counted as one, not as a full cluster,
// and the leader's slot refusal names the runtime the worker would run.
func TestDefaultRuntimeRefusalsAreNamed(t *testing.T) {
	c := defaultRuntimeCluster(models.RuntimeGvisor, defaultWorker("runc-a", runcPool, models.RuntimeDocker))
	req := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
	req.DefaultRuntimeFloor = models.RuntimeGvisor
	f := placementFilter{c: c, req: req}
	r := f.scan(c.membersWithCapacity())
	if r.rejects["default_runtime"] != 1 || r.rejects["capacity"] != 0 {
		t.Fatalf("rejects = %v, want one default_runtime and no capacity", r.rejects)
	}
	m := defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor)
	m.Capacity.SlotPools = []capacity.SlotPool{{Name: "netns", Runtimes: gvisorPool, Total: 1, Free: 0}}
	err := admitReservationCommands([]Member{m}, nil, nil, nil, 32,
		[]reservationCommand{{SandboxID: "sb1", OwnerNodeID: "gvisor-a", Spec: &models.CreateSandboxRequest{CPU: 1, MemoryMB: 128}}})
	if !errors.Is(err, ErrCapacityExceeded) || !strings.Contains(err.Error(), "no free network slot for gvisor sandbox sb1") {
		t.Fatalf("slot refusal = %v, want it to name gvisor", err)
	}
}

// P2-3: the promoted spec of a create that named no runtime records the
// runtime it ran (clustercreate.SetRanRuntime), and evacuation reads it:
// on a source that moves gVisor sandboxes with their memory, a gVisor one
// now moves by checkpoint, as a create that named gvisor always did; a
// runc one stays, as before; and a spec promoted before this change, with
// no runtime, stays as it did.
func TestEvacuationFollowsTheRuntimeThePromoteRecorded(t *testing.T) {
	checkpointing := func(id string) Member {
		m := defaultWorker(id, gvisorPool, models.RuntimeGvisor)
		m.Capacity.Labels = map[string]string{CheckpointMovesLabel: CheckpointMovesSingle}
		return m
	}
	source, target := checkpointing("gvisor-src"), checkpointing("gvisor-dst")
	c := &Cluster{nodeID: "server-a", fsm: newPlacementFSM()}
	for _, tc := range []struct {
		name, runtime string
		want          evacuation
	}{
		{"no-runtime create on gVisor, promoted with gvisor", models.RuntimeGvisor, evacuateSnapshot},
		{"no-runtime create on runc, promoted with docker", models.RuntimeDocker, evacuateStays},
		{"spec promoted before the change, no runtime", "", evacuateStays},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Placement{SandboxID: "sb-1", IncarnationID: "inc-1", OwnerNodeID: source.NodeID,
				Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: tc.runtime}}
			restorers := &snapshotRestorers{c: c, source: source, members: []Member{source, target}, loaded: true}
			if got, why := c.evacuationOf(p, source, restorers); got != tc.want {
				t.Fatalf("evacuation = %v (%q), want %v", got, why, tc.want)
			}
		})
	}
}

// One create's own rules (a placement label, an egress gateway) can exclude
// every runc worker. That create takes a stronger default, alone: the
// fleet still has runc workers, so the next creates stay on them and the
// server-wide "no runc worker" memo is not set. Only a fleet with no runc
// worker that passes the checks every create shares (here: their
// heartbeats are stale) sets it.
func TestOneCreatesRulesDoNotTurnOffTheRuncPreference(t *testing.T) {
	pool := func(id string, offered []string, def, name string, gateway bool) Member {
		m := defaultWorker(id, offered, def)
		m.Capacity.Labels = map[string]string{"aerolvm.io/pool": name}
		m.Capacity.EgressGatewayReady = gateway
		return m
	}
	plain := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100})
	plain.DefaultRuntimeFloor = models.RuntimeDocker
	labelled := plain
	labelled.Labels = map[string]string{"aerolvm.io/pool": "gvisor"}
	gatewayed := capacityRequestFromSpec(&models.CreateSandboxRequest{CPU: 1, MemoryMB: 100, NetworkAllowOut: []string{"pypi.org"}})
	gatewayed.DefaultRuntimeFloor = models.RuntimeDocker
	if !gatewayed.NeedsEgressGateway {
		t.Fatal("a hostname rule needs the gateway")
	}
	for _, own := range []struct {
		name string
		req  capacity.Request
	}{{"placement label", labelled}, {"egress gateway", gatewayed}} {
		t.Run(own.name, func(t *testing.T) {
			c := defaultRuntimeCluster(models.RuntimeDocker,
				pool("runc-a", runcPool, models.RuntimeDocker, "runc", false), pool("runc-b", runcPool, models.RuntimeDocker, "runc", false),
				pool("gvisor-a", gvisorPool, models.RuntimeGvisor, "gvisor", true))
			if target, err := c.SelectPlacement(own.req); err != nil || target.NodeID != "gvisor-a" {
				t.Fatalf("the create its own rule sends to gVisor: target=%+v err=%v", target, err)
			}
			if c.runcDefaults.noneRecently(time.Now()) {
				t.Fatal("one create's own rule set the server-wide memo")
			}
			onlyOn(t, placeMany(t, c, plain, 200), "runc-a", "runc-b")
		})
	}
	stale := func(id string) Member {
		m := pool(id, runcPool, models.RuntimeDocker, "runc", false)
		m.CapacityStale = true
		return m
	}
	c := defaultRuntimeCluster(models.RuntimeDocker, stale("runc-a"), pool("gvisor-a", gvisorPool, models.RuntimeGvisor, "gvisor", true))
	if target, err := c.SelectPlacement(plain); err != nil || target.NodeID != "gvisor-a" {
		t.Fatalf("no runc worker the fleet can use: target=%+v err=%v", target, err)
	}
	if !c.runcDefaults.noneRecently(time.Now()) {
		t.Fatal("a fleet with no usable runc worker sets the memo")
	}
	// A drained or deleted runc worker does not count either.
	f := placementFilter{drained: map[string]bool{"runc-a": true}, denied: map[string]bool{"runc-b": true}}
	if f.takesCreates(Member{NodeID: "runc-a"}) || f.takesCreates(Member{NodeID: "runc-b"}) || !f.takesCreates(Member{NodeID: "runc-c"}) {
		t.Fatal("takesCreates must refuse drained and deleted nodes only")
	}
	if f.activeFV = 5; f.takesCreates(Member{NodeID: "old", FSMOpsVersion: 4}) {
		t.Fatal("takesCreates must refuse a node below the active version")
	}
}

// The scored failover path (a sandbox with sealed secrets, or exclusions)
// prefers a runc-default worker for an older spec with no runtime under a
// runc floor, as a create does, over an emptier gVisor worker; it takes the
// gVisor one when no runc worker fits rather than wait. Under a gVisor
// floor the runc worker is never chosen.
func TestScoredRecreatePrefersRuncDefaults(t *testing.T) {
	busyRunc := defaultWorker("runc-a", runcPool, models.RuntimeDocker)
	busyRunc.Capacity.ReservedCPU = 12
	sealed := Placement{SandboxID: "sb-1", Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128},
		SecretRef: "present", SecretRecipients: []string{"dead", "runc-a", "gvisor-a"}}
	c := defaultRuntimeCluster("", busyRunc, defaultWorker("gvisor-a", gvisorPool, models.RuntimeGvisor))
	for range 20 {
		if target, err := c.selectRecreationTargetFor(sealed); err != nil || target.NodeID != "runc-a" {
			t.Fatalf("runc floor: target=%+v err=%v, want runc-a over the emptier gVisor worker", target, err)
		}
	}
	if target, err := c.selectRecreationTargetFor(sealed, "runc-a"); err != nil || target.NodeID != "gvisor-a" {
		t.Fatalf("runc worker excluded: target=%+v err=%v, want gvisor-a", target, err)
	}
	c.cfg.Runtime = models.RuntimeGvisor
	if target, err := c.selectRecreationTargetFor(sealed); err != nil || target.NodeID != "gvisor-a" {
		t.Fatalf("gVisor floor: target=%+v err=%v, want gvisor-a", target, err)
	}
}

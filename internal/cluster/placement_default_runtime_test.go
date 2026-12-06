package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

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
		// An older build reports no default: judged as docker, as before,
		// and only under a runc floor.
		{"older build offering docker, runc floor", defaultWorker("o", bothRuntime, ""), models.RuntimeDocker, true},
		{"older build offering docker, gVisor floor", defaultWorker("o", bothRuntime, ""), models.RuntimeGvisor, false},
		{"older gVisor-only build", defaultWorker("o", gvisorPool, ""), models.RuntimeDocker, false},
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

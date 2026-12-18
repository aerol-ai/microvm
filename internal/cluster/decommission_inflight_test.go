package cluster

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A decommission must not end while a create is on its way to the node.
// Live run fu1 (EKS, 2026-12-18): the operator removed three new workers
// with "0 moved" while creates were reserved on them, and five creates came
// back 502 after about 6 s. A pass now counts those creates, whether the
// FSM holds the reservation or this leader admitted it and has not seen it
// applied, and is not Done until they finish.
func TestEvacuateNodeWaitsForCreatesInFlight(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-inflight", true, nil, func(cfg *config.Config) {
		cfg.NodeRole = config.NodeRoleMixed
	})
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	c.AttachMoveHandler(&fakeMoves{})
	apply := func(cmd command) {
		t.Helper()
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		f := c.raft.raft.Apply(payload, 2*time.Second)
		if err := f.Error(); err != nil {
			t.Fatal(err)
		}
		if err, _ := f.Response().(error); err != nil {
			t.Fatalf("%v: %v", cmd.Op, err)
		}
	}
	pass := func(what string) EvacuateResult {
		t.Helper()
		res, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return res
	}
	applyDrain(t, c, c.nodeID)
	if res := pass("empty"); !res.Done {
		t.Fatalf("empty node = %+v, want done", res)
	}

	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 256}
	live := time.Now().Add(2 * time.Minute).Unix()
	reserve := func(id, owner string, expires int64) {
		apply(command{Op: opReserve, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id, Spec: spec, ExpiresUnix: expires})
	}
	reserve("sb-new", c.nodeID, live)
	reserve("sb-fail", c.nodeID, live)
	// Past its TTL: no create is on its way any more, the GC takes it.
	reserve("sb-old", c.nodeID, time.Now().Add(-time.Minute).Unix())
	// Another node's create does not hold this one.
	reserve("sb-other", "wkr-b", live)
	if res := pass("two reserved"); res.Done || res.CreatesInFlight != 2 || res.Remaining != 0 || res.RemainingMovable != 0 {
		t.Fatalf("with two creates on their way = %+v, want not done, 2 in flight", res)
	}

	// Admitted by this leader, not yet applied: counted once, as a hold.
	c.reservationAdmissionMu.Lock()
	hold := c.admission.add(command{Op: opReserve, SandboxID: "sb-held", OwnerNodeID: c.nodeID, IncarnationID: "inc-sb-held", Spec: spec})
	c.reservationAdmissionMu.Unlock()
	if res := pass("held"); res.Done || res.CreatesInFlight != 3 {
		t.Fatalf("with a held create = %+v, want 3 in flight", res)
	}
	c.settleHold(hold, outcomeSettled)

	// One create failed and released its reservation; the other finished
	// and its sandbox is now the node's, counted as placed, not in flight.
	apply(command{Op: opCancelReserve, SandboxID: "sb-fail", ExpectedIncarnationID: "inc-sb-fail"})
	apply(command{Op: opPlace, SandboxID: "sb-new", OwnerNodeID: c.nodeID, IncarnationID: "inc-sb-new", ExpectedIncarnationID: "inc-sb-new"})
	if res := pass("settled"); res.Done || res.CreatesInFlight != 0 || res.Remaining != 1 {
		t.Fatalf("after the creates settled = %+v, want 0 in flight and the new sandbox remaining", res)
	}
}

// A cordoned node takes no new create, even from a router that picked it
// just before the cordon applied: the leader refuses the reservation, so a
// decommission's count of the creates on their way to the node cannot miss
// one admitted after it (createsInFlight). A resend of a create already
// reserved there is that same create, and passes.
func TestCordonedNodeGetsNoNewReservations(t *testing.T) {
	c := nodeDetailCluster(t,
		recreateCandidate("wkr-cordoned", config.NodeRoleWorker, 8),
		recreateCandidate("wkr-ok", config.NodeRoleWorker, 8),
	)
	spec := failoverRecreateSpec()
	applyOp(t, c.fsm, command{Op: opReserve, SandboxID: "sb-early", OwnerNodeID: "wkr-cordoned", IncarnationID: "inc-early", Spec: spec,
		ExpiresUnix: time.Now().Add(time.Minute).Unix()})
	applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: "wkr-cordoned", Drained: true})
	before := expvarMapValue(reservationRefused, reservationRefusedNodeCordoned)

	err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-late", OwnerNodeID: "wkr-cordoned", IncarnationID: "inc-late", Spec: spec})
	if !errors.Is(err, ErrNoPlacementTarget) || !strings.Contains(err.Error(), "cordoned") {
		t.Fatalf("reservation onto a cordoned node = %v, want ErrNoPlacementTarget", err)
	}
	if strings.Contains(err.Error(), "wkr-cordoned") {
		t.Fatalf("refusal %q names the worker to the tenant", err)
	}
	if got := expvarMapValue(reservationRefused, reservationRefusedNodeCordoned); got != before+1 {
		t.Fatalf("node_cordoned refusals = %d, want %d", got, before+1)
	}
	if err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-early", OwnerNodeID: "wkr-cordoned", IncarnationID: "inc-early", Spec: spec}); err != nil {
		t.Fatalf("resend of a create reserved before the cordon = %v", err)
	}
	if err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-ok", OwnerNodeID: "wkr-ok", IncarnationID: "inc-ok", Spec: spec}); err != nil {
		t.Fatalf("reservation onto a node not cordoned = %v", err)
	}
	applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: "wkr-cordoned", Drained: false})
	if err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-late", OwnerNodeID: "wkr-cordoned", IncarnationID: "inc-late", Spec: spec}); err != nil {
		t.Fatalf("reservation after the uncordon = %v", err)
	}
}

// NodeDetail counts the creates on their way to a node from this server's
// copy of the FSM: live reservations only. The operator keeps a worker's
// drain window while any is left, so the sandbox it becomes is not taken
// for one placed after the decommission started.
func TestNodeDetailCountsCreatesInFlight(t *testing.T) {
	c := nodeDetailCluster(t, recreateCandidate("wkr-1", config.NodeRoleWorker, 8))
	spec := failoverRecreateSpec()
	applyOp(t, c.fsm, command{Op: opReserve, SandboxID: "sb-live", OwnerNodeID: "wkr-1", IncarnationID: "inc-live", Spec: spec,
		ExpiresUnix: time.Now().Add(time.Minute).Unix()})
	applyOp(t, c.fsm, command{Op: opReserve, SandboxID: "sb-expired", OwnerNodeID: "wkr-1", IncarnationID: "inc-expired", Spec: spec,
		ExpiresUnix: time.Now().Add(-time.Minute).Unix()})
	applyOp(t, c.fsm, command{Op: opPlace, SandboxID: "sb-placed", OwnerNodeID: "wkr-1", IncarnationID: "inc-placed"})
	d, err := c.NodeDetail(context.Background(), "wkr-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if d.CreatesInFlight != 1 || d.SandboxesOwned != 1 {
		t.Fatalf("detail = %+v, want 1 create in flight and 1 owned", d)
	}
}

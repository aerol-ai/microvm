package cluster

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// commandSeen is one command a test node got, and the admin call it
// carried ("" for none).
type commandSeen struct{ method, path, call string }

// commandRecorder answers every command with an empty 200 and records
// the call each one carried.
func commandRecorder(seen chan<- commandSeen) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := commandSeen{method: r.Method, path: r.URL.Path}
		if call := ActionLogCallFromHeader(r.Header); call != nil {
			got.call = call.ID + " " + call.Target
		} else if r.Header.Get(HeaderActionLogCall) != "" {
			got.call = "unreadable"
		}
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case seen <- got:
		default:
		}
		_, _ = io.WriteString(w, "{}")
	})
}

func nextCommand(t *testing.T, seen <-chan commandSeen) commandSeen {
	t.Helper()
	select {
	case got := <-seen:
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("the node got no command")
		return commandSeen{}
	}
}

// TestCommandCallContext: a node at actionLogCommandCallFSMOpsVersion gets
// the call, an older one gets none, and a context with no call stays as
// it is.
func TestCommandCallContext(t *testing.T) {
	call := &ActionLogCall{ID: "call-1", Route: "POST /v1/cluster/nodes/{id}/evacuate"}
	for _, tc := range []struct {
		name string
		fv   int
		call *ActionLogCall
		want string
	}{
		{"a node at the version", actionLogCommandCallFSMOpsVersion, call, "call-1"},
		{"a newer node", actionLogCommandCallFSMOpsVersion + 1, call, "call-1"},
		{"an older node", actionLogCommandCallFSMOpsVersion - 1, call, ""},
		{"a node from before the versions were sent", 0, call, ""},
		{"no call", actionLogCommandCallFSMOpsVersion, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			if tc.call != nil {
				ctx = ContextWithActionLogCall(ctx, tc.call)
			}
			h := http.Header{}
			// A header copied from elsewhere never goes out as this
			// command's call.
			h.Set(HeaderActionLogCall, "stale")
			setActionLogCallHeader(commandCallContext(ctx, Member{NodeID: "w-1", FSMOpsVersion: tc.fv}), h)
			got := ""
			if c := ActionLogCallFromHeader(h); c != nil {
				got = c.ID
			}
			if got != tc.want || (tc.want == "" && h.Get(HeaderActionLogCall) != "") {
				t.Fatalf("call sent = %q (header %q), want %q", got, h.Get(HeaderActionLogCall), tc.want)
			}
		})
	}
	if commandCallContext(context.Background(), Member{}) != context.Background() {
		t.Fatal("a context with no call was replaced")
	}
}

// TestRolloutCallActionLogCall: a rollout's step carries the rollout's own
// call id, the one its start and each node's end event carry.
func TestRolloutCallActionLogCall(t *testing.T) {
	rc := RolloutCall{ID: "call-r", Route: "POST /v1/cluster/upgrade", Actor: "fleet:ops", ActorKind: "fleet_ticket", AssertedBy: "aerol", Reason: "v0.8.1"}
	got := rc.actionLogCall("w-1")
	want := ActionLogCall{ID: "call-r", Route: "POST /v1/cluster/upgrade", Action: "POST /v1/cluster/upgrade", Target: "w-1",
		Actor: "fleet:ops", ActorKind: "fleet_ticket", AssertedBy: "aerol", Reason: "v0.8.1"}
	if *got != want {
		t.Fatalf("call = %+v, want %+v", *got, want)
	}
	h := http.Header{}
	setActionLogCallHeader(ContextWithActionLogCall(context.Background(), got), h)
	if back := ActionLogCallFromHeader(h); back == nil || back.ID != "call-r" || back.Target != "w-1" {
		t.Fatalf("the header reads back as %+v", back)
	}
}

// TestCommandsCarryTheirCall drives each of the four commands from a
// server to a node over the internal mTLS client. Each carries the call it
// runs for, and none carries one to a node older than the version, or
// when there is no call (a flat cluster, whose servers run no action-log
// edge and keep no rollout call).
func TestCommandsCarryTheirCall(t *testing.T) {
	seen := make(chan commandSeen, 8)
	srv, internalClient := newNodeBoundForwardServer(t, "s-1", "w-1", commandRecorder(seen))
	index := newGossipMemberIndex()
	w := Member{NodeID: "w-1", APIURL: srv.URL, InternalURL: srv.URL, Alive: true, FSMOpsVersion: fsmOpsVersion}
	index.upsert(w)
	// The same node on a build from before the version: its certificate
	// still names w-1.
	old := w
	old.FSMOpsVersion = actionLogCommandCallFSMOpsVersion - 1
	fsm := &placementFSM{rollout: &RolloutRecord{ID: "r-1", Direction: upgradewire.DirectionUpgrade, Call: &RolloutCall{ID: "call-rollout", Route: "POST /v1/cluster/upgrade"}}}
	c := &Cluster{nodeID: "s-1", internalClient: internalClient, gossip: &gossipNode{memberIndex: index}, fsm: fsm}
	call := func(id string) context.Context {
		return ContextWithActionLogCall(context.Background(), &ActionLogCall{ID: id, Target: "w-1"})
	}
	bg := context.Background()

	steps := []struct {
		name     string
		send     func() error
		wantPath string
		wantCall string
	}{
		{"evacuate's move", func() error {
			_, err := c.moveCall(call("call-evacuate"), w, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}, PublicNodesPath + "w-1" + MoveSuffix, "call-evacuate w-1"},
		{"a restore hold's keep", func() error {
			_, err := c.restoreHoldCall(call("call-keep"), w, RestoreHoldAction{Action: "keep", SandboxID: "sb-1", Generation: "g-1", CallID: "call-keep"})
			return err
		}, PublicNodesPath + "w-1" + RestoreHoldActionSuffix, "call-keep w-1"},
		{"the upgrade pre-step", func() error {
			_, err := c.UpgradePrepareOnPeer(call("call-prepare"), "w-1", &upgradewire.UpgradePrepareRequest{Op: "op-1"})
			return err
		}, PublicInternalUpgradePreparePath, "call-prepare w-1"},
		{"a rollout step, from the rollout's record", func() error {
			_, err := clusterNodeClient{c: c}.Step(bg, w, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, "call-rollout w-1"},
		{"a step from a node with no placement state", func() error {
			bare := &Cluster{nodeID: "s-1", internalClient: internalClient, gossip: &gossipNode{memberIndex: index}}
			_, err := clusterNodeClient{c: bare}.Step(bg, w, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, ""},
		{"a step of another rollout", func() error {
			_, err := clusterNodeClient{c: c}.Step(bg, w, UpgradeStepRequest{RolloutID: "r-0", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, ""},
		{"a move with no call", func() error {
			_, err := c.moveCall(bg, w, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}, PublicNodesPath + "w-1" + MoveSuffix, ""},
		{"a move to an older node", func() error {
			_, err := c.moveCall(call("call-evacuate"), old, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}, PublicNodesPath + "w-1" + MoveSuffix, ""},
		{"a rollout step to an older node", func() error {
			_, err := clusterNodeClient{c: c}.Step(bg, old, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, ""},
		{"the pre-step to an older node", func() error {
			index.upsert(old)
			defer index.upsert(w)
			_, err := c.UpgradePrepareOnPeer(call("call-prepare"), "w-1", &upgradewire.UpgradePrepareRequest{Op: "op-1"})
			return err
		}, PublicInternalUpgradePreparePath, ""},
	}
	for _, s := range steps {
		if err := s.send(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		got := nextCommand(t, seen)
		if got.method != http.MethodPost || got.path != s.wantPath || got.call != s.wantCall {
			t.Fatalf("%s: the node got %+v, want POST %s with call %q", s.name, got, s.wantPath, s.wantCall)
		}
	}
	// A read carries no call: its leader asks on its own.
	if _, err := (clusterNodeClient{c: c}).Status(bg, w, "op-1"); err != nil {
		t.Fatal(err)
	}
	if got := nextCommand(t, seen); got.method != http.MethodGet || got.call != "" {
		t.Fatalf("a status read = %+v", got)
	}
}

// TestCommandCallReachesARemoteWorker runs a command from the cell to a
// worker in the BYOC lab, through the gateway's relay: the cell sees the
// worker's version over the link, so the gate opens in remote mode, and
// the call reaches the worker whole.
func TestCommandCallReachesARemoteWorker(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft/memberlist sockets")
	}
	seen := make(chan commandSeen, 4)
	rc := startRemoteCell(t, commandRecorder(seen))
	var w Member
	linkWaitLong(t, "the worker's version at the cell", func() bool {
		m, ok := rc.orch.LookupMember("w-1")
		w = m
		return ok && m.FSMOpsVersion == fsmOpsVersion
	})
	ctx := ContextWithActionLogCall(context.Background(), &ActionLogCall{ID: "call-evacuate", Route: "POST /v1/cluster/nodes/{id}/evacuate", Target: "w-1"})
	var out MoveActionResult
	body, _ := json.Marshal(MoveAction{Action: "notice", IDs: []string{"sb-1"}})
	if err := rc.orch.peerJSON(ctx, w, http.MethodPost, PublicNodesPath+"w-1"+MoveSuffix, body, &out); err != nil {
		t.Fatal(err)
	}
	if got := nextCommand(t, seen); got.path != PublicNodesPath+"w-1"+MoveSuffix || got.call != "call-evacuate w-1" {
		t.Fatalf("the worker got %+v", got)
	}
}

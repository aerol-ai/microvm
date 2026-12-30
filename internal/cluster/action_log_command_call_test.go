package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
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
		} else if ActionLogNoCallFromHeader(r.Header) {
			got.call = "no call"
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

// TestCommandCallContext: a gateway or worker gets the call at any version
// it advertises (the sender's view of it lags a rollout; only the reader
// gates), a member that can serve the control plane gets none, and a
// context with no call stays as it is.
func TestCommandCallContext(t *testing.T) {
	call := &ActionLogCall{ID: "call-1", Route: "POST /v1/cluster/nodes/{id}/evacuate"}
	for _, tc := range []struct {
		name string
		role string
		fv   int
		call *ActionLogCall
		want string
	}{
		{"a worker at the version", config.NodeRoleWorker, actionLogCommandCallFSMOpsVersion, call, "call-1"},
		{"a newer worker", config.NodeRoleWorker, actionLogCommandCallFSMOpsVersion + 1, call, "call-1"},
		{"a worker still seen at the version before", config.NodeRoleWorker, actionLogCommandCallFSMOpsVersion - 1, call, "call-1"},
		{"a worker seen with no version", config.NodeRoleWorker, 0, call, "call-1"},
		{"a gateway", config.NodeRoleWorker + "," + config.NodeRoleIngress, actionLogCommandCallFSMOpsVersion, call, "call-1"},
		{"an ingress node", config.NodeRoleIngress, actionLogCommandCallFSMOpsVersion, call, "call-1"},
		{"a server", config.NodeRoleServer, actionLogCommandCallFSMOpsVersion, call, ""},
		{"a server and ingress node", config.NodeRoleServer + "," + config.NodeRoleIngress, actionLogCommandCallFSMOpsVersion, call, ""},
		{"a mixed node", config.NodeRoleMixed, actionLogCommandCallFSMOpsVersion, call, ""},
		{"a node from before roles were sent", "", actionLogCommandCallFSMOpsVersion, call, ""},
		{"no call", config.NodeRoleWorker, actionLogCommandCallFSMOpsVersion, nil, ""},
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
			setActionLogCallHeader(commandCallContext(ctx, Member{NodeID: "w-1", Role: tc.role, FSMOpsVersion: tc.fv}), h)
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
// runs for, to a node at any version the server sees it at. None carries
// one to a member that can serve the control plane, or when there is no
// call (a flat cluster, whose servers run no action-log edge and keep no
// rollout call).
func TestCommandsCarryTheirCall(t *testing.T) {
	seen := make(chan commandSeen, 8)
	srv, internalClient := newNodeBoundForwardServer(t, "s-1", "w-1", commandRecorder(seen))
	index := newGossipMemberIndex()
	w := Member{NodeID: "w-1", Role: config.NodeRoleWorker, APIURL: srv.URL, InternalURL: srv.URL, Alive: true, FSMOpsVersion: fsmOpsVersion}
	index.upsert(w)
	// The same node as the server still sees it during a rollout, at the
	// version before: its certificate still names w-1.
	old := w
	old.FSMOpsVersion = actionLogCommandCallFSMOpsVersion - 1
	// The same address as a server-tier member.
	server := w
	server.Role = config.NodeRoleServer
	fsm := &placementFSM{rollout: &RolloutRecord{ID: "r-1", Direction: upgradewire.DirectionUpgrade, Call: &RolloutCall{ID: "call-rollout", Route: "POST /v1/cluster/upgrade"}}}
	c := &Cluster{nodeID: "s-1", internalClient: internalClient, gossip: &gossipNode{memberIndex: index}, fsm: fsm, logger: slog.New(slog.DiscardHandler)}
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
		// R2b: the two move actions sent on their own time after a failed
		// snapshot move keep the pass's call, even once the pass has ended.
		{"the drop of a failed move's copy", func() error {
			ended, cancel := context.WithCancel(call("call-evacuate"))
			cancel()
			c.dropMovedCopy(ended, w, Placement{SandboxID: "sb-1"})
			return nil
		}, PublicNodesPath + "w-1" + MoveSuffix, "call-evacuate w-1"},
		{"the source's resume after a failed move", func() error {
			ended, cancel := context.WithCancel(call("call-evacuate"))
			cancel()
			_ = c.resumeSource(ended, w, Placement{SandboxID: "sb-1"}, "token-1", errors.New("swap failed"))
			return nil
		}, PublicNodesPath + "w-1" + MoveSuffix, "call-evacuate w-1"},
		{"a move with no call", func() error {
			_, err := c.moveCall(bg, w, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}, PublicNodesPath + "w-1" + MoveSuffix, ""},
		{"a move to a node seen at the version before", func() error {
			_, err := c.moveCall(call("call-evacuate"), old, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}, PublicNodesPath + "w-1" + MoveSuffix, "call-evacuate w-1"},
		{"a rollout step to a node seen at the version before", func() error {
			_, err := clusterNodeClient{c: c}.Step(bg, old, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, "call-rollout w-1"},
		{"the pre-step to a node seen at the version before", func() error {
			index.upsert(old)
			defer index.upsert(w)
			_, err := c.UpgradePrepareOnPeer(call("call-prepare"), "w-1", &upgradewire.UpgradePrepareRequest{Op: "op-1"})
			return err
		}, PublicInternalUpgradePreparePath, "call-prepare w-1"},
		{"a move to a server", func() error {
			_, err := c.moveCall(call("call-evacuate"), server, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}, PublicNodesPath + "w-1" + MoveSuffix, ""},
		{"a restore hold's keep on a server", func() error {
			_, err := c.restoreHoldCall(call("call-keep"), server, RestoreHoldAction{Action: "keep", SandboxID: "sb-1", Generation: "g-1", CallID: "call-keep"})
			return err
		}, PublicNodesPath + "w-1" + RestoreHoldActionSuffix, ""},
		{"a rollout step to a server", func() error {
			_, err := clusterNodeClient{c: c}.Step(bg, server, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, ""},
		{"the pre-step to a server", func() error {
			index.upsert(server)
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

// TestCommandsSayTheyRunForNoCall (#2661 review P3-2): once the cell's
// active version is at actionLogCommandCallFSMOpsVersion, a remote cell's
// command to a gateway or worker that runs for no call says so, so the
// node expects a call even while it still sees a server at the version
// before. A server, a read, a flat cluster and a cell below the version
// get no mark, and a reader that predates it reads no call.
func TestCommandsSayTheyRunForNoCall(t *testing.T) {
	seen := make(chan commandSeen, 8)
	srv, internalClient := newNodeBoundForwardServer(t, "s-1", "w-1", commandRecorder(seen))
	index := newGossipMemberIndex()
	w := Member{NodeID: "w-1", Role: config.NodeRoleWorker, APIURL: srv.URL, InternalURL: srv.URL, Alive: true, FSMOpsVersion: fsmOpsVersion}
	index.upsert(w)
	server := w
	server.Role = config.NodeRoleServer
	fsm := &placementFSM{rollout: &RolloutRecord{ID: "r-1", Direction: upgradewire.DirectionUpgrade}}
	fsm.activeFV.Store(actionLogCommandCallFSMOpsVersion)
	c := &Cluster{nodeID: "s-1", internalClient: internalClient, gossip: &gossipNode{memberIndex: index}, fsm: fsm, link: &orchestratorLink{}}
	bg := context.Background()
	withCall := ContextWithActionLogCall(bg, &ActionLogCall{ID: "call-evacuate", Target: "w-1"})
	move := func(ctx context.Context, m Member) func() error {
		return func() error {
			_, err := c.moveCall(ctx, m, MoveAction{Action: "notice", IDs: []string{"sb-1"}})
			return err
		}
	}
	steps := []struct {
		name     string
		before   func()
		send     func() error
		wantPath string
		wantCall string
	}{
		{"a move with no call", nil, move(bg, w), PublicNodesPath + "w-1" + MoveSuffix, "no call"},
		{"a move with its call", nil, move(withCall, w), PublicNodesPath + "w-1" + MoveSuffix, "call-evacuate w-1"},
		{"a restore hold's keep with no call", nil, func() error {
			_, err := c.restoreHoldCall(bg, w, RestoreHoldAction{Action: "keep", SandboxID: "sb-1", Generation: "g-1"})
			return err
		}, PublicNodesPath + "w-1" + RestoreHoldActionSuffix, "no call"},
		{"a step of a rollout with no call", nil, func() error {
			_, err := clusterNodeClient{c: c}.Step(bg, w, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
			return err
		}, PublicNodesPath + "w-1" + NodeUpgradeStepSuffix, "no call"},
		{"the pre-step with no call", nil, func() error {
			_, err := c.UpgradePrepareOnPeer(bg, "w-1", &upgradewire.UpgradePrepareRequest{Op: "op-1"})
			return err
		}, PublicInternalUpgradePreparePath, "no call"},
		{"a move to a server", nil, move(bg, server), PublicNodesPath + "w-1" + MoveSuffix, ""},
		{"a cell below the version", func() { fsm.activeFV.Store(actionLogCommandCallFSMOpsVersion - 1) }, move(bg, w), PublicNodesPath + "w-1" + MoveSuffix, ""},
		{"a flat cluster", func() { fsm.activeFV.Store(actionLogCommandCallFSMOpsVersion); c.link = nil }, move(bg, w), PublicNodesPath + "w-1" + MoveSuffix, ""},
	}
	for _, s := range steps {
		if s.before != nil {
			s.before()
		}
		if err := s.send(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		got := nextCommand(t, seen)
		if got.method != http.MethodPost || got.path != s.wantPath || got.call != s.wantCall {
			t.Fatalf("%s: the node got %+v, want POST %s with %q", s.name, got, s.wantPath, s.wantCall)
		}
	}
	// A read says nothing: a node records no read.
	c.link = &orchestratorLink{}
	if _, err := (clusterNodeClient{c: c}).Status(bg, w, "op-1"); err != nil {
		t.Fatal(err)
	}
	if got := nextCommand(t, seen); got.method != http.MethodGet || got.call != "" {
		t.Fatalf("a status read = %+v", got)
	}
	if _, err := c.UpgradePrepareOnPeer(bg, "w-1", nil); err != nil {
		t.Fatal(err)
	}
	if got := nextCommand(t, seen); got.method != http.MethodGet || got.call != "" {
		t.Fatalf("the pre-step's read = %+v", got)
	}

	// A reader from before the mark (and the edge, forwardedActionLogCall)
	// reads it as no call.
	h := http.Header{}
	h.Set(HeaderActionLogCall, ActionLogNoCall)
	if ActionLogCallFromHeader(h) != nil || !ActionLogNoCallFromHeader(h) {
		t.Fatal("the no-call mark reads as a call")
	}
	// A call wins over the mark, and a server's forward drops a copied one.
	setActionLogCallHeader(ContextWithActionLogCall(context.WithValue(bg, noCallKey{}, true), &ActionLogCall{ID: "call-1"}), h)
	if call := ActionLogCallFromHeader(h); call == nil || call.ID != "call-1" {
		t.Fatalf("a call on a marked context = %q", h.Get(HeaderActionLogCall))
	}
	h.Set(HeaderActionLogCall, ActionLogNoCall)
	setActionLogCallHeader(bg, h)
	if h.Get(HeaderActionLogCall) != "" {
		t.Fatal("a copied no-call mark survived a request with no call")
	}
}

// TestLeaderInProcessStepCarriesNoCall: the leader's own step (a one-voter
// cell) runs in process, on the walk's context. It takes no admin call, as
// a step sent to any server gets none, so what the step writes on the
// leader logs under its own call, not the rollout's.
func TestLeaderInProcessStepCarriesNoCall(t *testing.T) {
	fsm := &placementFSM{rollout: &RolloutRecord{ID: "r-1", Direction: upgradewire.DirectionUpgrade, Call: &RolloutCall{ID: "call-rollout", Route: "POST /v1/cluster/upgrade"}}}
	var got []*ActionLogCall
	stop := errors.New("the test stops the step here")
	c := &Cluster{nodeID: "s-1", fsm: fsm, upgrade: &upgradeNode{nodeID: "s-1", cfg: config.Config{RemoteUpgrade: true},
		fence: func(ctx context.Context, _ string) (UpgradeFence, error) {
			got = append(got, ActionLogCallFrom(ctx))
			return UpgradeFence{}, stop
		}}}
	_, err := clusterNodeClient{c: c}.Step(context.Background(), Member{NodeID: "s-1", Role: config.NodeRoleServer}, UpgradeStepRequest{RolloutID: "r-1", Step: UpgradeStepStage})
	if err == nil {
		t.Fatal("the step went past the test's fence")
	}
	if len(got) != 1 || got[0] != nil {
		t.Fatalf("the leader's own step ran %d times, with call %+v; want once, with none", len(got), got)
	}
}

// TestCommandCallReachesARemoteWorker runs a command from the cell to a
// worker in the BYOC lab, through the gateway's relay: the cell sees the
// worker over the link with its worker role, so it sends the call, and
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

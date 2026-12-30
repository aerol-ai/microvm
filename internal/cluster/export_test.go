package cluster

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/raft"
)

// SkipRealRaftUnderSkewForTest is skipRealRaftUnderSkew for a package
// cluster_test file that starts a real cluster (cluster.New):
// TestRealRaftTestsSkipUnderSkew asks it to call this first.
func SkipRealRaftUnderSkewForTest(t testing.TB) { skipRealRaftUnderSkew(t) }

// WallRefusalsForTest is wallRefusals, and WallRefusalsOfForTest is
// wallRefusalsOf, for route_wall_e2e_test.go.
var (
	WallRefusalsForTest    = wallRefusals
	WallRefusalsOfForTest  = wallRefusalsOf
	LinkInternalURLForTest = linkInternalURL
)

// RemoteCellForTest starts the BYOC lab (startRemoteCell) for a test
// outside this package: route_wall_e2e_test.go needs pkg/api, which
// imports this package. It returns HTTP clients pinned to the worker,
// the orchestrator node's (through the gateway's relay) and the
// gateway's (direct), the worker's address as the orchestrator names it,
// and the worker's agent, for the service behind workerAPI.
func RemoteCellForTest(t *testing.T, workerAPI http.Handler) (fromCell, fromGateway *http.Client, workerURL string, worker Client) {
	rc := startRemoteCell(t, workerAPI)
	return rc.orch.ClientForPeer("w-1"), rc.gw.ClientForPeer("w-1"), linkInternalURL("w-1"), rc.w
}

// RemoteGatewayForTest starts the BYOC lab for remote_list_e2e_test.go
// (clusterlist imports this package). It returns the gateway's agent and
// a read of the calls that reached the cell so far.
func RemoteGatewayForTest(t *testing.T, workerAPI http.Handler) (gateway *Agent, cellCalls func() []string) {
	rc := startRemoteCell(t, workerAPI)
	return rc.gw, func() []string {
		var out []string
		for {
			select {
			case c := <-rc.cellSeen:
				out = append(out, c.peer+" "+c.path+" "+c.auth)
			default:
				return out
			}
		}
	}
}

// TwoServersOfARemoteCellForTest starts two servers of a remote cell over
// real Raft, gossip and mTLS internal listeners, for
// action_log_forward_e2e_test.go (pkg/api imports this package) and
// TestActionLogCallFromAFollower. Each serves the link, as every server of
// a remote cell does, so each writes the action log. New builds the link
// from the config before it starts the loops that read it. s-1 leads and
// s-2 follows; both hold the PAT pat-token. It returns once the action-log
// gate is open on both and s-2 knows its leader.
func TwoServersOfARemoteCellForTest(t *testing.T) (leader, follower *Cluster, leaderCfg, followerCfg config.Config) {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: requires real raft sockets")
	}
	dirs := linkTestTLSDirs(t, map[string]string{"s-1": JoinRoleServer, "s-2": JoinRoleServer})
	start := func(id string, bootstrap bool, peers []string) *Cluster {
		cfg := testClusterConfig(t, id, bootstrap, peers, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
		cfg.NodeRole = config.NodeRoleServer
		cfg.ClusterTLSDir = dirs[id]
		cfg.ClusterLinkListenAddr = "127.0.0.1:0"
		cfg.PATToken = "pat-token"
		c, closeC := newTestClusterFromConfig(t, cfg)
		t.Cleanup(closeC)
		return c
	}
	leader = start("s-1", true, nil)
	waitForLeader(t, leader, 10*time.Second)
	follower = start("s-2", false, []string{leader.gossip.selfGossipAddr})
	waitForSteadyVoter(t, leader, follower, 10*time.Second)
	linkWaitLong(t, "the action log on both servers, and s-2 knows its leader", func() bool {
		_, ok := follower.LookupMember("s-1")
		return leader.actionLogOn() == nil && follower.actionLogOn() == nil && follower.Leader() == "s-1" && ok
	})
	return leader, follower, leader.cfg, follower.cfg
}

// RemoteCellServerForTest starts the BYOC lab (startRemoteCell) and
// returns its orchestrator node, a real remote cell's leader, with the
// config it runs, for action_log_e2e_test.go (pkg/api imports this
// package). Its active version is written, so it writes action-log
// events at once.
func RemoteCellServerForTest(t *testing.T) (*Cluster, config.Config) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	writeActiveVersionForTest(t, rc.orch)
	return rc.orch, rc.orch.cfg
}

// RemoteCellAndGatewayForTest is RemoteCellServerForTest with the lab's
// gateway agent too, for action_log_delivery_e2e_test.go: the gateway
// pulls the action log from the orchestrator over the real link.
func RemoteCellAndGatewayForTest(t *testing.T) (*Cluster, config.Config, *Agent) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	writeActiveVersionForTest(t, rc.orch)
	return rc.orch, rc.orch.cfg, rc.gw
}

// RemoteCellGatewayAndWorkerForTest is RemoteCellAndGatewayForTest with
// the lab's worker too, serving workerAPI, for
// action_log_command_match_e2e_test.go: the cell sends the worker
// commands, and the worker asks the gateway about them over mTLS.
func RemoteCellGatewayAndWorkerForTest(t *testing.T, workerAPI http.Handler) (*Cluster, *Agent, *Agent) {
	rc := startRemoteCell(t, workerAPI)
	writeActiveVersionForTest(t, rc.orch)
	return rc.orch, rc.gw, rc.w
}

// AgentConfigForTest is a's config, to build its node's service and API.
func AgentConfigForTest(a *Agent) config.Config { return a.cfg }

// CommandCallFSMOpsVersionForTest is the version from which the cell's
// commands to a node carry their call (R2a).
const CommandCallFSMOpsVersionForTest = actionLogCommandCallFSMOpsVersion

// The full-stack action-log test (action_log_e2e_test.go) needs each
// InApply route's state set up first, so its call makes a raft write. The
// helpers below write that state straight into the lab's Raft log; none
// of them is a call, so none writes an action-log event.

// HoldBrakeForTest holds the brake on node, as the leader's tick does when
// a share of the cell's workers goes dead. Stop the dead-owner loop first
// (StopLeaderLoopsForTest): its next tick would let go of the node.
func HoldBrakeForTest(t *testing.T, c *Cluster, node string) {
	t.Helper()
	applyRaftCommand(t, c, setBrakeCmd(true, BrakeReasonShare, time.Now().UTC()))
	c.brake.setHolding(map[string]string{node: BrakeReasonShare}, time.Now())
}

// OrphanForTest places sandbox id on owner and orphans it, as a dead
// owner's placements are.
func OrphanForTest(t *testing.T, c *Cluster, id, owner string) {
	t.Helper()
	applyRaftCommand(t, c, command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id})
	applyRaftCommand(t, c, command{Op: opOrphanOwner, NodeID: owner})
}

// StopLeaderLoopsForTest stops the leader's rollout driver and its
// dead-owner loop, so only the test moves the rollout (RolloutToForTest)
// and the brake (HoldBrakeForTest). Call it long before either: a tick
// already running when it is called still ends as it would.
func StopLeaderLoopsForTest(c *Cluster) {
	if c.rolloutStop != nil {
		c.rolloutStop()
	}
	if c.deadOwnerLoopStop != nil {
		c.deadOwnerLoopStop()
	}
}

// RolloutToForTest moves the current rollout by its progress events, as
// the driver would: "paused" (every node staged, the pause_after workers
// done, then the pause), "rolled-back" (every node done, then the end of
// the rollback), or "done" (every node done, then all staged and all done).
func RolloutToForTest(t *testing.T, c *Cluster, to string) {
	t.Helper()
	cur, _ := c.fsm.rolloutView()
	if cur == nil {
		t.Fatal("no rollout")
	}
	now := time.Now().UnixNano()
	move := func(n *RolloutNodeRecord, state string) {
		applyRaftCommand(t, c, nodeCmd(RolloutNodeUpdate{RolloutID: cur.ID, NodeID: n.NodeID, State: state, Version: cur.TargetVersion}, now))
	}
	switch to {
	case "paused":
		for _, n := range cur.sortedNodes() {
			move(n, upgradewire.NodeStaged)
		}
		applyRaftCommand(t, c, eventCmd(cur.ID, evAllStaged, now))
		done := 0
		for _, n := range cur.sortedNodes() {
			if n.Tier == rolloutTierWorker && done < cur.PauseAfter {
				move(n, upgradewire.NodeDone)
				done++
			}
		}
		applyRaftCommand(t, c, eventCmd(cur.ID, evPause, now))
	case "rolled-back":
		for _, n := range cur.sortedNodes() {
			move(n, upgradewire.NodeDone)
		}
		applyRaftCommand(t, c, eventCmd(cur.ID, evRolledBack, now))
	case "done":
		for _, n := range cur.sortedNodes() {
			move(n, upgradewire.NodeDone)
		}
		applyRaftCommand(t, c, eventCmd(cur.ID, evAllStaged, now))
		applyRaftCommand(t, c, eventCmd(cur.ID, evAllDone, now))
	default:
		t.Fatalf("no rollout step %q", to)
	}
	if got, _ := c.fsm.rolloutView(); got.State != to {
		t.Fatalf("rollout is %s, want %s: %+v", got.State, to, got.Nodes)
	}
}

// SubCARenewalForTest makes the leader trust a test PKI's sub-CA, and
// answers the PEMs a renewal of it needs: the request's CSR and current
// certificate, and the certificate the root signs for it.
func SubCARenewalForTest(t *testing.T, c *Cluster) (csr, current, signed string) {
	t.Helper()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(map[string]bool{CACertHash(p.sub): true})
	return p.csr(t, p.subKey), subCAPEM(p.sub, p.root), p.renew(t, nil)
}

// OpAtForTest is the op code of the Raft log entry at index, for a test's
// failure message: which op wrote an event.
func OpAtForTest(t *testing.T, c *Cluster, index uint64) int {
	t.Helper()
	var entry raft.Log
	if err := c.raft.logStore.GetLog(index, &entry); err != nil {
		t.Fatalf("log %d: %v", index, err)
	}
	cmd, err := decodeCommand(entry.Data)
	if err != nil {
		t.Fatalf("log %d: %v", index, err)
	}
	return int(cmd.Op)
}

// JoinAdmitForTest is the raft write a join through c's join port makes:
// Join's admit, under the call Join gives it, with a fresh worker token
// made on c. It answers the token's id. It leaves out the certificate Join
// signs, as the lab's servers hold no cluster CA key.
func JoinAdmitForTest(t *testing.T, c *Cluster, nodeID string) string {
	t.Helper()
	ctx := context.Background()
	tok, err := c.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	ctx = withJoinActionLogCall(ctx, "POST "+JoinPath, tok.ID, ActionLogActorJoinToken, nodeID)
	if _, err := c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmit, Admit: &JoinAdmitCommand{TokenID: tok.ID, NodeID: nodeID,
		Role: JoinRoleWorker, KeyHash: testKey(nodeID), NotAfterUnixNano: time.Now().Add(time.Hour).UnixNano()}}); err != nil {
		t.Fatalf("admit %s: %v", nodeID, err)
	}
	return tok.ID
}

// writeActiveVersionForTest writes the cell's first active version
// (fsmOpsVersion) through the leader's Raft, as the leader's reconcile loop
// does within activeVersionReconcileEvery of a new cell, so a test need not
// wait for it. A test that wants action-log events needs it: below the
// gate the leader writes none and the FSM drops every stamp (#2182).
func writeActiveVersionForTest(t *testing.T, leader *Cluster) {
	t.Helper()
	if leader.fsm.activeFVValue() >= fsmOpsVersion {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := leader.applyEncodedLocalResult(ctx, mustEncode(t, activeCmd(fsmOpsVersion, 0, "test", time.Now().UnixNano())))
	if err != nil {
		t.Fatalf("write the active version: %v", err)
	}
	if got := leader.fsm.activeFVValue(); got != fsmOpsVersion {
		t.Fatalf("active version %d after the write (%v), want %d", got, res, fsmOpsVersion)
	}
}

// AgentGatesForTest is what AgentVersionGatesForTest set up: each gate's
// name with the version it needs from the servers and from the cell (0 for
// a gate that reads only the servers), the servers' version the worker
// reads through its link, and the lowest version in its cell.
type AgentGatesForTest struct {
	Needs, CellNeeds  map[string]int
	ServersAt, CellAt int
}

// AgentVersionGatesForTest points the gate expvars at a remote worker
// whose servers and cell all run this build (every gate on), or at no
// agent, until t ends.
func AgentVersionGatesForTest(t testing.TB, withAgent bool) AgentGatesForTest {
	prev := agentGateSource.Load()
	t.Cleanup(func() { useAgentGateSource(prev) })
	var a *Agent
	if withAgent {
		a = gateAgent(fsmOpsVersion, true, linkServers(fsmOpsVersion, fsmOpsVersion))
	}
	useAgentGateSource(a)
	out := AgentGatesForTest{Needs: map[string]int{}, CellNeeds: map[string]int{}, ServersAt: fsmOpsVersion, CellAt: fsmOpsVersion}
	for _, g := range agentVersionGates {
		out.Needs[g.name] = g.v
		if !g.controlPlane {
			out.CellNeeds[g.name] = g.v
		} else {
			out.CellNeeds[g.name] = 0
		}
	}
	return out
}

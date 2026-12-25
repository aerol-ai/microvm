package cluster

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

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
// action_log_forward_e2e_test.go (pkg/api imports this package). Each
// serves the link, as every server of a remote cell does, so each writes
// the action log. s-1 leads and s-2 follows; both hold the PAT pat-token.
// It returns once the action-log gate is open on both and s-2 knows its
// leader.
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
	follower = start("s-2", false, []string{leader.gossip.ml.LocalNode().Address()})
	waitForVoter(t, leader, "s-2", 10*time.Second)
	linkWaitLong(t, "the action log on both servers, and s-2 knows its leader", func() bool {
		_, ok := follower.LookupMember("s-1")
		return leader.actionLogOn() == nil && follower.actionLogOn() == nil && follower.Leader() == "s-1" && ok
	})
	return leader, follower, leader.cfg, follower.cfg
}

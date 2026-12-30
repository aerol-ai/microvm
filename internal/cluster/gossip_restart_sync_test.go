package cluster

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/testport"
	"github.com/hashicorp/memberlist"
)

// freeGossipPort returns a loopback port free for both TCP and UDP, which
// memberlist binds together. A restarted node has to come back on the same
// one, so ":0" will not do.
func freeGossipPort(t *testing.T) int {
	t.Helper()
	return testport.Reserve(t, true)
}

type restartGossipNode struct {
	id, role, addr, cacheDir string
	peers                    []string
	refresh                  time.Duration
	gn                       *gossipNode
}

func (n *restartGossipNode) start(t *testing.T, key []byte) {
	t.Helper()
	gn, err := setupGossip(gossipSetupConfig{
		NodeID: n.id, BindAddr: n.addr, AdvertiseAddr: n.addr,
		APIURL: "http://" + n.addr, DataPlaneHost: "127.0.0.1",
		RaftAddr: n.addr, InternalURL: "https://" + n.addr, Role: n.role,
		BootstrapPeers: n.peers, GossipInterval: n.refresh,
		SecretKey: key, PeerCacheDir: n.cacheDir,
	}, nil, nil)
	if err != nil {
		t.Fatalf("start %s: %v", n.id, err)
	}
	n.gn = gn
}

// crash stops gossip without a leave message, as SIGKILL does.
func (n *restartGossipNode) crash() {
	if n.gn == nil {
		return
	}
	n.gn.stopRefresh()
	<-n.gn.refreshDone
	_ = n.gn.ml.Shutdown()
	n.gn = nil
}

func (n *restartGossipNode) seesAlive(ids []string) bool {
	if n.gn == nil {
		return false
	}
	alive := map[string]bool{}
	// gossip's own copies, not ml.Members(): memberlist rewrites the nodes
	// those point to while it runs (gossip_node_table.go).
	for _, m := range n.gn.nodes.snapshot() {
		if m.State == memberlist.StateAlive {
			alive[m.Name] = true
		}
	}
	for _, id := range ids {
		if !alive[id] {
			return false
		}
	}
	return true
}

// UC-481 on loopback: every server restarts at once, and each must see every
// worker and the ingress again without help from them.
//
// The two other ways back are switched off so the test cannot pass by luck:
// memberlist's periodic full sync (PushPullInterval 0), and the agents'
// rejoin (their refresh loop never ticks). A restarted server then learns the
// agents only by dialling the members it remembered (syncRememberedPeers).
// Without that it never sees them here; live, it saw them after up to 58 s,
// when an agent's full sync came round.
//
// A remembered agent hands over only the members it knows, so the agents
// must know each other before the crash, as full syncs make them live. A
// server remembers 3 of the 4 agents, and may learn the 4th only from them
// (#2494): its startup sync skips agents another restarted server already
// showed it, and gossip tells it of a new member only a few times.
func TestEveryServerSeesTheAgentsRightAfterAllServersRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-node gossip restart test")
	}
	saved := testTuneMemberlist
	t.Cleanup(func() { testTuneMemberlist = saved })
	testTuneMemberlist = func(c *memberlist.Config) {
		if saved != nil {
			saved(c)
		}
		c.PushPullInterval = 0
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	// With the full sync off, gossip alone may miss a node at first start,
	// so every node joins, and is joined by, the ones it must see directly:
	// each server the servers before it, each agent every server and the
	// agents before it.
	var servers, agents, all []*restartGossipNode
	var serverAddrs, agentAddrs []string
	for i := 1; i <= 3; i++ {
		n := &restartGossipNode{id: fmt.Sprintf("server-%d", i), role: config.NodeRoleServer,
			addr: fmt.Sprintf("127.0.0.1:%d", freeGossipPort(t)), cacheDir: t.TempDir(), refresh: 50 * time.Millisecond,
			peers: append([]string(nil), serverAddrs...)}
		serverAddrs = append(serverAddrs, n.addr)
		servers = append(servers, n)
	}
	for i, role := range []string{config.NodeRoleIngress, config.NodeRoleWorker, config.NodeRoleWorker, config.NodeRoleWorker} {
		n := &restartGossipNode{id: fmt.Sprintf("agent-%d", i+1), role: role,
			addr: fmt.Sprintf("127.0.0.1:%d", freeGossipPort(t)), cacheDir: t.TempDir(), refresh: time.Hour,
			peers: append(append([]string(nil), serverAddrs...), agentAddrs...)}
		agentAddrs = append(agentAddrs, n.addr)
		agents = append(agents, n)
	}
	all = append(append(all, servers...), agents...)
	var allIDs, agentIDs []string
	for _, n := range all {
		allIDs = append(allIDs, n.id)
	}
	for _, n := range agents {
		agentIDs = append(agentIDs, n.id)
	}
	t.Cleanup(func() {
		for _, n := range all {
			n.crash()
		}
	})
	for _, n := range all {
		n.start(t, key)
	}
	waitFor(t, 10*time.Second, "every node to see every node", func() bool {
		for _, n := range all {
			if !n.seesAlive(allIDs) {
				return false
			}
		}
		return true
	})
	waitFor(t, 10*time.Second, "every server to remember some agents", func() bool {
		for _, s := range servers {
			if len(newGossipMemberCache(s.cacheDir).load()) != maxCachedMemberPeers {
				return false
			}
		}
		return true
	})

	for _, s := range servers {
		s.crash()
	}
	for _, s := range servers {
		s.start(t, key)
	}
	waitFor(t, 5*time.Second, "every restarted server to see every agent", func() bool {
		for _, s := range servers {
			if !s.seesAlive(agentIDs) {
				return false
			}
		}
		return true
	})
}

// #2557: a restarted server push/pulls with a member it remembers even when
// its bootstrap join already showed it that member. Here the join reaches
// server-1, which knows agent-1 but not agent-2; only agent-1 knows agent-2.
// That is what a server partway through its own startup sync hands over when
// every server restarts at once. Gossip, probes and the full sync are off,
// so a push/pull is the only way a node learns a member, and server-2 sees
// agent-2 only by syncing with agent-1 itself.
func TestARestartedServerSyncsWithAMemberItCanAlreadySee(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-node gossip test")
	}
	saved := testTuneMemberlist
	t.Cleanup(func() { testTuneMemberlist = saved })
	testTuneMemberlist = func(c *memberlist.Config) {
		if saved != nil {
			saved(c)
		}
		c.PushPullInterval = 0
		c.GossipInterval = 0
		c.ProbeInterval = 0
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	// Every refresh loop is idle (1 h), so no node rejoins anyone.
	node := func(id, role string, peers ...string) *restartGossipNode {
		return &restartGossipNode{id: id, role: role, addr: fmt.Sprintf("127.0.0.1:%d", freeGossipPort(t)),
			cacheDir: t.TempDir(), refresh: time.Hour, peers: peers}
	}
	server1 := node("server-1", config.NodeRoleServer)
	agent1 := node("agent-1", config.NodeRoleWorker, server1.addr)
	agent2 := node("agent-2", config.NodeRoleWorker, agent1.addr)
	server2 := node("server-2", config.NodeRoleServer, server1.addr)
	all := []*restartGossipNode{server1, agent1, agent2, server2}
	t.Cleanup(func() {
		for _, n := range all {
			n.crash()
		}
	})
	for _, n := range []*restartGossipNode{server1, agent1, agent2} {
		n.start(t, key)
	}
	// agent-2's join returns once agent-1 has answered its push/pull, but
	// memberlist on agent-1 merges agent-2's state only after it answers
	// (handleConn: sendLocalState, then mergeRemoteState). So agent-1 may
	// not list agent-2 yet: wait for it. server-1 cannot learn agent-2
	// meanwhile: gossip, probes and the full sync are off, and no node
	// remembers a member to sync with at start.
	waitFor(t, 5*time.Second, "agent-1 to merge agent-2's join", func() bool {
		return agent1.seesAlive([]string{"agent-2"})
	})
	if server1.seesAlive([]string{"agent-2"}) {
		t.Fatalf("setup: server-1 sees %v members; want only agent-1 to know agent-2", server1.gn.ml.NumMembers())
	}
	if err := newGossipMemberCache(server2.cacheDir).remember([]string{agent1.addr}); err != nil {
		t.Fatal(err)
	}
	server2.start(t, key)
	waitFor(t, 5*time.Second, "server-2 to see agent-2 through agent-1", func() bool {
		return server2.seesAlive([]string{"server-1", "agent-1", "agent-2"})
	})
}

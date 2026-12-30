package cluster

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/memberlist"
	"github.com/hashicorp/raft"
)

// TestMain gives in-process test clusters fast Raft and gossip timers. Production keeps
// raft's defaults (1 s heartbeat and election timeouts); here a node elects
// itself in 250-500 ms instead of 1-2 s. 100 ms timers were tried and made a
// two-node leader step down between test steps under -race on a busy machine
// (TestEvictDeadOwnerRemovesRaftVoter), so these keep a 250 ms margin.
func TestMain(m *testing.M) {
	// Before any test sets it: a server that has read no file yet.
	cellLimitsGenerationAtStart = cellLimitsGenerationGauge.Value()
	testTuneRaft = func(c *raft.Config) {
		c.HeartbeatTimeout = 250 * time.Millisecond
		c.ElectionTimeout = 250 * time.Millisecond
		c.LeaderLeaseTimeout = 250 * time.Millisecond
		c.CommitTimeout = 10 * time.Millisecond
	}
	// Gossip probes and failure detection about 10x faster than memberlist's
	// LAN defaults (1 s probes, 4x suspicion, 30 s push-pull).
	testTuneMemberlist = func(c *memberlist.Config) {
		c.ProbeInterval = 100 * time.Millisecond
		c.ProbeTimeout = 50 * time.Millisecond
		c.SuspicionMult = 2
		c.GossipInterval = 20 * time.Millisecond
		c.PushPullInterval = time.Second
		c.GossipToTheDeadTime = 2 * time.Second
	}
	os.Exit(failOnUnlistedNodeCalls(m.Run()))
}

// failOnUnlistedNodeCalls fails a passing run in which any test sent a
// peer a node's own call to a customer route that no node calls as itself
// (node_self_calls.go, #2015): the peer refuses it, so a new self-call is
// caught where it is written. The other packages that reach DoPeer
// (internal/service, pkg/api, pkg/daemon) do the same in their TestMain.
func failOnUnlistedNodeCalls(code int) int {
	if hits := UnlistedNodeCalls(); len(hits) > 0 && code == 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests sent peers a node's own call to a customer route no node calls as itself: %v\n"+
			"Forward the caller's request (StampForward), or add the route to the self-call rows in internal/routetable.\n", hits)
		return 1
	}
	return code
}

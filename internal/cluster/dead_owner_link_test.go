package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestReconcileDeadOwnersSparesAnUnheardLinkCell pins the dead-owner rule
// with the BYOC link on (D8): while no gateway reports, an owner that
// gossip does not hold, or holds only at a link address, is unheard, not
// dead, and is not marked. An owner gossip holds at a real address and
// shows dead is marked as before. Once a gateway reports, an owner no
// report names is marked. Deleting `&& !c.linkUnheard(id)` from
// reconcileDeadOwners fails the first check.
func TestReconcileDeadOwnersSparesAnUnheardLinkCell(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-link", true, nil, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = time.Hour
	})
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	for _, p := range []struct{ sb, owner string }{
		{"sb-remote", "remote-w"}, {"sb-linked", "linked-w"}, {"sb-flat", "flat-w"},
	} {
		payload, _ := encodeCommand(command{Op: opPlace, SandboxID: p.sb, OwnerNodeID: p.owner})
		if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
			t.Fatal(err)
		}
	}
	self, _ := c.gossip.lookupMember(c.nodeID)
	seedGossipView(t, c, []Member{
		self,
		// A remote worker a gateway reported once, at its link address.
		{NodeID: "linked-w", Alive: false, Role: config.NodeRoleWorker, InternalURL: linkInternalURL("linked-w")},
		// A worker of the orchestrator's own network, dead in gossip.
		{NodeID: "flat-w", Alive: false, Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.9:7002"},
	})

	c.link = &orchestratorLink{witness: newLinkWitness()}
	defer func() { c.link = nil }() // Close would end a link server this test has none of

	c.reconcileDeadOwners(context.Background())
	marked := c.deadOwners.snapshot()
	for _, id := range []string{"remote-w", "linked-w"} {
		if _, ok := marked[id]; ok {
			t.Fatalf("%s was marked dead while no gateway reports: %v", id, marked)
		}
	}
	if _, ok := marked["flat-w"]; !ok {
		t.Fatalf("a dead owner gossip holds at a real address was not marked: %v", marked)
	}

	// A gateway reports, naming neither remote worker: both are marked.
	c.link.witness.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: JoinRoleIngress}}})
	c.reconcileDeadOwners(context.Background())
	marked = c.deadOwners.snapshot()
	for _, id := range []string{"remote-w", "linked-w", "flat-w"} {
		if _, ok := marked[id]; !ok {
			t.Fatalf("%s was not marked once a gateway reports: %v", id, marked)
		}
	}
}

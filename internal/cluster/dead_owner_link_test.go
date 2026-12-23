package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestReconcileDeadOwnersSparesAnUnheardLinkCell pins the dead-owner rule
// with the BYOC link on (D8, liveness.go): while no gateway reports, an
// owner that gossip does not hold, or holds only at a link address, is
// unheard, not dead: its mark is an unheard one, which the brake holds. An
// owner gossip holds at a real address and shows dead is marked dead as
// before. Once a gateway reports, an owner gossip does not hold is marked
// dead; one at a link address stays unheard until a gateway has reported
// for linkConfirmAfter, then its death is confirmed. Deleting the
// markUnheard branch from reconcileDeadOwners fails the first check.
func TestReconcileDeadOwnersSparesAnUnheardLinkCell(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-link", true, nil, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = time.Hour
	})
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	if c.deadOwnerLoopStop != nil {
		c.deadOwnerLoopStop() // the test drives each tick, and owns the witness's clock
	}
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

	now := time.Unix(1_000_000, 0)
	w := newLinkWitness()
	w.now = func() time.Time { return now }
	c.link = &orchestratorLink{witness: w}
	defer func() { c.link = nil }() // Close would end a link server this test has none of

	want := func(step string, unheard map[string]bool) {
		t.Helper()
		marked := c.deadOwners.snapshot()
		for id, isUnheard := range unheard {
			if _, ok := marked[id]; !ok {
				t.Fatalf("%s: %s is not marked: %v", step, id, marked)
			}
			if c.deadOwners.isUnheard(id) != isUnheard {
				t.Fatalf("%s: %s unheard = %v, want %v", step, id, !isUnheard, isUnheard)
			}
		}
	}
	c.reconcileDeadOwners(context.Background())
	want("no gateway reports", map[string]bool{"remote-w": true, "linked-w": true, "flat-w": false})
	if !c.fsm.brakeRecord().Held {
		t.Fatal("the brake does not hold an unheard cell")
	}

	// A gateway reports, naming neither remote worker: the one gossip does
	// not hold is dead; the link member waits for a settled gateway.
	w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: JoinRoleIngress}}})
	c.reconcileDeadOwners(context.Background())
	want("one report", map[string]bool{"remote-w": false, "linked-w": true, "flat-w": false})

	for range int(linkConfirmAfter / linkSyncEvery) {
		now = now.Add(linkSyncEvery)
		w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: JoinRoleIngress}}})
	}
	c.reconcileDeadOwners(context.Background())
	want("a settled gateway", map[string]bool{"remote-w": false, "linked-w": false, "flat-w": false})
}

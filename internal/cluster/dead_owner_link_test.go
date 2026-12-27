package cluster

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestReconcileDeadOwnersSparesAnUnheardLinkCell pins the dead-owner rule
// with the BYOC link on (D8, liveness.go): the default is hold. While no
// gateway reports, an owner gossip does not hold, or holds only at a link
// address, is unheard, not dead: its mark is an unheard one, which the
// brake holds. An owner gossip holds at a real address and shows dead is
// marked dead as before. A gateway reporting changes nothing for an owner
// no gateway ever named: no one saw it die (#1960 P1). A link member every
// gateway that named it has lost, once the witness has heard the cell for
// a whole evidence window, is dead. Deleting the markUnheard branch from
// markByVerdict fails the first check.
func TestReconcileDeadOwnersSparesAnUnheardLinkCell(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	// The test owns the witness's clock. New builds the link around this
	// witness before it starts the loops that read it; the clock is atomic
	// because those loops read it while the test moves it.
	var clock atomic.Int64
	clock.Store(time.Unix(1_000_000, 0).UnixNano())
	w := newLinkWitness()
	w.now = func() time.Time { return time.Unix(0, clock.Load()) }
	c, cleanup := newRemoteCellTestServer(t, "ldr-link", w, func(cfg *config.Config) {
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

	// A gateway names linked-w, then reports without it for a window:
	// linked-w is lost. remote-w, which no gateway ever named, stays
	// unheard however long the gateway reports.
	gw := func(ids ...string) {
		members := []LinkMember{{NodeID: "gw-1", Role: JoinRoleIngress}}
		for _, id := range ids {
			members = append(members, LinkMember{NodeID: id, Role: config.NodeRoleWorker})
		}
		w.record("gw-1", LinkReport{Members: members})
	}
	gw("linked-w")
	c.reconcileDeadOwners(context.Background())
	if _, marked := c.deadOwners.snapshot()["linked-w"]; marked {
		t.Fatal("a worker a gateway names is still marked")
	}
	for range int((linkEvidenceWindow + linkConfirmAfter) / linkSyncEvery) {
		clock.Add(int64(linkSyncEvery))
		gw()
	}
	c.reconcileDeadOwners(context.Background())
	want("a settled gateway lost it", map[string]bool{"remote-w": true, "linked-w": false, "flat-w": false})

	// The witness forgets linked-w after linkForgetAfter: forgetting is no
	// evidence, so its mark turns unheard again (#1960 P1).
	for range int(linkForgetAfter/linkSyncEvery) + 1 {
		clock.Add(int64(linkSyncEvery))
		gw()
	}
	if w.holds("linked-w") {
		t.Fatal("precondition: the witness still holds linked-w")
	}
	c.reconcileDeadOwners(context.Background())
	want("forgotten", map[string]bool{"remote-w": true, "linked-w": true, "flat-w": false})
}

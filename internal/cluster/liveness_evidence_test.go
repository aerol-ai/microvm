package cluster

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/hashicorp/memberlist"
)

// evidenceGW is one gateway's evidence about a node, for the table.
type evidenceGW int

const (
	gwNever     evidenceGW = iota // reports, and never named the node
	gwNaming                      // names it now
	gwDropped                     // named it, settled, reports without it
	gwSilent                      // named it, quiet since
	gwUnsettled                   // named it, reports without it, but its run is under linkConfirmAfter
	gwStale                       // named it 10 m ago, quiet since
)

func (g evidenceGW) String() string {
	return [...]string{"never", "naming", "dropped", "silent", "unsettled", "stale"}[g]
}

// evidenceCell is a remote cell's server with no Raft: enough to judge.
func evidenceCell(t *testing.T) (*Cluster, *linkWitness) {
	t.Helper()
	c, l := linkTestCluster(t)
	c.fsm = newPlacementFSM()
	c.capacityLeases = newCapacityLeaseCache(c.nodeID, nil, 0, nil)
	c.brake = newMassDeathBrake(config.Config{})
	c.deadOwners = newDeadOwnerTracker()
	return c, l.witness
}

// TestLivenessEvidenceTable is the rule over every evidence state (#1960):
// the node's own link up or down, each of two gateways naming it, having
// dropped it, silent, unsettled, or with only a sighting from before the
// window, this server fresh (heard the cell for
// under one evidence window) or old, the node forgotten by the witness or
// known, and the operator's delete. The default is hold: a node whose own
// link is down is dead only when every gateway that named it is settled
// and none names it any more, and this server has heard a whole window. A
// gateway that names it keeps it alive (a veto, timed for its alert).
func TestLivenessEvidenceTable(t *testing.T) {
	states := []evidenceGW{gwNever, gwNaming, gwDropped, gwSilent, gwUnsettled, gwStale}
	// A stale sighting counts only when it is the node's last: one more
	// than a window before another gateway's sighting is no evidence, so
	// that quiet gateway does not hold the node.
	effective := func(s, other evidenceGW) evidenceGW {
		if s != gwStale {
			return s
		}
		if other == gwNever || other == gwStale {
			return gwSilent
		}
		return gwNever
	}
	now := time.Unix(2_000_000, 0)
	expect := func(own, denied, fresh, forgotten bool, g1, g2 evidenceGW) (deathVerdict, bool) {
		g1, g2 = effective(g1, g2), effective(g2, g1)
		named := func(s evidenceGW) bool { return s != gwNever }
		any := func(s evidenceGW) bool { return g1 == s || g2 == s }
		// The gateways lost it: every namer settled, none names it, and
		// this server heard a whole window. That wins over its own link.
		lost := !forgotten && (named(g1) || named(g2)) && !fresh &&
			!any(gwNaming) && !any(gwSilent) && !any(gwUnsettled)
		switch {
		case denied, lost:
			return deathConfirmed, false
		case own:
			return deathNone, false
		case forgotten || (!named(g1) && !named(g2)):
			return deathUnheard, false
		case any(gwNaming):
			return deathNone, true
		}
		return deathUnheard, false
	}
	cases := 0
	for _, own := range []bool{false, true} {
		for _, denied := range []bool{false, true} {
			for _, fresh := range []bool{false, true} {
				for _, forgotten := range []bool{false, true} {
					for _, g1 := range states {
						for _, g2 := range states {
							if forgotten && (g1 == gwNaming || g2 == gwNaming) {
								continue // a node a gateway names now is never forgotten
							}
							cases++
							name := fmt.Sprintf("own=%v/denied=%v/fresh=%v/forgotten=%v/%s+%s", own, denied, fresh, forgotten, g1, g2)
							c, w := evidenceCell(t)
							w.now = func() time.Time { return now }
							node := linkWitnessed{m: LinkMember{NodeID: "w-1", Role: config.NodeRoleWorker}, seenBy: map[string]time.Time{}}
							for gw, s := range map[string]evidenceGW{"gw-1": g1, "gw-2": g2} {
								run := linkGatewayRun{since: now.Add(-time.Hour), last: now.Add(-time.Second)}
								switch s {
								case gwNaming:
									node.seenBy[gw] = now.Add(-2 * time.Second)
								case gwDropped:
									node.seenBy[gw] = now.Add(-time.Minute)
								case gwSilent:
									node.seenBy[gw] = now.Add(-time.Minute)
									run.last = now.Add(-30 * time.Second)
								case gwUnsettled:
									node.seenBy[gw] = now.Add(-time.Minute)
									run.since = now.Add(-10 * time.Second)
								case gwStale:
									node.seenBy[gw] = now.Add(-10 * time.Minute)
									run.last = now.Add(-30 * time.Second)
								}
								w.gateways[gw] = run
								if at := node.seenBy[gw]; at.After(node.seen) {
									node.seen = at
								}
							}
							// A known node with no sighting by either gateway (never+never)
							// cannot come from record, which always keeps the last one;
							// it is held all the same.
							if !forgotten {
								w.nodes["w-1"] = node
							}
							w.last = now.Add(-time.Second)
							w.heardSince = now.Add(-time.Hour)
							if fresh {
								w.heardSince = now.Add(-time.Minute)
							}
							if own {
								c.capacityLeases.setReportedUnmarked("w-1", capacity.Snapshot{}, time.Now())
							}
							if denied {
								applyDenyLogAt(t, c.fsm, 1, denyCmd("w-1", 1))
							}
							j := c.newLivenessJudge(time.Now(), nil, true)
							wantV, wantVeto := expect(own, denied, fresh, forgotten, g1, g2)
							if got := j.verdict("w-1"); got != wantV || j.vetoes["w-1"] != wantVeto {
								t.Errorf("%s: verdict %d veto %v, want %d veto %v", name, got, j.vetoes["w-1"], wantV, wantVeto)
							}
							// One answer for "alive": the peer check that lets the
							// worker's lease reads through says what the loop says.
							if alive, peer := c.ownerAlive("w-1"), IsLivePeer(c, "w-1"); alive != peer || alive != (wantV == deathNone) {
								t.Errorf("%s: ownerAlive %v, IsLivePeer %v, want both %v", name, alive, peer, wantV == deathNone)
							}
						}
					}
				}
			}
		}
	}
	if cases < 480 {
		t.Fatalf("only %d cases", cases)
	}
}

// TestLivenessJudgeFlatAndServers: on a remote cell the orchestrator's own
// nodes are judged by gossip, those gossip still holds at their own address
// and those it held there lately, once the member list dropped them; a
// server without the link in a remote cell holds every node behind it
// unheard, and the leader counts the servers missing the link.
func TestLivenessJudgeFlatAndServers(t *testing.T) {
	c, _ := evidenceCell(t)
	c.gossip.memberIndex.upsert(Member{NodeID: "flat-alive", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.5:7002", Alive: true})
	c.gossip.memberIndex.upsert(Member{NodeID: "flat-dead", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.6:7002", Alive: false})
	c.gossip.memberIndex.upsert(Member{NodeID: "linked", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("linked"), Alive: true})
	j := c.newLivenessJudge(time.Now(), nil, true)
	c.brake.observe(j, c.gossip.members(), time.Now())
	for id, want := range map[string]deathVerdict{"flat-alive": deathNone, "flat-dead": deathUnconfirmed, "linked": deathUnheard, "unknown": deathUnheard} {
		if got := j.verdict(id); got != want {
			t.Errorf("%s = %d, want %d", id, got, want)
		}
	}
	// The member list drops flat-dead on its next refresh: it is still
	// judged by gossip, not held as unheard.
	seedIndex := newGossipMemberIndex()
	c.gossip.memberIndex = seedIndex
	if got := c.ownerVerdict("flat-dead"); got != deathUnconfirmed {
		t.Fatalf("a flat node the list dropped = %d, want unconfirmed", got)
	}

	// A server without the link, in a cell whose peer servers serve it.
	c2, _ := evidenceCell(t)
	c2.link = nil
	for i, lk := range []bool{true, false} {
		c2.gossip.memberIndex.upsert(Member{NodeID: fmt.Sprintf("orch-%d", i+2), Role: config.NodeRoleServer,
			InternalURL: fmt.Sprintf("https://10.0.1.%d:7002", i+2), Alive: true, LinkServer: lk})
	}
	j2 := c2.newLivenessJudge(time.Now(), map[string]bool{"orch-2": true, "orch-3": true}, true)
	if !j2.remote || j2.missing != 2 {
		t.Fatalf("remote %v, missing %d, want true and 2 (orch-3 and this server)", j2.remote, j2.missing)
	}
	if got := j2.verdict("w-behind-link"); got != deathUnheard {
		t.Fatalf("a node behind the link, judged by a server without it = %d", got)
	}
	if got := j2.verdict("orch-3"); got != deathNone {
		t.Fatalf("a live server = %d", got)
	}
	c2.noteLinkServers(j2)
	if linkServersMissing.Value() != 2 {
		t.Fatalf("missing gauge = %d", linkServersMissing.Value())
	}
	c2.noteLinkServers(&livenessJudge{})
	if linkServersMissing.Value() != 0 {
		t.Fatal("the gauge did not clear")
	}

	// A flat cluster has no remote rule at all.
	c3, _ := evidenceCell(t)
	c3.link = nil
	if j3 := c3.newLivenessJudge(time.Now(), nil, true); j3.remote || j3.missing != 0 || j3.verdict("unknown") != deathUnconfirmed {
		t.Fatal("a flat cluster judged by the remote rule")
	}
}

// TestGatewayVetoIsTimed: a gateway naming a node whose own link is down
// keeps it alive, and the leader times how long that lasts for its alert.
func TestGatewayVetoIsTimed(t *testing.T) {
	c, _ := evidenceCell(t)
	b := c.brake
	t0 := time.Unix(3_000_000, 0)
	b.noteVetoes(map[string]bool{"w-1": true}, t0)
	b.noteVetoes(map[string]bool{"w-1": true, "w-2": true}, t0.Add(5*time.Minute))
	if livenessVetoOldest.Value() != 300 {
		t.Fatalf("oldest veto = %d s, want 300", livenessVetoOldest.Value())
	}
	b.noteVetoes(map[string]bool{"w-2": true}, t0.Add(11*time.Minute))
	if livenessVetoOldest.Value() != 360 {
		t.Fatalf("after w-1's veto ended: oldest = %d s, want 360", livenessVetoOldest.Value())
	}
	b.noteVetoes(nil, t0.Add(12*time.Minute))
	if livenessVetoOldest.Value() != 0 {
		t.Fatal("no veto, but the gauge is not 0")
	}
}

// TestBrakeEvidenceTable runs the rule end to end on a real leader: one
// worker's evidence per case, the brake held by the rest of the cell, and
// whether the worker's sandbox moves.
func TestBrakeEvidenceTable(t *testing.T) {
	type step func(b *brakeCell, reports map[string][]string)
	cut := func(b *brakeCell, reports map[string][]string) { // gw-1's site goes quiet
		for range 4 {
			b.round(reports, "gw-2")
		}
	}
	for _, tc := range []struct {
		name    string
		setup   step
		moved   bool
		w3Moved bool // a release freed w-3 too
		w1Held  bool // w-1 is in held_nodes
	}{
		{"own link up, gateways lost it", func(b *brakeCell, r map[string][]string) {
			r["gw-1"] = []string{"gw-1", "w-2"}
			b.c.capacityLeases.setReportedUnmarked("w-1", capacity.Snapshot{}, time.Now())
			for range 20 {
				b.round(r, "gw-1", "gw-2")
			}
		}, true, false, false}, // the gateways win
		{"every gateway that named it lost it", func(b *brakeCell, r map[string][]string) {
			r["gw-1"] = []string{"gw-1", "w-2"}
			for range 20 {
				b.round(r, "gw-1", "gw-2")
			}
		}, true, false, false},
		{"a gateway still names it", func(b *brakeCell, r map[string][]string) {
			for range 20 {
				b.round(r, "gw-1", "gw-2")
			}
			b.c.capacityLeases.setReportedUnmarked("w-1", capacity.Snapshot{}, time.Now().Add(-time.Hour))
		}, false, false, false},
		{"the gateway that named it is silent", cut, false, false, true},
		{"the gateway dropped it but is unsettled", func(b *brakeCell, r map[string][]string) {
			b.round(r, "gw-2")
			b.round(r, "gw-2")
			b.round(r, "gw-2")
			b.round(r, "gw-2") // gw-1 quiet for 8 s: its run starts again
			r["gw-1"] = []string{"gw-1", "w-2"}
			b.round(r, "gw-1", "gw-2")
		}, false, false, true},
		{"a fresh leader", func(b *brakeCell, r map[string][]string) {
			b.w.mu.Lock()
			b.w.heardSince = time.Unix(0, b.at.Load())
			b.w.mu.Unlock()
			r["gw-1"] = []string{"gw-1", "w-2"}
			for range 20 {
				b.round(r, "gw-1", "gw-2")
			}
		}, false, false, true},
		{"forgotten", func(b *brakeCell, r map[string][]string) {
			b.w.mu.Lock()
			delete(b.w.nodes, "w-1")
			b.w.mu.Unlock()
		}, false, false, true},
		{"released before the cut", func(b *brakeCell, r map[string][]string) {
			b.c.reconcileDeadOwners(context.Background()) // w-3's hold
			if _, err := b.c.ReleaseBrake(context.Background(), brakeAdmin("alice"), "w-3's site is gone", nil); err != nil {
				b.t.Fatal(err)
			}
			cut(b, r)
		}, false, true, true},
		{"released after the cut", func(b *brakeCell, r map[string][]string) {
			cut(b, r)
			b.c.reconcileDeadOwners(context.Background())
			if _, err := b.c.ReleaseBrake(context.Background(), brakeAdmin("alice"), "site 1 is gone", nil); err != nil {
				b.t.Fatal(err)
			}
		}, true, true, false},
		{"deleted by an operator", func(b *brakeCell, r map[string][]string) {
			cut(b, r)
			applyRaftCommand(b.t, b.c, denyCmd("w-1", time.Now().UnixNano()))
		}, true, false, false},
		{"called gone by an operator", func(b *brakeCell, r map[string][]string) {
			cut(b, r)
			b.c.gone.markGone("w-1", time.Now())
		}, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrakeCell(t, 3, true, nil)
			// w-3 is unheard from the start (no gateway ever named it), so
			// the brake holds whatever w-1's evidence says.
			reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-2"}}
			b.settle(reports)
			b.ticks()
			if !b.c.fsm.brakeRecord().Held {
				t.Fatal("precondition: the brake does not hold")
			}
			tc.setup(b, reports)
			b.ticks()
			b.ticks()
			if tc.moved {
				b.wantMoved("sb-1")
			} else {
				b.wantOwner("sb-1", "w-1")
			}
			if tc.w3Moved {
				b.wantMoved("sb-3")
			} else {
				b.wantOwner("sb-3", "w-3")
			}
			// One verdict: the brake holds, and held_nodes, its gauge and
			// the held flag agree.
			st := b.c.BrakeStatus()
			var wantHeld []string
			if tc.w1Held {
				wantHeld = append(wantHeld, "w-1 unheard")
			}
			if !tc.w3Moved {
				wantHeld = append(wantHeld, "w-3 unheard")
			}
			if !st.Held || brakeHeldGauge.Value() != 1 || int(brakeHeldNodes.Value()) != len(st.HeldNodes) || !slices.Equal(heldNodes(st), wantHeld) {
				t.Fatalf("status %+v, gauges %d/%d", st, brakeHeldGauge.Value(), brakeHeldNodes.Value())
			}
		})
	}
}

// TestLinkServerGossipRoundTrip: a server that serves the link gossips it
// ("lk"), so every server of a remote cell, one without the link too,
// knows the cell is remote; a server without it gossips nothing new.
func TestLinkServerGossipRoundTrip(t *testing.T) {
	for _, served := range []bool{true, false} {
		d := newGossipDelegate("s1", "", "http://s1:21212", "", "s1:7000", "https://s1:7002", config.NodeRoleServer, "", nil)
		d.linkServer = served
		d.refreshMeta()
		enc := d.NodeMeta(memberlist.MetaMaxSize)
		if strings.Contains(string(enc), `"lk":true`) != served {
			t.Fatalf("served %v: meta %s", served, enc)
		}
		m := memberFromMemberlistNode(&memberlist.Node{Name: "s1", State: memberlist.StateAlive, Meta: enc})
		if m.LinkServer != served {
			t.Fatalf("served %v: decoded %v", served, m.LinkServer)
		}
		if self := (&gossipNode{delegate: d}).selfMember(); self.LinkServer != served {
			t.Fatalf("served %v: self %v", served, self.LinkServer)
		}
	}
}

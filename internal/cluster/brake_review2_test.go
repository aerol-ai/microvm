package cluster

// Regression tests from the second review of #1960 (round 2). Each one was
// a reviewer's probe that failed, or a test gap a planted break got
// through; the comment names the finding.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// P2-A. One answer for "alive". The gateways' gossip lost w-1 (UDP gossip
// blocked, say) while its capacity pushes still ride a gateway's entry.
// The gateways' settled absence wins: the dead-owner loop and the peer
// check that lets w-1's lease reads through both call it dead, so w-1
// cannot renew its lease and fences itself, and its sandboxes move after
// its grace, never before.
func TestOneAnswerForAlive(t *testing.T) {
	b := newBrakeCell(t, 1, true, func(cfg *config.Config) { cfg.ClusterDeadOwnerGrace = 120 * time.Second })
	// Another worker's long lease sets that worker's wait, not w-1's.
	b.c.capacityLeases.setReportedUnmarked("w-big", leaseSnapshot(10*time.Minute), time.Now())
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}}
	b.settle(reports)
	refreshView(t, b)
	b.ticks()
	if !IsLivePeer(b.c, "w-1") || !b.c.ownerAlive("w-1") {
		t.Fatal("precondition: w-1 is not alive while a gateway names it")
	}
	reports["gw-1"] = []string{"gw-1"}
	// gw-1's list lost its only other name, so gw-1 settles again before
	// its silence counts (#2012 item 3).
	for range int(linkConfirmAfter/linkSyncEvery) + 5 {
		b.round(reports, "gw-1")
		b.c.capacityLeases.setReportedUnmarked("w-1", leaseSnapshot(60*time.Second), time.Now())
	}
	refreshView(t, b)
	disagreed := livenessViewsDisagree.Value()
	b.c.reconcileDeadOwners(context.Background())
	if alive, peer := b.c.ownerAlive("w-1"), IsLivePeer(b.c, "w-1"); alive || peer {
		t.Fatalf("ownerAlive %v, IsLivePeer %v: the gateways lost w-1, so both must say dead", alive, peer)
	}
	if livenessViewsDisagree.Value() == disagreed {
		t.Fatal("w-1's own link and the gateways disagree, and nothing counted it")
	}
	if b.c.deadOwners.isUnheard("w-1") {
		t.Fatal("a confirmed death was marked unheard")
	}
	b.wantOwner("sb-1", "w-1") // inside its grace: twice its 60 s lease
	b.c.deadOwners.mu.Lock()
	b.c.deadOwners.firstSeen["w-1"] = time.Now().Add(-121 * time.Second)
	b.c.deadOwners.mu.Unlock()
	b.c.reconcileDeadOwners(context.Background())
	b.wantMoved("sb-1")
}

// livePeer judges only the nodes behind a remote cell's link; every other
// node is the member check's, read from gossip as the loop reads it.
func TestLivePeerJudgesOnlyNodesBehindTheLink(t *testing.T) {
	if alive, judged := (*Cluster)(nil).livePeer("w-1"); alive || judged {
		t.Fatal("a nil cluster judged a peer")
	}
	if alive, judged := (&Cluster{}).livePeer("w-1"); alive || judged {
		t.Fatal("a cluster with no gossip judged a peer")
	}
	c, w := evidenceCell(t)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "srv-2", Role: config.NodeRoleServer, InternalURL: "https://10.0.0.2:7002", Alive: true})
	if _, judged := c.livePeer("srv-2"); judged {
		t.Fatal("a server in gossip at its own address was judged by the link")
	}
	if !IsLivePeer(c, "srv-2") {
		t.Fatal("the member check lost a live server")
	}
	w.record("gw-1", reportOf("gw-1", "w-1"))
	if alive, judged := c.livePeer("w-1"); !alive || !judged {
		t.Fatalf("a worker a gateway names: alive %v judged %v", alive, judged)
	}
	flat, _ := evidenceCell(t)
	flat.link = nil
	if _, judged := flat.livePeer("w-1"); judged {
		t.Fatal("a flat cluster's peer was judged by the link")
	}
}

// P2-B. A node's lease sets only its own wait. w-old once reported a 1 h
// lease and was scaled in 3 hours ago; w-1, whose own lease is 60 s, is
// moved 125 s after its confirmed death, not 2 hours.
func TestStaleLongLeaseSlowsNoOtherFailover(t *testing.T) {
	b := newBrakeCell(t, 1, true, func(cfg *config.Config) { cfg.ClusterDeadOwnerGrace = 120 * time.Second })
	b.c.capacityLeases.setReportedUnmarked("w-old", leaseSnapshot(time.Hour), time.Now())
	ageZoneFact(b.c, "w-old", 3*time.Hour)

	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}}
	b.settle(reports)
	reports["gw-1"] = []string{"gw-1"}
	b.c.capacityLeases.setReportedUnmarked("w-1", leaseSnapshot(60*time.Second), time.Now().Add(-time.Hour)) // own link down
	for range int(linkConfirmAfter/linkSyncEvery) + 1 {
		b.round(reports, "gw-1")
	}
	b.c.reconcileDeadOwners(context.Background())
	b.c.deadOwners.mu.Lock()
	b.c.deadOwners.firstSeen["w-1"] = time.Now().Add(-125 * time.Second)
	b.c.deadOwners.mu.Unlock()
	b.c.reconcileDeadOwners(context.Background())
	b.wantMoved("sb-1")
	if deadOwnerGraceRaised.Value() != 0 || deadOwnerGraceSeconds.Value() != 120 {
		t.Fatalf("an old lease raised the cell's gauges: raised %d, %d s", deadOwnerGraceRaised.Value(), deadOwnerGraceSeconds.Value())
	}
	if got := b.c.deadOwnerGraces(true, time.Now())("w-old"); got != 2*time.Hour {
		t.Fatalf("w-old's own wait = %s, want twice its own lease", got)
	}
}

// ageZoneFact makes nodeID's last report to this server ago old.
func ageZoneFact(c *Cluster, nodeID string, ago time.Duration) {
	z := &c.capacityLeases.zones
	z.mu.Lock()
	f := z.zones[nodeID]
	f.seen = time.Now().Add(-ago)
	z.zones[nodeID] = f
	z.mu.Unlock()
}

// P2-B. A node this server holds no lease for waits twice the longest
// lease reported within the last hour, leaving out a node deleted or
// called gone; a lease older than that counts for its own node only, so a
// follower that keeps an old one brings no old maximum back when it
// leads. A deleted node's facts go with its delete.
func TestDeadOwnerGraceForANodeWithNoLease(t *testing.T) {
	b := newBrakeCell(t, 1, true, func(cfg *config.Config) { cfg.ClusterDeadOwnerGrace = 120 * time.Second })
	unknown := func() time.Duration { return b.c.deadOwnerGraces(true, time.Now())("w-new") }
	b.c.capacityLeases.setReportedUnmarked("w-old", leaseSnapshot(time.Hour), time.Now())
	ageZoneFact(b.c, "w-old", recentLeaseWindow+time.Minute)
	if got := unknown(); got != 120*time.Second {
		t.Fatalf("a lease older than the window counted: %s", got)
	}
	b.c.capacityLeases.setReportedUnmarked("w-2", leaseSnapshot(10*time.Minute), time.Now())
	if got := unknown(); got != 20*time.Minute || deadOwnerGraceRaised.Value() != 1 {
		t.Fatalf("a recent 10 min lease: %s, raised %d", got, deadOwnerGraceRaised.Value())
	}
	b.c.capacityLeases.setReportedUnmarked("w-3", leaseSnapshot(15*time.Minute), time.Now())
	b.c.gone.markGone("w-3", time.Now())
	if got := unknown(); got != 20*time.Minute {
		t.Fatalf("a gone node's lease counted: %s", got)
	}
	applyRaftCommand(t, b.c, denyCmd("w-2", time.Now().UnixNano()))
	if got := unknown(); got != 120*time.Second {
		t.Fatalf("a deleted node's lease counted: %s", got)
	}

	b.c.capacityLeases.setReportedUnmarked("w-1", leaseSnapshot(60*time.Second), time.Now())
	if _, err := b.c.DeleteNode(context.Background(), "w-1", true); err != nil {
		t.Fatal(err)
	}
	if b.c.capacityLeases.ownershipLeaseOf("w-1") != 0 {
		t.Fatal("a deleted node's lease outlived its delete")
	}
}

// P3-A. A gateway that reconnects settles again however short the gap: a
// new sync session (lane 0) starts its run, so the lists of a gateway
// whose gossip is filling in confirm no death for linkConfirmAfter. A
// session on another lane stops no report and starts nothing.
func TestGatewayReconnectSettlesAgain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		gap       time.Duration
		lane      int
		reconnect bool
		wantLost  bool // 8 s after the gap
	}{
		{name: "gap 8s", gap: 8 * time.Second},
		{name: "gap 2s, new sync session", gap: 2 * time.Second, reconnect: true},
		{name: "gap 2s, new session on lane 1", gap: 2 * time.Second, lane: 1, reconnect: true, wantLost: true},
		{name: "gap 2s, no new session", gap: 2 * time.Second, wantLost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrakeCell(t, 1, true, nil)
			// w-2 stays in gw-1's lists: losing w-1 is half of the other
			// names, so the shrink rule (#2012 item 3) starts nothing here.
			b.settle(map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}})
			b.at.Add(int64(tc.gap - linkSyncEvery))
			if tc.reconnect {
				b.c.linkGatewayLinked("gw-1", tc.lane)
			}
			empty := map[string][]string{"gw-1": {"gw-1", "w-2"}}
			for range 4 {
				b.round(empty, "gw-1")
			}
			if lost := b.w.verdict("w-1") == witnessLost; lost != tc.wantLost {
				t.Fatalf("lost %v 8 s after the gap, want %v", lost, tc.wantLost)
			}
			if tc.gap > linkReportAlive {
				return // the cell went unheard: a whole window before any death
			}
			for range int(linkConfirmAfter / linkSyncEvery) {
				b.round(empty, "gw-1")
			}
			if v := b.w.verdict("w-1"); v != witnessLost {
				t.Fatalf("verdict %d once the gateway settled again, want lost", v)
			}
		})
	}
	(&Cluster{}).linkGatewayLinked("gw-1", 0) // no link: nothing to start
}

// P3-A. A report that names nothing, or leaves out the gateway after its
// run named it, starts the run again: its gossip may be filling in. A
// gateway whose lists never named itself starts again on an empty one.
// So does a list that keeps the gateway but drops more than half of the
// others, down to the gateway alone (#2012 item 3).
func TestLinkWitnessShortListStartsTheRunAgain(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after []string // the lists before and after the short one
		short         LinkReport
	}{
		{"empty", []string{"gw-1", "w-1", "w-2"}, []string{"gw-1", "w-2"}, LinkReport{}},
		{"leaves itself out", []string{"gw-1", "w-1", "w-2"}, []string{"gw-1", "w-2"}, reportOf("w-2")},
		{"empty, never named itself", []string{"w-1", "w-2"}, []string{"w-2"}, LinkReport{}},
		// #2012 item 3: on the same session, with no gap.
		{"names only itself", []string{"gw-1", "w-1", "w-2"}, []string{"gw-1", "w-2"}, reportOf("gw-1")},
		{"drops more than half", []string{"gw-1", "w-1", "w-2", "w-3"}, []string{"gw-1", "w-2", "w-3"}, reportOf("gw-1", "w-3")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newLinkWitness()
			at := brakeT0
			w.now = func() time.Time { return at }
			send := func(r LinkReport) {
				at = at.Add(linkSyncEvery)
				w.record("gw-1", r)
			}
			for range int((linkEvidenceWindow+linkConfirmAfter)/linkSyncEvery) + 1 {
				send(reportOf(tc.before...))
			}
			send(tc.short)
			for range 4 {
				send(reportOf(tc.after...))
			}
			if v := w.verdict("w-1"); v != witnessUnheard {
				t.Fatalf("verdict %d, want unheard until the gateway settles again", v)
			}
			for range int(linkConfirmAfter / linkSyncEvery) {
				send(reportOf(tc.after...))
			}
			if v := w.verdict("w-1"); v != witnessLost {
				t.Fatalf("verdict %d once settled, want lost", v)
			}
		})
	}
}

// TestLinkWitnessHalfDroppedCountsAtOnce (#2012 item 3): a list that
// drops half of the other names or fewer is a death the gateway saw, not
// a gossip blip, so the run goes on and the dropped node is lost once its
// last sighting is older than linkReportAlive. The count is of distinct
// names: one named twice is still one.
func TestLinkWitnessHalfDroppedCountsAtOnce(t *testing.T) {
	w := newLinkWitness()
	at := brakeT0
	w.now = func() time.Time { return at }
	send := func(r LinkReport) {
		at = at.Add(linkSyncEvery)
		w.record("gw-1", r)
	}
	for range int((linkEvidenceWindow+linkConfirmAfter)/linkSyncEvery) + 1 {
		send(reportOf("gw-1", "w-1", "w-2", "w-2"))
	}
	for range 4 {
		send(reportOf("gw-1", "w-2"))
	}
	if v := w.verdict("w-1"); v != witnessLost {
		t.Fatalf("verdict %d after the gateway dropped one of two, want lost", v)
	}
}

// P3-B. A release frees the cut it was for. w-1 is cut, released (inside
// its grace, so not moved yet), heard again, and cut a second time: the
// second cut is held, and the heal ended its release in Raft too.
func TestBrakeReleaseFreesOnlyItsCut(t *testing.T) {
	b := newBrakeCell(t, 3, true, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = 3 * time.Second
		cfg.ClusterBrakeWindow = time.Minute
	})
	ctx := context.Background()
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}, "gw-2": {"gw-2", "w-2", "w-3"}}
	b.settle(reports)
	b.c.reconcileDeadOwners(ctx)
	for range 4 {
		b.round(reports, "gw-2") // site 1 cut
	}
	b.c.reconcileDeadOwners(ctx)
	if got := heldNodes(b.c.BrakeStatus()); !slices.Equal(got, []string{"w-1 unheard"}) {
		t.Fatalf("precondition: held %v", got)
	}
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "site 1 is gone; move w-1", nil); err != nil {
		t.Fatal(err)
	}
	b.c.reconcileDeadOwners(ctx)
	b.wantOwner("sb-1", "w-1") // inside its grace
	for range 2 {
		b.round(reports, "gw-1", "gw-2") // the cut heals
	}
	b.c.reconcileDeadOwners(ctx)
	if _, marked := b.c.deadOwners.snapshot()["w-1"]; marked {
		t.Fatal("precondition: w-1 still marked after it was heard")
	}
	if _, released := b.c.fsm.brakeRecord().ReleasedNodes["w-1"]; released {
		t.Fatal("the heal did not end w-1's release in Raft")
	}
	for range 4 {
		b.round(reports, "gw-2") // a second, separate cut
	}
	b.c.reconcileDeadOwners(ctx)
	time.Sleep(3200 * time.Millisecond)
	b.c.reconcileDeadOwners(ctx)
	b.wantOwner("sb-1", "w-1")
	if got := heldNodes(b.c.BrakeStatus()); !slices.Equal(got, []string{"w-1 unheard"}) {
		t.Fatalf("the second cut: held %v", got)
	}
}

// P3-B. Until the write that ends a healed node's release lands (it failed,
// or the leader changed first), the leader holds the node from its own
// note of the heal: the release still in Raft does not cover a new cut.
func TestBrakeHoldsAHealedNodeBeforeItsReleaseEnds(t *testing.T) {
	b := newBrakeCell(t, 3, true, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = 3 * time.Second
		cfg.ClusterBrakeWindow = time.Minute
	})
	ctx := context.Background()
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}, "gw-2": {"gw-2", "w-2", "w-3"}}
	b.settle(reports)
	b.c.reconcileDeadOwners(ctx)
	for range 4 {
		b.round(reports, "gw-2") // site 1 cut
	}
	b.c.reconcileDeadOwners(ctx)
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "site 1 is gone; move w-1", nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		b.round(reports, "gw-1", "gw-2") // the cut heals
	}
	// Noted, as every server notes it, but not yet written to Raft.
	b.c.brake.noteHeard(b.c.newLivenessJudge(time.Now(), nil, false), b.c.fsm.brakeRecord())
	for range 4 {
		b.round(reports, "gw-2") // a second cut
	}
	if _, released := b.c.fsm.brakeRecord().ReleasedNodes["w-1"]; !released {
		t.Fatal("precondition: w-1's release already ended in Raft")
	}
	b.c.deadOwners.mu.Lock()
	b.c.deadOwners.firstSeen["w-1"] = time.Now().Add(-time.Minute) // past its grace
	b.c.deadOwners.mu.Unlock()
	b.c.reconcileDeadOwners(ctx)
	b.wantOwner("sb-1", "w-1")
	if got := heldNodes(b.c.BrakeStatus()); !slices.Equal(got, []string{"w-1 unheard"}) {
		t.Fatalf("the second cut: held %v", got)
	}
}

// P3-B. Every server keeps the heals of released nodes, by the release they
// were heard under: a new release of the node is not spent by an old heal,
// and an entry goes once its release does.
func TestBrakeNoteHeardKeepsHealsByRelease(t *testing.T) {
	c, w := evidenceCell(t)
	at := brakeT0
	w.now = func() time.Time { return at }
	until1, until2 := brakeT0.Add(5*time.Minute), brakeT0.Add(9*time.Minute)
	rec := BrakeRecord{Held: true, ReleasedNodes: map[string]time.Time{"w-1": until1, "w-2": until1}}
	w.record("gw-1", reportOf("gw-1", "w-1"))
	c.brake.noteHeard(c.newLivenessJudge(time.Now(), nil, false), rec)
	if got := c.brake.spentReleases(rec); len(got) != 1 || !got["w-1"].Equal(until1) {
		t.Fatalf("spent = %v, want w-1 under its release", got)
	}
	rec.ReleasedNodes["w-1"] = until2 // released again
	if got := c.brake.spentReleases(rec); len(got) != 0 {
		t.Fatalf("an old heal spent a new release: %v", got)
	}
	at = at.Add(time.Minute) // w-1 is not named now
	c.brake.noteHeard(c.newLivenessJudge(time.Now(), nil, false), rec)
	c.brake.mu.Lock()
	left := len(c.brake.spent)
	c.brake.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d heal entries outlived their release", left)
	}
}

// P3-B. The FSM's side: a change with Heard ends only the releases it names
// at their own end, and never touches the hold; freeing the brake ends
// every release, so a node held again later is not released (N20).
func TestBrakeFSMHeardAndFreeEndReleases(t *testing.T) {
	f := newPlacementFSM()
	apply := func(i uint64, cmd command) any { return applyDenyLogAt(t, f, i, cmd) }
	apply(1, setBrakeCmd(true, BrakeReasonUnheard, brakeT0))
	apply(2, releaseBrakeCmd("alice", "site gone", brakeT0.Add(time.Minute), "w-1", "w-2", "w-3"))
	until := brakeT0.Add(6 * time.Minute)
	heard := func(i uint64, nodes map[string]time.Time) {
		if got := apply(i, command{Op: opSetBrake, Brake: &BrakeChange{At: brakeT0.Add(2 * time.Minute), Heard: nodes}}); got != nil {
			t.Fatalf("heard = %v", got)
		}
	}
	heard(3, map[string]time.Time{"w-1": until, "w-2": until.Add(time.Second), "w-9": until})
	rec := f.brakeRecord()
	if !rec.Held || len(rec.ReleasedNodes) != 2 || !rec.ReleasedNodes["w-2"].Equal(until) || !rec.ReleasedNodes["w-3"].Equal(until) {
		t.Fatalf("after w-1 was heard: %+v", rec)
	}
	apply(4, setBrakeCmd(false, "", brakeT0.Add(3*time.Minute)))
	apply(5, setBrakeCmd(true, BrakeReasonUnheard, brakeT0.Add(4*time.Minute)))
	rec = f.brakeRecord()
	if len(rec.ReleasedNodes) != 0 || rec.releasedAt("w-2", brakeT0.Add(5*time.Minute), 5*time.Minute) {
		t.Fatalf("freeing the brake kept a release: %v", rec.ReleasedNodes)
	}
}

// P3-C. A gateway the operator deleted, or called gone, never reports
// again: it is no namer. A worker it named that dies is lost once the
// other namers settle without it, not held for its silence.
func TestRemovedGatewayIsNoNamer(t *testing.T) {
	for _, how := range []string{"deleted", "gone"} {
		t.Run(how, func(t *testing.T) {
			b := newBrakeCell(t, 2, true, nil)
			reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-1", "w-2"}}
			b.settle(reports)
			if how == "deleted" {
				applyRaftCommand(t, b.c, denyCmd("gw-2", time.Now().UnixNano()))
			} else {
				b.c.gone.markGone("gw-2", time.Now())
			}
			reports["gw-1"] = []string{"gw-1", "w-2"} // w-1 dies
			for range int(linkConfirmAfter/linkSyncEvery) + 1 {
				b.round(reports, "gw-1")
			}
			if v := b.w.verdict("w-1"); v != witnessLost {
				t.Fatalf("w-1 verdict %d: the %s gateway gw-2 still counts as a silent namer", v, how)
			}
			// A node only the removed gateway named has no namer left: it
			// is unheard, not lost.
			b.w.mu.Lock()
			n := b.w.nodes["w-2"]
			delete(n.seenBy, "gw-1")
			b.w.nodes["w-2"] = n
			b.w.mu.Unlock()
			reports["gw-1"] = []string{"gw-1"}
			for range 4 {
				b.round(reports, "gw-1")
			}
			if v := b.w.verdict("w-2"); v != witnessUnheard {
				t.Fatalf("a node only the removed gateway named: verdict %d, want unheard", v)
			}
		})
	}
}

// P3-D. A gateway's sighting of itself is no evidence: a combined
// worker+gateway node that dies cannot report itself gone, so its own last
// reports must not make its death unconfirmable. While it reports it is
// alive (it names itself).
func TestGatewaySightingOfItselfIsNoEvidence(t *testing.T) {
	b := newBrakeCell(t, 2, true, nil)
	reports := map[string][]string{"w-1": {"w-1", "w-2"}, "gw-2": {"gw-2", "w-1", "w-2"}}
	b.settle(reports)
	b.ticks()
	if v := b.w.verdict("w-1"); v != witnessAlive {
		t.Fatalf("w-1 reporting itself: verdict %d", v)
	}
	b.w.mu.RLock()
	_, self := b.w.nodes["w-1"].seenBy["w-1"]
	b.w.mu.RUnlock()
	if self {
		t.Fatal("w-1 is a namer of itself")
	}
	reports["gw-2"] = []string{"gw-2", "w-2"} // w-1 (a gateway too) dies
	for range int(linkConfirmAfter/linkSyncEvery) + 1 {
		b.round(reports, "gw-2")
	}
	if v := b.w.verdict("w-1"); v != witnessLost {
		t.Fatalf("w-1's own sightings of itself make its death unconfirmable: verdict %d", v)
	}
}

// P3-G. The oldest-unheard gauge reads the oldest unheard hold, from when
// that hold began; a share hold does not count (N19).
func TestBrakeOldestUnheardGauge(t *testing.T) {
	b := newMassDeathBrake(config.Config{})
	t0 := brakeT0
	b.setHolding(map[string]string{"w-1": BrakeReasonUnheard, "w-2": BrakeReasonShare}, t0)
	if got := brakeOldestUnheard.Value(); got != 0 {
		t.Fatalf("a hold that just began reads %d s", got)
	}
	b.setHolding(map[string]string{"w-1": BrakeReasonUnheard, "w-2": BrakeReasonShare, "w-3": BrakeReasonUnheard}, t0.Add(20*time.Second))
	if got := brakeOldestUnheard.Value(); got != 20 {
		t.Fatalf("oldest unheard = %d s, want 20", got)
	}
	b.setHolding(map[string]string{"w-2": BrakeReasonShare, "w-3": BrakeReasonUnheard}, t0.Add(30*time.Second))
	if got := brakeOldestUnheard.Value(); got != 10 {
		t.Fatalf("oldest unheard after w-1 went = %d s, want 10", got)
	}
	b.setHolding(map[string]string{"w-2": BrakeReasonShare}, t0.Add(40*time.Second))
	if got := brakeOldestUnheard.Value(); got != 0 {
		t.Fatalf("a share hold alone reads %d s", got)
	}
}

// P3-K. A release keeps its person by credential kind and ID, in the FSM's
// record, the action log and the audit event, so a release by the fleet
// manager's credential is told apart from the customer's (D23).
func TestBrakeReleaseKeepsItsActor(t *testing.T) {
	b := newBrakeCell(t, 1, true, nil)
	ctx := context.Background()
	b.settle(map[string][]string{"gw-1": {"gw-1", "w-1"}})
	b.ticks()
	for range 4 {
		b.round(map[string][]string{}, "gw-2") // gw-1 goes quiet: w-1 is unheard
	}
	b.c.reconcileDeadOwners(ctx)
	if got := heldNodes(b.c.BrakeStatus()); !slices.Equal(got, []string{"w-1 unheard"}) {
		t.Fatalf("precondition: held %v", got)
	}
	if _, err := b.c.ReleaseBrake(ctx, BrakeActor{ID: "fleet_ticket:0a1b"}, "why", nil); !errors.Is(err, ErrBrakeActorRequired) {
		t.Fatalf("an actor with no kind = %v", err)
	}
	// The fleet manager comes only with a fleet ticket (D23).
	fleet := BrakeActor{Kind: "fleet_ticket", ID: "fleet_ticket:0a1b", Name: "Ravi at Aerol"}
	if _, err := b.c.ReleaseBrake(ctx, fleet, "zone lost, case 42", nil); err != nil {
		t.Fatal(err)
	}
	rel := b.c.fsm.brakeRecord().Release
	if rel == nil || rel.By != "Ravi at Aerol (fleet_ticket:0a1b)" || rel.ByKind != "fleet_ticket" || rel.ByID != "fleet_ticket:0a1b" {
		t.Fatalf("release = %+v", rel)
	}
	events := brakeReleaseEvents(b.c.fsm)
	if len(events) != 1 {
		t.Fatalf("events = %+v", events)
	}
	for _, ev := range events {
		if ev.Actor != "Ravi at Aerol (fleet_ticket:0a1b)" || ev.ActorKind != "fleet_ticket" {
			t.Fatalf("action log event = %+v", ev)
		}
	}
	b.rec.mu.Lock()
	last := b.rec.events[len(b.rec.events)-1]
	b.rec.mu.Unlock()
	if last.Kind != "released" || last.Actor != fleet || last.By != "Ravi at Aerol (fleet_ticket:0a1b)" {
		t.Fatalf("audit event = %+v", last)
	}
}

// R2-G. The forgotten-owner hold comes from the verdict (unheard), not from
// a young leader's rule: with the brake's own age out of the way, owners
// the witness forgot are held as unheard.
func TestBrakeHoldsForgottenOwnersAsUnheard(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2")
	}
	b.ticks()
	for elapsed := time.Duration(0); elapsed <= linkForgetAfter+time.Minute; elapsed += linkSyncEvery {
		b.round(reports, "gw-2")
	}
	refreshView(t, b)
	aged(b.c)
	b.ticks()
	clearedFor30s(b.c)
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	b.wantOwner("sb-2", "w-2")
	if got := heldNodes(b.c.BrakeStatus()); !slices.Equal(got, []string{"w-1 unheard", "w-2 unheard"}) || brakeHeldNodes.Value() != 2 {
		t.Fatalf("held %v, gauge %d", got, brakeHeldNodes.Value())
	}
}

// R2-H. A flat cluster with the default settings writes nothing to Raft
// for the brake and keeps no brake memory when 3 of 4 workers die.
func TestBrakeFlatDefaultKeepsNothing(t *testing.T) {
	b := newBrakeCell(t, 4, false, func(cfg *config.Config) { cfg.ClusterBrake = false })
	for _, id := range []string{"w-1", "w-2", "w-3"} {
		markGossipDead(t, b.c, id)
	}
	b.ticks()
	b.wantMoved("sb-1")
	rec := b.c.fsm.brakeRecord()
	b.c.brake.mu.Lock()
	mem := len(b.c.brake.seen) + len(b.c.brake.flat) + len(b.c.brake.moved) + len(b.c.brake.holding) + len(b.c.brake.spent)
	b.c.brake.mu.Unlock()
	if rec.Held || !rec.Since.IsZero() || !rec.ClearedAt.IsZero() || mem != 0 {
		t.Fatalf("flat default: brake record %+v, %d memory entries", rec, mem)
	}
}

package cluster

// Regression tests from the review of #1960. Each one was a reviewer's
// probe that failed on the first version of the brake; they use the
// brakeCell harness (brake_test.go). The rule they pin (liveness.go): the
// default is hold, losing memory never turns unheard into confirmed, and
// the count, each hold, held_nodes and the gauges read one verdict.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// refreshView rebuilds the member index as refreshMemberIndex does: gossip
// (here only this server) plus the witness's members. A remote worker is
// in the index only while the witness holds it.
func refreshView(t *testing.T, b *brakeCell) {
	t.Helper()
	self, _ := b.c.gossip.lookupMember(b.c.nodeID)
	self.Role = config.NodeRoleServer
	view := append([]Member{self}, b.w.members(linkInternalURL)...)
	seedGossipView(t, b.c, view)
}

// P1-a. Two gateways with partial views. gw-1's site (gw-1, w-1, w-2) loses
// its link and keeps running. The brake holds them as unheard, and still
// does once the witness forgot them after linkForgetAfter of gw-2's
// reports: forgetting is no evidence of death (D8).
func TestBrakeHoldsUnheardOwnersTheWitnessForgot(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2") // gw-1's site is cut off
	}
	b.ticks()
	b.ticks()
	if rec := b.c.fsm.brakeRecord(); !rec.Held || rec.Reason != BrakeReasonUnheard {
		t.Fatalf("precondition: brake %+v, want held/unheard", rec)
	}
	b.wantOwner("sb-1", "w-1")

	for elapsed := time.Duration(0); elapsed <= linkForgetAfter+time.Minute; elapsed += linkSyncEvery {
		b.round(reports, "gw-2")
	}
	if b.w.holds("w-1") || b.w.holds("w-2") {
		t.Fatal("precondition: the witness still holds w-1/w-2")
	}
	refreshView(t, b)
	b.ticks()
	if v := b.c.ownerVerdict("w-1"); v != deathUnheard {
		t.Fatalf("a forgotten owner's verdict = %d, want unheard", v)
	}
	clearedFor30s(b.c)
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	b.wantOwner("sb-2", "w-2")
	if st := b.c.BrakeStatus(); !st.Held || st.Unheard != 2 {
		t.Fatalf("status after the forget = %+v", st)
	}
}

// P1-b. The same cut, but the leader changes to a server that restarted
// after the cut began: its witness and member index only ever saw gw-2.
// It confirms nothing until it has heard the cell for a whole evidence
// window, and even then w-1 and w-2 are unknown to it, so unheard: the
// FSM's hold stays and nothing moves. Modelled on one process by resetting
// the in-memory state a fresh process would not have.
func TestBrakeFreshLeaderKeepsAnUnheardHold(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2")
	}
	b.ticks()
	b.ticks()
	if rec := b.c.fsm.brakeRecord(); !rec.Held || rec.Reason != BrakeReasonUnheard {
		t.Fatalf("precondition: brake %+v, want held/unheard", rec)
	}

	// The fresh leader's in-memory state.
	b.w.mu.Lock()
	b.w.nodes = map[string]linkWitnessed{}
	b.w.gateways = map[string]linkGatewayRun{}
	b.w.last = time.Time{}
	b.w.mu.Unlock()
	for id := range b.c.deadOwners.snapshot() {
		b.c.deadOwners.clear(id)
	}
	b.c.brake.lostLead()
	for range 20 { // 40 s of gw-2's reports to the new server
		b.round(reports, "gw-2")
	}
	refreshView(t, b)
	b.ticks()
	clearedFor30s(b.c)
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	b.wantOwner("sb-2", "w-2")

	// A whole window of gw-2's reports later: w-1 and w-2 are still
	// unknown, so still unheard.
	for range int(linkEvidenceWindow/linkSyncEvery) + 1 {
		b.round(reports, "gw-2")
	}
	aged(b.c)
	b.ticks()
	clearedFor30s(b.c)
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	b.wantOwner("sb-2", "w-2")
}

// P2-1. A manual release frees the nodes held at that moment, by ID. An
// admin releases site 1's worker; seconds later an unrelated cut silences
// site 2. Its worker was not held when the admin released, so it is held.
func TestBrakeReleaseDoesNotMoveANewCut(t *testing.T) {
	b := newBrakeCell(t, 3, true, func(cfg *config.Config) { cfg.ClusterBrakeWindow = time.Minute })
	ctx := context.Background()
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}, "gw-2": {"gw-2", "w-2"}, "gw-3": {"gw-3", "w-3"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2", "gw-3") // site 1 cut
	}
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	st, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "site 1 is gone for good; move w-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastRelease == nil || !slices.Equal(st.LastRelease.Nodes, []string{"w-1"}) {
		t.Fatalf("the release names %+v, want only w-1", st.LastRelease)
	}
	b.c.reconcileDeadOwners(ctx)
	b.wantMoved("sb-1")

	for range 4 {
		b.round(reports, "gw-3") // site 2 is cut too, 8 s later
	}
	b.ticks()
	b.wantOwner("sb-2", "w-2")
	if got := heldNodes(b.c.BrakeStatus()); !slices.Equal(got, []string{"w-2 unheard"}) {
		t.Fatalf("held nodes = %v, want the new cut", got)
	}
	// A second release frees it, with its own event.
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("bob"), "site 2 too", nil); err != nil {
		t.Fatal(err)
	}
	b.c.reconcileDeadOwners(ctx)
	b.wantMoved("sb-2")
}

// P2-5. Flat cluster, SB_CLUSTER_BRAKE=true. 3 of 4 workers die; only w-1
// owns a sandbox. The member index drops the dead on its next refresh, but
// the brake's own record (seen) keeps them for the window: still 3 of 4,
// so the hold stays.
func TestBrakeFlatIdleDeathsStayInTheCount(t *testing.T) {
	b := newBrakeCell(t, 1, false, func(cfg *config.Config) { cfg.ClusterBrake = true })
	ctx := context.Background()
	self, _ := b.c.gossip.lookupMember(b.c.nodeID)
	self.Role = config.NodeRoleServer
	view := []Member{self}
	for i := 1; i <= 4; i++ {
		view = append(view, Member{NodeID: fmt.Sprintf("w-%d", i), Role: config.NodeRoleWorker,
			InternalURL: fmt.Sprintf("https://10.0.0.%d:7002", i), Alive: true})
	}
	seedGossipView(t, b.c, view)
	for _, id := range []string{"w-1", "w-2", "w-3"} {
		markGossipDead(t, b.c, id) // NotifyLeave
	}
	b.c.reconcileDeadOwners(ctx)
	if st := b.c.BrakeStatus(); !st.Held {
		t.Fatalf("precondition: 3 of 4 dead, status %+v", st)
	}
	seedGossipView(t, b.c, []Member{self, view[4]}) // the next refresh: dead nodes gone
	time.Sleep(2 * brakeTestGrace)
	b.c.reconcileDeadOwners(ctx)
	if st := b.c.BrakeStatus(); !st.Held || st.Workers != 4 || st.Dead != 3 {
		t.Fatalf("after the refresh: status %+v, want 3 of 4 dead", st)
	}
	clearedFor30s(b.c)
	aged(b.c)
	b.c.reconcileDeadOwners(ctx)
	b.wantOwner("sb-1", "w-1")
}

// P2-3. One verdict: w-1 dies (gw-1 confirms it), then gw-1's site loses
// its link before the grace ends. w-1 is now unheard: its mark turns
// unheard, the brake holds, and the gauge says so, so the alert can fire.
func TestBrakeUnheardHoldRaisesTheGauge(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	ctx := context.Background()
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}, "gw-2": {"gw-2", "w-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	reports["gw-1"] = []string{"gw-1"} // w-1 dies; gw-1 reports without it
	// Its list lost its only other name: gw-1 settles again first (#2012
	// item 3).
	for range int(linkConfirmAfter/linkSyncEvery) + 4 {
		b.round(reports, "gw-1", "gw-2")
	}
	b.c.reconcileDeadOwners(ctx)
	if _, ok := b.c.deadOwners.snapshot()["w-1"]; !ok || b.c.deadOwners.isUnheard("w-1") {
		t.Fatalf("precondition: w-1 not marked dead; verdict %d", b.c.ownerVerdict("w-1"))
	}
	for range 4 {
		b.round(reports, "gw-2") // gw-1's site loses its link
	}
	time.Sleep(2 * brakeTestGrace)
	b.c.reconcileDeadOwners(ctx)
	b.c.reconcileDeadOwners(ctx)
	b.wantOwner("sb-1", "w-1")
	st := b.c.BrakeStatus()
	if !b.c.deadOwners.isUnheard("w-1") || brakeHeldGauge.Value() != 1 || brakeHeldNodes.Value() != 1 || !st.Held ||
		!slices.Equal(heldNodes(st), []string{"w-1 unheard"}) || st.Unheard != 1 {
		t.Fatalf("held nodes %v, held %v, gauges %d/%d, unheard mark %v",
			heldNodes(st), st.Held, brakeHeldGauge.Value(), brakeHeldNodes.Value(), b.c.deadOwners.isUnheard("w-1"))
	}
}

// P3-1. Admins release at once: one release lands, the others free no new
// node, so there is one audit record and one count.
func TestBrakeConcurrentReleasesAuditOnce(t *testing.T) {
	b := newBrakeCell(t, 0, true, func(cfg *config.Config) { cfg.ClusterBrakeWindow = time.Hour })
	ctx := context.Background()
	b.place("sb-1", "w-1")
	b.ticks()
	if !b.c.fsm.brakeRecord().Held {
		t.Fatal("precondition: not held")
	}
	before := brakeReleases.Value()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, who := range []string{"alice", "bob", "carol", "dave"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = b.c.ReleaseBrake(ctx, brakeAdmin(who), "zone lost, says "+who, nil)
		}()
	}
	close(start)
	wg.Wait()
	released := 0
	b.rec.mu.Lock()
	var bys []string
	for _, ev := range b.rec.events {
		if ev.Kind == "released" {
			released++
			bys = append(bys, ev.By)
		}
	}
	b.rec.mu.Unlock()
	if released != 1 || brakeReleases.Value()-before != 1 || bys[0] != b.c.fsm.brakeRecord().Release.By {
		t.Fatalf("one release in the FSM (by %s), but %d released audit records %v and +%d on the counter",
			b.c.fsm.brakeRecord().Release.By, released, bys, brakeReleases.Value()-before)
	}
}

// P3-4. With the brake off (the flat default) nothing keeps a moved list.
func TestBrakeMovedMapIsPrunedWithTheBrakeOff(t *testing.T) {
	b := newBrakeCell(t, 2, false, func(cfg *config.Config) {
		cfg.ClusterBrake = false
		cfg.ClusterBrakeWindow = 100 * time.Millisecond
	})
	markGossipDead(t, b.c, "w-1")
	markGossipDead(t, b.c, "w-2")
	b.ticks()
	b.wantMoved("sb-1")
	time.Sleep(300 * time.Millisecond)
	b.c.reconcileDeadOwners(context.Background())
	b.c.brake.mu.Lock()
	n, seen := len(b.c.brake.moved), len(b.c.brake.seen)
	b.c.brake.mu.Unlock()
	if n != 0 || seen != 0 {
		t.Fatalf("brake off: %d moved and %d seen entries kept", n, seen)
	}
}

// P2-6. Whole-view gateways: both name every worker. An AZ partition cuts
// site A (gw-1, w-1, w-2, w-3) off from site B (gw-2, w-4) and the cell.
// gw-1 is silent; gw-2 is settled and stops naming site A's workers. One
// settled gateway is not enough: gw-1, which named them, is silent, so
// they are unheard and held.
func TestBrakeOneGatewayDoesNotConfirmAPartition(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	all := []string{"w-1", "w-2", "w-3", "w-4"}
	reports := map[string][]string{"gw-1": append([]string{"gw-1"}, all...), "gw-2": append([]string{"gw-2"}, all...)}
	b.settle(reports)
	b.ticks()
	reports["gw-2"] = []string{"gw-2", "w-4"}
	for range 4 {
		b.round(reports, "gw-2")
	}
	b.ticks()
	st := b.c.BrakeStatus()
	for _, sb := range []string{"sb-1", "sb-2", "sb-3"} {
		if _, err := b.c.OwnerOf(sb); err != nil {
			t.Errorf("%s moved: one settled gateway confirmed a partition (held=%v reason=%s)", sb, st.Held, st.Reason)
		}
	}
	if !slices.Equal(heldNodes(st), []string{"w-1 unheard", "w-2 unheard", "w-3 unheard"}) {
		t.Fatalf("held nodes = %v", heldNodes(st))
	}
}

// P2-2, the reviewer's config probe as a cluster test. A remote cell's
// servers rolled back to SB_DEAD_OWNER_GRACE=30s while its workers keep
// the remote default (120 s grace, a 60 s lease): the leader waits twice
// the lease the workers send, 120 s, not 30 s, raises its gauge, and does
// not move a worker that has been dead for 30 s. A flat cluster keeps 30 s.
func TestDeadOwnerGraceCoversTheWorkersLease(t *testing.T) {
	b := newBrakeCell(t, 1, true, func(cfg *config.Config) { cfg.ClusterDeadOwnerGrace = 30 * time.Second })
	grace := func(remote bool, id string) time.Duration { return b.c.deadOwnerGraces(remote, time.Now())(id) }
	if got := grace(true, "w-1"); got != 30*time.Second || deadOwnerGraceRaised.Value() != 0 {
		t.Fatalf("no lease heard: grace %s, raised %d", got, deadOwnerGraceRaised.Value())
	}
	b.c.capacityLeases.setReportedUnmarked("w-1", leaseSnapshot(60*time.Second), time.Now())
	if got := grace(true, "w-1"); got != 120*time.Second || deadOwnerGraceRaised.Value() != 1 ||
		deadOwnerGraceSeconds.Value() != 120 || b.c.BrakeStatus().GraceSeconds != 120 {
		t.Fatalf("a worker's 60 s lease: grace %s, raised %d, gauge %d", got, deadOwnerGraceRaised.Value(), deadOwnerGraceSeconds.Value())
	}
	if got := grace(true, "w-new"); got != 120*time.Second {
		t.Fatalf("a node with no lease heard waits the longest recent one: %s", got)
	}
	if got := grace(false, "w-1"); got != 30*time.Second || deadOwnerGraceRaised.Value() != 0 {
		t.Fatalf("a flat cluster: grace %s", got)
	}
	// A node cannot stop its own failover for longer than the bound, and
	// slows no other node that told its own lease.
	b.c.capacityLeases.setReportedUnmarked("w-x", leaseSnapshot(1000*time.Hour), time.Now())
	if got := grace(true, "w-x"); got != 2*maxReportedOwnershipLease {
		t.Fatalf("a huge lease: grace %s", got)
	}
	if got := grace(true, "w-1"); got != 120*time.Second {
		t.Fatalf("w-x's huge lease slowed w-1: grace %s", got)
	}
	b.c.capacityLeases.forgetNode("w-x")

	// The worker dies; 30 s after its mark it is not moved.
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}}
	b.settle(reports)
	reports["gw-1"] = []string{"gw-1"}
	b.c.capacityLeases.setReportedUnmarked("w-1", leaseSnapshot(60*time.Second), time.Now().Add(-time.Hour)) // its own link is down
	for range int(linkConfirmAfter/linkSyncEvery) + 1 {
		b.round(reports, "gw-1")
	}
	b.c.reconcileDeadOwners(context.Background())
	b.c.deadOwners.mu.Lock()
	b.c.deadOwners.firstSeen["w-1"] = time.Now().Add(-31 * time.Second)
	b.c.deadOwners.mu.Unlock()
	b.c.reconcileDeadOwners(context.Background())
	b.wantOwner("sb-1", "w-1")
	b.c.deadOwners.mu.Lock()
	b.c.deadOwners.firstSeen["w-1"] = time.Now().Add(-121 * time.Second)
	b.c.deadOwners.mu.Unlock()
	b.c.reconcileDeadOwners(context.Background())
	b.wantMoved("sb-1")
}

// leaseSnapshot is a capacity snapshot that reports an ownership lease.
func leaseSnapshot(lease time.Duration) capacity.Snapshot {
	return capacity.Snapshot{OwnershipLeaseMS: lease.Milliseconds()}
}

// TestBrakeOperatorEvidencePassesAHeldBrake (review M15): the operator's
// word is positive evidence. A node an operator called gone, or deleted,
// moves while the brake holds the rest of an unheard cell.
func TestBrakeOperatorEvidencePassesAHeldBrake(t *testing.T) {
	for _, tc := range []struct {
		name string
		mark func(b *brakeCell)
	}{
		{"gone", func(b *brakeCell) { b.c.gone.markGone("w-1", time.Now()) }},
		{"deleted", func(b *brakeCell) { applyRaftCommand(t, b.c, denyCmd("w-1", time.Now().UnixNano())) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrakeCell(t, 3, true, nil)
			reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3"}}
			b.settle(reports)
			b.ticks()
			for range 4 {
				b.round(reports, "gw-2") // gw-1's site is cut off
			}
			b.ticks()
			b.wantOwner("sb-1", "w-1")
			tc.mark(b)
			b.ticks()
			b.wantMoved("sb-1")
			b.wantOwner("sb-2", "w-2")
			if st := b.c.BrakeStatus(); !st.Held || !slices.Equal(heldNodes(st), []string{"w-2 unheard"}) {
				t.Fatalf("status = %+v", st)
			}
		})
	}
}

// TestApplyBrakeOpNeverForwards (review P3-6): a brake op proposed off the
// leader answers ErrNotLeader, which the API maps to 503, never the raw
// forward's refusal, which it mapped to 500.
func TestApplyBrakeOpNeverForwards(t *testing.T) {
	c := &Cluster{}
	if _, err := c.applyLeaderOnlyOp(context.Background(), setBrakeCmd(true, BrakeReasonShare, brakeT0)); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("applyLeaderOnlyOp off the leader = %v", err)
	}
}

// TestBrakeIgnoresAnUnheardNodeWithNothingToMove: an unheard node holds
// the brake only while it owns something to move. Its sandboxes leave it
// (here orphaned by hand) while its site is cut off: nothing could run
// twice, so the brake frees once the view is clear.
func TestBrakeIgnoresAnUnheardNodeWithNothingToMove(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	reports := map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2") // gw-1's site is cut off
	}
	b.ticks()
	if st := b.c.BrakeStatus(); !st.Held || st.Unheard != 2 {
		t.Fatalf("precondition: status %+v", st)
	}
	for _, id := range []string{"w-1", "w-2"} {
		applyRaftCommand(t, b.c, command{Op: opOrphanOwner, NodeID: id}) // their owners gave them up
	}
	b.round(reports, "gw-2")
	b.ticks()
	aged(b.c)
	clearedFor30s(b.c)
	b.ticks()
	if st := b.c.BrakeStatus(); st.Held || st.Unheard != 0 || len(st.HeldNodes) != 0 {
		t.Fatalf("unheard nodes that own nothing hold the brake: %+v", st)
	}
}

// TestUnheardTimeIsNotGraceTime: the time a node was unheard is not time it
// was known dead. A node unheard for an hour whose death the gateways then
// confirm waits its whole grace from that moment.
func TestUnheardTimeIsNotGraceTime(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	reports := map[string][]string{"gw-1": {"gw-1", "w-1"}, "gw-2": {"gw-2", "w-2", "w-3", "w-4"}}
	b.settle(reports)
	b.ticks()
	for range 4 {
		b.round(reports, "gw-2") // gw-1 goes quiet
	}
	b.ticks()
	if !b.c.deadOwners.isUnheard("w-1") {
		t.Fatal("precondition: w-1 is not unheard")
	}
	b.c.deadOwners.mu.Lock()
	b.c.deadOwners.firstSeen["w-1"] = time.Now().Add(-time.Hour)
	b.c.deadOwners.mu.Unlock()
	// gw-1 is back without w-1, and settles: every gateway that named it
	// lost it. The first tick that sees the proof marks it dead now.
	reports["gw-1"] = []string{"gw-1"}
	for range int(linkConfirmAfter/linkSyncEvery) + 1 {
		b.round(reports, "gw-1", "gw-2")
	}
	if v := b.c.ownerVerdict("w-1"); v != deathConfirmed {
		t.Fatalf("precondition: verdict %d, want confirmed", v)
	}
	b.c.reconcileDeadOwners(context.Background())
	b.wantOwner("sb-1", "w-1")
	time.Sleep(2 * brakeTestGrace)
	b.c.reconcileDeadOwners(context.Background())
	b.wantMoved("sb-1")
}

// TestMassDeathBrakeForgetsOldEntries: the brake's own memory is bounded.
// A worker that left the member list is kept for the window or
// linkForgetAfter, whichever is longer, and a flat node for
// linkForgetAfter, then dropped; a move leaves the record once its death
// left the window; the held list a release names is capped.
func TestMassDeathBrakeForgetsOldEntries(t *testing.T) {
	b := newMassDeathBrake(config.Config{ClusterBrake: true, ClusterBrakeWindow: time.Minute})
	j := &livenessJudge{c: &Cluster{nodeID: "srv"}, remote: true, cache: map[string]deathVerdict{"w-1": deathUnheard, "w-2": deathNone}}
	t0 := time.Unix(1_000_000, 0)
	members := []Member{
		{NodeID: "srv", Role: config.NodeRoleServer},
		{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.1:7002"},
		{NodeID: "w-2", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-2")},
	}
	b.observe(j, members, t0)
	if _, ok := b.seen["w-1"]; !ok || !b.wasFlat("w-1") || b.wasFlat("w-2") {
		t.Fatalf("first sight: seen %v, flat %v", b.seen, b.flat)
	}
	// w-1 leaves the list. It is still counted an hour on ...
	b.observe(j, members[2:], t0.Add(linkForgetAfter))
	if _, ok := b.seen["w-1"]; !ok || !b.wasFlat("w-1") {
		t.Fatal("w-1 was dropped before linkForgetAfter")
	}
	// ... and dropped after. w-2, still listed, stays.
	b.observe(j, members[2:], t0.Add(linkForgetAfter+time.Second))
	if _, ok := b.seen["w-1"]; ok || b.wasFlat("w-1") {
		t.Fatal("w-1 outlived linkForgetAfter")
	}
	if _, ok := b.seen["w-2"]; !ok {
		t.Fatal("a listed worker was dropped")
	}

	b.noteMoved("w-1", t0, t0)
	b.noteMoved("w-3", t0.Add(2*time.Minute), t0.Add(2*time.Minute))
	if _, ok := b.moved["w-1"]; ok || len(b.moved) != 1 {
		t.Fatalf("moved = %v, want only w-3", b.moved)
	}

	holds := map[string]string{}
	for i := range maxBrakeReleaseNodes + 5 {
		holds[fmt.Sprintf("w-%05d", i)] = BrakeReasonUnheard
	}
	b.setHolding(holds, t0)
	defer b.setHolding(nil, t0)
	if ids := b.heldNodeIDs(); len(ids) != maxBrakeReleaseNodes || ids[0] != "w-00000" {
		t.Fatalf("held list: %d ids from %v, want %d sorted", len(ids), ids[:1], maxBrakeReleaseNodes)
	}
}

// TestMarkByVerdict: one verdict, one mark. Alive clears, unheard gets an
// unheard mark, confirmed a dead one.
func TestMarkByVerdict(t *testing.T) {
	c := &Cluster{deadOwners: newDeadOwnerTracker()}
	now := time.Now()
	var cleared []string
	alive := func(id string) { cleared = append(cleared, id) }
	c.markByVerdict("w-1", deathNone, now, alive)
	c.markByVerdict("w-2", deathUnheard, now, alive)
	c.markByVerdict("w-3", deathConfirmed, now, alive)
	marks := c.deadOwners.snapshot()
	if !slices.Equal(cleared, []string{"w-1"}) || len(marks) != 2 || !c.deadOwners.isUnheard("w-2") || c.deadOwners.isUnheard("w-3") {
		t.Fatalf("cleared %v, marks %v", cleared, marks)
	}
}

// TestNoteLinkServersWarnsOnChange: the leader warns when a server of a
// remote cell does not serve the link, once per change, and the gauge
// follows every tick.
func TestNoteLinkServersWarnsOnChange(t *testing.T) {
	var logs strings.Builder
	c := &Cluster{brake: newMassDeathBrake(config.Config{}), logger: slog.New(slog.NewTextHandler(&logs, nil))}
	defer linkServersMissing.Set(0)
	for _, n := range []int{1, 1, 0} {
		c.noteLinkServers(&livenessJudge{missing: n})
		if linkServersMissing.Value() != int64(n) {
			t.Fatalf("gauge = %d, want %d", linkServersMissing.Value(), n)
		}
	}
	if got := strings.Count(logs.String(), "does not serve the link"); got != 1 {
		t.Fatalf("%d warnings, want 1: %s", got, logs.String())
	}
}

// TestOwnershipLeaseNilMemory: a server with no capacity cache or zone
// memory knows no lease, and says 0.
func TestOwnershipLeaseNilMemory(t *testing.T) {
	var c *capacityLeaseCache
	var z *zoneMemory
	if c.ownershipLeaseOf("w-1") != 0 || c.longestRecentOwnershipLease(time.Time{}, nil) != 0 || z.leaseOf("w-1") != 0 || z.longestLeaseSince(time.Time{}, nil) != 0 {
		t.Fatal("a nil memory reported a lease")
	}
}

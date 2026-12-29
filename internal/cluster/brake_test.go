package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// brakeTestRecorder is a recreator that keeps the brake's audit events.
type brakeTestRecorder struct {
	mu     sync.Mutex
	events []BrakeEvent
}

func (r *brakeTestRecorder) RecreateSandbox(context.Context, string, models.CreateSandboxRequest, PlacementSecrets, map[int]ExposedPortRoute) error {
	return nil
}

func (r *brakeTestRecorder) RecordBrake(ev BrakeEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

// brakeAdmin is a release by an API token named id.
func brakeAdmin(id string) BrakeActor {
	return BrakeActor{Kind: "token", ID: id}
}

func (r *brakeTestRecorder) kinds() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, ev := range r.events {
		out = append(out, ev.Kind)
	}
	return out
}

// brakeCell is one real Raft leader with workers w-1..w-n, each owning one
// sandbox sb-i. With link true it is a remote cell: the workers are link
// members, and the link's witness runs on the test's clock. The test drives
// every dead-owner tick itself.
type brakeCell struct {
	t   *testing.T
	c   *Cluster
	w   *linkWitness
	at  atomic.Int64 // the witness's clock, unix nanos
	rec *brakeTestRecorder
}

const brakeTestGrace = 50 * time.Millisecond

func newBrakeCell(t *testing.T, workers int, link bool, mutate func(*config.Config)) *brakeCell {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	b := &brakeCell{t: t, rec: &brakeTestRecorder{}}
	var opts []Option
	if link {
		// The witness runs on the test's clock. New builds the link around
		// it before it starts the loops that read it (c.link and the
		// witness's clock have no lock).
		b.at.Store(brakeT0.UnixNano())
		b.w = newLinkWitness()
		b.w.now = func() time.Time { return time.Unix(0, b.at.Load()) }
		opts = append(opts, withLinkWitness(b.w))
	}
	c, cleanup := newTestClusterWithCfg(t, fmt.Sprintf("ldr-brake-%d", time.Now().UnixNano()%1e6), true, nil, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = brakeTestGrace
		cfg.ClusterBrake = link // as config.Load sets it on an orchestrator node with the link
		cfg.ClusterBrakeWindow = time.Hour
		if link {
			cfg.ClusterLinkListenAddr = "127.0.0.1:0"
		}
		if mutate != nil {
			mutate(cfg)
		}
	}, opts...)
	t.Cleanup(cleanup)
	b.c = c
	waitForLeader(t, c, 10*time.Second)
	if c.deadOwnerLoopStop != nil {
		c.deadOwnerLoopStop() // the test drives each tick
	}
	c.AttachRecreator(b.rec)

	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleServer
	view := []Member{self}
	for i := 1; i <= workers; i++ {
		id := fmt.Sprintf("w-%d", i)
		url := fmt.Sprintf("https://10.0.0.%d:7002", i)
		if link {
			url = linkInternalURL(id)
		}
		view = append(view, Member{NodeID: id, Role: config.NodeRoleWorker, InternalURL: url, Alive: true})
		b.place(fmt.Sprintf("sb-%d", i), id)
	}
	seedGossipView(t, c, view)
	// As New wires it (Denied: fsm.isNodeDenied): a deleted node leaves
	// Members(). seedGossipView's fresh index has no check, so without
	// this a delete that writes no deny record would pass here.
	index := c.gossip.currentMemberIndex()
	index.selfID, index.denied = c.nodeID, c.fsm.isNodeDenied
	if link {
		// No gateway links to this server: a delete ends no session.
		// A remote cell writes action-log events from its first active
		// version on (#2182).
		writeActiveVersionForTest(t, c)
	}
	brakeHeldGauge.Set(0)
	return b
}

func (b *brakeCell) place(sb, owner string) {
	b.t.Helper()
	applyRaftCommand(b.t, b.c, command{Op: opPlace, SandboxID: sb, OwnerNodeID: owner})
}

// report advances the witness's clock by 5 s, then takes one report from
// gw naming ids.
func (b *brakeCell) report(gw string, ids ...string) {
	b.at.Add(int64(5 * time.Second))
	b.w.record(gw, reportOf(ids...))
}

// settle has every gateway in reports report without a gap for one
// evidence window and linkConfirmAfter: the witness has heard the cell
// long enough to confirm a death, and each gateway is settled, so a node
// every gateway that named it stops naming counts as lost.
func (b *brakeCell) settle(reports map[string][]string) {
	for range int((linkEvidenceWindow+linkConfirmAfter)/(5*time.Second)) + 1 {
		b.at.Add(int64(5 * time.Second))
		for gw, ids := range reports {
			b.w.record(gw, reportOf(ids...))
		}
	}
}

// ticks runs one dead-owner tick that marks, waits out the grace, and runs
// the tick that moves or holds.
func (b *brakeCell) ticks() {
	b.c.reconcileDeadOwners(context.Background())
	time.Sleep(2 * brakeTestGrace)
	b.c.reconcileDeadOwners(context.Background())
}

func (b *brakeCell) wantOwner(sb, owner string) {
	b.t.Helper()
	got, err := b.c.OwnerOf(sb)
	if err != nil || got.NodeID != owner {
		b.t.Fatalf("%s: owner %+v err %v, want %s (the brake must hold it)", sb, got, err, owner)
	}
}

// heldNodes is the status's held nodes as "id reason".
func heldNodes(st BrakeStatus) []string {
	var out []string
	for _, n := range st.HeldNodes {
		out = append(out, n.NodeID+" "+n.Reason)
	}
	return out
}

// round moves the witness clock one sync (2 s) on and takes one report
// from each gateway named, with the ids reports gives it.
func (b *brakeCell) round(reports map[string][]string, gws ...string) {
	b.at.Add(int64(linkSyncEvery))
	for _, gw := range gws {
		b.w.record(gw, reportOf(reports[gw]...))
	}
}

// aged makes this server's record of the workers one window old, as on a
// server that has run that long: only then may it free the FSM's hold.
func aged(c *Cluster) {
	c.brake.mu.Lock()
	c.brake.started = time.Now().Add(-c.brake.window)
	c.brake.mu.Unlock()
}

// clearedFor30s makes the leader's view clear for brakeClearAfter.
func clearedFor30s(c *Cluster) {
	c.brake.mu.Lock()
	c.brake.clearSince = time.Now().Add(-brakeClearAfter)
	c.brake.mu.Unlock()
}

func (b *brakeCell) wantMoved(sb string) {
	b.t.Helper()
	if _, err := b.c.OwnerOf(sb); !errors.Is(err, ErrOrphaned) {
		b.t.Fatalf("%s: OwnerOf err = %v, want ErrOrphaned (the move must go ahead)", sb, err)
	}
}

// TestBrakeHoldsWhenHalfTheCellGoesSilent: half the workers and the gateway
// that saw them go silent at once. Their deaths cannot be heard, so the
// brake holds, writes the hold to Raft, and moves nothing, past the grace.
func TestBrakeHoldsWhenHalfTheCellGoesSilent(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	b.settle(map[string][]string{"gw-1": {"gw-1", "w-1", "w-2"}, "gw-2": {"gw-2", "w-3", "w-4"}})
	b.ticks()
	if len(b.c.deadOwners.snapshot()) != 0 || b.c.fsm.brakeRecord().Held {
		t.Fatalf("a heard cell: marks %v, brake %+v", b.c.deadOwners.snapshot(), b.c.fsm.brakeRecord())
	}

	unheardBefore := expvarMapInt(brakeRefusals, BrakeReasonUnheard)
	b.report("gw-2", "gw-2", "w-3", "w-4")
	b.report("gw-2", "gw-2", "w-3", "w-4") // gw-1 has been silent 10 s
	b.ticks()
	b.ticks()
	for i := 1; i <= 4; i++ {
		b.wantOwner(fmt.Sprintf("sb-%d", i), fmt.Sprintf("w-%d", i))
	}
	rec := b.c.fsm.brakeRecord()
	if !rec.Held || rec.Reason != BrakeReasonUnheard || rec.Workers != 4 || rec.Dead != 2 {
		t.Fatalf("brake record = %+v", rec)
	}
	if brakeHeldGauge.Value() != 1 || expvarMapInt(brakeRefusals, BrakeReasonUnheard)-unheardBefore != 2 {
		t.Fatalf("gauge %d, unheard refusals +%d", brakeHeldGauge.Value(), expvarMapInt(brakeRefusals, BrakeReasonUnheard)-unheardBefore)
	}
	st := b.c.BrakeStatus()
	if !st.Held || st.Unheard != 2 || st.Gateways != 1 || !st.Link || !st.Enabled ||
		!slices.Equal(heldNodes(st), []string{"w-1 unheard", "w-2 unheard"}) || brakeHeldNodes.Value() != 2 {
		t.Fatalf("status = %+v", st)
	}
	if got := b.rec.kinds(); !slices.Equal(got, []string{"held"}) {
		t.Fatalf("audit = %v, want one hold", got)
	}

	// gw-1 is back: the workers are alive, their marks go, nothing moved.
	b.report("gw-1", "gw-1", "w-1", "w-2")
	b.c.reconcileDeadOwners(context.Background())
	if len(b.c.deadOwners.snapshot()) != 0 {
		t.Fatalf("marks after gw-1 came back: %v", b.c.deadOwners.snapshot())
	}
}

// TestBrakeLetsAGatewayConfirmedDeathGo: a worker whose own link and the
// gateways both lost it moves; so do confirmed deaths above the share, while
// the brake holds; and so does a worker the gateways lost whose own pushes
// still arrive: the gateways win (the views disagree, and are counted), it
// cannot renew its lease, and it moves after its grace.
func TestBrakeLetsAGatewayConfirmedDeathGo(t *testing.T) {
	b := newBrakeCell(t, 4, true, nil)
	all := []string{"gw-1", "w-1", "w-2", "w-3", "w-4"}
	b.settle(map[string][]string{"gw-1": all})

	b.report("gw-1", "gw-1", "w-2", "w-3", "w-4")
	b.report("gw-1", "gw-1", "w-2", "w-3", "w-4")
	b.ticks()
	b.wantMoved("sb-1")
	if b.c.fsm.brakeRecord().Held || brakeHeldGauge.Value() != 0 {
		t.Fatal("one death in four held the brake")
	}

	confirmedBefore := brakeConfirmed.Value()
	disagreeBefore := livenessViewsDisagree.Value()
	b.c.capacityLeases.setReportedUnmarked("w-4", capacity.Snapshot{}, time.Now()) // w-4 still pushes
	// gw-1's list loses every other name at once, as a gossip blip would:
	// it settles again before its silence counts (#2012 item 3).
	for range int(linkConfirmAfter/(5*time.Second)) + 2 {
		b.report("gw-1", "gw-1")
	}
	b.ticks()
	b.wantMoved("sb-2")
	b.wantMoved("sb-3")
	b.wantMoved("sb-4")
	rec := b.c.fsm.brakeRecord()
	if !rec.Held || rec.Reason != BrakeReasonShare || brakeHeldGauge.Value() != 1 {
		t.Fatalf("three deaths in four: brake %+v gauge %d", rec, brakeHeldGauge.Value())
	}
	if brakeConfirmed.Value()-confirmedBefore != 3 {
		t.Fatalf("confirmed moves while held = %d, want 3", brakeConfirmed.Value()-confirmedBefore)
	}
	if livenessViewsDisagree.Value() == disagreeBefore {
		t.Fatal("w-4's own link and the gateways disagree, and nothing counted it")
	}
}

// TestBrakeShareRuleOnAFlatCluster: on a flat cluster with the brake on,
// more than the share dead at once holds every move; exactly the share
// does not. With the brake off (the flat default) nothing changes.
func TestBrakeShareRuleOnAFlatCluster(t *testing.T) {
	for _, tc := range []struct {
		name  string
		brake bool
		dead  int
		held  bool
	}{
		{"brake on, 3 of 4 dead", true, 3, true},
		{"brake on, 2 of 4 dead", true, 2, false},
		{"brake off, 3 of 4 dead", false, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrakeCell(t, 4, false, func(cfg *config.Config) { cfg.ClusterBrake = tc.brake })
			for i := 1; i <= tc.dead; i++ {
				markGossipDead(t, b.c, fmt.Sprintf("w-%d", i))
			}
			shareBefore := expvarMapInt(brakeRefusals, BrakeReasonShare)
			b.ticks()
			for i := 1; i <= tc.dead; i++ {
				sb := fmt.Sprintf("sb-%d", i)
				if tc.held {
					b.wantOwner(sb, fmt.Sprintf("w-%d", i))
				} else {
					b.wantMoved(sb)
				}
			}
			b.wantOwner("sb-4", "w-4")
			if rec := b.c.fsm.brakeRecord(); rec.Held != tc.held {
				t.Fatalf("brake record = %+v", rec)
			}
			wantRefused := int64(0)
			if tc.held {
				wantRefused = int64(tc.dead)
			}
			if got := expvarMapInt(brakeRefusals, BrakeReasonShare) - shareBefore; got != wantRefused {
				t.Fatalf("share refusals +%d, want +%d", got, wantRefused)
			}
			if !tc.brake && b.c.BrakeStatus().Enabled {
				t.Fatal("status says the share rule is on")
			}
		})
	}
}

// TestBrakeCountsIdleWorkers: a worker with no sandbox that dies counts
// toward the share, so one dead owner and two dead idle workers out of
// four hold the owner's move. One window after they went down the idle
// ones are no longer workers at all, so they cannot hold the brake for
// good: it frees once the view is clear, and the move goes ahead. Idle
// workers an operator deleted or called gone are not counted at all.
func TestBrakeCountsIdleWorkers(t *testing.T) {
	b := newBrakeCell(t, 2, false, func(cfg *config.Config) {
		cfg.ClusterBrake = true
		cfg.ClusterBrakeWindow = time.Second
	})
	self, _ := b.c.gossip.lookupMember(b.c.nodeID)
	view := []Member{self}
	for i := 1; i <= 6; i++ {
		view = append(view, Member{NodeID: fmt.Sprintf("w-%d", i), Role: config.NodeRoleWorker,
			InternalURL: fmt.Sprintf("https://10.0.0.%d:7002", i), Alive: true})
	}
	seedGossipView(t, b.c, view) // w-3 to w-6 own nothing
	applyRaftCommand(t, b.c, denyCmd("w-5", time.Now().UnixNano()))
	b.c.gone.markGone("w-6", time.Now())
	for _, id := range []string{"w-1", "w-3", "w-4", "w-5", "w-6"} {
		markGossipDead(t, b.c, id)
	}
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	if st := b.c.BrakeStatus(); !st.Held || st.Workers != 4 || st.Dead != 3 || st.RecentDead != 3 {
		t.Fatalf("one owner and two idle workers of four dead: status %+v", st)
	}

	time.Sleep(time.Second + 10*time.Millisecond)
	b.c.reconcileDeadOwners(context.Background())
	if st := b.c.BrakeStatus(); !st.Held || st.Workers != 2 || st.Dead != 1 {
		t.Fatalf("a window later: status %+v", st)
	}
	b.c.brake.mu.Lock()
	b.c.brake.clearSince = time.Now().Add(-brakeClearAfter)
	b.c.brake.mu.Unlock()
	b.c.reconcileDeadOwners(context.Background())
	b.wantMoved("sb-1")
	if b.c.fsm.brakeRecord().Held {
		t.Fatal("dead idle workers held the brake past their window")
	}
}

// TestBrakeManualRelease: an admin's release needs a reason and a held
// brake, writes one action-log event and one audit event, lets the held
// moves go for one window, and a retry inside it writes nothing new. Once
// the window ends the brake holds again.
func TestBrakeManualRelease(t *testing.T) {
	b := newBrakeCell(t, 0, true, func(cfg *config.Config) { cfg.ClusterBrakeWindow = time.Second })
	ctx := context.Background()
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "nothing to release", nil); !errors.Is(err, ErrBrakeNotHeld) {
		t.Fatalf("release of a free brake = %v", err)
	}
	// Two owners no gateway ever named, and no gateway reports: unheard.
	b.place("sb-1", "w-1")
	b.place("sb-2", "w-2")
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	if !b.c.fsm.brakeRecord().Held {
		t.Fatal("the brake does not hold an unheard cell")
	}

	for _, reason := range []string{"", "   "} {
		if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), reason, nil); !errors.Is(err, ErrBrakeReasonRequired) {
			t.Fatalf("release with reason %q = %v", reason, err)
		}
	}
	releasesBefore := brakeReleases.Value()
	st, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "region eu-1 is lost; move its sandboxes", nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastRelease == nil || st.LastRelease.By != "alice" || st.ReleasedUntil.IsZero() {
		t.Fatalf("status after release = %+v", st)
	}
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("bob"), "again", nil); err != nil {
		t.Fatal(err)
	}
	// The cell's log starts with the release: its started event, then one
	// event for alice's release and none for bob's retry.
	page := b.c.ActionLogSince(0, 0)
	if len(page.Events) != 2 || page.Events[0].Action != ActionLogStarted || page.Last != 2 {
		t.Fatalf("action log = %+v, want started + one release", page)
	}
	if ev := page.Events[1]; ev.Seq != 2 || ev.Actor != "alice" || ev.Action != ActionLogBrakeRelease || ev.Phase != ActionLogPhaseInApply {
		t.Fatalf("event = %+v", ev)
	}
	if brakeReleases.Value()-releasesBefore != 1 || b.c.fsm.brakeRecord().Release.By != "alice" {
		t.Fatal("the retry counted as a second release")
	}

	b.c.reconcileDeadOwners(ctx)
	b.wantMoved("sb-1")
	b.wantMoved("sb-2")
	if got := b.rec.kinds(); !slices.Equal(got, []string{"held", "released"}) {
		t.Fatalf("audit = %v", got)
	}

	// The window ends: a new unheard owner is held again.
	time.Sleep(time.Until(b.c.fsm.brakeRecord().ReleasedUntil) + 10*time.Millisecond)
	b.place("sb-3", "w-3")
	b.ticks()
	b.wantOwner("sb-3", "w-3")

	// A release after the window is a new one, with its own event. An
	// actor name past the cap is cut to it.
	long := strings.Repeat("a", maxBrakeByLen+10)
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin(long), "zone eu-1b too", nil); err != nil {
		t.Fatal(err)
	}
	if got := brakeReleaseEvents(b.c.fsm); len(got) != 2 || len(got[1].Actor) != maxActionLogLine {
		t.Fatalf("action log after a second release: %+v", got)
	}
	if by := b.c.fsm.brakeRecord().Release.By; len(by) != maxBrakeByLen {
		t.Fatalf("the actor kept %d bytes, want %d", len(by), maxBrakeByLen)
	}
}

// TestBrakeHoldsInMemoryOnAnOlderCluster: while a server runs a build
// without the brake ops, the leader holds the brake in memory, writes
// nothing to Raft, still audits it, and refuses a release.
func TestBrakeHoldsInMemoryOnAnOlderCluster(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	b.c.fsm.activeFV.Store(brakeFSMOpsVersion - 1)
	b.place("sb-1", "w-1")
	b.ticks()
	b.ticks()
	b.wantOwner("sb-1", "w-1")
	if b.c.fsm.brakeRecord().Held || !b.c.brake.isHeld() || brakeHeldGauge.Value() != 1 {
		t.Fatalf("record %+v, in memory %v", b.c.fsm.brakeRecord(), b.c.brake.isHeld())
	}
	if got := b.rec.kinds(); !slices.Equal(got, []string{"held"}) {
		t.Fatalf("audit = %v, want one hold", got)
	}
	// The status shows the hold Raft does not have, with its start.
	if st := b.c.BrakeStatus(); !st.Held || st.Reason != BrakeReasonUnheard || st.Since.IsZero() {
		t.Fatalf("status of an in-memory hold = %+v", st)
	}
	if _, err := b.c.ReleaseBrake(context.Background(), brakeAdmin("alice"), "why", nil); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("release on an older cluster = %v", err)
	}
}

// TestBrakeOpsNeedTheirVersion: a cell whose active version is below
// brakeFSMOpsVersion never commits a brake op, whatever the brake decides:
// the hold stays in the leader's memory and a release is refused. Each
// version below the brake's is tried, the one just below it included: the
// E40 enrollment scope (#1965) took 30 first, so the brake ops are at 31
// and a cell at 30 never applies one.
func TestBrakeOpsNeedTheirVersion(t *testing.T) {
	if brakeFSMOpsVersion > fsmOpsVersion || brakeFSMOpsVersion <= enrollmentTokenFSMOpsVersion {
		t.Fatalf("brakeFSMOpsVersion %d outside %d..fsmOpsVersion %d", brakeFSMOpsVersion, enrollmentTokenFSMOpsVersion+1, fsmOpsVersion)
	}
	b := newBrakeCell(t, 0, true, nil)
	b.place("sb-1", "w-1") // no gateway ever named w-1: unheard, so held
	for fv := int64(29); fv < brakeFSMOpsVersion; fv++ {
		b.c.fsm.activeFV.Store(fv)
		b.ticks()
		if b.c.fsm.brakeRecord().Held || !b.c.brake.isHeld() || b.c.brakeReplicated() {
			t.Fatalf("active version %d: record %+v, in memory %v", fv, b.c.fsm.brakeRecord(), b.c.brake.isHeld())
		}
		if _, err := b.c.ReleaseBrake(context.Background(), brakeAdmin("alice"), "why", nil); !errors.Is(err, ErrClusterVersion) {
			t.Fatalf("active version %d: release = %v", fv, err)
		}
	}
	b.c.fsm.activeFV.Store(brakeFSMOpsVersion)
	b.ticks()
	if !b.c.fsm.brakeRecord().Held {
		t.Fatal("at the brake's version the hold is not written")
	}
}

// TestBrakeIsOffOnAFlatClusterByDefault: the flat default never judges the
// brake: no view, no Raft write, the gauge at 0.
func TestBrakeIsOffOnAFlatClusterByDefault(t *testing.T) {
	b := newBrakeCell(t, 2, false, func(cfg *config.Config) { cfg.ClusterBrake = false })
	markGossipDead(t, b.c, "w-1")
	markGossipDead(t, b.c, "w-2")
	brakeHeldGauge.Set(1)
	b.ticks()
	b.wantMoved("sb-1")
	b.wantMoved("sb-2")
	if b.c.brakeActive(b.c.fsm.brakeRecord(), false) || brakeHeldGauge.Value() != 0 || b.c.BrakeStatus().Workers != 0 {
		t.Fatal("the brake judged a flat cluster with it off")
	}
	if b.c.gossip.selfMember().LinkServer {
		t.Fatal("a server without the link gossips that it serves it")
	}
	if _, err := b.c.ReleaseBrake(context.Background(), brakeAdmin("alice"), "why", nil); !errors.Is(err, ErrBrakeNotHeld) {
		t.Fatalf("release = %v", err)
	}
}

// TestBrakeSurvivesALeaderChange: the brake held on one leader holds on the
// next, whose own view is under the share, until that view stays clear
// for brakeClearAfter; then it frees it and the move goes ahead.
func TestBrakeSurvivesALeaderChange(t *testing.T) {
	fc := newFaultCluster(t, "brk", 3)
	ctx := context.Background()
	old := fc.leader()
	applyRaftCommand(t, old.cluster(), command{Op: opPlace, SandboxID: "sb-held", OwnerNodeID: "phantom"})
	if err := old.cluster().applyCommand(ctx, setBrakeCmd(true, BrakeReasonShare, time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	fc.settle()

	next := fc.transferLeadership(nil).cluster()
	if !next.fsm.brakeRecord().Held {
		t.Fatal("the new leader's FSM lost the brake")
	}
	setMark := func(at time.Time) {
		next.deadOwners.mu.Lock()
		next.deadOwners.firstSeen["phantom"] = at
		delete(next.deadOwners.unheard, "phantom")
		next.deadOwners.mu.Unlock()
	}
	setMark(time.Now().Add(-2 * time.Hour)) // dead well past the hour's grace
	next.reconcileDeadOwners(ctx)
	if got, err := next.OwnerOf("sb-held"); err != nil || got.NodeID != "phantom" {
		t.Fatalf("the new leader moved a held sandbox: %+v %v", got, err)
	}
	if !next.brake.isHeld() {
		t.Fatal("the new leader did not take up the hold")
	}

	// Its own view has been clear for brakeClearAfter, and it has kept its
	// record of the workers for a window: it frees the brake, on every
	// server, and the move goes ahead.
	next.reconcileDeadOwners(ctx)
	if !next.brake.isHeld() {
		t.Fatal("a server with a young record freed the hold it took over")
	}
	aged(next)
	clearedFor30s(next)
	setMark(time.Now().Add(-2 * time.Hour))
	next.reconcileDeadOwners(ctx)
	fc.settle()
	for _, s := range fc.up() {
		if rec := s.cluster().fsm.brakeRecord(); rec.Held || rec.ClearedAt.IsZero() {
			t.Fatalf("%s: brake %+v after the new leader freed it", s.id, rec)
		}
	}
	if _, err := next.OwnerOf("sb-held"); !errors.Is(err, ErrOrphaned) {
		t.Fatalf("after the free: OwnerOf err = %v, want ErrOrphaned", err)
	}

	// A server that is not the leader reports 0 on every leader gauge, so
	// an alert that takes the max never fires from a former leader.
	for _, g := range []interface{ Set(int64) }{brakeHeldGauge, brakeHeldNodes, deadOwnerGraceRaised, deadOwnerGraceSeconds, linkServersMissing} {
		g.Set(1)
	}
	for _, s := range fc.up() {
		if s.cluster() != next {
			s.cluster().reconcileDeadOwners(ctx)
			// A brake write that reaches a server that lost the lead is not
			// forwarded: it fails, and the FSM keeps the new leader's record.
			s.cluster().writeBrake(ctx, BrakeView{Dead: 9, Workers: 9}, s.cluster().fsm.brakeRecord(), true, "a stale tick", true, time.Now())
			// So does the end of a spent release: it is retried next tick.
			s.cluster().endSpentReleases(ctx, map[string]time.Time{"w-1": time.Now()}, time.Now())
			fc.settle()
			if rec := s.cluster().fsm.brakeRecord(); rec.Held {
				t.Fatalf("a follower wrote the brake: %+v", rec)
			}
			break
		}
	}
	for name, v := range map[string]int64{"held": brakeHeldGauge.Value(), "held_nodes": brakeHeldNodes.Value(),
		"grace_raised": deadOwnerGraceRaised.Value(), "grace_seconds": deadOwnerGraceSeconds.Value(), "link_servers_missing": linkServersMissing.Value()} {
		if v != 0 {
			t.Errorf("a follower left %s at %d", name, v)
		}
	}
}

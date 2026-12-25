package cluster

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// TestRolloutNodeEndAction: only a compare-and-set move to done or failed
// from another state ends a node; done is named by the rollout's
// direction.
func TestRolloutNodeEndAction(t *testing.T) {
	up, back := upgradewire.DirectionUpgrade, upgradewire.DirectionRollback
	move := func(from, to string) RolloutNodeUpdate {
		return RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", ExpectState: from, State: to}
	}
	for _, tc := range []struct {
		name      string
		u         RolloutNodeUpdate
		direction string
		want      string
	}{
		{"upgraded", move(upgradewire.NodeUpgrading, upgradewire.NodeDone), up, ActionLogRolloutNodeUpgraded},
		{"already on the target at staging", move(upgradewire.NodePending, upgradewire.NodeDone), up, ActionLogRolloutNodeUpgraded},
		{"a manual node reports the target", move(upgradewire.NodeManual, upgradewire.NodeDone), up, ActionLogRolloutNodeUpgraded},
		{"rolled back", move(upgradewire.NodeUpgrading, upgradewire.NodeDone), back, ActionLogRolloutNodeRolledBack},
		{"failed", move(upgradewire.NodeUpgrading, upgradewire.NodeFailed), up, ActionLogRolloutNodeFailed},
		{"failed in a rollback", move(upgradewire.NodePending, upgradewire.NodeFailed), back, ActionLogRolloutNodeFailed},
		{"staged", move(upgradewire.NodePending, upgradewire.NodeStaged), up, ""},
		{"upgrading", move(upgradewire.NodeStaged, upgradewire.NodeUpgrading), up, ""},
		{"back to pending", move(upgradewire.NodeFailed, upgradewire.NodePending), up, ""},
		{"done again", move(upgradewire.NodeDone, upgradewire.NodeDone), up, ""},
		{"no compare-and-set", RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone}, up, ""},
		{"a join adds it done", RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", ExpectState: upgradewire.NodePending, State: upgradewire.NodeDone,
			Add: &RolloutNodeRecord{Tier: rolloutTierWorker, State: upgradewire.NodeDone}}, up, ""},
	} {
		if got := rolloutNodeEndAction(tc.u, tc.direction); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestRolloutCommandKeepsItsCall: a command that changes the rollout keeps
// its Call; one that changes nothing, and the walk's events (no Call),
// leave the one there. A new rollout starts from the command's Call only.
func TestRolloutCommandKeepsItsCall(t *testing.T) {
	a := &RolloutCall{ID: "call_a", Actor: "Ravi", ActorKind: "fleet_ticket"}
	b := &RolloutCall{ID: "call_b", Actor: "Mia", ActorKind: "token"}
	with := func(c command, call *RolloutCall) command {
		rc := *c.RolloutCmd
		rc.Call = call
		c.RolloutCmd = &rc
		return c
	}
	node := func(id string) *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: id, Tier: rolloutTierWorker, State: upgradewire.NodePending, Order: 1}
	}
	fail := nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeFailed, ExpectState: upgradewire.NodePending}, 15)
	smuggled := applyCmd("r2", "v3", node("w1"))
	smuggled.RolloutCmd.New.Call = b
	for _, tc := range []struct {
		name  string
		steps []command
		want  string // the record's call id after the steps; "" for none
	}{
		{"apply", []command{with(applyCmd("r1", "v2", node("w1")), a)}, "call_a"},
		{"apply with no call", []command{applyCmd("r1", "v2", node("w1"))}, ""},
		{"the walk's event keeps it", []command{with(applyCmd("r1", "v2", node("w1")), a), fail, eventCmd("r1", evStageFailed, 20)}, "call_a"},
		{"a rollback replaces it", []command{with(applyCmd("r1", "v2", node("w1")), a), fail, eventCmd("r1", evStageFailed, 20),
			with(eventCmd("r1", evRollback, 30), b)}, "call_b"},
		{"a refused command keeps it", []command{with(applyCmd("r1", "v2", node("w1")), a), with(eventCmd("r1", evFinalize, 30), b)}, "call_a"},
		{"a repeat that changes nothing keeps it", []command{with(applyCmd("r1", "v2", node("w1")), a), with(applyCmd("r1", "v2", node("w1")), b)}, "call_a"},
		{"a record's own call is not taken", []command{smuggled}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			for i, c := range tc.steps {
				applyDenyLogAt(t, f, uint64(i+1), c)
			}
			r, _ := f.rolloutView()
			got := ""
			if r.Call != nil {
				got = r.Call.ID
			}
			if got != tc.want {
				t.Fatalf("call %q, want %q", got, tc.want)
			}
			if r.Call != nil {
				// The view is a copy: changing it leaves the FSM's record.
				r.Call.ID = "changed"
				if again, _ := f.rolloutView(); again.Call.ID != tc.want {
					t.Fatalf("the view shares the record's call: %q", again.Call.ID)
				}
			}
		})
	}
}

// TestRolloutNodeEventsOnALeader runs a rollout's commands and node moves
// on a remote cell's real Raft leader, with the walk stopped so only the
// test moves nodes: each node's end writes one in-apply event under the
// call that last moved the rollout, and nothing else does.
func TestRolloutNodeEventsOnALeader(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newJoinTestCluster(t, "orch-ro", true, nil, joinClusterOpts{
		caDir: writeSharedCAStore(t),
		mutate: func(c *config.Config) {
			c.ClusterLinkListenAddr = "127.0.0.1:0"
			c.ClusterGossipSecretKey = testGossipKey
		},
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	if leader.rolloutStop != nil {
		leader.rolloutStop()
	}
	if leader.deadOwnerLoopStop != nil {
		leader.deadOwnerLoopStop()
	}
	writeActiveVersionForTest(t, leader) // no event below the gate (#2182)
	if err := leader.actionLogOn(); err != nil {
		t.Fatalf("a remote cell's leader writes no action log: %v", err)
	}
	bg := context.Background()
	callA := &ActionLogCall{ID: "call_apply", Route: "POST " + upgradewire.ClusterUpgradePath, Action: "rollout.start", Target: upgradewire.ClusterUpgradePath,
		Actor: "Ravi at Aerol", ActorKind: "fleet_ticket", AssertedBy: "ravi", Reason: "the CVE fix", InApply: true}
	callB := &ActionLogCall{ID: "call_rollback", Route: "POST /v1/cluster/upgrade/rollback", Action: "rollout.rollback", Target: "/v1/cluster/upgrade/rollback",
		Actor: "ops-lead (tok_x)", ActorKind: "token", InApply: true}
	node := func(id string) *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: id, Tier: rolloutTierWorker, State: upgradewire.NodePending, Order: 1}
	}
	since := func() uint64 { return leader.ActionLogSince(0, 0).Last }
	events := func(after uint64) []ActionLogEvent {
		var out []ActionLogEvent
		for _, e := range leader.ActionLogSince(after, 0).Events {
			if e.Action != ActionLogStarted {
				out = append(out, e)
			}
		}
		return out
	}
	command := func(ctx context.Context, rc RolloutCommand) {
		t.Helper()
		if res, err := leader.proposeRolloutCommand(ctx, rc); err != nil || !res.Changed {
			t.Fatalf("%s = %+v, %v", rc.Event, res, err)
		}
	}
	move := func(u RolloutNodeUpdate) []ActionLogEvent {
		t.Helper()
		last := since()
		if _, err := leader.proposeRolloutNode(bg, u); err != nil {
			t.Fatalf("move %+v: %v", u, err)
		}
		return events(last)
	}
	end := func(want ActionLogCall, action, node, status string, got []ActionLogEvent) {
		t.Helper()
		if len(got) != 1 {
			t.Fatalf("%s of %s wrote %d events, want 1: %+v", action, node, len(got), got)
		}
		e := got[0]
		if e.Phase != ActionLogPhaseInApply || e.Action != action || e.Target != node || e.Status != status || e.CallID != want.ID ||
			e.Route != want.Route || e.Actor != want.Actor || e.ActorKind != want.ActorKind || e.AssertedBy != want.AssertedBy || e.Reason != want.Reason {
			t.Fatalf("%s of %s wrote %+v", action, node, e)
		}
	}

	// The apply logs itself (#2114) and keeps its call.
	last := since()
	command(ContextWithActionLogCall(bg, callA), RolloutCommand{Event: evApply, New: newTestRollout("r1", "v9.9.9", node("w1"), node("w2")), Target: "v9.9.9"})
	if got := events(last); len(got) != 1 || got[0].CallID != callA.ID {
		t.Fatalf("the apply wrote %+v", got)
	}

	// A node already on the target, and one that fails to stage.
	done := RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone, ExpectState: upgradewire.NodePending, Version: "v9.9.9"}
	end(*callA, ActionLogRolloutNodeUpgraded, "w1", "done v9.9.9", move(done))
	end(*callA, ActionLogRolloutNodeFailed, "w2", "failed", move(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w2",
		State: upgradewire.NodeFailed, ExpectState: upgradewire.NodePending, Error: "disk full"}))

	// Moves that end nothing write nothing: the same moves again (refused),
	// done to done, a node a join adds done.
	for _, u := range []RolloutNodeUpdate{
		done,
		{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone, ExpectState: upgradewire.NodeDone},
		{RolloutID: "r1", NodeID: "w2", State: upgradewire.NodeFailed, ExpectState: upgradewire.NodePending},
		{RolloutID: "r1", NodeID: "w3", State: upgradewire.NodeDone, ExpectState: upgradewire.NodePending,
			Add: &RolloutNodeRecord{Tier: rolloutTierWorker, State: upgradewire.NodeDone}},
	} {
		if got := move(u); len(got) != 0 {
			t.Fatalf("%+v wrote %+v", u, got)
		}
	}

	// The walk's own event keeps the apply's call; a rollback by another
	// admin replaces it, and the rolled-back node is logged under hers.
	command(bg, RolloutCommand{Event: evStageFailed, RolloutID: "r1", Error: "w2 failed"})
	if r, _ := leader.fsm.rolloutView(); r.Call == nil || r.Call.ID != callA.ID {
		t.Fatalf("the walk's event changed the call: %+v", r.Call)
	}
	command(ContextWithActionLogCall(bg, callB), RolloutCommand{Event: evRollback, RolloutID: "r1"})
	end(*callB, ActionLogRolloutNodeRolledBack, "w1", "done v1", move(RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1",
		State: upgradewire.NodeDone, ExpectState: upgradewire.NodePending, Version: "v1"}))

	// A call the log does not take is not kept: one that is not logged in
	// its apply, or no call at all.
	for _, ctx := range []context.Context{bg, ContextWithActionLogCall(bg, &ActionLogCall{ID: "call_x", Action: "rollout.stop", Actor: "x"})} {
		if got := leader.rolloutCallFrom(ctx); got != nil {
			t.Fatalf("kept %+v", got)
		}
	}
	long := *callA
	long.Reason = strings.Repeat("r", 4*maxActionLogReason)
	if got := leader.rolloutCallFrom(ContextWithActionLogCall(bg, &long)); got == nil || len(got.Reason) != maxActionLogReason {
		t.Fatalf("a long reason is kept as %+v", got)
	}
}

// A node's end is stamped only under a call the rollout keeps: none on a
// node with no FSM, with no rollout, for another rollout, or for one no
// logged call moved; and a call is kept only where the log is on.
func TestRolloutNodeStampNeedsAKeptCall(t *testing.T) {
	call := &RolloutCall{ID: "call_a", Route: "POST /v1/cluster/upgrade", Actor: "Ravi", ActorKind: "fleet_ticket", AssertedBy: "ravi", Reason: "the fix"}
	pending := func(id string) *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: id, Tier: rolloutTierWorker, State: upgradewire.NodePending, Order: 1}
	}
	withCall := func(c command) command {
		rc := *c.RolloutCmd
		rc.Call = call
		c.RolloutCmd = &rc
		return c
	}
	done := RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone, ExpectState: upgradewire.NodePending, Version: "v0.7.1"}
	for _, tc := range []struct {
		name  string
		setup []command // nil: a node with no FSM
		u     RolloutNodeUpdate
		want  *ActionLogEvent
	}{
		{name: "no FSM", u: done},
		{name: "no rollout", setup: []command{}, u: done},
		{name: "a rollout no logged call moved", setup: []command{applyCmd("r1", "v0.7.1", pending("w1"))}, u: done},
		{name: "another rollout", setup: []command{withCall(applyCmd("r2", "v0.7.1", pending("w1")))}, u: done},
		{name: "the kept call", setup: []command{withCall(applyCmd("r1", "v0.7.1", pending("w1")))}, u: done,
			want: &ActionLogEvent{Action: ActionLogRolloutNodeUpgraded, Actor: "Ravi", ActorKind: "fleet_ticket", AssertedBy: "ravi",
				Reason: "the fix", Route: "POST /v1/cluster/upgrade", CallID: "call_a", Target: "w1", Status: "done v0.7.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{}
			if tc.setup != nil {
				c.fsm = newPlacementFSM()
				for i, cmd := range tc.setup {
					applyDenyLogAt(t, c.fsm, uint64(i+1), cmd)
				}
			}
			if got := c.rolloutNodeStamp(tc.u); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("stamp = %+v, want %+v", got, tc.want)
			}
		})
	}
	// A logged call is kept only where the log is on and every server
	// keeps it: a link, and the active version at the origin gate. One
	// below it the log is on, but a server on that build would drop the
	// record's call while this one kept it (#2201).
	logged := ContextWithActionLogCall(context.Background(), &ActionLogCall{ID: "call_a", Action: "rollout.start", Actor: "Ravi", InApply: true})
	for _, tc := range []struct {
		name   string
		link   bool
		active int
		kept   bool
	}{
		{"a node that writes no log (no link)", false, actionLogOriginFSMOpsVersion, false},
		{"the log on, one below the origin gate", true, actionLogOriginFSMOpsVersion - 1, false},
		{"at the origin gate", true, actionLogOriginFSMOpsVersion, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{fsm: newPlacementFSM()}
			if res := applyDenyLogAt(t, c.fsm, 1, activeCmd(tc.active, 0, "v", 1)); asApplyErr(res) != nil {
				t.Fatalf("active version: %v", res)
			}
			if tc.link {
				c.link = &orchestratorLink{}
				if err := c.actionLogOn(); err != nil {
					t.Fatalf("the log is off: %v", err)
				}
			}
			got := c.rolloutCallFrom(logged)
			if (got != nil) != tc.kept || (got != nil && (got.ID != "call_a" || got.Actor != "Ravi")) {
				t.Fatalf("kept %+v, want a call: %v", got, tc.kept)
			}
		})
	}
}

// TestRolloutNodeMoveOutlivesARefusedStamp (#2201): a node's end stamp the
// leader refuses is dropped, and the move still applies. admitActionLog
// refuses a stamp with no actor; rolloutCallFrom never keeps such a call,
// so the record's call is put in raw, as a future or faulty build might.
func TestRolloutNodeMoveOutlivesARefusedStamp(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c := b.c
	if err := c.actionLogOn(); err != nil {
		t.Fatalf("the log is off: %v", err)
	}
	apply := applyCmd("r1", "v9.9.9", &RolloutNodeRecord{NodeID: "w1", Tier: rolloutTierWorker, State: upgradewire.NodePending, Order: 1})
	rc := *apply.RolloutCmd
	rc.Call = &RolloutCall{ID: "call_a", Route: "POST " + upgradewire.ClusterUpgradePath, ActorKind: "token"}
	apply.RolloutCmd = &rc
	applyRaftCommand(t, c, apply)

	u := RolloutNodeUpdate{RolloutID: "r1", NodeID: "w1", State: upgradewire.NodeDone, ExpectState: upgradewire.NodePending, Version: "v9.9.9"}
	stamp := c.rolloutNodeStamp(u)
	if stamp == nil || stamp.Actor != "" {
		t.Fatalf("stamp %+v, want one with no actor", stamp)
	}
	if _, _, err := c.admitActionLog(mustEncode(t, command{Op: opRolloutNode, RolloutNode: &u}), command{Op: opRolloutNode, RolloutNode: &u, ActionLogStamp: stamp}, true); !errors.Is(err, ErrActionLogEvent) {
		t.Fatalf("admitActionLog = %v, want ErrActionLogEvent", err)
	}

	last := c.ActionLogSince(0, 0).Last
	res, err := c.proposeRolloutNode(context.Background(), u)
	if err != nil || !res.Changed {
		t.Fatalf("move = %+v, %v; want it applied", res, err)
	}
	if r, _ := c.fsm.rolloutView(); r == nil || r.Nodes["w1"] == nil || r.Nodes["w1"].State != upgradewire.NodeDone {
		t.Fatalf("w1 did not move: %+v", r)
	}
	if got := c.ActionLogSince(last, 0).Events; len(got) != 0 {
		t.Fatalf("a refused stamp wrote %+v", got)
	}
}

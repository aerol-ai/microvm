package cluster

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func alCall(inApply bool) *ActionLogCall {
	return &ActionLogCall{ID: "call-1", Route: "POST /v1/cluster/nodes/{id}/drain", Action: "node.drain",
		Target: "/v1/cluster/nodes/w-1/drain", Actor: "fleet_ticket:t1", ActorKind: "fleet_ticket",
		AssertedBy: "ravi", Reason: "disk failing", InApply: inApply}
}

// TestMarkActionLogCall: only an InApply call stamps, a stamp the command
// already has keeps its words and takes the call's id, and opActionLog is
// never stamped.
func TestMarkActionLogCall(t *testing.T) {
	place := command{Op: opPlace, SandboxID: "sb-1"}
	own := place
	own.ActionLogStamp = &ActionLogEvent{Action: ActionLogBrakeRelease, Actor: "alice", ActorKind: "token", Reason: "mine"}
	nameless := alCall(true)
	nameless.Actor = ""
	for _, tc := range []struct {
		name string
		call *ActionLogCall
		cmd  command
		want *ActionLogEvent
	}{
		{"no call", nil, place, nil},
		{"an intent-and-outcome call", alCall(false), place, nil},
		{"an action-log op", alCall(true), alAppend("x"), nil},
		{"a call with no actor", nameless, place, nil},
		{"an in-apply call", alCall(true), place, &ActionLogEvent{Action: "node.drain", Actor: "fleet_ticket:t1",
			ActorKind: "fleet_ticket", AssertedBy: "ravi", Target: "/v1/cluster/nodes/w-1/drain", Reason: "disk failing",
			Route: "POST /v1/cluster/nodes/{id}/drain", CallID: "call-1"}},
		{"a command with its own stamp", alCall(true), own, &ActionLogEvent{Action: ActionLogBrakeRelease, Actor: "alice",
			ActorKind: "token", AssertedBy: "ravi", Reason: "mine", Route: "POST /v1/cluster/nodes/{id}/drain", CallID: "call-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			if tc.call != nil {
				ctx = ContextWithActionLogCall(ctx, tc.call)
			}
			before := tc.cmd.ActionLogStamp
			got := markActionLogCall(ctx, tc.cmd).ActionLogStamp
			if tc.want == nil {
				if got != before {
					t.Fatalf("stamp = %+v, want it untouched", got)
				}
				return
			}
			if got == nil || !actionLogEventEqual(*got, *tc.want) {
				t.Fatalf("stamp = %+v\nwant    %+v", got, tc.want)
			}
			if before != nil && before.CallID != "" {
				t.Fatal("the command's own stamp was changed in place")
			}
		})
	}
	if ActionLogCallFrom(context.Background()) != nil {
		t.Fatal("a context with no call has one")
	}
}

func actionLogEventEqual(a, b ActionLogEvent) bool {
	return a.Phase == b.Phase && a.Action == b.Action && a.Actor == b.Actor && a.ActorKind == b.ActorKind &&
		a.AssertedBy == b.AssertedBy && a.Target == b.Target && a.Reason == b.Reason && a.Route == b.Route &&
		a.CallID == b.CallID && len(a.Nodes) == len(b.Nodes) && a.At.Equal(b.At)
}

// TestActionLogCallWritesInTheApply: on a remote cell an InApply call's
// write logs the call in its own apply, through applyCommand, through a
// write the leader encodes itself, and through a server's forward. An
// intent-and-outcome call's writes log nothing. Before the gate the write
// goes through with no event.
func TestActionLogCallWritesInTheApply(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c := b.c
	inApply := ContextWithActionLogCall(context.Background(), alCall(true))
	place := func(id string) command {
		return command{Op: opPlace, SandboxID: id, OwnerNodeID: c.nodeID, IncarnationID: "inc-" + id}
	}
	last := func() ActionLogEvent {
		t.Helper()
		p := c.ActionLogSince(0, 0)
		return p.Events[len(p.Events)-1]
	}
	wantCall := func(step string, last uint64) {
		t.Helper()
		p := c.ActionLogSince(0, 0)
		e := p.Events[len(p.Events)-1]
		if p.Last != last || e.CallID != "call-1" || e.Phase != ActionLogPhaseInApply || e.Action != "node.drain" ||
			e.AssertedBy != "ravi" || e.Route != "POST /v1/cluster/nodes/{id}/drain" {
			t.Fatalf("%s: last %d, event %+v", step, p.Last, e)
		}
	}

	if err := c.applyCommand(inApply, place("sb-a")); err != nil {
		t.Fatal(err)
	}
	wantCall("applyCommand", 2) // the started event, then the call's

	raw, _ := encodeCommand(place("sb-b"))
	if _, err := c.applyEncodedLocalResult(inApply, raw); err != nil {
		t.Fatal(err)
	}
	wantCall("a write the leader encodes", 3)

	// A server's forward: its applyCommand marked the command before it
	// sent it; the leader's context carries no call.
	fwd, _ := encodeCommand(markActionLogCall(inApply, place("sb-c")))
	if err := c.ApplyEncoded(ContextWithApplyPeer(context.Background(), c.nodeID, nil), fwd); err != nil {
		t.Fatal(err)
	}
	wantCall("a server's forward", 4)

	if err := c.applyCommand(ContextWithActionLogCall(context.Background(), alCall(false)), place("sb-d")); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.fsm.get("sb-d"); !ok || c.ActionLogSince(0, 0).Last != 4 {
		t.Fatalf("an intent-and-outcome call's write logged: %+v", last())
	}

	c.fsm.activeFV.Store(actionLogFSMOpsVersion - 1)
	raw, _ = encodeCommand(place("sb-e"))
	if _, err := c.applyEncodedLocalResult(inApply, raw); err != nil {
		t.Fatal(err)
	}
	if err := c.applyCommand(inApply, place("sb-f")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"sb-e", "sb-f"} {
		if _, ok := c.fsm.get(id); !ok {
			t.Fatalf("before the gate %s was not placed", id)
		}
	}
	if c.ActionLogSince(0, 0).Last != 4 {
		t.Fatalf("before the gate a write logged: %+v", last())
	}
}

// TestActionLogCallOffOnAFlatCluster: a cluster that serves no link gets
// the command it always got, even with a call in the context.
func TestActionLogCallOffOnAFlatCluster(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "al-call-flat", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := ContextWithActionLogCall(context.Background(), alCall(true))
	if err := c.applyCommand(ctx, command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: c.nodeID, IncarnationID: "inc-1"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.fsm.get("sb-1"); !ok || c.ActionLogSince(0, 0).Last != 0 {
		t.Fatal("a flat cluster logged a call, or lost the write")
	}
}

// TestActionLogCallEventsPerCall is the edge's contract on a real raft
// cell, as pkg/api's edge drives it: an InApply call that reaches its
// apply writes exactly two events, the in-apply event and the outcome; one
// that fails before any apply writes the outcome alone; an intent-and-
// outcome call writes its intent and its outcome, and its writes nothing
// else. All of one call's events share its id.
func TestActionLogCallEventsPerCall(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c := b.c
	n := 0
	place := func() command {
		n++
		id := fmt.Sprintf("sb-%d", n)
		return command{Op: opPlace, SandboxID: id, OwnerNodeID: c.nodeID, IncarnationID: "inc-" + id}
	}
	// The cell's first event is its started event: write it first.
	if err := c.AppendActionLog(context.Background(), *alEvent(ActionLogPhaseIntent, "warm-up")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		inApply bool
		apply   bool
		want    []string
	}{
		{"an in-apply call that applies", true, true, []string{ActionLogPhaseInApply, ActionLogPhaseOutcome}},
		{"an in-apply call refused before its apply", true, false, []string{ActionLogPhaseOutcome}},
		{"an intent-and-outcome call", false, true, []string{ActionLogPhaseIntent, ActionLogPhaseOutcome}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := alCall(tc.inApply)
			call.ID = "call-" + strings.ReplaceAll(tc.name, " ", "-")
			ctx := ContextWithActionLogCall(context.Background(), call)
			before := c.ActionLogSince(0, 0).Last
			if !tc.inApply {
				if err := c.AppendActionLog(ctx, call.Event(ActionLogPhaseIntent)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.apply {
				if err := c.applyCommand(ctx, place()); err != nil {
					t.Fatal(err)
				}
				if !tc.inApply {
					if err := c.applyCommand(ctx, place()); err != nil {
						t.Fatal(err)
					}
				}
			}
			out := call.Event(ActionLogPhaseOutcome)
			out.Status = "200"
			if err := c.AppendActionLog(ctx, out); err != nil {
				t.Fatal(err)
			}
			p := c.ActionLogSince(before, 0)
			var got []string
			for _, e := range p.Events {
				if e.CallID != call.ID {
					t.Fatalf("event %+v is not the call's", e)
				}
				got = append(got, e.Phase)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("events %v, want %v", got, tc.want)
			}
		})
	}
}

// TestActionLogCallRidesAFollowersForward: a follower's applyCommand marks
// the command before it encodes it, so the stamp reaches the leader inside
// the forwarded command and the leader's apply logs the call.
func TestActionLogCallRidesAFollowersForward(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft sockets")
	}
	leader, cleanupLeader := newTestCluster(t, "al-leader", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)
	leader.link = &orchestratorLink{server: &LinkServer{reg: newLinkRegistry()}}
	defer func() { leader.link = nil }()
	follower, cleanupFollower := newTestCluster(t, "al-follower", false, []string{leader.gossip.ml.LocalNode().Address()})
	defer cleanupFollower()
	waitForVoter(t, leader, "al-follower", 10*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for leader.actionLogOn() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("the gate never opened: %v", leader.actionLogOn())
		}
		time.Sleep(50 * time.Millisecond)
	}
	ctx := ContextWithActionLogCall(context.Background(), alCall(true))
	if err := writeAfterVoterJoins(t, follower, func() error {
		return follower.applyCommand(ctx, command{Op: opPlace, SandboxID: "sb-fwd", OwnerNodeID: "al-follower", IncarnationID: "inc-fwd"})
	}); err != nil {
		t.Fatal(err)
	}
	p := leader.ActionLogSince(0, 0)
	if e := p.Events[len(p.Events)-1]; p.Last != 2 || e.CallID != "call-1" || e.Phase != ActionLogPhaseInApply || e.Action != "node.drain" {
		t.Fatalf("the leader's log after a follower's write: %+v", p.Events)
	}
}

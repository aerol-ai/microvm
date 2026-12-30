package cluster

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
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

// sentApplies records the payloads a node sends to the leader's apply
// route, then sends them on: what an older leader, which has no
// admitActionLog, would put in the log as it came.
type sentApplies struct {
	next http.RoundTripper
	mu   sync.Mutex
	sent [][]byte
	// loseReplies is how many of the leader's "applied" answers to lose:
	// the leader committed the entry, and the sender sees only a failed
	// call. That is what a sender gets when the leader steps down after
	// the commit, or the reply dies on the wire (#2601).
	loseReplies int
}

// errReplyLost is the transport error a lost reply gives the sender.
var errReplyLost = errors.New("test: the leader's reply was lost")

func (s *sentApplies) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != InternalAPIPath || r.Body == nil {
		return s.next.RoundTrip(r)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	s.mu.Lock()
	s.sent = append(s.sent, b)
	s.mu.Unlock()
	resp, err := s.next.RoundTrip(r)
	if err != nil || resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return resp, err
	}
	s.mu.Lock()
	lose := s.loseReplies > 0
	if lose {
		s.loseReplies--
	}
	s.mu.Unlock()
	if !lose {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return nil, errReplyLost
}

func (s *sentApplies) take(t *testing.T) []command {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []command
	for _, b := range s.sent {
		cmd, err := decodeCommand(b)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cmd)
	}
	s.sent = nil
	return out
}

// TestActionLogCallFromAFollower: a follower's applyCommand marks the
// command before it encodes it, so the stamp reaches the leader inside the
// forwarded command and the leader's apply logs the call. While not every
// server applies the action log (a rollout: the followers upgrade first and
// the leader last), the follower itself sends no stamp and no opActionLog:
// a leader on an older build would put either in the log as it came, and
// the servers' logs would differ. The test reads what the follower sends,
// which is what such a leader would get.
func TestActionLogCallFromAFollower(t *testing.T) {
	// Every server of a remote cell serves the link. The harness has New
	// build each server's link from its config, before New starts the
	// loops that read c.link (the dead-owner loop's liveness judge). A
	// link set on the *Cluster after New would race those reads.
	leader, follower, _, _ := TwoServersOfARemoteCellForTest(t)
	real := follower.ClientForPeer("s-1")
	sent := &sentApplies{next: real.Transport}
	follower.peerClients.m.Store("s-1", &http.Client{Transport: sent, Timeout: real.Timeout})

	ctx := ContextWithActionLogCall(context.Background(), alCall(true))
	// Each try expects the incarnation it places, as RecordPlacement does
	// with a caller's incarnation. A try whose entry committed but whose
	// answer was lost (ErrNotLeader) is then a no-op on the next try. A
	// place that expects none is refused once the row exists, so its
	// retry failed: want "" have "inc-sb-fwd" (#2601).
	place := func(id string) error {
		inc := "inc-" + id
		return follower.applyCommand(ctx, command{Op: opPlace, SandboxID: id, OwnerNodeID: "s-2", IncarnationID: inc, ExpectedIncarnationID: inc})
	}
	// The first answer is lost, so every run takes the retry path.
	sent.loseReplies = 1
	// Both servers run this build, so the active version the reconcile
	// wrote is past the apply fixes (#2608): the retry lands there.
	if got := leader.fsm.activeFVValue(); got < applyFixesFSMOpsVersion {
		t.Fatalf("the active version is %d, below the apply fixes", got)
	}
	if err := writeAfterVoterJoins(t, follower, func() error { return place("sb-fwd") }); err != nil {
		t.Fatal(err)
	}
	if err := follower.AppendActionLog(ctx, ctxCall(t, ctx).Event(ActionLogPhaseOutcome)); err != nil {
		t.Fatal(err)
	}
	cmds := sent.take(t)
	if len(cmds) < 3 || cmds[0].ActionLogStamp == nil || cmds[0].ActionLogStamp.CallID != "call-1" || cmds[len(cmds)-1].Op != opActionLog {
		t.Fatalf("the follower sent %+v", cmds)
	}
	// The try that landed wrote the call's in-apply event, and the retry,
	// which changes nothing, writes none (#2608; below
	// applyFixesFSMOpsVersion it wrote a second one). So the log is the
	// cell's started event, the call's in-apply event, then its outcome.
	p := leader.ActionLogSince(0, 0)
	n := len(p.Events)
	if n != 3 || p.Events[n-1].CallID != "call-1" || p.Events[n-1].Phase != ActionLogPhaseOutcome {
		t.Fatalf("the leader's log after a follower's call: %+v", p.Events)
	}
	for _, e := range p.Events[1 : n-1] {
		if e.CallID != "call-1" || e.Phase != ActionLogPhaseInApply {
			t.Fatalf("the leader's log after a follower's call: %+v", p.Events)
		}
	}

	// One server does not apply the action log yet.
	follower.fsm.activeFV.Store(actionLogFSMOpsVersion - 1)
	if err := place("sb-old"); err != nil {
		t.Fatal(err)
	}
	// A command with a stamp of its own (the brake's release) loses it too.
	own := &ActionLogEvent{Action: ActionLogBrakeRelease, Actor: "ravi"}
	if err := follower.applyCommand(context.Background(), command{Op: opPlace, SandboxID: "sb-own", OwnerNodeID: "s-2", IncarnationID: "inc-own", ActionLogStamp: own}); err != nil {
		t.Fatal(err)
	}
	if err := follower.AppendActionLog(ctx, ctxCall(t, ctx).Event(ActionLogPhaseOutcome)); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("an append before every server applies it = %v", err)
	}
	cmds = sent.take(t)
	if len(cmds) != 2 || cmds[0].SandboxID != "sb-old" || cmds[0].ActionLogStamp != nil || cmds[1].ActionLogStamp != nil {
		t.Fatalf("before the gate the follower sent %+v", cmds)
	}
	if got := leader.ActionLogSince(0, 0).Last; got != p.Last {
		t.Fatalf("the leader's log grew to %d", got)
	}
}

func ctxCall(t *testing.T, ctx context.Context) *ActionLogCall {
	t.Helper()
	c := ActionLogCallFrom(ctx)
	if c == nil {
		t.Fatal("no call")
	}
	return c
}

// TestActionLogCallHeader: a server's forward carries its call
// (StampForward for a whole request, forwardToLeaderJSON for a write),
// each field cut to what its event keeps, and a forward with no call
// carries none, even when its inbound request had one. The receiver
// reads only a header it can decode, with an id, under the bound.
func TestActionLogCallHeader(t *testing.T) {
	call := alCall(true)
	call.Reason = strings.Repeat("r", 3*maxActionLogReason)
	call.Target = "/v1/cluster/nodes/" + strings.Repeat("\x01", 2*maxActionLogLine)

	out := httptest.NewRequest(http.MethodPost, "/v1/cluster/upgrade/stop", nil)
	out.Header.Set(HeaderActionLogCall, "stale")
	StampForward(out, controlplane.Access{})
	if out.Header.Get(HeaderActionLogCall) != "" {
		t.Fatal("a forward with no call kept the inbound header")
	}
	out = out.WithContext(ContextWithActionLogCall(out.Context(), call))
	StampForward(out, controlplane.Access{})
	got := ActionLogCallFromHeader(out.Header)
	if got == nil || got.ID != call.ID || !got.InApply || got.AssertedBy != call.AssertedBy ||
		len(got.Reason) != maxActionLogReason || len(got.Target) > maxActionLogLine {
		t.Fatalf("the call over the forward %+v", got)
	}
	if n := len(out.Header.Get(HeaderActionLogCall)); n > maxActionLogCallHeader {
		t.Fatalf("a bounded call took %d bytes", n)
	}

	// A call that is good in every way but its size, so only the bound
	// refuses it (#2114 round 2, R2-P3-1).
	big, err := json.Marshal(ActionLogCall{ID: "call-big", Action: "node.drain", Reason: strings.Repeat("r", maxActionLogCallHeader)})
	if err != nil {
		t.Fatal(err)
	}
	tooLong := base64.RawURLEncoding.EncodeToString(big)
	if len(tooLong) <= maxActionLogCallHeader {
		t.Fatalf("the big call is only %d bytes", len(tooLong))
	}
	for _, tc := range []struct {
		name, value string
	}{
		{"none", ""},
		{"too long", tooLong},
		{"not base64", "%%%"},
		{"not JSON", base64.RawURLEncoding.EncodeToString([]byte("{"))},
		{"no id", base64.RawURLEncoding.EncodeToString([]byte(`{"id":"  ","action":"node.drain"}`))},
	} {
		h := http.Header{}
		if tc.value != "" {
			h.Set(HeaderActionLogCall, tc.value)
		}
		if got := ActionLogCallFromHeader(h); got != nil {
			t.Errorf("%s: read %+v", tc.name, got)
		}
	}
}

// TestActionLogCallRidesAJSONWrite: a follower's JSON write to the leader
// (tokens, identity, quotas, warm pools) carries the call of the admin
// call it is part of, and only that.
func TestActionLogCallRidesAJSONWrite(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	seen := make(chan *ActionLogCall, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- ActionLogCallFromHeader(r.Header)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: leaderID, InternalURL: srv.URL, Alive: true})
	c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: srv.Client(),
		patToken: "pat", gossip: &gossipNode{memberIndex: index}}
	for _, ctx := range []context.Context{context.Background(), ContextWithActionLogCall(context.Background(), alCall(true))} {
		if err := c.forwardToLeaderJSON(ctx, "test write", PublicInternalAPITokenWritePath, struct{}{}, &struct{}{}); err != nil {
			t.Fatal(err)
		}
		got := <-seen
		if want := ActionLogCallFrom(ctx); (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Fatalf("the leader read %+v, want %+v", got, want)
		}
	}
}

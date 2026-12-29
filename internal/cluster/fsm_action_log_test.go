package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

var alT0 = time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)

func alEvent(phase, action string) *ActionLogEvent {
	return &ActionLogEvent{Phase: phase, Action: action, Actor: "alice", ActorKind: "token", At: alT0}
}

func alAppend(action string) command {
	return command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindAppend, Event: alEvent(ActionLogPhaseOutcome, action)}}
}

func alConfirm(through uint64, head string) command {
	return command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindConfirm, Through: through, Head: head}}
}

func alClear(kind, reason string) command {
	return command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindClearExporting,
		Event: &ActionLogEvent{Actor: "carol", ActorKind: kind, Reason: reason, At: alT0}}}
}

// alApplier applies commands to one FSM at the next Raft index.
type alApplier struct {
	t     *testing.T
	f     *placementFSM
	index uint64
}

// newALApplier starts at the action-log gate: below it no stamp writes an
// event (#2182).
func newALApplier(t *testing.T) *alApplier {
	return &alApplier{t: t, f: atActionLogGate(newPlacementFSM())}
}

// atActionLogGate sets f's active version to actionLogFSMOpsVersion, as a
// cell's first opSetActiveVersion would, but with no log entry, so a
// test's Raft indexes stay as they were. Every FSM a stamp's event is
// wanted from needs it (recordStampedActionLocked).
func atActionLogGate(f *placementFSM) *placementFSM {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activeVersion = &ActiveVersion{FV: actionLogFSMOpsVersion, SetUnixNano: 1}
	f.publishActiveLocked()
	return f
}

func (a *alApplier) apply(cmd command) any {
	a.t.Helper()
	a.index++
	return applyDenyLogAt(a.t, a.f, a.index, cmd)
}

func (a *alApplier) page() ActionLogPage { return a.f.actionLogSince(0, 0) }

// verifyActionLogChain checks that every event's hash chains from prev
// and returns the hash through the last one. A gap marker cannot be
// checked (its events are gone): the chain goes on from its hash.
func verifyActionLogChain(t *testing.T, events []ActionLogEvent, prev string) string {
	t.Helper()
	for i, e := range events {
		if i > 0 && e.Seq != events[i-1].end()+1 {
			t.Fatalf("event %d follows %d: not dense", e.Seq, events[i-1].end())
		}
		if e.Phase != ActionLogPhaseGap {
			if want := actionLogHash(prev, e); e.Hash != want {
				t.Fatalf("event %d hash %s, want %s", e.Seq, e.Hash, want)
			}
		}
		prev = e.Hash
	}
	return prev
}

// TestActionLogAppend pins an append: the cell's first event is the
// started event, then each event gets the next Seq, the entry's Raft
// index, the encoding version, UTC time and a hash chained to the one
// before; each field is cut to its bound. An append the outbox cannot take
// writes nothing.
func TestActionLogAppend(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   *actionLogOp
	}{
		{"no body", nil},
		{"an unknown kind", &actionLogOp{Kind: "rewrite"}},
		{"an append with no event", &actionLogOp{Kind: actionLogKindAppend}},
		{"no action", &actionLogOp{Kind: actionLogKindAppend, Event: alEvent(ActionLogPhaseIntent, " ")}},
		{"a stamp's phase", &actionLogOp{Kind: actionLogKindAppend, Event: alEvent(ActionLogPhaseInApply, "x")}},
		{"a gap marker's phase", &actionLogOp{Kind: actionLogKindAppend, Event: alEvent(ActionLogPhaseGap, "x")}},
		{"no phase", &actionLogOp{Kind: actionLogKindAppend, Event: alEvent("", "x")}},
		{"a clear with no one asking", &actionLogOp{Kind: actionLogKindClearExporting}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newALApplier(t)
			if got := a.apply(command{Op: opActionLog, ActionLog: tc.op}); !errors.Is(asError(got), ErrActionLogEvent) {
				t.Fatalf("apply = %v, want ErrActionLogEvent", got)
			}
			if p := a.page(); p.Last != 0 || len(p.Events) != 0 {
				t.Fatalf("a refused append wrote %+v", p)
			}
		})
	}

	a := newALApplier(t)
	east := time.FixedZone("east", 5*3600)
	long := alEvent(ActionLogPhaseIntent, strings.Repeat("a", 100))
	long.At = alT0.In(east)
	long.Actor, long.Reason, long.Route = strings.Repeat("b", 300), strings.Repeat("c", 600), strings.Repeat("d", 300)
	for i := range 70 {
		long.Nodes = append(long.Nodes, fmt.Sprintf("w-%d", i))
	}
	for _, cmd := range []command{alAppend("cluster.node.drain"), {Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindAppend, Event: long}}, alAppend("cluster.upgrade")} {
		if got := a.apply(cmd); got != nil {
			t.Fatalf("append = %v", got)
		}
	}
	p := a.page()
	if p.Last != 4 || len(p.Events) != 4 || p.Held != 4 || p.Confirmed != 0 || p.Exporting {
		t.Fatalf("page = %+v", p)
	}
	started := p.Events[0]
	if started.Seq != 1 || started.Action != ActionLogStarted || started.Phase != ActionLogPhaseSystem || started.Actor != "system" ||
		started.RaftIndex != 1 || !started.At.Equal(alT0) {
		t.Fatalf("started = %+v", started)
	}
	for i, e := range p.Events {
		if e.Seq != uint64(i+1) || e.V != actionLogEncodingV1 || e.At.Location() != time.UTC {
			t.Fatalf("event %d = %+v", i, e)
		}
	}
	if p.Events[1].RaftIndex != 1 || p.Events[2].RaftIndex != 2 || p.Events[3].RaftIndex != 3 {
		t.Fatalf("raft indexes = %d %d %d", p.Events[1].RaftIndex, p.Events[2].RaftIndex, p.Events[3].RaftIndex)
	}
	if head := verifyActionLogChain(t, p.Events, ""); p.Head != head {
		t.Fatalf("head %s, want %s", p.Head, head)
	}
	b := p.Events[2]
	if len(b.Action) != maxActionLogWord || len(b.Actor) != maxActionLogLine || len(b.Reason) != maxActionLogReason ||
		len(b.Route) != maxActionLogLine || len(b.Nodes) != maxActionLogNodes+1 || b.Nodes[maxActionLogNodes] != "+6 more" ||
		b.Nodes[0] != "w-0" || !b.At.Equal(alT0) {
		t.Fatalf("bounded event = %+v", b)
	}
	if p.Bytes != actionLogSize(p.Events[0])+actionLogSize(p.Events[1])+actionLogSize(b)+actionLogSize(p.Events[3]) {
		t.Fatalf("bytes = %d", p.Bytes)
	}
}

// TestActionLogHashIsV1 pins what version 1 of the hash covers, byte for
// byte: an export written with it must verify forever, so a change here is
// a new version, never an edit. The wanted hashes were worked out outside
// Go (shasum -a 256 over the previous hash and the JSON below).
func TestActionLogHashIsV1(t *testing.T) {
	ev := ActionLogEvent{V: actionLogEncodingV1, Seq: 7, RaftIndex: 42, At: alT0.In(time.FixedZone("east", 5*3600)),
		Phase: ActionLogPhaseInApply, Action: ActionLogBrakeRelease, Actor: "alice", ActorKind: "token", Target: "cluster",
		Reason: "zone lost", Nodes: []string{"w-1", "w-2"}, Route: "POST /v1/cluster/brake/release", CallID: "call-1",
		Status: "200", Hash: "not covered"}
	wantJSON := `{"v":1,"seq":7,"gap_to":0,"raft_index":42,"at":"2026-12-25T09:00:00Z","phase":"in_apply",` +
		`"action":"cluster.brake.release","actor":"alice","actor_kind":"token","asserted_by":"","target":"cluster",` +
		`"reason":"zone lost","nodes":["w-1","w-2"],"route":"POST /v1/cluster/brake/release","call_id":"call-1","status":"200"}`
	if got := string(actionLogCanonical(ev)); got != wantJSON {
		t.Fatalf("canonical = %s\nwant        %s", got, wantJSON)
	}
	// Text a reader's own JSON tool must write the same: <, > and & as they
	// are, other characters as UTF-8, and only the escapes the V1 comment
	// lists, U+2028 among them; a fraction of a second keeps no trailing zero.
	text := ActionLogEvent{V: 1, Seq: 2, RaftIndex: 9, At: alT0.Add(1500 * time.Millisecond), Phase: ActionLogPhaseOutcome,
		Action: ActionLogBrakeRelease, Actor: "José Núñez", ActorKind: "oidc", Target: "cluster",
		Reason: "zone lost & <fixed> \"now\"\t理由 \u2028 done 🚀", Nodes: []string{"w-1"}, Status: "200"}
	wantText := `{"v":1,"seq":2,"gap_to":0,"raft_index":9,"at":"2026-12-25T09:00:01.5Z","phase":"outcome",` +
		`"action":"cluster.brake.release","actor":"José Núñez","actor_kind":"oidc","asserted_by":"","target":"cluster",` +
		`"reason":"zone lost & <fixed> \"now\"\t理由 \u2028 done 🚀","nodes":["w-1"],"route":"","call_id":"","status":"200"}`
	if got := string(actionLogCanonical(text)); got != wantText {
		t.Fatalf("canonical = %s\nwant        %s", got, wantText)
	}
	for _, tc := range []struct {
		prev string
		ev   ActionLogEvent
		want string
	}{
		{"abc", ev, "5a8b57fd60cda50d4f496552bed46c368c5bce4c522cabc5f53775a39ab8da45"},
		{"", ActionLogEvent{V: 1, Seq: 1}, "67170e866df79e55f8bf515587e67eb2a44ddd79f2d75d6cb78fe1d540bde4d9"},
		{"prev-hash", text, "fbbf4ff512e4da9790edc22a44824de09c48271e43f77823ac51d36b20ddf7e1"},
	} {
		if got := actionLogHash(tc.prev, tc.ev); got != tc.want {
			t.Fatalf("hash after %q = %s, want %s", tc.prev, got, tc.want)
		}
	}
}

// TestActionLogStampWritesInTheSameApply: a stamped command writes its
// event in its own apply, only once the apply took it and changed
// something; an unstamped command, and the stamp on opActionLog itself,
// write nothing.
func TestActionLogStampWritesInTheSameApply(t *testing.T) {
	a := newALApplier(t)
	stamp := func(cmd command, action string) command {
		cmd.ActionLogStamp = &ActionLogEvent{Action: action, Actor: "Ravi at Aerol", ActorKind: "fleet_ticket", At: alT0}
		return cmd
	}
	for _, step := range []struct {
		name     string
		cmd      command
		wantLast uint64
		action   string
	}{
		{"unstamped", setBrakeCmd(true, BrakeReasonShare, alT0), 0, ""},
		{"a release that fails", stamp(releaseBrakeCmd("ravi", "", alT0), "fails"), 0, ""},
		{"a release that frees", stamp(releaseBrakeCmd("ravi", "zone lost", alT0), "frees"), 2, "frees"},
		{"its retry changes nothing", stamp(releaseBrakeCmd("ravi", "zone lost", alT0), "retry"), 2, ""},
		{"an op that answers nil", stamp(setBrakeCmd(false, "", alT0.Add(time.Minute)), "free"), 3, "free"},
		{"a stamp on opActionLog", stamp(alAppend("own"), "stamped"), 4, "own"},
	} {
		a.apply(step.cmd)
		p := a.page()
		if p.Last != step.wantLast {
			t.Fatalf("%s: last = %d, want %d (%+v)", step.name, p.Last, step.wantLast, p.Events)
		}
		if step.action == "" {
			continue
		}
		e := p.Events[len(p.Events)-1]
		wantPhase := ActionLogPhaseInApply
		if step.action == "own" {
			wantPhase = ActionLogPhaseOutcome
		}
		if e.Action != step.action || e.Phase != wantPhase || e.RaftIndex != a.index {
			t.Fatalf("%s: event = %+v", step.name, e)
		}
	}
}

// fillActionLog appends n outcome events.
func fillActionLog(t *testing.T, a *alApplier, n int) {
	t.Helper()
	for range n {
		if got := a.apply(alAppend("cluster.node.cordon")); got != nil {
			t.Fatalf("append = %v", got)
		}
	}
}

// TestActionLogCapsRollOffBeforeAnExport: with no export yet, the
// oldest events roll off at either cap, with no gap marker and no warning.
func TestActionLogCapsRollOffBeforeAnExport(t *testing.T) {
	a := newALApplier(t)
	fillActionLog(t, a, actionLogMaxEvents+9) // + the started event
	p := a.page()
	if p.Last != actionLogMaxEvents+10 || p.Held != actionLogMaxEvents || p.Events[0].Seq != 11 || p.GapEvents != 0 ||
		p.Events[0].Phase == ActionLogPhaseGap || actionLogWarningGauge.Value() != 0 || actionLogEventsGauge.Value() != actionLogMaxEvents {
		t.Fatalf("page: last %d held %d first %d gap %d warning %d", p.Last, p.Held, p.Events[0].Seq, p.GapEvents, actionLogWarningGauge.Value())
	}
	// The page holds the first actionLogPageMax; the chain is checked whole.
	all := a.f.actionLog.Events
	if head := verifyActionLogChain(t, all[1:], all[0].Hash); head != p.Head {
		t.Fatalf("head %s, want %s", p.Head, head)
	}

	// The newest event always stays, even alone.
	one := newALApplier(t)
	one.apply(alAppend("x")) // the started event, then x
	if !one.f.dropOldestActionLogLocked() || one.f.dropOldestActionLogLocked() || one.page().Events[0].Action != "x" {
		t.Fatalf("drops left %+v", one.page().Events)
	}
	// Over the byte cap with only the newest left: the append keeps it.
	one.f.actionLogBytes = actionLogMaxBytes + 1
	one.apply(alAppend("y"))
	if p := one.page(); len(p.Events) != 1 || p.Events[0].Action != "y" || p.Last != 3 {
		t.Fatalf("a lone event over the cap: %+v", p.Events)
	}

	big := newALApplier(t)
	ev := alEvent(ActionLogPhaseOutcome, "cluster.node.evacuate")
	ev.Reason = strings.Repeat("r", maxActionLogReason)
	for i := range maxActionLogNodes {
		ev.Nodes = append(ev.Nodes, fmt.Sprintf("%0*d", maxActionLogLine, i))
	}
	for range 300 {
		big.apply(command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindAppend, Event: ev}})
	}
	p = big.page()
	if p.Bytes > actionLogMaxBytes || p.Held >= 300 || p.Bytes+actionLogSize(p.Events[0]) <= actionLogMaxBytes {
		t.Fatalf("byte cap: %d bytes in %d events", p.Bytes, p.Held)
	}
}

// TestActionLogGapMarkerOnceExporting: once a gateway confirmed, events
// that go at the cap become one gap marker that stands for them all and
// carries the chain on; a second overflow widens the same marker; the
// early warning is on from half the cap; and a clear writes its event
// while Exporting is still set, so the event it pushes out is in the
// marker too.
func TestActionLogGapMarkerOnceExporting(t *testing.T) {
	a := newALApplier(t)
	fillActionLog(t, a, 3)
	p := a.page()
	if got := a.apply(alConfirm(2, p.Events[1].Hash)); got != (actionLogConfirmResult{Trimmed: 2}) {
		t.Fatalf("confirm = %v", got)
	}
	fillActionLog(t, a, actionLogMaxEvents/2-3)
	if p := a.page(); p.Held != actionLogMaxEvents/2-1 || actionLogWarningGauge.Value() != 0 {
		t.Fatalf("below half: held %d warning %d", p.Held, actionLogWarningGauge.Value())
	}
	fillActionLog(t, a, 1)
	if actionLogWarningGauge.Value() != 1 || actionLogExportingGauge.Value() != 1 {
		t.Fatal("no early warning at half the cap")
	}
	fillActionLog(t, a, actionLogMaxEvents/2)
	before := a.page() // full: events 3..10002
	if before.Held != actionLogMaxEvents || before.Events[0].Seq != 3 {
		t.Fatalf("before the overflow: held %d first %d", before.Held, before.Events[0].Seq)
	}
	fillActionLog(t, a, 4)
	p = a.page()
	m := p.Events[0]
	if p.Held != actionLogMaxEvents || m.Phase != ActionLogPhaseGap || m.Action != ActionLogGap || m.Seq != 3 || m.GapTo != 7 ||
		m.Hash != before.Events[4].Hash || p.GapEvents != 5 || p.Events[1].Seq != 8 || actionLogGapGauge.Value() != 5 {
		t.Fatalf("marker %+v, held %d, gap %d, next %d", m, p.Held, p.GapEvents, p.Events[1].Seq)
	}
	if head := verifyActionLogChain(t, a.f.actionLog.Events, ""); head != p.Head {
		t.Fatalf("head %s, want %s", p.Head, head)
	}
	if n := slices.IndexFunc(a.f.actionLog.Events[1:], func(e ActionLogEvent) bool { return e.Phase == ActionLogPhaseGap }); n >= 0 {
		t.Fatalf("a second marker at %d", n+1)
	}

	// A confirm inside the marker names no event; one through its end
	// drops it.
	if got := a.apply(alConfirm(5, m.Hash)); !errors.Is(asError(got), ErrActionLogConfirm) {
		t.Fatalf("confirm inside the marker = %v", got)
	}
	// The clear is the customer's; its event pushes one more out, into
	// the marker, before Exporting goes.
	if got := a.apply(alClear(ActionLogActorGateway, "we moved the export")); got != (actionLogClearResult{Changed: true}) {
		t.Fatalf("clear = %v", got)
	}
	p = a.page()
	if m := p.Events[0]; m.GapTo != 8 || p.GapEvents != 6 || p.Exporting || actionLogWarningGauge.Value() != 0 {
		t.Fatalf("after the clear: marker %+v gap %d exporting %v", m, p.GapEvents, p.Exporting)
	}
	if e := a.f.actionLog.Events[len(a.f.actionLog.Events)-1]; e.Action != ActionLogExportingCleared || e.Actor != "carol" || e.ActorKind != ActionLogActorGateway ||
		e.Reason != "we moved the export" || e.Phase != ActionLogPhaseInApply {
		t.Fatalf("clear event = %+v", e)
	}
	// With Exporting off the marker itself rolls off.
	fillActionLog(t, a, 1)
	if p := a.page(); p.Events[0].Phase == ActionLogPhaseGap || p.Events[0].Seq != 9 {
		t.Fatalf("after one more: first %+v", p.Events[0])
	}
}

// TestActionLogConfirm pins a confirm: at or below the last one it is a
// retry and changes nothing; past the last event, or at a Seq that ends no
// event, it is refused; with a hash the outbox does not have it drops
// nothing and counts a fork; with the right one it drops every event
// through it and sets Exporting.
func TestActionLogConfirm(t *testing.T) {
	for _, tc := range []struct {
		name      string
		through   uint64
		head      func(p ActionLogPage) string
		want      any
		wantErr   error
		wantHeld  int
		forks     uint64
		exporting bool
	}{
		{"the right hash", 3, func(p ActionLogPage) string { return p.Events[2].Hash }, actionLogConfirmResult{Trimmed: 3}, nil, 2, 0, true},
		{"the head", 5, func(p ActionLogPage) string { return p.Head }, actionLogConfirmResult{Trimmed: 5}, nil, 0, 0, true},
		{"another hash", 3, func(p ActionLogPage) string { return p.Events[1].Hash }, actionLogConfirmResult{Fork: true}, nil, 5, 1, false},
		{"past the last", 6, func(p ActionLogPage) string { return p.Head }, nil, ErrActionLogConfirm, 5, 0, false},
		{"nothing", 0, func(p ActionLogPage) string { return "" }, actionLogConfirmResult{}, nil, 5, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newALApplier(t)
			fillActionLog(t, a, 4)
			got := a.apply(alConfirm(tc.through, tc.head(a.page())))
			if tc.wantErr != nil {
				if !errors.Is(asError(got), tc.wantErr) {
					t.Fatalf("confirm = %v, want %v", got, tc.wantErr)
				}
			} else if got != tc.want {
				t.Fatalf("confirm = %v, want %v", got, tc.want)
			}
			p := a.page()
			if p.Held != tc.wantHeld || p.Forks != tc.forks || p.Exporting != tc.exporting || actionLogForkGauge.Value() != int64(tc.forks) {
				t.Fatalf("after: held %d forks %d exporting %v", p.Held, p.Forks, p.Exporting)
			}
			if tc.exporting {
				if p.Confirmed != tc.through {
					t.Fatalf("confirmed %d", p.Confirmed)
				}
				// The same confirm again, as a replay or a second
				// gateway sends it, changes nothing.
				if got := a.apply(alConfirm(tc.through, "anything")); got != (actionLogConfirmResult{}) {
					t.Fatalf("a repeat = %v", got)
				}
			}
		})
	}
}

// TestActionLogOnlyTheGatewayClears: only the customer's gateway clears
// Exporting, with a name and a reason. Every other actor kind is refused,
// the customer's scoped tokens and sign-ins too, so a later route cannot
// widen who may turn gap markers off. A clear with Exporting off changes
// nothing and writes nothing.
func TestActionLogOnlyTheGatewayClears(t *testing.T) {
	for _, tc := range []struct {
		name, kind, reason string
		actor              string
		want               error
	}{
		{"a fleet ticket", "fleet_ticket", "why", "ravi", ErrActionLogClearRefused},
		{"the operator token", "operator", "why", "operator", ErrActionLogClearRefused},
		{"a cell node", "node", "why", "node:srv-1", ErrActionLogClearRefused},
		{"a loop", "system", "why", "system:x", ErrActionLogClearRefused},
		{"the managed control plane", "controlplane", "why", "cp", ErrActionLogClearRefused},
		{"a user of the cell's Kubernetes", "kubernetes", "why", "kubernetes:x", ErrActionLogClearRefused},
		// Aerol's operator token can mint a scoped token on a cell it runs,
		// and the clear needs no sign-in through the cell.
		{"a scoped token", "token", "why", "carol", ErrActionLogClearRefused},
		{"a sign-in", "oidc", "why", "carol", ErrActionLogClearRefused},
		{"a sandbox key", "sandbox_key", "why", "carol", ErrActionLogClearRefused},
		{"a sandbox token", "sandbox_token", "why", "carol", ErrActionLogClearRefused},
		{"a kind close to the gateway's", " gateway", "why", "carol", ErrActionLogClearRefused},
		{"the gateway kind in capitals", "Gateway", "why", "carol", ErrActionLogClearRefused},
		{"no kind", "", "why", "carol", ErrActionLogEvent},
		{"no actor", ActionLogActorGateway, "why", " ", ErrActionLogEvent},
		{"no reason", ActionLogActorGateway, " ", "carol", ErrActionLogEvent},
		{"the customer's gateway", ActionLogActorGateway, "export moved", "gw-eu-1", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newALApplier(t)
			fillActionLog(t, a, 1)
			a.apply(alConfirm(2, a.page().Head))
			cmd := alClear(tc.kind, tc.reason)
			cmd.ActionLog.Event.Actor = tc.actor
			got := a.apply(cmd)
			p := a.page()
			if tc.want != nil {
				if !errors.Is(asError(got), tc.want) || !p.Exporting || p.Last != 2 {
					t.Fatalf("clear = %v, exporting %v, last %d", got, p.Exporting, p.Last)
				}
				return
			}
			if got != (actionLogClearResult{Changed: true}) || p.Exporting || p.Last != 3 {
				t.Fatalf("clear = %v, exporting %v, last %d", got, p.Exporting, p.Last)
			}
			if got := a.apply(cmd); got != (actionLogClearResult{}) || a.page().Last != 3 {
				t.Fatalf("a clear with Exporting off = %v", got)
			}
		})
	}
}

// TestActionLogSince pins the read: events that end after since, oldest
// first, at most limit (the page bound when limit is out of range), and
// copies the caller may change.
func TestActionLogSince(t *testing.T) {
	a := newALApplier(t)
	cmd := alAppend("cluster.node.drain")
	cmd.ActionLog.Event.Nodes = []string{"w-1"}
	a.apply(cmd)
	fillActionLog(t, a, actionLogPageMax+5)
	for _, tc := range []struct {
		since          uint64
		limit          int
		n              int
		wantFirstEvent uint64
	}{
		{0, 3, 3, 1},
		{2, 0, actionLogPageMax, 3},
		{2, actionLogPageMax + 1, actionLogPageMax, 3},
		{actionLogPageMax + 6, 10, 1, actionLogPageMax + 7},
		{actionLogPageMax + 7, 10, 0, 0},
	} {
		p := a.f.actionLogSince(tc.since, tc.limit)
		if len(p.Events) != tc.n || (tc.n > 0 && p.Events[0].Seq != tc.wantFirstEvent) || p.Last != actionLogPageMax+7 {
			t.Fatalf("since %d limit %d: %d events from %v, last %d", tc.since, tc.limit, len(p.Events), p.Events[:min(1, len(p.Events))], p.Last)
		}
	}
	p := a.f.actionLogSince(1, 1)
	p.Events[0].Nodes[0] = "w-x"
	if a.f.actionLogSince(1, 1).Events[0].Nodes[0] != "w-1" {
		t.Fatal("actionLogSince hands out the FSM's own nodes")
	}
}

// alLogs encodes cmds as Raft entries from index first.
func alLogs(t *testing.T, first uint64, cmds ...command) []*raft.Log {
	t.Helper()
	logs := make([]*raft.Log, 0, len(cmds))
	for i, cmd := range cmds {
		data, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		logs = append(logs, &raft.Log{Index: first + uint64(i), Data: data})
	}
	return logs
}

// alHistory is one cell's history: brake ops with stamps, an append, a
// fork, a confirm that matches, an overflow into a gap marker, a retry
// that writes nothing and a refused clear.
func alHistory(t *testing.T) []*raft.Log {
	t.Helper()
	logs := alLogs(t, 100,
		setBrakeCmd(true, BrakeReasonShare, alT0),
		releaseBrakeCmd("alice", "the cell's AZ is gone", alT0.Add(time.Minute)),
		alAppend("cluster.upgrade"),
		alConfirm(2, "not the hash"),
	)
	// A gateway confirms with the hash it read from the outbox.
	read := atActionLogGate(newPlacementFSM())
	for _, l := range logs {
		read.Apply(l)
	}
	cmds := []command{alConfirm(2, read.actionLogSince(0, 0).Events[1].Hash)}
	for range actionLogMaxEvents {
		cmds = append(cmds, alAppend("cluster.node.cordon"))
	}
	cmds = append(cmds, releaseBrakeCmd("bob", "retry", alT0.Add(2*time.Minute)), alClear("fleet_ticket", "no"))
	return append(logs, alLogs(t, 104, cmds...)...)
}

// TestActionLogReplayAndSnapshot: a server that replays the log, one
// restored from a snapshot partway and one restored from the last
// snapshot hold the same outbox, event for event, hash for hash and byte
// for byte. A cluster that never wrote an event writes no outbox in its
// snapshot, and a restore of one clears the outbox a server held.
func TestActionLogReplayAndSnapshot(t *testing.T) {
	logs := alHistory(t)
	a := atActionLogGate(newPlacementFSM())
	for _, l := range logs {
		a.Apply(l)
	}
	want := a.actionLogSince(0, actionLogPageMax)
	if want.Forks != 1 || want.Confirmed != 2 || !want.Exporting || want.GapEvents == 0 || want.Events[0].Phase != ActionLogPhaseGap {
		t.Fatalf("history: %+v", want)
	}

	replayed := atActionLogGate(newPlacementFSM())
	for _, l := range logs {
		replayed.Apply(l)
	}
	mid := atActionLogGate(newPlacementFSM())
	for _, l := range logs[:len(logs)/2] {
		mid.Apply(l)
	}
	resumed := newPlacementFSM()
	if err := resumed.Restore(io.NopCloser(persistFSM(t, mid))); err != nil {
		t.Fatal(err)
	}
	for _, l := range logs[len(logs)/2:] {
		resumed.Apply(l)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, a))); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*placementFSM{"replayed": replayed, "resumed": resumed, "restored": restored} {
		if got := f.actionLogSince(0, actionLogPageMax); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: last %d head %s bytes %d, want last %d head %s bytes %d", name, got.Last, got.Head, got.Bytes, want.Last, want.Head, want.Bytes)
		}
		if !reflect.DeepEqual(f.actionLog, a.actionLog) || f.actionLogBytes != a.actionLogBytes {
			t.Fatalf("%s: the outbox differs", name)
		}
	}

	fresh := atActionLogGate(newPlacementFSM())
	snap, err := fresh.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if o := snap.(*fsmSnapshot).actionLog; o != nil {
		t.Fatalf("a cell that wrote no event snapshots %+v", o)
	}
	snap.Release()
	if err := restored.Restore(io.NopCloser(persistFSM(t, fresh))); err != nil {
		t.Fatal(err)
	}
	if p := restored.actionLogSince(0, 0); p.Last != 0 || p.Held != 0 || p.Bytes != 0 {
		t.Fatalf("after a restore of an empty snapshot: %+v", p)
	}
}

// TestActionLogLeaderAdmission runs the leader's rules on a real Raft
// server of a remote cell: an append and a stamp get the leader's time;
// before every server applies opActionLog the leader refuses the append
// and drops the stamp, and the command itself still goes through; a
// worker can neither append nor stamp; a server peer's stamp is taken.
func TestActionLogLeaderAdmission(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c, ctx := b.c, context.Background()
	// Every proposal below carries a time from long ago: the event must
	// hold the leader's time, not the proposer's.
	longAgo := time.Unix(1, 0).UTC()
	recent := func(e ActionLogEvent) bool {
		d := time.Since(e.At)
		return d > -time.Minute && d < time.Minute && e.At.Location() == time.UTC
	}
	stamped := func(id string) command {
		return command{Op: opPlace, SandboxID: id, OwnerNodeID: c.nodeID, IncarnationID: "inc-" + id,
			ActionLogStamp: &ActionLogEvent{Action: "sandbox.admin." + id, Actor: "alice", ActorKind: "token", At: longAgo}}
	}

	upgrade := alEvent(ActionLogPhaseIntent, "cluster.upgrade")
	upgrade.At = longAgo
	if err := c.AppendActionLog(ctx, *upgrade); err != nil {
		t.Fatal(err)
	}
	if err := c.applyCommand(ctx, stamped("sb-a")); err != nil {
		t.Fatal(err)
	}
	nameless := stamped("sb-n")
	nameless.ActionLogStamp.Actor = " "
	if err := c.applyCommand(ctx, nameless); !errors.Is(err, ErrActionLogEvent) {
		t.Fatalf("a stamp with no actor = %v", err)
	}
	if _, ok := c.fsm.get("sb-n"); ok {
		t.Fatal("a command with a bad stamp was applied")
	}
	p := c.ActionLogSince(0, 0)
	if p.Last != 3 || p.Events[1].Action != "cluster.upgrade" || !recent(p.Events[1]) ||
		p.Events[2].Action != "sandbox.admin.sb-a" || p.Events[2].Phase != ActionLogPhaseInApply || !recent(p.Events[2]) {
		t.Fatalf("leader's own: %+v", p.Events)
	}

	// Before every server applies opActionLog.
	c.fsm.activeFV.Store(actionLogFSMOpsVersion - 1)
	if s := c.actionLogStamp(ActionLogEvent{Action: "x", Actor: "alice"}, time.Now()); s != nil {
		t.Fatalf("a stamp before the gate: %+v", s)
	}
	if err := c.AppendActionLog(ctx, *alEvent(ActionLogPhaseIntent, "x")); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("append before the gate = %v", err)
	}
	early, _ := encodeCommand(alAppend("x"))
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), early); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a server's forwarded append before the gate = %v", err)
	}
	if err := c.applyCommand(ctx, stamped("sb-b")); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.fsm.get("sb-b"); !ok || c.ActionLogSince(0, 0).Last != 3 {
		t.Fatal("before the gate the stamped command must go through with no event")
	}
	c.fsm.activeFV.Store(actionLogFSMOpsVersion)

	// A worker proposes through the raw apply route.
	self, _ := c.gossip.lookupMember(c.nodeID)
	seedGossipView(t, c, []Member{self, workerMember("wkr-9", "")})
	appendRaw, _ := encodeCommand(alAppend("forged"))
	if err := c.ApplyEncoded(workerApplyCtx("wkr-9"), appendRaw); !errors.Is(err, ErrPeerProposalRefused) {
		t.Fatalf("a worker's append = %v", err)
	}
	inc, err := MintIncarnationID()
	if err != nil {
		t.Fatal(err)
	}
	own := command{Op: opPlace, SandboxID: "sb-w", OwnerNodeID: "wkr-9", IncarnationID: inc, OwnerRef: "team:payments",
		Spec:           &models.CreateSandboxRequest{Image: "alpine"},
		ActionLogStamp: &ActionLogEvent{Action: "forged", Actor: "Aerol", ActorKind: "token", At: alT0}}
	ownRaw, _ := encodeCommand(own)
	if err := c.ApplyEncoded(workerApplyCtx("wkr-9"), ownRaw); err != nil {
		t.Fatalf("a worker's own placement: %v", err)
	}
	if _, ok := c.fsm.get("sb-w"); !ok || c.ActionLogSince(0, 0).Last != 3 {
		t.Fatal("a worker's stamp wrote an event")
	}

	// A server forwards a stamped command.
	fwd, _ := encodeCommand(stamped("sb-s"))
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), fwd); err != nil {
		t.Fatal(err)
	}
	p = c.ActionLogSince(0, 0)
	if e := p.Events[len(p.Events)-1]; p.Last != 4 || e.Action != "sandbox.admin.sb-s" || !recent(e) {
		t.Fatalf("a server's forward: %+v", p.Events)
	}
	verifyActionLogChain(t, p.Events, "")
}

// TestActionLogOffOnAFlatCluster: a cluster that serves no link writes
// no action log: an append is refused and a stamp dropped.
func TestActionLogOffOnAFlatCluster(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "al-flat", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	if err := c.AppendActionLog(ctx, *alEvent(ActionLogPhaseIntent, "x")); !errors.Is(err, ErrActionLogOff) {
		t.Fatalf("append = %v", err)
	}
	cmd := command{Op: opPlace, SandboxID: "sb-flat", OwnerNodeID: c.nodeID, IncarnationID: "inc-flat",
		ActionLogStamp: &ActionLogEvent{Action: "x", Actor: "alice", ActorKind: "token"}}
	if err := c.applyCommand(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	if p := c.ActionLogSince(0, 0); p.Last != 0 {
		t.Fatalf("a flat cluster wrote %+v", p)
	}
}

// TestActionLogSurvivesLeaderChanges: on three real Raft servers, events
// written under one leader, then under the next after a transfer, then
// while a server is down, then after the leader itself is stopped, are on
// every server, in one order, with one unbroken chain; a server that
// comes back replays them to the same outbox.
func TestActionLogSurvivesLeaderChanges(t *testing.T) {
	fc := newFaultCluster(t, "al", 3)
	writeActiveVersionForTest(t, fc.leader().cluster()) // no event below the gate (#2182)
	var want []string
	write := func(phase string) {
		t.Helper()
		l := fc.leader().cluster()
		action := fmt.Sprintf("step.%d", len(want))
		cmd := alAppend(action)
		if phase == ActionLogPhaseInApply {
			// A stamped command, as admitActionLog passes it on a remote
			// cell (this harness serves no link, so it is applied raw).
			cmd = command{Op: opPlace, SandboxID: "sb-" + action, OwnerNodeID: l.nodeID, IncarnationID: "inc-" + action,
				ActionLogStamp: &ActionLogEvent{Action: action, Actor: "alice", ActorKind: "token", At: alT0}}
		}
		applyRaftCommand(t, l, cmd)
		want = append(want, action)
	}

	write(ActionLogPhaseOutcome)
	write(ActionLogPhaseInApply)
	fc.transferLeadership(nil)
	write(ActionLogPhaseInApply)
	write(ActionLogPhaseOutcome)
	var follower *faultServer
	leader := fc.leader()
	for _, s := range fc.up() {
		if s != leader {
			follower = s
			break
		}
	}
	fc.stopServer(follower)
	write(ActionLogPhaseInApply)
	fc.startAgain(follower)
	fc.stopServer(leader)
	write(ActionLogPhaseOutcome)
	fc.startAgain(leader)
	write(ActionLogPhaseInApply)
	fc.settle()
	fc.requireIdenticalServers("after leader changes")

	for _, s := range fc.up() {
		p := s.cluster().ActionLogSince(0, 0)
		var got []string
		for _, e := range p.Events[1:] {
			got = append(got, e.Action)
		}
		if p.Events[0].Action != ActionLogStarted || !slices.Equal(got, want) {
			t.Fatalf("%s: events %v, want %v", s.id, got, want)
		}
		if head := verifyActionLogChain(t, p.Events, ""); head != p.Head {
			t.Fatalf("%s: head %s, want %s", s.id, p.Head, head)
		}
	}
}

// TestActionLogChainVerifiesAfterJSON: a reader checks the chain from the
// events it is served, after a JSON round trip, as the customer's export
// will. A field over its bound is cut on a character boundary, and broken
// bytes become U+FFFD, so every event still verifies, whatever the
// characters and wherever the bound falls. (The #2098 review's probe,
// widened to every kind of bound and to broken bytes.)
func TestActionLogChainVerifiesAfterJSON(t *testing.T) {
	fields := []struct {
		name  string
		bound int
		set   func(*ActionLogEvent, string)
		get   func(ActionLogEvent) string
	}{
		{"reason", maxActionLogReason, func(e *ActionLogEvent, s string) { e.Reason = s }, func(e ActionLogEvent) string { return e.Reason }},
		{"actor", maxActionLogLine, func(e *ActionLogEvent, s string) { e.Actor = s }, func(e ActionLogEvent) string { return e.Actor }},
		{"action", maxActionLogWord, func(e *ActionLogEvent, s string) { e.Action = s }, func(e ActionLogEvent) string { return e.Action }},
		{"node", maxActionLogLine, func(e *ActionLogEvent, s string) { e.Nodes = []string{s} }, func(e ActionLogEvent) string { return e.Nodes[0] }},
	}
	// One to four bytes a character, and a broken byte next to <, & and >.
	chars := []string{"a", "é", "理", "🚀", "\xff<&>"}
	a := newALApplier(t)
	n := 0
	for _, f := range fields {
		for _, ch := range chars {
			// Four paddings, so the bound falls inside a character for
			// every width.
			for pad := range 4 {
				ev := alEvent(ActionLogPhaseOutcome, "cluster.brake.release")
				f.set(ev, strings.Repeat("x", pad)+strings.Repeat(ch, 2*f.bound/len(ch)+1))
				if res := a.apply(command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindAppend, Event: ev}}); res != nil {
					t.Fatalf("%s %q: append = %v", f.name, ch, res)
				}
				n++
				p := a.page()
				v := f.get(p.Events[len(p.Events)-1])
				if len(v) > f.bound || len(v) < f.bound-3 || !utf8.ValidString(v) {
					t.Fatalf("%s %q pad %d: kept %d bytes (valid %v), bound %d", f.name, ch, pad, len(v), utf8.ValidString(v), f.bound)
				}
			}
		}
	}
	b, err := json.Marshal(a.page())
	if err != nil {
		t.Fatal(err)
	}
	var served ActionLogPage
	if err := json.Unmarshal(b, &served); err != nil {
		t.Fatal(err)
	}
	if len(served.Events) != n+1 {
		t.Fatalf("served %d events, want %d", len(served.Events), n+1)
	}
	prev := ""
	for _, e := range served.Events {
		if h := actionLogHash(prev, e); h != e.Hash {
			t.Fatalf("event %d does not verify from what a reader is served: %+v", e.Seq, e)
		}
		prev = e.Hash
	}
}

// TestActionLogBoundIsStable: the leader bounds an event before it
// proposes and the apply bounds it again, so a second bound must change
// nothing, the "+N more" count included.
func TestActionLogBoundIsStable(t *testing.T) {
	for _, nodes := range []int{0, maxActionLogNodes, maxActionLogNodes + 1, maxActionLogNodes + 2, 200} {
		e := *alEvent(ActionLogPhaseIntent, strings.Repeat("理", 40))
		e.Reason = "x" + strings.Repeat("🚀", 200) + "\xff"
		for i := range nodes {
			e.Nodes = append(e.Nodes, fmt.Sprintf("w-%d", i))
		}
		once := boundActionLogEvent(e)
		if twice := boundActionLogEvent(once); !reflect.DeepEqual(once, twice) {
			t.Fatalf("%d nodes: a second bound changed the event:\n%+v\n%+v", nodes, once, twice)
		}
		if len(once.Nodes) != min(nodes, maxActionLogNodes+1) {
			t.Fatalf("%d nodes: kept %d", nodes, len(once.Nodes))
		}
		if more := fmt.Sprintf("+%d more", nodes-maxActionLogNodes); nodes > maxActionLogNodes+1 && once.Nodes[maxActionLogNodes] != more {
			t.Fatalf("%d nodes: last %q, want %q", nodes, once.Nodes[maxActionLogNodes], more)
		}
	}
	// Broken bytes become U+FFFD, inside the bound too.
	broken := *alEvent(ActionLogPhaseIntent, "a\xffb")
	broken.Nodes = []string{"w-\xc3"}
	if got := boundActionLogEvent(broken); got.Action != "a\uFFFDb" || got.Nodes[0] != "w-\uFFFD" {
		t.Fatalf("broken bytes kept: %q %q", got.Action, got.Nodes)
	}
}

// TestActionLogLeaderBoundsTheEntry: the leader bounds an event before it
// proposes, on every way in, so the Raft entry every server stores is no
// bigger than what the apply keeps: an append, a stamped command, and the
// brake's release, which reaches Raft through applyLeaderOnlyOp.
func TestActionLogLeaderBoundsTheEntry(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c, ctx := b.c, context.Background()
	long := "x" + strings.Repeat("理", 340) // 1,021 bytes: the brake takes it, the log keeps 512
	entry := func(op opCode) command {
		t.Helper()
		var l raft.Log
		for i := c.raft.raft.LastIndex(); i > 0; i-- {
			if err := c.raft.logStore.GetLog(i, &l); err != nil || l.Type != raft.LogCommand {
				continue
			}
			if cmd, err := decodeCommand(l.Data); err == nil && cmd.Op == op {
				return cmd
			}
		}
		t.Fatalf("no entry with op %d", op)
		return command{}
	}
	stored := func() ActionLogEvent {
		p := c.ActionLogSince(0, 0)
		verifyActionLogChain(t, p.Events, "")
		return p.Events[len(p.Events)-1]
	}
	bounded := func(what string, e *ActionLogEvent) {
		t.Helper()
		if e == nil || len(e.Reason) > maxActionLogReason || len(e.Reason) < maxActionLogReason-3 || !utf8.ValidString(e.Reason) {
			t.Fatalf("%s: the entry carries %+v", what, e)
		}
		if got := stored(); got.Reason != e.Reason {
			t.Fatalf("%s: stored reason %d bytes, the entry's %d", what, len(got.Reason), len(e.Reason))
		}
	}

	ev := alEvent(ActionLogPhaseIntent, "cluster.upgrade")
	ev.Reason = long
	if err := c.AppendActionLog(ctx, *ev); err != nil {
		t.Fatal(err)
	}
	bounded("an append", entry(opActionLog).ActionLog.Event)

	place := command{Op: opPlace, SandboxID: "sb-long", OwnerNodeID: c.nodeID, IncarnationID: "inc-long",
		ActionLogStamp: &ActionLogEvent{Action: "sandbox.admin", Actor: "alice", ActorKind: "token", Reason: long}}
	if err := c.applyCommand(ctx, place); err != nil {
		t.Fatal(err)
	}
	bounded("a stamped command", entry(opPlace).ActionLogStamp)

	// Two owners no gateway ever named: the brake holds.
	b.place("sb-1", "w-1")
	b.place("sb-2", "w-2")
	b.ticks()
	if !c.fsm.brakeRecord().Held {
		t.Fatal("the brake does not hold")
	}
	if _, err := c.ReleaseBrake(ctx, brakeAdmin("alice"), long, nil); err != nil {
		t.Fatal(err)
	}
	bounded("the brake's release", entry(opReleaseBrake).ActionLogStamp)
}

// TestActionLogStampNeedsTheGate (#2182): a leader on a build from before
// the stamp (v0.7.14 and older, version 29) has no admitActionLog, so it commits a
// worker's forward as it came, stamp included. Below the gate the FSM
// applies the op and writes no event, as a server on that build does; at
// the gate it writes the stamp's event. A server that restored an old
// server's snapshot and replays the rest of the log holds the same outbox,
// Seq for Seq and hash for hash, as one that applied every entry.
func TestActionLogStampNeedsTheGate(t *testing.T) {
	gate := actionLogFSMOpsVersion
	stamped := func(id string) command {
		return command{Op: opPlace, SandboxID: id, OwnerNodeID: "w-1", IncarnationID: "inc-" + id,
			ActionLogStamp: &ActionLogEvent{Action: "sandbox.delete", Actor: "aerol", ActorKind: "token", At: alT0}}
	}
	for _, tc := range []struct {
		name   string
		active int // 0: never written
		events uint64
	}{
		{"a v0.7.14 leader (version 29)", 29, 0},
		{"no active version", 0, 0},
		{"one below the gate", gate - 1, 0},
		{"at the gate", gate, 2}, // the started event, then the stamp's
		{"past the gate", fsmOpsVersion, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			if tc.active > 0 {
				if res := applyDenyLogAt(t, f, 1, activeCmd(tc.active, 0, "v", 1)); asApplyErr(res) != nil {
					t.Fatalf("active version: %v", res)
				}
			}
			if res := applyDenyLogAt(t, f, 2, stamped("sb-a")); asApplyErr(res) != nil {
				t.Fatalf("place: %v", res)
			}
			if _, ok := f.get("sb-a"); !ok {
				t.Fatal("the op did not apply")
			}
			p := f.actionLogSince(0, 0)
			if p.Last != tc.events {
				t.Fatalf("outbox last %d, want %d: %+v", p.Last, tc.events, p.Events)
			}
			if tc.events > 0 && (p.Events[0].Action != ActionLogStarted || p.Events[1].Action != "sandbox.delete" ||
				p.Events[1].Phase != ActionLogPhaseInApply || p.Events[1].RaftIndex != 2) {
				t.Fatalf("events %+v", p.Events)
			}
		})
	}

	// One cell's log across its upgrade: a worker's stamped forward under
	// the v0.7.14 leader, then the first write of the active version past
	// the gate, then a stamped write the new leader admitted.
	logs := alLogs(t, 1, activeCmd(29, 0, "v0.7.14", 1), stamped("sb-old"), activeCmd(fsmOpsVersion, 29, "v0.8.0", 2), stamped("sb-new"))
	full := newPlacementFSM()
	for _, l := range logs {
		full.Apply(l)
	}
	// An old server applied the first two entries and knew no stamp: the
	// same entries with the field gone. A new server restores its
	// snapshot and replays the rest.
	old := newPlacementFSM()
	for _, l := range logs[:2] {
		var cmd command
		if err := json.Unmarshal(l.Data, &cmd); err != nil {
			t.Fatal(err)
		}
		cmd.ActionLogStamp = nil
		old.Apply(&raft.Log{Index: l.Index, Data: mustEncode(t, cmd)})
	}
	resumed := newPlacementFSM()
	if err := resumed.Restore(io.NopCloser(persistFSM(t, old))); err != nil {
		t.Fatal(err)
	}
	for _, l := range logs[2:] {
		resumed.Apply(l)
	}
	want, got := full.actionLogSince(0, 0), resumed.actionLogSince(0, 0)
	if want.Last != 2 || want.Events[1].RaftIndex != 4 {
		t.Fatalf("full replay: %+v, want the started event and sb-new\x27s", want)
	}
	if got.Last != want.Last || got.Head != want.Head || !reflect.DeepEqual(got.Events, want.Events) {
		t.Fatalf("an old server\x27s snapshot then the rest:\n%+v\nwant\n%+v", got, want)
	}
}

// TestActionLogOnReadsTheActiveVersion (#2182): the leader writes events
// from the same active version the FSM's gate reads, and from nothing
// else. Before a new cell's first active version every server already
// runs this build, so raftServersSupport would pass; actionLogOn must still
// refuse, or the leader would admit stamps the FSM then drops.
func TestActionLogOnReadsTheActiveVersion(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c := b.c
	setActive := func(fv int) {
		c.fsm.mu.Lock()
		defer c.fsm.mu.Unlock()
		c.fsm.activeVersion = nil
		if fv > 0 {
			c.fsm.activeVersion = &ActiveVersion{FV: fv, SetUnixNano: 1}
		}
		c.fsm.publishActiveLocked()
	}
	t.Cleanup(func() { setActive(fsmOpsVersion) })
	for _, tc := range []struct {
		name   string
		active int // 0: never written
		on     bool
	}{
		{"no active version, every server on this build", 0, false},
		{"one below the gate", actionLogFSMOpsVersion - 1, false},
		{"at the gate", actionLogFSMOpsVersion, true},
		{"past the gate", fsmOpsVersion, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setActive(tc.active)
			if tc.active == 0 {
				// The per-server check this replaced would let it through.
				if err := c.raftServersSupport(actionLogFSMOpsVersion, "action-log events"); err != nil {
					t.Fatalf("every server runs this build, yet: %v", err)
				}
			}
			err := c.actionLogOn()
			if tc.on {
				if err != nil {
					t.Fatalf("actionLogOn = %v, want on", err)
				}
			} else if !errors.Is(err, ErrClusterVersion) {
				t.Fatalf("actionLogOn = %v, want ErrClusterVersion", err)
			}
			// The leader's own stamp and a server's outgoing one follow it.
			if got := c.actionLogStamp(ActionLogEvent{Action: "cluster.brake.release", Actor: "ravi"}, time.Now()); (got != nil) != tc.on {
				t.Fatalf("leader stamp %+v, want one: %v", got, tc.on)
			}
			out := c.outgoingActionLogStamp(ContextWithActionLogCall(context.Background(), alCall(true)), command{Op: opPlace})
			if (out.ActionLogStamp != nil) != tc.on {
				t.Fatalf("outgoing stamp %+v, want one: %v", out.ActionLogStamp, tc.on)
			}
			// The leader admits a server's stamp only while the log is on, so
			// it commits no stamp the FSM would drop (#2201).
			stamped := command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "w-1", IncarnationID: "inc-a",
				ActionLogStamp: &ActionLogEvent{Action: "sandbox.delete", Actor: "aerol", ActorKind: "token"}}
			if _, admitted, err := c.admitActionLog(mustEncode(t, stamped), stamped, true); err != nil || (admitted.ActionLogStamp != nil) != tc.on {
				t.Fatalf("admitActionLog kept %+v (%v), want a stamp: %v", admitted.ActionLogStamp, err, tc.on)
			}
		})
	}
	// A flat cluster, with no link. Not c with its link cleared: its loops
	// read c.link with no lock.
	if err := (&Cluster{}).actionLogOn(); !errors.Is(err, ErrActionLogOff) {
		t.Fatalf("a flat cluster: actionLogOn = %v, want ErrActionLogOff", err)
	}
}

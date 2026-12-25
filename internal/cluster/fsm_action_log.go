package cluster

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The Aerol action log's outbox (plans/managed-sandbox-plane.md Phase 4g,
// part A1): the customer's record of every admin action on a remote cell.
// It lives in Raft, so it has one order, a leader change loses none of it,
// and every server and every replay holds the same events.
//
// An event gets in two ways:
//
//   - In the apply of the action itself. The proposer puts who, what and
//     why on the command (command.ActionLogStamp), and the apply that makes
//     the change writes the event: no extra Raft entry, no change without
//     its event and no event without its change. An apply that fails, or
//     that changes nothing (actionLogUnchanged), writes none. The brake's
//     manual release is the first such action.
//   - As an entry of its own (opActionLog, kind append), for a call that is
//     not one Raft write: its intent and its outcome.
//
// Each event gets the next dense sequence number (Seq), so a reader sees a
// missing one as a gap, and a hash that chains it to the one before
// (actionLogHash), so a reader sees one changed or out of order. Both come
// from the FSM's state and the entry alone, never a clock: every server
// and every replay writes the same events, with the same hashes.
//
// The customer's gateways pull the events, write them to the customer's
// audit export and confirm (kind confirm) the last one written, with its
// hash. The outbox then drops everything through it. The first confirm
// sets Exporting. The outbox holds at most actionLogMaxEvents events and
// actionLogMaxBytes bytes; past either cap the oldest go. With Exporting
// set they become one gap marker, which the export shows and alerts on;
// before any export they just roll off. Nothing refuses an admin call
// when the outbox is full: an incident fix must not wait on a broken
// export. From half of either cap with Exporting set, the outbox raises an
// early warning (aerolvm_action_log_outbox_warning) while there is still
// time to fix the export.
//
// Only the customer's own gateway clears Exporting (kind clear_exporting,
// actor kind ActionLogActorGateway), never any other credential: with
// Exporting off an overflow drops events with no marker. The clear is an
// event itself.
//
// Who writes. Only a remote cell (it serves the link) writes events; a
// flat cluster's outbox stays empty. Nothing is written until every server
// applies opActionLog (actionLogFSMOpsVersion): until then the leader drops
// stamps and refuses opActionLog, so no server ever skips an event another
// one wrote. And only a server writes them: the leader refuses opActionLog
// from any other node (peerMayPropose) and drops the stamp from its
// proposals (admitActionLog), so a worker or gateway cannot write "Aerol
// did X". Apply checks the gate too: below it a stamp writes no event
// (recordStampedActionLocked), so a leader on a build from before the
// stamp, which lets a worker's stamp through, changes nothing (#2182).

const (
	// opActionLog appends an event, confirms an export or clears
	// Exporting (actionLogOp).
	opActionLog opCode = 70

	// actionLogFSMOpsVersion is the build that applies opActionLog and the
	// stamp on any command.
	actionLogFSMOpsVersion = 41

	// actionLogMaxEvents and actionLogMaxBytes cap the outbox (plan
	// section 10 row 10: 10,000 events, about 3 MiB at the event sizes the
	// field bounds below allow for the common calls). A gap marker counts
	// as one event. Bytes are each event's canonical encoding plus its hash.
	actionLogMaxEvents = 10_000
	actionLogMaxBytes  = 4 << 20

	// actionLogPageMax bounds one ActionLogSince answer.
	actionLogPageMax = 1_000

	// The field bounds. A reason is a sentence; a name, target, route or
	// call ID a line; an action, phase, kind or status a word, in bytes, cut
	// on a character boundary. A call that names more than
	// maxActionLogNodes+1 nodes keeps the first maxActionLogNodes and says
	// how many more ("+N more"): the export is a record of the call, and the
	// cell's own audit has every name.
	maxActionLogReason = 512
	maxActionLogLine   = 256
	maxActionLogWord   = 64
	maxActionLogNodes  = 64

	// actionLogEncodingV1 is ActionLogEvent.V for actionLogCanonicalV1. A
	// change to what the hash covers is a new version, never a change to
	// this one: an export written before must still verify.
	actionLogEncodingV1 = 1

	actionLogKindAppend         = "append"
	actionLogKindConfirm        = "confirm"
	actionLogKindClearExporting = "clear_exporting"
)

// The event phases. A proposer appends intent, outcome, refused or system;
// in_apply is a stamp's, and gap a gap marker's.
const (
	ActionLogPhaseInApply = "in_apply"
	ActionLogPhaseIntent  = "intent"
	ActionLogPhaseOutcome = "outcome"
	ActionLogPhaseRefused = "refused"
	ActionLogPhaseSystem  = "system"
	ActionLogPhaseGap     = "gap"
)

// The action names the outbox writes itself, and the brake's release.
const (
	// ActionLogStarted is the first event of every cell's log: events
	// start here, and admin calls before it are only in the audit of the
	// node that served them.
	ActionLogStarted = "action_log.started"
	// ActionLogGap is a gap marker: Seq through GapTo were dropped before
	// any gateway confirmed them.
	ActionLogGap = "action_log.gap"
	// ActionLogExportingCleared is the customer's gateway's clear of
	// Exporting.
	ActionLogExportingCleared = "action_log.exporting.clear"
	// ActionLogBrakeRelease is the brake's manual release (brake.go).
	ActionLogBrakeRelease = "cluster.brake.release"
	// ActionLogRefusedDropped is a server's marker for the refused calls it
	// did not write, over its budget (pkg/api): Status is how many, Nodes
	// the server. It goes before the next event that server writes.
	ActionLogRefusedDropped = "action_log.refused.dropped"

	// ActionLogActorGateway is the one actor kind that may clear Exporting:
	// the customer's own gateway, sending the clear as a gateway op from
	// the customer's gateway config over the link (part B sets it from the
	// link's identity). Every other kind is refused, the customer's scoped
	// tokens and sign-ins too: on a cell Aerol runs, Aerol's operator token
	// can mint a scoped token, and no sign-in through the cell is needed.
	ActionLogActorGateway = "gateway"

	// ActionLogActorSystem is the actor of the events no caller makes: the
	// outbox's own, and a server's refused-events marker.
	ActionLogActorSystem = "system"
)

var (
	// ErrActionLogOff is an append on a cluster that writes no action log:
	// it serves no link, so it is not a remote cell.
	ErrActionLogOff = errors.New("cluster: this cluster writes no action log")
	// ErrActionLogEvent is an append or clear the outbox cannot take: no
	// action, a phase a proposer may not set, no actor, or no reason.
	ErrActionLogEvent = errors.New("cluster: not an action-log event")
	// ErrActionLogConfirm is a confirm of a sequence number that is not the
	// end of an event the outbox holds.
	ErrActionLogConfirm = errors.New("cluster: the action log holds no such event")
	// ErrActionLogClearRefused is a clear of Exporting by any actor kind but
	// the customer's gateway (ActionLogActorGateway).
	ErrActionLogClearRefused = errors.New("cluster: only the customer's gateway clears the action log's export")

	actionLogEventsGauge    = expvar.NewInt("aerolvm_action_log_outbox_events")
	actionLogBytesGauge     = expvar.NewInt("aerolvm_action_log_outbox_bytes")
	actionLogExportingGauge = expvar.NewInt("aerolvm_action_log_outbox_exporting")
	// actionLogWarningGauge is 1 while Exporting is set and the outbox holds
	// half of either cap or more: the gateways have not confirmed for a
	// while, and events start to go at the cap. The gap alert is the hard
	// one; this one comes first.
	actionLogWarningGauge = expvar.NewInt("aerolvm_action_log_outbox_warning")
	// actionLogGapGauge is how many events gap markers stand for, and
	// actionLogForkGauge how many confirms named a hash the outbox did not
	// have, since the cell began (replicated counts, so every server says
	// the same).
	actionLogGapGauge  = expvar.NewInt("aerolvm_action_log_gap_total")
	actionLogForkGauge = expvar.NewInt("aerolvm_action_log_fork_total")
)

// ActionLogEvent is one event of a cell's action log.
type ActionLogEvent struct {
	// Seq is the event's place in the cell's log: dense, from 1. A gap
	// marker stands for Seq through GapTo.
	Seq   uint64 `json:"seq"`
	GapTo uint64 `json:"gap_to,omitempty"`
	// RaftIndex is the Raft entry that wrote it, for matching the changes
	// a gateway sees in its feeds.
	RaftIndex uint64 `json:"raft_index,omitempty"`
	// At is when the leader took the call.
	At     time.Time `json:"at"`
	Phase  string    `json:"phase"`
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	// ActorKind is the actor's credential kind (controlplane.PrincipalKind,
	// or ActionLogActorGateway): fleet_ticket for Aerol's fleet manager,
	// gateway for the customer's gateway. AssertedBy is a name the credential only claims,
	// such as the person a fleet ticket names.
	ActorKind  string   `json:"actor_kind,omitempty"`
	AssertedBy string   `json:"asserted_by,omitempty"`
	Target     string   `json:"target,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Nodes      []string `json:"nodes,omitempty"`
	Route      string   `json:"route,omitempty"`
	CallID     string   `json:"call_id,omitempty"`
	Status     string   `json:"status,omitempty"`
	// V is the encoding Hash covers. Hash is the chain hash through this
	// event; a gap marker carries the hash through GapTo.
	V    int    `json:"v"`
	Hash string `json:"hash"`
}

// end is the last sequence number e stands for.
func (e ActionLogEvent) end() uint64 { return max(e.Seq, e.GapTo) }

// ActionLogOutbox is the outbox as the FSM keeps it (snapshotted).
type ActionLogOutbox struct {
	// Last is the newest event's Seq, 0 before the first; Head is the chain
	// hash through it.
	Last uint64
	Head string
	// Confirmed is the newest Seq a gateway confirmed: the export holds
	// every event through it, and the outbox none of them.
	Confirmed uint64
	Exporting bool
	// Events are the events not yet confirmed, oldest first; at most one
	// gap marker, always first.
	Events []ActionLogEvent
	// GapEvents counts the events gap markers stood for, and Forks the
	// confirms whose hash did not match, since the cell began.
	GapEvents uint64
	Forks     uint64
}

// ActionLogPage is one read of the outbox (ActionLogSince).
type ActionLogPage struct {
	Events    []ActionLogEvent `json:"events"`
	Last      uint64           `json:"last"`
	Head      string           `json:"head"`
	Confirmed uint64           `json:"confirmed"`
	Exporting bool             `json:"exporting"`
	// Held and Bytes are what the outbox holds now, against the caps.
	Held      int    `json:"held"`
	Bytes     int    `json:"bytes"`
	GapEvents uint64 `json:"gap_events"`
	Forks     uint64 `json:"forks"`
}

// actionLogOp is opActionLog's body.
type actionLogOp struct {
	Kind string `json:"kind"`
	// Event is an append's event, or a clear's actor and reason.
	Event *ActionLogEvent `json:"event,omitempty"`
	// Through and Head are a confirm's: the last Seq the export holds, and
	// the hash through it.
	Through uint64 `json:"through,omitempty"`
	Head    string `json:"head,omitempty"`
}

// actionLogConfirmResult is a confirm's answer: how many events it dropped,
// and whether its hash did not match (a fork: the export holds other
// events under these numbers).
type actionLogConfirmResult struct {
	Trimmed int
	Fork    bool
}

// actionLogClearResult is a clear's answer: false when Exporting was not
// set, so nothing changed and no event was written.
type actionLogClearResult struct {
	Changed bool
}

// actionLogUnchanged is an apply result that may report a change to
// nothing: a retry, a second admin a moment later, or a refusal the apply
// answers in its result rather than as an error. Its stamp writes no event.
// An op that answers only nil or an error says the same with the FSM's
// applyUnchanged mark instead (a delete of an entry that is not there).
//
// The replay rule: whether an op's answer writes its stamp's event is part
// of the FSM, like the op itself. Each method reads only its apply result,
// which the apply builds from the entry and the FSM's state, so every
// server and every replay gets the same answer. The set is fixed at
// actionLogFSMOpsVersion, the version from which a stamp can ride any op:
// every server past that gate decides every op the same way. Changing an
// op's answer later (a new method, a new meaning of Changed, a nil answer
// that becomes a result, or a new applyUnchanged mark) needs a new FSM
// gate, or two builds past this one would write different outboxes and
// their chains would split.
// TestActionLogNoChangeRuleCoversEveryOp lists every op's answers and
// fails on an op or a result type it does not know.
type actionLogUnchanged interface {
	unchangedForActionLog() bool
}

// The answers that can say "nothing changed". A rollout's refused, noop
// or existing verdict has Changed false; so does a create-control change
// that read an old version (Conflict). The cut-off share ops (#2105) are
// the link side's machine writes, which no proposer stamps; their
// refusals, an open of an open window and a refused close answer Changed
// false all the same. brakeReleaseApplyResult's is in brake.go.
func (r reassignApplyResult) unchangedForActionLog() bool        { return !r.Changed }
func (r cellGenerationApplyResult) unchangedForActionLog() bool  { return !r.Changed }
func (r egressProfileApplyResult) unchangedForActionLog() bool   { return !r.Changed }
func (r gatewayKeysApplyResult) unchangedForActionLog() bool     { return !r.Changed }
func (r identityRoleApplyResult) unchangedForActionLog() bool    { return !r.Changed }
func (r kubeWarmApplyResult) unchangedForActionLog() bool        { return !r.Changed }
func (r nodeDenyApplyResult) unchangedForActionLog() bool        { return !r.Changed }
func (r rolloutApplyResult) unchangedForActionLog() bool         { return !r.Changed }
func (r activeVersionApplyResult) unchangedForActionLog() bool   { return !r.Changed }
func (r serverSigningApplyResult) unchangedForActionLog() bool   { return !r.Changed }
func (r signInApplyResult) unchangedForActionLog() bool          { return !r.Changed }
func (r subCARenewalApplyResult) unchangedForActionLog() bool    { return !r.Changed }
func (r teamQuotaApplyResult) unchangedForActionLog() bool       { return !r.Changed }
func (r warmPoolApplyResult) unchangedForActionLog() bool        { return !r.Changed }
func (r operatorVersionApplyResult) unchangedForActionLog() bool { return !r.Changed }
func (r createControlApplyResult) unchangedForActionLog() bool   { return !r.Changed }
func (r cutoffShareApplyResult) unchangedForActionLog() bool     { return !r.Changed }
func (r cutoffWindowApplyResult) unchangedForActionLog() bool    { return !r.Changed }
func (r apiTokenApplyResult) unchangedForActionLog() bool        { return r.Retry }
func (r joinTokenApplyResult) unchangedForActionLog() bool       { return r.Retry }
func (r rekeyApplyResult) unchangedForActionLog() bool           { return r.Retry }
func (r artifactEpochApplyResult) unchangedForActionLog() bool   { return r.Retry }

// A replayed join: this token already admitted this key for this ID.
func (r JoinAdmitResult) unchangedForActionLog() bool { return r.Replay }

// An adoption that admitted no one: every member was already admitted, or
// skipped (refused).
func (r JoinAdoptResult) unchangedForActionLog() bool { return len(r.Admitted) == 0 }

// A run-state report that moved no row.
func (r RunStateWriteResponse) unchangedForActionLog() bool { return r.Applied == 0 }

// actionLogCanonicalV1 is what an event's hash covers, in this order. It
// holds no map and no time zone, so Go's encoding/json writes the same
// bytes for the same event on every server and every build.
//
// The bytes, for a reader that checks the chain with its own tool: one
// JSON object, these keys in this order, no spaces, no trailing newline;
// "at" is RFC 3339 in UTC with the fraction's trailing zeros dropped;
// "nodes" is [] when empty. Strings are UTF-8 as they are (the bounds
// keep them valid), except: " and \ as \" and \\; newline, return, tab,
// backspace and form feed as \n, \r, \t, \b and \f; any other byte below
// 0x20 as \u00xx (lower-case hex); U+2028 and U+2029 as \u2028 and
// \u2029. <, > and & are written as they are (SetEscapeHTML(false)), as
// most JSON tools write them.
type actionLogCanonicalV1 struct {
	V          int      `json:"v"`
	Seq        uint64   `json:"seq"`
	GapTo      uint64   `json:"gap_to"`
	RaftIndex  uint64   `json:"raft_index"`
	At         string   `json:"at"`
	Phase      string   `json:"phase"`
	Action     string   `json:"action"`
	Actor      string   `json:"actor"`
	ActorKind  string   `json:"actor_kind"`
	AssertedBy string   `json:"asserted_by"`
	Target     string   `json:"target"`
	Reason     string   `json:"reason"`
	Nodes      []string `json:"nodes"`
	Route      string   `json:"route"`
	CallID     string   `json:"call_id"`
	Status     string   `json:"status"`
}

func actionLogCanonical(e ActionLogEvent) []byte {
	nodes := e.Nodes
	if nodes == nil {
		nodes = []string{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	// Encode cannot fail on this struct: no map, no channel, no func.
	_ = enc.Encode(actionLogCanonicalV1{V: e.V, Seq: e.Seq, GapTo: e.GapTo, RaftIndex: e.RaftIndex,
		At: e.At.UTC().Format(time.RFC3339Nano), Phase: e.Phase, Action: e.Action, Actor: e.Actor,
		ActorKind: e.ActorKind, AssertedBy: e.AssertedBy, Target: e.Target, Reason: e.Reason, Nodes: nodes,
		Route: e.Route, CallID: e.CallID, Status: e.Status})
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// actionLogHash is the chain hash through e: SHA-256 of the hash through
// the event before it (hex, "" for the first) and e's canonical encoding.
func actionLogHash(prev string, e ActionLogEvent) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(actionLogCanonical(e))
	return hex.EncodeToString(h.Sum(nil))
}

// actionLogSize is what e counts against actionLogMaxBytes.
func actionLogSize(e ActionLogEvent) int { return len(actionLogCanonical(e)) + len(e.Hash) }

// boundActionLogEvent cuts each field to its bound. The leader calls it
// before it proposes (admitActionLog), so a Raft entry is never bigger than
// what the apply keeps; the apply calls it again, so every server cuts the
// same whoever proposed. A second call changes nothing.
func boundActionLogEvent(e ActionLogEvent) ActionLogEvent {
	e.Phase, e.Action, e.ActorKind, e.Status = clipText(e.Phase, maxActionLogWord), clipText(e.Action, maxActionLogWord),
		clipText(e.ActorKind, maxActionLogWord), clipText(e.Status, maxActionLogWord)
	e.Actor, e.AssertedBy, e.Target = clipText(e.Actor, maxActionLogLine), clipText(e.AssertedBy, maxActionLogLine),
		clipText(e.Target, maxActionLogLine)
	e.Route, e.CallID = clipText(e.Route, maxActionLogLine), clipText(e.CallID, maxActionLogLine)
	e.Reason = clipText(e.Reason, maxActionLogReason)
	nodes, more := e.Nodes, 0
	// Over maxActionLogNodes+1, not maxActionLogNodes: a bound list (the
	// first ones and "+N more") must pass a second call unchanged.
	if len(nodes) > maxActionLogNodes+1 {
		nodes, more = nodes[:maxActionLogNodes], len(nodes)-maxActionLogNodes
	}
	e.Nodes = nil
	for _, n := range nodes {
		e.Nodes = append(e.Nodes, clipText(n, maxActionLogLine))
	}
	if more > 0 {
		e.Nodes = append(e.Nodes, "+"+strconv.Itoa(more)+" more")
	}
	return e
}

// clipText bounds s to n bytes of valid UTF-8, cut on a character
// boundary. A cut inside a character would leave broken bytes, which
// encoding/json writes as an escape that a reader decodes to U+FFFD and
// encodes back as other bytes, so an honest event would fail its hash in
// the customer's export. Broken bytes become U+FFFD first, so the cut is
// right on any input. (A Raft entry is JSON, which already does that to a
// proposer's broken bytes; this does not lean on it.)
func clipText(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// actionLogClearAllowed reports whether an actor of this kind may clear
// Exporting: the customer's gateway only, matched exactly. A later route
// must not widen this: every other kind is one Aerol holds or can mint on
// a cell it runs (the fleet ticket, the operator token and the scoped
// tokens it mints, the cell's nodes, its loops, the managed control
// plane, the Kubernetes users of the cell's own cluster), or a sign-in
// the clear does not need.
func actionLogClearAllowed(kind string) bool {
	return kind == ActionLogActorGateway
}

// applyActionLogLocked applies opActionLog.
func (f *placementFSM) applyActionLogLocked(cmd command, index uint64) interface{} {
	op := cmd.ActionLog
	if op == nil {
		return fmt.Errorf("%w: the entry carries no action-log body", ErrActionLogEvent)
	}
	switch op.Kind {
	case actionLogKindAppend:
		if op.Event == nil || strings.TrimSpace(op.Event.Action) == "" {
			return fmt.Errorf("%w: an append needs an action", ErrActionLogEvent)
		}
		switch op.Event.Phase {
		case ActionLogPhaseIntent, ActionLogPhaseOutcome, ActionLogPhaseRefused, ActionLogPhaseSystem:
		default:
			return fmt.Errorf("%w: phase %q", ErrActionLogEvent, op.Event.Phase)
		}
		f.appendActionLogLocked(*op.Event, index)
		return nil
	case actionLogKindConfirm:
		return f.confirmActionLogLocked(op.Through, op.Head)
	case actionLogKindClearExporting:
		return f.clearActionLogExportingLocked(op.Event, index)
	}
	return fmt.Errorf("%w: kind %q", ErrActionLogEvent, op.Kind)
}

// recordStampedActionLocked writes the event a command's stamp carries,
// once the command's own apply took it and changed something.
func (f *placementFSM) recordStampedActionLocked(cmd command, index uint64, res interface{}) {
	if cmd.ActionLogStamp == nil || cmd.Op == opActionLog {
		return
	}
	// Below the gate no event, whatever the entry carries (#2182). A
	// leader on a build from before the stamp (v0.7.14 and older) has no
	// admitActionLog: it commits a worker's or gateway's forward as it
	// came, stamp included, and a server on that build writes nothing for
	// it. The active version is replicated state at this index, so every
	// server and every replay drops the same stamps, and it never moves
	// past a server in the Raft configuration (active_version.go), so
	// while any old server is in it every replica drops them.
	if f.activeFVValue() < actionLogFSMOpsVersion {
		return
	}
	if _, failed := res.(error); failed {
		return
	}
	if u, ok := res.(actionLogUnchanged); ok && u.unchangedForActionLog() {
		return
	}
	if f.applyUnchanged {
		return
	}
	ev := *cmd.ActionLogStamp
	ev.Phase = ActionLogPhaseInApply
	if r, ok := res.(actionLogReasoner); ok {
		ev.Reason = r.actionLogReason()
	}
	f.appendActionLogLocked(ev, index)
}

// actionLogReasoner is an apply result that words its own change, from the
// state before and after the apply: its stamp's event takes that as its
// reason. Like actionLogUnchanged, it reads only the result, so every
// server and every replay writes the same words; the event is bounded as
// it is pushed.
type actionLogReasoner interface {
	actionLogReason() string
}

func (r createControlApplyResult) actionLogReason() string {
	return describeCreateControlChange(r.Previous, r.Control)
}

// appendActionLogLocked writes ev as the next event, the started event
// first when it is the cell's first.
func (f *placementFSM) appendActionLogLocked(ev ActionLogEvent, index uint64) {
	if f.actionLog.Last == 0 {
		f.pushActionLogLocked(ActionLogEvent{At: ev.At, Phase: ActionLogPhaseSystem, Action: ActionLogStarted,
			Actor: ActionLogActorSystem}, index)
	}
	f.pushActionLogLocked(ev, index)
	f.publishActionLogLocked()
}

func (f *placementFSM) pushActionLogLocked(ev ActionLogEvent, index uint64) {
	o := &f.actionLog
	ev = boundActionLogEvent(ev)
	ev.Seq, ev.GapTo, ev.RaftIndex, ev.V = o.Last+1, 0, index, actionLogEncodingV1
	ev.At = ev.At.UTC()
	ev.Hash = actionLogHash(o.Head, ev)
	o.Last, o.Head = ev.Seq, ev.Hash
	o.Events = append(o.Events, ev)
	f.actionLogBytes += actionLogSize(ev)
	for len(o.Events) > actionLogMaxEvents || f.actionLogBytes > actionLogMaxBytes {
		if !f.dropOldestActionLogLocked() {
			return
		}
	}
}

// dropOldestActionLogLocked makes room at a cap. Before any export the
// oldest event goes. With Exporting set the oldest becomes a gap marker
// for itself, and a marker takes in the event after it: the export then
// shows one marker for the whole run it lost. It keeps the newest event,
// and reports false when that is all there is.
func (f *placementFSM) dropOldestActionLogLocked() bool {
	o := &f.actionLog
	if len(o.Events) < 2 {
		return false
	}
	first := o.Events[0]
	if !o.Exporting {
		f.actionLogBytes -= actionLogSize(first)
		o.Events[0] = ActionLogEvent{}
		o.Events = o.Events[1:]
		return true
	}
	if first.Phase != ActionLogPhaseGap {
		marker := ActionLogEvent{Seq: first.Seq, GapTo: first.Seq, RaftIndex: first.RaftIndex, At: first.At,
			Phase: ActionLogPhaseGap, Action: ActionLogGap, Actor: ActionLogActorSystem, V: actionLogEncodingV1, Hash: first.Hash}
		f.actionLogBytes += actionLogSize(marker) - actionLogSize(first)
		o.Events[0] = marker
		o.GapEvents++
		return true
	}
	next := o.Events[1]
	marker := first
	marker.GapTo, marker.Hash = next.end(), next.Hash
	f.actionLogBytes += actionLogSize(marker) - actionLogSize(first) - actionLogSize(next)
	o.GapEvents += next.end() - next.Seq + 1
	o.Events[1] = marker
	o.Events[0] = ActionLogEvent{}
	o.Events = o.Events[1:]
	return true
}

// confirmActionLogLocked drops every event through through, once the hash
// the export has there is the outbox's own. A confirm at or below the last
// one is a retry or a replay and changes nothing. One whose hash differs
// drops nothing and counts a fork: the export holds other events under
// these numbers (a cell restored from an older backup writes its numbers
// again).
func (f *placementFSM) confirmActionLogLocked(through uint64, head string) interface{} {
	o := &f.actionLog
	if through <= o.Confirmed {
		return actionLogConfirmResult{}
	}
	i, found := slices.BinarySearchFunc(o.Events, through, func(e ActionLogEvent, t uint64) int { return cmp.Compare(e.end(), t) })
	if !found {
		return fmt.Errorf("%w: %d (last %d, confirmed %d)", ErrActionLogConfirm, through, o.Last, o.Confirmed)
	}
	if o.Events[i].Hash != head {
		o.Forks++
		f.publishActionLogLocked()
		return actionLogConfirmResult{Fork: true}
	}
	for _, e := range o.Events[:i+1] {
		f.actionLogBytes -= actionLogSize(e)
	}
	clear(o.Events[:i+1])
	o.Events = o.Events[i+1:]
	o.Confirmed, o.Exporting = through, true
	f.publishActionLogLocked()
	return actionLogConfirmResult{Trimmed: i + 1}
}

// clearActionLogExportingLocked is the customer's clear of Exporting:
// after it, events past the cap roll off with no gap marker. It needs the
// customer's gateway (actionLogClearAllowed), a name and a reason, and
// writes its event before it clears, so an overflow it causes still
// leaves a marker.
func (f *placementFSM) clearActionLogExportingLocked(by *ActionLogEvent, index uint64) interface{} {
	if by == nil || strings.TrimSpace(by.Actor) == "" || strings.TrimSpace(by.ActorKind) == "" {
		return fmt.Errorf("%w: a clear needs the name and credential of who asks", ErrActionLogEvent)
	}
	if strings.TrimSpace(by.Reason) == "" {
		return fmt.Errorf("%w: a clear needs a reason", ErrActionLogEvent)
	}
	if !actionLogClearAllowed(by.ActorKind) {
		return fmt.Errorf("%w (credential kind %q)", ErrActionLogClearRefused, by.ActorKind)
	}
	if !f.actionLog.Exporting {
		return actionLogClearResult{}
	}
	ev := *by
	ev.Phase, ev.Action, ev.Target = ActionLogPhaseInApply, ActionLogExportingCleared, "action_log"
	f.appendActionLogLocked(ev, index)
	f.actionLog.Exporting = false
	f.publishActionLogLocked()
	return actionLogClearResult{Changed: true}
}

// publishActionLogLocked sets the gauges from this server's copy, which
// every server holds the same.
func (f *placementFSM) publishActionLogLocked() {
	o := &f.actionLog
	actionLogEventsGauge.Set(int64(len(o.Events)))
	actionLogBytesGauge.Set(int64(f.actionLogBytes))
	actionLogExportingGauge.Set(boolGauge(o.Exporting))
	actionLogWarningGauge.Set(boolGauge(o.Exporting && (2*len(o.Events) >= actionLogMaxEvents || 2*f.actionLogBytes >= actionLogMaxBytes)))
	actionLogGapGauge.Set(int64(o.GapEvents))
	actionLogForkGauge.Set(int64(o.Forks))
}

// actionLogSince is the events that end after since, oldest first, at most
// limit of them (actionLogPageMax when limit is not in 1..actionLogPageMax).
func (f *placementFSM) actionLogSince(since uint64, limit int) ActionLogPage {
	if limit <= 0 || limit > actionLogPageMax {
		limit = actionLogPageMax
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	o := &f.actionLog
	i, _ := slices.BinarySearchFunc(o.Events, since+1, func(e ActionLogEvent, t uint64) int { return cmp.Compare(e.end(), t) })
	events := o.Events[i:]
	if len(events) > limit {
		events = events[:limit]
	}
	out := make([]ActionLogEvent, len(events))
	for j, e := range events {
		e.Nodes = slices.Clone(e.Nodes)
		out[j] = e
	}
	return ActionLogPage{Events: out, Last: o.Last, Head: o.Head, Confirmed: o.Confirmed, Exporting: o.Exporting,
		Held: len(o.Events), Bytes: f.actionLogBytes, GapEvents: o.GapEvents, Forks: o.Forks}
}

// actionLogSnapshotLocked is the outbox for a snapshot: nil for a cell
// that never wrote an event, so such a cluster writes the snapshot it
// wrote before.
func (f *placementFSM) actionLogSnapshotLocked() *ActionLogOutbox {
	if f.actionLog.Last == 0 {
		return nil
	}
	out := f.actionLog
	out.Events = slices.Clone(f.actionLog.Events)
	return &out
}

func (f *placementFSM) restoreActionLogLocked(o *ActionLogOutbox) {
	f.actionLog, f.actionLogBytes = ActionLogOutbox{}, 0
	if o != nil {
		f.actionLog = *o
		f.actionLog.Events = slices.Clone(o.Events)
	}
	for _, e := range f.actionLog.Events {
		f.actionLogBytes += actionLogSize(e)
	}
	f.publishActionLogLocked()
}

// ActionLogSince is this server's copy of the action log after since (Q12:
// any server serves the pull; a follower is at most a few entries behind).
func (c *Cluster) ActionLogSince(since uint64, limit int) ActionLogPage {
	return c.fsm.actionLogSince(since, limit)
}

// actionLogOn reports whether this leader writes action-log events now: it
// serves the link (a remote cell), and the active version has reached
// actionLogFSMOpsVersion. That is the FSM's own gate
// (recordStampedActionLocked), not raftServersSupport: while the active
// version is not written yet (a new cell's first seconds,
// activeVersionReconcileEvery), that falls back to each server's report
// and would admit stamps the FSM then drops (#2182). It is one atomic read.
func (c *Cluster) actionLogOn() error {
	if c.link == nil {
		return ErrActionLogOff
	}
	if active := c.fsm.activeFVValue(); active < actionLogFSMOpsVersion {
		return fmt.Errorf("%w: the active cluster version is %d and action-log events need %d", ErrClusterVersion, active, actionLogFSMOpsVersion)
	}
	return nil
}

// actionLogStamp is the stamp for a command this leader proposes itself,
// at its time now, or nil while it writes no events.
func (c *Cluster) actionLogStamp(ev ActionLogEvent, now time.Time) *ActionLogEvent {
	if c.actionLogOn() != nil {
		return nil
	}
	ev.At = now.UTC()
	return &ev
}

// AppendActionLog writes one event of its own (opActionLog): a call's
// intent or outcome, or a system event. From any server; the leader
// stamps the time. ErrActionLogOff, or ErrClusterVersion before every
// server applies the op, means no event was written, as none should be.
func (c *Cluster) AppendActionLog(ctx context.Context, ev ActionLogEvent) error {
	// Checked here too, not only on the leader: a leader on a build from
	// before the action log would take the op from this server, and the
	// servers' logs would differ (outgoingActionLogStamp).
	if err := c.actionLogOn(); err != nil {
		return err
	}
	return c.applyCommand(ctx, command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindAppend, Event: &ev}})
}

// admitActionLog is the leader's check of a proposal's action-log parts,
// on every way in (applyCommand on the leader, ApplyEncoded from a peer,
// and applyLeaderOnlyOp, the brake's and the create control's), after the
// role check, which already refused opActionLog from a node that is not a
// server (peerMayPropose).
// It drops the stamp from such a node's proposals, and from every
// proposal while this leader writes no events; refuses opActionLog then;
// refuses a stamp that names no action or actor; and bounds the events it
// admits (boundActionLogEvent) and puts its own time on them.
func (c *Cluster) admitActionLog(payload []byte, cmd command, server bool) ([]byte, command, error) {
	if cmd.ActionLogStamp == nil && cmd.Op != opActionLog {
		return payload, cmd, nil
	}
	on := c.actionLogOn()
	now := time.Now().UTC()
	if cmd.Op == opActionLog {
		if on != nil {
			return nil, cmd, on
		}
		if op := cmd.ActionLog; op != nil && op.Event != nil {
			ev, body := boundActionLogEvent(*op.Event), *op
			ev.At, body.Event = now, &ev
			cmd.ActionLog = &body
		}
		cmd.ActionLogStamp = nil
	} else if stamp := cmd.ActionLogStamp; server && on == nil {
		if strings.TrimSpace(stamp.Action) == "" || strings.TrimSpace(stamp.Actor) == "" {
			return nil, cmd, fmt.Errorf("%w: a stamp needs an action and an actor", ErrActionLogEvent)
		}
		ev := boundActionLogEvent(*stamp)
		ev.At = now
		cmd.ActionLogStamp = &ev
	} else {
		cmd.ActionLogStamp = nil
	}
	out, err := encodeCommand(cmd)
	if err != nil {
		return nil, cmd, fmt.Errorf("cluster: encode command: %w", err)
	}
	return out, cmd, nil
}

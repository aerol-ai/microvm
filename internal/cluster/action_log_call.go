package cluster

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// ActionLogCall is one admin call on a remote cell, as the API edge saw it
// (Phase 4g, part A2): who made it, on which route, and why. The edge puts
// it in the request context; every event the call writes carries its ID,
// so a reader sees one action with its steps.
//
// An InApply call's raft writes carry its stamp (markActionLogCall), so the
// apply that makes the change writes the event, in the same entry. Any
// other call writes its own intent and outcome events instead: a route
// that makes many writes (evacuate's moves) is one action, not one event
// per write.
type ActionLogCall struct {
	ID         string `json:"id"`
	Route      string `json:"route"`  // the route's pattern: "POST /v1/cluster/nodes/{id}/drain"
	Action     string `json:"action"` // what the call does: the row's ticket action, or Route
	Target     string `json:"target"` // the request's path
	Actor      string `json:"actor"`
	ActorKind  string `json:"actor_kind"`
	AssertedBy string `json:"asserted_by,omitempty"`
	Reason     string `json:"reason,omitempty"`
	InApply    bool   `json:"in_apply,omitempty"`
}

type actionLogCallKey struct{}

// ContextWithActionLogCall returns a child context carrying call.
func ContextWithActionLogCall(ctx context.Context, call *ActionLogCall) context.Context {
	return context.WithValue(ctx, actionLogCallKey{}, call)
}

// ActionLogCallFrom returns the call ctx carries, or nil.
func ActionLogCallFrom(ctx context.Context) *ActionLogCall {
	call, _ := ctx.Value(actionLogCallKey{}).(*ActionLogCall)
	return call
}

// Event is the call's event for phase; the leader sets its time.
func (c *ActionLogCall) Event(phase string) ActionLogEvent {
	return ActionLogEvent{Phase: phase, Action: c.Action, Actor: c.Actor, ActorKind: c.ActorKind,
		AssertedBy: c.AssertedBy, Target: c.Target, Reason: c.Reason, Route: c.Route, CallID: c.ID}
}

// outgoingActionLogStamp is the action-log stamp a command takes to the
// leader: the call's (markActionLogCall) while every server applies the
// stamp, and none before. The sending server checks the gate itself, not
// only the leader: in a rollout the servers upgrade before the leader, and
// a leader on a build from before the action log has no admitActionLog, so
// it would put a stamp in the log as it came; the servers on the new build
// would write its event and the others would not, and their logs would
// differ. Only a command with a call or a stamp reads the gate, so a
// sandbox write pays nothing.
func (c *Cluster) outgoingActionLogStamp(ctx context.Context, cmd command) command {
	if cmd.ActionLogStamp == nil && ActionLogCallFrom(ctx) == nil {
		return cmd
	}
	if c.actionLogOn() != nil {
		cmd.ActionLogStamp = nil
		return cmd
	}
	return markActionLogCall(ctx, cmd)
}

// markActionLogCall puts an InApply call's stamp on cmd, as markQuotaAdmit
// puts its mark: before the command is encoded, so it rides every forward
// to the leader. A stamp the command already has (the brake's own) keeps
// its words and takes the call's id and route. The leader drops the stamp
// where the cell writes no events (admitActionLog), so a flat cluster, or
// one before the gate, gets the command it always got.
func markActionLogCall(ctx context.Context, cmd command) command {
	call := ActionLogCallFrom(ctx)
	if call == nil || !call.InApply || cmd.Op == opActionLog {
		return cmd
	}
	if call.Action == "" || call.Actor == "" {
		// Nothing to write: the edge always names both, so this is a bug
		// there, and it must not cost the admin call (admitActionLog would
		// refuse a stamp with no actor).
		return cmd
	}
	if cmd.ActionLogStamp != nil {
		stamp := *cmd.ActionLogStamp
		if stamp.CallID == "" {
			stamp.CallID = call.ID
		}
		if stamp.Route == "" {
			stamp.Route = call.Route
		}
		if stamp.AssertedBy == "" {
			stamp.AssertedBy = call.AssertedBy
		}
		cmd.ActionLogStamp = &stamp
		return cmd
	}
	stamp := call.Event("")
	cmd.ActionLogStamp = &stamp
	return cmd
}

// stampActionLogCall puts ctx's InApply call on a command this leader
// applies itself. Most admin writes reach raft here and not through
// applyCommand: tokens, identity, the rollout, quotas, warm pools, signing,
// node deletes and the brake each encode their own command. So this is the
// one place that covers them all, and only for a call: a write with no call
// in its context (every sandbox write) is not decoded again.
//
// A command applyCommand already marked and admitted for this call is left
// as it is. A stamp the leader may not write is dropped, never the
// command: logging never refuses an admin call (decision 4).
func (c *Cluster) stampActionLogCall(ctx context.Context, payload []byte) []byte {
	call := ActionLogCallFrom(ctx)
	if call == nil || !call.InApply {
		return payload
	}
	cmd, err := decodeCommand(payload)
	if err != nil || cmd.Op == opActionLog || (cmd.ActionLogStamp != nil && cmd.ActionLogStamp.CallID == call.ID) {
		return payload
	}
	out, _, err := c.admitActionLog(payload, markActionLogCall(ctx, cmd), true)
	if err != nil {
		return payload
	}
	return out
}

// HeaderActionLogCall carries an admin call on a server's forward of it to
// another server, the leader (Phase 4g): the forwards to the leader that a
// handler makes (StampForward: the rollout, signing, a node gone,
// templates) and the JSON writes a server sends there
// (forwardToLeaderJSON: tokens, identity, quotas, warm pools). The leader
// logs the call's raft write under the sender's id and writes none of the
// edge's own events: the sender writes them, so one call is one id.
//
// It is an X-Cluster-* header, so a request with it from anything but a
// live peer is refused (clusterControlHeaderGuard), and the receiving edge
// takes it only from a server's certificate: a server can propose to Raft
// anyway, so the header gives it nothing new.
const HeaderActionLogCall = "X-Cluster-Action-Call"

// maxActionLogCallHeader bounds the header a receiver decodes. A call the
// sender bounded (actionLogCallBounded) is under it even when JSON escapes
// every byte: about 2 KB of text, 6 bytes per escape, then base64.
const maxActionLogCallHeader = 32 << 10

// setActionLogCallHeader puts ctx's call on h, or takes away one a request
// copied from its inbound request. A command context marked as running
// for no call (commandContext) says so instead.
func setActionLogCallHeader(ctx context.Context, h http.Header) {
	call := ActionLogCallFrom(ctx)
	if call == nil {
		if commandRunsForNoCall(ctx) {
			h.Set(HeaderActionLogCall, ActionLogNoCall)
			return
		}
		h.Del(HeaderActionLogCall)
		return
	}
	b, _ := json.Marshal(actionLogCallBounded(*call)) // strings and a bool: it always encodes
	h.Set(HeaderActionLogCall, base64.RawURLEncoding.EncodeToString(b))
}

// actionLogCallBounded is call with each field cut to what its event keeps
// (boundActionLogEvent), so a long reason or path cannot push the header
// past what the receiver decodes.
func actionLogCallBounded(call ActionLogCall) ActionLogCall {
	ev := boundActionLogEvent(call.Event(""))
	call.ID, call.Route, call.Action, call.Target = ev.CallID, ev.Route, ev.Action, ev.Target
	call.Actor, call.ActorKind, call.AssertedBy, call.Reason = ev.Actor, ev.ActorKind, ev.AssertedBy, ev.Reason
	return call
}

// ActionLogCallFromHeader is the call a server's forward carries
// (HeaderActionLogCall), or nil when it carries none it can read. The
// caller checks the sender is a server first.
func ActionLogCallFromHeader(h http.Header) *ActionLogCall {
	v := h.Get(HeaderActionLogCall)
	if v == "" || len(v) > maxActionLogCallHeader {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return nil
	}
	var call ActionLogCall
	if err := json.Unmarshal(b, &call); err != nil || strings.TrimSpace(call.ID) == "" {
		return nil
	}
	return &call
}

// NewActionLogCallID is a fresh call id: "call_", then the time the call
// began as 12 hex digits of Unix milliseconds, then 24 random hex digits.
//
// The time is for the second record (internal/actionlogmatch). A rollout's
// node steps name the call that last moved the rollout by hand, which can
// be days old, and a gateway may say an event is missing only when its
// index reaches back to the call. The id is the one thing that already
// travels from the edge, through the rollout record and the command's
// header, into the node's record, so the time rides in it and no record
// or wire format changes. ActionLogCallTime reads it back.
func NewActionLogCallID() string {
	return newActionLogCallIDAt(time.Now())
}

const (
	actionLogCallIDPrefix = "call_"
	// actionLogCallTimeHex is the time's part: 48 bits of milliseconds,
	// enough until the year 10889.
	actionLogCallTimeHex = 12
	// actionLogCallRandomHex is the random part, 96 bits as before the
	// time was added.
	actionLogCallRandomHex = 24
)

func newActionLogCallIDAt(at time.Time) string {
	var b [6 + actionLogCallRandomHex/2]byte
	ms := uint64(max(at.UnixMilli(), 0))
	for i := range 6 {
		b[i] = byte(ms >> (8 * (5 - i)))
	}
	_, _ = rand.Read(b[6:])
	return actionLogCallIDPrefix + hex.EncodeToString(b[:])
}

// ActionLogCallTime is when the call with id began, on the clock of the
// edge that made it. ok is false for an id with no time: one made before
// this build (24 hex digits only), or anything else. The cell makes every
// id, so the time is the cell's word, like the rest of the id.
func ActionLogCallTime(id string) (time.Time, bool) {
	rest, ok := strings.CutPrefix(id, actionLogCallIDPrefix)
	if !ok || len(rest) != actionLogCallTimeHex+actionLogCallRandomHex {
		return time.Time{}, false
	}
	b, err := hex.DecodeString(rest)
	if err != nil {
		return time.Time{}, false
	}
	var ms int64
	for _, c := range b[:6] {
		ms = ms<<8 | int64(c)
	}
	if ms == 0 {
		return time.Time{}, false
	}
	return time.UnixMilli(ms), true
}

// The actor kinds of a join's call (withJoinActionLogCall).
const (
	// ActionLogActorJoinToken: the node joined with a join token; Actor is
	// the token's id. The token's create is its own event, with its maker.
	ActionLogActorJoinToken = "join_token"
	// ActionLogActorNodeCertificate: the node joined with a certificate
	// from the customer's CA (external-CA mode); Actor is the node and the
	// certificate's serial.
	ActionLogActorNodeCertificate = "node_certificate"
)

// withJoinActionLogCall is a join's call for the action log (Phase 4g,
// A2b). The join port runs no API edge, so a join makes its own call, once
// it knows the credential is good. The call is InApply and writes no
// intent and no outcome: only the admit's raft write logs it. So only a
// join that changes the cell writes an event. A replay, a refusal and a
// failed join write none, and the join port, which anyone can reach,
// cannot fill the log.
func withJoinActionLogCall(ctx context.Context, route, actor, actorKind, nodeID string) context.Context {
	return ContextWithActionLogCall(ctx, &ActionLogCall{ID: NewActionLogCallID(), Route: route, Action: route,
		Target: nodeID, Actor: actor, ActorKind: actorKind, InApply: true})
}

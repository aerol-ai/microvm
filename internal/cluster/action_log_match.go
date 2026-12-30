package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// The action log's second record, between customer nodes (managed plane
// Phase 4g, O2; gap row R2b). Each customer node records every command the
// cell made it run, with the admin call the command named (R2a,
// action_log_command_call.go). A worker asks a gateway whether the action
// log holds an event for each call; the gateway answers from the call ids
// its exporter wrote. The cell is never asked: it is the party the check
// is about, and the route's row admits no orchestrator node (the wall).

// PublicInternalActionLogMatchPath is where a gateway answers a node's
// question.
const PublicInternalActionLogMatchPath = "/v1/cluster/internal/action-log/match"

// ActionLogMatchMax is the most calls one question names.
const ActionLogMatchMax = 500

// The answers a gateway gives for one call.
const (
	// ActionLogMatchFound: an event the gateway exported carries the call,
	// on a route that makes this kind of command.
	ActionLogMatchFound = "found"
	// ActionLogMatchMissing: an event carries the call but on a route that
	// makes no such command (Route names it), or the gateway indexed every
	// event since well before the command, read the cell to its end after
	// it, and no event carries the call.
	ActionLogMatchMissing = "missing"
	// ActionLogMatchUnknown: the gateway has not read the cell far enough
	// past the command yet.
	ActionLogMatchUnknown = "unknown"
	// ActionLogMatchUncovered: the gateway read the cell well past the
	// command and no event carries the call, but its index does not reach
	// back to the call (it started after it, or the call names no time),
	// so it cannot say the event is missing. It never changes for this
	// gateway. IndexStartUnixMilli says whether the index ever reached
	// back that far.
	ActionLogMatchUncovered = "uncovered"
)

// actionLogTimedCallFSMOpsVersion: every server's edge makes call ids that
// carry the call's start time (NewActionLogCallID). A node that sees every
// server at this version requires a timed id on each rollout step
// (CommandCallsTimed). Nothing in the FSM changes at this version: like
// actionLogCommandCallFSMOpsVersion, it says what a server's build sends.
const actionLogTimedCallFSMOpsVersion = 55

// ActionLogMatchQuery is one command a node asks about.
type ActionLogMatchQuery struct {
	CallID string `json:"call_id"`
	// Route is the command's route pattern: the kind of command, which
	// says which admin routes make it and how far back their event can be.
	Route string `json:"route"`
	// ReceivedUnixMilli is when the node took the command, on its clock.
	ReceivedUnixMilli int64 `json:"received_unix_ms"`
}

// ActionLogMatchRequest is a node's question.
type ActionLogMatchRequest struct {
	Calls []ActionLogMatchQuery `json:"calls"`
}

// ActionLogMatchAnswer is the gateway's answer for one call.
type ActionLogMatchAnswer struct {
	CallID string `json:"call_id"`
	State  string `json:"state"`
	Seq    uint64 `json:"seq,omitempty"`
	// Route is the route of the event that carries the call, when one does.
	Route string `json:"event_route,omitempty"`
	// IndexStartUnixMilli, on an uncovered answer, is when the gateway's
	// index began, restarts not counted: its first pass, raised by a change
	// of cell and by the prune. An index that began before the call and
	// does not cover it now lost it to a restart.
	IndexStartUnixMilli int64 `json:"index_start_unix_ms,omitempty"`
}

// ActionLogMatchDecided reports whether state is final for the call:
// found or missing. Any other answer is asked of the next gateway.
func ActionLogMatchDecided(state string) bool {
	return state == ActionLogMatchFound || state == ActionLogMatchMissing
}

// mergeActionLogMatch is one call's answer from two gateways: a found or
// missing wins, and the first one stays, so the order the gateways are
// asked in never turns a decided answer over (a decided call is not asked
// again); else unknown while either has not read far enough; else
// uncovered, with the older index start.
func mergeActionLogMatch(prev, next ActionLogMatchAnswer) ActionLogMatchAnswer {
	switch {
	case prev.State == "":
		return next
	case ActionLogMatchDecided(prev.State):
		return prev
	case ActionLogMatchDecided(next.State):
		return next
	case prev.State != ActionLogMatchUncovered || next.State != ActionLogMatchUncovered:
		prev.State, prev.IndexStartUnixMilli = ActionLogMatchUnknown, 0
		return prev
	}
	if next.IndexStartUnixMilli > 0 && (prev.IndexStartUnixMilli == 0 || next.IndexStartUnixMilli < prev.IndexStartUnixMilli) {
		prev.IndexStartUnixMilli = next.IndexStartUnixMilli
	}
	return prev
}

// ActionLogMatchResponse is the gateway's answer, one entry per call in
// the question's order.
type ActionLogMatchResponse struct {
	Answers []ActionLogMatchAnswer `json:"answers"`
}

// ActionLogEventCallID is the call id an event of a call with id carries:
// cut to the event's bound, as the apply cuts it (boundActionLogEvent), so
// a node's record of a command holds the event's id byte for byte.
func ActionLogEventCallID(id string) string { return clipText(id, maxActionLogLine) }

// ErrActionLogMatchTooMany is a question over ActionLogMatchMax calls.
var ErrActionLogMatchTooMany = errors.New("cluster: too many calls in one action-log match")

// MatchActionLogCalls asks the gateways about calls (at most
// ActionLogMatchMax); see MatchActionLogCallsAfter.
func (a *Agent) MatchActionLogCalls(ctx context.Context, calls []ActionLogMatchQuery) ([]ActionLogMatchAnswer, error) {
	return a.MatchActionLogCallsAfter(ctx, calls, nil)
}

// MatchActionLogCallsAfter asks the gateways, one at a time, about the
// calls no answer so far decides (ActionLogMatchDecided), and merges what
// each says (mergeActionLogMatch). have is this node's own answer, when
// it is a gateway itself, or nil. One gateway's index can start after a
// call that another's still covers (a gateway replaced, or one coverage
// restart), so an unknown or uncovered call is worth the next gateway's
// look. A gateway that holds no index (503) or runs a build with no
// match route (404) is passed over: it cannot hold the call. Any other
// failure (one that cannot be reached, does not prove its role, or
// answers wrong) is passed over too, but then the answers so far are
// partial: the failed gateway may hold a call the others say is
// uncovered, and the node would page on that (#2671 review P2-2). So
// every call no gateway decided comes back unknown, and the node asks
// again on its next pass; a gateway that stays broken shows as stuck
// commands. With no answer at all, the first failure is returned.
func (a *Agent) MatchActionLogCallsAfter(ctx context.Context, calls []ActionLogMatchQuery, have []ActionLogMatchAnswer) ([]ActionLogMatchAnswer, error) {
	if len(calls) > ActionLogMatchMax {
		return nil, ErrActionLogMatchTooMany
	}
	if have != nil && len(have) != len(calls) {
		return nil, errActionLogMatchMisfit
	}
	out := append([]ActionLogMatchAnswer(nil), have...)
	if have == nil {
		out = nil
	}
	members := a.gatewayMembers()
	if len(members) == 0 && out == nil {
		return nil, ErrNoGateway
	}
	var firstErr error
	partial := false
	for _, m := range members {
		var open []int
		for i := range calls {
			if out == nil || !ActionLogMatchDecided(out[i].State) {
				open = append(open, i)
			}
		}
		if len(open) == 0 {
			break
		}
		ask := make([]ActionLogMatchQuery, len(open))
		for j, i := range open {
			ask[j] = calls[i]
		}
		got, err := a.matchActionLogCallsAt(ctx, m, ask)
		if err != nil {
			if firstErr == nil || errors.Is(firstErr, ErrPeerCertNotGateway) {
				firstErr = err
			}
			if !isStatus(err, http.StatusServiceUnavailable) && !isStatus(err, http.StatusNotFound) {
				partial = true
			}
			continue
		}
		if out == nil {
			out = make([]ActionLogMatchAnswer, len(calls))
		}
		for j, i := range open {
			out[i] = mergeActionLogMatch(out[i], got[j])
		}
	}
	if out == nil {
		return nil, firstErr
	}
	if partial {
		for i := range out {
			if !ActionLogMatchDecided(out[i].State) {
				out[i].State, out[i].IndexStartUnixMilli = ActionLogMatchUnknown, 0
			}
		}
	}
	return out, nil
}

var errActionLogMatchMisfit = errors.New("cluster: an action-log match answer does not fit its question")

// matchActionLogCallsAt asks gateway m about calls, and refuses an answer
// that is not one entry per call, in order.
func (a *Agent) matchActionLogCallsAt(ctx context.Context, m Member, calls []ActionLogMatchQuery) ([]ActionLogMatchAnswer, error) {
	body, err := json.Marshal(ActionLogMatchRequest{Calls: calls})
	if err != nil {
		return nil, err
	}
	var out ActionLogMatchResponse
	if err := a.doGatewayMemberJSON(ctx, m, http.MethodPost, PublicInternalActionLogMatchPath, body, &out); err != nil {
		return nil, err
	}
	if len(out.Answers) != len(calls) {
		return nil, errActionLogMatchMisfit
	}
	for i := range calls {
		if out.Answers[i].CallID != calls[i].CallID {
			return nil, errActionLogMatchMisfit
		}
	}
	return out.Answers, nil
}

// CommandCallsStamped reports whether every server of the cell this node
// reads sends the admin call on its commands
// (actionLogCommandCallFSMOpsVersion). A command with no call is then a
// gap in what the cell logs, not an older cell.
func (a *Agent) CommandCallsStamped() bool {
	if a == nil {
		return false
	}
	return a.controlPlaneAtLeast(actionLogCommandCallFSMOpsVersion)
}

// CommandCallsTimed reports whether every server of the cell this node
// reads makes call ids that carry their start time
// (actionLogTimedCallFSMOpsVersion). A rollout step whose call has no time
// is then one the cell made up, not an older edge's.
func (a *Agent) CommandCallsTimed() bool {
	if a == nil {
		return false
	}
	return a.controlPlaneAtLeast(actionLogTimedCallFSMOpsVersion)
}

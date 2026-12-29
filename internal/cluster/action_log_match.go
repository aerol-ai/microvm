package cluster

import (
	"context"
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
	// ActionLogMatchUnknown: the gateway cannot tell yet, or at all.
	ActionLogMatchUnknown = "unknown"
)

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

// MatchActionLogCalls asks a gateway about calls (at most
// ActionLogMatchMax). A gateway with no index answers 503 and the next one
// is asked (doGatewayJSON).
func (a *Agent) MatchActionLogCalls(ctx context.Context, calls []ActionLogMatchQuery) ([]ActionLogMatchAnswer, error) {
	if len(calls) > ActionLogMatchMax {
		return nil, ErrActionLogMatchTooMany
	}
	var out ActionLogMatchResponse
	if err := a.doGatewayJSON(ctx, http.MethodPost, PublicInternalActionLogMatchPath, ActionLogMatchRequest{Calls: calls}, &out); err != nil {
		return nil, err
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

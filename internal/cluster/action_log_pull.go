package cluster

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Delivery of the action log (plans/managed-sandbox-plane.md Phase 4g,
// "Delivery", part B). The outbox is in the FSM (fsm_action_log.go); these
// are the two link calls a remote cell's gateways make to read it out:
//
//   - the pull (PublicInternalActionLogPath): the events after a cursor,
//     from any server's copy (Q12: a follower is at most a few entries
//     behind), with what the outbox holds against its caps;
//   - the confirm (PublicInternalActionLogConfirmPath): the last event the
//     gateway wrote to the customer's audit export, with its hash. The
//     leader proposes it as opActionLog kind confirm, so the FSM drops
//     every event through it, or counts a fork when the hash is not its
//     own.
//
// Both answer only a gateway (the handlers check the caller's role), and
// only on a cell that serves the link: a flat cluster writes no action
// log. No new FSM op and no new gate: the confirm kind is A1's, under
// actionLogFSMOpsVersion, and the leader refuses it below that gate
// (actionLogOn), as it refuses an append.
//
// The gateway side is internal/actionlogexport: it pulls, checks the
// chain, writes each event to the customer's audit export and confirms.

const (
	// PublicInternalActionLogPath is the pull: GET ?since=N&limit=L
	// answers ActionLogPage, the events that end after N.
	PublicInternalActionLogPath = "/v1/cluster/internal/action-log"
	// PublicInternalActionLogConfirmPath is the confirm: POST
	// ActionLogConfirmRequest, answered with ActionLogConfirmAnswer.
	PublicInternalActionLogConfirmPath = "/v1/cluster/internal/action-log/confirm"

	// ActionLogPageMax is the most events one pull answers.
	ActionLogPageMax = actionLogPageMax
)

// ActionLogConfirmRequest is a gateway's confirm: the export holds every
// event through Through, and Head is the chain hash through it.
type ActionLogConfirmRequest struct {
	Through uint64 `json:"through"`
	Head    string `json:"head"`
}

// ActionLogConfirmAnswer is the confirm's outcome. Trimmed is how many
// events the outbox dropped. Fork is true when the outbox's hash at
// Through is not Head: the export holds other events under these numbers,
// and the outbox dropped nothing. A confirm at or below the last one
// trims nothing and is not a fork.
type ActionLogConfirmAnswer struct {
	Trimmed int  `json:"trimmed"`
	Fork    bool `json:"fork,omitempty"`
}

// End is the last sequence number e stands for: Seq, or GapTo for a gap
// marker.
func (e ActionLogEvent) End() uint64 { return e.end() }

// ActionLogChainHash is the chain hash through e after prev (the hash
// through the event before e, "" for the first): SHA-256 of prev and e's
// canonical encoding (actionLogCanonicalV1), in hex. It reads e's fields
// only, never e.Hash.
func ActionLogChainHash(prev string, e ActionLogEvent) string { return actionLogHash(prev, e) }

// ActionLogEventChains reports whether e's hash is the chain hash through
// e after prev: what a reader checks for each event it takes. A gap
// marker never chains: its hash is the one through the last event it
// stands for, whose content is gone.
func ActionLogEventChains(prev string, e ActionLogEvent) bool {
	return e.Phase != ActionLogPhaseGap && e.V == actionLogEncodingV1 && actionLogHash(prev, e) == e.Hash
}

// actionLogConfirmed is the newest Seq a gateway confirmed.
func (f *placementFSM) actionLogConfirmed() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.actionLog.Confirmed
}

// ConfirmActionLog is the leader's write of a gateway's confirm. A confirm
// at or below the last one changes nothing in the FSM, so the leader
// answers it without a Raft write: every gateway of the cell confirms the
// same events, and only the first needs the entry. ErrActionLogConfirm
// when the outbox holds no event that ends at through (another gateway's
// confirm dropped it, or the cell's numbers went back), ErrNotLeader on a
// follower, and ErrActionLogOff or ErrClusterVersion when the cell writes
// no action log.
func (c *Cluster) ConfirmActionLog(ctx context.Context, through uint64, head string) (ActionLogConfirmAnswer, error) {
	if err := c.actionLogOn(); err != nil {
		return ActionLogConfirmAnswer{}, err
	}
	if through == 0 || strings.TrimSpace(head) == "" {
		return ActionLogConfirmAnswer{}, fmt.Errorf("%w: a confirm names the last event the export holds and its hash", ErrActionLogConfirm)
	}
	if c.raft == nil || c.raft.raft == nil || !c.IsLeader() {
		return ActionLogConfirmAnswer{}, ErrNotLeader
	}
	if through <= c.fsm.actionLogConfirmed() {
		return ActionLogConfirmAnswer{}, nil
	}
	payload, err := encodeCommand(command{Op: opActionLog, ActionLog: &actionLogOp{Kind: actionLogKindConfirm, Through: through, Head: head}})
	if err != nil {
		return ActionLogConfirmAnswer{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	res, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return ActionLogConfirmAnswer{}, err
	}
	r, _ := res.(actionLogConfirmResult)
	return ActionLogConfirmAnswer{Trimmed: r.Trimmed, Fork: r.Fork}, nil
}

// FetchActionLog is a gateway's pull: the events that end after since, at
// most limit of them (ActionLogPageMax for 0), from any server. A page
// from any server wins: one server's 404 (a build from before the pull,
// such as a server that came back on its old build during a rollout)
// never hides another's page, so every server is tried, as
// FetchSigningKeys does. ErrActionLogOff only when no server answers with
// a page and at least one answers 404; otherwise the first error.
//
// It also sets this node's outbox gauges from the answer (the names a
// server sets from its FSM), so the customer's monitoring, which scrapes
// the gateways and never Aerol's servers, sees the outbox fill and its
// gap and fork counts.
func (a *Agent) FetchActionLog(ctx context.Context, since uint64, limit int) (ActionLogPage, error) {
	path := PublicInternalActionLogPath + "?since=" + strconv.FormatUint(since, 10)
	if limit > 0 {
		path += "&limit=" + strconv.Itoa(limit)
	}
	members := a.controlPlaneMembers()
	if len(members) == 0 {
		// doServerJSON's own answer for a node with no server in view.
		return ActionLogPage{}, a.doServerJSON(ctx, http.MethodGet, path, nil, nil)
	}
	var firstErr error
	off := false
	for _, m := range members {
		var page ActionLogPage
		err := a.tryServerMember(ctx, m, http.MethodGet, path, nil, &page)
		if err == nil {
			a.contact.record(time.Now())
			publishActionLogPage(page)
			return page, nil
		}
		if isStatus(err, http.StatusNotFound) {
			off = true
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if off {
		return ActionLogPage{}, fmt.Errorf("%w: no server answered with a page, and one answered 404: %v", ErrActionLogOff, firstErr)
	}
	return ActionLogPage{}, firstErr
}

// ActionLogEventFits reports whether e is within the bounds the cell's FSM
// keeps every event to (boundActionLogEvent): bounding it changes nothing.
// A gateway refuses an event that does not fit, so a changed cell cannot
// fill the gateway's memory or the customer's export with it.
func ActionLogEventFits(e ActionLogEvent) bool {
	b := boundActionLogEvent(e)
	if !slices.Equal(b.Nodes, e.Nodes) {
		return false
	}
	b.Nodes, e.Nodes = nil, nil
	return reflect.DeepEqual(b, e)
}

// ConfirmActionLog sends a gateway's confirm. Only the leader takes it;
// the others answer 503 and the next server is tried (doServerJSON). The
// sentinels survive the hop: ErrActionLogConfirm for a 409, ErrActionLogOff
// for a 404.
func (a *Agent) ConfirmActionLog(ctx context.Context, through uint64, head string) (ActionLogConfirmAnswer, error) {
	var out ActionLogConfirmAnswer
	err := a.doServerJSON(ctx, http.MethodPost, PublicInternalActionLogConfirmPath, ActionLogConfirmRequest{Through: through, Head: head}, &out)
	switch {
	case err == nil:
		return out, nil
	case isStatus(err, http.StatusConflict):
		return ActionLogConfirmAnswer{}, fmt.Errorf("%w: %v", ErrActionLogConfirm, err)
	case isStatus(err, http.StatusNotFound):
		return ActionLogConfirmAnswer{}, fmt.Errorf("%w: %v", ErrActionLogOff, err)
	}
	return ActionLogConfirmAnswer{}, err
}

// publishActionLogPage sets the outbox gauges from a pulled page, with the
// rule publishActionLogLocked uses. Only a node with no FSM calls it (a
// gateway), so the two never write the same gauges in one process.
func publishActionLogPage(p ActionLogPage) {
	actionLogEventsGauge.Set(int64(p.Held))
	actionLogBytesGauge.Set(int64(p.Bytes))
	actionLogExportingGauge.Set(boolGauge(p.Exporting))
	actionLogWarningGauge.Set(boolGauge(p.Exporting && (2*p.Held >= actionLogMaxEvents || 2*p.Bytes >= actionLogMaxBytes)))
	actionLogGapGauge.Set(int64(p.GapEvents))
	actionLogForkGauge.Set(int64(p.Forks))
}

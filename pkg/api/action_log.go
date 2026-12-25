package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// ActionLogReasonHeader carries a customer admin's reason for an admin call
// on a remote cell (Phase 4g Q8). It is optional; a fleet ticket's own
// signed reason is used for Aerol's calls. The log keeps 512 bytes of it.
const ActionLogReasonHeader = "X-AerolVM-Action-Reason"

// actionLogAppendTimeout bounds one event write after the handler: the
// response is already out, and the write must not hold the request past
// a lost leader.
const actionLogAppendTimeout = 5 * time.Second

// actionLogAppender writes an event of the edge's own: a call's intent,
// outcome or refusal. *cluster.Cluster is one.
type actionLogAppender interface {
	AppendActionLog(ctx context.Context, ev cluster.ActionLogEvent) error
}

// withActionLog is the action-log edge of a remote cell's server (Phase 4g,
// part A2): for every call on a route whose row logs, it puts the call in
// the request context and writes the call's events.
//
//   - InApply: the call's raft write logs it in its own apply (the cluster
//     stamps the write), then this writes the outcome.
//   - IntentOutcome: this writes the intent before the handler and the
//     outcome after it.
//   - A call the route refused writes one "refused" event, for every
//     credential but the customer's own people (Q1: their refusals are in
//     their own API audit chain already).
//
// So every call on a logged row writes at least one event, and all of a
// call's events share its id. A call a follower sends to the leader before
// it reaches this hook (a fleet ticket, a server-node call) is the
// leader's to log; this server sees none of it.
func (s *Server) withActionLog(base apihttp.AuditHook) apihttp.AuditHook {
	return func(w http.ResponseWriter, r *http.Request, rc apihttp.RouteCall, next http.Handler) {
		row, ok := routetable.Lookup(routetable.API, r.Pattern)
		if !ok || !row.ActionLog.Logs() {
			serveAudit(base, w, r, rc, next)
			return
		}
		a, _ := controlplane.AccessFromContext(r.Context())
		call := newActionLogCall(r, row, a)
		if next == nil {
			serveAudit(base, w, r, rc, nil)
			if !customerPeople(a.Principal.Kind) {
				s.appendActionLog(r.Context(), call.Event(cluster.ActionLogPhaseRefused))
			}
			return
		}
		if row.ActionLog == routetable.IntentOutcome {
			s.appendActionLog(r.Context(), call.Event(cluster.ActionLogPhaseIntent))
		}
		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			// The outcome is written even when the handler panics (net/http
			// answers a dropped connection): the call happened, and an
			// intent with no outcome would read as still running.
			out := call.Event(cluster.ActionLogPhaseOutcome)
			out.Status = strconv.Itoa(actionLogStatus(rec))
			p := recover()
			if p != nil {
				out.Status = strconv.Itoa(http.StatusInternalServerError)
			}
			s.appendActionLog(r.Context(), out)
			if p != nil {
				panic(p)
			}
		}()
		serveAudit(base, rec, r.WithContext(cluster.ContextWithActionLogCall(r.Context(), call)), rc, next)
	}
}

// actionLogStatus is the status the handler answered; a handler that wrote
// nothing answered 200, as net/http sends it.
func actionLogStatus(rec *statusRecorder) int {
	if !rec.wrote {
		return http.StatusOK
	}
	return rec.status
}

// customerPeople reports whether kind is the customer's own people: a
// scoped token or a sign-in.
func customerPeople(kind controlplane.PrincipalKind) bool {
	return kind == controlplane.PrincipalToken || kind == controlplane.PrincipalOIDC
}

// newActionLogCall is r's call as the log names it.
func newActionLogCall(r *http.Request, row routetable.Row, a controlplane.Access) *cluster.ActionLogCall {
	call := &cluster.ActionLogCall{
		ID: newActionLogCallID(), Route: r.Pattern, Action: r.Pattern, Target: r.URL.Path,
		Actor: actionLogActor(a.Principal), ActorKind: string(a.Principal.Kind),
		Reason:  strings.TrimSpace(r.Header.Get(ActionLogReasonHeader)),
		InApply: row.ActionLog == routetable.InApply,
	}
	if row.Ticket != "" {
		call.Action = row.Ticket
	}
	if t := a.FleetTicket; t != nil {
		// The ticket names a person at Aerol, and the cell cannot check
		// that name: it is what Aerol asserts. The signed reason wins.
		call.AssertedBy, call.Reason = t.Actor, t.Reason
	}
	return call
}

// actionLogActor is who made the call: the principal's stable id, with its
// display name when it has one.
func actionLogActor(p controlplane.Principal) string {
	id, name := strings.TrimSpace(p.ID), strings.TrimSpace(p.Name)
	switch {
	case id == "":
		return "unauthenticated"
	case name == "" || name == id:
		return id
	}
	return name + " (" + id + ")"
}

// newActionLogCallID is a fresh call id.
func newActionLogCallID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "call_" + hex.EncodeToString(b[:])
}

// appendActionLog writes one event. A cell that writes no action log yet
// (before every server runs this build) or none at all answers with that,
// and nothing is lost that the cell would keep. Any other failure is
// logged: the call itself has already been answered.
func (s *Server) appendActionLog(ctx context.Context, ev cluster.ActionLogEvent) {
	to := s.actionLogTo()
	if to == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), actionLogAppendTimeout)
	defer cancel()
	err := to.AppendActionLog(ctx, ev)
	if err == nil || errors.Is(err, cluster.ErrActionLogOff) || errors.Is(err, cluster.ErrClusterVersion) {
		return
	}
	s.logger.Warn("action log: event not written", "call_id", ev.CallID, "phase", ev.Phase, "route", ev.Route, "error", err)
}

// actionLogTo is where the edge writes its events: the cell.
func (s *Server) actionLogTo() actionLogAppender {
	if s.actionLogSink != nil {
		return s.actionLogSink
	}
	to, _ := s.cell().(actionLogAppender)
	return to
}

// withActionLogSink sends the action-log edge's events to to, not the
// cell. Tests only.
func withActionLogSink(to actionLogAppender) ServerOption {
	return func(o *serverOptions) { o.actionLogSink = to }
}

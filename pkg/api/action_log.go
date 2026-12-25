package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// ActionLogReasonHeader carries a customer admin's reason for an admin call
// on a remote cell (Phase 4g Q8). It is optional; a fleet ticket's own
// signed reason is used for Aerol's calls. The log keeps 512 bytes of it.
const ActionLogReasonHeader = "X-AerolVM-Action-Reason"

// actionLogAppendTimeout bounds one event write. The edge writes its
// events in the request: an intent before the handler, an outcome or a
// refusal after it, and net/http sends the handler's answer only when the
// edge returns. So each write holds the answer, by one raft commit when the
// cell is healthy; the bound keeps a lost leader from holding it longer.
// The write does not end when the caller hangs up (WithoutCancel): the
// call happened.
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
//     their own API audit chain already). A fleet ticket refused before
//     this hook, once its signature verified, writes one too
//     (logRefusedTicket). Refused events have a budget per server.
//
// So every call on a logged row writes at least one event, and all of a
// call's events share its id. A call a server sends on to the leader
// carries its call (cluster.HeaderActionLogCall): the leader's handler
// gets that call, so its raft write logs under this id, and the leader's
// edge writes none of the events this one writes. A call a follower sends
// to the leader before it reaches this hook (a fleet ticket, a server-node
// call) is the leader's to log; this server sees none of it.
func (s *Server) withActionLog(base apihttp.AuditHook) apihttp.AuditHook {
	return func(w http.ResponseWriter, r *http.Request, rc apihttp.RouteCall, next http.Handler) {
		if call := s.forwardedActionLogCall(r); call != nil {
			serveAudit(base, w, r.WithContext(cluster.ContextWithActionLogCall(r.Context(), call)), rc, next)
			return
		}
		row, ok := routetable.Lookup(routetable.API, r.Pattern)
		if !ok || !row.ActionLog.Logs() {
			serveAudit(base, w, r, rc, next)
			return
		}
		a, _ := controlplane.AccessFromContext(r.Context())
		call := newActionLogCall(r, row, a)
		if next == nil {
			serveAudit(base, w, r, rc, nil)
			if !customerPeople(a.Principal) {
				s.appendRefusedActionLog(r.Context(), call.Event(cluster.ActionLogPhaseRefused))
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

// customerPeople reports whether p is the customer's own people: a scoped
// token or a sign-in. Not the cell's operator token (aerolvm-operator-*,
// identitywire.OperatorTokenPrefix), which is scoped but Aerol's (Q1).
func customerPeople(p controlplane.Principal) bool {
	switch p.Kind {
	case controlplane.PrincipalOIDC:
		return true
	case controlplane.PrincipalToken:
		return !identitywire.IsOperatorTokenName(p.Name)
	}
	return false
}

// forwardedActionLogCall is the call a server's forward of r carries
// (cluster.HeaderActionLogCall), or nil. The header counts only from a
// server's certificate: X-Cluster-* headers reach here only from a live
// peer (clusterControlHeaderGuard), and a worker or a gateway is a peer
// too, but sends no admin call on (they run no edge).
func (s *Server) forwardedActionLogCall(r *http.Request) *cluster.ActionLogCall {
	if r.Header.Get(cluster.HeaderActionLogCall) == "" {
		return nil
	}
	peer, ok := mtlsPeer(r)
	if !ok || s.nodeRole(r, peer) != controlplane.NodeRoleServer {
		return nil
	}
	return cluster.ActionLogCallFromHeader(r.Header)
}

// logRefusedTicket writes the "refused" event of a fleet ticket refused in
// withAuth, before the edge (Q1: Aerol's refused calls are logged). Only a
// ticket whose signature verified writes one: a request anyone could send
// (a bad signature, a key this cell does not hold, bytes that are no
// ticket) must not become a raft write. A 503 writes none either: it says
// "not now" (no leader, a new leader's fence, the replay record full), and
// the fleet manager sends a new ticket, which is logged when it is taken
// or refused. A copy of a signed ticket can still be sent again and again
// (each a replay), so these events share the server's budget.
//
// The event names what the ticket was for (its action, its signed reason,
// the person it names) and the route it was sent to; Status is the answer
// and why, such as "403 wrong_action".
func (s *Server) logRefusedTicket(r *http.Request, f *authFailure) {
	if !s.remoteCell || f.ticket == nil || f.ticket.FleetTicket == nil || f.status == http.StatusServiceUnavailable {
		return
	}
	row, _ := routetable.Lookup(routetable.API, r.Pattern)
	call := newActionLogCall(r, row, *f.ticket)
	call.Action = f.ticket.FleetTicket.Action
	ev := call.Event(cluster.ActionLogPhaseRefused)
	ev.Status = strconv.Itoa(f.status) + " " + f.reason
	s.appendRefusedActionLog(r.Context(), ev)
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

// appendActionLog writes one event, after the marker for any refused
// events this server dropped since its last marker. A cell that writes no
// action log yet (before every server runs this build) or none at all
// answers with that, and nothing is lost that the cell would keep. Any
// other failure is logged; it never changes the call's answer (decision
// 4: logging never fails a call).
func (s *Server) appendActionLog(ctx context.Context, ev cluster.ActionLogEvent) {
	to := s.actionLogTo()
	if to == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), actionLogAppendTimeout)
	defer cancel()
	if n := s.actionLogRefused.takeDropped(); n > 0 {
		marker := cluster.ActionLogEvent{Phase: cluster.ActionLogPhaseSystem, Action: cluster.ActionLogRefusedDropped,
			Actor: cluster.ActionLogActorSystem, Status: strconv.FormatInt(n, 10), Nodes: s.actionLogSelf(),
			Reason: fmt.Sprintf("%d refused calls on this server were not logged: over its budget of %d, then one per %s",
				n, actionLogRefusedBurst, actionLogRefusedEvery)}
		if !s.writeActionLog(ctx, to, marker) {
			// The next event tries again: the count must reach the log.
			s.actionLogRefused.giveBack(n)
		}
	}
	s.writeActionLog(ctx, to, ev)
}

// writeActionLog writes ev and reports whether the cell took it.
func (s *Server) writeActionLog(ctx context.Context, to actionLogAppender, ev cluster.ActionLogEvent) bool {
	err := to.AppendActionLog(ctx, ev)
	if err == nil {
		return true
	}
	if !errors.Is(err, cluster.ErrActionLogOff) && !errors.Is(err, cluster.ErrClusterVersion) {
		s.logger.Warn("action log: event not written", "call_id", ev.CallID, "phase", ev.Phase, "route", ev.Route, "error", err)
	}
	return false
}

// appendRefusedActionLog writes a refused event if the server's budget
// has room, and otherwise counts it for the next marker.
func (s *Server) appendRefusedActionLog(ctx context.Context, ev cluster.ActionLogEvent) {
	if s.actionLogRefused.take() {
		s.appendActionLog(ctx, ev)
	}
}

// actionLogSelf names this server, for its marker.
func (s *Server) actionLogSelf() []string {
	if c := s.cell(); c != nil {
		if id := c.SelfNodeID(); id != "" {
			return []string{id}
		}
	}
	return nil
}

// Refused events have a budget per server (#2114 review P3-2). Every
// other event is one per admin call that ran, but a refusal costs the
// caller nothing: a node that retries a refused admin call, or copies of
// one signed ticket sent again and again, would each write a raft entry
// and push the calls that ran out of an outbox no gateway has emptied.
// The budget is a burst of actionLogRefusedBurst, then one per
// actionLogRefusedEvery: a person's retries fit, and a server writes at
// most 600 refused events an hour. Each one dropped is counted in
// aerolvm_action_log_refused_dropped_total, and the next event the server
// writes, of any phase, goes after a marker that says how many
// (ActionLogRefusedDropped), so the gap shows in the log itself.
const (
	actionLogRefusedBurst = 20
	actionLogRefusedEvery = 6 * time.Second
)

// actionLogRefusedDroppedTotal counts the refused events a server did not
// write, over its budget.
var actionLogRefusedDroppedTotal = expvar.NewInt("aerolvm_action_log_refused_dropped_total")

// refusedBudget is a server's budget for refused events. A nil budget
// writes every one.
type refusedBudget struct {
	lim *rate.Limiter
	now func() time.Time
	mu  sync.Mutex
	// dropped is how many were dropped since the last marker.
	dropped int64
}

func newRefusedBudget() *refusedBudget {
	return &refusedBudget{lim: rate.NewLimiter(rate.Every(actionLogRefusedEvery), actionLogRefusedBurst), now: time.Now}
}

// take reports whether one more refused event may be written, and counts
// it when it may not.
func (b *refusedBudget) take() bool {
	if b == nil || b.lim.AllowN(b.now(), 1) {
		return true
	}
	b.mu.Lock()
	b.dropped++
	b.mu.Unlock()
	actionLogRefusedDroppedTotal.Add(1)
	return false
}

// takeDropped returns how many were dropped since the last marker, for
// the marker, and starts the count again.
func (b *refusedBudget) takeDropped() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.dropped
	b.dropped = 0
	return n
}

// giveBack returns n to the count after their marker was not written.
func (b *refusedBudget) giveBack(n int64) {
	b.mu.Lock()
	b.dropped += n
	b.mu.Unlock()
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

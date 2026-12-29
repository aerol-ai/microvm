package api

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// recordingSink stands in for the cell: it keeps every event the edge (and
// a test handler standing in for an apply) writes.
type recordingSink struct {
	mu     sync.Mutex
	events []cluster.ActionLogEvent
	err    error
}

func (s *recordingSink) AppendActionLog(_ context.Context, ev cluster.ActionLogEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *recordingSink) take() []cluster.ActionLogEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.events
	s.events = nil
	return out
}

func (s *recordingSink) phases() []string {
	var out []string
	for _, e := range s.take() {
		out = append(out, e.Phase+" "+e.Status)
	}
	return out
}

// edgeRoute mounts h at pattern behind the action-log edge, with a as the
// caller, as a remote cell's server mounts its routes.
func edgeRoute(s *Server, pattern string, a controlplane.Access, h http.HandlerFunc) http.Handler {
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), a)))
		})
	}
	mux := http.NewServeMux()
	mux.Handle(pattern, apihttp.Router{Authenticate: auth, Audit: s.withActionLog(nil)}.Route(controlplane.PermFleetAdmin, h))
	return mux
}

func edgeRequest(pattern string) *http.Request {
	method, path, _ := strings.Cut(pattern, " ")
	path = strings.NewReplacer("{id}", "w-1").Replace(path)
	return httptest.NewRequest(method, path, nil)
}

// An InApply call stands in for its apply as the cluster writes it: the
// in-apply event, with the call's id.
func applyHandler(t *testing.T, sink *recordingSink, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		call := cluster.ActionLogCallFrom(r.Context())
		if call == nil {
			t.Error("the handler got no call")
		} else if call.InApply && status < 300 {
			_ = sink.AppendActionLog(r.Context(), call.Event(cluster.ActionLogPhaseInApply))
		}
		w.WriteHeader(status)
	}
}

// TestActionLogEdge: every call on a logged route writes at least one
// event, and all of one call's events share its id:
//   - an InApply call that reaches its apply: the in-apply event and the
//     outcome, exactly 2;
//   - an InApply call that fails before any apply: the outcome alone;
//   - an IntentOutcome call: the intent and the outcome, exactly 2;
//   - an OutcomeOnly call: the outcome alone, with no intent, and its
//     call not stamped InApply (a raft write would log under it);
//   - a call the route refused to a node's certificate (a worker on a
//     fleet route, as nodeCertAccess makes it): one refused event, and
//     none for the customer's own people;
//   - a route that does not log: nothing, and its handler sees no call.
func TestActionLogEdge(t *testing.T) {
	admin := oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	worker := controlplane.NodeAccess("w-1", controlplane.NodeRoleWorker)
	for _, tc := range []struct {
		name    string
		pattern string
		caller  controlplane.Access
		status  int
		want    []string
	}{
		{"an in-apply call that applies", "POST /v1/cluster/nodes/{id}/drain", admin, 200, []string{"in_apply ", "outcome 200"}},
		{"an in-apply call refused by its handler", "POST /v1/cluster/nodes/{id}/drain", admin, 409, []string{"outcome 409"}},
		{"an intent-and-outcome call", "POST /v1/cluster/nodes/{id}/evacuate", admin, 202, []string{"intent ", "outcome 202"}},
		{"an outcome-only call", "POST /v1/cluster/edge-state", admin, 200, []string{"outcome 200"}},
		{"a worker's certificate, refused", "POST /v1/cluster/nodes/{id}/drain", worker, 0, []string{"refused "}},
		{"the customer's people, refused", "POST /v1/cluster/nodes/{id}/drain", tokenAccess(controlplane.FleetTeam, controlplane.RoleViewer), 0, nil},
		{"a read", "GET /v1/cluster/brake", admin, 200, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			s := &Server{logger: discardLogger(), actionLogSink: sink}
			row, _ := routetable.Lookup(routetable.API, tc.pattern)
			h := applyHandler(t, sink, tc.status)
			if !row.ActionLog.Logs() {
				h = func(w http.ResponseWriter, r *http.Request) {
					if cluster.ActionLogCallFrom(r.Context()) != nil {
						t.Error("a route that does not log put a call in the context")
					}
				}
			}
			rec := httptest.NewRecorder()
			edgeRoute(s, tc.pattern, tc.caller, h).ServeHTTP(rec, edgeRequest(tc.pattern))
			events := sink.take()
			var got []string
			for _, e := range events {
				got = append(got, e.Phase+" "+e.Status)
				if e.CallID != events[0].CallID || !strings.HasPrefix(e.CallID, "call_") || e.Route != tc.pattern ||
					e.Target != edgeRequest(tc.pattern).URL.Path || e.Actor == "" || e.ActorKind != string(tc.caller.Principal.Kind) {
					t.Errorf("event %+v does not name the call", e)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("events %q, want %q", got, tc.want)
			}
		})
	}
}

// TestActionLogEdgeNamesTheCall: a fleet ticket's person and signed reason
// go on the event as what Aerol asserts, with the ticket's action; the
// customer's admin gives a reason in a header; two calls never share an id.
func TestActionLogEdgeNamesTheCall(t *testing.T) {
	sink := &recordingSink{}
	s := &Server{logger: discardLogger(), actionLogSink: sink}
	ticket := controlplane.Access{Role: controlplane.RoleAdmin, Fleet: true,
		Principal:   controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:ab12", Name: "ravi"},
		FleetTicket: &controlplane.FleetTicketCall{ID: "ab12", Action: "node.drain", Actor: "ravi", Reason: "disk failing"}}
	const drain = "POST /v1/cluster/nodes/{id}/drain"
	req := edgeRequest(drain)
	req.Header.Set(ActionLogReasonHeader, "ignored: the ticket's reason is signed")
	edgeRoute(s, drain, ticket, applyHandler(t, sink, 200)).ServeHTTP(httptest.NewRecorder(), req)
	first := sink.take()
	if len(first) != 2 {
		t.Fatalf("events %+v", first)
	}
	for _, e := range first {
		if e.Action != "node.drain" || e.AssertedBy != "ravi" || e.Reason != "disk failing" || e.Actor != "ravi (fleet_ticket:ab12)" {
			t.Fatalf("a ticket's event %+v", e)
		}
	}

	admin := oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	const quota = "PUT /v1/teams/{team}/quota"
	req = httptest.NewRequest(http.MethodPut, "/v1/teams/payments/quota", nil)
	req.Header.Set(ActionLogReasonHeader, "  Q1 budget  ")
	edgeRoute(s, quota, admin, applyHandler(t, sink, 200)).ServeHTTP(httptest.NewRecorder(), req)
	second := sink.take()
	if len(second) != 2 || second[0].Action != quota || second[0].Reason != "Q1 budget" || second[0].AssertedBy != "" ||
		second[0].Actor != "ana@acme.com (oidc:okta:00u1)" || second[0].CallID == first[0].CallID {
		t.Fatalf("an admin's events %+v (the ticket's id %s)", second, first[0].CallID)
	}

	for _, tc := range []struct {
		p    controlplane.Principal
		want string
	}{
		{controlplane.Principal{}, "unauthenticated"},
		{controlplane.Principal{ID: "operator"}, "operator"},
		{controlplane.Principal{ID: "operator", Name: "operator"}, "operator"},
	} {
		if got := actionLogActor(tc.p); got != tc.want {
			t.Errorf("actor of %+v = %q, want %q", tc.p, got, tc.want)
		}
	}
}

// TestActionLogEdgeOutcomeOnPanic: a handler that panics still gets its
// outcome (500), and the panic goes on to net/http.
func TestActionLogEdgeOutcomeOnPanic(t *testing.T) {
	sink := &recordingSink{}
	s := &Server{logger: discardLogger(), actionLogSink: sink}
	const evacuate = "POST /v1/cluster/nodes/{id}/evacuate"
	h := edgeRoute(s, evacuate, oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin), func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Fatalf("the panic was not passed on: %v", p)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), edgeRequest(evacuate))
	}()
	if got := strings.Join(sink.phases(), ","); got != "intent ,outcome 500" {
		t.Fatalf("events %q", got)
	}
}

// TestActionLogEdgeWriteFailures: a cell that writes no action log, or not
// yet, costs the call nothing; another failure is only logged.
func TestActionLogEdgeWriteFailures(t *testing.T) {
	const drain = "POST /v1/cluster/nodes/{id}/drain"
	for _, err := range []error{cluster.ErrActionLogOff, cluster.ErrClusterVersion, errors.New("leader lost")} {
		sink := &recordingSink{err: err}
		s := &Server{logger: discardLogger(), actionLogSink: sink}
		rec := httptest.NewRecorder()
		edgeRoute(s, drain, oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin), func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		}).ServeHTTP(rec, edgeRequest(drain))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("%v: the call answered %d", err, rec.Code)
		}
	}
	// No cell at all: nothing to write to.
	s := &Server{logger: discardLogger()}
	s.appendActionLog(context.Background(), cluster.ActionLogEvent{Action: "x"})
}

// TestActionLogEdgeCoversEveryLoggedRoute calls every route a remote cell's
// server mounts, through its whole handler, with the operator token: every
// call on a logged row writes at least one event, all of a call's events
// share its id, an intent-and-outcome call's first event is its intent,
// and a route that does not log writes nothing. The service is nil, so a
// handler that reaches it panics; its outcome is still written.
func TestActionLogEdgeCoversEveryLoggedRoute(t *testing.T) {
	sink := &recordingSink{}
	s := NewServer(discardLogger(), nil, nil, nil, remoteCellConfig(), "pat-token", nil, withActionLogSink(sink))
	h := s.Handler()
	logged, quiet := 0, 0
	for pattern, rh := range registeredRoutes(t, s) {
		if _, tagged := apihttp.RouteOf(rh); !tagged {
			continue
		}
		row, _ := routetable.Lookup(routetable.API, pattern)
		for _, req := range sampleRequests(pattern) {
			req.Header.Set("Authorization", "Bearer pat-token")
			func() {
				defer func() { _ = recover() }()
				h.ServeHTTP(httptest.NewRecorder(), req)
			}()
			events := sink.take()
			if !row.ActionLog.Logs() {
				quiet++
				if len(events) != 0 {
					t.Errorf("%q does not log, but wrote %d events", pattern, len(events))
				}
				continue
			}
			logged++
			switch {
			case len(events) == 0:
				t.Errorf("%q: %s %s wrote no action-log event", pattern, req.Method, req.URL.Path)
			case row.ActionLog == routetable.IntentOutcome && events[0].Phase != cluster.ActionLogPhaseIntent && events[0].Phase != cluster.ActionLogPhaseRefused:
				t.Errorf("%q: first event %q, want the intent", pattern, events[0].Phase)
			}
			for _, e := range events {
				if e.CallID != events[0].CallID || e.Route != pattern {
					t.Errorf("%q: event %+v is not the call's", pattern, e)
				}
			}
		}
	}
	if logged < 40 || quiet < 100 {
		t.Fatalf("%d calls on logged routes, %d on others: the sweep did not reach the routes", logged, quiet)
	}
}

// TestActionLogCustomerPeople: the customer's people are their scoped
// tokens and sign-ins. The cell's operator token is scoped but Aerol's
// (Q1), like the PAT, a node and a fleet ticket.
func TestActionLogCustomerPeople(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    controlplane.Principal
		want bool
	}{
		{"a sign-in", controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: "oidc:okta:00u1"}, true},
		{"a scoped token", controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "ci"}, true},
		{"the operator's token", controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_2", Name: identitywire.OperatorTokenPrefix + "1700000000"}, false},
		{"the PAT", controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator"}, false},
		{"a worker", controlplane.NodeAccess("w-1", controlplane.NodeRoleWorker).Principal, false},
		{"a fleet ticket", controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:ab12"}, false},
	} {
		if got := customerPeople(tc.p); got != tc.want {
			t.Errorf("%s: customerPeople = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestActionLogRefusedTickets goes through the real ticket chain: a fleet
// ticket refused in withAuth, before the edge, writes one refused event
// once its signature verified (Aerol's call), naming what the ticket was
// for and why it was refused. One that did not verify writes none (anyone
// can send those bytes), and neither does a 503 (not now: the fleet
// manager sends a new ticket).
func TestActionLogRefusedTickets(t *testing.T) {
	key := ticketKey(1)
	sink := &recordingSink{}
	cell := newTestCell(remoteCellConfig(key), "srv-a", "srv-a")
	cell.opts = []ServerOption{withActionLogSink(sink)}
	cell.start("srv-a")
	h := cell.handlers["srv-a"]
	const drain, route = "/v1/cluster/nodes/w-1/drain", "POST /v1/cluster/nodes/{id}/drain"
	sign := func(path, action string, k ed25519.PrivateKey, edit func(*fleetticket.Ticket)) (string, fleetticket.Ticket) {
		tk := ticketFor(t, newTicketRequest(http.MethodPost, path, ""), "", action)
		if edit != nil {
			edit(&tk)
		}
		return bearerOf(t, k, tk), tk
	}
	taken, _ := sign(drain, "node.drain", key, nil)
	for _, tc := range []struct {
		name   string
		bearer func() (string, fleetticket.Ticket)
		fence  bool // a new leader: its term fence is ahead
		code   int
		want   string // "phase status", or "" for no event
		action string
	}{
		{"taken", func() (string, fleetticket.Ticket) {
			_, tk := sign(drain, "node.drain", key, nil)
			return taken, tk
		}, false, http.StatusAccepted, "outcome 202", "node.drain"},
		{"a cordon ticket on drain", func() (string, fleetticket.Ticket) { return sign(drain, "node.cordon", key, nil) },
			false, http.StatusForbidden, "refused 403 wrong_action", "node.cordon"},
		{"a ticket for another node", func() (string, fleetticket.Ticket) {
			return sign("/v1/cluster/nodes/w-2/drain", "node.drain", key, nil)
		}, false, http.StatusForbidden, "refused 403 wrong_request", "node.drain"},
		{"expired", func() (string, fleetticket.Ticket) {
			return sign(drain, "node.drain", key, func(tk *fleetticket.Ticket) {
				tk.IssuedAt, tk.ExpiresAt = tk.IssuedAt.Add(-10*time.Minute), tk.IssuedAt.Add(-8*time.Minute)
			})
		}, false, http.StatusUnauthorized, "refused 401 expired", "node.drain"},
		{"for another cell", func() (string, fleetticket.Ticket) {
			return sign(drain, "node.drain", key, func(tk *fleetticket.Ticket) { tk.Cell = "cell-other" })
		}, false, http.StatusUnauthorized, "refused 401 wrong_cell", "node.drain"},
		{"a replay", func() (string, fleetticket.Ticket) {
			_, tk := sign(drain, "node.drain", key, nil)
			return taken, tk
		}, false, http.StatusUnauthorized, "refused 401 replay", "node.drain"},
		{"a key this cell does not hold", func() (string, fleetticket.Ticket) { return sign(drain, "node.drain", ticketKey(2), nil) },
			false, http.StatusUnauthorized, "", ""},
		{"not a ticket", func() (string, fleetticket.Ticket) { return fleetticket.Prefix + "garbage", fleetticket.Ticket{} },
			false, http.StatusUnauthorized, "", ""},
		{"a new leader's fence", func() (string, fleetticket.Ticket) { return sign(drain, "node.drain", key, nil) },
			true, http.StatusServiceUnavailable, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell.since["srv-a"] = time.Now().Add(-time.Hour)
			if tc.fence {
				cell.since["srv-a"] = time.Now()
			}
			bearer, _ := tc.bearer()
			req := newTicketRequest(http.MethodPost, drain, "")
			req.Header.Set("Authorization", "Bearer "+bearer)
			if rec := serveReq(h, req); rec.Code != tc.code {
				t.Fatalf("answered %d %s, want %d", rec.Code, rec.Body.String(), tc.code)
			}
			events := sink.take()
			if tc.want == "" {
				if len(events) != 0 {
					t.Fatalf("wrote %+v", events)
				}
				return
			}
			if len(events) != 1 {
				t.Fatalf("events %+v, want one", events)
			}
			e := events[0]
			if got := e.Phase + " " + e.Status; got != tc.want {
				t.Fatalf("event %q, want %q", got, tc.want)
			}
			if e.Action != tc.action || e.Route != route || e.Target != drain || e.ActorKind != string(controlplane.PrincipalFleetTicket) ||
				!strings.HasPrefix(e.Actor, "Ana Lima") || e.AssertedBy != "Ana Lima <ana@aerol.ai>" || e.Reason != "CHG-42 kernel patch" ||
				!strings.HasPrefix(e.CallID, "call_") {
				t.Fatalf("the event does not name the ticket's call: %+v", e)
			}
		})
	}

	// Copies of one signed ticket, sent again and again: the server's
	// budget, not one raft write each.
	cell.since["srv-a"] = time.Now().Add(-time.Hour)
	if cell.servers["srv-a"].actionLogRefused == nil {
		t.Fatal("a remote cell's server has no budget for refused events")
	}
	budget := newRefusedBudget()
	budget.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	cell.servers["srv-a"].actionLogRefused = budget
	for range actionLogRefusedBurst + 5 {
		req := newTicketRequest(http.MethodPost, drain, "")
		req.Header.Set("Authorization", "Bearer "+taken)
		serveReq(h, req)
	}
	if got := len(sink.take()); got != actionLogRefusedBurst {
		t.Fatalf("a flood of replays wrote %d events", got)
	}
	// Once the budget allows one more, the server first writes how many it
	// dropped, as itself.
	budget.now = func() time.Time { return time.Unix(1_800_000_000, 0).Add(time.Minute) }
	req := newTicketRequest(http.MethodPost, drain, "")
	req.Header.Set("Authorization", "Bearer "+taken)
	serveReq(h, req)
	if got := sink.take(); len(got) != 2 || got[0].Action != cluster.ActionLogRefusedDropped || got[0].Status != "5" ||
		len(got[0].Nodes) != 1 || got[0].Nodes[0] != "srv-a" || got[1].Phase != cluster.ActionLogPhaseRefused {
		t.Fatalf("after the flood: %+v", got)
	}
}

// TestActionLogRefusedBudget: refused events have a budget per server; the
// ones over it are counted, and the next event the server writes, of any
// phase, goes after a marker that says how many. A marker the cell did not
// take is tried again; a server with no budget writes every one.
func TestActionLogRefusedBudget(t *testing.T) {
	ctx := context.Background()
	sink := &recordingSink{}
	now := time.Unix(1_800_000_000, 0)
	budget := newRefusedBudget()
	budget.now = func() time.Time { return now }
	s := &Server{logger: discardLogger(), actionLogSink: sink, actionLogRefused: budget}
	refused := cluster.ActionLogEvent{Phase: cluster.ActionLogPhaseRefused, Action: "node.drain", Actor: "node:w-1", CallID: "call_r"}
	outcome := cluster.ActionLogEvent{Phase: cluster.ActionLogPhaseOutcome, Action: "node.drain", Actor: "operator", CallID: "call_o", Status: "200"}
	marker := func(e cluster.ActionLogEvent, n string) bool {
		return e.Phase == cluster.ActionLogPhaseSystem && e.Action == cluster.ActionLogRefusedDropped &&
			e.Actor == cluster.ActionLogActorSystem && e.Status == n && strings.HasPrefix(e.Reason, n+" refused calls")
	}
	dropped := actionLogRefusedDroppedTotal.Value()
	for range actionLogRefusedBurst + 5 {
		s.appendRefusedActionLog(ctx, refused)
	}
	if got := len(sink.take()); got != actionLogRefusedBurst {
		t.Fatalf("wrote %d refused events, want the burst %d", got, actionLogRefusedBurst)
	}
	if got := actionLogRefusedDroppedTotal.Value() - dropped; got != 5 {
		t.Fatalf("counted %d dropped, want 5", got)
	}

	// The cell takes nothing (a rollout): the count is kept.
	sink.err = cluster.ErrClusterVersion
	s.appendActionLog(ctx, outcome)
	sink.err = nil
	if got := sink.take(); len(got) != 0 {
		t.Fatalf("wrote %+v", got)
	}
	s.appendActionLog(ctx, outcome)
	if got := sink.take(); len(got) != 2 || !marker(got[0], "5") || got[1].CallID != "call_o" {
		t.Fatalf("after the drops: %+v", got)
	}
	s.appendActionLog(ctx, outcome)
	if got := sink.take(); len(got) != 1 {
		t.Fatalf("a second marker: %+v", got)
	}

	// The budget refills one event per actionLogRefusedEvery.
	s.appendRefusedActionLog(ctx, refused)
	now = now.Add(actionLogRefusedEvery)
	s.appendRefusedActionLog(ctx, refused)
	if got := sink.take(); len(got) != 2 || !marker(got[0], "1") || got[1].CallID != "call_r" {
		t.Fatalf("after a refill: %+v", got)
	}

	// The edge's own refusals share the budget.
	budget = newRefusedBudget()
	budget.now = func() time.Time { return now }
	s.actionLogRefused = budget
	const drain = "POST /v1/cluster/nodes/{id}/drain"
	worker := edgeRoute(s, drain, controlplane.NodeAccess("w-1", controlplane.NodeRoleWorker), applyHandler(t, sink, 200))
	for range actionLogRefusedBurst + 5 {
		worker.ServeHTTP(httptest.NewRecorder(), edgeRequest(drain))
	}
	if got := len(sink.take()); got != actionLogRefusedBurst || budget.takeDropped() != 5 {
		t.Fatalf("a worker's retries wrote %d events", got)
	}

	open := &Server{logger: discardLogger(), actionLogSink: sink}
	for range actionLogRefusedBurst + 5 {
		open.appendRefusedActionLog(ctx, refused)
	}
	if got := len(sink.take()); got != actionLogRefusedBurst+5 {
		t.Fatalf("no budget wrote %d", got)
	}
}

// forwardedCallRequest is pattern's request as a server sends it on to
// another with call in its context (cluster.StampForward), from peer's
// certificate with role.
func forwardedCallRequest(pattern string, call *cluster.ActionLogCall, peer, role string) *http.Request {
	req := edgeRequest(pattern)
	req = req.WithContext(cluster.ContextWithActionLogCall(req.Context(), call))
	cluster.StampForward(req, controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator"}})
	req = req.WithContext(context.Background())
	if role != "" {
		req.TLS = peerTLSRole(peer, role)
	}
	return req
}

// TestActionLogForwardedCall: a call another server sent on carries its
// call (cluster.HeaderActionLogCall). The edge takes it only from a
// server's certificate: the handler gets the sender's call, on a logged
// route and on a peer route (a JSON write to the leader), and the edge
// writes none of its own events, which the sender writes. From anything
// else, or unreadable, the header is not the call's.
func TestActionLogForwardedCall(t *testing.T) {
	const drain, write = "POST /v1/cluster/nodes/{id}/drain", "POST " + cluster.PublicInternalAPITokenWritePath
	sent := &cluster.ActionLogCall{ID: "call_sent", Route: drain, Action: "node.drain", Target: "/v1/cluster/nodes/w-1/drain",
		Actor: "operator", ActorKind: string(controlplane.PrincipalOperator), Reason: "disk failing", InApply: true}
	admin := controlplane.NodeAccess("srv-b", controlplane.NodeRoleServer)
	for _, tc := range []struct {
		name     string
		pattern  string
		req      func() *http.Request
		adopted  bool
		outcomes int
	}{
		{"a server's forward", drain, func() *http.Request { return forwardedCallRequest(drain, sent, "srv-b", controlplane.NodeRoleServer) }, true, 0},
		{"a server's JSON write", write, func() *http.Request { return forwardedCallRequest(write, sent, "srv-b", controlplane.NodeRoleServer) }, true, 0},
		{"a worker's", drain, func() *http.Request { return forwardedCallRequest(drain, sent, "w-1", controlplane.NodeRoleWorker) }, false, 1},
		{"no certificate", drain, func() *http.Request { return forwardedCallRequest(drain, sent, "", "") }, false, 1},
		{"unreadable", drain, func() *http.Request {
			req := forwardedCallRequest(drain, sent, "srv-b", controlplane.NodeRoleServer)
			req.Header.Set(cluster.HeaderActionLogCall, "%%%")
			return req
		}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			s := &Server{logger: discardLogger(), actionLogSink: sink}
			var got *cluster.ActionLogCall
			// A server's JSON write to the leader is the server's own call.
			// A drain it sends on carries the caller's credential, so the
			// edge sees that caller: a forward the server spoke for itself
			// would be a tool's call made with the server's own token,
			// which reaches no drain on another node (#2406).
			access := admin
			if tc.pattern == drain {
				access = controlplane.OperatorAccess()
			}
			h := edgeRoute(s, tc.pattern, access, func(w http.ResponseWriter, r *http.Request) {
				got = cluster.ActionLogCallFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})
			h.ServeHTTP(httptest.NewRecorder(), tc.req())
			if tc.adopted != (got != nil && *got == *sent) {
				t.Fatalf("the handler's call %+v", got)
			}
			if events := sink.take(); len(events) != tc.outcomes {
				t.Fatalf("the edge wrote %+v", events)
			}
		})
	}
}

// TestActionLogOneCallAcrossAForward is two servers of a cell, each with
// its edge, through the real peer proxy (cluster.NewPeerForwarder): a
// handler on the follower sends the call to the leader, as the rollout,
// signing, a node gone and templates do (cluster.ForwardHTTP). The call is
// one id: the follower's edge writes the intent (on an intent row) and
// the outcome with the leader's answer, the leader's write logs under
// that id, and the leader's edge writes nothing.
func TestActionLogOneCallAcrossAForward(t *testing.T) {
	for _, tc := range []struct {
		pattern, path string
		want          []string
	}{
		{"POST /v1/cluster/upgrade/signing/start", "/v1/cluster/upgrade/signing/start", []string{"in_apply ", "outcome 200"}},
		{"POST /v1/cluster/upgrade/stop", "/v1/cluster/upgrade/stop", []string{"in_apply ", "outcome 200"}},
		{"POST /v1/cluster/nodes/{id}/gone", "/v1/cluster/nodes/w-9/gone", []string{"intent ", "outcome 200"}},
		{"POST /v1/templates/{id}/rebuild", "/v1/templates/tpl-1/rebuild", []string{"intent ", "outcome 200"}},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			sink := &recordingSink{}
			cell := newTestCell(remoteCellConfig(), "srv-a", "srv-a", "srv-b")
			cell.opts = []ServerOption{withActionLogSink(sink)}
			var leaderCall *cluster.ActionLogCall
			for _, id := range []string{"srv-a", "srv-b"} {
				cell.start(id)
				s := cell.servers[id]
				mux := http.NewServeMux()
				mux.Handle(tc.pattern, s.route(controlplane.PermFleetAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if cell.leader != id {
						cell.forward(id, cluster.Endpoint{NodeID: cell.leader, InternalURL: cell.members[cell.leader].InternalURL}, w, r)
						return
					}
					// The leader's raft write, standing in for its stamped apply.
					leaderCall = cluster.ActionLogCallFrom(r.Context())
					if leaderCall != nil && leaderCall.InApply {
						_ = sink.AppendActionLog(r.Context(), leaderCall.Event(cluster.ActionLogPhaseInApply))
					}
					w.WriteHeader(http.StatusOK)
				})))
				cell.handlers[id] = mux
			}
			req := newTicketRequest(http.MethodPost, tc.path, "")
			req.Header.Set("Authorization", "Bearer pat-token")
			req.RemoteAddr = "127.0.0.1:5000"
			if rec := serveReq(cell.handlers["srv-b"], req); rec.Code != http.StatusOK {
				t.Fatalf("answered %d %s", rec.Code, rec.Body.String())
			}
			events := sink.take()
			var got []string
			for _, e := range events {
				got = append(got, e.Phase+" "+e.Status)
				if e.CallID != events[0].CallID || e.Route != tc.pattern {
					t.Errorf("event %+v is not the call's", e)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("events %q, want %q", got, tc.want)
			}
			if leaderCall == nil || leaderCall.ID != events[0].CallID || len(cell.forwards) != 1 {
				t.Fatalf("the leader's handler had %+v, forwards %v", leaderCall, cell.forwards)
			}
		})
	}
}

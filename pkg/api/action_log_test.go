package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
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
//   - a call refused to Aerol's credential: one refused event, and none
//     for the customer's own people;
//   - a route that does not log: nothing, and its handler sees no call.
func TestActionLogEdge(t *testing.T) {
	admin := oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	operatorViewer := tokenAccess(controlplane.FleetTeam, controlplane.RoleViewer)
	operatorViewer.Principal = controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator"}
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
		{"Aerol's credential, refused", "POST /v1/cluster/nodes/{id}/drain", operatorViewer, 0, []string{"refused "}},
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

package v1

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// mintHarness is a cell's server that takes links, with a real service,
// store and token authenticator behind the real v1 routes. The bearer
// "person" is the caller person; any other bearer is an API token the
// service made.
type mintHarness struct {
	t    *testing.T
	mux  *http.ServeMux
	stub *enrollStub
}

func newMintHarness(t *testing.T, person controlplane.Access) *mintHarness {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{IdentityEnabled: true, PATToken: "pat"}, logger, st, nil, nil, nil, nil, nil, nil)
	stub := newEnrollStub()
	stub.links = true
	svc.AttachCluster(stub)
	tokens := identity.NewTokenAuthenticator(svc.APITokenLookup(), logger)
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			a := person
			if bearer != "person" {
				acc, matched, err := tokens.Authenticate(r, bearer)
				if !matched || err != nil {
					http.Error(w, "unauthenticated", http.StatusUnauthorized)
					return
				}
				a = acc
			}
			next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), a)))
		})
	}})
	return &mintHarness{t: t, mux: mux, stub: stub}
}

func (h *mintHarness) call(bearer, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	return rec
}

// mint makes an admin token for team * named name as bearer, and returns
// its secret, or "" with the answer's status.
func (h *mintHarness) mint(bearer, name string) (string, int) {
	rec := h.call(bearer, http.MethodPost, "/v1/tokens", `{"name":"`+name+`","role":"admin","team":"*","expires_in":"1d"}`)
	var created models.CreatedAPIToken
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	return created.Token, rec.Code
}

// serverToken asks for a server join token as bearer and reports the
// answer, with the role the cluster was asked for ("" for none).
func (h *mintHarness) serverToken(bearer string) (*httptest.ResponseRecorder, string) {
	h.stub.createReq.Role = ""
	rec := h.call(bearer, http.MethodPost, "/v1/cluster/join-tokens", `{"role":"server","ttl":"1h"}`)
	return rec, h.stub.createReq.Role
}

// A sign-in or a Kubernetes user, refused a server join token on a cell
// that takes links, cannot get one by making an API token first: an admin
// token for team * it makes is refused too, and neither it nor that token
// may make one with the operator's name. (The round-2 review's probe of
// #1965, kept as a regression test.)
func TestRefusedKindsCannotMintAPassingToken(t *testing.T) {
	for _, kind := range []controlplane.PrincipalKind{controlplane.PrincipalOIDC, controlplane.PrincipalKubernetes} {
		t.Run(string(kind), func(t *testing.T) {
			h := newMintHarness(t, fleetAdminAs(kind))
			if rec, role := h.serverToken("person"); rec.Code != http.StatusForbidden || role != "" {
				t.Fatalf("its own server token call: %d %s (cluster asked for %q)", rec.Code, rec.Body.String(), role)
			}
			if tok, code := h.mint("person", identitywire.OperatorTokenPrefix+"1"); code != http.StatusForbidden || tok != "" {
				t.Fatalf("it made a token with the operator's name: %d", code)
			}
			minted, code := h.mint("person", "laptop")
			if code != http.StatusCreated || minted == "" {
				t.Fatalf("an admin token for team *: %d", code)
			}
			if rec, role := h.serverToken(minted); rec.Code != http.StatusForbidden || role != "" || !strings.Contains(rec.Body.String(), "takes links") {
				t.Fatalf("the token it made got a server join token: %d %s (cluster asked for %q)", rec.Code, rec.Body.String(), role)
			}
			if tok, code := h.mint(minted, identitywire.OperatorTokenPrefix+"2"); code != http.StatusForbidden || tok != "" {
				t.Fatalf("the token it made made one with the operator's name: %d", code)
			}
			rec := h.call(minted, http.MethodPost, "/v1/cluster/join-tokens", `{"role":"worker"}`)
			if rec.Code != http.StatusCreated || h.stub.createReq.Role != "worker" {
				t.Fatalf("a worker token: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// The Kubernetes operator's path on a cell that takes links, as its
// controller calls it: it makes its first token with the PAT
// (operator_token.go, named aerolvm-operator-<time>, admin, team *),
// rotates it with that token, and mints each server pod's join token with
// the current one (identity.go, aerolapi MintJoinToken). Each step works;
// the PAT, its fallback, works too.
func TestOperatorTokenMintsServerJoinTokensOnALinkCell(t *testing.T) {
	h := newMintHarness(t, joinOperator())
	first, code := h.mint("person", identitywire.OperatorTokenPrefix+"1766534400000000000")
	if code != http.StatusCreated || first == "" {
		t.Fatalf("the PAT makes the operator's first token: %d", code)
	}
	next, code := h.mint(first, identitywire.OperatorTokenPrefix+"1766538000000000000")
	if code != http.StatusCreated || next == "" {
		t.Fatalf("the operator's token makes its successor: %d", code)
	}
	if tok, code := h.mint(next, "not-the-operator"); code != http.StatusForbidden || tok != "" {
		t.Fatalf("the operator's token made a token of another name: %d", code)
	}
	for name, bearer := range map[string]string{"first": first, "successor": next, "PAT": "person"} {
		rec := h.call(bearer, http.MethodPost, "/v1/cluster/join-tokens", `{"role":"server","ttl":"10m0s","reusable":false,"created_by":"aerolvm-operator:srv-1"}`)
		if rec.Code != http.StatusCreated || h.stub.createReq.Role != "server" {
			t.Fatalf("%s: server join token %d %s", name, rec.Code, rec.Body.String())
		}
		h.stub.createReq.Role = ""
	}
}

// The join-token handler's own wall for a fleet ticket, apart from the
// edge and the route table (the harness hands the caller straight to the
// routes). On a cell that takes links, a ticket gets a server join token
// only when its action is cluster.server-join-token: a ticket for another
// action is refused even if a row change let it reach the handler. A
// ticket never gets a worker or gateway token, on any cell: its action
// says "server join token", and the record must not say what did not
// happen. Nothing is asked of the cluster for a refusal.
func TestFleetTicketJoinTokenWall(t *testing.T) {
	ticket := func(action string) controlplane.Access {
		return controlplane.FleetTicketAccess(controlplane.FleetTicketCall{ID: "0123456789abcdef0123456789abcdef", Action: action, Actor: "Ana Lima"}, time.Now().Add(time.Minute))
	}
	for _, tc := range []struct {
		name   string
		action string
		links  bool
		role   string
		want   int
		why    string
	}{
		{"server token, link cell", routetable.ServerJoinTokenAction, true, "server", http.StatusCreated, ""},
		{"server token, another action, link cell", "node.drain", true, "server", http.StatusForbidden, "or a fleet ticket"},
		{"server token, no action, link cell", "", true, "server", http.StatusForbidden, "or a fleet ticket"},
		{"worker token, link cell", routetable.ServerJoinTokenAction, true, "worker", http.StatusForbidden, "makes a server join token only"},
		{"gateway token, link cell", routetable.ServerJoinTokenAction, true, " Ingress ", http.StatusForbidden, "makes a server join token only"},
		{"no role, link cell", routetable.ServerJoinTokenAction, true, "", http.StatusForbidden, "makes a server join token only"},
		{"worker token, no links", routetable.ServerJoinTokenAction, false, "worker", http.StatusForbidden, "makes a server join token only"},
		{"server token in capitals, link cell", routetable.ServerJoinTokenAction, true, "SERVER", http.StatusCreated, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMintHarness(t, ticket(tc.action))
			h.stub.links = tc.links
			h.stub.createReq.Role = "untouched"
			rec := h.call("person", http.MethodPost, "/v1/cluster/join-tokens", `{"role":"`+tc.role+`","ttl":"10m0s"}`)
			made := h.stub.createReq.Role != "untouched"
			if rec.Code != tc.want || made != (tc.want == http.StatusCreated) {
				t.Fatalf("%d %s (cluster asked: %v)", rec.Code, rec.Body.String(), made)
			}
			if tc.why != "" && !strings.Contains(rec.Body.String(), tc.why) {
				t.Fatalf("refusal %s, want it to say %q", rec.Body.String(), tc.why)
			}
		})
	}
	// The wall's list, kind by kind: a ticket with no ticket attached is no
	// ticket.
	bare := ticket(routetable.ServerJoinTokenAction)
	bare.FleetTicket = nil
	if linkCellServerTokenCaller(bare) {
		t.Fatal("a fleet ticket principal with no ticket passed the wall")
	}
}

// catchingUpStub is a server right after a start, before its FSM has
// applied the log: it does not know a worker admitted meanwhile.
type catchingUpStub struct{ *enrollStub }

func (c *catchingUpStub) PlacementViewCaughtUp() bool { return false }

// A node write by the enrollment credential, on a server still catching
// up, answers 503 with Retry-After for a node it does not know, never 404:
// the operator takes a delete's 404 as done, and an evacuate's as nothing
// to move. A node it knows is still allowed (the handler keeps its own
// guards), and a server still refused. Reads do not change. (The round-2
// review's probe of #1965, kept as a regression test.)
func TestEnrollmentNodeWritesWhileCatchingUp(t *testing.T) {
	mux := joinRoutesMux(t, &catchingUpStub{newEnrollStub()}, enrollmentCaller())
	writes := []struct{ method, path, body string }{
		{http.MethodDelete, "/v1/cluster/nodes/%s", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/cordon", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/evacuate", `{}`},
		{http.MethodPost, "/v1/cluster/nodes/%s/gone", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/upgrade-prepare", `{"op":"x"}`},
	}
	for _, tc := range []struct {
		id   string
		want int // 0: through the route table to the handler
	}{
		{"pod-7", http.StatusServiceUnavailable},
		{"srv-1", http.StatusForbidden},
		{"wkr-1", 0},
	} {
		for _, c := range writes {
			path := strings.Replace(c.path, "%s", tc.id, 1)
			rec := serveRecovered(mux, c.method, path, c.body)
			switch {
			case tc.want == http.StatusServiceUnavailable:
				if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "catching up") {
					t.Errorf("%s %s: %d %q %s", c.method, path, rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
				}
			case tc.want == http.StatusForbidden:
				if !isEnrollmentRefusal(rec) {
					t.Errorf("%s %s: %d %s", c.method, path, rec.Code, rec.Body.String())
				}
			case isEnrollmentRefusal(rec) || strings.TrimSpace(rec.Body.String()) == `{"error":"not found"}` || strings.Contains(rec.Body.String(), "catching up"):
				t.Errorf("%s %s: %d %s", c.method, path, rec.Code, rec.Body.String())
			}
		}
	}
	if rec := serveRecovered(mux, http.MethodGet, "/v1/cluster/nodes/pod-7", ""); isEnrollmentRefusal(rec) || strings.Contains(rec.Body.String(), "catching up") {
		t.Errorf("a read on a server catching up: %d %s", rec.Code, rec.Body.String())
	}
}

// enrollDetailStub is enrollStub that reads nodes and keeps the sandbox ID
// limit it was asked for.
type enrollDetailStub struct {
	*enrollStub
	limit int
}

func (c *enrollDetailStub) NodeDetail(_ context.Context, _ string, limit int) (cluster.NodeDetail, error) {
	c.limit = limit
	return cluster.NodeDetail{}, nil
}

// A node read by the enrollment credential never lists the sandboxes on
// the node: the remote operator does not ask for them, so ?sandboxes= is
// dropped for it. An admin still gets them.
func TestEnrollmentNodeReadHasNoSandboxIDs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		caller controlplane.Access
		want   int
	}{
		{"enrollment", enrollmentCaller(), 0},
		{"admin", joinOperator(), 50},
	} {
		stub := &enrollDetailStub{enrollStub: newEnrollStub(), limit: -1}
		rec := serveRecovered(joinRoutesMux(t, stub, tc.caller), http.MethodGet, "/v1/cluster/nodes/wkr-1?sandboxes=50", "")
		if rec.Code != http.StatusOK || stub.limit != tc.want {
			t.Errorf("%s: %d %s, limit %d, want %d", tc.name, rec.Code, rec.Body.String(), stub.limit, tc.want)
		}
	}
}

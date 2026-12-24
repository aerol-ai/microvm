package v1

import (
	"context"
	"encoding/json"
	"errors"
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

// enrollNodeWrites are the five node writes the enrollment credential may
// send; %s is the node id.
var enrollNodeWrites = []struct{ method, path, body string }{
	{http.MethodDelete, "/v1/cluster/nodes/%s", ""},
	{http.MethodPost, "/v1/cluster/nodes/%s/cordon", ""},
	{http.MethodPost, "/v1/cluster/nodes/%s/evacuate", `{}`},
	{http.MethodPost, "/v1/cluster/nodes/%s/gone", ""},
	{http.MethodPost, "/v1/cluster/nodes/%s/upgrade-prepare", `{"op":"x"}`},
}

// A node write by the enrollment credential, on a server still catching
// up, answers 503 with Retry-After for a node it does not know, never 404:
// the operator takes a delete's 404 as done, and an evacuate's as nothing
// to move. A node it knows is still allowed (the handler keeps its own
// guards), and a server still refused. Reads do not change. (The round-2
// review's probe of #1965, kept as a regression test.)
func TestEnrollmentNodeWritesWhileCatchingUp(t *testing.T) {
	mux := joinRoutesMux(t, &catchingUpStub{newEnrollStub()}, enrollmentCaller())
	writes := enrollNodeWrites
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

// leaderAskStub is a caught-up follower: its own copy does not know pod-*
// nodes, and the raft leader answers view (or err) for any node it is
// asked about. asked keeps the ids it was asked for.
type leaderAskStub struct {
	*enrollStub
	view  cluster.EnrollmentNodeView
	err   error
	asked []string
}

func (c *leaderAskStub) PlacementViewCaughtUp() bool { return true }

func (c *leaderAskStub) LeaderEnrollmentNode(_ context.Context, id string) (cluster.EnrollmentNodeView, error) {
	c.asked = append(c.asked, id)
	return c.view, c.err
}

// A caught-up follower that does not know a node asks the raft leader's
// copy before it answers a node write 404: its own copy can trail the
// leader's, and the operator takes the 404 as done. (The round-3 review's
// probe of #1965, kept as a regression test.) A leader that cannot be
// asked is a 503; an older leader without the read leaves the 404, as
// before. A known node and a server are answered from the follower's own
// copy, with no call.
func TestEnrollmentNodeWriteAsksTheLeader(t *testing.T) {
	for _, tc := range []struct {
		name string
		view cluster.EnrollmentNodeView
		err  error
		want int // 0: through the route table to the handler
	}{
		{"the leader knows it as a worker", cluster.EnrollmentNodeView{WorkerOrGateway: true}, nil, 0},
		{"the leader does not know it either", cluster.EnrollmentNodeView{}, nil, http.StatusNotFound},
		{"the leader knows it as a server", cluster.EnrollmentNodeView{MayBeServer: true}, nil, http.StatusForbidden},
		{"a server comes first", cluster.EnrollmentNodeView{MayBeServer: true, WorkerOrGateway: true}, nil, http.StatusForbidden},
		{"no leader to ask", cluster.EnrollmentNodeView{}, cluster.ErrNotLeader, http.StatusServiceUnavailable},
		{"the leader call failed", cluster.EnrollmentNodeView{WorkerOrGateway: true}, errors.New("cluster: leader enrollment node read: status 500"), http.StatusServiceUnavailable},
		{"an older leader without the read", cluster.EnrollmentNodeView{}, cluster.ErrLeaderLacksEnrollmentRead, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &leaderAskStub{enrollStub: newEnrollStub(), view: tc.view, err: tc.err}
			mux := joinRoutesMux(t, stub, enrollmentCaller())
			for _, c := range enrollNodeWrites {
				path := strings.Replace(c.path, "%s", "pod-9", 1)
				rec := serveRecovered(mux, c.method, path, c.body)
				body := rec.Body.String()
				switch tc.want {
				case http.StatusNotFound:
					if rec.Code != http.StatusNotFound || strings.TrimSpace(body) != `{"error":"not found"}` {
						t.Errorf("%s %s: %d %s", c.method, path, rec.Code, body)
					}
				case http.StatusForbidden:
					if !isEnrollmentRefusal(rec) {
						t.Errorf("%s %s: %d %s", c.method, path, rec.Code, body)
					}
				case http.StatusServiceUnavailable:
					if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || !strings.Contains(body, "could not check the node with the cluster leader") {
						t.Errorf("%s %s: %d %q %s", c.method, path, rec.Code, rec.Header().Get("Retry-After"), body)
					}
				default:
					if isEnrollmentRefusal(rec) || strings.TrimSpace(body) == `{"error":"not found"}` || strings.Contains(body, "cluster leader") {
						t.Errorf("%s %s: %d %s", c.method, path, rec.Code, body)
					}
				}
			}
			if len(stub.asked) != len(enrollNodeWrites) || stub.asked[0] != "pod-9" {
				t.Fatalf("the leader was asked about %v", stub.asked)
			}
			stub.asked = nil
			for _, id := range []string{"wkr-1", "srv-1"} {
				serveRecovered(mux, http.MethodDelete, "/v1/cluster/nodes/"+id, "")
			}
			if len(stub.asked) != 0 {
				t.Fatalf("a node the follower knows was asked of the leader: %v", stub.asked)
			}
		})
	}
}

// leaderSideStub is enrollStub as the server a follower asks: leader names
// the raft leader, self this server. catchingUp is a server that has not
// yet applied its log after a restart; notReady is a leader whose term's
// barrier has not returned (cluster.LeaderReadGate).
type leaderSideStub struct {
	*enrollStub
	leader, self string
	catchingUp   bool
	notReady     bool
}

func (c *leaderSideStub) Leader() string              { return c.leader }
func (c *leaderSideStub) SelfNodeID() string          { return c.self }
func (c *leaderSideStub) PlacementViewCaughtUp() bool { return !c.catchingUp }
func (c *leaderSideStub) LeaderReadReady(context.Context) error {
	if c.notReady {
		return cluster.ErrLeaderReadNotReady
	}
	return nil
}

// The leader's side of the check answers from its own copy, and only while
// it is the leader; it never answers 404, which the asker takes for an
// older leader without the read.
func TestInternalEnrollmentNodeAnswersOnlyOnTheLeader(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serve := func(c cluster.Client, id string) *httptest.ResponseRecorder {
		svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		svc.AttachCluster(c)
		h := &handlers{deps: Deps{Service: svc, Logger: logger}}
		req := httptest.NewRequest(http.MethodGet, cluster.PublicInternalEnrollmentNodePath+"x", nil)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.clusterInternalEnrollmentNode(rec, req)
		return rec
	}
	leader := &leaderSideStub{enrollStub: newEnrollStub(), leader: "srv-0", self: "srv-0"}
	for id, want := range map[string]cluster.EnrollmentNodeView{
		"srv-1":   {MayBeServer: true},
		"wkr-1":   {WorkerOrGateway: true},
		" gw-2 ":  {WorkerOrGateway: true},
		"pod-9":   {},
		"made-up": {},
	} {
		rec := serve(leader, id)
		var got cluster.EnrollmentNodeView
		if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || got != want {
			t.Errorf("leader, %q: %d %s, want %+v", id, rec.Code, rec.Body.String(), want)
		}
	}
	for name, tc := range map[string]struct {
		c    cluster.Client
		id   string
		code int
		text string
	}{
		"a follower": {&leaderSideStub{enrollStub: newEnrollStub(), leader: "srv-0", self: "srv-2"}, "pod-9", http.StatusServiceUnavailable, "not leader"},
		"no leader":  {&leaderSideStub{enrollStub: newEnrollStub(), self: "srv-2"}, "pod-9", http.StatusServiceUnavailable, "not leader"},
		// A leader that restarted and won the election before applying its
		// log may not hold a worker admitted just before: "unknown" from it
		// would reach the operator as a 404 (round 4 of the #1965 review).
		"a leader not caught up": {&leaderSideStub{enrollStub: newEnrollStub(), leader: "srv-0", self: "srv-0", catchingUp: true}, "wkr-1", http.StatusServiceUnavailable, "catching up"},
		// A follower that won the election before it applied a worker the
		// old leader admitted: its "unknown" waits for its term's barrier.
		"a leader not ready":         {&leaderSideStub{enrollStub: newEnrollStub(), leader: "srv-0", self: "srv-0", notReady: true}, "wkr-1", http.StatusServiceUnavailable, "election"},
		"a node that cannot tell":    {newJoinStub(), "pod-9", http.StatusServiceUnavailable, "not a cluster server"},
		"an empty id":                {leader, " ", http.StatusBadRequest, "invalid node id"},
		"an id longer than any node": {leader, strings.Repeat("a", enrollNodeIDMaxBytes+1), http.StatusBadRequest, "invalid node id"},
	} {
		if rec := serve(tc.c, tc.id); rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.text) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

// Every spelling near the operator's name either fails to create or makes
// a token the link-cell wall refuses: create and the wall use the same
// exact-case check (identitywire.IsOperatorTokenName), so a case variant an
// admin may make is an ordinary name to both. (The round-3 review's probe
// of #1965, kept as a regression test: a wall that lower-cased the name
// gave AEROLVM-OPERATOR-1, made by an SSO admin, a server join token.)
func TestOperatorNameVariantsNeverPassTheWall(t *testing.T) {
	h := newMintHarness(t, fleetAdminAs(controlplane.PrincipalOIDC))
	for _, tc := range []struct {
		name   string
		create int
	}{
		{"AEROLVM-OPERATOR-1", http.StatusCreated},
		{"Aerolvm-operator-2", http.StatusCreated},
		{" aerolvm-operator-3", http.StatusForbidden}, // trimmed: the kept name
		{"aerolvm-operator-4 ", http.StatusForbidden},
		{"\taerolvm-operator-5", http.StatusForbidden},
		{"aerolvm\u2010operator-6", http.StatusBadRequest}, // Unicode hyphen
		{"aerolvm\uff0doperator-7", http.StatusBadRequest}, // full-width hyphen
		{"\u0430erolvm-operator-8", http.StatusBadRequest}, // Cyrillic a
		{"aerolvm-operator-", http.StatusForbidden},
		{"aerolvm_operator-9", http.StatusCreated},
		{"aerolvm-operator-10\u200b", http.StatusBadRequest}, // zero-width space
	} {
		body, _ := json.Marshal(map[string]string{"name": tc.name, "role": "admin", "team": "*", "expires_in": "1d"})
		rec := h.call("person", http.MethodPost, "/v1/tokens", string(body))
		if rec.Code != tc.create {
			t.Errorf("create %q: %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.create)
			continue
		}
		if rec.Code != http.StatusCreated {
			continue
		}
		var created models.CreatedAPIToken
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Token == "" {
			t.Fatalf("create %q: %v %s", tc.name, err, rec.Body.String())
		}
		if st, role := h.serverToken(created.Token); st.Code != http.StatusForbidden || role != "" || !strings.Contains(st.Body.String(), "takes links") {
			t.Errorf("%q (stored %q) on a link cell: server join token %d %s (cluster asked %q)", tc.name, created.Name, st.Code, st.Body.String(), role)
		}
	}
	plain, code := h.mint("person", "plain-admin")
	if code != http.StatusCreated {
		t.Fatalf("plain mint: %d", code)
	}
	if _, code := h.mint(plain, "aerolvm-operator-11"); code != http.StatusForbidden {
		t.Fatalf("a token an SSO admin made named an operator token: %d", code)
	}
}

// The servers record which token made each one (created_by): the admin
// token's principal id (identitywire.AdminTokenCreator) for one it made,
// else the id of the token that made it. The operator's sweep reads it to
// revoke a chain grown from a stolen token (operator/internal/controller
// operator_token.go). The round-3 review's 4-deep branch: admin token ->
// t1 -> t2 -> t3 -> t5, and t1 -> t4.
func TestOperatorTokenChainRecordsEachParent(t *testing.T) {
	h := newMintHarness(t, controlplane.OperatorAccess())
	mint := func(bearer, name string) string {
		t.Helper()
		secret, code := h.mint(bearer, name)
		if code != http.StatusCreated {
			t.Fatalf("mint %s: %d", name, code)
		}
		return secret
	}
	t1 := mint("person", "aerolvm-operator-1")
	t2 := mint(t1, "aerolvm-operator-2")
	t3 := mint(t2, "aerolvm-operator-3")
	mint(t1, "aerolvm-operator-4")
	mint(t3, "aerolvm-operator-5")
	rec := h.call("person", http.MethodGet, "/v1/tokens", "")
	var list models.APITokenList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("list: %d %v", rec.Code, err)
	}
	ids, parents := map[string]string{}, map[string]string{}
	for _, tk := range list.Tokens {
		ids[tk.Name], parents[tk.Name] = tk.ID, tk.CreatedBy
	}
	for name, parent := range map[string]string{
		"aerolvm-operator-1": identitywire.AdminTokenCreator,
		"aerolvm-operator-2": ids["aerolvm-operator-1"],
		"aerolvm-operator-3": ids["aerolvm-operator-2"],
		"aerolvm-operator-4": ids["aerolvm-operator-1"],
		"aerolvm-operator-5": ids["aerolvm-operator-3"],
	} {
		if parent == "" || parents[name] != parent {
			t.Errorf("%s created_by %q, want %q", name, parents[name], parent)
		}
	}
}

package v1

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// enrollmentCaller is the enrollment credential: an API token on every
// team with role enrollment.
func enrollmentCaller() controlplane.Access {
	return controlplane.TokenAccess("tok_enr", "cell-1-enrollment", controlplane.RoleEnrollment, controlplane.FleetTeam, time.Now().Add(time.Hour))
}

// fleetAdminToken is an admin API token for team * that is not the
// operator's: any admin may make one, so on a cell that takes links it
// gets no server join token.
func fleetAdminToken() controlplane.Access {
	return controlplane.TokenAccess("tok_adm", "fleet-admin", controlplane.RoleAdmin, controlplane.FleetTeam, time.Now().Add(time.Hour))
}

// operatorToken is the Kubernetes operator's own API token, named as the
// operator names it (an aerolvm-operator- prefix and a time): admin, team
// *. Only the PAT or an operator token can make one with that name.
func operatorToken() controlplane.Access {
	return controlplane.TokenAccess("tok_op", identitywire.OperatorTokenPrefix+"1766534400000000000", controlplane.RoleAdmin, controlplane.FleetTeam, time.Now().Add(time.Hour))
}

// teamAdminToken is an admin API token for one team: the strongest token a
// customer holds on a cell that takes links.
func teamAdminToken() controlplane.Access {
	return controlplane.TokenAccess("tok_team", "acme-admin", controlplane.RoleAdmin, "acme", time.Now().Add(time.Hour))
}

// fleetAdminAs is a fleet admin of kind: the strongest that kind of caller
// could be, so a refusal is the kind's alone.
func fleetAdminAs(kind controlplane.PrincipalKind) controlplane.Access {
	return controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin, Principal: controlplane.Principal{Kind: kind, ID: string(kind) + ":alice"}}
}

// enrollStub is a server's cluster for these tests: srv-* are the cell's
// servers, wkr-* and gw-* its gateways and workers, and any other ID a node
// it does not know. links says whether it takes links from gateways.
type enrollStub struct {
	*joinStubCluster
	links bool
}

func (c *enrollStub) ServesLink() bool { return c.links }

func (c *enrollStub) NodeMayBeServer(id string) bool {
	id = strings.TrimSpace(id)
	return id == "" || strings.HasPrefix(id, "srv-")
}

func (c *enrollStub) NodeIsWorkerOrGateway(id string) bool {
	id = strings.TrimSpace(id)
	return !c.NodeMayBeServer(id) && (strings.HasPrefix(id, "wkr-") || strings.HasPrefix(id, "gw-"))
}

func newEnrollStub() *enrollStub { return &enrollStub{joinStubCluster: newJoinStub()} }

// The join-token grant reads the role as CreateJoinToken will: trimmed,
// lower case, empty is worker, the last of repeated keys, keys in any case.
// It allows a worker and a gateway token only, and it leaves the body for
// the handler exactly as it came.
func TestEnrollJoinTokenGrant(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"role":"worker"}`, true},
		{`{"role":"ingress","ttl":"1h"}`, true},
		{`{}`, true},
		{`{"role":""}`, true},
		{`{"role":" Worker "}`, true},
		{`{"role":"INGRESS"}`, true},
		{`{"role":"server","role":"worker"}`, true},
		{`{"role":"server"}`, false},
		{`{"role":"SERVER"}`, false},
		{`{"role":" server\n"}`, false},
		{`{"ROLE":"server"}`, false},
		{`{"Role":"server","role":"Server"}`, false},
		{`{"role":"worker","role":"server"}`, false},
		{`{"role":"ſerver"}`, false},
		{`{"role":"mixed"}`, false},
		{`{"role":"worker,server"}`, false},
		{`{"role":1}`, false},
		{`{"role":"worker"} {"role":"server"}`, false},
		{`not json`, false},
		{``, false},
		{`{"role":"worker","pad":"` + strings.Repeat("a", int(apihttp.MaxJSONBodyBytes)) + `"}`, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/cluster/join-tokens", strings.NewReader(tc.body))
		if got := enrollJoinToken(r, enrollmentCaller()) == apihttp.EnrollmentAllowed; got != tc.want {
			t.Errorf("%.60q: grant = %v, want %v", tc.body, got, tc.want)
		}
		left, _ := io.ReadAll(r.Body)
		if len(tc.body) <= int(apihttp.MaxJSONBodyBytes) && string(left) != tc.body {
			t.Errorf("%.60q: the handler would read %.60q", tc.body, left)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/cluster/join-tokens", nil)
	r.Body = nil
	if enrollJoinToken(r, enrollmentCaller()) != apihttp.EnrollmentRefused {
		t.Fatal("a request with no body is granted")
	}
	r = httptest.NewRequest(http.MethodPost, "/v1/cluster/join-tokens", io.NopCloser(failingReader{}))
	if enrollJoinToken(r, enrollmentCaller()) != apihttp.EnrollmentRefused {
		t.Fatal("a body that fails to read is granted")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// The reviewer's probe, kept as a regression test: the enrollment
// credential asks for a server join token and is refused before the
// cluster sees the call, in every spelling the token code would accept.
// The worker and gateway tokens it needs still work.
func TestEnrollmentCredentialCannotMintServerJoinToken(t *testing.T) {
	for _, body := range []string{
		`{"role":"server","ttl":"1h"}`,
		`{"role":"SERVER"}`,
		`{"role":"  Server  "}`,
		`{"role":"worker","role":"server"}`,
		`{"Role":"server"}`,
	} {
		stub := newEnrollStub()
		rec := serveBody(joinRoutesMux(t, stub, enrollmentCaller()), http.MethodPost, "/v1/cluster/join-tokens", body)
		if rec.Code != http.StatusForbidden || stub.createReq.Role != "" {
			t.Fatalf("%s: %d %s (cluster asked for %q)", body, rec.Code, rec.Body.String(), stub.createReq.Role)
		}
		if !strings.Contains(rec.Body.String(), "role enrollment cannot fleet.admin") {
			t.Fatalf("%s: refusal %s", body, rec.Body.String())
		}
	}
	for body, role := range map[string]string{`{"role":"worker"}`: "worker", `{"role":"ingress"}`: "ingress", `{}`: ""} {
		stub := newEnrollStub()
		rec := serveBody(joinRoutesMux(t, stub, enrollmentCaller()), http.MethodPost, "/v1/cluster/join-tokens", body)
		if rec.Code != http.StatusCreated || stub.createReq.Role != role || stub.createReq.CreatedBy != "tok_enr" {
			t.Fatalf("%s: %d %s (cluster asked for %+v)", body, rec.Code, rec.Body.String(), stub.createReq)
		}
	}
	// The other join-token routes, and every other way to a server seat,
	// stay closed to it.
	for _, call := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/cluster/join-tokens", ""},
		{http.MethodDelete, "/v1/cluster/join-tokens/abcdef", ""},
		{http.MethodPost, "/v1/cluster/adopt", `{}`},
		{http.MethodPost, "/v1/cluster/internal/ca-key", `{}`},
		{http.MethodPost, "/v1/cluster/internal/join/write", `{}`},
	} {
		stub := newEnrollStub()
		if rec := serveBody(joinRoutesMux(t, stub, enrollmentCaller()), call.method, call.path, call.body); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s = %d %s", call.method, call.path, rec.Code, rec.Body.String())
		}
	}
}

// The second wall: the join-token handler itself refuses a server token to
// the enrollment credential, and on an orchestrator to any call that came
// over the link, an admin's included. On a node that takes links, a direct
// call gets one only with a fleet credential: the admin token, a server's
// certificate, or the operator's own API token. Any other API token (one
// for team * included), a sign-in, a Kubernetes user and the managed
// provider are refused there,
// and still get one on a cell that takes no links. These run the handler
// without the route table, so a grant that wrongly let a server token
// through is still caught.
func TestServerJoinTokenCallerWall(t *testing.T) {
	overLink := func(r *http.Request) *http.Request { return r.WithContext(cluster.ContextArrivedOverLink(r.Context())) }
	direct := func(r *http.Request) *http.Request { return r }
	const linkCell, flatCell = true, false
	for _, tc := range []struct {
		name   string
		caller controlplane.Access
		via    func(*http.Request) *http.Request
		links  bool
		role   string
		want   int
		why    string
	}{
		{"enrollment, server", enrollmentCaller(), direct, linkCell, "server", http.StatusForbidden, "enrollment credential"},
		{"enrollment, server, over the link", enrollmentCaller(), overLink, linkCell, "Server", http.StatusForbidden, "enrollment credential"},
		{"enrollment, server, no links", enrollmentCaller(), direct, flatCell, "server", http.StatusForbidden, "enrollment credential"},
		{"fleet token over the link, server", fleetAdminToken(), overLink, linkCell, "server", http.StatusForbidden, "came over the link"},
		{"operator over the link, server", joinOperator(), overLink, linkCell, " SERVER", http.StatusForbidden, "came over the link"},
		{"fleet token over the link, worker", fleetAdminToken(), overLink, linkCell, "worker", http.StatusCreated, ""},
		{"enrollment, ingress", enrollmentCaller(), direct, linkCell, "ingress", http.StatusCreated, ""},
		// A cell that takes links: Aerol's fleet credentials only.
		{"operator on a link cell, server", joinOperator(), direct, linkCell, "server", http.StatusCreated, ""},
		{"operator token on a link cell, server", operatorToken(), direct, linkCell, "server", http.StatusCreated, ""},
		{"fleet token not the operator's on a link cell, server", fleetAdminToken(), direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"operator name for one team on a link cell, server", controlplane.TokenAccess("tok_op2", identitywire.OperatorTokenPrefix+"2", controlplane.RoleAdmin, "acme", time.Now().Add(time.Hour)), direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"operator token over the link, server", operatorToken(), overLink, linkCell, "server", http.StatusForbidden, "came over the link"},
		{"fleet token not the operator's on a link cell, worker", fleetAdminToken(), direct, linkCell, "worker", http.StatusCreated, ""},
		{"server cert on a link cell, server", controlplane.NodeAccess("srv-2", controlplane.NodeRoleServer), direct, linkCell, "server", http.StatusCreated, ""},
		{"team admin on a link cell, server", teamAdminToken(), direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"worker cert on a link cell, server", controlplane.NodeAccess("wkr-1", controlplane.NodeRoleWorker), direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"sso fleet admin on a link cell, server", fleetAdminAs(controlplane.PrincipalOIDC), direct, linkCell, "Server", http.StatusForbidden, "takes links"},
		{"kubernetes user on a link cell, server", fleetAdminAs(controlplane.PrincipalKubernetes), direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"managed provider on a link cell, server", fleetAdminAs(controlplane.PrincipalControlPlane), direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"no principal on a link cell, server", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, direct, linkCell, "server", http.StatusForbidden, "takes links"},
		{"team admin on a link cell, worker", teamAdminToken(), direct, linkCell, "worker", http.StatusCreated, ""},
		{"sso fleet admin on a link cell, ingress", fleetAdminAs(controlplane.PrincipalOIDC), direct, linkCell, "ingress", http.StatusCreated, ""},
		// A cell that takes no links (flat, single node): as before.
		{"operator, no links, server", joinOperator(), direct, flatCell, "server", http.StatusCreated, ""},
		{"fleet token, no links, server", fleetAdminToken(), direct, flatCell, "server", http.StatusCreated, ""},
		{"team admin, no links, server", teamAdminToken(), direct, flatCell, "server", http.StatusCreated, ""},
		{"sso fleet admin, no links, server", fleetAdminAs(controlplane.PrincipalOIDC), direct, flatCell, "server", http.StatusCreated, ""},
		{"kubernetes user, no links, server", fleetAdminAs(controlplane.PrincipalKubernetes), direct, flatCell, "server", http.StatusCreated, ""},
		{"managed provider, no links, server", fleetAdminAs(controlplane.PrincipalControlPlane), direct, flatCell, "server", http.StatusCreated, ""},
	} {
		stub := newEnrollStub()
		stub.links = tc.links
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		svc.AttachCluster(stub)
		h := &handlers{deps: Deps{Service: svc, Logger: logger}}
		req := httptest.NewRequest(http.MethodPost, "/v1/cluster/join-tokens", strings.NewReader(`{"role":"`+tc.role+`"}`))
		req = tc.via(req.WithContext(controlplane.ContextWithAccess(req.Context(), tc.caller)))
		rec := httptest.NewRecorder()
		h.clusterCreateJoinToken(rec, req)
		if rec.Code != tc.want || (tc.want == http.StatusForbidden) != (stub.createReq.Role == "") {
			t.Fatalf("%s: %d %s (cluster asked for %q)", tc.name, rec.Code, rec.Body.String(), stub.createReq.Role)
		}
		if tc.why != "" && !strings.Contains(rec.Body.String(), tc.why) {
			t.Fatalf("%s: refusal %s", tc.name, rec.Body.String())
		}
	}
}

// servesLink is false on a node with no service or no cluster that can
// say, as on a single node.
func TestServesLinkWithoutACell(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, h := range map[string]*handlers{
		"no service": {},
		"no cluster": {deps: Deps{Service: service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)}},
	} {
		if h.servesLink() {
			t.Fatalf("%s: serves links", name)
		}
	}
}

// The node routes: the enrollment credential reads any node but a server,
// and writes only to a node the cell knows as one of its gateways or
// workers. A server is refused; a write to any other ID (made up, or a
// server's that has not joined) is not found and reaches no handler. Only
// a node that can tell servers from workers grants any of them. A route it
// is not granted refuses it for every node.
func TestEnrollmentOwnNodeRoutes(t *testing.T) {
	type call struct{ method, path, body string }
	reads := []call{
		{http.MethodGet, "/v1/cluster/nodes/%s", ""},
		{http.MethodGet, "/v1/cluster/nodes/%s/audit-export", ""},
		{http.MethodGet, "/v1/cluster/nodes/%s/upgrade-prepare", ""},
	}
	writes := []call{
		{http.MethodDelete, "/v1/cluster/nodes/%s", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/cordon", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/evacuate", `{}`},
		{http.MethodPost, "/v1/cluster/nodes/%s/gone", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/upgrade-prepare", `{"op":"x"}`},
	}
	notGranted := []call{
		{http.MethodPost, "/v1/cluster/nodes/%s/uncordon", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/drain", ""},
		{http.MethodDelete, "/v1/cluster/members/%s", ""},
		{http.MethodPost, "/v1/cluster/nodes/%s/storage-retired", `{"reason":"x"}`},
	}
	const (
		allowed  = "allowed"
		refused  = "refused"
		notFound = "not found"
	)
	long := "wkr-" + strings.Repeat("x", enrollNodeIDMaxBytes)
	at := func(path, id string) string { return strings.Replace(path, "%s", id, 1) }
	outcome := func(rec *httptest.ResponseRecorder) string {
		switch {
		case isEnrollmentRefusal(rec):
			return refused
		case rec.Code == http.StatusNotFound && strings.TrimSpace(rec.Body.String()) == `{"error":"not found"}`:
			return notFound
		}
		return allowed
	}
	serverMux := joinRoutesMux(t, newEnrollStub(), enrollmentCaller())
	// Noop cannot tell a server from a worker: fail closed.
	blindMux := joinRoutesMux(t, newJoinStub(), enrollmentCaller())
	for _, tc := range []struct {
		id          string
		read, write string
	}{
		{"wkr-1", allowed, allowed},
		{"gw-1", allowed, allowed},
		{"srv-1", refused, refused},
		{"srv-2", refused, refused},
		{"new-pod-1", allowed, notFound}, // not joined yet: a read answers 404 as for anyone
		{"future-srv", allowed, notFound},
		{long, refused, refused},
	} {
		for _, group := range []struct {
			calls []call
			want  string
		}{{reads, tc.read}, {writes, tc.write}} {
			for _, c := range group.calls {
				rec := serveRecovered(serverMux, c.method, at(c.path, tc.id), c.body)
				if got := outcome(rec); got != group.want {
					t.Errorf("%s %.40s: %s, want %s (%d %s)", c.method, at(c.path, tc.id), got, group.want, rec.Code, rec.Body.String())
				}
			}
		}
	}
	for _, c := range append(append([]call{}, reads...), writes...) {
		if rec := serveRecovered(blindMux, c.method, at(c.path, "wkr-1"), c.body); !isEnrollmentRefusal(rec) {
			t.Errorf("%s %s on a node that cannot tell: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	for _, c := range notGranted {
		if rec := serveRecovered(serverMux, c.method, at(c.path, "wkr-1"), c.body); !isEnrollmentRefusal(rec) {
			t.Errorf("%s %s: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	h := &handlers{}
	r := httptest.NewRequest(http.MethodGet, "/v1/cluster/nodes/wkr-1", nil)
	r.SetPathValue("id", "wkr-1")
	if h.enrollOwnNode(r, enrollmentCaller()) != apihttp.EnrollmentRefused || h.enrollOwnNodeWrite(r, enrollmentCaller()) != apihttp.EnrollmentRefused {
		t.Fatal("no service: granted")
	}
}

// isEnrollmentRefusal reports whether rec is the route table's 403 to the
// enrollment credential (a handler's own answer is anything else).
func isEnrollmentRefusal(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), "role enrollment cannot")
}

// serveRecovered is serveBody that turns a handler panic (a handler that
// reached a part this harness has none of) into a 500: it got past the
// route table, which is all these tests ask.
func serveRecovered(mux http.Handler, method, path, body string) (rec *httptest.ResponseRecorder) {
	defer func() {
		if recover() != nil {
			rec = httptest.NewRecorder()
			rec.Code = http.StatusInternalServerError
		}
	}()
	return serveBody(mux, method, path, body)
}

// The reads it needs on every request: who it is, the members, and the
// rollout (the version to run). The same reads that change cluster state
// (the leader transfer, a rollout start) stay closed.
func TestEnrollmentReads(t *testing.T) {
	mux := joinRoutesMux(t, newEnrollStub(), enrollmentCaller())
	for _, call := range []struct {
		method, path string
		open         bool
	}{
		{http.MethodGet, "/v1/whoami", true},
		{http.MethodGet, "/v1/cluster/members", true},
		{http.MethodGet, "/v1/cluster/upgrade", true},
		{http.MethodGet, "/v1/cluster/sub-ca-renewal", true},
		{http.MethodPost, "/v1/cluster/sub-ca-renewal/certificate", true},
		{http.MethodPost, "/v1/cluster/sub-ca-renewal", false},
		{http.MethodPost, "/v1/cluster/sub-ca-renewal/installed", false},
		{http.MethodPost, "/v1/cluster/upgrade/operator", true},
		{http.MethodGet, "/v1/cluster/leader", false},
		{http.MethodPost, "/v1/cluster/upgrade", false},
		{http.MethodPost, "/v1/cluster/upgrade/rollback", false},
		{http.MethodPost, "/v1/cluster/leader/transfer", false},
		{http.MethodGet, "/v1/sandboxes", false},
		{http.MethodPost, "/v1/tokens", false},
	} {
		rec := serveRecovered(mux, call.method, call.path, `{}`)
		if refused := isEnrollmentRefusal(rec); refused == call.open {
			t.Errorf("%s %s: %d %s", call.method, call.path, rec.Code, rec.Body.String())
		}
	}
	rec := serveBody(mux, http.MethodGet, "/v1/whoami", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"enrollment"`) || !strings.Contains(rec.Body.String(), `"team":"*"`) {
		t.Fatalf("whoami = %d %s", rec.Code, rec.Body.String())
	}
}

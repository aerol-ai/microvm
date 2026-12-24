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
)

// enrollmentCaller is the enrollment credential: an API token on every
// team with role enrollment.
func enrollmentCaller() controlplane.Access {
	return controlplane.TokenAccess("tok_enr", "cell-1-enrollment", controlplane.RoleEnrollment, controlplane.FleetTeam, time.Now().Add(time.Hour))
}

// customerAdmin is an admin token, the strongest credential a customer
// could hold on the cell.
func customerAdmin() controlplane.Access {
	return controlplane.TokenAccess("tok_adm", "acme-admin", controlplane.RoleAdmin, controlplane.FleetTeam, time.Now().Add(time.Hour))
}

// enrollStub is a server's cluster for these tests: srv-* are the cell's
// servers, wkr-* and gw-* its gateways and workers, and any other ID a node
// it does not know.
type enrollStub struct{ *joinStubCluster }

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
// over the link, an admin's included. A fleet admin calling the cell
// directly still gets one. These run the handler without the route table,
// so a grant that wrongly let a server token through is still caught.
func TestServerJoinTokenCallerWall(t *testing.T) {
	overLink := func(r *http.Request) *http.Request { return r.WithContext(cluster.ContextArrivedOverLink(r.Context())) }
	direct := func(r *http.Request) *http.Request { return r }
	for _, tc := range []struct {
		name   string
		caller controlplane.Access
		via    func(*http.Request) *http.Request
		role   string
		want   int
		why    string
	}{
		{"enrollment, server", enrollmentCaller(), direct, "server", http.StatusForbidden, "enrollment credential"},
		{"enrollment, server, over the link", enrollmentCaller(), overLink, "Server", http.StatusForbidden, "enrollment credential"},
		{"customer admin over the link, server", customerAdmin(), overLink, "server", http.StatusForbidden, "came over the link"},
		{"operator over the link, server", joinOperator(), overLink, " SERVER", http.StatusForbidden, "came over the link"},
		{"customer admin over the link, worker", customerAdmin(), overLink, "worker", http.StatusCreated, ""},
		{"enrollment, ingress", enrollmentCaller(), direct, "ingress", http.StatusCreated, ""},
		{"fleet admin on the cell, server", joinOperator(), direct, "server", http.StatusCreated, ""},
		{"admin token on the cell, server", customerAdmin(), direct, "server", http.StatusCreated, ""},
	} {
		stub := newEnrollStub()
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

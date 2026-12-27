package api

import (
	"expvar"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// selfCallRefusals reads the self-call rule's refusals of one route.
func selfCallRefusals(route string) int64 {
	m, _ := expvar.Get("aerolvm_api_node_unforwarded_refused_total").(*expvar.Map)
	if m == nil {
		return 0
	}
	if v, ok := m.Get(route).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// The self-call rule on a server's internal listener (#2015), end to end.
// Every forward path, sent through the real peer proxy
// (cluster.NewPeerForwarder) with a caller's credential, reaches its route
// as before. The same calls from the edge server's certificate alone, with
// no marker, are refused with the self-call 403, nothing runs, and each is
// counted under its route. The calls a node makes as itself still pass.
func TestNodeSelfCallsOnTheInternalListener(t *testing.T) {
	_, target := hopTarget(t)
	runner := tokenAccess("payments", controlplane.RoleRunner)
	for _, rt := range hopRoutes {
		if rec := sendThroughPeerProxy(t, target, rt, "avm_payments", runner, ""); strings.Contains(rec.Body.String(), nodeSelfCallRefusal) {
			t.Errorf("forwarded %s: %d %s, the self-call rule refused a forward", rt.name, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	for _, tc := range []struct {
		name, method, path, route string
	}{
		{"a create", http.MethodPost, "/v1/sandboxes", "POST /v1/sandboxes"},
		{"a read of a sandbox with env", http.MethodGet, "/v1/sandboxes/sb-1?include_env=true", "GET /v1/sandboxes/{id}"},
		{"exec", http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", "/v1/sandboxes/{id}/toolbox/{path...}"},
		{"a delete of a sandbox", http.MethodDelete, "/v1/sandboxes/sb-1", "DELETE /v1/sandboxes/{id}"},
		{"a token write", http.MethodPost, "/v1/tokens", "POST /v1/tokens"},
		{"a drain", http.MethodPost, "/v1/cluster/nodes/s-3/drain", "POST /v1/cluster/nodes/{id}/drain"},
		{"a Daytona create", http.MethodPost, "/daytona/sandbox", "POST /daytona/sandbox"},
		{"whoami", http.MethodGet, "/v1/whoami", "GET /v1/whoami"},
	} {
		before := selfCallRefusals(tc.route)
		req, err := http.NewRequest(tc.method, target.URL+tc.path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := target.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body := readAll(t, resp)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, nodeSelfCallRefusal) || !strings.Contains(body, "node:edge-1 (role server)") {
			t.Errorf("%s as the node itself: %d %s, want the self-call 403", tc.name, resp.StatusCode, body)
		}
		if got := selfCallRefusals(tc.route) - before; got != 1 {
			t.Errorf("%s: %d refusals counted under %q, want 1", tc.name, got, tc.route)
		}
	}
	for _, path := range []string{"/v1/cluster/members", "/v1/cluster/leader", "/v1/capacity", "/v1/cluster/nodes/edge-1"} {
		resp, err := target.Client().Get(target.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if body := readAll(t, resp); strings.Contains(body, nodeSelfCallRefusal) {
			t.Errorf("GET %s, a call a node makes as itself: %d %s", path, resp.StatusCode, body)
		}
	}
}

// readAll reads and closes a response body.
func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A single node has no node principal, so the rule never fires there: the
// operator's and a token's calls answer as before and count nothing.
func TestNodeSelfCallsSingleNodeUnchanged(t *testing.T) {
	srv := NewServer(discardLogger(), nil, nil, nil, config.Config{IdentityEnabled: true}, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, stubTokens()))
	before := selfCallRefusals("GET /v1/whoami")
	for _, bearer := range []string{"pat-token", "avm_payments"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", bearer, rec.Code, rec.Body.String())
		}
	}
	// A request that claims a forward on a single node is still not a node.
	req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer pat-token")
	req.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), nodeSelfCallRefusal) {
		t.Errorf("a single node answered with the self-call rule: %d %s", rec.Code, rec.Body.String())
	}
	if selfCallRefusals("GET /v1/whoami") != before {
		t.Error("a single node counted a self-call refusal")
	}
}

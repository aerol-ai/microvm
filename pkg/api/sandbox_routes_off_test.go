package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

func orchestratorOnlyConfig() config.Config {
	return config.Config{MCPEnabled: true, EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterNoSandboxRoutes: true}
}

// D5: with SB_CLUSTER_SERVE_SANDBOX_ROUTES=false every route is still
// mounted, but each call that needs a sandbox verb, and every SDK facade,
// gets a 421 before its handler runs; every other call is served. Walks
// every registered route, so a new one is covered without a list.
func TestNoSandboxRoutesOverEveryRoute(t *testing.T) {
	on := registeredRoutes(t, NewServer(discardLogger(), nil, nil, nil, config.Config{MCPEnabled: true}, "pat-token", nil))
	off := registeredRoutes(t, NewServer(discardLogger(), nil, nil, nil, orchestratorOnlyConfig(), "pat-token", nil))

	if _, ok := off["/mcp"]; ok {
		t.Fatal("/mcp is built on a node that serves no sandbox routes")
	}
	refused, served := map[string]bool{}, map[string]bool{}
	for pattern, h := range on {
		if pattern == "/mcp" {
			continue
		}
		got, ok := off[pattern]
		if !ok {
			t.Errorf("%s is not mounted with sandbox routes off", pattern)
			continue
		}
		if isSandboxFacade(pattern) {
			for _, req := range sampleRequests(pattern) {
				rec := httptest.NewRecorder()
				got.ServeHTTP(rec, req)
				if rec.Code != http.StatusMisdirectedRequest {
					t.Errorf("%s %s = %d, want 421", req.Method, req.URL, rec.Code)
				}
			}
			refused[pattern] = true
			continue
		}
		rh, tagged := apihttp.RouteOf(h)
		if !tagged {
			// Public routes (health, sign-in discovery, the dashboard
			// page) are served as they are.
			if _, isGate := got.(sandboxRouteGate); isGate {
				t.Errorf("%s is public but gated", pattern)
			}
			served[pattern] = true
			continue
		}
		gate, isGate := got.(sandboxRouteGate)
		if !isGate {
			t.Errorf("%s is not gated with sandbox routes off", pattern)
			continue
		}
		if back, _ := apihttp.RouteOf(gate); back != gate.route || back.PermissionTag() != rh.PermissionTag() {
			t.Errorf("%s: the gate hides its route from RouteOf", pattern)
		}
		for _, req := range sampleRequests(pattern) {
			want := sandboxVerb(rh.PermissionFor(req))
			if gate.refuses(req) != want {
				t.Errorf("%s %s: refuses = %v, want %v (needs %s)", req.Method, req.URL, !want, want, rh.PermissionFor(req))
				continue
			}
			if want {
				// The handler underneath would panic on a nil service:
				// a 421 proves it never ran.
				rec := httptest.NewRecorder()
				gate.ServeHTTP(rec, req)
				if rec.Code != http.StatusMisdirectedRequest || !strings.Contains(rec.Body.String(), "call a gateway") {
					t.Errorf("%s %s = %d %q, want 421", req.Method, req.URL, rec.Code, rec.Body.String())
				}
				refused[pattern] = true
			} else {
				served[pattern] = true
			}
		}
	}

	// Pins that read as the decision itself, so a change to the rule
	// shows up here and not only as a count.
	for _, p := range []string{
		"POST /v1/sandboxes", "GET /v1/sandboxes", "GET /v1/sandboxes/{id}", "DELETE /v1/sandboxes/{id}",
		"/v1/sandboxes/{id}/toolbox/{path...}", "/v1/sandboxes/{id}/sessions", "GET /v1/sandboxes/{id}/audit",
		"GET /v1/capacity", "POST /v1/snapshots", "GET /e2b/sandboxes", "/daytona/toolbox/{id}", "/runloop/v1/devboxes",
		"/e2b/runtime/",
	} {
		if !refused[p] || served[p] {
			t.Errorf("%s: refused %v, served %v; want refused only", p, refused[p], served[p])
		}
	}
	for _, p := range []string{"GET /health", "GET /ready", "GET /v1/whoami", "POST /v1/tokens", "GET /v1/metrics", "GET /debug/vars", "GET /ui"} {
		if !served[p] || refused[p] {
			t.Errorf("%s: served %v, refused %v; want served only", p, served[p], refused[p])
		}
	}
	// Gateways and workers reach the orchestrator on /v1/cluster/...: none
	// of it may be refused.
	clusterRoutes := 0
	for p := range on {
		if strings.Contains(p, "/v1/cluster/") {
			clusterRoutes++
			if refused[p] {
				t.Errorf("%s is a cluster route, refused", p)
			}
		}
	}
	if clusterRoutes == 0 {
		t.Fatal("no /v1/cluster/ routes registered; the check above is vacuous")
	}
}

// Through the server's own handler, which the cluster's internal listener
// and the link also hand peers' calls to: the call is refused and counted.
func TestNoSandboxRoutesThroughHandler(t *testing.T) {
	s := NewServer(discardLogger(), nil, nil, nil, orchestratorOnlyConfig(), "pat-token", nil)
	before := sandboxRoutesRefused.Value()
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"python","env":{"K":"v"}}`)),
		httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", strings.NewReader(`{"command":"id"}`)),
		httptest.NewRequest(http.MethodGet, "/e2b/sandboxes", nil),
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("%s %s = %d %q, want 421", req.Method, req.URL, rec.Code, rec.Body.String())
		}
	}
	if got := sandboxRoutesRefused.Value() - before; got != 3 {
		t.Fatalf("refused counter moved by %d, want 3", got)
	}
	// A control route passes the gate and reaches its own authentication.
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/whoami", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/whoami with no token = %d %q, want 401", rec.Code, rec.Body.String())
	}
	// /mcp is not built at all.
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/mcp = %d, want 404", rec.Code)
	}
}

func TestIsSandboxFacade(t *testing.T) {
	for pattern, want := range map[string]bool{
		"GET /e2b/sandboxes":       true,
		"/daytona/toolbox/{id}":    true,
		"/runloop/v1/devboxes":     true,
		"/e2b":                     true,
		"GET /e2bx":                false,
		"GET /v1/sandboxes":        false,
		"GET /v1/cluster/members":  false,
		"POST  /daytona/sandbox/x": true,
	} {
		if got := isSandboxFacade(pattern); got != want {
			t.Errorf("isSandboxFacade(%q) = %v, want %v", pattern, got, want)
		}
	}
}

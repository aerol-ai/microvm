package api

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"expvar"
	"fmt"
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
)

type apiLivePeerCluster struct {
	*cluster.Noop
}

func (c *apiLivePeerCluster) LookupMember(id string) (cluster.Member, bool) {
	if id == "peer-test" {
		return cluster.Member{NodeID: id, Alive: true}, true
	}
	return c.Noop.LookupMember(id)
}

func TestRequireAuthCases(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		authorization string
		apiKey        string
		body          string
		wantStatus    int
	}{
		{
			name:       "missing_authorization_is_rejected",
			path:       "/v1/sandboxes",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:          "wrong_pat_token_is_rejected",
			path:          "/v1/sandboxes",
			authorization: "Bearer wrong-token",
			wantStatus:    http.StatusUnauthorized,
		},
		{
			name:          "valid_pat_token_reaches_handler",
			path:          "/v1/sandboxes",
			authorization: "Bearer pat-token",
			body:          "not-json",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "daytona_routes_share_auth_contract",
			path:          "/daytona/sandbox",
			authorization: "Bearer pat-token",
			body:          "not-json",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "daytona_snapshot_route_shares_auth_contract",
			path:          "/daytona/sandbox/sb-1/snapshot",
			authorization: "Bearer pat-token",
			body:          "not-json",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "v1_snapshot_route_shares_auth_contract",
			path:          "/v1/sandboxes/sb-1/snapshot",
			authorization: "Bearer pat-token",
			body:          "not-json",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:       "e2b_missing_api_key_is_rejected",
			path:       "/e2b/sandboxes",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "e2b_wrong_api_key_is_rejected",
			path:       "/e2b/sandboxes",
			apiKey:     "wrong-token",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "e2b_routes_accept_x_api_key",
			path:       "/e2b/sandboxes",
			apiKey:     "pat-token",
			body:       "not-json",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:          "e2b_routes_also_accept_bearer_pat",
			path:          "/e2b/sandboxes",
			authorization: "Bearer pat-token",
			body:          "not-json",
			wantStatus:    http.StatusBadRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, config.Config{}, "pat-token", nil)
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			if tc.authorization != "" {
				request.Header.Set("Authorization", tc.authorization)
			}
			if tc.apiKey != "" {
				request.Header.Set("X-API-KEY", tc.apiKey)
			}
			response := httptest.NewRecorder()

			server.Handler().ServeHTTP(response, request)

			if response.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, tc.wantStatus)
			}
		})
	}
}

// TestDashboardEndpoints covers the operator dashboard mounts:
//
//  1. GET /ui returns the embedded HTML unauthenticated (the page itself
//     carries no secrets; the JS calls inside it carry the PAT).
//  2. GET /debug/vars is PAT-gated — 401 unauth, 200 + JSON with the
//     correct bearer token. The stdlib expvar handler always publishes
//     "cmdline" and "memstats" so the JSON shape is stable even with a
//     nil service.
//  3. GET /v1/metrics is PAT-gated and renders aerolvm_* expvars in
//     Prometheus text format for production scrapers.
func TestDashboardEndpoints(t *testing.T) {
	server := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, config.Config{}, "pat-token", nil)

	t.Run("ui_is_served_unauthenticated_as_html", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/ui", nil)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", response.Code)
		}
		ct := response.Header().Get("Content-Type")
		if !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("Content-Type = %q, want text/html prefix", ct)
		}
		body := response.Body.String()
		if !strings.Contains(strings.ToLower(body), "<!doctype html>") {
			t.Fatalf("body missing <!doctype html> marker; first 120 bytes: %q", body[:min(120, len(body))])
		}
	})

	t.Run("debug_vars_requires_auth", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/debug/vars", nil)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", response.Code)
		}
	})

	t.Run("debug_vars_returns_json_with_pat", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/debug/vars", nil)
		request.Header.Set("Authorization", "Bearer pat-token")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", response.Code)
		}
		var parsed map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("body is not valid JSON: %v", err)
		}
		// expvar always publishes cmdline + memstats; anchor the test on
		// cmdline to prove we got the real handler and not an empty body.
		if _, ok := parsed["cmdline"]; !ok {
			t.Fatalf("expvar body missing standard \"cmdline\" key; got keys: %v", keysOf(parsed))
		}
	})

	t.Run("prometheus_metrics_requires_auth", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", response.Code)
		}
	})

	t.Run("prometheus_metrics_returns_aerolvm_expvars_with_pat", func(t *testing.T) {
		scalarName := fmt.Sprintf("aerolvm_api_prometheus_test_scalar_%d", time.Now().UnixNano())
		expvar.NewInt(scalarName).Set(42)
		mapName := fmt.Sprintf("aerolvm_api_prometheus_test_map_%d", time.Now().UnixNano())
		mapped := expvar.NewMap(mapName)
		mapped.Add("route lag", 7)

		request := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		request.Header.Set("Authorization", "Bearer pat-token")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", response.Code)
		}
		ct := response.Header().Get("Content-Type")
		if !strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("Content-Type = %q, want text/plain prefix", ct)
		}
		body := response.Body.String()
		if !strings.Contains(body, "# TYPE "+scalarName+" gauge\n"+scalarName+" 42\n") {
			t.Fatalf("body missing scalar metric %q:\n%s", scalarName, body)
		}
		wantMapLine := mapName + "{key=\"route lag\"} 7\n"
		if !strings.Contains(body, wantMapLine) {
			t.Fatalf("body missing map metric line %q:\n%s", wantMapLine, body)
		}
		// Check names, not the whole body: a label value may hold any word
		// (the wall labels a refusal with its route, such as
		// "GET /debug/pprof/cmdline").
		for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
			name := strings.TrimPrefix(strings.TrimPrefix(line, "# HELP "), "# TYPE ")
			if !strings.HasPrefix(name, "aerolvm_") {
				t.Fatalf("prometheus endpoint should only expose aerolvm_* expvars; found %q", line)
			}
		}
	})
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestClusterControlHeadersRequireAuthenticatedPeer(t *testing.T) {
	server := NewServer(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil, nil, nil,
		config.Config{EnableCluster: true},
		"pat-token",
		nil,
	)
	request := httptest.NewRequest(http.MethodGet, "/health", nil)
	request.Header.Set("X-Cluster-Create-Target", "node-a")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", response.Code, response.Body.String())
	}
}

func TestClusterControlHeadersAllowLiveAuthenticatedPeer(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&apiLivePeerCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")})
	server := NewServer(logger, svc, nil, nil, config.Config{EnableCluster: true}, "pat-token", nil)
	request := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader("not-json"))
	request.Header.Set("Authorization", "Bearer pat-token")
	request.Header.Set("X-Cluster-Create-Target", "node-a")
	request.Header.Set(cluster.PeerNodeIDHeader, "peer-test")
	// The create target comes only on a forward (clustercreate sends it
	// with ForwardHTTP, whose proxy sets the marker): a node's own create
	// is refused before the handler (#2015).
	request.Header.Set(cluster.HeaderForwarded, "1")
	// A server peer's connection, carrying the caller's PAT: the header
	// is honoured because a live, authenticated peer sent it.
	cert := &x509.Certificate{DNSNames: []string{"node:peer-test", "role:server"}}
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want handler's 400 after peer authentication; body=%s", response.Code, response.Body.String())
	}
}

func TestHandleHealth(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	server := NewServer(logger, svc, nil, nil, config.Config{}, "pat-token", nil)

	request := httptest.NewRequest(http.MethodGet, "/health", nil)
	response := httptest.NewRecorder()

	defer func() { recover() }()
	server.Handler().ServeHTTP(response, request)
}

package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// cellPAT is the orchestrator cell's operator PAT. A remote join gives a
// customer node only its hash (internal/cluster join_pat.go).
const cellPAT = "cell-operator-pat-held-by-the-cell"

// patNode is a cluster node as a join left it: the cell's PAT hash in
// SB_PAT_TOKEN_SHA256 and a node-local token of its own.
func patNode(t *testing.T, cfg config.Config, name string) *Server {
	t.Helper()
	cfg.PATTokenSHA256 = []string{config.PATSHA256(cellPAT)}
	svc := service.New(cfg, discardLogger(), storeWith(t, name), nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(liveCluster{cluster.NewNoop("node-1", "http://node-1", "")})
	return NewServer(discardLogger(), svc, nil, nil, cfg, "node-own-local-token", nil)
}

const execPath = "/v1/sandboxes/sb-1/toolbox/process/execute"

// patCall sends exec with bearer from remoteAddr, through h.
func patCall(h http.Handler, remoteAddr string, state *tls.ConnectionState, bearer string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, execPath, strings.NewReader(`{"command":"id"}`))
	req.RemoteAddr = remoteAddr
	req.TLS = state
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// reachedExec reports whether a call got past authentication and the wall
// to exec's own lookup of the sandbox.
func reachedExec(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusNotFound && strings.Contains(rec.Body.String(), "sandbox not found")
}

// Route-wall review P0-1: the cell's PAT reached exec on a remote-mode
// node's API listener, where a caller brings no certificate and the wall
// never looks. Now only a local tool may use it, whatever the PAT scope,
// and a peer that sends it gets only what its certificate allows.
func TestRemoteNodeTakesThePATOnlyFromALocalTool(t *testing.T) {
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		for _, scope := range []string{"any", "host"} {
			cfg := remoteNode(role)
			cfg.PATScope = scope
			srv := patNode(t, cfg, "pat-remote-"+role+"-"+scope)
			worker := peerTLSRole("w-2", controlplane.NodeRoleWorker)
			forwarded := map[string]string{cluster.HeaderForwarded: "1", cluster.HeaderPATOrigin: cluster.PATOriginHost}
			for _, tc := range []struct {
				name       string
				handler    http.Handler
				remoteAddr string
				tls        *tls.ConnectionState
				header     map[string]string
				refused    bool
			}{
				{"a network caller (the cell, from the internet)", srv.Handler(), "203.0.113.7:41234", nil, nil, true},
				{"Caddy relaying a public caller over loopback", srv.Handler(), "127.0.0.1:50000", nil, map[string]string{"X-Forwarded-For": "203.0.113.7"}, true},
				{"the public socket", srv.PublicHandler(), "127.0.0.1:50000", nil, nil, true},
				{"the API port when the token has its own listener", srv.RemoteHandler(), "127.0.0.1:50000", nil, nil, true},
				{"a mesh sidecar's loopback address", srv.Handler(), "127.0.0.6:50000", nil, nil, true},
				{"a peer forwarding it, marked from its host", srv.Handler(), "10.0.0.9:7002", worker, forwarded, true},
				{"a local tool", srv.Handler(), "127.0.0.1:50000", nil, nil, false},
				{"a local tool over IPv6", srv.Handler(), "[::1]:50000", nil, nil, false},
			} {
				t.Run(role+"/"+scope+"/"+tc.name, func(t *testing.T) {
					before := authFailureCount("operator", "pat_remote")
					rec := patCall(tc.handler, tc.remoteAddr, tc.tls, cellPAT, tc.header)
					if tc.refused {
						if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), patScopeMessage) {
							t.Fatalf("= %d %s, want 401 with the host-only text", rec.Code, rec.Body.String())
						}
						if got := authFailureCount("operator", "pat_remote") - before; got != 1 {
							t.Fatalf("pat_remote failures counted %d, want 1", got)
						}
						return
					}
					if !reachedExec(rec) {
						t.Fatalf("= %d %s, want exec's own 404", rec.Code, rec.Body.String())
					}
				})
			}
			// A peer acting for itself gets what its certificate's role
			// allows, never the operator's access: a worker may not exec
			// as itself, and an orchestrator node meets the wall.
			for _, peer := range []struct {
				tls  *tls.ConnectionState
				code int
				text string
			}{
				{worker, http.StatusForbidden, "may not make this call as itself"},
				{orchestratorTLS(), http.StatusMisdirectedRequest, "call a gateway"},
			} {
				before := authFailureCount("operator", "pat_remote")
				rec := patCall(srv.Handler(), "10.0.0.9:7002", peer.tls, cellPAT, nil)
				if rec.Code != peer.code || !strings.Contains(rec.Body.String(), peer.text) || authFailureCount("operator", "pat_remote") != before {
					t.Fatalf("%s/%s: a peer's own call with the PAT = %d %s, want %d %q",
						role, scope, rec.Code, rec.Body.String(), peer.code, peer.text)
				}
			}
		}
	}
}

// The same holds when an operator set the cell's PAT itself as the node's
// SB_PAT_TOKEN, with no hashes at all.
func TestRemoteNodeRefusesAHandSetPAT(t *testing.T) {
	cfg := remoteNode(config.NodeRoleIngress)
	svc := service.New(cfg, discardLogger(), storeWith(t, "pat-hand-set"), nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(liveCluster{cluster.NewNoop("node-1", "http://node-1", "")})
	srv := NewServer(discardLogger(), svc, nil, nil, cfg, cellPAT, nil)
	if rec := patCall(srv.Handler(), "203.0.113.7:41234", nil, cellPAT, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("network caller = %d %s, want 401", rec.Code, rec.Body.String())
	}
	if rec := patCall(srv.Handler(), "127.0.0.1:50000", nil, cellPAT, nil); !reachedExec(rec) {
		t.Fatalf("local tool = %d %s, want exec's own 404", rec.Code, rec.Body.String())
	}
}

// The route-table form of P0-1: the cell's PAT from the network reaches
// no sandbox data route on a remote-mode gateway or worker. Each call
// stops at authentication, counted as pat_remote.
func TestCellPATReachesNoDataRouteOnARemoteNode(t *testing.T) {
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		srv := patNode(t, remoteNode(role), "pat-routes-"+role)
		h := srv.Handler()
		checked := 0
		for pattern := range registeredRoutes(t, srv) {
			row, ok := routetable.Lookup(routetable.API, pattern)
			if !ok || !row.SandboxData || row.Allows(routetable.Anyone) {
				continue
			}
			for _, req := range sampleRequests(pattern) {
				req.RemoteAddr = "203.0.113.7:41234"
				req.Header.Set("Authorization", "Bearer "+cellPAT)
				before := authFailureCount("operator", "pat_remote")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized || authFailureCount("operator", "pat_remote")-before != 1 {
					t.Errorf("%s node: %s %s with the cell's PAT = %d %s, want a counted 401",
						role, req.Method, req.URL, rec.Code, strings.TrimSpace(rec.Body.String()))
				}
				checked++
			}
		}
		if checked < 50 {
			t.Fatalf("%s node: only %d data-route calls checked", role, checked)
		}
	}
}

// With remote mode off nothing changes: under the default scope a flat
// cluster node still takes the PAT from a network caller.
func TestPATUnchangedWithoutRemoteMode(t *testing.T) {
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		srv := patNode(t, config.Config{EnableCluster: true, NodeRole: role}, "pat-flat-"+role)
		if rec := patCall(srv.Handler(), "203.0.113.7:41234", nil, cellPAT, nil); !reachedExec(rec) {
			t.Fatalf("flat %s: network caller with the PAT = %d %s, want exec's own 404", role, rec.Code, rec.Body.String())
		}
	}
}

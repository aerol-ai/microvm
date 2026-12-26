package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// #2228: the break-glass reset of a remote cell node's identity floor is
// taken only from the node's operator token, sent by a tool on the node
// itself. The cell's PAT from the network, over the API listener the token
// has its own listener next to, from Caddy, or forwarded by a peer is
// refused before the service; a peer acting for itself is not the
// operator. Only the local tool reaches the service (which answers 409
// here: this node keeps no floor).
func TestIdentityFloorResetOnlyFromALocalTool(t *testing.T) {
	const body = `{"from":"2:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","to":"1:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","ticket":"INC-1"}`
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		srv := patNode(t, remoteNode(role), "floor-remote-"+role)
		worker := peerTLSRole("w-2", controlplane.NodeRoleWorker)
		forwarded := map[string]string{cluster.HeaderForwarded: "1", cluster.HeaderPATOrigin: cluster.PATOriginHost}
		for _, tc := range []struct {
			name       string
			handler    http.Handler
			remoteAddr string
			peer       bool
			header     map[string]string
			want       int
		}{
			{"the operator token from the network", srv.Handler(), "203.0.113.7:41234", false, nil, http.StatusUnauthorized},
			{"the operator token over the remote listener", srv.RemoteHandler(), "127.0.0.1:50000", false, nil, http.StatusUnauthorized},
			{"the public socket", srv.PublicHandler(), "127.0.0.1:50000", false, nil, http.StatusUnauthorized},
			{"Caddy relaying a public caller", srv.Handler(), "127.0.0.1:50000", false, map[string]string{"X-Forwarded-For": "203.0.113.7"}, http.StatusUnauthorized},
			{"a peer forwarding it", srv.Handler(), "10.0.0.9:7002", true, forwarded, http.StatusUnauthorized},
			{"a peer acting for itself", srv.Handler(), "10.0.0.9:7002", true, nil, http.StatusForbidden},
			{"a local tool", srv.Handler(), "127.0.0.1:50000", false, nil, http.StatusConflict},
		} {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				for _, call := range []struct{ method, path, body string }{
					{http.MethodGet, "/v1/identity/floor", ""},
					{http.MethodPost, "/v1/identity/floor/reset", body},
				} {
					req := httptest.NewRequest(call.method, call.path, strings.NewReader(call.body))
					req.RemoteAddr = tc.remoteAddr
					if tc.peer {
						req.TLS = worker
					}
					req.Header.Set("Authorization", "Bearer "+cellPAT)
					for k, v := range tc.header {
						req.Header.Set(k, v)
					}
					rec := httptest.NewRecorder()
					tc.handler.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Fatalf("%s %s = %d %s, want %d", call.method, call.path, rec.Code, rec.Body.String(), tc.want)
					}
					if tc.want == http.StatusConflict && !strings.Contains(rec.Body.String(), "keeps no identity floor") {
						t.Fatalf("%s %s: the local tool did not reach the service: %s", call.method, call.path, rec.Body.String())
					}
				}
			})
		}
	}
}

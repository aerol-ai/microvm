package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// scrapeServer is a node as Prometheus reaches it: the cell's PAT hash
// (as a join leaves it) and the token list's own copy holding a viewer
// token for Prometheus.
func scrapeServer(t *testing.T, cfg config.Config, name string, tokens identity.TokenLookup) *Server {
	t.Helper()
	cfg.PATTokenSHA256 = []string{config.PATSHA256(cellPAT)}
	svc := service.New(cfg, discardLogger(), storeWith(t, name), nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(liveCluster{cluster.NewNoop("node-1", "http://node-1", "")})
	return NewServer(discardLogger(), svc, nil, nil, cfg, "node-own-local-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(tokens, discardLogger())))
}

// scrape is Prometheus's GET /v1/metrics from remoteAddr with bearer.
func scrape(h http.Handler, remoteAddr, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
	req.RemoteAddr = remoteAddr
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Monitoring a remote cell (BYOC route wall): its gateways and workers
// refuse the admin token (PAT) from the network, Prometheus included, so
// the chart scrapes them with a viewer API token
// (monitoring.scrapeToken.existingSecret; the chart refuses a remote cell
// without one, or with the admin token's Secret). That token is served on
// the API port, from the pod network or through a mesh sidecar, on a node
// with the admin token's own listener or without; the PAT is refused on
// each. With remote mode off, the PAT scrape is served as before.
func TestRemoteNodeMetricsScrape(t *testing.T) {
	set := &switchableTokens{}
	viewer := mintToken(t, set, "prometheus", controlplane.FleetTeam, controlplane.RoleViewer, time.Now().Add(time.Hour))
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		for _, listener := range []string{"api-port", "own-pat-listener"} {
			cfg := remoteNode(role)
			srv := scrapeServer(t, cfg, "scrape-"+role+"-"+listener, set)
			h := srv.Handler()
			if listener == "own-pat-listener" {
				// SB_PAT_LOCAL_LISTEN, which the operator now sets on a
				// remote cell's nodes: the API port counts no one as
				// this host.
				h = srv.RemoteHandler()
			}
			for _, from := range []string{"10.42.3.7:51234", "127.0.0.6:51234"} {
				if rec := scrape(h, from, viewer); rec.Code != http.StatusOK {
					t.Errorf("%s, %s, viewer token from %s: %d %s", role, listener, from, rec.Code, rec.Body.String())
				}
				if rec := scrape(h, from, cellPAT); rec.Code != http.StatusUnauthorized {
					t.Errorf("%s, %s, the PAT from %s: %d, want 401", role, listener, from, rec.Code)
				}
			}
		}
	}
	// Remote mode off: the PAT scrape is served, as it was.
	flat := remoteNode(config.NodeRoleWorker)
	flat.ClusterOrchestratorRemote = false
	if rec := scrape(scrapeServer(t, flat, "scrape-flat", set).Handler(), "10.42.3.7:51234", cellPAT); rec.Code != http.StatusOK {
		t.Fatalf("remote mode off, the PAT scrape: %d %s", rec.Code, rec.Body.String())
	}
}

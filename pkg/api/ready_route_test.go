package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// pingRuntime answers Health's runtime ping; nothing else is called.
type pingRuntime struct{ runtime.Runtime }

func (pingRuntime) Ping(context.Context) error { return nil }

// cutGateway is a remote-mode gateway an hour into a link cut: it reached
// its cell and loaded its placement feed before the cut.
type cutGateway struct{ *cluster.Noop }

func (cutGateway) ControlPlaneContact(context.Context) cluster.ControlPlaneContact {
	return cluster.ControlPlaneContact{Member: true, Last: time.Now().Add(-time.Hour)}
}

func (cutGateway) CellLink() (cluster.CellLink, bool) {
	return cluster.CellLink{LastContact: time.Now().Add(-time.Hour)}, true
}

func (cutGateway) PlacementFeedState() (bool, bool) { return true, true }

// Phase 3 item 4: in a cut, GET /health still answers 200 (liveness passes)
// and says the link is down; GET /ready stays 200, so the load balancer
// keeps the gateway that serves running sandboxes.
func TestHealthAndReadyInACut(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "cut.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Config{EnableCluster: true, ClusterOrchestratorRemote: true, NodeRole: config.NodeRoleIngress}
	svc := service.New(cfg, logger, st, pingRuntime{}, nil, caddy.New(config.Config{}), nil, nil, nil)
	svc.AttachCluster(cutGateway{cluster.NewNoop("gw-1", "http://127.0.0.1:1", "127.0.0.1")})
	srv := httptest.NewServer(NewServer(logger, svc, nil, nil, config.Config{}, "pat-token", nil).Handler())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var health models.HealthStatus
	_ = json.NewDecoder(resp.Body).Decode(&health)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || health.ClusterLink == nil || health.ClusterLink.State != "down" {
		t.Fatalf("GET /health = %d %+v, want 200 with cluster_link down", resp.StatusCode, health.ClusterLink)
	}
	resp, err = http.Get(srv.URL + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ready in a cut = %d, want 200", resp.StatusCode)
	}
}

// C1: GET /ready answers readiness probes without a token, 200 when the
// node should get traffic and 503 with the reason when not.
func TestReadyRoute(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	newServer := func(t *testing.T) (*httptest.Server, *store.Store) {
		t.Helper()
		st, err := store.Open(filepath.Join(t.TempDir(), "ready.db"))
		if err != nil {
			t.Fatal(err)
		}
		svc := service.New(config.Config{}, logger, st, pingRuntime{}, nil, caddy.New(config.Config{}), nil, nil, nil)
		srv := httptest.NewServer(NewServer(logger, svc, nil, nil, config.Config{}, "pat-token", nil).Handler())
		t.Cleanup(srv.Close)
		return srv, st
	}
	get := func(t *testing.T, url string) (int, map[string]string) {
		t.Helper()
		resp, err := http.Get(url + "/ready")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp.StatusCode, body
	}

	t.Run("ready", func(t *testing.T) {
		srv, st := newServer(t)
		t.Cleanup(func() { _ = st.Close() })
		if code, body := get(t, srv.URL); code != http.StatusOK || body["status"] != "ready" {
			t.Fatalf("GET /ready = %d %v, want 200 ready", code, body)
		}
	})
	t.Run("not ready", func(t *testing.T) {
		srv, st := newServer(t)
		_ = st.Close()
		code, body := get(t, srv.URL)
		if code != http.StatusServiceUnavailable || body["status"] != "not_ready" || body["reason"] == "" {
			t.Fatalf("GET /ready = %d %v, want 503 not_ready with a reason", code, body)
		}
	})
}

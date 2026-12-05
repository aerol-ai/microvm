package v1

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
)

type drainedSetStubCluster struct {
	*drainStubCluster
	set map[string]bool
}

func (c *drainedSetStubCluster) DrainedNodes() map[string]bool { return c.set }

// Agents refresh their drained view from this route once per TTL, so it must
// return the whole set, sorted, and refuse on a node that has no FSM to read.
func TestClusterInternalDrainedNodes(t *testing.T) {
	t.Run("serves the drained set sorted, omitting cleared marks", func(t *testing.T) {
		stub := &drainedSetStubCluster{
			drainStubCluster: &drainStubCluster{Noop: cluster.NewNoop("server-1", "http://s1", "")},
			set:              map[string]bool{"worker-y": true, "worker-a": true, "worker-cleared": false},
		}
		rr := httptest.NewRecorder()
		drainTestHandler(t, stub).clusterInternalDrainedNodes(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalDrainedNodesPath, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d (%s)", rr.Code, rr.Body.String())
		}
		var resp cluster.DrainedNodesResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(resp.Drained, []string{"worker-a", "worker-y"}) {
			t.Fatalf("drained = %v, want [worker-a worker-y]", resp.Drained)
		}
	})
	t.Run("a client with no drained set refuses", func(t *testing.T) {
		stub := &drainStubCluster{Noop: cluster.NewNoop("node-a", "http://a", "")}
		rr := httptest.NewRecorder()
		drainTestHandler(t, stub).clusterInternalDrainedNodes(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalDrainedNodesPath, nil))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rr.Code)
		}
	})
}

type activeVersionStubCluster struct {
	*cluster.Noop
	fv int
}

func (c *activeVersionStubCluster) ActiveFSMOpsVersion() int { return c.fv }

// Workers and gateways read the active cluster version from this route
// (cluster.Agent ActiveFSMOpsVersion), so it must give the server's own, and
// refuse on a node that holds no FSM: an agent would only ask a server again.
func TestClusterInternalActiveVersion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client cluster.Client
		status int
		fv     int
	}{
		{"a server gives its active version", &activeVersionStubCluster{Noop: cluster.NewNoop("server-1", "http://s1", ""), fv: cluster.ConfidentialEnvFSMOpsVersion}, http.StatusOK, cluster.ConfidentialEnvFSMOpsVersion},
		{"a server whose version was never written gives 0", &activeVersionStubCluster{Noop: cluster.NewNoop("server-1", "http://s1", "")}, http.StatusOK, 0},
		{"an agent refuses", &cluster.Agent{}, http.StatusServiceUnavailable, 0},
		{"a client with no version refuses", cluster.NewNoop("node-a", "http://a", ""), http.StatusServiceUnavailable, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			drainTestHandler(t, tc.client).clusterInternalActiveVersion(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalActiveVersionPath, nil))
			if rr.Code != tc.status {
				t.Fatalf("status = %d (%s), want %d", rr.Code, rr.Body.String(), tc.status)
			}
			if tc.status != http.StatusOK {
				return
			}
			var resp cluster.ActiveVersionResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || resp.FSMOpsVersion != tc.fv {
				t.Fatalf("body %s (%v), want fv %d", rr.Body.String(), err, tc.fv)
			}
		})
	}
	t.Run("no cluster", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		// service.New attaches a single-node stand-in; with it the handler
		// would answer from its other branch.
		svc.ClearClusterForTest()
		h := &handlers{deps: Deps{Service: svc, Logger: logger}}
		rr := httptest.NewRecorder()
		h.clusterInternalActiveVersion(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalActiveVersionPath, nil))
		if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "not enabled on this node") {
			t.Fatalf("status = %d (%s), want 503: not enabled", rr.Code, rr.Body.String())
		}
	})
}

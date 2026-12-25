package v1

import (
	"context"
	"encoding/json"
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

type changesStubCluster struct {
	*cluster.Noop
	gotSince uint64
	gotWait  time.Duration
}

func (c *changesStubCluster) PlacementChanges(_ context.Context, since uint64, wait time.Duration) cluster.PlacementChangesResponse {
	c.gotSince, c.gotWait = since, wait
	return cluster.PlacementChangesResponse{
		Next: 42,
		Changes: []cluster.PlacementChange{
			{Index: 41, SandboxID: "sb1", Placement: &cluster.Placement{SandboxID: "sb1", SecretRef: "sealed-ref", SecretVersion: 3}},
			{Index: 42, SandboxID: "sb2", Deleted: true},
		},
	}
}

func placementChangesHandlers(t *testing.T, c cluster.Client) *handlers {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	if c != nil {
		svc.AttachCluster(c)
	}
	return &handlers{deps: Deps{Service: svc, Logger: logger}}
}

func TestClusterInternalPlacementChangesHandler(t *testing.T) {
	stub := &changesStubCluster{Noop: cluster.NewNoop("srv", "", "")}
	h := placementChangesHandlers(t, stub)

	rr := httptest.NewRecorder()
	h.clusterInternalPlacementChanges(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalPlacementChangesPath+"?since=40&wait=5s", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	if stub.gotSince != 40 || stub.gotWait != 5*time.Second {
		t.Fatalf("server got since=%d wait=%v, want 40 and 5s", stub.gotSince, stub.gotWait)
	}
	var resp cluster.PlacementChangesResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Next != 42 || len(resp.Changes) != 2 || !resp.Changes[1].Deleted {
		t.Fatalf("resp = %+v", resp)
	}
	// Same redaction as the page walk it replaces.
	if p := resp.Changes[0].Placement; p == nil || p.SecretRef != "" || p.SecretVersion != 0 {
		t.Fatalf("secret handle leaked through the feed: %+v", p)
	}

	for _, bad := range []string{"?since=abc", "?since=-1", "?wait=nope", "?wait=-3s"} {
		rr := httptest.NewRecorder()
		h.clusterInternalPlacementChanges(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalPlacementChangesPath+bad, nil))
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, rr.Code)
		}
	}
}

// genStubCluster is a server whose cell generation id is id.
type genStubCluster struct {
	changesStubCluster
	id string
}

func (c *genStubCluster) CellGenerationServing() (cluster.CellGeneration, bool, bool) {
	return cluster.CellGeneration{ID: c.id}, c.id != "", true
}

// A long-poll parked across a restore's new id answers 503: what it read
// may be the new history, under the node's old id (design note 2.2 rule
// 6). A read is simply read again. With the id unchanged, or for a call
// from no node of this build, it answers as before.
func TestClusterInternalPlacementChangesRefusesAMovedGeneration(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	cases := []struct {
		name   string
		start  string
		now    string
		status int
	}{
		{"moved under the read", a, b, http.StatusServiceUnavailable},
		{"unchanged", a, a, http.StatusOK},
		{"a call without the header", "", b, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &genStubCluster{changesStubCluster: changesStubCluster{Noop: cluster.NewNoop("srv", "", "")}, id: tc.now}
			h := placementChangesHandlers(t, stub)
			req := httptest.NewRequest(http.MethodGet, cluster.PublicInternalPlacementChangesPath+"?since=40", nil)
			if tc.start != "" {
				req = req.WithContext(cluster.ContextWithCellGenerationStart(req.Context(), tc.start))
			}
			rr := httptest.NewRecorder()
			h.clusterInternalPlacementChanges(rr, req)
			if rr.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rr.Code, tc.status, rr.Body.String())
			}
			if tc.status == http.StatusServiceUnavailable && rr.Header().Get("Retry-After") == "" {
				t.Fatal("a 503 with no Retry-After")
			}
		})
	}
}

// Agents and the single-node Noop hold no change log: 503, never an empty
// "no changes" that a caller would trust.
func TestClusterInternalPlacementChangesNotServedWithoutALog(t *testing.T) {
	for name, c := range map[string]cluster.Client{
		"noop":       cluster.NewNoop("n", "", ""),
		"no cluster": nil,
	} {
		h := placementChangesHandlers(t, c)
		if c == nil {
			h.deps.Service.ClearClusterForTest()
		}
		rr := httptest.NewRecorder()
		h.clusterInternalPlacementChanges(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalPlacementChangesPath, nil))
		if rr.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: status = %d, want 503", name, rr.Code)
		}
	}
}

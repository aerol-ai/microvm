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

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
)

type ownedRecoveryStubCluster struct {
	*cluster.Noop
	askedOwner    string
	askedLimit    int
	askedToken    string
	reassignFrom  string
	reassignID    string
	reassignIncID string
	reassignCap   bool
	reassignErr   error
}

func (c *ownedRecoveryStubCluster) OwnedRecoveryPlacements(ownerID string, limit int, pageToken string) cluster.OwnedRecoveryResponse {
	c.askedOwner, c.askedLimit, c.askedToken = ownerID, limit, pageToken
	return cluster.OwnedRecoveryResponse{
		Placements:    []cluster.Placement{{SandboxID: "sb-owned", OwnerNodeID: ownerID}},
		Authoritative: true,
	}
}

func (c *ownedRecoveryStubCluster) ReassignStuckPlacement(_ context.Context, requesterID, sandboxID, incarnationID string, capacityRefused bool) error {
	c.reassignFrom, c.reassignID, c.reassignIncID, c.reassignCap = requesterID, sandboxID, incarnationID, capacityRefused
	return c.reassignErr
}

func newOwnedRecoveryHandlers(t *testing.T, stub cluster.Client) *handlers {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(stub)
	return &handlers{deps: Deps{Service: svc, Logger: logger}}
}

func withPeer(r *http.Request, nodeID string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), clusterPeerNodeIDContextKey{}, nodeID))
}

// The owner is the mTLS-authenticated peer identity, never a request field —
// otherwise a worker could ask for (and receive the specs and secret handles
// of) another node's placements.
func TestClusterInternalOwnedRecoveryUsesAuthenticatedPeer(t *testing.T) {
	stub := &ownedRecoveryStubCluster{Noop: cluster.NewNoop("srv", "http://srv", "")}
	h := newOwnedRecoveryHandlers(t, stub)

	body := `{"limit":64,"page_token":"sb-cursor"}`
	req := withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalOwnedRecoveryPath, strings.NewReader(body)), "wrk-a")
	rr := httptest.NewRecorder()
	h.clusterInternalOwnedRecovery(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	if stub.askedOwner != "wrk-a" || stub.askedLimit != 64 || stub.askedToken != "sb-cursor" {
		t.Fatalf("asked owner=%q limit=%d token=%q", stub.askedOwner, stub.askedLimit, stub.askedToken)
	}
	var resp cluster.OwnedRecoveryResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.Authoritative || len(resp.Placements) != 1 {
		t.Fatalf("response = %+v", resp)
	}

	anon := httptest.NewRequest(http.MethodPost, cluster.PublicInternalOwnedRecoveryPath, strings.NewReader(`{}`))
	anonRR := httptest.NewRecorder()
	h.clusterInternalOwnedRecovery(anonRR, anon)
	if anonRR.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated owned-recovery = %d, want 403", anonRR.Code)
	}
}

// A node with no FSM cannot answer the query; that must be a 503, not an empty
// "you own nothing" the worker would act on.
func TestClusterInternalOwnedRecoveryWithoutPlacementState(t *testing.T) {
	h := newOwnedRecoveryHandlers(t, cluster.NewNoop("wrk", "http://wrk", ""))
	req := withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalOwnedRecoveryPath, strings.NewReader(`{}`)), "wrk-a")
	rr := httptest.NewRecorder()
	h.clusterInternalOwnedRecovery(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rr.Code)
	}
}

func TestClusterInternalReassignStuck(t *testing.T) {
	stub := &ownedRecoveryStubCluster{Noop: cluster.NewNoop("srv", "http://srv", "")}
	h := newOwnedRecoveryHandlers(t, stub)

	body := `{"sandbox_id":"sb-stuck","incarnation_id":"inc-1"}`
	req := withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalReassignStuckPath, strings.NewReader(body)), "wrk-a")
	rr := httptest.NewRecorder()
	h.clusterInternalReassignStuck(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	if stub.reassignFrom != "wrk-a" || stub.reassignID != "sb-stuck" || stub.reassignIncID != "inc-1" || stub.reassignCap {
		t.Fatalf("reassign from=%q id=%q inc=%q capacity refused=%v", stub.reassignFrom, stub.reassignID, stub.reassignIncID, stub.reassignCap)
	}
	// A worker whose admitter refused the recreate says so; the leader needs
	// it to hand back a placement no other node can take.
	refused := withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalReassignStuckPath,
		strings.NewReader(`{"sandbox_id":"sb-stuck","incarnation_id":"inc-1","capacity_refused":true}`)), "wrk-a")
	h.clusterInternalReassignStuck(httptest.NewRecorder(), refused)
	if !stub.reassignCap {
		t.Fatal("capacity_refused did not reach ReassignStuckPlacement")
	}

	stub.reassignErr = cluster.ErrStuckReassignNotOwner
	conflict := withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalReassignStuckPath, strings.NewReader(body)), "wrk-old")
	conflictRR := httptest.NewRecorder()
	h.clusterInternalReassignStuck(conflictRR, conflict)
	if conflictRR.Code != http.StatusConflict {
		t.Fatalf("non-owner reassign = %d, want 409", conflictRR.Code)
	}

	stub.reassignErr = cluster.ErrUnknownSandbox
	missing := withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalReassignStuckPath, strings.NewReader(body)), "wrk-a")
	missingRR := httptest.NewRecorder()
	h.clusterInternalReassignStuck(missingRR, missing)
	if missingRR.Code != http.StatusNotFound {
		t.Fatalf("unknown sandbox reassign = %d, want 404", missingRR.Code)
	}

	anon := httptest.NewRequest(http.MethodPost, cluster.PublicInternalReassignStuckPath, strings.NewReader(body))
	anonRR := httptest.NewRecorder()
	h.clusterInternalReassignStuck(anonRR, anon)
	if anonRR.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated reassign = %d, want 403", anonRR.Code)
	}
}

// ownedRecoveryAtStub answers the fenced read, so the handler must pick it.
type ownedRecoveryAtStub struct {
	ownedRecoveryStubCluster
	askedGeneration string
}

func (c *ownedRecoveryAtStub) OwnedRecoveryPlacementsAt(ownerID, generation string, limit int, pageToken string) cluster.OwnedRecoveryResponse {
	c.askedGeneration = generation
	c.askedOwner, c.askedLimit, c.askedToken = ownerID, limit, pageToken
	return cluster.OwnedRecoveryResponse{Authoritative: generation == "gen-a"}
}

// The worker's cell id reaches the fenced read: a server on another id
// answers not authoritative, so it never hands out a row a restore froze
// (internal/cluster/restored_frozen.go).
func TestClusterInternalOwnedRecoveryPassesTheWorkersCellID(t *testing.T) {
	stub := &ownedRecoveryAtStub{ownedRecoveryStubCluster: ownedRecoveryStubCluster{Noop: cluster.NewNoop("srv", "http://srv", "")}}
	h := newOwnedRecoveryHandlers(t, stub)
	for gen, want := range map[string]bool{"gen-a": true, "gen-b": false} {
		body := `{"limit":8,"page_token":"sb-c","generation":"` + gen + `"}`
		rr := httptest.NewRecorder()
		h.clusterInternalOwnedRecovery(rr, withPeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalOwnedRecoveryPath, strings.NewReader(body)), "wrk-a"))
		var resp cluster.OwnedRecoveryResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %v", gen, rr.Code, err)
		}
		if stub.askedGeneration != gen || stub.askedOwner != "wrk-a" || stub.askedLimit != 8 || stub.askedToken != "sb-c" || resp.Authoritative != want {
			t.Fatalf("%s: asked gen=%q owner=%q limit=%d token=%q, authoritative %v", gen, stub.askedGeneration, stub.askedOwner, stub.askedLimit, stub.askedToken, resp.Authoritative)
		}
	}
}

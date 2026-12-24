package service

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// HasLocalSandbox decides, while a cluster node's placement view catches up
// after a restart, whether the router may serve a request locally. Only a
// definite miss may say false: a store error must reach the handler as that
// error, never become a guessed "absent".
func TestHasLocalSandbox(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID: "sb-here", Image: "alpine", Status: models.SandboxStatusStarted, OwnerRef: "tenant-a",
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Unscoped on purpose: the handler that serves the row applies scoping.
	if !svc.HasLocalSandbox(controlplane.ContextWithAccess(ctx, paymentsToken()), "sb-here") {
		t.Fatal("a held row must report true regardless of the caller's tenant")
	}
	if svc.HasLocalSandbox(ctx, "sb-elsewhere") {
		t.Fatal("a missing row must report false")
	}
	if svc.HasLocalSandbox(ctx, "  ") {
		t.Fatal("an empty id must report false")
	}
	var nilSvc *Service
	if nilSvc.HasLocalSandbox(ctx, "sb-here") {
		t.Fatal("a nil service holds nothing")
	}

	_ = st.Close()
	if !svc.HasLocalSandbox(ctx, "sb-elsewhere") {
		t.Fatal("a store error must not read as absent")
	}
}

// LocalSandboxInACut is the owner's own answer to a call forwarded in a cut
// (cluster/cut_routing.go): serve only a held row the cell does not recreate; a
// missing or destroyed row is a 404; a recreate row, a row released for a
// move (fence lapsed or not) and a store error keep the cut's 503.
func TestLocalSandboxInACut(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	now := time.Now().UTC()
	for _, sb := range []*models.Sandbox{
		{ID: "sb-stays", Status: models.SandboxStatusStarted},
		{ID: "sb-stopped", Status: models.SandboxStatusStopped},
		{ID: "sb-recreate", Status: models.SandboxStatusStarted, Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}},
		{ID: "sb-none-policy", Status: models.SandboxStatusStarted, Failover: &models.Failover{Policy: models.FailoverPolicyNone}},
		{ID: "sb-destroyed", Status: models.SandboxStatusDestroyed},
		{ID: "sb-moving", Status: models.SandboxStatusStopped, StatusReason: statusReasonMoveReleased},
		{ID: "sb-moved-lapsed", Status: models.SandboxStatusStopped, StatusReason: statusReasonMoveReleasedStopped, UpdatedAt: now.Add(-time.Hour)},
	} {
		sb.Image, sb.CreatedAt, sb.LastActiveAt = "alpine", now, now
		if sb.UpdatedAt.IsZero() {
			sb.UpdatedAt = now
		}
		if err := st.Create(ctx, sb); err != nil {
			t.Fatalf("Create %s: %v", sb.ID, err)
		}
	}
	for _, tc := range []struct {
		id                     string
		wantHeld, wantServable bool
	}{
		{id: "sb-stays", wantHeld: true, wantServable: true},
		{id: "sb-stopped", wantHeld: true, wantServable: true},
		{id: "sb-none-policy", wantHeld: true, wantServable: true},
		{id: "sb-recreate", wantHeld: true},
		{id: "sb-moving", wantHeld: true},
		{id: "sb-moved-lapsed", wantHeld: true},
		{id: "sb-destroyed"},
		{id: "sb-elsewhere"},
		{id: "  "},
	} {
		held, servable := svc.LocalSandboxInACut(ctx, tc.id)
		if held != tc.wantHeld || servable != tc.wantServable {
			t.Errorf("%q: held %v servable %v, want %v %v", tc.id, held, servable, tc.wantHeld, tc.wantServable)
		}
	}
	var nilSvc *Service
	if held, servable := nilSvc.LocalSandboxInACut(ctx, "sb-stays"); held || servable {
		t.Fatal("a nil service holds nothing")
	}
	_ = st.Close()
	if held, servable := svc.LocalSandboxInACut(ctx, "sb-stays"); !held || servable {
		t.Fatalf("a store error: held %v servable %v, want true false (never a 404)", held, servable)
	}
}

// RouteRecheck is the router's F7 switch (SB_CLUSTER_ROUTE_RECHECK): on
// unless turned off, and a nil service routes nothing again.
func TestRouteRecheck(t *testing.T) {
	if !(&Service{}).RouteRecheck() {
		t.Fatal("RouteRecheck = false by default")
	}
	if (&Service{cfg: config.Config{ClusterRouteRecheckOff: true}}).RouteRecheck() {
		t.Fatal("RouteRecheck = true with SB_CLUSTER_ROUTE_RECHECK=false")
	}
	var nilSvc *Service
	if nilSvc.RouteRecheck() {
		t.Fatal("a nil service must not route again")
	}
}

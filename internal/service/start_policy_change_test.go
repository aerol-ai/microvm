package service

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// hookRoutes runs a step of the test when the start drops a private
// sandbox's route: after the start put the container's policy in, and
// before it wrote its row.
type hookRoutes struct {
	publicRouteWriter
	onDelete func()
}

func (h *hookRoutes) DeleteSandboxRoute(ctx context.Context, id string) error {
	if h.onDelete != nil {
		f := h.onDelete
		h.onDelete = nil
		f()
	}
	return h.publicRouteWriter.DeleteSandboxRoute(ctx, id)
}

// A container's policy change that lands after its start put the stored
// policy in, and before the row said started, is applied by the start. It
// found the row stopped, so it was only stored; before, the start then
// wrote its old policy back over it, and with only the row fixed the old
// rules would run until the next reconcile pass.
func TestContainerStartAppliesAPolicyChangedDuringIt(t *testing.T) {
	ctx := context.Background()
	svc, _, rt := newPolicyHarness(t)
	private := false
	seedPolicySandbox(t, svc, models.Sandbox{
		Status: models.SandboxStatusStopped, AllowPublicTraffic: &private,
		NetworkAllowOut: []string{"1.1.1.0/24"},
	})
	svc.routeWriter = &hookRoutes{publicRouteWriter: svc.caddy, onDelete: func() {
		if _, err := svc.UpdateNetworkPolicy(ctx, "sb-pol", models.NetworkPolicyRequest{NetworkAllowOut: []string{"2.2.2.0/24"}}); err != nil {
			t.Errorf("policy change: %v", err)
		}
	}}
	if _, err := svc.StartSandbox(ctx, "sb-pol"); err != nil {
		t.Fatal(err)
	}
	sb := rowStatus(t, svc, "sb-pol")
	if !slices.Equal(sb.NetworkAllowOut, []string{"2.2.2.0/24"}) {
		t.Fatalf("row allows %v, want [2.2.2.0/24]", sb.NetworkAllowOut)
	}
	rt.pmu.Lock()
	applied := slices.Clone(rt.applied)
	rt.pmu.Unlock()
	if len(applied) == 0 || !slices.Equal(applied[len(applied)-1], []string{"2.2.2.0/24"}) {
		t.Fatalf("rules applied %v, want the changed [2.2.2.0/24] last", applied)
	}
	if st, err := svc.store.GetEgressState(ctx, "sb-pol"); err != nil || st.Installed != nil {
		t.Fatalf("the change's transition is still open: %+v %v", st.Installed, err)
	}
}

// If applying that change fails, the start still succeeds and the sandbox
// is held shut, as any failed policy apply leaves it, rather than running
// the older rules.
func TestContainerStartHoldsWhenTheChangedPolicyFails(t *testing.T) {
	ctx := context.Background()
	svc, _, rt := newPolicyHarness(t)
	private := false
	seedPolicySandbox(t, svc, models.Sandbox{
		Status: models.SandboxStatusStopped, AllowPublicTraffic: &private,
		NetworkAllowOut: []string{"1.1.1.0/24"},
	})
	svc.routeWriter = &hookRoutes{publicRouteWriter: svc.caddy, onDelete: func() {
		if _, err := svc.UpdateNetworkPolicy(ctx, "sb-pol", models.NetworkPolicyRequest{NetworkAllowOut: []string{"2.2.2.0/24"}}); err != nil {
			t.Errorf("policy change: %v", err)
		}
		rt.pmu.Lock()
		rt.applyErr = errors.New("firewall busy")
		rt.pmu.Unlock()
	}}
	if _, err := svc.StartSandbox(ctx, "sb-pol"); err != nil {
		t.Fatalf("start: %v", err)
	}
	st, err := svc.store.GetEgressState(ctx, "sb-pol")
	if err != nil || st.HoldReason != egressHoldApplyFailed {
		t.Fatalf("hold %q (%v), want %q", st.HoldReason, err, egressHoldApplyFailed)
	}
}

// A start event whose sandbox was destroyed after the event read its row
// puts no rules in and writes nothing: the row stays gone. Before, the
// event's whole-row write inserted it again.
func TestStartEventDoesNotBringBackAGoneRow(t *testing.T) {
	ctx := context.Background()
	svc, rt := newHookService(t)
	startedDockerRow(t, svc, "sb-1")
	read := rowStatus(t, svc, "sb-1")
	if err := svc.store.Delete(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	rt.inspect = map[string]*models.SandboxRuntimeState{
		"ctr-sb-1": {SandboxID: "sb-1", ContainerID: "ctr-sb-1", ContainerIP: "10.0.0.10", Status: models.SandboxStatusStarted},
	}
	if err := svc.handleStartEvent(ctx, read); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("start event for a gone row: %v, want not found", err)
	}
	if _, err := svc.store.Get(ctx, "sb-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the destroyed row came back: %v", err)
	}
}

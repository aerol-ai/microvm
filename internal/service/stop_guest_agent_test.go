package service

import (
	"context"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestStopHandsTheFirecrackerDriverItsGuestAgent: every stop of a
// Firecracker sandbox goes through stopSandboxLocked, which puts the
// guest's address and token on the runtime's context. The driver uses
// them only to sync a guest that cannot freeze its disk, before the pause
// (internal/runtime/firecracker guest_sync.go). A container sandbox's stop
// carries nothing: no other driver reads it.
func TestStopHandsTheFirecrackerDriverItsGuestAgent(t *testing.T) {
	ctx := context.Background()
	dockerRT := &recordingRuntime{}
	fireRT := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, dockerRT)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(fireRT)

	for _, tc := range []struct {
		id   string
		stop func(id string) (*models.Sandbox, error)
	}{
		{"sb-agent-user-stop", func(id string) (*models.Sandbox, error) { return svc.StopSandbox(ctx, id) }},
		{"sb-agent-pause", func(id string) (*models.Sandbox, error) { return svc.PauseSandbox(ctx, id) }},
		{"sb-agent-lifecycle", func(id string) (*models.Sandbox, error) {
			return svc.stopSandboxInternal(ctx, id, stopModeLifecycle)
		}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			sb := firecrackerSandboxForTest(tc.id)
			sb.ContainerIP = "172.16.0.21"
			sb.ToolboxToken = "tok-" + tc.id
			if err := st.Create(ctx, sb); err != nil {
				t.Fatalf("Create: %v", err)
			}
			before := len(fireRT.stopAgents)
			stopped, err := tc.stop(sb.ID)
			if err != nil {
				t.Fatalf("stop: %v", err)
			}
			want := []runtime.GuestAgent{{Address: "172.16.0.21", Token: "tok-" + tc.id}}
			if got := fireRT.stopAgents[before:]; !slices.Equal(got, want) {
				t.Fatalf("the driver's stop carried %v, want the guest's address and token", got)
			}
			// The rest of the stop is as before.
			if stopped.Status != models.SandboxStatusStopped || stopped.ContainerIP != "" {
				t.Fatalf("stopped = %+v", stopped)
			}
		})
	}

	sb := firecrackerSandboxForTest("sb-agent-docker")
	sb.Runtime = models.RuntimeDocker
	sb.TemplateID, sb.OverlaySizeGB = "", 0
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	if len(dockerRT.stopAgents) != 1 || dockerRT.stopAgents[0] != (runtime.GuestAgent{}) {
		t.Fatalf("a container stop carried %v, want no guest agent", dockerRT.stopAgents)
	}
}

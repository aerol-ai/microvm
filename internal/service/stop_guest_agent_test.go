package service

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestStartRollbackHandsTheFirecrackerDriverItsGuestAgent: a start that
// fails after the runtime started the VM (here, a Caddy error on its
// public route) stops it again (undoStart). That stop is a stop of the
// guest like any other, so it carries the guest agent at the address the
// start gave the VM: a guest that cannot freeze, with an older agent, is
// synced before its pause, not stopped unflushed. A container's rollback
// carries nothing.
func TestStartRollbackHandsTheFirecrackerDriverItsGuestAgent(t *testing.T) {
	const ip = "10.0.0.78"
	for _, tc := range []struct {
		name    string
		runtime string
		want    runtime.GuestAgent
	}{
		{"firecracker", models.RuntimeFirecracker, runtime.GuestAgent{Address: ip, Token: "tok-rollback"}},
		{"docker", models.RuntimeDocker, runtime.GuestAgent{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "sb-rollback-agent"
			rt := &recordingRuntime{
				startState: &models.SandboxRuntimeState{SandboxID: id, ContainerID: id, ContainerIP: ip, Status: models.SandboxStatusStarted},
				managed:    map[string]*models.SandboxRuntimeState{},
			}
			svc, st, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), rt)
			fake := withRollbackCaddy(t, svc, false)
			if tc.runtime == models.RuntimeFirecracker {
				svc.SetFirecrackerRuntime(&listingVM{recordingRuntime: rt})
				svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384,
					SupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
					capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
			}
			ctx := context.Background()
			now := time.Now().UTC()
			public := true
			if err := st.Create(ctx, &models.Sandbox{ID: id, Name: id, AuditIncarnationID: "inc-1", Image: "alpine:3.20", Status: models.SandboxStatusStopped,
				Runtime: tc.runtime, ToolboxToken: "tok-rollback", CPU: 1, MemoryMB: 256, DiskGB: 5, AllowPublicTraffic: &public,
				CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
				t.Fatalf("seed: %v", err)
			}
			fake.setFail(caddy.SandboxRouteID(id))
			if _, err := svc.StartSandbox(ctx, id); err == nil {
				t.Fatal("start: want the Caddy error")
			}
			if len(rt.stopRefs) != 1 || !slices.Equal(rt.stopAgents, []runtime.GuestAgent{tc.want}) {
				t.Fatalf("the rollback's stops %v carried %v, want one with %v", rt.stopRefs, rt.stopAgents, tc.want)
			}
		})
	}
}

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

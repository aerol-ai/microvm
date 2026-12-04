package service

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCreateSandboxRefusesACommandAFirecrackerVMCannotCarry pins that a KVM
// Firecracker create whose container_command the VM cannot take (it rides
// the guest kernel's command line) is refused before the driver runs, for
// an explicit runtime, a template and the node's default runtime alike. A
// command that fits reaches the driver unchanged, and Docker takes any.
func TestCreateSandboxRefusesACommandAFirecrackerVMCannotCarry(t *testing.T) {
	ctx := context.Background()
	tooLong := []string{"sh", "-c", strings.Repeat("echo hi; ", 100)}
	tests := []struct {
		name           string
		defaultRuntime string
		req            models.CreateSandboxRequest
		want           string
	}{
		{name: "explicit runtime, too long", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, ContainerCommand: tooLong}, want: "at most 768"},
		{name: "explicit runtime, no program", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, ContainerCommand: []string{""}}, want: "container_command[0] is empty"},
		{name: "the node's default runtime", defaultRuntime: models.RuntimeFirecracker, req: models.CreateSandboxRequest{ContainerCommand: tooLong}, want: "at most 768"},
		{name: "a command that fits", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, ContainerCommand: []string{"sleep", "60"}}},
		{name: "Docker takes any command", req: models.CreateSandboxRequest{Runtime: models.RuntimeDocker, ContainerCommand: tooLong}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, rt := newPolicyHarness(t)
			svc.cfg.EnableFirecracker = true
			svc.admitter = nil
			svc.SetFirecrackerRuntime(firewalledFC{rt})
			if tt.defaultRuntime != "" {
				svc.cfg.Runtime = tt.defaultRuntime
			}
			req := tt.req
			req.Image = "docker://alpine"
			_, err := svc.CreateSandbox(ctx, req)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("CreateSandbox = %v, want %q", err, tt.want)
				}
				if rt.createCalls != 0 {
					t.Fatalf("the driver ran %d times for a refused command", rt.createCalls)
				}
				return
			}
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			if rt.createCalls != 1 || !slices.Equal(rt.lastCreateReq.ContainerCommand, req.ContainerCommand) {
				t.Fatalf("driver calls %d, command %q; want 1 and %q", rt.createCalls, rt.lastCreateReq.ContainerCommand, req.ContainerCommand)
			}
		})
	}
}

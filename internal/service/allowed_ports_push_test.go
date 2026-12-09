package service

import (
	"context"
	"log/slog"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// podPortsRuntime is a pod-mode runtime: it takes the port list by sandbox
// (runtime.SandboxPortsPusher). It embeds recordingRuntime, a
// ContainerRuntime, so the test also shows the service prefers the
// by-sandbox push.
type podPortsRuntime struct {
	*recordingRuntime
	refs, tokens []string
	lists        [][]int
}

func (r *podPortsRuntime) PushSandboxAllowedPorts(_ context.Context, ref, token string, ports []int) error {
	r.refs = append(r.refs, ref)
	r.tokens = append(r.tokens, token)
	r.lists = append(r.lists, append([]int(nil), ports...))
	return nil
}

// syncAllowedPorts sends a pod-mode sandbox's list by sandbox, and a
// container's by its address; a token-gated port is never on it.
func TestSyncAllowedPortsByRuntimeKind(t *testing.T) {
	exposed := []models.ExposedPort{
		{Port: 8080, Protocol: models.ExposedPortProtocolHTTP},
		{Port: 9000, Protocol: models.ExposedPortProtocolHTTP, Visibility: models.ExposedPortVisibilityToken},
	}
	t.Run("pod mode: by sandbox", func(t *testing.T) {
		rt := &podPortsRuntime{recordingRuntime: &recordingRuntime{}}
		s := &Service{logger: slog.New(slog.DiscardHandler), kubepod: rt}
		s.syncAllowedPorts(context.Background(), &models.Sandbox{
			ID: "sb-pod", Engine: models.ContainerEngineKubepod, Status: models.SandboxStatusStarted,
			ContainerIP: "10.1.0.5", ContainerID: "sb-pod-0", ToolboxToken: "tok", ExposedPorts: exposed,
		})
		if !slices.Equal(rt.refs, []string{"sb-pod-0"}) || !slices.Equal(rt.tokens, []string{"tok"}) || len(rt.lists) != 1 || !slices.Equal(rt.lists[0], []int{8080}) {
			t.Fatalf("by-sandbox pushes: refs %v tokens %v lists %v; want sb-pod-0, tok, [8080]", rt.refs, rt.tokens, rt.lists)
		}
		if len(rt.pushes) != 0 {
			t.Fatalf("by-address pushes %+v; a pod is pushed by sandbox only", rt.pushes)
		}
	})
	t.Run("containerd: by address", func(t *testing.T) {
		rt := &recordingRuntime{}
		s := &Service{logger: slog.New(slog.DiscardHandler), containerd: rt}
		s.syncAllowedPorts(context.Background(), &models.Sandbox{
			ID: "sb-ctr", Engine: models.ContainerEngineContainerd, Status: models.SandboxStatusStarted,
			ContainerIP: "10.88.0.9", ToolboxToken: "tok", ExposedPorts: exposed,
		})
		if len(rt.pushes) != 1 || rt.pushes[0].containerIP != "10.88.0.9" || rt.pushes[0].token != "tok" || !slices.Equal(rt.pushes[0].ports, []int{8080}) {
			t.Fatalf("pushes = %+v; want one to 10.88.0.9 with [8080]", rt.pushes)
		}
	})
	t.Run("an engine with no driver here: nothing", func(t *testing.T) {
		s := &Service{logger: slog.New(slog.DiscardHandler)}
		s.syncAllowedPorts(context.Background(), &models.Sandbox{
			ID: "sb-none", Engine: models.ContainerEngineKubepod, Status: models.SandboxStatusStarted,
			ContainerIP: "10.1.0.6", ExposedPorts: exposed,
		})
	})
}

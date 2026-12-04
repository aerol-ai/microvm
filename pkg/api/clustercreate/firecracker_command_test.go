package clustercreate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestPrepareRefusesACommandAFirecrackerVMCannotCarry pins that a KVM
// Firecracker create whose container_command the VM cannot take is refused
// with a 400 before the reservation and the forward, not by the target's
// driver after them. Other runtimes, and a create whose runtime is the
// target's default, are left to the target.
func TestPrepareRefusesACommandAFirecrackerVMCannotCarry(t *testing.T) {
	tooLong := []string{"sh", "-c", strings.Repeat("echo hi; ", 100)}
	tests := []struct {
		name    string
		req     models.CreateSandboxRequest
		refused string
	}{
		{name: "KVM Firecracker, too long", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, ContainerCommand: tooLong}, refused: "at most 768"},
		{name: "a template, no program", req: models.CreateSandboxRequest{TemplateID: "py311", ContainerCommand: []string{""}}, refused: "container_command[0] is empty"},
		{name: "KVM Firecracker, a NUL byte", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, ContainerCommand: []string{"sh", "\x00"}}, refused: "NUL byte"},
		{name: "the target's default runtime", req: models.CreateSandboxRequest{ContainerCommand: tooLong}},
		{name: "Docker", req: models.CreateSandboxRequest{Runtime: models.RuntimeDocker, ContainerCommand: tooLong}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stub := &clusterStub{
				Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
				selectTarget: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
			}
			svc := testServiceWithCluster(stub)
			r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
			w := httptest.NewRecorder()
			req := tt.req
			req.Image = "alpine:3.20"
			_, ok := Prepare(w, r, svc, req, nil, PrepareOptions{})
			if tt.refused == "" {
				if strings.Contains(w.Body.String(), "container_command") {
					t.Fatalf("refused for the command: %d %s", w.Code, w.Body.String())
				}
				return
			}
			if ok || w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.refused) {
				t.Fatalf("Prepare = %v, %d %s; want a 400 naming %q", ok, w.Code, w.Body.String(), tt.refused)
			}
			if len(stub.reserveCalls) != 0 {
				t.Fatalf("ReserveOnTarget calls = %d, want 0", len(stub.reserveCalls))
			}
		})
	}
}

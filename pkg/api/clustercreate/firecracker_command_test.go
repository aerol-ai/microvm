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

// TestPrepareRefusesAConfidentialCommandBeforeTheReservation pins that a
// confidential create whose container_command its Nitro guest cannot take
// is a 400 from the router, with no placement and no Raft reservation. It
// used to pass the router (firecracker-nitro is not the KVM runtime) and
// be refused only by the worker's driver, after the reservation. The same
// create with a command that fits still reaches both, so the refusal is
// the command's alone. With plain env as well, the command is named first
// (400, not the 409 for env). A firecracker-nitro create without the
// confidential field has its own refusal
// (TestPrepareRefusesACommandOnPlainNitro).
func TestPrepareRefusesAConfidentialCommandBeforeTheReservation(t *testing.T) {
	image := "alpine@sha256:" + strings.Repeat("a", 64)
	tooLong := []string{"sh", "-c", strings.Repeat("echo hi; ", 100)}
	for _, tc := range []struct {
		name     string
		argv     []string
		env      map[string]string
		refused  string
		reserves int
	}{
		{name: "over the limit", argv: tooLong, refused: "at most 768"},
		{name: "a NUL byte", argv: []string{"sh", "-c", "a\x00b"}, refused: "NUL byte"},
		{name: "a command that fits", argv: []string{"sleep", "60"}, reserves: 1},
		{name: "plain env too: the command first", argv: tooLong, env: map[string]string{"TOKEN": "secret-value"}, refused: "at most 768"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clusterStub{
				Noop:         cluster.NewNoop("node-a", "", ""),
				selectTarget: cluster.PlacementTarget{NodeID: "worker-b", APIURL: "http://worker-b"},
			}
			var status int
			var msg string
			writer := func(_ http.ResponseWriter, s int, _, m string) { status, msg = s, m }
			req := models.CreateSandboxRequest{Image: image, ContainerCommand: tc.argv, Env: tc.env, Confidential: &models.ConfidentialRequest{Profile: "sealed"}}
			_, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil),
				testServiceWithCluster(stub), req, writer, PrepareOptions{SyncBody: true})
			if ok {
				t.Fatal("a create for a remote worker must forward, not run here")
			}
			if len(stub.reserveCalls) != tc.reserves {
				t.Fatalf("ReserveOnTarget calls = %d, want %d", len(stub.reserveCalls), tc.reserves)
			}
			if tc.refused == "" {
				if status != 0 {
					t.Fatalf("refused: %d %s", status, msg)
				}
				return
			}
			if status != http.StatusBadRequest || !strings.Contains(msg, tc.refused) || !strings.Contains(msg, models.ErrInvalidConfidential.Error()) {
				t.Fatalf("answer = %d %q, want a 400 naming %q", status, msg, tc.refused)
			}
			if strings.Contains(msg, "secret-value") {
				t.Fatalf("the refusal names the env: %s", msg)
			}
			if len(stub.selectReqs) != 0 {
				t.Fatalf("SelectPlacement calls = %d, want 0", len(stub.selectReqs))
			}
		})
	}
}

// TestPrepareRefusesACommandOnPlainNitro pins that a firecracker-nitro
// create without the confidential field that sets container_command is a
// 400 container_command_unsupported from the router, before placement and
// the Raft reservation. It used to pass, land on a direct-mode node and
// answer 201 while its guest never ran the command. The same create
// without a command, or with the field, still reaches both.
func TestPrepareRefusesACommandOnPlainNitro(t *testing.T) {
	image := "alpine@sha256:" + strings.Repeat("a", 64)
	cmd := []string{"python", "app.py"}
	for _, tc := range []struct {
		name    string
		req     models.CreateSandboxRequest
		refused bool
	}{
		{name: "a command", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, ContainerCommand: cmd}, refused: true},
		{name: "a command and plain env: the command first", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, ContainerCommand: cmd,
			Env: map[string]string{"TOKEN": "secret-value"}}, refused: true},
		{name: "no command", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}},
		{name: "the confidential field", req: models.CreateSandboxRequest{ContainerCommand: cmd, Confidential: &models.ConfidentialRequest{}}},
		{name: "KVM Firecracker", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, ContainerCommand: cmd}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clusterStub{
				Noop:         cluster.NewNoop("node-a", "", ""),
				selectTarget: cluster.PlacementTarget{NodeID: "worker-b", APIURL: "http://worker-b"},
			}
			var status int
			var code, msg string
			writer := func(_ http.ResponseWriter, s int, c, m string) { status, code, msg = s, c, m }
			req := tc.req
			req.Image = image
			_, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil),
				testServiceWithCluster(stub), req, writer, PrepareOptions{SyncBody: true})
			if ok {
				t.Fatal("a create for a remote worker must forward, not run here")
			}
			if !tc.refused {
				if status != 0 || len(stub.reserveCalls) != 1 {
					t.Fatalf("answer %d %q, reserves %d; want no refusal and 1 reservation", status, msg, len(stub.reserveCalls))
				}
				return
			}
			if status != http.StatusBadRequest || code != models.ErrorCodeContainerCommandUnsupported ||
				!strings.Contains(msg, "runs no container_command") || !strings.Contains(msg, "Use a confidential create") {
				t.Fatalf("answer = %d %q %q, want 400 %s naming the fix", status, code, msg, models.ErrorCodeContainerCommandUnsupported)
			}
			if strings.Contains(msg, "secret-value") {
				t.Fatalf("the refusal names the env: %s", msg)
			}
			if len(stub.selectReqs) != 0 || len(stub.reserveCalls) != 0 {
				t.Fatalf("a refused create reached placement: selects %d, reserves %d", len(stub.selectReqs), len(stub.reserveCalls))
			}
		})
	}
}

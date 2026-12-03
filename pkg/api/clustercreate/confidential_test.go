package clustercreate

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/models"
)

// confidentialFirecracker is a Firecracker driver on a confidential Nitro
// node; the refusal comes before any of its other methods.
type confidentialFirecracker struct{ runtime.Runtime }

func (confidentialFirecracker) Confidential() bool { return true }

// TestCreateOnSelectedNodeRefusesConfidentialSecrets: on a confidential
// node, the facades' shared create refuses a create with env, or one that
// asks to stop, before it seals and sends its secrets to peers, reserved
// or not; the same create of another runtime goes on.
func TestCreateOnSelectedNodeRefusesConfidentialSecrets(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	svc, _ := newCreateService(t, stub, false)
	svc.SetFirecrackerRuntime(confidentialFirecracker{})
	for _, tc := range []struct {
		name string
		req  models.CreateSandboxRequest
		res  string
	}{
		{"env, unreserved", models.CreateSandboxRequest{Image: "alpine@sha256:" + strings.Repeat("a", 64), Runtime: models.RuntimeFirecrackerNitro,
			Env: map[string]string{"TOKEN": "secret-value"}}, ""},
		{"env, reserved", models.CreateSandboxRequest{Image: "alpine@sha256:" + strings.Repeat("a", 64), Runtime: models.RuntimeFirecrackerNitro,
			Env: map[string]string{"TOKEN": "secret-value"}}, "res-1"},
		{"a stop timer", models.CreateSandboxRequest{Image: "alpine@sha256:" + strings.Repeat("a", 64), Runtime: models.RuntimeFirecracker,
			Lifecycle: &models.Lifecycle{StopAtAge: 3600e9}}, ""},
	} {
		_, err := CreateOnSelectedNode(context.Background(), svc, logger, tc.req, tc.res, CreateOptions{})
		if !errors.Is(err, service.ErrConfidentialRefused) || strings.Contains(err.Error(), "secret-value") {
			t.Errorf("%s: %v, want the confidential refusal", tc.name, err)
		}
	}
	if list, err := svc.ListSandboxes(context.Background(), nil); err != nil || len(list) != 0 {
		t.Fatalf("a refused create left %v (%v)", list, err)
	}
}

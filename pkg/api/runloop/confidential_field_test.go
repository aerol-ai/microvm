package runloop

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCreateDevboxNeverSetsConfidential: the Runloop facade has no way to
// ask for the create's confidential field (owner decision, 2026-12-03). A
// body that names it, or a sealed env, makes an ordinary create: the
// driver and the row get no field, and env is passed on as plain env.
func TestCreateDevboxNeverSetsConfidential(t *testing.T) {
	env := newTestEnv(t)
	view := env.mustCreate(t, map[string]any{
		"confidential":          map[string]any{"profile": "sealed", "sealed_env": "YWVyb2x2bS1lbnZib3gvMQ=="},
		"sealed_env":            "YWVyb2x2bS1lbnZib3gvMQ==",
		"metadata":              map[string]string{"confidential": "sealed", "sealed_env": "x"},
		"environment_variables": map[string]string{"TOKEN": "x"},
	})
	if env.runtime.lastReq.Confidential != nil {
		t.Fatalf("the driver got the confidential field: %+v", env.runtime.lastReq.Confidential)
	}
	if env.runtime.lastReq.Env["TOKEN"] != "x" {
		t.Fatalf("env = %v, want it passed on as plain env", env.runtime.lastReq.Env)
	}
	sb, err := env.svc.GetSandbox(context.Background(), view.ID)
	if err != nil {
		t.Fatalf("GetSandbox: %v", err)
	}
	if sb.Confidential != nil {
		t.Fatalf("the row records %+v", sb.Confidential)
	}
}

// confidentialFirecracker is a Firecracker driver on a confidential Nitro
// node: the create refuses before it calls any of its other methods.
type confidentialFirecracker struct{ runtime.Runtime }

func (confidentialFirecracker) Confidential() bool { return true }

// TestCreateDevboxPlainEnvOnConfidentialNode: a Runloop create with env
// on a node whose sandboxes are confidential gets 409 in Runloop's error
// shape ({"message"}, with x-should-retry: false so the SDK does not
// retry it), names no value, and makes nothing. The Runloop SDK cannot
// seal, so its env has no way into such a sandbox.
func TestCreateDevboxPlainEnvOnConfidentialNode(t *testing.T) {
	const canary = "bank-canary-runloop"
	env := newTestEnvWithConfig(t, func(cfg *config.Config) { cfg.Runtime, cfg.EnableFirecracker = models.RuntimeFirecrackerNitro, true })
	env.svc.SetFirecrackerRuntime(confidentialFirecracker{})
	rr := env.do(t, http.MethodPost, "", map[string]any{"environment_variables": map[string]string{"TOKEN": canary}}, nil)
	var got map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	msg, _ := got["message"].(string)
	if rr.Code != http.StatusConflict || rr.Header().Get("x-should-retry") != "false" || !strings.Contains(msg, "env would reach the guest") || len(got) != 1 {
		t.Fatalf("create = %d %v (x-should-retry %q), want 409 {message} not retried", rr.Code, got, rr.Header().Get("x-should-retry"))
	}
	if strings.Contains(rr.Body.String(), canary) {
		t.Fatalf("the refusal names the env value: %s", rr.Body.String())
	}
	if env.runtime.creates != 0 {
		t.Fatalf("the docker driver ran %d times", env.runtime.creates)
	}
	if rows, err := env.store.List(context.Background()); err != nil || len(rows) != 0 {
		t.Fatalf("a refused create left %v (%v)", rows, err)
	}
}

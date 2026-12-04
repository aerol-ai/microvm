package runloop

import (
	"context"
	"testing"
)

// TestCreateDevboxNeverSetsConfidential: the Runloop facade has no way to
// ask for the create's confidential field (owner decision, 2026-12-03). A
// body that names it makes an ordinary create: the driver and the row get
// no field, and env is passed on as plain env.
func TestCreateDevboxNeverSetsConfidential(t *testing.T) {
	env := newTestEnv(t)
	view := env.mustCreate(t, map[string]any{
		"confidential":          map[string]any{"profile": "sealed"},
		"metadata":              map[string]string{"confidential": "sealed"},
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

package daytona

import (
	"context"
	"encoding/json"
	"testing"
)

// TestTranslateCreateNeverSetsConfidential: the Daytona facade has no way
// to ask for the create's confidential field (owner decision, 2026-12-03).
// A body or a label that names it makes an ordinary create, so on a
// confidential node it keeps the refusals that node gives env.
func TestTranslateCreateNeverSetsConfidential(t *testing.T) {
	body := []byte(`{
		"confidential": {"profile": "sealed"},
		"labels": {"confidential": "sealed", "runtime": "firecracker-nitro"},
		"env": {"TOKEN": "x"},
		"buildInfo": {"dockerfileContent": "FROM alpine"}
	}`)
	var req createSandboxRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	got, _, err := newHandlers(Deps{}).translateCreateSandboxRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("translate: %v", err)
	}
	if got.Confidential != nil {
		t.Fatalf("the facade set the confidential field: %+v", got.Confidential)
	}
	if got.Env["TOKEN"] != "x" {
		t.Fatalf("env = %v, want it passed on as plain env", got.Env)
	}
}

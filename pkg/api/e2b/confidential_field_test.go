package e2b

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestTranslateCreateNeverSetsConfidential: the E2B facade has no way to
// ask for the create's confidential field (owner decision, 2026-12-03). A
// body or a metadata key that names it, or a sealed env, makes an ordinary
// create, so on a confidential node it keeps the refusals that node gives
// env.
func TestTranslateCreateNeverSetsConfidential(t *testing.T) {
	svc, _, _ := newE2BHandlerTestEnv(t)
	body := []byte(`{
		"templateID": "base",
		"confidential": {"profile": "sealed", "sealed_env": "YWVyb2x2bS1lbnZib3gvMQ=="},
		"sealed_env": "YWVyb2x2bS1lbnZib3gvMQ==",
		"metadata": {"confidential": "sealed", "sealed_env": "x"},
		"envVars": {"TOKEN": "x"}
	}`)
	var req createSandboxRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	got, _, err := newHandlers(Deps{Service: svc}).translateCreateSandboxRequest(context.Background(), req)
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

// confidentialFirecracker is a Firecracker driver on a confidential Nitro
// node: the create refuses before it calls any of its other methods.
type confidentialFirecracker struct{ runtime.Runtime }

func (confidentialFirecracker) Confidential() bool { return true }

// TestCreatePlainEnvOnConfidentialNode: an E2B create with envVars on a
// node whose sandboxes are confidential gets 409 in E2B's error shape
// ({"code": 409, "message"}), names no value, and makes nothing. The E2B
// SDK cannot seal, so its env has no way into such a sandbox.
func TestCreatePlainEnvOnConfidentialNode(t *testing.T) {
	const canary = "bank-canary-e2b"
	svc, st, handler := newE2BHandlerTestEnvWithRuntime(t, newFakeE2BRuntime(),
		config.Config{PublicHost: "sandbox.test", ToolboxPort: 2280, Runtime: models.RuntimeFirecrackerNitro, EnableFirecracker: true})
	svc.SetFirecrackerRuntime(confidentialFirecracker{})

	body := `{"templateID":"base","envVars":{"TOKEN":"` + canary + `"}}`
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, PathPrefix+"/sandboxes", strings.NewReader(body)))
	var got map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	msg, _ := got["message"].(string)
	if rr.Code != http.StatusConflict || len(got) != 2 || got["code"] != float64(http.StatusConflict) || !strings.Contains(msg, "env would reach the guest") {
		t.Fatalf("create = %d %s, want 409 {code: 409, message}", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), canary) {
		t.Fatalf("the refusal names the env value: %s", rr.Body.String())
	}
	if rows, err := st.List(context.Background()); err != nil || len(rows) != 0 {
		t.Fatalf("a refused create left %v (%v)", rows, err)
	}
}

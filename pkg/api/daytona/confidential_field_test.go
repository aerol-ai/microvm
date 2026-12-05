package daytona

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestTranslateCreateNeverSetsConfidential: the Daytona facade has no way
// to ask for the create's confidential field (owner decision, 2026-12-03).
// A body or a label that names it, or a sealed env, makes an ordinary
// create, so on a confidential node it keeps the refusals that node gives
// env.
func TestTranslateCreateNeverSetsConfidential(t *testing.T) {
	body := []byte(`{
		"confidential": {"profile": "sealed", "sealed_env": "YWVyb2x2bS1lbnZib3gvMQ=="},
		"sealed_env": "YWVyb2x2bS1lbnZib3gvMQ==",
		"labels": {"confidential": "sealed", "sealed_env": "x", "runtime": "firecracker-nitro"},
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

// confidentialFirecracker is a Firecracker driver on a confidential Nitro
// node: the create refuses before it calls any of its other methods.
type confidentialFirecracker struct{ runtime.Runtime }

func (confidentialFirecracker) Confidential() bool { return true }

// facadeCanary stands in for a secret: a refusal must never name it.
const facadeCanary = "bank-canary-daytona"

// TestCreatePlainEnvOnConfidentialNode: a Daytona create with env on a
// node whose sandboxes are confidential gets 409 confidential_refused, in
// Daytona's error shape, and makes nothing. The Daytona SDK cannot seal,
// so its env has no way into such a sandbox.
func TestCreatePlainEnvOnConfidentialNode(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := service.New(config.Config{Runtime: models.RuntimeFirecrackerNitro, EnableFirecracker: true}, logger, st, nil, nil, nil, nil, nil, nil)
	svc.SetFirecrackerRuntime(confidentialFirecracker{})
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler { return next }})

	body := `{"snapshot":"alpine@sha256:` + strings.Repeat("a", 64) + `","env":{"TOKEN":"` + facadeCanary + `"}}`
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, PathPrefix+"/sandbox", strings.NewReader(body)))
	var got models.ErrorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != http.StatusConflict ||
		got.Code != models.ErrorCodeConfidentialRefused || !strings.Contains(got.Error, "env would reach the guest") {
		t.Fatalf("create = %d %s, want 409 {error, code: confidential_refused}", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), facadeCanary) {
		t.Fatalf("the refusal names the env value: %s", rr.Body.String())
	}
	if rows, err := st.List(context.Background()); err != nil || len(rows) != 0 {
		t.Fatalf("a refused create left %v (%v)", rows, err)
	}
}

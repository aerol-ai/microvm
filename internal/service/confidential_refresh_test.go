package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// toolboxIdentityCall speaks a confidential agent's attested routes: a
// POST with the sandbox's toolbox token and a JSON body, the answer
// decoded; an old agent's route-missing 404 is told apart.
func TestToolboxIdentityCallHTTP(t *testing.T) {
	h := newIdentityHarness(t)
	var seen atomic.Value
	var status atomic.Int32
	status.Store(http.StatusOK)
	answer := `{"document":"ZG9j","key_id":"k1"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		seen.Store(r.Method + " " + r.URL.Path + " " + r.Header.Get("Authorization") + " " + body["nonce"])
		if status.Load() == http.StatusNotFound {
			w.Header().Set("X-Toolbox-Route", "none")
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	h.svc.cfg.ToolboxPort, _ = strconv.Atoi(port)
	sb := &models.Sandbox{ID: "sb-c", Status: models.SandboxStatusStarted, ContainerIP: host, ToolboxToken: "tbx", Runtime: models.RuntimeDocker}
	ctx := context.Background()
	var out struct {
		Document string `json:"document"`
		KeyID    string `json:"key_id"`
	}
	if err := h.svc.toolboxIdentityCall(ctx, sb, identityAttestPath, map[string]string{"nonce": "bm9uY2U="}, &out); err != nil {
		t.Fatal(err)
	}
	if seen.Load() != "POST /admin/identity/attest Bearer tbx bm9uY2U=" || out.KeyID != "k1" || out.Document != "ZG9j" {
		t.Fatalf("the agent saw %q, answered %+v", seen.Load(), out)
	}
	if err := h.svc.toolboxIdentityCall(ctx, sb, identitySealedTokenPath, map[string]string{"sealed": "x"}, nil); err != nil {
		t.Fatalf("no answer wanted: %v", err)
	}
	answer = `not json`
	if err := h.svc.toolboxIdentityCall(ctx, sb, identityAttestPath, map[string]string{}, &out); err == nil {
		t.Fatal("a junk answer was taken")
	}
	status.Store(http.StatusNotFound)
	if err := h.svc.toolboxIdentityCall(ctx, sb, identityAttestPath, map[string]string{}, &out); !errors.Is(err, errIdentityToolboxTooOld) {
		t.Fatalf("route missing = %v", err)
	}
	status.Store(http.StatusForbidden)
	if err := h.svc.toolboxIdentityCall(ctx, sb, identityAttestPath, map[string]string{}, &out); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("403 = %v", err)
	}
	stopped := *sb
	stopped.Status = models.SandboxStatusStopped
	if err := h.svc.toolboxIdentityCall(ctx, &stopped, identityAttestPath, map[string]string{}, &out); !errors.Is(err, ErrSandboxNotRunning) {
		t.Fatalf("stopped = %v", err)
	}
	if err := h.svc.toolboxIdentityCall(ctx, sb, identityAttestPath, func() {}, &out); err == nil {
		t.Fatal("a body that is not JSON was sent")
	}
	srv.Close()
	if err := h.svc.toolboxIdentityCall(ctx, sb, identityAttestPath, map[string]string{}, &out); err == nil {
		t.Fatal("a closed agent answered")
	}
}

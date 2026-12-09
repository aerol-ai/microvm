package v1

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime/runtimetest"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCreateSandbox_PlainNitro: through the v1 create, a firecracker-nitro
// create without the confidential field gets a coded refusal instead of a
// 201 that never runs its command, or a sandbox on a confidential node it
// did not ask for. The router's wrap (which a single node runs with its
// Noop cluster) refuses the command before placement; the node's own
// handler refuses both. Nothing is created and no row is left.
func TestCreateSandbox_PlainNitro(t *testing.T) {
	const (
		withCmd = `{"image":"alpine:3.20","runtime":"firecracker-nitro","container_command":["python","app.py"]}`
		noCmd   = `{"image":"alpine@sha256:` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `","runtime":"firecracker-nitro"}`
	)
	for _, tc := range []struct {
		name         string
		confidential bool // the node's Nitro guests are confidential
		router       bool // through clusterCreateWrap, else the node's handler
		body         string
		status       int
		code         string
		text         string
	}{
		{name: "router: a command", router: true, body: withCmd,
			status: http.StatusBadRequest, code: models.ErrorCodeContainerCommandUnsupported, text: "runs no container_command"},
		{name: "node: a command", body: withCmd,
			status: http.StatusBadRequest, code: models.ErrorCodeContainerCommandUnsupported, text: "Use a confidential create"},
		{name: "node: a command on a confidential node, the command first", confidential: true, body: withCmd,
			status: http.StatusBadRequest, code: models.ErrorCodeContainerCommandUnsupported, text: "runs no container_command"},
		{name: "node: no command on a confidential node", confidential: true, body: noCmd,
			status: http.StatusConflict, code: models.ErrorCodePlacementUnsatisfiable, text: models.NitroConfidentialOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &apiRecordingRuntime{}
			h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
			if tc.confidential {
				h.deps.Service.SetFirecrackerRuntime(runtimetest.ConfidentialFirecracker{})
			}
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(tc.body))
			if tc.router {
				h.clusterCreateWrap(rr, req)
			} else {
				h.createSandbox(rr, req)
			}
			var body models.ErrorResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v; body=%s", err, rr.Body.String())
			}
			if rr.Code != tc.status || body.Code != tc.code || !strings.Contains(body.Error, tc.text) {
				t.Fatalf("create = %d %+v, want %d %s naming %q", rr.Code, body, tc.status, tc.code, tc.text)
			}
			if rt.createCalls != 0 {
				t.Fatalf("runtime creates = %d, want 0", rt.createCalls)
			}
			if rows, err := st.List(t.Context()); err != nil || len(rows) != 0 {
				t.Fatalf("a refused create left rows %v (%v)", rows, err)
			}
		})
	}
}

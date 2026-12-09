package v1

import (
	"encoding/json"

	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestHandlers_CreateSandbox_Success(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, _ := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20"}`))
	h.createSandbox(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	if rt.createCalls != 1 {
		t.Fatalf("createCalls = %d, want 1", rt.createCalls)
	}
	// The create handler reports its server-side duration as a Server-Timing
	// metric so a client can subtract network time (used by the create benchmark).
	if st := rr.Header().Get("Server-Timing"); !strings.Contains(st, "create;dur=") {
		t.Fatalf("Server-Timing = %q, want a create;dur= metric", st)
	}
}

func TestHandlers_ListSandboxes_StoreError(t *testing.T) {
	h, st := newClusterCreateHarness(t, &apiRecordingRuntime{}, cluster.NewNoop("node-a", "http://node-a", ""))
	_ = st.Close()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes", nil)
	h.listSandboxes(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_ListCustomDomains_WithRows(t *testing.T) {
	env := newCustomDomainsV1Env(t, nil)
	seedSandboxRowV1(t, env.store, "sb-dom")
	if err := env.store.AddCustomDomain(context.Background(), "sb-dom", "app.example.com", 8080); err != nil {
		t.Fatalf("AddCustomDomain: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-dom/custom-domains", nil)
	req.SetPathValue("id", "sb-dom")
	rr := httptest.NewRecorder()
	h := &handlers{deps: Deps{Service: env.svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	h.listCustomDomains(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_GetSandbox_Success(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID: "sb-get", Image: "alpine:3.20", Status: models.SandboxStatusStarted,
		ContainerID: "ctr", ContainerIP: "10.0.0.1",
		CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root", ToolboxEnabled: true,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-get", nil)
	req.SetPathValue("id", "sb-get")
	h.getSandbox(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_ListMounts_EmptySuccess(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID: "sb-mounts", Image: "alpine:3.20", Status: models.SandboxStatusStarted,
		ContainerID: "ctr", ContainerIP: "10.0.0.1",
		CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root", ToolboxEnabled: true,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-mounts/mounts", nil)
	req.SetPathValue("id", "sb-mounts")
	h.listMounts(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_CreateSnapshot_SuccessPathDecode(t *testing.T) {
	h := newHandlerWithStore(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/missing/snapshot", strings.NewReader(`{"name":"snap"}`))
	req.SetPathValue("id", "missing")
	h.createSnapshot(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_Reconcile_Error(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	svc := service.New(config.Config{}, logger, st, nil, nil, nil, nil, nil, nil)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/admin/reconcile", nil)
	h.reconcile(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_CreateSnapshot_NotFound(t *testing.T) {
	h := newHandlerWithStore(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/missing/snapshot", strings.NewReader(`{"name":"snap"}`))
	req.SetPathValue("id", "missing")
	h.createSnapshot(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_ResizeSandbox_NotFound(t *testing.T) {
	h := newHandlerWithStore(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/v1/sandboxes/missing/resize", strings.NewReader(`{"cpu":2}`))
	req.SetPathValue("id", "missing")
	h.resizeSandbox(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_UpdateLifecycle_NotFound(t *testing.T) {
	h := newHandlerWithStore(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/v1/sandboxes/missing/lifecycle", strings.NewReader(`{"lifecycle":"ephemeral"}`))
	req.SetPathValue("id", "missing")
	h.updateLifecycle(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_ExposePort_NoBody_NotFound(t *testing.T) {
	h := newHandlerWithStore(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/missing/expose/8080", nil)
	req.SetPathValue("id", "missing")
	req.SetPathValue("port", "8080")
	req.ContentLength = 0
	h.exposePort(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_UnexposePort_NotFound(t *testing.T) {
	h := newHandlerWithStore(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/missing/expose/8080", nil)
	req.SetPathValue("id", "missing")
	req.SetPathValue("port", "8080")
	h.unexposePort(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_ListCustomDomains_Empty(t *testing.T) {
	env := newCustomDomainsV1Env(t, nil)
	seedSandboxRowV1(t, env.store, "sb-dom")
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-dom/custom-domains", nil)
	rr := httptest.NewRecorder()
	env.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

type exposedPortWriteThroughCluster struct {
	*cluster.Noop
	addCalls    []cluster.ExposedPortRoute
	addPorts    []int
	addErr      error
	removeCalls []int
	removeErr   error
}

func (c *exposedPortWriteThroughCluster) AddExposedPort(_ context.Context, _ string, port int, route cluster.ExposedPortRoute) error {
	c.addPorts = append(c.addPorts, port)
	c.addCalls = append(c.addCalls, route)
	return c.addErr
}

func (c *exposedPortWriteThroughCluster) RemoveExposedPort(_ context.Context, _ string, port int) error {
	c.removeCalls = append(c.removeCalls, port)
	return c.removeErr
}

type exposeRuntime struct{ noopRuntime }

func (exposeRuntime) PushAllowedPorts(context.Context, string, string, []int) error { return nil }

func TestHandlers_ExposePort_ReplicatesToCluster(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID:             "sb-expose",
		Image:          "alpine:3.20",
		Status:         models.SandboxStatusStarted,
		ContainerIP:    "10.0.0.5",
		CPU:            1,
		MemoryMB:       256,
		DiskGB:         1,
		OSUser:         "root",
		ToolboxEnabled: true,
		CreatedAt:      now,
		UpdatedAt:      now,
		LastActiveAt:   now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	stub := &exposedPortWriteThroughCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	cfg := config.Config{Domain: "sandboxes.example.com"}
	caddyClient := caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second})
	svc := service.New(cfg, logger, st, exposeRuntime{}, nil, caddyClient, nil, nil, nil)
	svc.AttachCluster(stub)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-expose/expose/8080", nil)
	req.SetPathValue("id", "sb-expose")
	req.SetPathValue("port", "8080")
	req.ContentLength = 0
	h.exposePort(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.addPorts) == 0 || stub.addPorts[len(stub.addPorts)-1] != 8080 {
		t.Fatalf("AddExposedPort ports = %+v, want at least one 8080", stub.addPorts)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/sb-expose/expose/8080", nil)
	req.SetPathValue("id", "sb-expose")
	req.SetPathValue("port", "8080")
	h.unexposePort(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.removeCalls) != 1 || stub.removeCalls[0] != 8080 {
		t.Fatalf("RemoveExposedPort ports = %+v, want [8080]", stub.removeCalls)
	}
}

// The handler writes nothing to the cluster placement itself: the service
// does it under the port's lock. One add per expose, one remove per
// unexpose; a second, late write could undo a concurrent call.
func TestHandlers_ExposePort_OnePlacementWritePerCall(t *testing.T) {
	h, stub, _ := newExposeHandler(t)
	if code := callExpose(h, "sb-expose", "8080"); code != http.StatusOK {
		t.Fatalf("expose status = %d", code)
	}
	if len(stub.addPorts) != 1 {
		t.Fatalf("AddExposedPort calls = %v, want one (the service's)", stub.addPorts)
	}
	if code := callUnexpose(h, "sb-expose", "8080"); code != http.StatusNoContent {
		t.Fatalf("unexpose status = %d", code)
	}
	if len(stub.removeCalls) != 1 {
		t.Fatalf("RemoveExposedPort calls = %v, want one (the service's)", stub.removeCalls)
	}
}

// An unexpose the cluster cannot record is not a 204: the port is still
// exposed (its row is kept), so no recreate brings back a port the caller
// was told is gone. A retry once the cluster answers removes it.
func TestHandlers_UnexposePort_FailsWhenTheClusterKeepsThePort(t *testing.T) {
	h, stub, st := newExposeHandler(t)
	if code := callExpose(h, "sb-expose", "8080"); code != http.StatusOK {
		t.Fatalf("expose status = %d", code)
	}
	stub.removeErr = errors.New("no leader")
	if code := callUnexpose(h, "sb-expose", "8080"); code == http.StatusNoContent || code < 500 {
		t.Fatalf("unexpose with the cluster down = %d, want a 5xx", code)
	}
	if ports, err := st.ListPorts(context.Background(), "sb-expose"); err != nil || len(ports) != 1 {
		t.Fatalf("ports after a failed unexpose = %+v, %v; want 8080 kept", ports, err)
	}
	stub.removeErr = nil
	if code := callUnexpose(h, "sb-expose", "8080"); code != http.StatusNoContent {
		t.Fatalf("retried unexpose = %d", code)
	}
	if ports, _ := st.ListPorts(context.Background(), "sb-expose"); len(ports) != 0 {
		t.Fatalf("ports after the retry = %+v", ports)
	}
}

func callExpose(h *handlers, id, port string) int {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+id+"/expose/"+port, nil)
	req.SetPathValue("id", id)
	req.SetPathValue("port", port)
	req.ContentLength = 0
	h.exposePort(rr, req)
	return rr.Code
}

func callUnexpose(h *handlers, id, port string) int {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/"+id+"/expose/"+port, nil)
	req.SetPathValue("id", id)
	req.SetPathValue("port", port)
	h.unexposePort(rr, req)
	return rr.Code
}

// newExposeHandler is a v1 handler over a real store with one running
// sandbox, sb-expose, and a cluster stub that records placement writes.
func newExposeHandler(t *testing.T) (*handlers, *exposedPortWriteThroughCluster, *store.Store) {
	t.Helper()
	return newExposeHandlerWith(t, true)
}

// On a single node (no cluster attached: the service keeps the no-op
// cluster New gives it) expose and unexpose answer as before.
func TestHandlers_ExposeUnexpose_SingleNode(t *testing.T) {
	h, _, st := newExposeHandlerWith(t, false)
	if code := callExpose(h, "sb-expose", "8080"); code != http.StatusOK {
		t.Fatalf("expose status = %d", code)
	}
	if code := callUnexpose(h, "sb-expose", "8080"); code != http.StatusNoContent {
		t.Fatalf("unexpose status = %d, want 204", code)
	}
	if code := callUnexpose(h, "sb-expose", "8080"); code != http.StatusNoContent {
		t.Fatalf("a repeated unexpose = %d, want 204", code)
	}
	if ports, _ := st.ListPorts(context.Background(), "sb-expose"); len(ports) != 0 {
		t.Fatalf("ports = %+v", ports)
	}
}

// newExposeHandlerWith is newExposeHandler; withCluster false keeps the
// service's own no-op cluster, as a single node runs.
func newExposeHandlerWith(t *testing.T, withCluster bool) (*handlers, *exposedPortWriteThroughCluster, *store.Store) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{ID: "sb-expose", Image: "alpine:3.20", Status: models.SandboxStatusStarted,
		ContainerIP: "10.0.0.5", CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root", ToolboxEnabled: true,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	stub := &exposedPortWriteThroughCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	caddyClient := caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second})
	svc := service.New(config.Config{Domain: "sandboxes.example.com"}, logger, st, exposeRuntime{}, nil, caddyClient, nil, nil, nil)
	if withCluster {
		svc.AttachCluster(stub)
	}
	return &handlers{deps: Deps{Service: svc, Logger: logger}}, stub, st
}

func TestCapacityRequestFromCreateDefaults(t *testing.T) {
	got := capacityRequestFromCreate(models.CreateSandboxRequest{})
	if got.CPU != models.DefaultCPU || got.MemoryMB != models.DefaultMemoryMB || got.DiskGB != models.DefaultDiskGB {
		t.Fatalf("defaults = %+v, want cpu/mem/disk defaults", got)
	}
	if got.Runtime != "" {
		t.Fatalf("default runtime = %q, want none (the worker's own default)", got.Runtime)
	}
	req := models.CreateSandboxRequest{
		TemplateID: "tpl-1",
		GPUs:       &models.GPURequest{Count: 0, Vendor: models.GPUVendorNVIDIA},
	}
	got = capacityRequestFromCreate(req)
	if got.Runtime != models.RuntimeFirecracker || got.TemplateID != "tpl-1" || got.GPUs != 1 {
		t.Fatalf("template/gpu normalize = %+v", got)
	}
	if disk := diskGBForCapacity(10, models.RuntimeFirecracker, 5); disk != 15 {
		t.Fatalf("diskGBForCapacity = %d, want 15", disk)
	}
}

func TestNormalizeCreateRuntimeForPlacement(t *testing.T) {
	req := models.CreateSandboxRequest{TemplateID: " tpl-x "}
	if err := normalizeCreateRuntimeForPlacement(&req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.Runtime != models.RuntimeFirecracker || req.TemplateID != "tpl-x" {
		t.Fatalf("req = %+v, want firecracker + trimmed template", req)
	}
	bad := models.CreateSandboxRequest{Runtime: models.RuntimeDocker, TemplateID: "tpl-x"}
	if err := normalizeCreateRuntimeForPlacement(&bad); err == nil {
		t.Fatal("expected error for docker + template_id")
	}
}

func TestParseBoolQuery(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"true", true}, {"1", true}, {"yes", true}, {"false", false}, {"", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/x?force="+tc.raw, nil)
		if got := parseBoolQuery(req, "force"); got != tc.want {
			t.Fatalf("parseBoolQuery(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func seedStartedSandboxV1(t *testing.T, st *store.Store, id string, status models.SandboxStatus) {
	t.Helper()
	now := time.Now().UTC()
	sb := &models.Sandbox{
		ID: id, Image: "alpine:3.20", Status: status,
		ContainerID: "ctr-" + id, ContainerIP: "10.0.0.2",
		CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root", ToolboxEnabled: true,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatalf("store.Create: %v", err)
	}
}

func TestHandlers_StartSandbox_Success(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	seedStartedSandboxV1(t, st, "sb-start", models.SandboxStatusStopped)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-start/start", nil)
	req.SetPathValue("id", "sb-start")
	h.startSandbox(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_StopSandbox_Success(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	seedStartedSandboxV1(t, st, "sb-stop", models.SandboxStatusStarted)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-stop/stop", nil)
	req.SetPathValue("id", "sb-stop")
	h.stopSandbox(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_GetNetworkUsage_Success(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	seedStartedSandboxV1(t, st, "sb-net", models.SandboxStatusStarted)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-net/network-usage", nil)
	req.SetPathValue("id", "sb-net")
	h.getNetworkUsage(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_UpdateNetworkLimits_Success(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, st := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	seedStartedSandboxV1(t, st, "sb-lim", models.SandboxStatusStarted)

	rr := httptest.NewRecorder()
	body := strings.NewReader(`{"network_bytes_in_limit":1000,"network_bytes_out_limit":2000}`)
	req := httptest.NewRequest(http.MethodPut, "/v1/sandboxes/sb-lim/network-limits", body)
	req.SetPathValue("id", "sb-lim")
	h.updateNetworkLimits(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandlers_ListCustomDomains_StoreError(t *testing.T) {
	env := newCustomDomainsV1Env(t, nil)
	seedSandboxRowV1(t, env.store, "sb-dom")
	_ = env.store.Close()
	h := &handlers{deps: Deps{Service: env.svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-dom/custom-domains", nil)
	req.SetPathValue("id", "sb-dom")
	h.listCustomDomains(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
}

// TestParseSandboxIDsFilterBranches pins the forwarded-only ids= filter used
// so cluster list peers return just the placement-page subset.
// TestParseSandboxIDsFilterBranches pins the forwarded-only ids= filter used
// so cluster list peers return just the placement-page subset.
func TestParseSandboxIDsFilterBranches(t *testing.T) {
	if got := parseSandboxIDsFilter(nil); got != nil {
		t.Fatalf("nil request = %v", got)
	}
	plain := httptest.NewRequest(http.MethodGet, "/v1/sandboxes?ids=a,b", nil)
	if got := parseSandboxIDsFilter(plain); got != nil {
		t.Fatalf("unforwarded request must ignore ids: %v", got)
	}
	empty := httptest.NewRequest(http.MethodGet, "/v1/sandboxes", nil)
	empty.Header.Set("X-Cluster-Forwarded", "1")
	if got := parseSandboxIDsFilter(empty); got != nil {
		t.Fatalf("forwarded without ids = %v", got)
	}
	commas := httptest.NewRequest(http.MethodGet, "/v1/sandboxes?ids=,%20,", nil)
	commas.Header.Set("X-Cluster-Forwarded", "1")
	if got := parseSandboxIDsFilter(commas); got != nil {
		t.Fatalf("only-empty parts = %v", got)
	}
	ok := httptest.NewRequest(http.MethodGet, "/v1/sandboxes?ids=sb-a,%20sb-b,", nil)
	ok.Header.Set("X-Cluster-Forwarded", "1")
	got := parseSandboxIDsFilter(ok)
	if _, a := got["sb-a"]; !a {
		t.Fatalf("missing sb-a: %v", got)
	}
	if _, b := got["sb-b"]; !b {
		t.Fatalf("missing sb-b: %v", got)
	}
}

func liftV1Handler(t *testing.T) (*handlers, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, st, nil, nil, nil, nil, nil, nil)
	return &handlers{deps: Deps{Service: svc, Logger: logger}}, st
}

func TestListSandboxesFilterAndStoreError(t *testing.T) {
	h, st := liftV1Handler(t)
	now := time.Now().UTC()
	for _, id := range []string{"sb-keep", "sb-drop"} {
		if err := st.Create(context.Background(), &models.Sandbox{
			ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted,
			CPU: 1, MemoryMB: 256, DiskGB: 1, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
		}); err != nil {
			t.Fatalf("Create %s: %v", id, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes?ids=sb-keep,missing", nil)
	req.Header.Set("X-Cluster-Forwarded", "1")
	rr := httptest.NewRecorder()
	h.listSandboxes(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	var listed []*models.Sandbox
	if err := json.Unmarshal(rr.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != "sb-keep" {
		t.Fatalf("listed = %+v, want only sb-keep", listed)
	}

	_ = st.Close()
	errRR := httptest.NewRecorder()
	h.listSandboxes(errRR, httptest.NewRequest(http.MethodGet, "/v1/sandboxes", nil))
	if errRR.Code != http.StatusInternalServerError {
		t.Fatalf("closed store status = %d", errRR.Code)
	}
}

func TestHandlerStoreErrorBranches(t *testing.T) {
	h, st := liftV1Handler(t)
	_ = st.Close()

	resize := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb/resize", strings.NewReader(`{"cpu":2}`))
	req.SetPathValue("id", "sb")
	h.resizeSandbox(resize, req)
	if resize.Code == http.StatusOK {
		t.Fatal("expected resize store error")
	}

	life := httptest.NewRecorder()
	lreq := httptest.NewRequest(http.MethodPatch, "/v1/sandboxes/sb/lifecycle", strings.NewReader(`{"lifecycle":{}}`))
	lreq.SetPathValue("id", "sb")
	h.updateLifecycle(life, lreq)
	if life.Code == http.StatusOK {
		t.Fatal("expected lifecycle store error")
	}

	net := httptest.NewRecorder()
	nreq := httptest.NewRequest(http.MethodPut, "/v1/sandboxes/sb/network-limits", strings.NewReader(`{"network_bytes_in_limit":1}`))
	nreq.SetPathValue("id", "sb")
	h.updateNetworkLimits(net, nreq)
	if net.Code == http.StatusOK {
		t.Fatal("expected network-limits store error")
	}

	dom := httptest.NewRecorder()
	dreq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb/custom-domains", strings.NewReader(`{"hostname":"ex.test"}`))
	dreq.SetPathValue("id", "sb")
	h.addCustomDomain(dom, dreq)
	if dom.Code == http.StatusCreated {
		t.Fatal("expected custom-domain store error")
	}
}

type resizeOKRuntime struct{ noopRuntime }

func (resizeOKRuntime) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	return nil
}

func TestResizeAndLifecycleSuccess(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, st, resizeOKRuntime{}, nil, nil, nil, nil, nil)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID: "sb-ok", Image: "alpine:3.20", Status: models.SandboxStatusStarted,
		CPU: 1, MemoryMB: 256, DiskGB: 1, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	resize := httptest.NewRecorder()
	rreq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-ok/resize", strings.NewReader(`{"cpu":2}`))
	rreq.SetPathValue("id", "sb-ok")
	h.resizeSandbox(resize, rreq)
	if resize.Code != http.StatusOK {
		t.Fatalf("resize status = %d body=%s", resize.Code, resize.Body.String())
	}

	life := httptest.NewRecorder()
	lreq := httptest.NewRequest(http.MethodPatch, "/v1/sandboxes/sb-ok/lifecycle",
		strings.NewReader(`{"lifecycle":{}}`))
	lreq.SetPathValue("id", "sb-ok")
	h.updateLifecycle(life, lreq)
	if life.Code != http.StatusOK {
		t.Fatalf("lifecycle status = %d body=%s", life.Code, life.Body.String())
	}
}

func TestHandlers_CreateSandboxContextErrors(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		rt := &apiRecordingRuntime{createDelay: time.Second}
		h, _ := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20"}`)).WithContext(ctx)
		h.createSandbox(rr, req)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("deadline_exceeded", func(t *testing.T) {
		rt := &apiRecordingRuntime{createDelay: 2 * time.Second}
		h, _ := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20"}`)).WithContext(ctx)
		h.createSandbox(rr, req)
		if rr.Code != http.StatusGatewayTimeout {
			t.Fatalf("status = %d, want 504; body=%s", rr.Code, rr.Body.String())
		}
	})
}

func TestHandlersReconcileSuccess(t *testing.T) {
	t.Skip("reconcile needs a fully wired Service (runtime/docker); covered elsewhere")
}

func TestCoverage97ListByNameOnClosedStore(t *testing.T) {
	h, st := liftV1Handler(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.listSandboxes(rr, httptest.NewRequest(http.MethodGet, "/v1/sandboxes?name=box", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d body = %s", rr.Code, rr.Body.String())
	}
}

// A store that cannot answer fails the egress profile list (it is not a
// 200 with an empty page). Keeps the package's coverage where this PR
// removed covered code (the handlers' placement writes).
func TestHandlers_ListEgressProfiles_StoreError(t *testing.T) {
	h, _, st := newExposeHandlerWith(t, false)
	_ = st.Close()
	rr := httptest.NewRecorder()
	h.listEgressProfiles(rr, httptest.NewRequest(http.MethodGet, "/v1/egress-profiles", nil))
	if rr.Code == http.StatusOK {
		t.Fatalf("status = %d with a closed store; body=%s", rr.Code, rr.Body.String())
	}
}

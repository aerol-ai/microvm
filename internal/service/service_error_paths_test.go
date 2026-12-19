package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

type failingExposeCluster struct {
	*cluster.Noop
	addErr error
}

func (c *failingExposeCluster) AddExposedPort(ctx context.Context, sandboxID string, port int, route cluster.ExposedPortRoute) error {
	return c.addErr
}

type networkBlockFailRuntime struct {
	*recordingRuntime
	applyErr error
}

type startHookRuntime struct {
	*recordingRuntime
	afterStart func()
}

func (r *networkBlockFailRuntime) ApplyEgressPolicy(string, []string, []string) error { return nil }
func (r *networkBlockFailRuntime) ClearEgressPolicy(string, []string, []string) error { return nil }
func (r *networkBlockFailRuntime) ApplyNetworkBlockAll(containerIP string) error {
	r.applyNetworkBlockAllCalls = append(r.applyNetworkBlockAllCalls, containerIP)
	return r.applyErr
}

func (r *startHookRuntime) Start(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	state, err := r.recordingRuntime.Start(ctx, containerRef)
	if err == nil && r.afterStart != nil {
		r.afterStart()
	}
	return state, err
}

func testTCPServerID(hostPort int) string {
	return "tcp-port-" + strconv.Itoa(hostPort)
}

func testTLSRouteID(id string, port int) string {
	return "sandbox-" + id + "-port-" + strconv.Itoa(port) + "-tls"
}

func newServiceRuntimeHarnessAllowStoreClose(t *testing.T, rt *recordingRuntime) (*Service, *storepkg.Store, *capacity.Admitter) {
	t.Helper()
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	cipher := newTestCipher(t)
	st.SetSecretCipher(cipher)

	mgr, err := mounts.New(slog.New(slog.NewTextHandler(io.Discard, nil)), mounts.Config{
		RootDir:     filepath.Join(t.TempDir(), "mounts"),
		CredDir:     filepath.Join(t.TempDir(), "cred"),
		WaitTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("mounts.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	admitter := capacity.New(
		capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384},
		capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1},
		nil,
	)

	svc := &Service{
		cfg: config.Config{
			Runtime:           models.RuntimeDocker,
			ToolboxPort:       4321,
			EnableCaddy:       false,
			HTTPClientTimeout: time.Second,
		},
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		store:          st,
		docker:         rt,
		caddy:          caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second}),
		mounts:         mgr,
		admitter:       admitter,
		images:         newDefaultImageDistributionProvider(""),
		cipher:         cipher,
		secretProvider: secrets.NewLocalProvider(cipher, newSecretBlobStore(st)),
	}
	return svc, st, admitter
}

func TestStartSandboxRuntimeFailureMarksSandboxErrorAndReleasesAdmission(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{startErr: errors.New("start failed")}
	svc, st, _ := newServiceRuntimeHarness(t, rt)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-start-runtime-fail",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStopped,
		ContainerID:  "ctr-start-runtime-fail",
		ContainerIP:  "10.0.0.21",
		Runtime:      models.RuntimeDocker,
		CPU:          2,
		MemoryMB:     1024,
		DiskGB:       10,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}

	_, err := svc.StartSandbox(ctx, "sb-start-runtime-fail")
	if err == nil || !strings.Contains(err.Error(), "start failed") {
		t.Fatalf("StartSandbox() error = %v, want runtime start failure", err)
	}
	if len(rt.startRefs) != 1 || rt.startRefs[0] != "ctr-start-runtime-fail" {
		t.Fatalf("runtime Start refs = %v, want [ctr-start-runtime-fail]", rt.startRefs)
	}
	if len(rt.stopRefs) != 0 {
		t.Fatalf("runtime Stop refs = %v, want none on direct start failure", rt.stopRefs)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 0 || cap.ReservedCPU != 0 || cap.ReservedMemoryMB != 0 {
		t.Fatalf("capacity snapshot after failed start = %+v, want released admission", cap)
	}
	got, err := st.Get(ctx, "sb-start-runtime-fail")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if got.Status != models.SandboxStatusError {
		t.Fatalf("sandbox status = %q, want error after failed start", got.Status)
	}
}

func TestStartSandboxNetworkBlockFailureStopsContainerAndReleasesAdmission(t *testing.T) {
	ctx := context.Background()
	baseRuntime := &recordingRuntime{
		startState: &models.SandboxRuntimeState{
			SandboxID:   "sb-start-netblock-fail",
			ContainerID: "ctr-start-netblock-new",
			ContainerIP: "10.0.0.44",
			Status:      models.SandboxStatusStarted,
		},
	}
	svc, st, _ := newServiceRuntimeHarness(t, baseRuntime)
	svc.docker = &networkBlockFailRuntime{recordingRuntime: baseRuntime, applyErr: errors.New("iptables failed")}

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:              "sb-start-netblock-fail",
		Image:           "alpine:3.20",
		Status:          models.SandboxStatusStopped,
		ContainerID:     "ctr-start-netblock-old",
		ContainerIP:     "10.0.0.22",
		Runtime:         models.RuntimeDocker,
		CPU:             2,
		MemoryMB:        1024,
		DiskGB:          10,
		NetworkBlockAll: true,
		CreatedAt:       now,
		UpdatedAt:       now,
		LastActiveAt:    now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}

	_, err := svc.StartSandbox(ctx, "sb-start-netblock-fail")
	if !errors.Is(err, models.ErrHostFirewallUnavailable) || !strings.Contains(err.Error(), "apply network block on start") {
		t.Fatalf("StartSandbox() error = %v, want network-block failure", err)
	}
	if len(baseRuntime.applyNetworkBlockAllCalls) != 1 || baseRuntime.applyNetworkBlockAllCalls[0] != "10.0.0.44" {
		t.Fatalf("ApplyNetworkBlockAll calls = %v, want [10.0.0.44]", baseRuntime.applyNetworkBlockAllCalls)
	}
	if len(baseRuntime.stopRefs) != 1 || baseRuntime.stopRefs[0] != "ctr-start-netblock-new" {
		t.Fatalf("runtime Stop refs = %v, want [ctr-start-netblock-new]", baseRuntime.stopRefs)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 0 || cap.ReservedCPU != 0 || cap.ReservedMemoryMB != 0 {
		t.Fatalf("capacity snapshot after failed start = %+v, want released admission", cap)
	}
	got, err := st.Get(ctx, "sb-start-netblock-fail")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if got.Status != models.SandboxStatusError {
		t.Fatalf("sandbox status = %q, want error after network-block failure", got.Status)
	}
}

func TestStartSandboxReturnsErrorWhenExposedPortRouteReupsertFails(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{startState: &models.SandboxRuntimeState{
		SandboxID:   "sb-start-route-fail",
		ContainerID: "ctr-start-route-new",
		ContainerIP: "10.0.0.55",
		Status:      models.SandboxStatusStarted,
	}}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	var mu sync.Mutex
	var deleted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/id/"+caddy.SandboxRouteID("sb-start-route-fail"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPatch && r.URL.Path == "/id/"+caddy.PortRouteID("sb-start-route-fail", 8080):
			http.Error(w, "boom", http.StatusInternalServerError)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/id/"):
			// The rollback takes back the routes, as a stop does.
			mu.Lock()
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/id/"))
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	svc.cfg = config.Config{
		Runtime:           models.RuntimeDocker,
		ToolboxPort:       4321,
		EnableCaddy:       true,
		CaddyAdminURL:     server.URL,
		CaddyServerID:     "srv0",
		Domain:            "sandbox.example.com",
		HTTPClientTimeout: time.Second,
	}
	svc.caddy = caddy.New(svc.cfg)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-start-route-fail",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStopped,
		ContainerID:  "ctr-start-route-old",
		ContainerIP:  "10.0.0.40",
		Runtime:      models.RuntimeDocker,
		CPU:          1,
		MemoryMB:     256,
		DiskGB:       5,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}
	if err := st.UpsertPort(ctx, models.ExposedPort{
		SandboxID: "sb-start-route-fail",
		Port:      8080,
		Protocol:  models.ExposedPortProtocolHTTP,
		PublicURL: "https://sb-start-route-fail-8080.sandbox.example.com",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertPort() error = %v", err)
	}

	_, err := svc.StartSandbox(ctx, "sb-start-route-fail")
	if err == nil || !strings.Contains(err.Error(), "patch caddy route failed: 500") {
		t.Fatalf("StartSandbox() error = %v, want exposed-port caddy failure", err)
	}
	if len(rt.startRefs) != 1 || rt.startRefs[0] != "ctr-start-route-old" {
		t.Fatalf("runtime Start refs = %v, want [ctr-start-route-old]", rt.startRefs)
	}
	if len(rt.pushes) != 0 {
		t.Fatalf("allowlist pushes = %d, want none on failed restart", len(rt.pushes))
	}
	// The run the start began is stopped again and gives its admission
	// back: it used to keep running behind the stopped row.
	if len(rt.stopRefs) != 1 || rt.stopRefs[0] != "ctr-start-route-new" {
		t.Fatalf("runtime Stop refs = %v, want [ctr-start-route-new]", rt.stopRefs)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 0 || cap.ReservedCPU != 0 || cap.ReservedMemoryMB != 0 {
		t.Fatalf("capacity snapshot after caddy failure = %+v, want released admission", cap)
	}
	mu.Lock()
	rootDeleted := slices.Contains(deleted, caddy.SandboxRouteID("sb-start-route-fail"))
	mu.Unlock()
	if !rootDeleted {
		t.Fatalf("routes deleted = %v, want the public route the start wrote", deleted)
	}
	got, err := st.Get(ctx, "sb-start-route-fail")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if got.Status != models.SandboxStatusError || !strings.Contains(got.LastError, "patch caddy route failed: 500") || got.ContainerID != "ctr-start-route-old" || got.ContainerIP != "10.0.0.40" {
		t.Fatalf("stored sandbox after failed restart = %+v, want the old row in error with the caddy failure", got)
	}
}

func TestStartSandboxReturnsErrorWhenStoreUpsertFails(t *testing.T) {
	ctx := context.Background()
	baseRuntime := &recordingRuntime{startState: &models.SandboxRuntimeState{
		SandboxID:   "sb-start-store-fail",
		ContainerID: "ctr-start-store-new",
		ContainerIP: "10.0.0.56",
		Status:      models.SandboxStatusStarted,
	}}
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, baseRuntime)
	svc.docker = &startHookRuntime{
		recordingRuntime: baseRuntime,
		afterStart: func() {
			_ = st.Close()
		},
	}

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-start-store-fail",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStopped,
		ContainerID:  "ctr-start-store-old",
		ContainerIP:  "10.0.0.41",
		Runtime:      models.RuntimeDocker,
		CPU:          1,
		MemoryMB:     256,
		DiskGB:       5,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}

	// The supervisor reads the egress address ledger on its first pass at
	// boot, before any start; with it unread and the store gone, a start
	// can't rule out leftovers at its address and is refused instead.
	if err := svc.loadRuleClears(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := svc.StartSandbox(ctx, "sb-start-store-fail")
	if err == nil || !strings.Contains(err.Error(), "database is closed") {
		t.Fatalf("StartSandbox() error = %v, want store upsert failure", err)
	}
	if len(baseRuntime.startRefs) != 1 || baseRuntime.startRefs[0] != "ctr-start-store-old" {
		t.Fatalf("runtime Start refs = %v, want [ctr-start-store-old]", baseRuntime.startRefs)
	}
	if len(baseRuntime.pushes) != 0 {
		t.Fatalf("allowlist pushes = %d, want none on failed restart", len(baseRuntime.pushes))
	}
	// With the store gone the row cannot say anything, but the run is
	// stopped and its admission given back all the same.
	if len(baseRuntime.stopRefs) != 1 || baseRuntime.stopRefs[0] != "ctr-start-store-new" {
		t.Fatalf("runtime Stop refs = %v, want [ctr-start-store-new]", baseRuntime.stopRefs)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 0 || cap.ReservedCPU != 0 || cap.ReservedMemoryMB != 0 {
		t.Fatalf("capacity snapshot after store failure = %+v, want released admission", cap)
	}
}

func TestExposePortHTTPRollsBackOnClusterRecordFailure(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	fake := newApplyInFluxCaddyFake()
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)

	svc.cfg = config.Config{
		EnableCaddy:       true,
		CaddyAdminURL:     server.URL,
		CaddyServerID:     "srv0",
		Domain:            "sandbox.example.com",
		HTTPClientTimeout: time.Second,
	}
	svc.caddy = caddy.New(svc.cfg)
	svc.AttachCluster(&failingExposeCluster{
		Noop:   cluster.NewNoop("node-1", "http://node-1", ""),
		addErr: errors.New("cluster write failed"),
	})

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-http-rollback",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStarted,
		ContainerID:  "ctr-http-rollback",
		ContainerIP:  "10.0.0.30",
		Runtime:      models.RuntimeDocker,
		CPU:          1,
		MemoryMB:     256,
		DiskGB:       5,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}

	_, err := svc.ExposePort(ctx, "sb-http-rollback", 8080, models.ExposedPortProtocolHTTP)
	if err == nil || !strings.Contains(err.Error(), "cluster: record exposed port") {
		t.Fatalf("ExposePort() error = %v, want cluster record failure", err)
	}
	got, err := st.Get(ctx, "sb-http-rollback")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if len(got.ExposedPorts) != 0 {
		t.Fatalf("exposed ports after rollback = %+v, want none", got.ExposedPorts)
	}
	if fake.hasRoute(caddy.PortRouteID("sb-http-rollback", 8080)) {
		t.Fatal("HTTP route should have been deleted during rollback")
	}
	if len(rt.pushes) != 0 {
		t.Fatalf("allowlist pushes = %d, want 0 on failed expose", len(rt.pushes))
	}
}

func TestStopSandboxIgnoresCaddyCleanupFailures(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, admitter := newServiceRuntimeHarness(t, rt)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/id/") {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(server.Close)

	svc.cfg = config.Config{
		EnableCaddy:       true,
		CaddyAdminURL:     server.URL,
		CaddyServerID:     "srv0",
		Domain:            "sandbox.example.com",
		HTTPClientTimeout: time.Second,
	}
	svc.caddy = caddy.New(svc.cfg)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:          "sb-stop-cleanup",
		Image:       "alpine:3.20",
		Status:      models.SandboxStatusStarted,
		ContainerID: "ctr-stop-cleanup",
		ContainerIP: "10.0.0.31",
		Runtime:     models.RuntimeDocker,
		CPU:         1,
		MemoryMB:    256,
		DiskGB:      5,
		ExposedPorts: []models.ExposedPort{{
			SandboxID: "sb-stop-cleanup",
			Port:      8080,
			Protocol:  models.ExposedPortProtocolHTTP,
			PublicURL: "https://sb-stop-cleanup-8080.sandbox.example.com",
		}},
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}
	admitter.Reserve("sb-stop-cleanup", capacity.Request{CPU: 1, MemoryMB: 256})

	stopped, err := svc.StopSandbox(ctx, "sb-stop-cleanup")
	if err != nil {
		t.Fatalf("StopSandbox() error = %v", err)
	}
	if stopped.Status != models.SandboxStatusStopped {
		t.Fatalf("returned sandbox status = %q, want stopped", stopped.Status)
	}
	if len(rt.stopRefs) != 1 || rt.stopRefs[0] != "ctr-stop-cleanup" {
		t.Fatalf("runtime Stop refs = %v, want [ctr-stop-cleanup]", rt.stopRefs)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 0 || cap.ReservedCPU != 0 || cap.ReservedMemoryMB != 0 {
		t.Fatalf("capacity snapshot after stop = %+v, want released admission", cap)
	}
	got, err := st.Get(ctx, "sb-stop-cleanup")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if got.Status != models.SandboxStatusStopped {
		t.Fatalf("stored sandbox status = %q, want stopped", got.Status)
	}
}

func TestStopSandboxReturnsRuntimeStopFailureWithoutMutatingState(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{stopErr: errors.New("stop failed")}
	svc, st, admitter := newServiceRuntimeHarness(t, rt)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-stop-runtime-fail",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStarted,
		ContainerID:  "ctr-stop-runtime-fail",
		ContainerIP:  "10.0.0.42",
		Runtime:      models.RuntimeDocker,
		CPU:          2,
		MemoryMB:     1024,
		DiskGB:       10,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}
	admitter.Reserve("sb-stop-runtime-fail", capacity.Request{CPU: 2, MemoryMB: 1024})

	_, err := svc.StopSandbox(ctx, "sb-stop-runtime-fail")
	if err == nil || !strings.Contains(err.Error(), "stop failed") {
		t.Fatalf("StopSandbox() error = %v, want runtime stop failure", err)
	}
	if len(rt.stopRefs) != 1 || rt.stopRefs[0] != "ctr-stop-runtime-fail" {
		t.Fatalf("runtime Stop refs = %v, want [ctr-stop-runtime-fail]", rt.stopRefs)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 1 || cap.ReservedCPU != 2 || cap.ReservedMemoryMB != 1024 {
		t.Fatalf("capacity snapshot after failed stop = %+v, want reservation preserved", cap)
	}
	got, err := st.Get(ctx, "sb-stop-runtime-fail")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if got.Status != models.SandboxStatusStarted {
		t.Fatalf("stored sandbox status = %q, want started after failed stop", got.Status)
	}
}

func TestStopSandboxCleansUpMixedProtocolRoutes(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, admitter := newServiceRuntimeHarness(t, rt)
	fake := newGCCaddyFake()
	fake.httpRouteIDs[caddy.SandboxRouteID("sb-stop-mixed")] = struct{}{}
	fake.httpRouteIDs[caddy.PortRouteID("sb-stop-mixed", 8080)] = struct{}{}
	fake.l4TCPServerIDs[testTCPServerID(37412)] = struct{}{}
	fake.l4TLSRouteIDs[testTLSRouteID("sb-stop-mixed", 8443)] = struct{}{}
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)

	svc.cfg = config.Config{
		Runtime:           models.RuntimeDocker,
		ToolboxPort:       4321,
		EnableCaddy:       true,
		CaddyAdminURL:     server.URL,
		CaddyServerID:     "srv0",
		Domain:            "sandbox.example.com",
		HTTPClientTimeout: time.Second,
	}
	svc.caddy = caddy.New(svc.cfg)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-stop-mixed",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStarted,
		ContainerID:  "ctr-stop-mixed",
		ContainerIP:  "10.0.0.43",
		Runtime:      models.RuntimeDocker,
		CPU:          1,
		MemoryMB:     256,
		DiskGB:       5,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}
	for _, exposure := range []models.ExposedPort{
		{SandboxID: "sb-stop-mixed", Port: 8080, Protocol: models.ExposedPortProtocolHTTP, PublicURL: "https://sb-stop-mixed-8080.sandbox.example.com", CreatedAt: now},
		{SandboxID: "sb-stop-mixed", Port: 5432, Protocol: models.ExposedPortProtocolTCP, HostPort: 37412, PublicURL: "tcp://sandbox.example.com:37412", CreatedAt: now},
		{SandboxID: "sb-stop-mixed", Port: 8443, Protocol: models.ExposedPortProtocolTLS, PublicURL: "tls://sb-stop-mixed-8443.sandbox.example.com:443", CreatedAt: now},
	} {
		if err := st.UpsertPort(ctx, exposure); err != nil {
			t.Fatalf("UpsertPort(%d) error = %v", exposure.Port, err)
		}
	}
	admitter.Reserve("sb-stop-mixed", capacity.Request{CPU: 1, MemoryMB: 256})

	stopped, err := svc.StopSandbox(ctx, "sb-stop-mixed")
	if err != nil {
		t.Fatalf("StopSandbox() error = %v", err)
	}
	if stopped.Status != models.SandboxStatusStopped {
		t.Fatalf("returned sandbox status = %q, want stopped", stopped.Status)
	}
	if len(rt.stopRefs) != 1 || rt.stopRefs[0] != "ctr-stop-mixed" {
		t.Fatalf("runtime Stop refs = %v, want [ctr-stop-mixed]", rt.stopRefs)
	}
	if got := fake.keys(fake.httpRouteIDs); len(got) != 0 {
		t.Fatalf("http routes after stop = %v, want none", got)
	}
	if got := fake.keys(fake.l4TCPServerIDs); len(got) != 0 {
		t.Fatalf("tcp servers after stop = %v, want none", got)
	}
	if got := fake.keys(fake.l4TLSRouteIDs); len(got) != 0 {
		t.Fatalf("tls routes after stop = %v, want none", got)
	}
	if cap := svc.Capacity(); cap.SandboxesActive != 0 || cap.ReservedCPU != 0 || cap.ReservedMemoryMB != 0 {
		t.Fatalf("capacity snapshot after stop = %+v, want released admission", cap)
	}
	got, err := st.Get(ctx, "sb-stop-mixed")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if got.Status != models.SandboxStatusStopped {
		t.Fatalf("stored sandbox status = %q, want stopped", got.Status)
	}
}

func TestUnexposePortDeletesLegacyHTTPRouteWhenRowMissing(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	fake := newApplyInFluxCaddyFake(caddy.PortRouteID("sb-legacy-unexpose", 8080))
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)

	svc.cfg = config.Config{
		EnableCaddy:       true,
		CaddyAdminURL:     server.URL,
		CaddyServerID:     "srv0",
		Domain:            "sandbox.example.com",
		HTTPClientTimeout: time.Second,
	}
	svc.caddy = caddy.New(svc.cfg)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           "sb-legacy-unexpose",
		Image:        "alpine:3.20",
		Status:       models.SandboxStatusStarted,
		ContainerID:  "ctr-legacy-unexpose",
		ContainerIP:  "10.0.0.32",
		Runtime:      models.RuntimeDocker,
		CPU:          1,
		MemoryMB:     256,
		DiskGB:       5,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}

	if err := svc.UnexposePort(ctx, "sb-legacy-unexpose", 8080); err != nil {
		t.Fatalf("UnexposePort() error = %v", err)
	}
	if fake.hasRoute(caddy.PortRouteID("sb-legacy-unexpose", 8080)) {
		t.Fatal("legacy HTTP route should have been deleted")
	}
	got, err := st.Get(ctx, "sb-legacy-unexpose")
	if err != nil {
		t.Fatalf("store.Get() error = %v", err)
	}
	if len(got.ExposedPorts) != 0 {
		t.Fatalf("exposed ports after legacy unexpose = %+v, want none", got.ExposedPorts)
	}
}

func TestServiceHelperErrorBranches(t *testing.T) {
	ctx := context.Background()

	t.Run("list mounts and toolbox target errors", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		seedStartedSandbox(t, st, "sb-list-mounts")

		if _, err := svc.ListMounts(ctx, "missing"); err == nil {
			t.Fatal("ListMounts(missing) should fail")
		}

		if err := st.Create(ctx, &models.Sandbox{
			ID:           "sb-toolbox-empty-ip",
			Image:        "alpine:3.20",
			Status:       models.SandboxStatusStarted,
			Runtime:      models.RuntimeDocker,
			ContainerID:  "ctr-toolbox-empty-ip",
			ContainerIP:  "",
			CPU:          1,
			MemoryMB:     512,
			DiskGB:       5,
			CreatedAt:    time.Now().UTC(),
			UpdatedAt:    time.Now().UTC(),
			LastActiveAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("seed toolbox sandbox: %v", err)
		}
		svc.cfg.ToolboxPort = 4321
		if _, err := svc.ToolboxTarget(ctx, "sb-toolbox-empty-ip"); err == nil {
			t.Fatal("ToolboxTarget should fail when container IP is missing")
		}
	})

	t.Run("wake aware port target missing route and empty ip", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		svc.cfg.EnableServerless = false

		if err := st.Create(ctx, &models.Sandbox{
			ID:           "sb-port-missing",
			Image:        "alpine:3.20",
			Status:       models.SandboxStatusStarted,
			Runtime:      models.RuntimeDocker,
			ContainerID:  "ctr-port-missing",
			ContainerIP:  "10.0.0.33",
			CPU:          1,
			MemoryMB:     512,
			DiskGB:       5,
			CreatedAt:    time.Now().UTC(),
			UpdatedAt:    time.Now().UTC(),
			LastActiveAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("seed port sandbox: %v", err)
		}
		if _, err := svc.WakeAwarePortTarget(ctx, "sb-port-missing", 8080); err == nil {
			t.Fatal("WakeAwarePortTarget should fail when the port is not exposed")
		}

		if err := st.Create(ctx, &models.Sandbox{
			ID:           "sb-port-empty-ip",
			Image:        "alpine:3.20",
			Status:       models.SandboxStatusStarted,
			Runtime:      models.RuntimeDocker,
			ContainerID:  "ctr-port-empty-ip",
			ContainerIP:  "",
			CPU:          1,
			MemoryMB:     512,
			DiskGB:       5,
			ExposedPorts: []models.ExposedPort{{Port: 8080, Protocol: models.ExposedPortProtocolHTTP}},
			CreatedAt:    time.Now().UTC(),
			UpdatedAt:    time.Now().UTC(),
			LastActiveAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("seed empty-ip sandbox: %v", err)
		}
		if _, err := svc.WakeAwarePortTarget(ctx, "sb-port-empty-ip", 8080); err == nil {
			t.Fatal("WakeAwarePortTarget should fail when container IP is missing")
		}
	})

	t.Run("replay and gc error paths", func(t *testing.T) {
		svc, st, admitter := newServiceRuntimeHarness(t, &recordingRuntime{})
		if err := st.Close(); err != nil {
			t.Fatalf("store.Close: %v", err)
		}

		svc.ReplayReservations(ctx)
		if snap := admitter.Snapshot(); snap.SandboxesActive != 0 {
			t.Fatalf("admitter snapshot = %+v, want unchanged", snap)
		}
		withGCCaddyFake(t, svc)
		if err := svc.gcClusterIngressRoutes(ctx); err == nil {
			t.Fatal("gcClusterIngressRoutes should fail when the store is closed")
		}
	})

	t.Run("pending image gc on closed store", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		svc.cfg.ImageBuildGCEnabled = true
		if err := st.Close(); err != nil {
			t.Fatalf("store.Close: %v", err)
		}
		svc.refreshPendingImageGCOnUse(ctx, "alpine:latest")
		svc.schedulePendingImageGC(ctx, "", "alpine:latest")
	})

	t.Run("cluster placement delete ignores foreign owners", func(t *testing.T) {
		svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		svc.cfg.EnableCluster = true
		stub := &serviceClusterStub{
			Noop:  cluster.NewNoop("self", "http://self", ""),
			owner: cluster.OwnerInfo{NodeID: "peer", APIURL: "http://peer", IsSelf: false},
		}
		svc.AttachCluster(stub)
		svc.deleteSelfOwnedClusterPlacement(ctx, cluster.Placement{
			SandboxID: "sb-peer", OwnerNodeID: "peer", IncarnationID: "inc-peer",
		}, "reason")
		if len(stub.deleteCalls) != 0 {
			t.Fatalf("foreign placement should not be deleted, got %v", stub.deleteCalls)
		}
	})
}

package wasm

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

type fakeResolver struct {
	path   string
	digest string
}

func (f fakeResolver) Resolve(_ context.Context, ref string) (*wasmmod.ResolvedModule, error) {
	return &wasmmod.ResolvedModule{Ref: ref, Path: f.path, Digest: f.digest, SizeBytes: 1}, nil
}

type fakeSupervisor struct {
	ensureCalls int
	stopCalls   int
}

func (f *fakeSupervisor) Ensure(context.Context, string, string) error {
	f.ensureCalls++
	return nil
}

func (f *fakeSupervisor) Stop(string) error {
	f.stopCalls++
	return nil
}

type recordingWorkerClient struct {
	loadPath        string
	stopped         bool
	instantiateCaps []wasmengine.Capabilities
	resolvedPort    int
	checkpointErr   error
}

func (c *recordingWorkerClient) Ping(string) error { return nil }
func (c *recordingWorkerClient) InstanceLoaded(context.Context, string) (bool, error) {
	return true, nil
}
func (c *recordingWorkerClient) LoadModule(_, path string, _ int) (wasmengine.LoadTimings, error) {
	c.loadPath = path
	return wasmengine.LoadTimings{}, nil
}
func (c *recordingWorkerClient) Instantiate(_ string, caps wasmengine.Capabilities) error {
	c.instantiateCaps = append(c.instantiateCaps, caps)
	return nil
}
func (c *recordingWorkerClient) Invoke(string, string) error { return nil }
func (c *recordingWorkerClient) Exec(string, wasmengine.Capabilities, string) (wasmengine.RunResult, error) {
	return wasmengine.RunResult{}, nil
}
func (c *recordingWorkerClient) StopInstance(string) error {
	c.stopped = true
	return nil
}
func (c *recordingWorkerClient) Checkpoint(_ context.Context, _ string, outDir string, _ wasmengine.SnapshotConfig) error {
	if c.checkpointErr != nil {
		return c.checkpointErr
	}
	return fakeSnapshotWrite(outDir)
}

// fakeSnapshotWrite stands in for a worker's checkpoint: a mem.snap folder
// of plain files at outDir, which the driver then publishes.
func fakeSnapshotWrite(outDir string) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "config.json"), []byte("{}"), 0o600)
}
func (c *recordingWorkerClient) Restore(string, string, wasmengine.Capabilities) error { return nil }
func (c *recordingWorkerClient) SetCapability(string, wasmengine.Capabilities) error   { return nil }
func (c *recordingWorkerClient) NetstatsTick(string) (int64, int64, error)             { return 0, 0, nil }
func (c *recordingWorkerClient) SetNetworkBlocks(string, bool, bool) error             { return nil }
func (c *recordingWorkerClient) SetListenPort(string, int, string) error               { return nil }
func (c *recordingWorkerClient) ResolvedListenPort(string) (int, error) {
	return c.resolvedPort, nil
}
func (c *recordingWorkerClient) ProxyHTTP(string, int, http.ResponseWriter, *http.Request) error {
	return nil
}

func TestDestroyNilSandboxIsNoop(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	if err := d.Destroy(context.Background(), nil); err != nil {
		t.Fatalf("Destroy(nil): %v", err)
	}
}

func TestAuditCapabilityBindingIsScopedAndFailClosed(t *testing.T) {
	var nilDriver *Driver
	if err := nilDriver.bindAuditCapability("sb", "", &wasmengine.Capabilities{}); err != nil {
		t.Fatalf("nil driver binding = %v", err)
	}
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	if err := d.bindAuditCapability("sb", "", nil); err != nil {
		t.Fatalf("nil capabilities binding = %v", err)
	}
	caps := &wasmengine.Capabilities{}
	if err := d.bindAuditCapability("sb", "", caps); err != nil || caps.AuditCapability != "" {
		t.Fatalf("unconfigured issuer binding = %+v err=%v", caps, err)
	}
	d.SetAuditCapabilityIssuer(func(id string, _ time.Duration) (string, string, error) {
		if id != "sb-a" {
			t.Fatalf("issuer sandbox id = %q", id)
		}
		return "cap-a", "inc-a", nil
	})
	if err := d.bindAuditCapability("sb-a", "", caps); err != nil {
		t.Fatalf("capability binding: %v", err)
	}
	if caps.AuditCapability != "cap-a" || caps.AuditIncarnation != "inc-a" {
		t.Fatalf("bound audit capability = %+v", caps)
	}
	issuerErr := errors.New("audit key unavailable")
	d.SetAuditCapabilityIssuer(func(string, time.Duration) (string, string, error) { return "", "", issuerErr })
	if err := d.bindAuditCapability("sb-b", "", &wasmengine.Capabilities{}); !errors.Is(err, issuerErr) {
		t.Fatalf("issuer failure = %v, want %v", err, issuerErr)
	}
}

func TestListManagedEmptyOK(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	got, err := d.ListManaged(context.Background())
	if err != nil {
		t.Fatalf("ListManaged: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty map, got %d", len(got))
	}
}

func TestInspectUnknownSandboxReturnsNil(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	state, err := d.Inspect(context.Background(), "unknown")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if state != nil {
		t.Fatalf("expected nil state, got %+v", state)
	}
}

type unloadedWorkerClient struct {
	recordingWorkerClient
}

func (c *unloadedWorkerClient) InstanceLoaded(context.Context, string) (bool, error) {
	return false, nil
}

func TestInspectMarksRespawnedEmptyWorkerStopped(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	d.SetWorkerClientFactory(func(string) WorkerClient { return &unloadedWorkerClient{} })
	d.mu.Lock()
	d.byID["sb-empty-worker"] = &sandboxInstance{
		sandboxID:  "sb-empty-worker",
		socketPath: "/tmp/fake.sock",
		status:     models.SandboxStatusStarted,
	}
	d.mu.Unlock()

	state, err := d.Inspect(context.Background(), "sb-empty-worker")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if state == nil || state.Status != models.SandboxStatusStopped {
		t.Fatalf("state = %+v, want stopped", state)
	}
	managed, err := d.ListManaged(context.Background())
	if err != nil {
		t.Fatalf("ListManaged: %v", err)
	}
	if managed["sb-empty-worker"].Status != models.SandboxStatusStopped {
		t.Fatalf("managed status = %q, want stopped", managed["sb-empty-worker"].Status)
	}
}

type spawnCountingSupervisor struct {
	fakeSupervisor
	count int
}

func (s *spawnCountingSupervisor) SpawnCount(string) int {
	return s.count
}

type statusCountingWorkerClient struct {
	recordingWorkerClient
	statusCalls int
}

func (c *statusCountingWorkerClient) InstanceLoaded(context.Context, string) (bool, error) {
	c.statusCalls++
	return false, nil
}

func TestListManagedUsesSupervisorSpawnCountWithoutWorkerIPC(t *testing.T) {
	sup := &spawnCountingSupervisor{count: 1}
	client := &statusCountingWorkerClient{}
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	d.SetWorkerSupervisor(sup)
	d.SetWorkerClientFactory(func(string) WorkerClient { return client })
	d.mu.Lock()
	d.byID["sb-spawn-count"] = &sandboxInstance{
		sandboxID:        "sb-spawn-count",
		socketPath:       "/tmp/fake.sock",
		workerKey:        "sb-spawn-count",
		workerSpawnCount: 1,
		status:           models.SandboxStatusStarted,
	}
	d.mu.Unlock()

	managed, err := d.ListManaged(context.Background())
	if err != nil {
		t.Fatalf("ListManaged: %v", err)
	}
	if managed["sb-spawn-count"].Status != models.SandboxStatusStarted {
		t.Fatalf("status before respawn = %q, want started", managed["sb-spawn-count"].Status)
	}
	if client.statusCalls != 0 {
		t.Fatalf("InstanceLoaded calls = %d, want 0 when supervisor has spawn count", client.statusCalls)
	}

	sup.count = 2
	managed, err = d.ListManaged(context.Background())
	if err != nil {
		t.Fatalf("ListManaged after respawn: %v", err)
	}
	if managed["sb-spawn-count"].Status != models.SandboxStatusStopped {
		t.Fatalf("status after respawn = %q, want stopped", managed["sb-spawn-count"].Status)
	}
	if client.statusCalls != 0 {
		t.Fatalf("InstanceLoaded calls after respawn = %d, want 0", client.statusCalls)
	}
}

func TestPingRequiresModulesDir(t *testing.T) {
	d := New(Config{}, nil)
	if err := d.Ping(context.Background()); !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("Ping without modules dir: %v", err)
	}
}

func TestNotImplementedMethods(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	ctx := context.Background()
	if _, err := d.CreateSnapshot(ctx, "id", "img"); err == nil {
		t.Fatal("CreateSnapshot on missing sandbox expected error")
	}
	if err := d.Resize(ctx, "missing", models.ResizeSandboxRequest{CPU: 2.0}); err == nil {
		t.Fatal("Resize on missing sandbox expected error")
	}
}

type fakeWarmPool struct {
	slot *wasmpool.Slot
}

func (p *fakeWarmPool) NoteModule(string, string) {}

func (p *fakeWarmPool) Acquire(_ context.Context, _, _ string, _ int) (*wasmpool.Slot, error) {
	if p.slot == nil {
		return nil, wasmpool.ErrNoSlot
	}
	s := p.slot
	p.slot = nil
	return s, nil
}

func TestCreateWarmPathSkipsEnsureAndLoad(t *testing.T) {
	dir := t.TempDir()
	modPath := wasmmod.WriteMinimalWasm(t, dir, "demo.wasm")
	runDir := filepath.Join(dir, "run")
	warmSock := filepath.Join(dir, "warm.sock")

	sup := &fakeSupervisor{}
	client := &recordingWorkerClient{}
	d := New(Config{RunDir: runDir, ModulesDir: dir}, nil)
	d.SetModuleResolver(fakeResolver{path: modPath, digest: "deadbeef"})
	d.SetWorkerSupervisor(sup)
	d.SetWorkerClientFactory(func(string) WorkerClient { return client })
	d.SetWarmPool(&fakeWarmPool{slot: &wasmpool.Slot{
		ID:           "pool-1",
		ModuleDigest: "deadbeef",
		ModulePath:   modPath,
		SocketPath:   warmSock,
		WorkerKey:    "pool-1",
		MemoryMB:     256,
	}})

	if _, err := d.Create(context.Background(), models.CreateSandboxRequest{Image: "demo.wasm"}, "sb-warm", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sup.ensureCalls != 0 {
		t.Fatalf("ensure calls = %d, want 0 on warm hit", sup.ensureCalls)
	}
	if client.loadPath != "" {
		t.Fatalf("load path = %q, want empty on warm hit", client.loadPath)
	}
	inst, err := d.instance("sb-warm")
	if err != nil {
		t.Fatalf("instance: %v", err)
	}
	if inst.workerKey != "pool-1" || !inst.fromWarmPool {
		t.Fatalf("workerKey=%q fromWarm=%v", inst.workerKey, inst.fromWarmPool)
	}
}

func TestCreateColdPathWithFakeWorker(t *testing.T) {
	dir := t.TempDir()
	modPath := wasmmod.WriteMinimalWasm(t, dir, "demo.wasm")
	runDir := filepath.Join(dir, "run")

	sup := &fakeSupervisor{}
	client := &recordingWorkerClient{}
	d := New(Config{RunDir: runDir, ModulesDir: dir}, nil)
	d.SetModuleResolver(fakeResolver{path: modPath, digest: "deadbeef"})
	d.SetWorkerSupervisor(sup)
	d.SetWorkerClientFactory(func(string) WorkerClient { return client })

	state, err := d.Create(context.Background(), models.CreateSandboxRequest{
		Image: "demo.wasm",
	}, "sb-1", "tok", nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if state.Status != models.SandboxStatusStarted {
		t.Fatalf("status = %q", state.Status)
	}
	if state.ContainerIP != wasmLoopbackIP {
		t.Fatalf("container ip = %q", state.ContainerIP)
	}
	if state.ModuleDigest != "deadbeef" {
		t.Fatalf("digest = %q", state.ModuleDigest)
	}
	if client.loadPath != modPath {
		t.Fatalf("load path = %q", client.loadPath)
	}
	if sup.ensureCalls != 1 {
		t.Fatalf("ensure calls = %d", sup.ensureCalls)
	}

	if err := d.Stop(context.Background(), "sb-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !client.stopped {
		t.Fatal("expected stop instance")
	}

	if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-1"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if sup.stopCalls != 1 {
		t.Fatalf("supervisor stop calls = %d", sup.stopCalls)
	}
	if _, err := os.Stat(filepath.Join(runDir, "sb-1")); !os.IsNotExist(err) {
		t.Fatalf("expected sandbox dir removed, stat err=%v", err)
	}
}

func TestStartPreservesEnvArgsAndMountPreopens(t *testing.T) {
	dir := t.TempDir()
	modPath := wasmmod.WriteMinimalWasm(t, dir, "demo.wasm")
	runDir := filepath.Join(dir, "run")
	hostDir := filepath.Join(dir, "host")
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		t.Fatalf("mkdir host dir: %v", err)
	}

	sup := &fakeSupervisor{}
	client := &recordingWorkerClient{}
	d := New(Config{RunDir: runDir, ModulesDir: dir}, nil)
	d.SetModuleResolver(fakeResolver{path: modPath, digest: "deadbeef"})
	d.SetWorkerSupervisor(sup)
	d.SetWorkerClientFactory(func(string) WorkerClient { return client })

	_, err := d.Create(context.Background(), models.CreateSandboxRequest{
		Image:            "demo.wasm",
		Env:              map[string]string{"FOO": "bar"},
		ContainerCommand: []string{"entry", "--flag"},
	}, "sb-start", "tok", []mounts.ContainerBind{{
		HostPath:      hostDir,
		ContainerPath: "/data",
	}})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := d.Stop(context.Background(), "sb-start"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	client.instantiateCaps = nil
	if _, err := d.Start(context.Background(), "sb-start"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(client.instantiateCaps) != 1 {
		t.Fatalf("instantiate calls = %d, want 1", len(client.instantiateCaps))
	}
	caps := client.instantiateCaps[0]
	if got := caps.Env["FOO"]; got != "bar" {
		t.Fatalf("env FOO = %q, want bar", got)
	}
	if len(caps.Args) != 2 || caps.Args[0] != "entry" || caps.Args[1] != "--flag" {
		t.Fatalf("args = %#v, want [entry --flag]", caps.Args)
	}
	var foundData bool
	for _, pre := range caps.Preopens {
		if pre.GuestPath == "/data" && pre.HostPath == hostDir {
			foundData = true
			break
		}
	}
	if !foundData {
		t.Fatalf("preopens = %#v, want /data -> %s", caps.Preopens, hostDir)
	}
}

func TestDestroyRemovesCheckpointDir(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	modulesDir := filepath.Join(dir, "modules")
	d := New(Config{RunDir: runDir, ModulesDir: modulesDir}, nil)
	checkpointDir := filepath.Join(modulesDir, "sb-gc", "mem.snap")
	if err := os.MkdirAll(checkpointDir, 0o700); err != nil {
		t.Fatalf("mkdir checkpoint dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(checkpointDir, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write checkpoint file: %v", err)
	}
	if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-gc"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(checkpointDir); !os.IsNotExist(err) {
		t.Fatalf("expected checkpoint dir removed, stat err=%v", err)
	}
}

func TestResizeUpdatesInstanceLimits(t *testing.T) {
	dir := t.TempDir()
	modPath := wasmmod.WriteMinimalWasm(t, dir, "demo.wasm")
	runDir := filepath.Join(dir, "run")

	d := New(Config{RunDir: runDir, ModulesDir: dir}, nil)
	d.SetModuleResolver(fakeResolver{path: modPath, digest: "deadbeef"})
	d.SetWorkerSupervisor(&fakeSupervisor{})
	d.SetWorkerClientFactory(func(string) WorkerClient { return &recordingWorkerClient{} })

	if _, err := d.Create(context.Background(), models.CreateSandboxRequest{Image: "demo.wasm"}, "sb-rz", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := d.Resize(context.Background(), "sb-rz", models.ResizeSandboxRequest{CPU: 4.0, MemoryMB: 512}); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	inst, err := d.instance("sb-rz")
	if err != nil {
		t.Fatalf("instance: %v", err)
	}
	if inst.cpu != 4.0 || inst.memoryMB != 512 {
		t.Fatalf("limits cpu=%v mem=%d", inst.cpu, inst.memoryMB)
	}
}

func TestEnsureHTTPListenerOnDriver(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, nil)
	dial, err := d.EnsureHTTPListener(context.Background(), "sb-net", 8080)
	if err != nil {
		t.Fatalf("EnsureHTTPListener: %v", err)
	}
	if dial == "" {
		t.Fatal("expected dial address")
	}
	d.ReleaseHTTPListener("sb-net", 8080)
}

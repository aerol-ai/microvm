package service

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	wasmruntime "github.com/aerol-ai/microvm/internal/runtime/wasm"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

var _ wasmruntime.CheckpointHost = (*fakeWasmRecreateRuntime)(nil)

type fakeWasmRecreateRuntime struct {
	wasmModuleAPINoopRuntime
	noopWasmPortGateway
	rehydrated []string
	// rehydratedEnv records the environment each restore was handed. The real
	// driver builds the instance's baseEnv from exactly this field, so an
	// empty map here is an empty environment for every later exec.
	rehydratedEnv []map[string]string
	rehydrateErr  error
}

type noopWasmPortGateway struct{}

func (noopWasmPortGateway) EnsureHTTPListener(_ context.Context, _ string, _ int) (string, error) {
	return "127.0.0.1:0", nil
}

func (noopWasmPortGateway) ReleaseHTTPListener(string, int) {}

func (noopWasmPortGateway) SyncAllowedPorts(string, []int) {}

func (f *fakeWasmRecreateRuntime) CheckpointSandbox(context.Context, *models.Sandbox) (string, string, error) {
	return "", "", nil
}

func (f *fakeWasmRecreateRuntime) RehydrateSandbox(_ context.Context, sandbox *models.Sandbox, _ []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if f.rehydrateErr != nil {
		return nil, f.rehydrateErr
	}
	if sandbox != nil {
		f.rehydrated = append(f.rehydrated, sandbox.ID)
		env := make(map[string]string, len(sandbox.Env))
		for k, v := range sandbox.Env {
			env[k] = v
		}
		f.rehydratedEnv = append(f.rehydratedEnv, env)
	}
	return &models.SandboxRuntimeState{
		ContainerID: "wasm:" + sandbox.ID,
		ContainerIP: "127.0.0.1",
		Status:      models.SandboxStatusStarted,
	}, nil
}

type fakeWasmCheckpointStore struct {
	pullSrc   string
	pulled    int
	pullErr   error
	afterPull func()
}

func (f *fakeWasmCheckpointStore) DestRefFor(id string) string { return "test://" + id + ":latest" }

func (f *fakeWasmCheckpointStore) DestRefTagged(id, tag string) string {
	return "test://" + id + ":" + tag
}

func (f *fakeWasmCheckpointStore) PushOnceTo(context.Context, string, string, string, string) (WasmCheckpointPushResult, error) {
	return WasmCheckpointPushResult{}, nil
}

func (f *fakeWasmCheckpointStore) PullOnce(_ context.Context, _, _, dstDir string) error {
	f.pulled++
	if f.pullErr != nil {
		return f.pullErr
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return err
	}
	if err := copyWasmSnapshotDir(f.pullSrc, dstDir); err != nil {
		return err
	}
	if f.afterPull != nil {
		f.afterPull()
	}
	return nil
}

func (f *fakeWasmCheckpointStore) DeleteRef(context.Context, string) error { return nil }

func seedWasmSnapshot(t *testing.T, dir string, cloneGen string) {
	t.Helper()
	cap := wasmengine.SnapshotCapture{
		Config: wasmengine.SnapshotConfig{
			SchemaVersion:   1,
			Engine:          wasmengine.EngineNameWazero(),
			BaseModule:      wasmengine.SnapshotBaseModule{Digest: "sha256:failover", Size: 1},
			Durability:      models.DurabilityDurable,
			CloneGeneration: cloneGen,
		},
		Memory:    []byte{0, 1, 2, 3},
		Globals:   []byte("[]"),
		WASIState: []byte("{}"),
	}
	if err := wasmengine.WriteSnapshotDir(dir, cap); err != nil {
		t.Fatalf("WriteSnapshotDir: %v", err)
	}
}

func TestRecreateWasmDurableSandbox_ExistingPassivatedRehydrates(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	checkpointPath := filepath.Join(modulesDir, "sb-failover-1", "mem.snap")
	seedWasmSnapshot(t, checkpointPath, "gen-failover-1")

	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:              "sb-failover-1",
		Runtime:         models.RuntimeWasm,
		Durability:      models.DurabilityDurable,
		ModuleRef:       "file:///tmp/demo.wasm",
		Status:          models.SandboxStatusPassivated,
		CheckpointPath:  checkpointPath,
		CloneGeneration: "gen-failover-1",
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)

	attempted, err := svc.recreateWasmDurableSandbox(ctx, "sb-failover-1", "inc-1", models.CreateSandboxRequest{
		Runtime:    models.RuntimeWasm,
		Durability: models.DurabilityDurable,
		ModuleRef:  "file:///tmp/demo.wasm",
	}, nil, 0)
	if err != nil {
		t.Fatalf("recreateWasmDurableSandbox: %v", err)
	}
	if !attempted {
		t.Fatal("passivated durable WASM recreate reported attempted=false")
	}
	if len(rt.rehydrated) != 1 || rt.rehydrated[0] != "sb-failover-1" {
		t.Fatalf("rehydrated = %v", rt.rehydrated)
	}
	got, err := st.Get(ctx, "sb-failover-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Status != models.SandboxStatusStarted {
		t.Fatalf("status = %q, want started", got.Status)
	}
}

func TestRecreateWasmDurableSandbox_ExistingStartedIsNoop(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	checkpointPath := filepath.Join(modulesDir, "sb-started", "mem.snap")
	seedWasmSnapshot(t, checkpointPath, "gen-started")

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:             "sb-started",
		Runtime:        models.RuntimeWasm,
		Durability:     models.DurabilityDurable,
		ModuleRef:      "file:///tmp/demo.wasm",
		Status:         models.SandboxStatusStarted,
		CheckpointPath: checkpointPath,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)

	attempted, err := svc.recreateWasmDurableSandbox(ctx, "sb-started", "inc-1", models.CreateSandboxRequest{
		Runtime:    models.RuntimeWasm,
		Durability: models.DurabilityDurable,
		ModuleRef:  "file:///tmp/demo.wasm",
	}, nil, 0)
	if err != nil {
		t.Fatalf("recreateWasmDurableSandbox: %v", err)
	}
	if attempted {
		t.Fatal("already-started durable WASM sandbox reported a recreate attempt")
	}
	if len(rt.rehydrated) != 0 {
		t.Fatalf("unexpected rehydrate calls: %v", rt.rehydrated)
	}
}

func TestRecreateWasmDurableSandbox_AwaitingRuntimeIsNoop(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	checkpointPath := filepath.Join(modulesDir, "sb-awaiting", "mem.snap")
	seedWasmSnapshot(t, checkpointPath, "gen-awaiting")

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:             "sb-awaiting",
		Runtime:        models.RuntimeWasm,
		Durability:     models.DurabilityDurable,
		ModuleRef:      "file:///tmp/demo.wasm",
		Status:         models.SandboxStatusAwaitingRuntime,
		CheckpointPath: checkpointPath,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)

	attempted, err := svc.recreateWasmDurableSandbox(ctx, "sb-awaiting", "inc-1", models.CreateSandboxRequest{
		Runtime:    models.RuntimeWasm,
		Durability: models.DurabilityDurable,
		ModuleRef:  "file:///tmp/demo.wasm",
	}, nil, 0)
	if err != nil {
		t.Fatalf("recreateWasmDurableSandbox: %v", err)
	}
	if attempted {
		t.Fatal("awaiting_runtime row reported a recreate attempt")
	}
	if len(rt.rehydrated) != 0 {
		t.Fatalf("awaiting_runtime unexpectedly rehydrated: %v", rt.rehydrated)
	}
}

func TestRecreateSandboxReport_LegacyPassivatedRowCountsAttempt(t *testing.T) {
	tests := []struct {
		name      string
		rehydrate error
		wantErr   bool
	}{
		{name: "rehydrates", wantErr: false},
		{name: "rehydrate fails", rehydrate: errors.New("rehydrate failed"), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			modulesDir := t.TempDir()
			checkpointPath := filepath.Join(modulesDir, "sb-legacy", "mem.snap")
			seedWasmSnapshot(t, checkpointPath, "gen-legacy")

			st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatalf("store open: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })

			now := time.Now().UTC()
			if err := st.Create(ctx, &models.Sandbox{
				ID:             "sb-legacy",
				Runtime:        models.RuntimeWasm,
				Durability:     models.DurabilityDurable,
				ModuleRef:      "file:///tmp/demo.wasm",
				Status:         models.SandboxStatusPassivated,
				CheckpointPath: checkpointPath,
				CreatedAt:      now,
				UpdatedAt:      now,
			}); err != nil {
				t.Fatalf("create: %v", err)
			}

			rt := &fakeWasmRecreateRuntime{rehydrateErr: tc.rehydrate}
			svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
			svc.SetWasmRuntime(rt)

			// A legacy replicated spec may omit runtime/durability even though
			// the local row has enough information to recover.
			attempted, err := svc.RecreateSandboxReport(ctx, "sb-legacy", models.CreateSandboxRequest{}, cluster.PlacementSecrets{}, nil, 0)
			if attempted != true {
				t.Fatal("passivated legacy row reported attempted=false")
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("RecreateSandboxReport error = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestRecreateWasmDurableSandbox_AOCRPullThenRehydrates(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	remoteSnap := filepath.Join(t.TempDir(), "remote-mem.snap")
	seedWasmSnapshot(t, remoteSnap, "gen-pull-1")

	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	puller := &fakeWasmCheckpointStore{pullSrc: remoteSnap}
	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)
	svc.AttachWasmCheckpointPusher(puller)

	denyPublic := false
	spec := models.CreateSandboxRequest{
		Runtime:            models.RuntimeWasm,
		Durability:         models.DurabilityDurable,
		ModuleRef:          "file:///tmp/demo.wasm",
		NetworkBlockAll:    true,
		NetworkAllowOut:    []string{"10.0.0.0/24"},
		AllowPublicTraffic: &denyPublic,
	}
	attempted, err := svc.recreateWasmDurableSandbox(ctx, "sb-failover-pull", "inc-1", spec, nil, 0)
	if err != nil {
		t.Fatalf("recreateWasmDurableSandbox: %v", err)
	}
	if !attempted {
		t.Fatal("new durable WASM recreate reported attempted=false")
	}
	if puller.pulled != 1 {
		t.Fatalf("pull count = %d, want 1", puller.pulled)
	}
	if len(rt.rehydrated) != 1 || rt.rehydrated[0] != "sb-failover-pull" {
		t.Fatalf("rehydrated = %v", rt.rehydrated)
	}
	localPath := wasmCheckpointDir(modulesDir, "sb-failover-pull")
	if !wasmengine.DirExists(localPath) {
		t.Fatalf("checkpoint missing at %s", localPath)
	}
	got, err := st.Get(ctx, "sb-failover-pull")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.CloneGeneration != "gen-pull-1" {
		t.Fatalf("clone_generation = %q", got.CloneGeneration)
	}
	if got.Status != models.SandboxStatusStarted {
		t.Fatalf("status = %q, want started", got.Status)
	}
	if !got.NetworkBlockAll {
		t.Fatal("NetworkBlockAll = false, want true")
	}
	if len(got.NetworkAllowOut) != 1 || got.NetworkAllowOut[0] != "10.0.0.0/24" {
		t.Fatalf("NetworkAllowOut = %v, want [10.0.0.0/24]", got.NetworkAllowOut)
	}
	if got.AllowPublicTraffic == nil || *got.AllowPublicTraffic {
		t.Fatalf("AllowPublicTraffic = %v, want false", got.AllowPublicTraffic)
	}
}

func TestRehydrateWasmDurableSandbox_CorruptLocalCheckpointPullsAOCR(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	remoteSnap := filepath.Join(t.TempDir(), "remote-mem.snap")
	seedWasmSnapshot(t, remoteSnap, "gen-pull-good")
	localPath := wasmCheckpointDir(modulesDir, "sb-corrupt")
	if err := os.MkdirAll(localPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localPath, "config.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	sb := &models.Sandbox{
		ID:              "sb-corrupt",
		Runtime:         models.RuntimeWasm,
		Durability:      models.DurabilityDurable,
		Status:          models.SandboxStatusPassivated,
		CheckpointPath:  localPath,
		CloneGeneration: "gen-local-bad",
		WasmRegistryRef: "test://sb-corrupt:latest",
		ModuleRef:       "file:///tmp/demo.wasm",
		// Every persisted row carries its lifetime; the pull is bound to it.
		AuditIncarnationID: "inc-sb-corrupt",
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("store.Create: %v", err)
	}

	puller := &fakeWasmCheckpointStore{pullSrc: remoteSnap}
	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)
	svc.AttachWasmCheckpointPusher(puller)

	if _, err := svc.rehydrateWasmIfNeeded(ctx, sb, nil); err != nil {
		t.Fatalf("rehydrateWasmIfNeeded: %v", err)
	}
	if puller.pulled != 1 {
		t.Fatalf("pull count = %d, want 1", puller.pulled)
	}
	if _, err := wasmengine.ReadSnapshotDir(localPath, wasmengine.EngineNameWazero()); err != nil {
		t.Fatalf("local checkpoint should be replaced with valid pull: %v", err)
	}
}

func TestRehydrateWasmIfNeededBranchCoverage(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	checkpointPath := filepath.Join(modulesDir, "sb-branch", "mem.snap")
	seedWasmSnapshot(t, checkpointPath, "gen-branch")

	now := time.Now().UTC()
	sb := &models.Sandbox{
		ID:              "sb-branch",
		Runtime:         models.RuntimeWasm,
		Durability:      models.DurabilityDurable,
		Status:          models.SandboxStatusPassivated,
		CloneGeneration: "gen-branch",
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	svc := &Service{cfg: config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, logger: slog.Default()}
	if got, err := svc.rehydrateWasmIfNeeded(ctx, nil, nil); got != nil || err != nil {
		t.Fatalf("rehydrate nil sandbox = (%v, %v)", got, err)
	}
	if got, err := svc.rehydrateWasmIfNeeded(ctx, &models.Sandbox{Runtime: models.RuntimeDocker}, nil); got == nil || err != nil {
		t.Fatalf("rehydrate non-wasm sandbox = (%v, %v)", got, err)
	}
	if got, err := svc.rehydrateWasmIfNeeded(ctx, &models.Sandbox{Runtime: models.RuntimeWasm, Status: models.SandboxStatusStarted}, nil); got == nil || err != nil {
		t.Fatalf("rehydrate started sandbox = (%v, %v)", got, err)
	}

	disabled := &Service{cfg: config.Config{EnableWasm: false, WasmModulesDir: modulesDir}, logger: slog.Default()}
	if _, err := disabled.rehydrateWasmIfNeeded(ctx, sb, nil); err == nil {
		t.Fatal("rehydrate should fail when wasm is disabled")
	}

	hostMissing := &Service{
		cfg:    config.Config{EnableWasm: true, WasmModulesDir: modulesDir},
		logger: slog.Default(),
		wasm:   &recordingRuntime{},
	}
	if _, err := hostMissing.rehydrateWasmIfNeeded(ctx, sb, nil); err == nil {
		t.Fatal("rehydrate should fail when checkpoint host is unavailable")
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("store.Create: %v", err)
	}
	corrupt := &fakeWasmRecreateRuntime{rehydrateErr: models.ErrSnapshotCorrupt}
	svc = New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, corrupt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(corrupt)
	if _, err := svc.rehydrateWasmIfNeeded(ctx, sb, nil); err == nil {
		t.Fatal("rehydrate should surface corrupt snapshot error")
	}
	got, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if got.Status != models.SandboxStatusStopped {
		t.Fatalf("status = %q, want stopped after corrupt rehydrate", got.Status)
	}
}

func TestRecreateSandboxWasmDurableFailoverE2E(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	remoteSnap := filepath.Join(t.TempDir(), "remote-mem.snap")
	seedWasmSnapshot(t, remoteSnap, "gen-e2e-1")

	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	puller := &fakeWasmCheckpointStore{pullSrc: remoteSnap}
	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir, EnableCluster: true}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.AttachCluster(newRecreateOwnerCluster("self"))
	svc.SetWasmRuntime(rt)
	svc.AttachWasmCheckpointPusher(puller)

	spec := models.CreateSandboxRequest{
		Runtime:              models.RuntimeWasm,
		Durability:           models.DurabilityDurable,
		ModuleRef:            "oci://registry.example/demo:1",
		CreateRequestDigests: []string{"hmac:0:failover"},
	}
	if err := svc.RecreateSandbox(ctx, "sb-failover-e2e", spec, cluster.PlacementSecrets{IncarnationID: "inc-sb-failover-e2e"}, nil); err != nil {
		t.Fatalf("RecreateSandbox: %v", err)
	}
	// The recreated row keeps the keyed create's digest from the spec, so a
	// reused key is still refused after failover.
	if digest, err := st.GetCreateRequestDigest(ctx, "sb-failover-e2e"); err != nil || digest != "hmac:0:failover" {
		t.Fatalf("recreated create digest = %q, %v", digest, err)
	}
	if puller.pulled != 1 {
		t.Fatalf("pull count = %d, want 1", puller.pulled)
	}
	if len(rt.rehydrated) != 1 {
		t.Fatalf("rehydrated = %v", rt.rehydrated)
	}
}

func TestRecreateSandboxWasmDurableFailoverReplaysPorts(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	checkpointPath := filepath.Join(modulesDir, "sb-wasm-ports", "mem.snap")
	seedWasmSnapshot(t, checkpointPath, "gen-ports-1")

	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:              "sb-wasm-ports",
		Runtime:         models.RuntimeWasm,
		Durability:      models.DurabilityDurable,
		ModuleRef:       "file:///tmp/demo.wasm",
		Status:          models.SandboxStatusPassivated,
		CheckpointPath:  checkpointPath,
		CloneGeneration: "gen-ports-1",
		ContainerID:     "wasm:sb-wasm-ports",
		ContainerIP:     "127.0.0.1",
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{
		EnableWasm:     true,
		WasmModulesDir: modulesDir,
		EnableCluster:  true,
		EnableCaddy:    true,
		Domain:         "wasm.test",
	}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	svc.caddy = caddy.New(config.Config{
		CaddyAdminURL:     server.URL,
		EnableCaddy:       true,
		Domain:            "wasm.test",
		HTTPClientTimeout: time.Second,
	})

	ports := map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	}
	spec := models.CreateSandboxRequest{
		Runtime:    models.RuntimeWasm,
		Durability: models.DurabilityDurable,
		ModuleRef:  "file:///tmp/demo.wasm",
	}
	if err := svc.RecreateSandbox(ctx, "sb-wasm-ports", spec, cluster.PlacementSecrets{IncarnationID: "inc-sb-wasm-ports"}, ports); err != nil {
		t.Fatalf("RecreateSandbox: %v", err)
	}
	if len(rt.rehydrated) != 1 || rt.rehydrated[0] != "sb-wasm-ports" {
		t.Fatalf("rehydrated = %v", rt.rehydrated)
	}
}

func TestRecreateWasmDurableSandboxEdgeBranches(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()

	t.Run("store get error", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if err := st.Close(); err != nil {
			t.Fatalf("store.Close: %v", err)
		}
		svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, &fakeWasmRecreateRuntime{}, nil, nil, nil, nil, nil)
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-closed", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, ModuleRef: "file:///tmp/demo.wasm"}, nil, 0); err == nil {
			t.Fatal("expected store get error")
		}
	})

	t.Run("missing module ref", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, &fakeWasmRecreateRuntime{}, nil, nil, nil, nil, nil)
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-missing-ref", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm}, nil, 0); err == nil {
			t.Fatal("expected missing module_ref error")
		}
	})

	t.Run("checkpoint pull failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		puller := &fakeWasmCheckpointStore{pullErr: errors.New("pull failed")}
		rt := &fakeWasmRecreateRuntime{}
		svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
		svc.AttachWasmCheckpointPusher(puller)
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-pull-fail", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm"}, nil, 0); err == nil {
			t.Fatal("expected checkpoint pull failure")
		}
	})

	t.Run("store upsert failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		remoteSnap := filepath.Join(t.TempDir(), "remote-mem.snap")
		seedWasmSnapshot(t, remoteSnap, "gen-upsert")
		puller := &fakeWasmCheckpointStore{
			pullSrc: remoteSnap,
			afterPull: func() {
				_ = st.Close()
			},
		}
		rt := &fakeWasmRecreateRuntime{}
		svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
		svc.AttachWasmCheckpointPusher(puller)
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-upsert-fail", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm"}, nil, 0); err == nil {
			t.Fatal("expected store upsert failure")
		}
	})

	t.Run("rehydrate failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		remoteSnap := filepath.Join(t.TempDir(), "remote-mem.snap")
		seedWasmSnapshot(t, remoteSnap, "gen-rehydrate")
		puller := &fakeWasmCheckpointStore{pullSrc: remoteSnap}
		rt := &fakeWasmRecreateRuntime{rehydrateErr: errors.New("rehydrate failed")}
		svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
		svc.SetWasmRuntime(rt)
		svc.AttachWasmCheckpointPusher(puller)
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-rehydrate-fail", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm"}, nil, 0); err == nil {
			t.Fatal("expected rehydrate failure")
		}
	})

	t.Run("existing rehydrate failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		checkpointPath := filepath.Join(modulesDir, "sb-existing-rehydrate-fail", "mem.snap")
		seedWasmSnapshot(t, checkpointPath, "gen-existing-rehydrate")
		now := time.Now().UTC()
		if err := st.Create(ctx, &models.Sandbox{
			ID: "sb-existing-rehydrate-fail", Runtime: models.RuntimeWasm,
			Durability: models.DurabilityDurable, Status: models.SandboxStatusPassivated,
			ModuleRef: "file:///tmp/demo.wasm", CheckpointPath: checkpointPath,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("create: %v", err)
		}
		rt := &fakeWasmRecreateRuntime{rehydrateErr: errors.New("rehydrate failed")}
		svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
		svc.SetWasmRuntime(rt)
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-existing-rehydrate-fail", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm"}, nil, 0); err == nil {
			t.Fatal("expected existing rehydrate failure")
		}
	})

	t.Run("existing replay failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		checkpointPath := filepath.Join(modulesDir, "sb-existing-replay-fail", "mem.snap")
		seedWasmSnapshot(t, checkpointPath, "gen-existing-replay")
		now := time.Now().UTC()
		if err := st.Create(ctx, &models.Sandbox{
			ID: "sb-existing-replay-fail", Runtime: models.RuntimeWasm,
			Durability: models.DurabilityDurable, Status: models.SandboxStatusStarted,
			ModuleRef: "file:///tmp/demo.wasm", CheckpointPath: checkpointPath,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("create: %v", err)
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "caddy unavailable", http.StatusServiceUnavailable)
		}))
		t.Cleanup(server.Close)
		rt := &fakeWasmRecreateRuntime{}
		svc := New(config.Config{EnableWasm: true, EnableCaddy: true, Domain: "wasm.test", WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
		svc.SetWasmRuntime(rt)
		svc.caddy = caddy.New(config.Config{CaddyAdminURL: server.URL, EnableCaddy: true, Domain: "wasm.test", HTTPClientTimeout: time.Second})
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-existing-replay-fail", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm"}, map[int]cluster.ExposedPortRoute{
			8080: {Protocol: models.ExposedPortProtocolHTTP},
		}, 0); err == nil {
			t.Fatal("expected existing port replay failure")
		}
	})

	t.Run("new replay failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatalf("store open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		remoteSnap := filepath.Join(t.TempDir(), "remote-mem.snap")
		seedWasmSnapshot(t, remoteSnap, "gen-new-replay")
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "caddy unavailable", http.StatusServiceUnavailable)
		}))
		t.Cleanup(server.Close)
		rt := &fakeWasmRecreateRuntime{}
		svc := New(config.Config{EnableWasm: true, EnableCaddy: true, Domain: "wasm.test", WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
		svc.SetWasmRuntime(rt)
		svc.AttachWasmCheckpointPusher(&fakeWasmCheckpointStore{pullSrc: remoteSnap})
		svc.caddy = caddy.New(config.Config{CaddyAdminURL: server.URL, EnableCaddy: true, Domain: "wasm.test", HTTPClientTimeout: time.Second})
		if _, err := svc.recreateWasmDurableSandbox(ctx, "sb-new-replay-fail", "inc-1", models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm"}, map[int]cluster.ExposedPortRoute{
			8080: {Protocol: models.ExposedPortProtocolHTTP},
		}, 0); err == nil {
			t.Fatal("expected new port replay failure")
		}
	})
}

// A WASM sandbox brought back from its checkpoint clears the spent
// checkpoint path in its row, together with its run state.
func TestWasmRehydrateClearsTheCheckpointPath(t *testing.T) {
	ctx := context.Background()
	modulesDir := t.TempDir()
	checkpointPath := filepath.Join(modulesDir, "sb-ckpt", "mem.snap")
	seedWasmSnapshot(t, checkpointPath, "gen-ckpt")
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID: "sb-ckpt", Runtime: models.RuntimeWasm, Durability: models.DurabilityDurable, ModuleRef: "file:///tmp/demo.wasm",
		Status: models.SandboxStatusPassivated, CheckpointPath: checkpointPath, CloneGeneration: "gen-ckpt",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	rt := &fakeWasmRecreateRuntime{}
	svc := New(config.Config{EnableWasm: true, WasmModulesDir: modulesDir}, slog.Default(), st, rt, nil, nil, nil, nil, nil)
	svc.SetWasmRuntime(rt)
	sb, err := st.Get(ctx, "sb-ckpt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.rehydrateWasmIfNeeded(ctx, sb, nil); err != nil {
		t.Fatalf("rehydrate: %v", err)
	}
	got, err := st.Get(ctx, "sb-ckpt")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != models.SandboxStatusStarted || got.CheckpointPath != "" {
		t.Fatalf("after rehydrate: status %s, checkpoint path %q; want started and no path", got.Status, got.CheckpointPath)
	}
}

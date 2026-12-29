package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/tap"
	vmmpool "github.com/aerol-ai/microvm/internal/pool/vmm"
	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	fcruntime "github.com/aerol-ai/microvm/internal/runtime/firecracker"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/docker"
	fcapi "github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/oci"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

type specStubCluster struct {
	*cluster.Noop
	specs map[string]*models.CreateSandboxRequest
}

func (s *specStubCluster) SpecOf(id string) *models.CreateSandboxRequest {
	return s.specs[id]
}

func TestDaemonReconcilerGuards_NoPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	logger := testLogger()

	// All of these should short-circuit cleanly under disabled/guard configs.
	startAutoImportReconciler(ctx, logger, config.Config{AutoImportEnabled: false}, nil, nil)
	startSnapshotPushReconciler(ctx, logger, config.Config{SnapshotPushEnabled: false}, nil, nil, nil, nil)
	startTemplateRotationReconciler(ctx, logger, config.Config{EnableFirecracker: false}, nil, nil)
	startTemplateRotationReconciler(ctx, logger, config.Config{EnableFirecracker: true, FirecrackerTemplateRotationInterval: time.Second, FirecrackerTemplateMaxAge: 0}, nil, nil)
	attachTemplateArtifactPuller(logger, config.Config{EnableFirecracker: false}, nil, nil)
	attachTemplateArtifactPuller(logger, config.Config{EnableFirecracker: true, FirecrackerTemplatesDir: ""}, nil, nil)
	startTemplateArtifactPushReconciler(ctx, logger, config.Config{EnableFirecracker: false, SnapshotPushEnabled: true}, nil, nil, nil)
	startTemplateArtifactPushReconciler(ctx, logger, config.Config{EnableFirecracker: true, SnapshotPushEnabled: false}, nil, nil, nil)
}

func TestConfigureAOCRPullAuthGuard_NoPanic(t *testing.T) {
	logger := testLogger()

	// Empty config: must short-circuit before touching the client.
	configureAOCRPullAuth(logger, config.Config{}, models.ContainerEngineDocker, &docker.Client{})

	// Fully configured: writes node-local pull auth onto the client. The
	// behavior of the resolver itself is covered in pkg/docker; here we only
	// assert the daemon wiring path runs cleanly.
	patPath := filepath.Join(t.TempDir(), "cluster-pat")
	if err := os.WriteFile(patPath, []byte("tok"), 0o600); err != nil {
		t.Fatalf("write pat: %v", err)
	}
	configureAOCRPullAuth(logger, config.Config{
		AutoImportClusterID:       "prod-aerolvm-us-east-1",
		AutoImportClusterPATPath:  patPath,
		MirrorPushHost:            "aocr.aerol.ai",
		ImageDistributionAOCRHost: "aocr.aerol.ai",
	}, models.ContainerEngineDocker, &docker.Client{})
}

// recordingAOCRConfigurer captures what configureAOCRPullAuth hands an engine,
// so the test can pin the shared host/cluster/PAT inputs without reaching into
// either engine's unexported state.
type recordingAOCRConfigurer struct {
	calls     int
	hosts     []string
	clusterID string
	patPath   string
}

func (r *recordingAOCRConfigurer) ConfigureAOCRPullAuth(hosts []string, clusterID, patPath string) {
	r.calls++
	r.hosts = append([]string(nil), hosts...)
	r.clusterID = clusterID
	r.patPath = patPath
}

func TestConfigureAOCRPullAuth_EngineInputs(t *testing.T) {
	cases := []struct {
		name      string
		cfg       config.Config
		wantCalls int
		wantHosts []string
	}{
		{"empty config is a no-op", config.Config{}, 0, nil},
		{"cluster id without PAT path is a no-op", config.Config{AutoImportClusterID: "c1"}, 0, nil},
		{"PAT path without cluster id is a no-op", config.Config{AutoImportClusterPATPath: "/etc/pat"}, 0, nil},
		{
			"push host and distribution host both passed, trimmed ids",
			config.Config{
				AutoImportClusterID:       "  prod-aerolvm-us-east-1 ",
				AutoImportClusterPATPath:  " /etc/sandboxd/cluster-pat ",
				MirrorPushHost:            "push.aocr.aerol.ai",
				ImageDistributionAOCRHost: "aocr.aerol.ai",
			},
			1, []string{"push.aocr.aerol.ai", "aocr.aerol.ai"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingAOCRConfigurer{}
			configureAOCRPullAuth(testLogger(), tc.cfg, models.ContainerEngineContainerd, r)
			if r.calls != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", r.calls, tc.wantCalls)
			}
			if tc.wantCalls == 0 {
				return
			}
			if strings.Join(r.hosts, ",") != strings.Join(tc.wantHosts, ",") {
				t.Fatalf("hosts = %v, want %v", r.hosts, tc.wantHosts)
			}
			if r.clusterID != "prod-aerolvm-us-east-1" || r.patPath != "/etc/sandboxd/cluster-pat" {
				t.Fatalf("clusterID=%q patPath=%q, want trimmed values", r.clusterID, r.patPath)
			}
		})
	}
}

func TestWireDockerNetnsPool_Enabled(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///tmp/daemon-netns-test.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := newTestDockerClient(t)
	cfg := config.Config{
		DockerNetnsPoolEnabled:        true,
		DockerNetnsPoolDepth:          1,
		DockerNetnsPoolPauseImage:     "alpine:3.20",
		DockerNetnsPoolRefillInterval: 10 * time.Millisecond,
	}
	pool := wireDockerNetnsPool(ctx, cfg, testLogger(), c)
	if pool == nil {
		t.Fatal("expected netns pool")
	}
	cancel()
	pool.Stop(context.Background())
}

func TestWireDockerWarmPool_Enabled(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///tmp/daemon-warm-test.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := newTestDockerClient(t)
	admitter := capacity.NewWithRSSSource(capacity.HostInfo{}, capacity.Limits{}, capacity.NewProcMeminfoProbe(), nil)
	cfg := config.Config{
		DockerPoolEnabled:        true,
		DockerReadySocketEnabled: true,
		DockerPoolDepth:          1,
		DockerPoolMaxImages:      1,
		DockerPoolIdleTTL:        1 * time.Second,
		DockerPoolRefillInterval: 10 * time.Millisecond,
		DockerRuntimeWaitTimeout: 1 * time.Second,
		Runtime:                  models.RuntimeDocker,
	}
	pool := wireDockerWarmPool(ctx, cfg, testLogger(), c, admitter)
	if pool == nil {
		t.Fatal("expected docker warm pool")
	}
	time.Sleep(30 * time.Millisecond)
	cancel()
	drainDockerWarmPool(pool, testLogger())
}

func TestReadBypassMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass_marker")
	if readBypassMarker(path) {
		t.Fatal("readBypassMarker(missing) = true, want false")
	}
	if err := os.WriteFile(path, []byte(" true\n"), 0o644); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	if !readBypassMarker(path) {
		t.Fatal("readBypassMarker(true) = false, want true")
	}
}

func TestEffectiveWasmCompileCacheDir(t *testing.T) {
	cfg := config.Config{WasmModulesDir: "/tmp/modules", WasmCacheDir: "/tmp/cache"}
	if got := effectiveWasmCompileCacheDir(cfg); got != filepath.Join("/tmp/cache", "wazero-compile") {
		t.Fatalf("expected default cache dir, got %q", got)
	}
	t.Setenv("SB_WASM_COMPILE_CACHE_DIR", "/custom/cache")
	cfg.WasmCompileCacheDir = "/custom/cache"
	if got := effectiveWasmCompileCacheDir(cfg); got != "/custom/cache" {
		t.Fatalf("expected explicit cache dir, got %q", got)
	}
}

func TestWriteBypassMarker_Success(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass_marker")
	if err := writeBypassMarker(path, true); err != nil {
		t.Fatalf("writeBypassMarker: %v", err)
	}
	if !readBypassMarker(path) {
		t.Fatal("expected marker to be true")
	}
	if err := writeBypassMarker(path, false); err != nil {
		t.Fatalf("writeBypassMarker false: %v", err)
	}
	if readBypassMarker(path) {
		t.Fatal("expected marker to be false")
	}
}

func TestOCIHappyConfigHelpers(t *testing.T) {
	cfg, work := ociHappyConfig(t)
	if _, err := os.Stat(cfg.SkopeoBin); err != nil {
		t.Fatalf("skopeo bin missing: %v", err)
	}
	if _, err := os.Stat(cfg.UmociBin); err != nil {
		t.Fatalf("umoci bin missing: %v", err)
	}
	if _, err := os.Stat(cfg.Mkfs4Bin); err != nil {
		t.Fatalf("mkfs.ext4 bin missing: %v", err)
	}
	if _, err := os.Stat(work); err != nil {
		t.Fatalf("work dir missing: %v", err)
	}
}

func TestSeedStandardModules(t *testing.T) {
	modulesDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modulesDir, "python.wasm"), []byte{0x00, 0x61, 0x73, 0x6d, 0, 0, 0, 0}, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}
	resolver := wasmmod.NewModuleResolver(modulesDir, "")
	resolver.Reserved["python"] = "python.wasm"
	pool := wasmpool.New(t.TempDir(), testLogger())
	seedStandardModules(context.Background(), resolver, pool, resolver.Reserved, testLogger())
}

func TestTemplateResolverAdapter_Resolve(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	logger := testLogger()
	svc := service.New(config.Config{}, logger, st, nil, nil, nil, nil, nil, nil)
	a := &templateResolverAdapter{svc: svc}
	now := time.Now().UTC()

	mustCreateTemplate := func(tpl *models.Template) {
		t.Helper()
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate(%s): %v", tpl.ID, err)
		}
	}

	mustCreateTemplate(&models.Template{ID: "tpl-ready", Image: "alpine", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now})
	mustCreateTemplate(&models.Template{ID: "tpl-pending", Image: "alpine", Status: models.TemplateStatusPending, RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now})
	mustCreateTemplate(&models.Template{ID: "tpl-no-rootfs", Image: "alpine", Status: models.TemplateStatusReady, RootfsPath: "", CreatedAt: now, UpdatedAt: now, HasSnapshot: true})
	mustCreateTemplate(&models.Template{ID: "tpl-snap", Image: "alpine", Status: models.TemplateStatusReady, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, SnapshotChecksum: "c", SnapshotNestedVirt: "off"})
	if res, err := a.Resolve(ctx, "tpl-snap"); err != nil || res.SnapshotNestedVirt != fcapi.NestedVirtOff || res.SnapshotOverlayPath != "" {
		t.Fatalf("Resolve tpl-snap = %+v, %v; the driver needs the snapshot's nested virt record, and no overlay image for a two-part checksum", res, err)
	}
	// A writable-root snapshot: the driver gets its overlay image, named
	// after the memory file.
	mustCreateTemplate(&models.Template{ID: "tpl-rw", Image: "alpine", Status: models.TemplateStatusReady, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, HasOverlay: true, SnapshotMemoryPath: "/t/rw/snapshot.k1.memory",
		SnapshotChecksum: "sha256:a|sha256:b|sha256-blocks:c", SnapshotNestedVirt: "off"})
	if res, err := a.Resolve(ctx, "tpl-rw"); err != nil || res.SnapshotOverlayPath != "/t/rw/snapshot.k1.overlay" {
		t.Fatalf("Resolve tpl-rw = %+v, %v; want the overlay image /t/rw/snapshot.k1.overlay", res, err)
	}
	// The snapshot's format, and the size this node saves templates with:
	// a create the binary cannot load boots with it.
	mustCreateTemplate(&models.Template{ID: "tpl-fmt", Image: "alpine", Status: models.TemplateStatusReady, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, SnapshotChecksum: "c-fmt", SnapshotFormat: "v8.0.0"})
	sized := &templateResolverAdapter{svc: svc, vcpu: 2, memoryMB: 384}
	if res, err := sized.Resolve(ctx, "tpl-fmt"); err != nil || res.SnapshotFormat != "v8.0.0" || res.VCPU != 2 || res.MemoryMB != 384 {
		t.Fatalf("Resolve tpl-fmt = %+v, %v; want format v8.0.0 and the template size 2/384", res, err)
	}

	res, err := a.Resolve(ctx, "tpl-ready")
	if err != nil {
		t.Fatalf("Resolve tpl-ready: %v", err)
	}
	if res == nil || res.RootfsPath != "/tmp/rootfs.ext4" || res.HasSnapshot {
		t.Fatalf("unexpected resolve result: %+v", res)
	}

	// A fresh boot of an old stop (D12) reads when the template last
	// became ready, and whether it is unhealthy: zero and false here.
	if !res.ReadyAt.IsZero() || res.Unhealthy {
		t.Fatalf("Resolve tpl-ready = ReadyAt %v, Unhealthy %v; want zero, false", res.ReadyAt, res.Unhealthy)
	}
	readyAt := now.Add(-time.Hour).Truncate(time.Second)
	mustCreateTemplate(&models.Template{ID: "tpl-sick", Image: "alpine", Status: models.TemplateStatusUnhealthy, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now, ReadyAt: &readyAt})
	if res, err := a.Resolve(ctx, "tpl-sick"); err != nil || !res.ReadyAt.Equal(readyAt) || !res.Unhealthy {
		t.Fatalf("Resolve tpl-sick = %+v, %v; want ReadyAt %v and Unhealthy", res, err, readyAt)
	}
	// A rebuild's snapshotting step (#2537): it was ready once, so the
	// create cold-boots from its rootfs (no snapshot), and a kept boot
	// reads it as unhealthy. A first build's snapshotting stays refused.
	mustCreateTemplate(&models.Template{ID: "tpl-rebuilding", Image: "alpine", Status: models.TemplateStatusSnapshotting, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now, ReadyAt: &readyAt})
	if res, err := a.Resolve(ctx, "tpl-rebuilding"); err != nil || res.HasSnapshot || !res.Unhealthy || res.RootfsPath != "/tmp/rootfs.ext4" {
		t.Fatalf("Resolve tpl-rebuilding = %+v, %v; want its rootfs, no snapshot, Unhealthy", res, err)
	}
	mustCreateTemplate(&models.Template{ID: "tpl-first-snapshotting", Image: "alpine", Status: models.TemplateStatusSnapshotting, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now})
	if res, err := a.Resolve(ctx, "tpl-first-snapshotting"); err == nil {
		t.Fatalf("Resolve tpl-first-snapshotting = %+v; want refused, the first build still runs", res)
	}
	// And when its snapshot was last saved, which a save again moves and
	// ReadyAt does not (service.TemplateSnapshotSavedAt).
	savedAt := now.Add(-time.Minute).Truncate(time.Second)
	mustCreateTemplate(&models.Template{ID: "tpl-saved", Image: "alpine", Status: models.TemplateStatusReady, RootfsPath: "/tmp/rootfs.ext4",
		CreatedAt: now, UpdatedAt: now, ReadyAt: &readyAt, HasSnapshot: true, SnapshotChecksum: "c", SnapshotSavedAt: &savedAt})
	if res, err := a.Resolve(ctx, "tpl-saved"); err != nil || !res.ReadyAt.Equal(readyAt) || !res.SnapshotSavedAt.Equal(savedAt) {
		t.Fatalf("Resolve tpl-saved = %+v, %v; want ReadyAt %v and SnapshotSavedAt %v", res, err, readyAt, savedAt)
	}

	if _, err := a.Resolve(ctx, "tpl-pending"); err == nil {
		t.Fatalf("expected error for pending template")
	}
	if _, err := a.Resolve(ctx, "tpl-no-rootfs"); err == nil {
		t.Fatalf("expected error for ready template without rootfs")
	}
	if _, err := a.Resolve(ctx, "does-not-exist"); err == nil {
		t.Fatalf("expected not-found error")
	}

	// ResolveRecord reads the same row as Resolve, and refuses the same
	// rows; it only skips the fetch (resolve_ensure_local_error).
	for _, id := range []string{"tpl-ready", "tpl-snap", "tpl-rw", "tpl-sick", "tpl-rebuilding", "tpl-saved"} {
		want, _ := sized.Resolve(ctx, id)
		got, err := sized.ResolveRecord(ctx, id)
		if err != nil || *got != *want {
			t.Fatalf("ResolveRecord(%s) = %+v, %v; want %+v", id, got, err, want)
		}
	}
	for _, id := range []string{"tpl-pending", "tpl-no-rootfs", "tpl-first-snapshotting"} {
		if res, err := a.ResolveRecord(ctx, id); err == nil {
			t.Fatalf("ResolveRecord(%s) = %+v; want the error Resolve gives", id, res)
		}
	}
	// No row at all (a move's target without the template): no row and no
	// error, which the driver reads as gone (its "unknown"), not the store's
	// not-found, which it would count as a failed read on every start.
	if res, err := a.ResolveRecord(ctx, "does-not-exist"); res != nil || err != nil {
		t.Fatalf("ResolveRecord(does-not-exist) = %+v, %v; want nil, nil", res, err)
	}
}

func TestFirecrackerRootfsAdapter_BuildSuccess(t *testing.T) {
	cfg, work := ociHappyConfig(t)
	builder, err := oci.New(cfg)
	if err != nil {
		t.Fatalf("oci.New: %v", err)
	}
	a := &firecrackerRootfsAdapter{inner: builder}
	out := filepath.Join(work, "rootfs.ext4")
	res, err := a.Build(context.Background(), fcruntime.RootfsBuildRequest{
		ImageRef: "docker://alpine:3.20",
		OutPath:  out,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if res == nil || res.RootfsPath != out {
		t.Fatalf("unexpected result: %+v", res)
	}
}

// TestOCIInjectFilesKeepsEveryField: both rootfs adapters hand the builder
// the driver's files through one conversion. A template's disk carries the
// host's resolvers at /etc/resolv.conf, replacing an image's symlink, so a
// template whose root stays read-only still resolves names (#1792); the
// flag that allows the replace must survive the conversion.
func TestOCIInjectFilesKeepsEveryField(t *testing.T) {
	if got := ociInjectFiles(nil); got != nil {
		t.Fatalf("ociInjectFiles(nil) = %+v, want nil", got)
	}
	in := []fcruntime.InjectFile{
		{HostPath: "/opt/toolboxd", GuestPath: "/usr/local/bin/toolboxd", Mode: 0o755},
		{Content: []byte("nameserver 10.0.0.2\n"), GuestPath: "/etc/resolv.conf", Mode: 0o644, ReplaceExisting: true},
	}
	got := ociInjectFiles(in)
	want := []oci.InjectFile{
		{HostPath: "/opt/toolboxd", GuestPath: "/usr/local/bin/toolboxd", Mode: 0o755},
		{Content: []byte("nameserver 10.0.0.2\n"), GuestPath: "/etc/resolv.conf", Mode: 0o644, ReplaceExisting: true},
	}
	if len(got) != len(want) {
		t.Fatalf("ociInjectFiles = %+v", got)
	}
	for i := range want {
		if got[i].HostPath != want[i].HostPath || string(got[i].Content) != string(want[i].Content) ||
			got[i].GuestPath != want[i].GuestPath || got[i].Mode != want[i].Mode || got[i].ReplaceExisting != want[i].ReplaceExisting {
			t.Fatalf("file %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// The template builder's own list, as it reaches the OCI builder.
	var resolv *oci.InjectFile
	for _, f := range ociInjectFiles(fcruntime.ColdBootInjectFiles("/opt/toolboxd", "", nil)) {
		if f.GuestPath == "/etc/resolv.conf" {
			resolv = &f
		}
	}
	if resolv == nil || !resolv.ReplaceExisting || !strings.Contains(string(resolv.Content), "nameserver ") {
		t.Fatalf("template disk resolv.conf = %+v, want the host's resolvers replacing any symlink", resolv)
	}
}

func TestFirecrackerRootfsAdapter_BuildWithInjectFiles(t *testing.T) {

	in := &tap.Slot{TapName: "fctap1", CIDR: "172.16.0.0/30", HostIP: "172.16.0.1", GuestIP: "172.16.0.2", VsockCID: 33, GuestMAC: "02:00:00:00:00:03"}
	got := adaptTapSlot(in)
	if got == nil || got.TapName != in.TapName || got.CIDR != in.CIDR || got.HostIP != in.HostIP || got.GuestIP != in.GuestIP || got.VsockCID != in.VsockCID || got.GuestMAC != in.GuestMAC {
		t.Fatalf("adaptTapSlot mismatch: got=%+v in=%+v", got, in)
	}
}

func TestFirecrackerPoolAdapter_RoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	pool := tap.New(st)
	if err := pool.Seed(ctx, tap.SeedConfig{BaseCIDR: "172.20.0.0/29", PoolSize: 2}, time.Now()); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	adapter := &firecrackerPoolAdapter{inner: pool}

	now := time.Now()
	slot, err := adapter.Allocate(ctx, "vmms-warm", now)
	if err != nil {
		t.Fatalf("Allocate warm slot: %v", err)
	}
	transferred, err := adapter.Transfer(ctx, "vmms-warm", "sb-1", now.Add(time.Second))
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	if transferred == nil || transferred.TapName != slot.TapName {
		t.Fatalf("Transfer slot mismatch: got=%+v want tap %q", transferred, slot.TapName)
	}

	got, err := adapter.Get(ctx, "sb-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got == nil || got.TapName != transferred.TapName {
		t.Fatalf("Get slot mismatch: got=%+v want=%+v", got, transferred)
	}

	if err := adapter.Release(ctx, "sb-1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	got, err = adapter.Get(ctx, "sb-1")
	if err != nil {
		t.Fatalf("Get after release: %v", err)
	}
	if got != nil {
		t.Fatalf("Get after release = %+v, want nil", got)
	}

	if _, err := adapter.Transfer(ctx, "missing-warm", "sb-miss", now); err == nil {
		t.Fatal("Transfer from missing slot should fail")
	}
}

func TestFirecrackerCIDAllocatorAdapter_RoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	pool := tap.New(st)
	if err := pool.Seed(ctx, tap.SeedConfig{BaseCIDR: "172.21.0.0/30", PoolSize: 1}, time.Now()); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	a := &firecrackerCIDAllocatorAdapter{pool: pool}

	cid, err := a.AllocateForTemplate(ctx, "tpl-1")
	if err != nil {
		t.Fatalf("AllocateForTemplate: %v", err)
	}
	if cid == 0 {
		t.Fatalf("cid = 0, want non-zero")
	}
	if err := a.ReleaseForTemplate(ctx, "tpl-1"); err != nil {
		t.Fatalf("ReleaseForTemplate: %v", err)
	}
}

func TestAutoImportSpecResolver_GetSandboxSpec(t *testing.T) {
	ctx := context.Background()
	logger := testLogger()
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	stub := &specStubCluster{
		Noop: cluster.NewNoop("node-a", "http://node-a", ""),
		specs: map[string]*models.CreateSandboxRequest{
			"sb-1": {Image: "alpine:3.20"},
		},
	}
	svc.AttachCluster(stub)

	resolver := autoImportSpecResolver{svc: svc}
	spec, ok, err := resolver.GetSandboxSpec(ctx, "sb-1")
	if err != nil || !ok || spec == nil || spec.Image != "alpine:3.20" {
		t.Fatalf("GetSandboxSpec hit = (%+v, %v, %v), want image alpine:3.20 + true", spec, ok, err)
	}
	if miss, ok, err := resolver.GetSandboxSpec(ctx, "missing"); err != nil || ok || miss != nil {
		t.Fatalf("GetSandboxSpec miss = (%+v, %v, %v), want (nil,false,nil)", miss, ok, err)
	}

	// A worker whose read reached no server: an error, not "no spec", so
	// the reconciler keeps the row pending.
	failing := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	failing.AttachCluster(&lookupFailingCluster{specStubCluster: stub, err: errors.New("no leader")})
	if spec, ok, err := (autoImportSpecResolver{svc: failing}).GetSandboxSpec(ctx, "sb-1"); err == nil || ok || spec != nil {
		t.Fatalf("GetSandboxSpec on a failed read = (%+v, %v, %v), want the error", spec, ok, err)
	}
}

// lookupFailingCluster is a cluster.SpecLookupClient whose reads fail.
type lookupFailingCluster struct {
	*specStubCluster
	err error
}

func (l *lookupFailingCluster) LookupSpec(context.Context, string) (*models.CreateSandboxRequest, uint64, error) {
	return nil, 0, l.err
}

func TestVMMTemplateListerAdapter_ListWarmableTemplates(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	logger := testLogger()
	svc := service.New(config.Config{}, logger, st, nil, nil, nil, nil, nil, nil)
	a := &vmmTemplateListerAdapter{svc: svc, checkNestedVirt: true}

	now := time.Now().UTC()
	mustCreateTemplate := func(tpl *models.Template) {
		t.Helper()
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate(%s): %v", tpl.ID, err)
		}
	}

	mustCreateTemplate(&models.Template{
		ID: "tpl-warm", Image: "alpine", Status: models.TemplateStatusReady,
		RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now,
		HasSnapshot: true, HasOverlay: true, SnapshotMemoryPath: "/tmp/snap.mem", SnapshotStatePath: "/tmp/snap.state", SnapshotChecksum: "abc", SnapshotVsockCID: 200,
		SnapshotNestedVirt: "off",
	})
	// Saved before the record, and saved on: each would hand clones nested
	// virtualization, which this node (SB_FIRECRACKER_NESTED_VIRT unset)
	// hides, so neither is warmed.
	for _, saved := range []string{"", "on"} {
		mustCreateTemplate(&models.Template{
			ID: "tpl-nv-" + saved, Image: "alpine", Status: models.TemplateStatusReady,
			RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now,
			HasSnapshot: true, HasOverlay: true, SnapshotMemoryPath: "/tmp/m", SnapshotStatePath: "/tmp/s", SnapshotChecksum: "c-" + saved,
			SnapshotNestedVirt: saved,
		})
	}
	// Snapshotted before the overlay placeholder: its root drive is saved
	// read-write and would not load; never warmed.
	mustCreateTemplate(&models.Template{
		ID: "tpl-pre-overlay", Image: "alpine", Status: models.TemplateStatusReady,
		RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now,
		HasSnapshot: true, HasOverlay: false, SnapshotMemoryPath: "/tmp/m", SnapshotStatePath: "/tmp/s", SnapshotChecksum: "c-old",
		SnapshotNestedVirt: "off",
	})
	mustCreateTemplate(&models.Template{ID: "tpl-no-path", Image: "alpine", Status: models.TemplateStatusReady, CreatedAt: now, UpdatedAt: now, HasSnapshot: true})
	// Snapshot artifacts but no rootfs: LoadSnapshot could not open the
	// root drive, so the pool must not try.
	mustCreateTemplate(&models.Template{
		ID: "tpl-no-rootfs", Image: "alpine", Status: models.TemplateStatusReady, CreatedAt: now, UpdatedAt: now,
		HasSnapshot: true, SnapshotMemoryPath: "/tmp/r.mem", SnapshotStatePath: "/tmp/r.state", SnapshotVsockCID: 201,
	})
	mustCreateTemplate(&models.Template{ID: "tpl-no-snap", Image: "alpine", Status: models.TemplateStatusReadyNoSnapshot, CreatedAt: now, UpdatedAt: now, HasSnapshot: false})
	mustCreateTemplate(&models.Template{ID: "tpl-pending", Image: "alpine", Status: models.TemplateStatusPending, CreatedAt: now, UpdatedAt: now, HasSnapshot: true, SnapshotMemoryPath: "/tmp/x", SnapshotStatePath: "/tmp/y"})

	got, err := a.ListWarmableTemplates(ctx)
	if err != nil {
		t.Fatalf("ListWarmableTemplates: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("len(ListWarmableTemplates) = %d, want 1 (%+v)", len(got), got)
	}
	if got[0].TemplateID != "tpl-warm" || got[0].RootfsPath != "/tmp/rootfs.ext4" || got[0].SnapshotMemoryPath == "" || got[0].SnapshotStatePath == "" || got[0].VsockCID != 200 || !got[0].HasOverlay || got[0].SnapshotOverlayPath != "" {
		t.Fatalf("unexpected warmable template: %+v", got[0])
	}
	// A writable-root template's slots each get a copy of its image.
	mustCreateTemplate(&models.Template{
		ID: "tpl-warm-rw", Image: "alpine", Status: models.TemplateStatusReady,
		RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now,
		HasSnapshot: true, HasOverlay: true, SnapshotMemoryPath: "/t/rw/snapshot.memory", SnapshotStatePath: "/t/rw/snapshot.state",
		SnapshotChecksum: "sha256:a|sha256:b|sha256-blocks:c", SnapshotVsockCID: 202, SnapshotNestedVirt: "off",
	})
	if got, err = a.ListWarmableTemplates(ctx); err != nil || len(got) != 2 {
		t.Fatalf("ListWarmableTemplates = %d, %v; want 2", len(got), err)
	}
	for _, tpl := range got {
		if tpl.TemplateID == "tpl-warm-rw" && tpl.SnapshotOverlayPath != "/t/rw/snapshot.overlay" {
			t.Fatalf("writable-root template's warm input %+v lacks its overlay image", tpl)
		}
	}
	if err := st.DeleteTemplate(ctx, "tpl-warm-rw"); err != nil {
		t.Fatal(err)
	}

	// A node that allows nested virtualization warms the other two, and
	// not the one saved with it hidden.
	allows := &vmmTemplateListerAdapter{svc: svc, nestedVirt: true, checkNestedVirt: true}
	got, err = allows.ListWarmableTemplates(ctx)
	if err != nil {
		t.Fatalf("ListWarmableTemplates: %v", err)
	}
	ids := map[string]bool{}
	for _, tpl := range got {
		ids[tpl.TemplateID] = true
	}
	if len(got) != 2 || !ids["tpl-nv-"] || !ids["tpl-nv-on"] {
		t.Fatalf("a node that allows nested virt warms %v, want tpl-nv- and tpl-nv-on", ids)
	}

	// Where nothing is hidden (arm64), records are not checked.
	arm := &vmmTemplateListerAdapter{svc: svc}
	if got, err = arm.ListWarmableTemplates(ctx); err != nil || len(got) != 3 {
		t.Fatalf("arm64 lister warms %d templates (%v), want all 3 with snapshots", len(got), err)
	}

	// A snapshot this node's binary cannot load is not warmed; one it can,
	// or one with no recorded format, is. With no format to judge by (no
	// probe yet), nothing is held back.
	for id, format := range map[string]string{"tpl-fmt-old": "v8.0.0", "tpl-fmt-same": "v9.1.0", "tpl-fmt-minor": "v9.0.0"} {
		mustCreateTemplate(&models.Template{
			ID: id, Image: "alpine", Status: models.TemplateStatusReady,
			RootfsPath: "/tmp/rootfs.ext4", CreatedAt: now, UpdatedAt: now,
			HasSnapshot: true, HasOverlay: true, SnapshotMemoryPath: "/tmp/m", SnapshotStatePath: "/tmp/s", SnapshotChecksum: "c-" + id,
			SnapshotFormat: format,
		})
	}
	ids = map[string]bool{}
	formats := &vmmTemplateListerAdapter{svc: svc, binary: fixedBinaryFormat("v9.1.0")}
	if got, err = formats.ListWarmableTemplates(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tpl := range got {
		ids[tpl.TemplateID] = true
	}
	if ids["tpl-fmt-old"] || !ids["tpl-fmt-same"] || !ids["tpl-fmt-minor"] || !ids["tpl-warm"] {
		t.Fatalf("a v9.1.0 binary's lister warms %v; want all but tpl-fmt-old", ids)
	}
	unprobed := &vmmTemplateListerAdapter{svc: svc, binary: fixedBinaryFormat("")}
	if got, err = unprobed.ListWarmableTemplates(ctx); err != nil || len(got) != 6 {
		t.Fatalf("a lister with no probed format warms %d (%v), want all 6", len(got), err)
	}
}

// fixedBinaryFormat is the driver's latched snapshot format.
type fixedBinaryFormat string

func (f fixedBinaryFormat) BinarySnapshotFormat() string { return string(f) }

func TestFirecrackerWarmPoolDepthCapsByTapBudget(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured int
		tapSize    int
		want       int
		wantCapped bool
	}{
		{name: "under budget", configured: 4, tapSize: 64, want: 4},
		{name: "at budget", configured: 8, tapSize: 64, want: 8},
		{name: "over budget", configured: 16, tapSize: 64, want: 8, wantCapped: true},
		{name: "tiny tap pool disables warm depth", configured: 1, tapSize: 4, want: 0, wantCapped: true},
		{name: "negative configured clamps to zero", configured: -1, tapSize: 64, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, capped := firecrackerWarmPoolDepth(tc.configured, tc.tapSize)
			if got != tc.want || capped != tc.wantCapped {
				t.Fatalf("firecrackerWarmPoolDepth(%d,%d) = (%d,%v), want (%d,%v)",
					tc.configured, tc.tapSize, got, capped, tc.want, tc.wantCapped)
			}
		})
	}
}

func TestTemplateBuilderAdapter_BuildSuccess(t *testing.T) {
	cfg, work := ociHappyConfig(t)
	builder, err := oci.New(cfg)
	if err != nil {
		t.Fatalf("oci.New: %v", err)
	}
	a := &templateBuilderAdapter{inner: builder}
	out := filepath.Join(work, "tpl-rootfs.ext4")
	res, err := a.Build(context.Background(), service.TemplateBuildRequest{
		ImageRef: "docker://alpine:3.20",
		OutPath:  out,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if res == nil || res.RootfsPath != out {
		t.Fatalf("unexpected result: %+v", res)
	}
	// No agent, no injected files: the disk has no /etc/resolv.conf from
	// the build, and the result must not say it has (#1792).
	if res.ResolvConf {
		t.Fatal("a disk built with no injected files reports /etc/resolv.conf")
	}
}

// TestTemplateBuilderAdapter_ReportsResolvConf: a template disk built with
// the agent gets /etc/resolv.conf, and the result says so, which is what the
// service records next to the disk. Without it every new template would be
// warned about as one an operator must create again.
func TestTemplateBuilderAdapter_ReportsResolvConf(t *testing.T) {
	toolbox := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(toolbox, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, work := ociHappyConfig(t)
	builder, err := oci.New(cfg)
	if err != nil {
		t.Fatalf("oci.New: %v", err)
	}
	a := &templateBuilderAdapter{inner: builder, toolboxBinaryPath: toolbox}
	res, err := a.Build(context.Background(), service.TemplateBuildRequest{
		ImageRef: "docker://alpine:3.20",
		OutPath:  filepath.Join(work, "tpl-resolv.ext4"),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !res.ResolvConf {
		t.Fatal("a template disk built with the agent's files does not report its /etc/resolv.conf")
	}
}

// TestTemplateSweepsAtBootFlagTemplatesNeedingRecreate: the start's template
// sweeps count the templates an operator must create again (#1792), so the
// gauge is right from the start, not only after the first list.
func TestTemplateSweepsAtBootFlagTemplatesNeedingRecreate(t *testing.T) {
	const gauge = "aerolvm_firecracker_templates_needing_recreate"
	ctx := context.Background()
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	now := time.Now().UTC()
	// A disk with no record next to it: built by an older release.
	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "tpl-old", Image: "docker://alpine:3.19", Status: models.TemplateStatusReadyNoSnapshot,
		RootfsPath: filepath.Join(t.TempDir(), "rootfs.ext4"), CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	templateSweepsAtBoot(svc, ctx)
	if got := expvar.Get(gauge).String(); got != "1" {
		t.Fatalf("%s = %s after the start's sweeps, want 1", gauge, got)
	}
}

func TestVMMTemplateListerAdapter_TypeUses(t *testing.T) {
	// Compile-time sanity check that adapter output remains aligned with vmmpool input type.
	var _ vmmpool.TemplateWarmInput
	var _ = fcruntime.TemplateResolution{}
}

// TestWireDockerOwnPause: the image is always set; the background pull and
// sweep run only on a docker-engine node with the host firewall on and no
// pool (whose loop does both itself).
func TestWireDockerOwnPause(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///tmp/daemon-own-pause-test.sock")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the background work finds nothing to talk to and returns
	cfg := config.Config{DockerNetnsPoolPauseImage: "registry.k8s.io/pause:3.10", ContainerEngine: models.ContainerEngineDocker}
	cases := []struct {
		name          string
		cfg           config.Config
		rulesOn, pool bool
		want          bool
	}{
		{"docker, rules on, no pool", cfg, true, false, true},
		{"rules off", cfg, false, false, false},
		{"pool on", cfg, true, true, false},
		{"containerd engine", config.Config{DockerNetnsPoolPauseImage: cfg.DockerNetnsPoolPauseImage, ContainerEngine: models.ContainerEngineContainerd}, true, false, false},
	}
	for _, tc := range cases {
		// A client per case: the daemon wires one once, and the background
		// work of one case must not see the next case's wiring.
		c := newTestDockerClient(t)
		if got := wireDockerOwnPause(ctx, tc.cfg, c, tc.rulesOn, tc.pool, time.Now()); got != tc.want {
			t.Errorf("%s: started = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The adapter hands the OCI builder's image drive through: a confidential
// VM's drive is the image by digest, then the agent.
func TestFirecrackerRootfsAdapter_BuildImageDrive(t *testing.T) {
	dir := t.TempDir()
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	config, layer := []byte(`{"os":"linux"}`), []byte("layer")
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
		`"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + sum(config) + `","size":14},` +
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:` + sum(layer) + `","size":5}]}`)
	blobs := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{config, layer} {
		if err := os.WriteFile(filepath.Join(blobs, sum(b)), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	skopeo := filepath.Join(dir, "skopeo")
	script := "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\ncase \"$*\" in\n" +
		"  *\" inspect \"*) cat " + filepath.Join(dir, "manifest") + " ;;\n" +
		"  *\" copy \"*) mkdir -p \"${last#dir:}\" && cp " + blobs + "/* \"${last#dir:}/\" ;;\nesac\n"
	if err := os.WriteFile(skopeo, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(dir, "toolboxd")
	if err := os.WriteFile(agent, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	builder, err := oci.New(oci.Config{SkopeoBin: skopeo, UmociBin: "umoci", Mkfs4Bin: "mkfs", WorkDir: filepath.Join(dir, "work")})
	if err != nil {
		t.Fatal(err)
	}
	a := &firecrackerRootfsAdapter{inner: builder}
	digest := "sha256:" + sum(manifest)
	out := filepath.Join(dir, "image.drive")
	d, err := a.BuildImageDrive(context.Background(), fcruntime.ImageDriveRequest{ImageRef: "docker://app@" + digest, Digest: digest, AgentPath: agent, OutPath: out})
	if err != nil {
		t.Fatalf("BuildImageDrive: %v", err)
	}
	if d.Agent != "sha256:"+sum([]byte("agent")) || d.SizeBytes <= 0 {
		t.Fatalf("drive %+v", d)
	}
	if _, err := a.BuildImageDrive(context.Background(), fcruntime.ImageDriveRequest{ImageRef: "docker://app:latest", Digest: digest, AgentPath: agent, OutPath: out}); err == nil {
		t.Fatal("an image by tag took")
	}
}

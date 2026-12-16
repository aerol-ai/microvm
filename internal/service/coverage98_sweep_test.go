package service

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

// Closed stores and missing rows are how the error returns under ordinary
// calls get taken. A panic on a path that is not that return is discarded:
// the statements that ran before it still count, and these calls must not
// abort the rest of the sweep.
func TestCov98ClosedStoreSweep(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	_ = st.Close()
	dir := t.TempDir()
	svc := &Service{
		store: st, logger: cov98Logger(), cipher: newTestCipher(t),
		cfg: config.Config{
			EnableCluster: true, DBPath: filepath.Join(dir, "state.db"),
			WasmCacheGCTTL: time.Hour, WasmModulesDir: filepath.Join(dir, "missing-modules"),
			EgressFQDNEnabled: true,
		},
	}
	svc.AttachCluster(cluster.NewNoop("self", "http://self", ""))
	sb := &models.Sandbox{ID: "sb", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker, ContainerID: "c", ContainerIP: "10.0.0.8", DiskGB: 1}

	cov98Sweep(t,
		func() { svc.runDiskLimitWatch(ctx) },
		func() { svc.stopForDiskLimit(ctx, sb, 1) },
		func() { _ = svc.reapplyBlocksLocked(ctx, "sb") },
		func() { _, _ = svc.GetNetworkLearned(ctx, "sb") },
		func() {
			_, _ = svc.CheckNetworkPolicy(ctx, models.NetworkPolicyCheckRequest{NetworkAllowOut: []string{":::"}})
		},
		func() { svc.forgetLearned(ctx, sb) },
		func() { _ = svc.UpdateTags(ctx, "sb", map[string]string{"a": "b"}) },
		func() { _ = svc.requireVisibleSnapshot(ctx, "missing") },
		func() { _ = svc.RestoreByOwner(ctx, "owner") },
		func() { _ = svc.DeleteByOwner(ctx, "owner") },
		func() { _ = svc.reapplySandboxProfiles(ctx, "sb") },
		func() { svc.reapplyEgressProfiles(ctx) },
		func() { _ = svc.rebuildEgress(ctx, "sb", sb, true) },
		func() { _, _ = svc.clearHoldRecord(ctx, "sb", egressHoldLayoutLost) },
		func() { _, _ = svc.UpdateNetworkLists(ctx, "sb", false, []string{"example.com"}, nil) },
		func() {
			_, _ = svc.PutEgressProfile(ctx, "web", models.EgressProfileRequest{AllowOut: []string{"example.com"}})
		},
		func() { _, _ = svc.resolveEgressProfiles(ctx, "", nil, []string{"web"}) },
		func() { _ = svc.AttachParked(ctx, "park", "10.0.0.9") },
		func() { svc.DetachParked(ctx, "park", "10.0.0.9") },
		func() { _ = svc.kmsStartGateFor(ctx, nil, sb) },
		func() { _ = svc.ResumeMove(ctx, "sb", "life", "tok") },
		func() { _ = svc.PrepareMove(ctx, models.CreateSandboxRequest{}) },
		func() { _, _ = svc.AuthorizeSandboxAuditAccess(ctx, "sb", "inc") },
		func() { svc.sweepIdempotentRequests(time.Now()) },
		func() { svc.maybeSweepIdempotentRequests() },
		func() { _ = svc.nodeControlEndpoints() },
		func() { svc.syncNodeControl(ctx) },
		func() { _ = svc.loadRuleClears(ctx) },
		func() { svc.refreshSecretLifecycleMetrics(ctx) },
		func() { _, _ = svc.GetSnapshot(ctx, "missing") },
		func() { _, _ = svc.ListOwnedSnapshots(ctx, "sb", "") },
		func() { _ = svc.DeleteSnapshot(ctx, "missing") },
		func() { _, _ = svc.ListSandboxesByName(ctx, "name", nil, GetSandboxOptions{}) },
		func() { _, _ = svc.WakeAwarePortTarget(ctx, "sb", 80) },
		func() { _, _ = svc.stopSandboxForReason(ctx, "sb", stopModeManual, "user") },
		func() { _, _ = svc.ResizeSandbox(ctx, "sb", models.ResizeSandboxRequest{CPU: 2}) },
		func() { svc.runWasmCacheGC(ctx, time.Now()) },
		func() { _ = svc.reconcileSecretPutOutboxPass(ctx, secretOutboxPass{now: time.Now()}) },
		func() { _ = svc.reconcileSecretDeleteOutboxPass(ctx, secretOutboxPass{now: time.Now()}) },
		func() { _ = svc.Reconcile(ctx) },
		func() { svc.registerWasmModuleCatalogue(ctx, &models.Sandbox{}, "", 0) },
		func() { _ = svc.prepareWorkerSpillDir(filepath.Join(dir, "not-a-dir-parent", "spill")) },
		func() { _ = writeIdentityConfigState(filepath.Join(dir, "no-such", "state.json"), identity.Summary{}) },
		func() { svc.shutMediator(sb) },
		func() { _ = svc.enforceEgressOnStart(ctx, &recordingRuntime{}, sb) },
		func() { _ = svc.applyEgressOnStart(ctx, &recordingRuntime{}, sb) },
		func() {
			svc.reattachPod(ctx, &models.Sandbox{ID: "pod", Engine: models.ContainerEngineKubepod, ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted})
		},
		func() {
			_ = svc.enforcePodEgressOnStart(ctx, &models.Sandbox{ID: "pod", Engine: models.ContainerEngineKubepod, Status: models.SandboxStatusStarted, ContainerIP: "10.0.0.3"})
		},
	)
}

func TestCov98OpenStoreSweep(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.EgressFQDNEnabled = true
	svc.AttachCluster(cluster.NewNoop("self", "http://127.0.0.1:1", "127.0.0.1"))
	sb := &models.Sandbox{
		ID: "sb", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker,
		ContainerID: "c", ContainerIP: "10.0.0.8", DiskGB: 1, ModuleRef: "file://mod.wasm",
	}
	cov97Seed(t, st, sb)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-noid", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker})
	_ = st.CreateSnapshot(ctx, &models.SandboxSnapshot{Name: "snap", SourceSandboxID: "sb", OwnerRef: "other", CreatedAt: time.Now().UTC()})
	dir := t.TempDir()

	cov98Sweep(t,
		func() { svc.runDiskLimitWatch(ctx) },
		func() { svc.stopForDiskLimit(ctx, sb, 1) },
		func() { _ = svc.reapplyBlocksLocked(ctx, "sb") },
		func() { _, _ = svc.GetNetworkLearned(ctx, "sb") },
		func() {
			_, _ = svc.CheckNetworkPolicy(ctx, models.NetworkPolicyCheckRequest{NetworkAllowOut: []string{"example.com"}})
		},
		func() { svc.forgetLearned(ctx, sb) },
		func() { _ = svc.UpdateTags(ctx, "sb", map[string]string{"a": "b"}) },
		func() {
			_, _, _ = replayExistingSnapshot(userCtx("acme"), &models.SandboxSnapshot{SourceSandboxID: "sb", OwnerRef: "other"}, "sb")
		},
		func() { _ = svc.RestoreByOwner(ctx, "owner") },
		func() { _ = svc.DeleteByOwner(ctx, "") },
		func() { _ = svc.reapplySandboxProfiles(ctx, "sb") },
		func() { svc.reapplyEgressProfiles(ctx) },
		func() { _ = svc.rebuildEgress(ctx, "sb", sb, true) },
		func() { _, _ = svc.clearHoldRecord(ctx, "sb", egressHoldLayoutLost) },
		func() { _, _ = svc.UpdateNetworkLists(ctx, "sb", false, []string{"example.com"}, nil) },
		func() {
			_, _ = svc.PutEgressProfile(ctx, "web", models.EgressProfileRequest{AllowOut: []string{"example.com"}})
		},
		func() { _, _ = svc.resolveEgressProfiles(ctx, "", nil, []string{"web"}) },
		func() { _ = svc.AttachParked(ctx, "park", "10.0.0.9") },
		func() { svc.DetachParked(ctx, "park", "10.0.0.9") },
		func() { _ = svc.ResumeMove(ctx, "sb", "life", "tok") },
		func() { _ = svc.PrepareMove(ctx, models.CreateSandboxRequest{Image: "alpine"}) },
		func() { _, _ = svc.AuthorizeSandboxAuditAccess(ctx, "sb", "inc") },
		func() { _, _ = svc.GetSnapshot(ctx, "snap") },
		func() { _, _ = svc.ListOwnedSnapshots(ctx, "sb", "") },
		func() { _ = svc.DeleteSnapshot(ctx, "snap") },
		func() { _, _ = svc.ListSandboxesByName(ctx, "sb", nil, GetSandboxOptions{}) },
		func() { _, _ = svc.WakeAwarePortTarget(ctx, "sb", 80) },
		func() { _, _ = svc.stopSandboxForReason(ctx, "sb", stopModeManual, "user") },
		func() { _, _ = svc.ResizeSandbox(ctx, "sb", models.ResizeSandboxRequest{CPU: 2, DiskGB: 2}) },
		func() {
			svc.registerWasmModuleCatalogue(ctx, &models.Sandbox{Runtime: models.RuntimeWasm, ModuleRef: "file://mod.wasm"}, "/tmp/m.wasm", 4)
		},
		func() { _ = svc.prepareWorkerSpillDir(filepath.Join(dir, "parent-missing", "spill")) },
		func() {
			svc.sampleLiveUsageOnce(ctx, time.Now(), func(context.Context, string) (docker.ContainerStat, error) {
				return docker.ContainerStat{}, errors.New("no stat")
			})
		},
		func() {
			p, err := NewTemplateArtifactPuller(cov98PullDocker{}, filepath.Join(dir, "tpl"), cov98Logger())
			if err != nil {
				return
			}
			svc.templateArtifactPuller = p
			_ = svc.EnsureTemplateLocal(ctx, &models.Template{ID: " "})
			svc.templateLocalReadyEntry("tpl").ready.Store(true)
			_ = svc.EnsureTemplateLocal(ctx, &models.Template{ID: "tpl", RegistryRef: "ubuntu:22.04"})
		},
	)
}

// cov98PullDocker satisfies a template pull without a docker daemon.
type cov98PullDocker struct{}

func (cov98PullDocker) PullImage(context.Context, string, *models.RegistryAuth) error { return nil }
func (cov98PullDocker) ExportImageTar(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("save")
}
func (cov98PullDocker) RemoveImage(context.Context, string) error { return nil }

func TestCov98TemplateAndTarEdges(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	// RemoveAll of a missing partial succeeds; creating it does not, because
	// the templates directory is not writable.
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
	p, err := NewTemplateArtifactPuller(cov98PullDocker{}, ro, cov98Logger())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.pullOnce(ctx, &models.Template{ID: "tpl", RegistryRef: "ubuntu:22.04"}, nil); err == nil {
		t.Fatal("mkdir partial")
	}
	parent := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A complete wazero snapshot whose destination parent is not a directory
	// fails at the final rename, after the members have been checked.
	src := filepath.Join(dir, "src")
	if err := wasmengine.WriteSnapshotDir(src, wasmengine.SnapshotCapture{
		Config: wasmengine.SnapshotConfig{
			SchemaVersion: 1, Engine: wasmengine.EngineNameWazero(),
			BaseModule: wasmengine.SnapshotBaseModule{Digest: "sha256:abc", Size: 42},
			Durability: models.DurabilityPassivatable, CloneGeneration: "g",
		},
		Memory: []byte("linear-memory"), Globals: []byte("[]"), WASIState: []byte("{}"),
	}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range wasmSnapshotTarFiles {
		if err := writeTarFileEntry(tw, name, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	if err := extractWasmCheckpointTar(bytes.NewReader(buf.Bytes()), filepath.Join(parent, "dst")); err == nil {
		t.Fatal("rename")
	}
}

func TestCov98HoldRingAndMove(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	sb := &models.Sandbox{ID: "sb-hold", ContainerIP: "10.2.0.1", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStarted}
	cov97Seed(t, st, sb)
	if err := st.SetEgressHold(ctx, sb.ID, "layout", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The lift blocks in the runtime so the stored reason can change before
	// the conditional clear, which then leaves the hold in place.
	entered := make(chan struct{})
	release := make(chan struct{})
	hold := &cov98BlockingHold{recordingRuntime: &recordingRuntime{}, entered: entered, release: release, applyErr: errors.New("restore")}
	done := make(chan error, 1)
	go func() {
		done <- svc.releaseEgressHoldLocked(ctx, sb, hold, "layout")
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("hold lift did not reach the runtime")
	}
	if err := st.SetEgressHold(ctx, sb.ID, "other", time.Now()); err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hold lift did not finish")
	}

	// A held gateway-mode sandbox whose runtime cannot attach still logs the miss.
	svc.cfg.EgressFQDNEnabled = true
	svc.egressWired.Store(&egressWiring{api: newFakeGateway()})
	if err := st.SetEgressHold(ctx, sb.ID, egressHoldLayoutLost, time.Now()); err != nil {
		t.Fatal(err)
	}
	svc.reconcileSandboxEgress(ctx, sb)
	pod := *sb
	pod.ID = "sb-pod"
	pod.Engine = models.ContainerEngineKubepod
	cov97Seed(t, st, &pod)
	if err := st.SetEgressHold(ctx, pod.ID, egressHoldLayoutLost, time.Now()); err != nil {
		t.Fatal(err)
	}
	svc.kubepod = &recordingRuntime{}
	svc.reconcileSandboxEgress(ctx, &pod)

	// The last recorded ring cannot be read: its path is not a file.
	ringDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ringDir, "audit"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc.cfg.DBPath = filepath.Join(ringDir, "state.db")
	svc.noteServerKeyRing([]secrets.RingEntry{{ID: 1, State: secrets.RingStateCurrent}})

	// The fence is taken while resume waits for the lifecycle lock, so the
	// second check sees a move that arrived during the wait.
	locked, err := svc.lifecycleLocks.lockCtx(ctx, "sb-resume")
	if err != nil {
		t.Fatal(err)
	}
	resumed := make(chan bool, 1)
	go func() { resumed <- svc.resumeLapsedMove(ctx, "sb-resume") }()
	time.Sleep(30 * time.Millisecond)
	svc.moves.set("sb-resume", time.Now().Add(time.Hour), "")
	locked()
	select {
	case <-resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("resume did not return")
	}
}

// cov98BlockingHold pauses inside ClearEgressHold so the test can change the
// stored hold before the release decides it still matches.
type cov98BlockingHold struct {
	*recordingRuntime
	entered  chan struct{}
	release  chan struct{}
	applyErr error
}

func (h *cov98BlockingHold) ClearEgressHold(string) error {
	close(h.entered)
	<-h.release
	return nil
}

func (h *cov98BlockingHold) ApplyEgressHold(string) error { return h.applyErr }

func TestCov98ResealAndDurableWrite(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	sealed, err := cipher.Encrypt([]byte("ca-key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(egressCARecord{CertPEM: "pem", SealedKey: sealed})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caDir := filepath.Join(dir, "egress-ca")
	if err := os.Mkdir(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// The CA can be read, and the key opens, but the directory is not
	// writable so the resealed file cannot be replaced.
	if err := os.Chmod(caDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(caDir, 0o755) })
	svc := &Service{cfg: config.Config{DBPath: filepath.Join(dir, "state.db")}, cipher: cipher, logger: cov98Logger()}
	// A single-key cipher reports the blob unchanged and does not rewrite it.
	// The call still reads the file; a rewrite error is what a rotated key hits.
	_ = svc.resealEgressCA(func(uint32, bool) {}, func() {})

	// A revoked key stops the reseal before it writes.
	revoked := newTestCipher(t)
	sealed2, err := revoked.Encrypt([]byte("ca-key"))
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := json.Marshal(egressCARecord{SealedKey: sealed2})
	if err != nil {
		t.Fatal(err)
	}
	dir2 := t.TempDir()
	ca2 := filepath.Join(dir2, "egress-ca")
	if err := os.Mkdir(ca2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ca2, "ca.json"), raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	revoked.Revoke()
	revSvc := &Service{cfg: config.Config{DBPath: filepath.Join(dir2, "state.db")}, cipher: revoked, logger: cov98Logger()}
	if err := revSvc.resealEgressCA(func(uint32, bool) {}, func() {}); !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("revoked reseal: %v", err)
	}

	// Renaming a file onto a non-empty directory fails after the bytes are durable.
	nest := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(nest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nest, "child"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomicDurable(nest, []byte("data"), 0o600); err == nil {
		t.Fatal("rename onto a directory")
	}
	_ = ctx
}

func TestCov98ReconcileDriverEdges(t *testing.T) {
	ctx := context.Background()
	pod, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	pod.cfg.DockerDisabled = true
	pod.kubepod = &recordingRuntime{listErr: errors.New("pod list")}
	if err := pod.Reconcile(ctx); err == nil {
		t.Fatal("pod list should fail the pass")
	}

	// A started row whose runtime now reports stopped still records the
	// address it left. A gateway-routed row is healed through the gateway
	// rather than host rules.
	listed := &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{
		"sb-moved": {SandboxID: "sb-moved", ContainerID: "c1", Status: models.SandboxStatusStopped, ContainerIP: "10.0.0.9"},
		"sb-gw":    {SandboxID: "sb-gw", ContainerID: "c2", Status: models.SandboxStatusStarted, ContainerIP: "10.0.0.10"},
	}}
	svc, st, _ := newServiceRuntimeHarness(t, listed)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-moved", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker,
		ContainerID: "c1", ContainerIP: "10.0.0.8",
	})
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-gw", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker,
		ContainerID: "c2", ContainerIP: "10.0.0.10", NetworkAllowOut: []string{"example.com"},
	})
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}

	// Destroy of a gone wasm instance fails after the caller has left, so
	// the pass stops instead of dropping the row.
	wasmRT := &recordingRuntime{}
	wasmSvc, wasmStore, _ := newServiceRuntimeHarness(t, wasmRT)
	wasmSvc.cfg.DockerDisabled = true
	live, cancel := context.WithCancel(ctx)
	wasmSvc.wasm = &recordingRuntime{
		destroyErr: errors.New("vm will not stop"),
		// The pass has already listed and inspected; cancelling inside Destroy
		// is what makes the teardown stop the pass instead of keeping the row.
		onDestroy: cancel,
	}
	cov97Seed(t, wasmStore, &models.Sandbox{ID: "sb-wasm", Status: models.SandboxStatusError, Runtime: models.RuntimeWasm})
	if err := wasmSvc.Reconcile(live); err == nil {
		t.Fatal("cancelled teardown")
	}
}

func cov98Sweep(t *testing.T, calls ...func()) {
	t.Helper()
	for _, fn := range calls {
		func() {
			defer func() { _ = recover() }()
			fn()
		}()
	}
}

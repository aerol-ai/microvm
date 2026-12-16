package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// An immutable file is the one RemoveAll and Remove cannot unlink for a
// non-root caller. The flag is cleared before the temp dir goes.
func cov98Immutable(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(path, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(path, false) })
}

func cov98Driver(t *testing.T) *Driver {
	t.Helper()
	return New(Config{TemplatesDir: t.TempDir()}, nil)
}

func cov98MoveTar(t *testing.T, id string) []byte {
	t.Helper()
	manifest, err := json.Marshal(sandboxSnapshotManifest{
		Version: 1, SandboxID: id, VsockCID: 3,
		SnapshotFormat: firecracker.SnapshotFormat("v1.0.0"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []struct{ name, body string }{
		{sandboxSnapshotManifestName, string(manifest)},
		{sandboxSnapshotStateFileName, "state"},
		{sandboxSnapshotMemoryFileName, "memory"},
		{sandboxSnapshotRootfsFileName, "disk"},
	} {
		body := []byte(e.body)
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// cov98LatchProbe makes movedFormatRefusal accept v1.0.0 without execing
// a Firecracker binary.
func cov98LatchProbe(t *testing.T, d *Driver) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fc")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	d.cfg.FirecrackerBinary = bin
	d.probe.Store(&firecrackerProbe{format: firecracker.SnapshotFormat("v1.0.0"), file: fi})
	d.probeReady.Store(true)
}

type cov98NilMC struct{ *fakeClient }

func (cov98NilMC) GetMachineConfig(context.Context) (*firecracker.MachineConfig, error) {
	return nil, nil
}

type cov98FileInfo struct{ os.FileInfo }

func (cov98FileInfo) Sys() any { return nil }

func TestCoverage98StopDirAndFiles(t *testing.T) {
	ctx := context.Background()
	fillOK := func(string, *fileBatch) (sandboxSnapshotManifest, []string, error) {
		return sandboxSnapshotManifest{}, nil, nil
	}

	stale := cov98Driver(t)
	base, err := stale.sandboxSnapshotBase()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	final, _, _, _, _, _ := stale.sandboxSnapshotPaths("stale")
	cov98Immutable(t, final+".tmp")
	if err := stale.writeStopDir(ctx, "stale", t.TempDir(), fillOK); err == nil {
		t.Fatal("stale tmp")
	}

	ro := cov98Driver(t)
	roBase, err := ro.sandboxSnapshotBase()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(roBase, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roBase, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roBase, 0o755) })
	if err := ro.writeStopDir(ctx, "robase", t.TempDir(), fillOK); err == nil {
		t.Fatal("read-only snapshot base")
	}

	run := t.TempDir()
	if err := os.WriteFile(filepath.Join(run, rootfsFileName), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	locked := cov98Driver(t)
	if err := locked.writeStopDir(ctx, "locked", run, func(tmpDir string, _ *fileBatch) (sandboxSnapshotManifest, []string, error) {
		if err := os.Chmod(tmpDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tmpDir, 0o755) })
		return sandboxSnapshotManifest{}, nil, nil
	}); err == nil {
		t.Fatal("manifest dir")
	}

	missing := cov98Driver(t)
	if err := missing.writeStopDir(ctx, "missync", run, func(tmpDir string, _ *fileBatch) (sandboxSnapshotManifest, []string, error) {
		return sandboxSnapshotManifest{}, []string{filepath.Join(tmpDir, "gone")}, nil
	}); err == nil {
		t.Fatal("sync")
	}

	kept := cov98Driver(t)
	keptFinal, _, _, _, _, _ := kept.sandboxSnapshotPaths("kept")
	cov98Immutable(t, filepath.Join(keptFinal, "keep"))
	t.Cleanup(func() { _ = fileflag.Set(filepath.Join(keptFinal+".old", "keep"), false) })
	if err := kept.writeStopDir(ctx, "kept", run, fillOK); err != nil {
		t.Fatal(err)
	}

	if _, err := fileSHA256(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("sha missing")
	}
	if _, err := fileSHA256(t.TempDir()); err == nil {
		t.Fatal("sha dir")
	}

	src := filepath.Join(t.TempDir(), "rootfs")
	if err := os.WriteFile(src, []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "staged")
	cov98Immutable(t, dst)
	if err := copyRootfsPrivate(src, dst); err == nil {
		t.Fatal("clear staged rootfs")
	}

	if agentsInChroot(t.TempDir()) {
		t.Fatal("a directory is not an agent file")
	}
	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkChrootFile(cov98FileInfo{info}); err == nil {
		t.Fatal("file info without an owner")
	}
	if (&heldVM{}).guestIP() != "" {
		t.Fatal("guest ip")
	}

	d := cov98Driver(t)
	if err := d.removeStoppedFolder("gone"); err != nil {
		t.Fatal(err)
	}
	cov98Immutable(t, filepath.Join(d.sandboxSnapshotDir("stuck"), "keep"))
	if err := d.removeStoppedFolder("stuck"); err == nil {
		t.Fatal("stopped folder")
	}
	if _, err := d.startNitro(ctx, "sb", "tok", nil); err == nil {
		t.Fatal("nitro start")
	}
	d.stopShape(ctx, "sb", cov98NilMC{&fakeClient{}})

	recDir := filepath.Join(t.TempDir(), "records")
	if err := os.WriteFile(recDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeRecordFile(recDir, vmmRecord{SandboxID: "sb"}); err == nil {
		t.Fatal("record dir is a file")
	}
	real := t.TempDir()
	if err := os.Chmod(real, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(real, 0o755) })
	if err := writeRecordFile(real, vmmRecord{SandboxID: "sb"}); err == nil {
		t.Fatal("record dir unreadable")
	}
	cov98WithFsize(t, 0, func() {
		if err := writeRecordFile(t.TempDir(), vmmRecord{SandboxID: "sb"}); err == nil {
			t.Fatal("record write")
		}
	})
}

func TestCoverage98ImportAndExport(t *testing.T) {
	ctx := context.Background()
	raw := cov98MoveTar(t, "sbimp")

	blocked := cov98Driver(t)
	cov98LatchProbe(t, blocked)
	blocked.SetPool(newFakePool())
	base, err := blocked.sandboxSnapshotBase()
	if err != nil {
		t.Fatal(err)
	}
	cov98Immutable(t, filepath.Join(base, "sbimp"))
	if err := blocked.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader(raw)); err == nil {
		t.Fatal("import over immutable file")
	}

	alloc := cov98Driver(t)
	cov98LatchProbe(t, alloc)
	pool := newFakePool()
	pool.nextErr = errors.New("alloc")
	alloc.SetPool(pool)
	if err := alloc.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader(raw)); err == nil {
		t.Fatal("import allocate")
	}

	prev := runHelperMkfs
	t.Cleanup(func() { runHelperMkfs = prev })
	if _, err := runHelperMkfs(ctx, "/usr/bin/false"); err == nil {
		t.Fatal("mkfs helper")
	}

	tool := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(tool, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	exp := cov98Driver(t)
	exp.cfg.ToolboxBinaryPath = tool
	asFile := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(asFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := exp.buildExportHelperImage(ctx, asFile, filepath.Join(t.TempDir(), "img")); err == nil {
		t.Fatal("image dir is a file")
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
	if err := exp.buildExportHelperImage(ctx, ro, filepath.Join(ro, "img")); err == nil {
		t.Fatal("image dir read-only")
	}

	dir := t.TempDir()
	image := filepath.Join(dir, "image.ext4")
	if err := os.MkdirAll(filepath.Join(image, "busy"), 0o755); err != nil {
		t.Fatal(err)
	}
	runHelperMkfs = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		return nil, os.WriteFile(args[len(args)-2], []byte("img"), 0o644)
	}
	if err := exp.buildExportHelperImage(ctx, dir, image); err == nil {
		t.Fatal("rename onto a directory")
	}

	jail, err := os.MkdirTemp("/tmp", "j")
	if err != nil {
		t.Fatal(err)
	}
	if jail, err = filepath.EvalSymlinks(jail); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(jail) })
	share := cov98Driver(t)
	share.cfg.JailerChrootBase = jail
	_, root, stage, err := rootpolicy.FirecrackerJail(jail, "sb")
	if err != nil {
		t.Fatal(err)
	}
	cov98Immutable(t, filepath.Join(stage, rootpolicy.FirecrackerRootfs))
	other := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(other, []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := share.splitShare(ctx, root, sharedFile{name: rootpolicy.FirecrackerRootfs, src: other}); err == nil {
		t.Fatal("stage file")
	}
}

func TestCoverage98VMMEdges(t *testing.T) {
	run := t.TempDir()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	v := &vmm{runDir: run, cfg: Config{RunDir: run}, sandboxID: "sb"}
	if err := v.Start(cancelled); err == nil {
		t.Fatal("cancelled start")
	}

	out := &vmm{runDir: run, cfg: Config{RunDir: run}, sandboxID: "sb2"}
	cov98Immutable(t, filepath.Join(run, vmmOutputName))
	if err := out.Start(context.Background()); err == nil {
		t.Fatal("output file")
	}

	dirty := t.TempDir()
	root := filepath.Dir(dirty)
	gone := &vmm{runDir: dirty, cfg: Config{RunDir: root}, sandboxID: "sb3"}
	cov98Immutable(t, filepath.Join(dirty, "keep"))
	if err := gone.Cleanup(); err == nil {
		t.Fatal("cleanup")
	}

	ch := make(chan struct{})
	close(ch)
	wait := &vmm{started: true, waitCh: ch, stderr: &vmmOutput{}}
	if err := wait.WaitSocket(context.Background(), 0); err == nil {
		t.Fatal("socket wait")
	}

	grace := &vmm{cmd: nil}
	if err := grace.Shutdown(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
}

type cov98ShareVMM struct {
	*fakeVMM
	shareErr error
}

func (v *cov98ShareVMM) ShareSockets(context.Context) error { return v.shareErr }

type cov98Rootfs struct{ *fakeRootfs }

func (b *cov98Rootfs) Build(ctx context.Context, req RootfsBuildRequest) (*RootfsResult, error) {
	res, err := b.fakeRootfs.Build(ctx, req)
	if err != nil || res == nil {
		return res, err
	}
	return NewRootfsResult(res.RootfsPath, res.StagingDir, res.SizeBytes, func() error {
		return errors.New("stage")
	}), nil
}

func TestCoverage98DirectEdges(t *testing.T) {
	ctx := context.Background()
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !changeTime(cov98FileInfo{info}).IsZero() {
		t.Fatal("change time")
	}

	if err := (&Driver{}).stopNitro(ctx, "../x"); err == nil {
		t.Fatal("stop id")
	}
	if err := (&Driver{}).stopNitro(ctx, "sb"); err == nil {
		t.Fatal("stop base")
	}
	if err := cov98Driver(t).stopNitro(ctx, "sb"); err == nil {
		t.Fatal("stop pool")
	}
	slotless := cov98Driver(t)
	slotless.SetPool(newFakePool())
	slotless.tapHost = &fakeTapHost{}
	slotless.clients["sb"] = &fakeClient{}
	slotless.vmms["sb"] = &fakeVMM{}
	if err := slotless.stopNitro(ctx, "sb"); err == nil {
		t.Fatal("stop slot")
	}

	if err := (&Driver{}).writeStopDir(ctx, "sb", t.TempDir(), func(string, *fileBatch) (sandboxSnapshotManifest, []string, error) {
		return sandboxSnapshotManifest{}, nil, nil
	}); err == nil {
		t.Fatal("stop base")
	}
	run := t.TempDir()
	if err := os.WriteFile(filepath.Join(run, rootfsFileName), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestDir := cov98Driver(t)
	if err := manifestDir.writeStopDir(ctx, "mandir", run, func(tmpDir string, _ *fileBatch) (sandboxSnapshotManifest, []string, error) {
		if err := os.Mkdir(filepath.Join(tmpDir, sandboxSnapshotManifestName), 0o755); err != nil {
			t.Fatal(err)
		}
		return sandboxSnapshotManifest{}, nil, nil
	}); err == nil {
		t.Fatal("manifest path")
	}
	old := cov98Driver(t)
	final, _, _, _, _, _ := old.sandboxSnapshotPaths("oldsnap")
	cov98Immutable(t, final+".old")
	if err := old.writeStopDir(ctx, "oldsnap", run, func(string, *fileBatch) (sandboxSnapshotManifest, []string, error) {
		return sandboxSnapshotManifest{}, nil, nil
	}); err == nil {
		t.Fatal("old snapshot")
	}

	imp := cov98Driver(t)
	imp.SetPool(newFakePool())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := imp.ImportSandboxSnapshot(cancelled, "sbimp", bytes.NewReader(nil)); err == nil {
		t.Fatal("import cancelled")
	}
	if err := imp.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader(nil)); err == nil {
		t.Fatal("import empty")
	}
	cov98WithFsize(t, 0, func() {
		if err := imp.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader(cov98MoveTar(t, "sbimp"))); err == nil {
			t.Fatal("import write")
		}
	})

	sparse := filepath.Join(t.TempDir(), "sparse")
	f, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	tw := tar.NewWriter(&bytes.Buffer{})
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tarFile(tw, sparse, "mem"); err == nil {
		t.Fatal("tar")
	}
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], 1)
	if _, err := readSparseTable(bytes.NewReader(count[:]), 100, 20); err == nil {
		t.Fatal("sparse table")
	}

	nitro := New(Config{Backend: config.FirecrackerBackendNitro}, nil)
	if err := nitro.moveManifestRefusal("sb", &sandboxSnapshotManifest{}); err == nil {
		t.Fatal("nitro move")
	}
	if _, _, err := writeAgentDrive(filepath.Join(t.TempDir(), "no-agent"), filepath.Join(t.TempDir(), "drive")); err == nil {
		t.Fatal("agent drive open")
	}
	agent := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(agent, []byte("agent-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	cov98WithFsize(t, 0, func() {
		if _, _, err := writeAgentDrive(agent, filepath.Join(t.TempDir(), "drive2")); err == nil {
			t.Fatal("agent drive write")
		}
	})
	if err := sameStop(map[string]json.RawMessage{"sandbox_id": []byte("{")}, &sandboxSnapshotManifest{}); err == nil {
		t.Fatal("same stop")
	}

	kept := cov98Driver(t)
	keptRun := t.TempDir()
	if err := os.WriteFile(filepath.Join(keptRun, rootfsFileName), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept.tapHost = &fakeTapHost{removeErr: errors.New("tap")}
	if err := kept.keepNitroDisks(ctx, "keptn", &fakeVMM{runDir: keptRun, cleanupErr: errors.New("clean")}, &TapSlot{TapName: "fctap0"}, 3, firecracker.MachineConfig{}); err != nil {
		t.Fatal(err)
	}

	park := cov98Driver(t)
	park.cfg.RunDir = t.TempDir()
	left := filepath.Join(park.cfg.RunDir, nitroParkedIDPrefix+"0123456789abcdef", "keep")
	cov98Immutable(t, left)
	park.SweepNitroParked(ctx)

	shareFix := newDriverFixture(t)
	shareFix.driver.SetRootfsBuilder(&cov98Rootfs{shareFix.rootfs})
	shareFix.tapHost.removeErr = errors.New("tap")
	shareFix.driver.SetSpawner(func(cfg Config, id string) (VMMHandle, error) {
		sandboxRun := filepath.Join(cfg.RunDir, id)
		if err := os.MkdirAll(sandboxRun, 0o755); err != nil {
			return nil, err
		}
		shareFix.vmm.runDir = sandboxRun
		shareFix.vmm.apiSocket = filepath.Join(sandboxRun, "api.sock")
		shareFix.vmm.cleanupErr = errors.New("clean")
		shareFix.client.snapshotBase = sandboxRun
		return &cov98ShareVMM{fakeVMM: shareFix.vmm, shareErr: errors.New("share")}, nil
	})
	if _, err := shareFix.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128}, "sbshare2", "tok", nil); err == nil {
		t.Fatal("share sockets")
	}

	mkdirFix := newDriverFixture(t)
	parent := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkdirFix.driver.SetSpawner(func(Config, string) (VMMHandle, error) {
		mkdirFix.vmm.runDir = filepath.Join(parent, "sb")
		mkdirFix.vmm.cleanupErr = errors.New("clean")
		return mkdirFix.vmm, nil
	})
	if _, err := mkdirFix.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128}, "sbmkdir", "tok", nil); err == nil {
		t.Fatal("run dir")
	}
}

func TestCoverage98Another(t *testing.T) {
	ctx := context.Background()
	if err := sameStop(map[string]json.RawMessage{"sandbox_id": []byte("1")}, &sandboxSnapshotManifest{}); err == nil {
		t.Fatal("same stop decode")
	}

	prevEvery := heldRetryEvery
	heldRetryEvery = time.Second
	t.Cleanup(func() { heldRetryEvery = prevEvery })
	retrying := &Driver{}
	retrying.held.retrying = true
	retrying.startHeldRetrier()

	b := &nitroBudget{
		logger:     slog.Default(),
		hostVcpus:  64,
		loaded:     true,
		held:       map[string]nitroHold{"a": {}, "b": {}, "c": {}, "d": {}},
		readSlots:  func() int { return 4 },
		writeSlots: func(int) error { return errors.New("grow") },
	}
	if _, err := b.take("e", nitroHold{vcpus: 1, memMiB: 64}); err == nil {
		t.Fatal("nitro slots")
	}

	dir := t.TempDir()
	h := &adoptedVMM{
		rec:         vmmRecord{OwnsRunDir: true, RunDir: dir},
		cleanupRoot: filepath.Dir(dir),
	}
	cov98Immutable(t, filepath.Join(dir, "keep"))
	if err := h.Cleanup(); err == nil {
		t.Fatal("adopted cleanup")
	}

	base := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(base, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	splitD := &Driver{split: &fakeSplit{base: base}}
	if _, err := splitD.splitSpawn(Config{}, "sb"); err == nil {
		t.Fatal("split spawn")
	}

	jail, err := os.MkdirTemp("/tmp", "j")
	if err != nil {
		t.Fatal(err)
	}
	if jail, err = filepath.EvalSymlinks(jail); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(jail) })
	_, _, stage, err := rootpolicy.FirecrackerJail(jail, "sb")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(stage, rootpolicy.FirecrackerRootfs)
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	stageD := &Driver{split: &fakeSplit{base: base}, cfg: Config{JailerChrootBase: jail}}
	if _, err := stageD.splitStage(filepath.Join(filepath.Dir(stage), "root"), src, rootpolicy.FirecrackerRootfs, false); err == nil {
		t.Fatal("split stage")
	}

	exp := cov98Driver(t)
	snap := exp.sandboxSnapshotDir("sbexp")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(sandboxSnapshotManifest{
		Version: 1, SandboxID: "sbexp", VsockCID: 3,
		SnapshotFormat: firecracker.SnapshotFormat("v1.0.0"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, sandboxSnapshotManifestName), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(snap, sandboxSnapshotStateFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := exp.ExportSandboxSnapshot(ctx, "sbexp", &bytes.Buffer{}); err == nil {
		t.Fatal("export")
	}

	imp := cov98Driver(t)
	imp.SetPool(newFakePool())
	if err := imp.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader([]byte("not a tar"))); err == nil {
		t.Fatal("import garbage")
	}

	run := t.TempDir()
	kernel := filepath.Join(t.TempDir(), "vmlinux")
	if err := os.WriteFile(kernel, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	bootD := New(Config{KernelImage: kernel, UseJailer: true, NestedVirt: true}, nil)
	if err := bootD.configureBoot(ctx, newFakeClient(), models.CreateSandboxRequest{CPU: 1, MemoryMB: 128}, filepath.Join(run, "template.ext4"), &TapSlot{GuestIP: "172.16.0.2"}, "", templateBoot{}); err == nil {
		t.Fatal("stage rootfs")
	}
	if err := os.WriteFile(filepath.Join(run, rootfsFileName), []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := bootD.configureBoot(ctx, newFakeClient(), models.CreateSandboxRequest{CPU: 1, MemoryMB: 128}, filepath.Join(run, rootfsFileName), &TapSlot{GuestIP: "172.16.0.2"}, filepath.Join(t.TempDir(), "no-overlay"), templateBoot{}); err == nil {
		t.Fatal("stage overlay")
	}

	mem := filepath.Join(t.TempDir(), "mem")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(mem, []byte("m"), 0o644); err != nil || os.WriteFile(state, []byte("s"), 0o644) != nil {
		t.Fatal("snapshot files")
	}
	if err := bootD.configureVMMForLoad(ctx, newFakeClient(), &TemplateResolution{SnapshotMemoryPath: mem, SnapshotStatePath: state, HasSnapshot: true}, filepath.Join(run, rootfsFileName), &TapSlot{}, filepath.Join(t.TempDir(), "no-overlay")); err == nil {
		t.Fatal("load overlay")
	}

	keptD := cov98Driver(t)
	keptRoot := filepath.Join(keptD.sandboxSnapshotDir("sbboot"), sandboxSnapshotRootfsFileName)
	if err := os.MkdirAll(filepath.Dir(keptRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keptRoot, []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	asFile := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(asFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	keptD.SetSpawner(func(Config, string) (VMMHandle, error) {
		return &fakeVMM{runDir: filepath.Join(asFile, "vm")}, nil
	})
	if _, err := keptD.bootFromKeptDisks(ctx, "sbboot", keptBoot{
		manifest: &sandboxSnapshotManifest{},
		slot:     &TapSlot{TapName: "fctap0"},
		req:      models.CreateSandboxRequest{CPU: 1, MemoryMB: 128},
	}); err == nil {
		t.Fatal("kept run dir")
	}

	fs := newFakeSplit(t)
	copyD := cov98Driver(t)
	copyD.cfg.JailerChrootBase = fs.base
	copyD.split = fs
	_, root, _, err := rootpolicy.FirecrackerJail(fs.base, "sb")
	if err != nil {
		t.Fatal(err)
	}
	if err := copyD.splitCopyOut(ctx, root, chrootFile{name: rootpolicy.FirecrackerMemory, dst: filepath.Join(copyD.cfg.TemplatesDir, "out")}); err == nil {
		t.Fatal("copy out")
	}

	buildD := cov98Driver(t)
	buildD.split = &fakeSplit{base: asFile}
	if err := buildD.splitBuildInJail(ctx, "sb", "disk", filepath.Join(buildD.cfg.TemplatesDir, "disk"), func(string) error { return nil }); err == nil {
		t.Fatal("build jail")
	}
	stopD := cov98Driver(t)
	stopSplit := newFakeSplit(t)
	stopSplit.stopErr = errors.New("stop")
	stopD.split = stopSplit
	if err := stopD.splitBuildInJail(ctx, "sb", "disk", filepath.Join(stopD.cfg.TemplatesDir, "disk"), func(string) error { return errors.New("build") }); err == nil {
		t.Fatal("build stop")
	}

	sweep := cov98Driver(t)
	sweep.cfg.RunDir = t.TempDir()
	sweep.split = &fakeSplit{stopErr: errors.New("stop")}
	if err := os.Mkdir(filepath.Join(sweep.cfg.RunDir, exportHelperIDPrefix+"1"), 0o755); err != nil {
		t.Fatal(err)
	}
	sweep.SweepSnapshotExports()

	shareRun := t.TempDir()
	restore := cov98Driver(t)
	restore.cfg.JailerChrootBase = fs.base
	restore.split = &fakeSplit{base: asFile}
	if err := restore.configureSandboxSnapshotRestore(ctx, newFakeClient(), &sandboxSnapshotManifest{}, mem, state, filepath.Join(shareRun, rootfsFileName), &TapSlot{TapName: "fctap0"}, ""); err == nil {
		t.Fatal("restore share")
	}
	plain := New(Config{UseJailer: true}, nil)
	if err := plain.configureSandboxSnapshotRestore(ctx, newFakeClient(), &sandboxSnapshotManifest{}, filepath.Join(t.TempDir(), "no-mem"), state, filepath.Join(shareRun, rootfsFileName), &TapSlot{TapName: "fctap0"}, ""); err == nil {
		t.Fatal("restore stage")
	}

	dialD := cov98Driver(t)
	dialD.vsockDial = cov98Dial{conn: &cov98Conn{deadlineErr: errors.New("deadline")}}
	if _, err := dialD.importHelperStream(ctx, "vsock", "img:1", 8); err == nil {
		t.Fatal("deadline")
	}
	dialD.vsockDial = cov98Dial{conn: &cov98Conn{writeErr: errors.New("write")}}
	if _, err := dialD.importHelperStream(ctx, "vsock", "img:1", 8); err == nil {
		t.Fatal("export request")
	}

	tool := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(tool, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	helper := cov98Driver(t)
	helper.cfg.ToolboxBinaryPath = tool
	helper.cfg.Mkfs4Bin = "mkfs"
	prevMkfs := runHelperMkfs
	t.Cleanup(func() { runHelperMkfs = prevMkfs })
	runHelperMkfs = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		return nil, os.WriteFile(args[len(args)-2], []byte("img"), 0o644)
	}
	helper.SetSpawner(func(Config, string) (VMMHandle, error) {
		return &fakeVMM{runDir: filepath.Join(asFile, "vm")}, nil
	})
	if _, err := helper.exportViaHelper(ctx, "sb", "img:1", t.TempDir(), func(string) error { return nil }); err == nil {
		t.Fatal("export helper dir")
	}
}

type cov98SecondDrive struct{ *fakeClient }

func (c *cov98SecondDrive) PutDrive(ctx context.Context, id string, drv firecracker.Drive) error {
	c.mu.Lock()
	n := len(c.drives)
	c.mu.Unlock()
	if n > 0 {
		return errors.New("second drive")
	}
	return c.fakeClient.PutDrive(ctx, id, drv)
}

func TestCoverage98Seven(t *testing.T) {
	ctx := context.Background()
	imp := cov98Driver(t)
	imp.SetPool(newFakePool())
	base, err := imp.sandboxSnapshotBase()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o755) })
	if err := imp.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader(nil)); err == nil {
		t.Fatal("import staging")
	}

	tool := filepath.Join(t.TempDir(), "toolboxd")
	kernel := filepath.Join(t.TempDir(), "vmlinux")
	if err := os.WriteFile(tool, []byte("bin"), 0o755); err != nil || os.WriteFile(kernel, []byte("k"), 0o644) != nil {
		t.Fatal("bins")
	}
	helper := cov98Driver(t)
	helper.cfg.ToolboxBinaryPath = tool
	helper.cfg.Mkfs4Bin = "mkfs"
	helper.cfg.KernelImage = kernel
	prev := runHelperMkfs
	t.Cleanup(func() { runHelperMkfs = prev })
	runHelperMkfs = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		return nil, os.WriteFile(args[len(args)-2], []byte("img"), 0o644)
	}
	work := t.TempDir()
	helper.SetSpawner(func(cfg Config, id string) (VMMHandle, error) {
		run := filepath.Join(cfg.RunDir, id)
		if err := os.MkdirAll(run, 0o755); err != nil {
			return nil, err
		}
		return &fakeVMM{runDir: run}, nil
	})
	if _, err := helper.exportViaHelper(ctx, "sbexp", "img:1", work, func(string) error { return nil }); err == nil {
		t.Fatal("export disk")
	}

	run := t.TempDir()
	exp := New(Config{KernelImage: filepath.Join(t.TempDir(), "no-kernel"), UseJailer: true, NestedVirt: true}, nil)
	if err := exp.configureExportHelper(ctx, newFakeClient(), run, filepath.Join(t.TempDir(), "no-image"), filepath.Join(t.TempDir(), "no-disk")); err == nil {
		t.Fatal("export kernel")
	}
	exp.cfg.KernelImage = kernel
	if err := exp.configureExportHelper(ctx, newFakeClient(), run, filepath.Join(t.TempDir(), "no-image"), filepath.Join(t.TempDir(), "no-disk")); err == nil {
		t.Fatal("export image")
	}
	image := filepath.Join(t.TempDir(), "helper.ext4")
	if err := os.WriteFile(image, []byte("img"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := exp.configureExportHelper(ctx, newFakeClient(), run, image, filepath.Join(t.TempDir(), "missing-disk")); err == nil {
		t.Fatal("export disk copy")
	}
	disk := filepath.Join(t.TempDir(), "disk.ext4")
	if err := os.WriteFile(disk, []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	client := newFakeClient()
	if err := exp.configureExportHelper(ctx, &cov98SecondDrive{client}, run, image, disk); err == nil {
		t.Fatal("export disk drive")
	}

	rest := cov98Driver(t)
	snap := rest.sandboxSnapshotDir("sbrest")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sandboxSnapshotManifest{Version: 1, SandboxID: "sbrest", VsockCID: 3, SnapshotFormat: firecracker.SnapshotFormat("v1.0.0")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, sandboxSnapshotManifestName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, sandboxSnapshotRootfsFileName), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := newFakePool()
	pool.slots["sbrest"] = &TapSlot{TapName: "fctap0", GuestIP: "172.16.0.2", VsockCID: 3}
	rest.SetPool(pool)
	asFile := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(asFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rest.SetSpawner(func(Config, string) (VMMHandle, error) {
		return &fakeVMM{runDir: filepath.Join(asFile, "vm")}, nil
	})
	if _, err := rest.restoreSandboxSnapshot(ctx, "sbrest", "tok", nil); err == nil {
		t.Fatal("restore run dir")
	}
}

type cov98Conn struct {
	deadlineErr error
	writeErr    error
}

func (c *cov98Conn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *cov98Conn) Write([]byte) (int, error)   { return 0, c.writeErr }
func (c *cov98Conn) Close() error                { return nil }
func (c *cov98Conn) SetDeadline(time.Time) error { return c.deadlineErr }

type cov98Dial struct{ conn io.ReadWriteCloser }

func (d cov98Dial) Dial(context.Context, string, uint32, uint32) (io.ReadWriteCloser, error) {
	return d.conn, nil
}

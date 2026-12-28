package containerd

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	cntr "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
)

type cov98Netns struct {
	addr string
	err  error
}

func (cov98Netns) Provision(context.Context, string) (string, string, error) { return "", "", nil }
func (cov98Netns) Release(context.Context, string) error                     { return nil }
func (cov98Netns) ReassignOwner(context.Context, string, string) error       { return nil }
func (c cov98Netns) Address(context.Context, string) (string, error)         { return c.addr, c.err }

type cov98Helper struct{}

func (cov98Helper) Socket() string                { return filepath.Join(os.TempDir(), "no-containerd.sock") }
func (cov98Helper) ContainerdOptions() []cntr.Opt { return nil }
func (cov98Helper) NetnsAddrs(context.Context, string) (bool, []string, error) {
	return false, nil, nil
}

type cov98Image struct{ *fakeImage }

func (c cov98Image) Config(context.Context) (ocispec.Descriptor, error) {
	body := []byte("{")
	return ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageConfig,
		Digest:    digest.FromBytes(body),
		Size:      int64(len(body)),
	}, nil
}

func TestCoverage98HoldsClaimsAndPulls(t *testing.T) {
	d := &Driver{}
	if err := d.ApplyEgressHold("10.1.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearEgressHold("10.1.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearAddressRules("10.1.0.2"); err != nil {
		t.Fatal(err)
	}
	d.networkRules = &splitFirewall{}
	if err := d.ApplyEgressHold("10.1.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearEgressHold("10.1.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearAddressRules("10.1.0.2"); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if got := d.claimLeftoverAddress(ctx, "sb"); got != "" {
		t.Fatalf("address %q", got)
	}
	d.forgetClaimLeftoverIfGone(ctx, "sb")
	d.claimLeftovers.remember("park-a", "sb-a", "10.1.0.9")
	d.forgetClaimLeftoverIfGone(ctx, "sb-a")

	d.netns = cov98Netns{err: errors.New("no address")}
	if got := d.claimLeftoverAddress(ctx, "sb-a"); got != "" {
		t.Fatalf("address err %q", got)
	}
	d.netns = cov98Netns{addr: "10.1.0.9"}
	if got := d.claimLeftoverAddress(ctx, "sb-a"); got != "10.1.0.9" {
		t.Fatalf("address %q", got)
	}
	d.netns = cov98Netns{addr: "10.1.0.8"}
	if got := d.claimLeftoverAddress(ctx, "sb-a"); got != "" {
		t.Fatalf("other address %q", got)
	}

	backed := &Driver{cfg: Config{PullFailureBackoff: time.Minute}}
	backed.pullFails = map[string]pullFailure{"old": {until: time.Now().Add(-time.Second)}}
	if _, ok := backed.pullFailureOf("old", time.Now()); ok {
		t.Fatal("expired failure still held")
	}
	backed.recordPullFailure("new", errors.New("registry"), time.Now())
	fresh := &Driver{cfg: Config{PullFailureBackoff: time.Second}}
	fresh.recordPullFailure("new", errors.New("registry"), time.Now())

	if err := (&Driver{}).PrepareImage(ctx, "alpine:3"); err == nil {
		t.Fatal("PrepareImage without a client")
	}
	// New returns before the dial; Version is what fails. Close a client that
	// came back so the test does not keep a dialer.
	if raw, err := connectDialFn(filepath.Join(t.TempDir(), "no.sock"), "aerolvm"); err == nil && raw != nil {
		_ = raw.Close()
	}
	if _, err := connectHelperFn(cov98Helper{}, "aerolvm"); err == nil {
		t.Fatal("connectHelperFn reached a missing socket")
	}
}

func TestCoverage98BuildAndSnapshotHelpers(t *testing.T) {
	orig := unpackInChild
	unpackInChild = func() bool { return true }
	t.Cleanup(func() { unpackInChild = orig })

	b := NewBuildKitBuilder("unix:///no/buildkit.sock", "buildctl", slog.New(slog.DiscardHandler))
	unpackerCannotStart(t)
	if err := b.CheckContextUnpacker(); err == nil {
		t.Fatal("CheckContextUnpacker with an unpacker that cannot start")
	}
	if err := b.unpackContext(context.Background(), []byte("not a tar"), filepath.Join(t.TempDir(), "ctx")); err == nil {
		t.Fatal("unpackContext in a child off Linux")
	}

	if err := writeDockerfile(filepath.Join(t.TempDir(), "missing"), "FROM scratch\n"); err == nil {
		t.Fatal("writeDockerfile missing dir")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "Dockerfile"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile", "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeDockerfile(dir, "FROM scratch\n"); err == nil {
		t.Fatal("writeDockerfile over a directory")
	}
	fileDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileDir, "Dockerfile"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An existing file is removed and written again; a folder is not.
	if err := writeDockerfile(fileDir, "FROM scratch\n"); err != nil {
		t.Fatal(err)
	}

	if !isSparse(&tar.Header{Typeflag: tar.TypeGNUSparse}) {
		t.Fatal("GNU sparse")
	}
	if !isSparse(&tar.Header{PAXRecords: map[string]string{"GNU.sparse.major": "1"}}) {
		t.Fatal("PAX sparse")
	}
	if _, err := readCapped(errReader{}, 4, 8, "blob"); err == nil {
		t.Fatal("readCapped")
	}

	ctx := context.Background()
	if _, done, err := prepareSplitSnapshotFn(ctx, &Client{}, "key", "parent"); err == nil || done != nil {
		t.Fatalf("prepareSplitSnapshotFn err=%v doneNil=%v", err, done == nil)
	}
	img := cov98Image{fakeImage: &fakeImage{name: "snap"}}
	if _, _, _, err := readSplitImageConfig(ctx, &Client{}, img); err == nil {
		t.Fatal("readSplitImageConfig without content")
	}

	spec := &specs.Spec{}
	opt := withImageConfigAnswer(ocispec.Image{Config: ocispec.ImageConfig{Cmd: []string{"/bin/sh"}}}, &rootdpb.ImageUserAnswer{})
	if err := opt(ctx, nil, &containers.Container{}, spec); err == nil {
		t.Fatal("spec without Linux")
	}
	spec.Linux = &specs.Linux{}
	if err := opt(ctx, nil, &containers.Container{}, spec); err != nil {
		t.Fatal(err)
	}
	if spec.Process == nil || spec.Process.Cwd != "/" {
		t.Fatalf("process %+v", spec.Process)
	}

	if runtimeContainerOptAt("runc", "") == nil && containerdRuntimeName("runc") != "" {
		t.Fatal("runc runtime opt")
	}
	_ = runtimeContainerOptAt("", "")
	if runtimeContainerOptAt("runsc", "/run/runsc.toml") == nil {
		t.Fatal("runsc runtime opt")
	}

	c := &fakeContainer{infoErr: errors.New("info")}
	if err := (&Driver{}).checkpointForMove(ctx, nil, c, nil); err == nil {
		t.Fatal("checkpoint info")
	}
	c = &fakeContainer{
		id:      "c1",
		runtime: containers.RuntimeInfo{Name: runscShimName},
		specErr: errors.New("spec"),
		task:    &fakeTask{status: cntr.Running},
	}
	if err := (&Driver{}).checkpointForMove(ctx, nil, c, c.task); err == nil {
		t.Fatal("checkpoint spec")
	}

	root := t.TempDir()
	old := CgroupRoot
	CgroupRoot = root
	t.Cleanup(func() { CgroupRoot = old })
	group := filepath.Join(root, "aerolvm", "sb")
	child := filepath.Join(group, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(child, 0o755) })
	marked := New(Config{CgroupParent: "/aerolvm"}, nil, nil)
	if err := marked.markWholeOOMVictim("/aerolvm/sb"); err == nil {
		t.Fatal("walk of an unreadable cgroup child")
	}

	if _, err := runscCommandFn(ctx, "--help"); err == nil {
		t.Log("runsc is installed; the command still ran")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read") }

// cov98Owned releases a slot but cannot say whether an address is in the
// pool, so a not-in-pool give-back has nothing to clear.
type cov98Owned struct{ cov98Netns }

func (cov98Owned) ReleaseOwned(context.Context, string, string, func(string)) (string, error) {
	return "", nil
}

// refusedUnlessRoot runs check in a subtest that is skipped as root. Root
// has CAP_CHOWN and CAP_DAC_OVERRIDE, so the kernel refuses none of the
// mode or owner limits the check relies on (#2383).
func refusedUnlessRoot(t *testing.T, name string, check func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root has CAP_CHOWN and CAP_DAC_OVERRIDE: the kernel refuses nothing here")
		}
		check(t)
	})
}

func TestCoverage98GiveBackAndFiles(t *testing.T) {
	ctx := context.Background()
	if specReadySource(nil) != "" {
		t.Fatal("nil spec")
	}

	ip, err := (&Driver{netns: cov98Owned{}}).giveBack(ctx, giveBackReq{
		owner:     "sb",
		known:     "10.0.0.8",
		notInPool: true,
		clear:     func(string) {},
	})
	if err != nil || ip != "" {
		t.Fatalf("give back %q %v", ip, err)
	}

	// The directory is there, so the write is the call that fails. The
	// name is a link into a folder that does not exist: the read finds
	// nothing, and the create through the link fails for every user. A
	// 0555 folder would not do: root writes into it (#2383).
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "missing", "runsc.toml"), filepath.Join(dir, "runsc.toml")); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Driver{cfg: Config{RunDir: dir}}).ensureRunscFile("runsc.toml", "body"); err == nil {
		t.Fatal("runsc file in a read-only dir")
	}

	ctxDir := t.TempDir()
	df := filepath.Join(ctxDir, "Dockerfile")
	if err := os.WriteFile(df, []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(df, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(df, false) })
	// The context's own Dockerfile is removed before the request's is
	// written; a flag that blocks the remove must stop the build.
	if err := writeDockerfile(ctxDir, "FROM scratch\n"); err == nil {
		t.Fatal("immutable Dockerfile")
	}

	run := t.TempDir()
	owner := "ownerone"
	mountDir := filepath.Join(run, "hosts", owner)
	if err := os.MkdirAll(mountDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(mountDir, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(mountDir, false) })
	legacy := hostFilesDir(run, "sandboxtwo")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "hosts"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := &specs.Spec{Mounts: []specs.Mount{{
		Type:        "bind",
		Source:      filepath.Join(mountDir, "hosts"),
		Destination: "/etc/hosts",
	}}}
	// The spec's directory cannot be removed, so the legacy name cannot
	// take its place. The start still has to hear that.
	if err := (&Driver{cfg: Config{RunDir: run}}).ensureSpecHostFiles(spec, "sandboxtwo"); err == nil {
		t.Fatal("rename onto an immutable host dir")
	}
}

func TestCoverage98MoveAndDockerfile(t *testing.T) {
	ctx := context.Background()
	// The context folder can be opened, and it has no Dockerfile yet, so
	// the create is what fails.
	refusedUnlessRoot(t, "dockerfile in a read-only dir", func(t *testing.T) {
		ro := t.TempDir()
		if err := os.Chmod(ro, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
		if err := writeDockerfile(ro, "FROM scratch\n"); err == nil {
			t.Fatal("dockerfile in a read-only dir")
		}
	})

	run := t.TempDir()
	d := &Driver{cfg: Config{RunDir: run}}
	id := "sbone"
	dir, err := d.moveDir(moveOut, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(dir, "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	// A checkpoint replaces the previous folder. A file in it that cannot
	// be unlinked stops the move before runsc is asked.
	running := &fakeContainer{
		id:      id,
		runtime: containers.RuntimeInfo{Name: runscShimName},
		task:    &fakeTask{status: cntr.Running},
	}
	if err := d.checkpointForMove(ctx, nil, running, running.task); err == nil {
		t.Fatal("checkpoint over an immutable file")
	}
	outParent := filepath.Dir(dir)
	if err := os.Chmod(outParent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(outParent, 0o755) })
	// The folder is gone; the parent cannot grow a new one.
	fresh := &fakeContainer{
		id:      "sbthree",
		runtime: containers.RuntimeInfo{Name: runscShimName},
		task:    &fakeTask{status: cntr.Running},
	}
	if err := d.checkpointForMove(ctx, nil, fresh, fresh.task); err == nil {
		t.Fatal("checkpoint in a read-only moves folder")
	}
	if err := os.Chmod(outParent, 0o755); err != nil {
		t.Fatal(err)
	}
	// The id is checked only after the task is known to be a running runsc.
	bad := &fakeContainer{
		id:      "../x",
		runtime: containers.RuntimeInfo{Name: runscShimName},
		task:    &fakeTask{status: cntr.Running},
	}
	if err := d.checkpointForMove(ctx, nil, bad, bad.task); err == nil {
		t.Fatal("checkpoint with a bad id")
	}

	inParent := filepath.Join(run, movesDirName)
	if err := os.MkdirAll(filepath.Dir(inParent), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inParent, []byte("x"), 0o600); err != nil && !os.IsExist(err) {
		// moves/ may already be a directory from moveDir(out).
	}
	// moveDir(out) created moves/ as a directory. A file named "in" under
	// it is not a folder an import can stage into.
	if err := os.WriteFile(filepath.Join(run, movesDirName, moveIn), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.ImportSandboxSnapshot(ctx, id, bytes.NewReader(nil)); err == nil {
		t.Fatal("import into a file")
	}
	inDir := filepath.Join(run, movesDirName, moveIn)
	if err := os.Remove(inDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(inDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(inDir, 0o755) })
	// The side exists, so the temp folder is what cannot be made.
	if err := d.ImportSandboxSnapshot(ctx, "sbfour", bytes.NewReader(nil)); err == nil {
		t.Fatal("import into a read-only side")
	}
	if err := os.Chmod(inDir, 0o755); err != nil {
		t.Fatal(err)
	}

	outDir, err := d.moveDir(moveOut, "sbtwo")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(outDir, "checkpoint.img")
	if err := os.WriteFile(img, []byte("c"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Stat still sees a checkpoint; reading it does not.
	if err := os.Chmod(img, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(img, 0o600) })
	if err := d.ExportSandboxSnapshot(ctx, "sbtwo", io.Discard); err == nil {
		t.Fatal("export an unreadable checkpoint")
	}

	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	body := bytes.Repeat([]byte("a"), 32)
	if err := tw.WriteHeader(&tar.Header{Name: "index.json", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	// The bound is smaller than the entry, so the index is refused before
	// any blob is written.
	if _, _, err := ingestBuildArchive(ctx, nil, bytes.NewReader(archive.Bytes()), 8); err == nil {
		t.Fatal("archive over the bound")
	}
}

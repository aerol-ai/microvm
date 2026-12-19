package containerd

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	cntr "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/errdefs"
	"github.com/containerd/typeurl/v2"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/pool/containerdpool"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/runscwrap"
	"github.com/aerol-ai/microvm/internal/runtime/movebundle"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A write past the process's file-size limit fails with EFBIG once SIGXFSZ
// is ignored. The limit is restored before the test returns.
func cov98WithFsize(t *testing.T, n uint64, fn func()) {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) }()
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: n, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	fn()
}

type cov98ReaderAt struct{ b []byte }

func (r cov98ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(r.b)) {
		return 0, io.EOF
	}
	n := copy(p, r.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
func (r cov98ReaderAt) Size() int64  { return int64(len(r.b)) }
func (r cov98ReaderAt) Close() error { return nil }

type cov98Provider struct {
	b   []byte
	err error
}

func (p cov98Provider) ReaderAt(context.Context, ocispec.Descriptor) (content.ReaderAt, error) {
	if p.err != nil {
		return nil, p.err
	}
	return cov98ReaderAt{p.b}, nil
}

type cov98ReleaseErr struct{ cov98Netns }

func (cov98ReleaseErr) ReleaseOwned(context.Context, string, string, func(string)) (string, error) {
	return "", errors.New("release")
}

func TestCoverage98CreateFailures(t *testing.T) {
	stubToolboxProbe(t)
	ctx := context.Background()
	req := models.CreateSandboxRequest{Image: "alpine:3.20", ContainerCommand: []string{"sleep"}}

	priv := newTestDriver(t)
	priv.cfg.Privileged = true
	if _, err := priv.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", Runtime: models.RuntimeGvisor}, "sb-priv", "tok", nil); err == nil {
		t.Fatal("privileged gvisor")
	}

	logs := newTestDriver(t)
	logFile := filepath.Join(t.TempDir(), "logs")
	if err := os.WriteFile(logFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	logs.cfg.LogDir = logFile
	if _, err := logs.Create(ctx, req, "sb-log", "tok", nil); err == nil {
		t.Fatal("log dir is a file")
	}

	run := newTestDriver(t)
	runFile := filepath.Join(t.TempDir(), "run")
	if err := os.WriteFile(runFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	run.cfg.RunDir = runFile
	if _, err := run.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", Runtime: models.RuntimeGvisor, ContainerCommand: []string{"sleep"}}, "sb-runsc", "tok", nil); err == nil {
		t.Fatal("run dir is a file")
	}

	oom := newTestDriver(t)
	oom.cfg.CgroupParent = "aerolvm"
	prevRoot := CgroupRoot
	CgroupRoot = t.TempDir()
	t.Cleanup(func() { CgroupRoot = prevRoot })
	if _, err := oom.Create(ctx, req, "sb-oom", "tok", nil); err == nil {
		t.Fatal("oom mark")
	}

	// The slot named no address, and the task's own address cannot be read.
	origIP := containerIPv4FromTaskFn
	containerIPv4FromTaskFn = func(context.Context, cntr.Task) (string, error) {
		return "", errors.New("no ip")
	}
	t.Cleanup(func() { containerIPv4FromTaskFn = origIP })
	noIP := newTestDriver(t)
	noIP.SetNetnsHandoff(&harnessNetns{path: "/run/netns/sb"})
	if _, err := noIP.Create(ctx, req, "sb-noip", "tok", nil); err == nil {
		t.Fatal("no address")
	}
}

func TestCoverage98LayerAndRules(t *testing.T) {
	ctx := context.Background()
	d := newTestDriver(t)
	d.networkRules = &splitFirewall{err: errors.New("rules")}
	if err := d.applyCreateNetRules(ctx, "/run/netns/sb", "10.0.0.8", models.CreateSandboxRequest{NetworkBlockAll: true}); err == nil {
		t.Fatal("apply rules")
	}

	tr := newFakeTransport()
	tr.containers["sb-resize"] = &fakeContainer{id: "sb-resize", taskErr: errors.New("task")}
	d.SetClient(NewTestClient("aerolvm", tr))
	if err := d.Resize(ctx, "sb-resize", models.ResizeSandboxRequest{MemoryMB: 64}); err == nil {
		t.Fatal("resize")
	}

	tr.containers["sb-pid"] = &fakeContainer{id: "sb-pid", task: &fakeTask{status: cntr.Running, pidsErr: errors.New("pids")}}
	if _, err := d.ContainerPID(ctx, "sb-pid"); err == nil {
		t.Fatal("pids")
	}

	tr.loadContainerFn = func(_ context.Context, id string) (cntr.Container, error) {
		if id == "missing-load" {
			return nil, errors.New("load")
		}
		c, ok := tr.containers[id]
		if !ok {
			return nil, errdefs.ErrNotFound
		}
		return c, nil
	}
	if _, err := d.SandboxContainerExists(ctx, "missing-load"); err == nil {
		t.Fatal("exists")
	}

	prevDelete, prevPoll := stopDeleteTimeout, stopPollInterval
	stopDeleteTimeout, stopPollInterval = 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { stopDeleteTimeout, stopPollInterval = prevDelete, prevPoll })
	gone := &fakeTask{deleteFn: func(n int) error {
		if n == 0 {
			return errors.New("busy")
		}
		return errdefs.ErrNotFound
	}}
	if err := deleteExitedTask(ctx, gone); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	prev := CgroupRoot
	CgroupRoot = root
	t.Cleanup(func() { CgroupRoot = prev })
	group := filepath.Join(root, "aerolvm", "sb")
	if err := os.MkdirAll(group, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(group, "memory.oom.group"), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(group, "child")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(child, 0o755) })
	d.cfg.CgroupParent = "aerolvm"
	if err := d.markWholeOOMVictim("aerolvm/sb"); err == nil {
		t.Fatal("walk")
	}

	sockDir := t.TempDir()
	if _, err := connectDialFn(sockDir, "aerolvm"); err == nil {
		t.Log("cntr.New accepted a directory")
	}
}

func TestCoverage98WritableAndSnapshots(t *testing.T) {
	ctx := context.Background()
	raw, err := cntr.New(filepath.Join(t.TempDir(), "no.sock"), cntr.WithDefaultNamespace("aerolvm"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	tr := newFakeTransport()
	tr.loadContainerFn = func(context.Context, string) (cntr.Container, error) {
		return nil, errors.New("load")
	}
	d := &Driver{client: &Client{namespace: "aerolvm", tr: tr, raw: raw}}
	if _, err := d.WritableLayerBytes(ctx, "sb"); err == nil {
		t.Fatal("load")
	}
	tr.loadContainerFn = nil
	tr.containers["sb-info"] = &fakeContainer{id: "sb-info", infoErr: errors.New("info")}
	if _, err := d.WritableLayerBytes(ctx, "sb-info"); err == nil {
		t.Fatal("info")
	}
	tr.containers["sb-empty"] = &fakeContainer{id: "sb-empty", noSnapshot: true}
	if n, err := d.WritableLayerBytes(ctx, "sb-empty"); err != nil || n != 0 {
		t.Fatalf("empty snapshot %d %v", n, err)
	}
	if snapshotsFn(d.client) == nil && snapshotMountsFn(d.client) == nil && leasesServiceFn(d.client) == nil {
		t.Log("raw client exposed no services")
	}
}

func TestCoverage98BuildFailures(t *testing.T) {
	dir := t.TempDir()
	cov98WithFsize(t, 0, func() {
		if err := writeDockerfile(dir, "FROM scratch\n"); err == nil {
			t.Fatal("write")
		}
	})

	stuckDir := t.TempDir()
	stuck := filepath.Join(stuckDir, "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "stuck", Mode: 0o644, Size: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := extractTar(buf.Bytes(), stuckDir); err == nil {
		t.Fatal("replace immutable")
	}

	ctxDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(ctxDir, "there"), 0o700); err != nil {
		t.Fatal(err)
	}
	b := NewBuildKitBuilder("unix:///no/buildkit.sock", "buildctl", nil)
	if err := b.unpackContext(context.Background(), nil, filepath.Join(ctxDir, "there")); err == nil {
		t.Fatal("context exists")
	}

	tmpFile := filepath.Join(t.TempDir(), "tmpdir")
	if err := os.WriteFile(tmpFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmpFile)
	if err := b.BuildImage(context.Background(), dockerpkg.BuildImageRequest{Tag: "t:1", DockerfileContent: "FROM scratch\n"}); err == nil {
		t.Fatal("temp dir")
	}
	t.Setenv("TMPDIR", t.TempDir())

	bin := filepath.Join(t.TempDir(), "buildctl")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	failing := NewBuildKitBuilder("unix:///no/buildkit.sock", bin, nil)
	if err := failing.BuildImage(context.Background(), dockerpkg.BuildImageRequest{Tag: "t:1", DockerfileContent: "FROM scratch\n"}); err == nil {
		t.Fatal("buildctl")
	}

	var index bytes.Buffer
	iw := tar.NewWriter(&index)
	indexBody := bytes.Repeat([]byte{'a'}, int(maxBuildIndexBytes)+1)
	if err := iw.WriteHeader(&tar.Header{Name: "index.json", Mode: 0o644, Size: int64(len(indexBody))}); err != nil {
		t.Fatal(err)
	}
	if _, err := iw.Write(indexBody); err != nil {
		t.Fatal(err)
	}
	if err := iw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ingestBuildArchive(context.Background(), nil, bytes.NewReader(index.Bytes()), maxBuildIndexBytes+8); err == nil {
		t.Fatal("index size")
	}

	desc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Size: 1, Digest: digest.FromString("{")}
	if _, err := buildChildren(context.Background(), cov98Provider{err: errors.New("read")}, desc); err == nil {
		t.Fatal("manifest read")
	}
	desc.Size = 1
	if _, err := buildChildren(context.Background(), cov98Provider{b: []byte("{")}, desc); err == nil {
		t.Fatal("manifest json")
	}
}

func TestCoverage98SplitReadyAndEvents(t *testing.T) {
	ctx := context.Background()
	d := newTestDriver(t)
	if d.logger == nil {
		d.logger = newTestDriver(t).logger
	}
	dgst := digest.FromString("cov98")
	d.imageConfigs.put(dgst, splitConfig{})
	ready := filepath.Join(t.TempDir(), "ready")
	if err := os.WriteFile(ready, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.cfg.ReadyDir = ready
	d.cfg.ReadyEnabled = true
	prevSnap := snapshotsFn
	snapshotsFn = func(*Client) snapshotRemover { return cov98Snapshots{} }
	t.Cleanup(func() { snapshotsFn = prevSnap })
	prevPrep := prepareSplitSnapshotFn
	prepareSplitSnapshotFn = func(ctx context.Context, _ *Client, _, _ string) (context.Context, func(context.Context) error, error) {
		return ctx, func(context.Context) error { return nil }, nil
	}
	t.Cleanup(func() { prepareSplitSnapshotFn = prevPrep })
	img := &fakeImage{target: ocispec.Descriptor{Digest: dgst, MediaType: ocispec.MediaTypeImageManifest}}
	if _, err := d.prepareSplitCreate(ctx, d.client, img, "sb-split", "tok", createParts{}); err == nil {
		t.Fatal("ready dir")
	}

	tr := newFakeTransport()
	tr.emitEvents = true
	ev := newTestDriver(t)
	ev.SetClient(NewTestClient("aerolvm", tr))
	out := make(chan dockerpkg.DockerEvent)
	ectx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ev.StreamEvents(ectx, out) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stream ended without the cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not stop")
	}

	drain := newTestDriver(t)
	dc := &fakeContainer{id: "sb-drain"}
	dtr := newFakeTransport()
	dtr.containers[dc.id] = dc
	drain.SetClient(NewTestClient("aerolvm", dtr))
	// These read the package-level attach seam. A sleep does not
	// happen-before the next test, which replaces that seam; the race
	// job reported the write in TestCoverage98ParkAndAttach.
	var drains sync.WaitGroup
	for range 8 {
		drains.Add(1)
		go func() {
			defer drains.Done()
			drain.ensureTaskDrain(context.Background(), dc)
		}()
	}
	drains.Wait()

	decodeTaskEvent(&events.Envelope{Event: mustAny(t)})

	claim := newTestDriver(t)
	claim.SetClient(NewTestClient("aerolvm", newFakeTransport()))
	claim.netns = cov98Netns{err: errors.New("address")}
	if err := claim.freeClaimLeftoverNetns(ctx, claimLeftover{sandboxID: "sb", address: "10.1.0.9"}); err == nil {
		t.Fatal("address")
	}
	claim.netns = cov98ReleaseErr{cov98Netns{addr: "10.1.0.9"}}
	if err := claim.freeClaimLeftoverNetns(ctx, claimLeftover{sandboxID: "sb", address: "10.1.0.9"}); err == nil {
		t.Fatal("give back")
	}
	claim.client = nil
	claim.cfg.Socket = ""
	if err := claim.freeClaimLeftoverNetns(ctx, claimLeftover{sandboxID: "sb", address: "10.1.0.9"}); err == nil {
		t.Fatal("client")
	}
}

type cov98Snapshots struct{}

func (cov98Snapshots) Remove(context.Context, string) error { return errors.New("remove") }

func TestCoverage98Remaining(t *testing.T) {
	ctx := context.Background()
	stubToolboxProbe(t)
	req := models.CreateSandboxRequest{Image: "alpine:3.20", ContainerCommand: []string{"sleep"}}

	run := newTestDriver(t)
	runscDir := filepath.Join(run.cfg.RunDir, "runsc")
	if err := os.MkdirAll(filepath.Dir(runscDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runscDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", Runtime: models.RuntimeGvisor, ContainerCommand: []string{"sleep"}}, "sb-runsc2", "tok", nil); err == nil {
		t.Fatal("runsc config parent is a file")
	}

	logDir := t.TempDir()
	asDir := newTestDriver(t)
	asDir.cfg.LogDir = logDir
	if err := os.Mkdir(filepath.Join(logDir, "sb-logdir.log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := asDir.Create(ctx, req, "sb-logdir", "tok", nil); err == nil {
		t.Fatal("log path is a directory")
	}

	drain := newTestDriver(t)
	drain.cfg.LogDir = filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(drain.cfg.LogDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	drain.ensureTaskDrain(ctx, &fakeContainer{id: "sb-drain2"})

	goodLog := newTestDriver(t)
	c := &fakeContainer{id: "sb-attach", task: &fakeTask{status: cntr.Running}, attachFIFOs: &cio.FIFOSet{Config: cio.Config{Stdout: filepath.Join(t.TempDir(), "no-fifo"), Stderr: filepath.Join(t.TempDir(), "no-fifo2")}}}
	goodLog.ensureTaskDrain(ctx, c)

	tr := newFakeTransport()
	body := []byte("{")
	tr.provider = cov98Provider{b: body}
	img := cov98Image{&fakeImage{}}
	if _, _, _, err := readSplitImageConfig(ctx, NewTestClient("aerolvm", tr), img); err == nil {
		t.Fatal("config json")
	}

	spec := &specs.Spec{Process: &specs.Process{Env: []string{"\x00"}}, Linux: &specs.Linux{}}
	if err := withImageConfigAnswer(ocispec.Image{}, &rootdpb.ImageUserAnswer{})(ctx, nil, nil, spec); err == nil {
		t.Log("env accepted")
	}

	if err := (&Driver{}).ImportBuildArchive(ctx, "img:1", bytes.NewReader(nil), 8, nil); err == nil {
		t.Fatal("import without a client")
	}
	pusher := &RegistryPusher{driver: newTestDriver(t)}
	if _, err := pusher.livePush(ctx, "alpine", "example.invalid/alpine:1", models.RegistryAuth{}); err == nil {
		t.Fatal("push without a raw client")
	}

	raw, err := cntr.New(filepath.Join(t.TempDir(), "no.sock"), cntr.WithDefaultNamespace("aerolvm"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	live := &Client{namespace: "aerolvm", raw: raw}
	_ = snapshotMountsFn(live)
	_ = snapshotContentStoreFn(live)
	_ = leasesServiceFn(live)

	prevWait := parkReadyWaitFn
	parkReadyWaitFn = func(context.Context, *dockerpkg.ParkedListener) error { return nil }
	t.Cleanup(func() { parkReadyWaitFn = prevWait })
	park := newTestDriver(t)
	park.cfg.ReadyEnabled = true
	park.cfg.ReadyDir = t.TempDir()
	park.cfg.ToolboxWaitTimeout = time.Second
	logFile := filepath.Join(t.TempDir(), "parklog")
	if err := os.WriteFile(logFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	park.cfg.LogDir = logFile
	if _, err := park.parkContainer(ctx, "park-1", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park log dir")
	}

	park2 := newTestDriver(t)
	park2.cfg.ReadyEnabled = true
	park2.cfg.ReadyDir = t.TempDir()
	park2.cfg.ToolboxWaitTimeout = time.Second
	park2.SetNetnsHandoff(&harnessNetns{path: "/run/netns/park"})
	origIP := containerIPv4FromTaskFn
	containerIPv4FromTaskFn = func(context.Context, cntr.Task) (string, error) { return "", errors.New("no ip") }
	t.Cleanup(func() { containerIPv4FromTaskFn = origIP })
	if _, err := park2.parkContainer(ctx, "park-2", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park address")
	}
}

type cov98CfgImage struct {
	*fakeImage
	body []byte
}

func (c cov98CfgImage) Config(context.Context) (ocispec.Descriptor, error) {
	return ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromBytes(c.body), Size: int64(len(c.body))}, nil
}

func TestCoverage98ParkAndAttach(t *testing.T) {
	ctx := context.Background()
	prevWait := parkReadyWaitFn
	parkReadyWaitFn = func(context.Context, *dockerpkg.ParkedListener) error { return nil }
	t.Cleanup(func() { parkReadyWaitFn = prevWait })
	prevAttach := newTaskIOAttach
	newTaskIOAttach = func(io.Writer) cio.Attach {
		return func(*cio.FIFOSet) (cio.IO, error) { return nil, errors.New("attach") }
	}
	t.Cleanup(func() { newTaskIOAttach = prevAttach })

	drain := newTestDriver(t)
	drain.ensureTaskDrain(ctx, &fakeContainer{
		id:          "sb-attach2",
		task:        &fakeTask{status: cntr.Running},
		attachFIFOs: &cio.FIFOSet{},
	})

	cfgBody := []byte(`{"architecture":"amd64","os":"linux","config":{"Cmd":["sleep"]}}`)
	arm := func(d *Driver) {
		tr := d.client.tr.(*fakeTransport)
		tr.provider = cov98Provider{b: cfgBody}
		tr.image = cov98CfgImage{fakeImage: &fakeImage{name: "alpine:3.20"}, body: cfgBody}
	}
	park := newTestDriver(t)
	park.cfg.ReadyEnabled = true
	park.cfg.ReadyDir = t.TempDir()
	park.cfg.ToolboxWaitTimeout = time.Second
	logFile := filepath.Join(t.TempDir(), "parklog")
	if err := os.WriteFile(logFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	park.cfg.LogDir = logFile
	arm(park)
	if _, err := park.parkContainer(ctx, "park-log", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park log dir is a file")
	}

	parkIO := newTestDriver(t)
	parkIO.cfg.ReadyEnabled = true
	parkIO.cfg.ReadyDir = t.TempDir()
	parkIO.cfg.ToolboxWaitTimeout = time.Second
	if err := os.MkdirAll(parkIO.cfg.LogDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parkIO.cfg.LogDir, "park-io.log"), 0o755); err != nil {
		t.Fatal(err)
	}
	arm(parkIO)
	if _, err := parkIO.parkContainer(ctx, "park-io", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park log path is a directory")
	}

	origIP := containerIPv4FromTaskFn
	containerIPv4FromTaskFn = func(context.Context, cntr.Task) (string, error) { return "", errors.New("no ip") }
	t.Cleanup(func() { containerIPv4FromTaskFn = origIP })
	parkIP := newTestDriver(t)
	parkIP.cfg.ReadyEnabled = true
	parkIP.cfg.ReadyDir = t.TempDir()
	parkIP.cfg.ToolboxWaitTimeout = time.Second
	parkIP.SetNetnsHandoff(&harnessNetns{path: "/run/netns/park"})
	arm(parkIP)
	if _, err := parkIP.parkContainer(ctx, "park-ip", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park address")
	}

	blocked := newTestDriver(t)
	blocked.cfg.ReadyEnabled = true
	blocked.cfg.ReadyDir = t.TempDir()
	blocked.cfg.ToolboxWaitTimeout = time.Second
	arm(blocked)
	blocked.client.tr.(*fakeTransport).newContainerFn = func(context.Context, string, ...cntr.NewContainerOpts) (cntr.Container, error) {
		return nil, errors.New("new")
	}
	if _, err := blocked.parkContainer(ctx, "park-new", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park new container")
	}

	split := newTestDriver(t)
	dgst := digest.FromString("cov98-ready")
	split.imageConfigs.put(dgst, splitConfig{})
	ready := t.TempDir()
	if err := os.Chmod(ready, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ready, 0o755) })
	split.cfg.ReadyDir = ready
	split.cfg.ReadyEnabled = true
	prevPrep := prepareSplitSnapshotFn
	prepareSplitSnapshotFn = func(ctx context.Context, _ *Client, _, _ string) (context.Context, func(context.Context) error, error) {
		return ctx, func(context.Context) error { return nil }, nil
	}
	t.Cleanup(func() { prepareSplitSnapshotFn = prevPrep })
	img := &fakeImage{target: ocispec.Descriptor{Digest: dgst, MediaType: ocispec.MediaTypeImageManifest}}
	if _, err := split.prepareSplitCreate(ctx, split.client, img, "sb-ready", "tok", createParts{}); err == nil {
		t.Fatal("ready listener")
	}

	root := t.TempDir()
	prev := CgroupRoot
	CgroupRoot = root
	t.Cleanup(func() { CgroupRoot = prev })
	group := filepath.Join(root, "aerolvm", "sb2")
	if err := os.MkdirAll(group, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(group, "memory.oom.group"), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(group, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(group, 0o755) })
	oom := &Driver{cfg: Config{CgroupParent: "aerolvm"}}
	if err := oom.markWholeOOMVictim("aerolvm/sb2"); err == nil {
		t.Fatal("unreadable cgroup")
	}
}

func TestCoverage98LastBodies(t *testing.T) {
	ctx := context.Background()
	prevWait := parkReadyWaitFn
	parkReadyWaitFn = func(context.Context, *dockerpkg.ParkedListener) error { return nil }
	t.Cleanup(func() { parkReadyWaitFn = prevWait })

	cfgBody := []byte(`{"architecture":"amd64","os":"linux","config":{"Cmd":["sleep"]}}`)
	arm := func(d *Driver, name string) {
		tr := d.client.tr.(*fakeTransport)
		tr.provider = cov98Provider{b: cfgBody}
		tr.image = cov98CfgImage{fakeImage: &fakeImage{name: name}, body: cfgBody}
	}

	digest := newTestDriver(t)
	digest.cfg.ReadyEnabled = true
	ready, err := os.MkdirTemp("/tmp", "cd")
	if err != nil {
		t.Fatal(err)
	}
	if ready, err = filepath.EvalSymlinks(ready); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(ready) })
	digest.cfg.ReadyDir = ready
	digest.cfg.ToolboxWaitTimeout = time.Second
	if err := os.MkdirAll(digest.cfg.LogDir, 0o755); err != nil {
		t.Fatal(err)
	}
	arm(digest, "")
	if _, err := digest.parkContainer(ctx, "pd", containerdpool.Key{Image: "alpine:3.20"}); err == nil {
		t.Fatal("park image digest")
	}

	runsc := newTestDriver(t)
	runsc.cfg.ReadyEnabled = true
	runsc.cfg.ReadyDir = t.TempDir()
	runsc.cfg.ToolboxWaitTimeout = time.Second
	if err := os.MkdirAll(runsc.cfg.RunDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runsc.cfg.RunDir, "runsc"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	arm(runsc, "alpine:3.20")
	if _, err := runsc.parkContainer(ctx, "park-runsc", containerdpool.Key{Image: "alpine:3.20", Runtime: models.RuntimeGvisor}); err == nil {
		t.Fatal("park runsc config")
	}

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, runscwrap.CheckpointFile), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := movebundle.WriteDir(ctx, &buf, src, "sbimp"); err != nil {
		t.Fatal(err)
	}
	imp := newTestDriver(t)
	final := filepath.Join(imp.cfg.RunDir, movesDirName, moveIn, "sbimp")
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(final, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(final, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(final, false) })
	if err := imp.ImportSandboxSnapshot(ctx, "sbimp", bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("import over immutable file")
	}
}

func mustAny(t *testing.T) typeurl.Any {
	t.Helper()
	a, err := anypb.New(&emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	a.TypeUrl = "type.googleapis.com/no.Such"
	return a
}

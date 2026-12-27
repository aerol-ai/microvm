package wasm

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
	"golang.org/x/sys/unix"
)

// cov98Resolver is a non-nil resolver so RemoveImage gets past the
// "resolver not configured" check and into the path loop.
type cov98Resolver struct{ path string }

func (r cov98Resolver) Resolve(context.Context, string) (*wasmmod.ResolvedModule, error) {
	return &wasmmod.ResolvedModule{Path: r.path}, nil
}

func TestCoverage98ErrorBranches(t *testing.T) {
	d := New(Config{RunDir: t.TempDir()}, nil)

	// The second call is the one that matters: host dirs stay ready, so a
	// later create must not mkdir again.
	if err := d.ensureHostDirs(); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureHostDirs(); err != nil {
		t.Fatal(err)
	}
	if err := closeRunDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("close missing run dir")
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := closeRunDir(file); err == nil {
		t.Fatal("close file run dir")
	}

	// A canceled exec of a live instance is refused before it dials.
	d.mu.Lock()
	d.byID["sb"] = &sandboxInstance{sandboxID: "sb"}
	d.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.execSandbox(ctx, "sb", models.ExecRequest{}); err == nil {
		t.Fatal("canceled exec")
	}

	// A resident instance with no context still has to be asked whether it
	// is loaded; a missing socket is a stopped instance.
	sock := filepath.Join(t.TempDir(), "gone.sock")
	if out := d.refreshWorkerInstanceState(nil, "resident", &sandboxInstance{
		socketPath: sock, fromResidentHost: true,
	}); out != nil && out.socketPath == sock && out.status == models.SandboxStatusStarted {
		t.Fatal("resident still started")
	}

	// An empty entry export is the module's _start.
	inst := &sandboxInstance{sandboxID: "guest", runGeneration: 1}
	d.startGuestEntryAsync(inst, &recordingWorkerClient{})
	time.Sleep(30 * time.Millisecond)

	// A listener that is actually up: the stubbed guestListening in other
	// tests never dials, so the close stays uncovered.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	if !guestListening(port) {
		t.Fatal("guestListening")
	}
	// An empty host is this machine, not a dial of "".
	if err := d.waitGuestListenReady("", port); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	hid := filepath.Join(root, "hid")
	if err := os.Mkdir(hid, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hid, 0o755) })
	// WalkDir reports the unreadable child and keeps going: one directory
	// the worker cannot read must not fail the whole handoff.
	if err := chownTree(root, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}

	refusedUnlessRoot(t, "copy of an unreadable child", func(t *testing.T) {
		src := t.TempDir()
		sub := filepath.Join(src, "sub")
		if err := os.Mkdir(sub, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })
		if err := copyDir(src, filepath.Join(t.TempDir(), "dst")); err == nil {
			t.Fatal("copy of an unreadable child")
		}
	})

	parent := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
	// The parent exists but cannot take a new directory.
	refusedUnlessRoot(t, "stage in a read-only parent", func(t *testing.T) {
		if err := os.Chmod(parent, 0o555); err != nil {
			t.Fatal(err)
		}
		if _, err := d.stageCheckpoint(filepath.Join(parent, "out")); err == nil {
			t.Fatal("stage in a read-only parent")
		}
	})
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(parent, checkpointStageName)
	if err := os.Mkdir(stuck, 0o700); err != nil {
		t.Fatal(err)
	}
	// An immutable staging folder cannot be cleared for a new checkpoint.
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if _, err := d.stageCheckpoint(filepath.Join(parent, "out")); err == nil {
		t.Fatal("stage over an immutable folder")
	}

	stageParent := filepath.Join(t.TempDir(), "stage")
	if err := os.Mkdir(stageParent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.promoteCheckpoint(filepath.Join(stageParent, "missing"), filepath.Join(t.TempDir(), "final")); err == nil {
		t.Fatal("promote missing")
	}
	snap := filepath.Join(t.TempDir(), "sdir", "snap")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "a"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(t.TempDir(), "final")
	if err := os.WriteFile(final, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(final, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(final, false) })
	// The published snapshot is replaced only after the stage is ours;
	// a flag that blocks that replace must surface.
	if err := d.promoteCheckpoint(snap, final); err == nil {
		t.Fatal("promote onto immutable")
	}

	owned := New(Config{Worker: worker.Confinement{UID: 1, GID: 1}}, nil)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "one"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	// The file is ours, and neither the worker uid nor the passed euid is:
	// 0 is not ours unless the test runs as root, and then 2 is not.
	notOurs := 0
	if os.Geteuid() == 0 {
		notOurs = 2
	}
	if err := owned.copyCheckpointFile(dfd, "one", filepath.Join(t.TempDir(), "out"), notOurs); err == nil {
		t.Fatal("checkpoint owner")
	}

	cache := t.TempDir()
	vdir := filepath.Join(cache, "wazero-v")
	if err := os.Mkdir(vdir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = fileflag.Set(vdir, false)
		_ = os.Chmod(vdir, 0o755)
	})
	// chmod of an immutable directory fails, and mode 0 then fails the read.
	if err := fileflag.Set(vdir, true); err != nil {
		t.Skip(err.Error())
	}
	if err := sealShared(cache); err == nil {
		t.Fatal("seal immutable")
	}

	stage := t.TempDir()
	ver := filepath.Join(stage, "v1")
	if err := os.Mkdir(ver, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ver, 0o755) })
	refusedUnlessRoot(t, "publish unreadable version", func(t *testing.T) {
		if err := publishShared(stage, t.TempDir()); err == nil {
			t.Fatal("publish unreadable version")
		}
	})

	mods := t.TempDir()
	ref := strings.Repeat("ab", 32)
	artifact := filepath.Join(mods, ref)
	if err := os.WriteFile(artifact, []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(artifact, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(artifact, false) })
	rd := New(Config{ModulesDir: mods}, nil)
	rd.resolver = cov98Resolver{}
	if err := rd.RemoveImage(context.Background(), ref); err == nil {
		t.Fatal("remove immutable artifact")
	}
	rd.resolver = cov98Resolver{}
	if err := rd.RemoveImage(context.Background(), "name"); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(outside, []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	rd.resolver = cov98Resolver{path: outside}
	if err := rd.RemoveImage(context.Background(), "name"); err != nil {
		t.Fatal(err)
	}

	k := &interpKernel{exited: make(chan struct{})}
	close(k.exited)
	if err := k.exitedEarly(); err == nil {
		t.Fatal("exited early")
	}
	k = &interpKernel{exited: make(chan struct{}), exit: &StreamExit{ExitCode: 2}}
	close(k.exited)
	if err := k.exitedEarly(); err == nil {
		t.Fatal("exited early with a code")
	}

	follow := &logFollower{wake: make(chan struct{}, 1)}
	cmd := &sessionCommand{id: "c", followers: map[*logFollower]struct{}{follow: {}}}
	sess := &session{
		commands:   map[string]*sessionCommand{"c": cmd, "run": {id: "run", state: commandRunning}},
		order:      []*sessionCommand{{id: "run", state: commandRunning}, cmd},
		unfinished: 1,
	}
	set := &sessionSet{}
	set.drop(sess, cmd)
	if !follow.ended {
		t.Fatal("follower not ended")
	}
	finished := &sessionCommand{id: "done", state: commandFinished}
	kept := &session{
		commands: map[string]*sessionCommand{"run": {id: "run", state: commandRunning}, "done": finished},
		order:    []*sessionCommand{{id: "run", state: commandRunning}, finished},
	}
	set.forgetOldestFinishedLocked(kept)
	if set.growLocked(8) != 0 {
		t.Fatal("grow with no budget")
	}
}

func TestCoverage98MoreBranches(t *testing.T) {
	// Two creates can pass the first ready check together; the one that
	// waits out the other's mkdir must stop at the check inside the lock.
	dir := t.TempDir()
	raced := New(Config{RunDir: dir}, nil)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := raced.ensureHostDirs(); err != nil {
				t.Error(err)
			}
		}()
	}
	close(start)
	wg.Wait()

	// Workers own the run dir, so it is closed to them. A flag that blocks
	// that chmod must fail the create rather than leave the dir open.
	closed := t.TempDir()
	if err := os.MkdirAll(filepath.Join(closed, recordsDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(closed, socketsDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(closed, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(closed, false) })
	owned := New(Config{RunDir: closed, Worker: worker.Confinement{UID: 1, GID: 1}}, nil)
	if err := owned.ensureHostDirs(); err == nil {
		t.Fatal("close an immutable run dir")
	}

	if !(&Driver{}).claimWorker(context.Background(), "", instanceRecord{}) {
		// not in the pending set
	} else {
		t.Fatal("claimed a worker that was not pending")
	}

	recDir := t.TempDir()
	logged := New(Config{RunDir: recDir}, slog.New(slog.DiscardHandler))
	if err := logged.ensureHostDirs(); err != nil {
		t.Fatal(err)
	}
	records := filepath.Join(recDir, recordsDirName)
	if err := os.Chmod(records, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(records, 0o755) })
	// The record is best-effort: a directory that cannot take the temp
	// file is logged, and the sandbox still runs.
	logged.recordInstance(&sandboxInstance{sandboxID: "sb-1"})

	dest := filepath.Join(t.TempDir(), "rec")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	// A directory where the record should be cannot be replaced by the rename.
	if err := writeFileAtomic(dest, map[string]int{"a": 1}); err == nil {
		t.Fatal("rename onto a directory")
	}
	if err := writeFileAtomic(filepath.Join(t.TempDir(), "missing", "rec"), map[string]int{"a": 1}); err == nil {
		t.Fatal("record in a missing directory")
	}

	src := t.TempDir()
	hidden := filepath.Join(src, "secret")
	if err := os.WriteFile(hidden, []byte("x"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o644) })
	if err := copyDir(src, filepath.Join(t.TempDir(), "copied")); err == nil {
		t.Fatal("copy an unreadable file")
	}

	k := &interpKernel{}
	k.stderr(bytesRepeat(interpreterStderrTail + 8))

	d := New(Config{}, nil)
	d.SetWorkerClientFactory(func(string) WorkerClient { return &recordingWorkerClient{} })
	d.mu.Lock()
	d.byID["sb-1"] = &sandboxInstance{
		sandboxID: "sb-1", status: models.SandboxStatusStarted, socketPath: "/tmp/none.sock",
	}
	d.byID["nil"] = nil
	d.mu.Unlock()
	// A tick that moved nothing is not a counter to publish.
	_ = d.DrainNetworkByteCounters()
	if _, err := d.ListManaged(context.Background()); err != nil {
		t.Fatal(err)
	}
	// No deadline on the caller's context: the probe bounds itself.
	_ = d.refreshWorkerInstanceState(nil, "plain", &sandboxInstance{socketPath: filepath.Join(t.TempDir(), "no.sock")})

	parent := t.TempDir()
	staged := filepath.Join(parent, "snap")
	if err := os.Mkdir(staged, 0); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(staged, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() {
		_ = fileflag.Set(staged, false)
		_ = os.Chmod(staged, 0o755)
	})
	if err := d.promoteCheckpoint(staged, filepath.Join(t.TempDir(), "final")); err == nil {
		t.Fatal("promote an immutable stage")
	}

	cache := t.TempDir()
	cd := New(Config{CompileCacheDir: cache}, nil)
	stageRoot := filepath.Join(cache, sharedStageName)
	if err := os.Mkdir(stageRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stageRoot, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stageRoot, false) })
	if err := cd.compileShared(context.Background(), filepath.Join(t.TempDir(), "m.wasm"), "abc"); err == nil {
		t.Fatal("compile into an immutable stage")
	}

	modules := t.TempDir()
	stage := filepath.Join(modules, "sb-1", checkpointStageName)
	snap := filepath.Join(stage, "mem.snap")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stage, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stage, 0o755) })
	out := New(Config{ModulesDir: modules}, nil)
	// The copy is made in the staging folder. One the process cannot write
	// fails before any file is published.
	if err := out.copyOutCheckpoint(snap, filepath.Join(modules, "sb-1", "out")); err == nil {
		t.Fatal("copy out of a read-only stage")
	}

	plain := New(Config{}, nil)
	if err := plain.SyncGuestListenPorts(context.Background(), "missing", nil); err == nil {
		t.Fatal("sync missing")
	}
	if err := plain.guestHTTPProxy("missing", 80, nil, nil); err == nil {
		t.Fatal("proxy missing")
	}
	if _, err := plain.Start(context.Background(), "missing"); err == nil {
		t.Fatal("start missing")
	}
	if err := plain.Stop(context.Background(), "missing"); err == nil {
		t.Fatal("stop missing")
	}

	// A split driver is not root here, so handing the stage to the worker
	// uid fails and the stage is removed rather than left for the worker.
	split := New(Config{HelperSockets: "/no/helper", Worker: worker.Confinement{UID: 1, GID: 1}}, nil)
	if _, err := split.stageCheckpoint(filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("stage for a worker uid")
	}

	shared := t.TempDir()
	marker := filepath.Join(shared, sharedMarkerName("abc"))
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeSharedMarker(shared, "abc", []string{"v/a"}); err == nil {
		t.Fatal("marker rename onto a directory")
	}

	cp := t.TempDir()
	if err := os.WriteFile(filepath.Join(cp, "config.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	destFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(destFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := plain.MigrateSandbox(context.Background(), &models.Sandbox{ID: "sb-1", CheckpointPath: cp}, destFile); err == nil {
		t.Fatal("migrate onto a file")
	}

	cache2 := t.TempDir()
	compiler := New(Config{CompileCacheDir: cache2}, nil)
	compiler.precompile = func(_ context.Context, stage, _ string) error {
		v := filepath.Join(stage, "v1")
		if err := os.Mkdir(v, 0); err != nil {
			return err
		}
		return fileflag.Set(v, true)
	}
	if err := compiler.compileShared(context.Background(), "m.wasm", "abc"); err == nil {
		t.Fatal("seal an immutable compile")
	}
	// The stage sweep and the compile's own cleanup both have to drop the flag.
	t.Cleanup(func() {
		_ = filepath.Walk(cache2, func(path string, _ os.FileInfo, _ error) error {
			_ = fileflag.Set(path, false)
			_ = os.Chmod(path, 0o755)
			return nil
		})
	})

	cache3 := t.TempDir()
	publisher := New(Config{CompileCacheDir: cache3}, nil)
	pubShared := publisher.sharedCacheDir()
	publisher.precompile = func(_ context.Context, stage, _ string) error {
		v := filepath.Join(stage, "v1")
		if err := os.Mkdir(v, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(v, "a"), []byte("a"), 0o644); err != nil {
			return err
		}
		// A file where the version directory must go: the sealed entry
		// cannot be renamed into it.
		return os.WriteFile(filepath.Join(pubShared, "v1"), []byte("x"), 0o644)
	}
	if err := publisher.compileShared(context.Background(), "m.wasm", "abc"); err == nil {
		t.Fatal("publish onto a file")
	}
}

func bytesRepeat(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return b
}

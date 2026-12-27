package wasm

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime/wasm/toolhost"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
	"golang.org/x/sys/unix"
)

// A FileInfo whose Sys is not a Stat_t: fileIDs must refuse it rather than
// panic, because os.Root can hand back an info the host stat did not fill.
type cov98Info struct{}

func (cov98Info) Name() string       { return "x" }
func (cov98Info) Size() int64        { return 0 }
func (cov98Info) Mode() fs.FileMode  { return 0 }
func (cov98Info) ModTime() time.Time { return time.Time{} }
func (cov98Info) IsDir() bool        { return false }
func (cov98Info) Sys() any           { return "not a stat" }

type cov98Sup struct{}

func (cov98Sup) Ensure(context.Context, string, string) error { return nil }
func (cov98Sup) Stop(string) error                            { return nil }

type cov98Resolve struct{ path string }

func (c cov98Resolve) Resolve(context.Context, string) (*wasmmod.ResolvedModule, error) {
	return &wasmmod.ResolvedModule{Path: c.path}, nil
}

func TestCoverage98WorkerFSAndSeams(t *testing.T) {
	if _, _, _, ok := fileIDs(cov98Info{}); ok {
		t.Fatal("fileIDs accepted a non-stat")
	}
	if err := chownTree(filepath.Join(t.TempDir(), "missing"), 1, 1); err == nil {
		t.Fatal("chownTree of a missing dir")
	}
	// Chown to another uid fails for a non-root test, which is the branch
	// that aborts the walk at the tree root.
	refusedUnlessRoot(t, "chownTree to another uid", func(t *testing.T) {
		tree := t.TempDir()
		if err := os.WriteFile(filepath.Join(tree, "f"), []byte("a"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("f", filepath.Join(tree, "link")); err != nil {
			t.Fatal(err)
		}
		if err := chownTree(tree, 1, 1); err == nil {
			t.Fatal("chownTree to another uid")
		}
	})

	log := slog.New(slog.DiscardHandler)
	owned := New(Config{Worker: worker.Confinement{UID: 1, GID: 1}, RunDir: t.TempDir()}, log)
	refusedUnlessRoot(t, "ensureWorkDir to another uid", func(t *testing.T) {
		work := filepath.Join(t.TempDir(), "work")
		if err := os.Mkdir(work, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := owned.ensureWorkDir(work); err == nil {
			t.Fatal("ensureWorkDir handed a tree to another uid")
		}
	})

	parentFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(parentFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := owned.stageCheckpoint(filepath.Join(parentFile, "mem.snap")); err == nil {
		t.Fatal("stageCheckpoint under a file")
	}
	staged, err := (&Driver{}).stageCheckpoint(filepath.Join(t.TempDir(), "id", "mem.snap"))
	if err != nil || staged == "" {
		t.Fatal(err)
	}
	refusedUnlessRoot(t, "stageCheckpoint chown", func(t *testing.T) {
		if _, err := owned.stageCheckpoint(filepath.Join(t.TempDir(), "owned", "mem.snap")); err == nil {
			t.Fatal("stageCheckpoint chown")
		}
	})
	if err := owned.promoteCheckpoint(filepath.Join(t.TempDir(), "gone", "mem.snap"), filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("promoteCheckpoint of a missing stage")
	}

	cacheFile := filepath.Join(t.TempDir(), "cache-file")
	if err := os.WriteFile(cacheFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	slotD := New(Config{CompileCacheDir: cacheFile, Worker: worker.Confinement{UID: 1, GID: 1}}, log)
	if got := slotD.SlotCompileCache(t.TempDir()); got != "" {
		t.Fatalf("SlotCompileCache = %q", got)
	}
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "slot"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The owner file is a directory, so the marker write fails and the
	// slot compiles without a cache.
	slotOK := New(Config{CompileCacheDir: home}, log)
	slotDir := t.TempDir()
	owner := filepath.Join(home, slotCachesName, shortHash(slotDir))
	if err := os.MkdirAll(owner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(owner, slotCacheOwnerFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := slotOK.SlotCompileCache(slotDir); got != "" {
		t.Fatalf("SlotCompileCache with a directory marker = %q", got)
	}
	refusedUnlessRoot(t, "prepareCompileCache to another uid", func(t *testing.T) {
		if got := owned.prepareCompileCache(filepath.Join(t.TempDir(), "prep")); got != "" {
			t.Fatalf("prepareCompileCache = %q", got)
		}
	})

	_ = wazeroVersion()
	var nilD *Driver
	nilD.seedNetworkPolicy("sb", nil, nil, false)
	(&Driver{}).seedNetworkPolicy("sb", nil, nil, false)
	if got := (&Driver{}).refreshWorkerInstanceState(context.Background(), "sb", nil); got != nil {
		t.Fatal(got)
	}
	if got := (&Driver{}).refreshWorkerInstanceState(nil, "sb", &sandboxInstance{}); got == nil || got.socketPath != "" {
		t.Fatalf("refresh = %+v", got)
	}

	if _, _, err := (&Driver{}).checkpointSandbox(context.Background(), nil, false); err == nil {
		t.Fatal("nil sandbox checkpoint")
	}
	if wasmExecArgs("   ", []string{"fb"}) == nil {
		t.Fatal("empty command")
	}
	if args := wasmExecArgs("echo hi", nil); len(args) != 2 {
		t.Fatalf("args %v", args)
	}

	a := workerClientAdapter{client: worker.NewClient(filepath.Join(t.TempDir(), "no.sock"))}
	if err := a.SetEgressPolicy("sb", nil, nil, false); err == nil {
		t.Fatal("SetEgressPolicy dialed a missing socket")
	}
	if _, err := a.EgressLearned("sb"); err == nil {
		t.Fatal("EgressLearned dialed a missing socket")
	}
	if _, err := a.StartExec(context.Background(), "sb", worker.ExecStartPayload{}); err == nil {
		t.Fatal("StartExec")
	}
	if _, st, err := a.FollowEntrypoint(context.Background(), "sb"); err == nil || st != nil {
		t.Fatalf("FollowEntrypoint st=%v err=%v", st, err)
	}

	d := New(Config{ResidentHostEnabled: true}, log)
	d.prewarmResolved(context.Background(), "ref", &wasmmod.ResolvedModule{})
	d.SetResidentHostSupervisor(cov98Sup{})
	d.prewarmResolved(context.Background(), "ref", &wasmmod.ResolvedModule{})
}

func TestCoverage98CopyAndRemove(t *testing.T) {
	if err := copyDir(filepath.Join(t.TempDir(), "missing"), t.TempDir()); err == nil {
		t.Fatal("copyDir missing")
	}
	src := t.TempDir()
	sub := filepath.Join(src, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "f"), []byte("body"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Owner cannot read a 000 directory, so the copy fails at the listing
	// after the destination exists.
	refusedUnlessRoot(t, "copyDir of an unreadable tree", func(t *testing.T) {
		if err := os.Chmod(src, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(src, 0o700) })
		if err := copyDir(src, filepath.Join(t.TempDir(), "dst")); err == nil {
			t.Fatal("copyDir of an unreadable tree")
		}
	})
	if err := os.Chmod(src, 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "copied")
	if err := copyDir(src, dst); err != nil {
		t.Fatal(err)
	}
	// A destination that is a directory makes the file copy fail.
	if err := copyFile(filepath.Join(sub, "f"), dst); err == nil {
		t.Fatal("copyFile onto a directory")
	}

	mod := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := New(Config{ModulesDir: mod}, nil)
	d.resolver = cov98Resolve{path: outside}
	if err := d.RemoveImage(context.Background(), ""); err == nil {
		t.Fatal("empty ref")
	}
	if err := d.RemoveImage(context.Background(), "not-under-modules"); err != nil {
		t.Fatal(err)
	}
	if pathUnderDir("", outside) || pathUnderDir(mod, "") {
		t.Fatal("pathUnderDir empty")
	}
	if pathUnderDir(mod, outside) {
		t.Fatal("pathUnderDir escaped")
	}

	s := &sessionSet{}
	if err := s.goneError(); !errors.Is(err, toolhost.ErrSessionNotFound) {
		t.Fatalf("open goneError = %v", err)
	}
	s.closed = true
	if err := s.goneError(); !errors.Is(err, toolhost.ErrSessionStopped) {
		t.Fatalf("closed goneError = %v", err)
	}
}

func TestCoverage98SharedAndCheckpoint(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	cache := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(cache, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := New(Config{CompileCacheDir: cache}, log)
	if err := d.compileShared(context.Background(), filepath.Join(t.TempDir(), "m.wasm"), "abc"); err == nil {
		t.Fatal("compileShared under a file")
	}

	stage := t.TempDir()
	ver := filepath.Join(stage, "v1")
	if err := os.Mkdir(ver, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ver, 0o700) })
	if err := os.WriteFile(filepath.Join(stage, "note"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(t.TempDir(), "shared-file")
	if err := os.WriteFile(shared, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := publishShared(stage, shared); err == nil {
		t.Fatal("publishShared into a file")
	}
	if _, err := sharedEntries(filepath.Join(t.TempDir(), "no-stage")); err == nil {
		t.Fatal("sharedEntries missing")
	}
	realShared := t.TempDir()
	if err := os.Mkdir(filepath.Join(realShared, "v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	// v1 is mode 0, so listing it fails and the publish records the error.
	refusedUnlessRoot(t, "publishShared unreadable version", func(t *testing.T) {
		if err := publishShared(stage, realShared); err == nil {
			t.Fatal("publishShared unreadable version")
		}
	})
	if err := os.Chmod(ver, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := sharedEntries(stage); err != nil {
		t.Fatal(err)
	}
	if err := sealShared(filepath.Join(t.TempDir(), "missing-seal")); err == nil {
		t.Fatal("sealShared missing")
	}

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "skip.tmp"), []byte("t"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "open"), []byte("o"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(src, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(src, "sealed")
	if err := os.WriteFile(sealed, []byte("s"), 0o444); err != nil {
		t.Fatal(err)
	}
	owner := t.TempDir()
	plain := New(Config{}, log)
	if err := plain.sharedLinkInto(filepath.Join(t.TempDir(), "no-src"), owner, "v"); err == nil {
		t.Fatal("sharedLinkInto missing src")
	}
	if err := plain.sharedLinkInto(src, filepath.Join(t.TempDir(), "no-owner"), "v"); err == nil {
		t.Fatal("sharedLinkInto missing owner")
	}
	refusedUnlessRoot(t, "shareAt to another gid", func(t *testing.T) {
		split := New(Config{HelperSockets: t.TempDir(), Worker: worker.Confinement{UID: 1, GID: 1}}, log)
		if err := split.sharedLinkInto(src, owner, "v"); err == nil {
			t.Fatal("shareAt to another gid")
		}
	})
	_ = os.RemoveAll(filepath.Join(owner, "v"))
	refusedUnlessRoot(t, "fchownat to another uid", func(t *testing.T) {
		owned := New(Config{Worker: worker.Confinement{UID: 1, GID: 1}}, log)
		if err := owned.sharedLinkInto(src, owner, "w"); err == nil {
			t.Fatal("fchownat to another uid")
		}
	})
	// A file where the version folder should be is not EEXIST.
	if err := os.WriteFile(filepath.Join(owner, "filever"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := plain.sharedLinkInto(src, owner, "filever"); err == nil {
		t.Fatal("mkdirat onto a file")
	}
	refusedUnlessRoot(t, "link into a read-only version folder", func(t *testing.T) {
		ro := t.TempDir()
		if err := os.Mkdir(filepath.Join(ro, "v"), 0o500); err != nil {
			t.Fatal(err)
		}
		if err := plain.sharedLinkInto(src, ro, "v"); err == nil {
			t.Fatal("link into a read-only version folder")
		}
	})

	mod := t.TempDir()
	cd := New(Config{ModulesDir: mod, Worker: worker.Confinement{UID: os.Geteuid(), GID: os.Getegid()}}, log)
	if err := cd.copyOutCheckpoint("/etc", filepath.Join(mod, "m")); err == nil {
		t.Fatal("checkpoint outside modules")
	}
	stageDir := filepath.Join(mod, "id", checkpointStageName)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(mod, "no-parent", "id", "mem.snap")
	if err := cd.copyOutCheckpoint(filepath.Join(stageDir, "mem.snap"), final); err == nil {
		t.Fatal("rename into a missing parent")
	}

	dir := t.TempDir()
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cd.copyCheckpointFile(dfd, "missing", filepath.Join(t.TempDir(), "o"), os.Geteuid()); err == nil {
		t.Fatal("missing checkpoint file")
	}
	if err := cd.copyCheckpointFile(dfd, "sub", filepath.Join(t.TempDir(), "o"), os.Geteuid()); err == nil {
		t.Fatal("directory checkpoint file")
	}
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(a, []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Fatal(err)
	}
	if err := cd.copyCheckpointFile(dfd, "a", filepath.Join(t.TempDir(), "o"), os.Geteuid()); err == nil {
		t.Fatal("hardlinked checkpoint file")
	}
	one := filepath.Join(dir, "one")
	if err := os.WriteFile(one, []byte("z"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "dest")
	if err := os.WriteFile(dest, []byte("already"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cd.copyCheckpointFile(dfd, "one", dest, os.Geteuid()); err == nil {
		t.Fatal("copy onto an existing file")
	}
	if err := cd.copyCheckpointFile(dfd, "one", filepath.Join(t.TempDir(), "fresh"), os.Geteuid()); err != nil {
		t.Fatal(err)
	}
}

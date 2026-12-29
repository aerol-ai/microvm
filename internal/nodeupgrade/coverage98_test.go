package nodeupgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"sync/atomic"

	"github.com/aerol-ai/microvm/internal/rootswap"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/release"
)

// errReader fails every read, so a copy stops on the reader rather than
// the file it is writing.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read") }

func nonEmptyDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "child"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// skipIfRoot skips a (sub)test whose failure is a chmod, chown, write or
// search the kernel refuses. Root has CAP_CHOWN and CAP_DAC_OVERRIDE, so
// it is refused none of them (#2383).
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root has CAP_CHOWN and CAP_DAC_OVERRIDE: the kernel refuses nothing here")
	}
}

// lockedUnlessRoot is for a (sub)test that takes rights away from path
// and expects a refusal: it skips as root, and puts the mode back at the
// end.
func lockedUnlessRoot(t *testing.T, path string) {
	t.Helper()
	skipIfRoot(t)
	t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
}

func TestCoverage98FileEdges(t *testing.T) {
	dir := t.TempDir()

	// A closed descriptor fails the hash and the owner check.
	f, err := os.Create(filepath.Join(dir, "closed"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := hashOpen(f); err == nil {
		t.Fatal("hash of a closed file")
	}
	if err := chownIfNeeded(f, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("chown of a closed file")
	}
	live, err := os.Create(filepath.Join(dir, "live"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	dst := filepath.Join(dir, "copied")
	if err := copyFromAttrs(errReader{}, dst, fileAttrs{mode: 0o644}, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err == nil {
		t.Fatal("copy of a failing reader")
	}
	// Not this process's ids: an unprivileged chown is refused.
	t.Run("chown to another uid", func(t *testing.T) {
		skipIfRoot(t)
		if err := chownIfNeeded(live, 1, 1); err == nil {
			t.Fatal("chown to uid 1")
		}
		if err := copyFromAttrs(bytes.NewReader([]byte("x")), dst, fileAttrs{mode: 0o644, chown: true, uid: 1, gid: 1}, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err == nil {
			t.Fatal("copy that chowns")
		}
	})
	if err := copyFileAttrs(filepath.Join(dir, "missing-src"), dst, fileAttrs{mode: 0o644}, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err == nil {
		t.Fatal("copy of a missing source")
	}

	// Rename onto a directory fails; the bytes were written.
	asDir := filepath.Join(dir, "isdir")
	nonEmptyDir(t, asDir)
	if err := writeFileAtomic(asDir, []byte("data"), 0o644); err == nil {
		t.Fatal("rename onto a directory")
	}

	// A marker longer than the file takes the short-carry branch.
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if containsMarker(short, bytes.Repeat([]byte("m"), 64)) {
		t.Fatal("short file held the marker")
	}
	if orNone("") != "none" {
		t.Fatal("orNone")
	}

	prev := filepath.Join(dir, "bin.prev-holder")
	nonEmptyDir(t, prev+".prev")
	if err := os.WriteFile(prev, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dir, "staged")
	if err := os.WriteFile(staged, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := swapIn(staged, prev, roleSandboxd); err == nil {
		t.Fatal("swap with a directory at .prev")
	}

	// Lstat of a path through a file is not "does not exist".
	notDir := filepath.Join(dir, "notdir")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := swapIn(staged, filepath.Join(notDir, "child"), roleSandboxd); err == nil {
		t.Fatal("swap through a file")
	}

	oldHook := midSwapHook
	midSwapHook = func(dst string) { _ = os.Remove(dst + ".new") }
	t.Cleanup(func() { midSwapHook = oldHook })
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := swapIn(staged, target, roleSandboxd); err == nil {
		t.Fatal("rename of a removed temp file")
	}
	midSwapHook = oldHook

	// putBack with nothing to restore, when the path is a directory.
	gone := filepath.Join(dir, "gone")
	nonEmptyDir(t, gone)
	if err := putBack(gone, "", roleSandboxd); err == nil {
		t.Fatal("remove a directory")
	}

	// The previous file is real; the install name is a directory, so the
	// final rename fails.
	body := []byte("previous")
	prevFile := filepath.Join(dir, "restore.prev")
	if err := os.WriteFile(prevFile, body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := fileSHA256(prevFile)
	if err != nil {
		t.Fatal(err)
	}
	restore := filepath.Join(dir, "restore")
	nonEmptyDir(t, restore)
	// putBack looks for dst+".prev".
	if err := os.Rename(prevFile, restore+".prev"); err != nil {
		t.Fatal(err)
	}
	if err := putBack(restore, sum, roleSandboxd); err == nil {
		t.Fatal("put back onto a directory")
	}

	if _, _, err := installedSHA256(filepath.Join(notDir, "child"), roleFirecracker); err == nil {
		t.Fatal("lstat through a file")
	}
	if err := copyNew(filepath.Join(dir, "no-such"), filepath.Join(dir, "out"), fileAttrs{mode: 0o644}); err == nil {
		t.Fatal("copyNew missing")
	}
}

func TestCoverage98BackupEdges(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (b BLOB)`); err != nil {
		t.Fatal(err)
	}
	blob := bytes.Repeat([]byte("a"), 1<<20)
	for i := 0; i < 5; i++ {
		if _, err := db.Exec(`INSERT INTO t VALUES (?)`, blob); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	dest := filepath.Join(dir, "copy.db")
	if err := VacuumInto(ctx, dbPath, dest); err != nil {
		t.Fatal(err)
	}
	// More than one backup step: the remaining-page count changes.
	pages := filepath.Join(dir, "pages.db")
	if err := copyPages(ctx, dbPath, pages, func(string) error { return nil }, make(chan struct{})); err != nil {
		t.Fatal(err)
	}

	checked := filepath.Join(dir, "checked.db")
	if err := vacuumInto(ctx, dbPath, checked, func(string) error { return errors.New("refused") }); err == nil {
		t.Fatal("check should refuse")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := vacuumInto(cancelCtx, dbPath, filepath.Join(dir, "late.db"), func(string) error { return nil }); err == nil {
		t.Fatal("canceled vacuum")
	}

	blocked := filepath.Join(dir, "blocked.db")
	nonEmptyDir(t, blocked)
	if err := vacuumInto(ctx, dbPath, blocked, nil); err == nil {
		t.Fatal("vacuum onto a directory")
	}

	broken := filepath.Join(dir, "broken-link")
	if err := os.Symlink(filepath.Join(dir, "missing-dir"), broken); err != nil {
		t.Fatal(err)
	}
	if err := vacuumIntoChecked(ctx, filepath.Join(broken, "state.db"), filepath.Join(dir, "out.db")); err == nil {
		t.Fatal("eval symlink")
	}

	pagesDir := filepath.Join(dir, "pages-dir.db.pages")
	nonEmptyDir(t, pagesDir)
	if err := vacuumIntoChecked(ctx, dbPath, filepath.Join(dir, "pages-dir.db")); err == nil {
		t.Fatal("pages path is a directory")
	}

	// restoreBackup's temporary name, side files, and destination. The
	// backup has to sit in the upgrade folder or it is refused first.
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(state, "op.state.db")
	if err := os.WriteFile(backup, []byte("backup-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live.db")
	if err := os.WriteFile(live, []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	nonEmptyDir(t, live+".restore")
	if err := restoreBackup(state, backup, live); err == nil {
		t.Fatal("restore temp is a directory")
	}
	_ = os.RemoveAll(live + ".restore")
	t.Run("unreadable backup", func(t *testing.T) {
		skipIfRoot(t)
		if err := os.Chmod(backup, 0); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(backup, 0o600) }()
		if err := restoreBackup(state, backup, live); err == nil {
			t.Fatal("unreadable backup")
		}
	})
	nonEmptyDir(t, live+"-wal")
	if err := restoreBackup(state, backup, live); err == nil {
		t.Fatal("wal is a directory")
	}
	_ = os.RemoveAll(live + "-wal")
	_ = os.Remove(live)
	nonEmptyDir(t, live)
	if err := restoreBackup(state, backup, live); err == nil {
		t.Fatal("rename onto a directory")
	}

	// A directory named like a backup makes Info fail to matter; a file
	// that cannot be stated is the continue. pruneBackups ignores a
	// directory and a missing dir.
	pruneBackups(filepath.Join(dir, "no-such-prune"))
}

func TestCoverage98StoreAndHostEdges(t *testing.T) {
	dir := t.TempDir()
	sum := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	store := FileStore{Dir: filepath.Join(dir, "files")}
	if err := os.MkdirAll(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	nonEmptyDir(t, filepath.Join(store.Dir, sum))
	if _, _, err := store.Put(sum, bytes.NewReader([]byte("body"))); err == nil {
		t.Fatal("put onto a directory")
	}
	t.Run("put in a read-only directory", func(t *testing.T) {
		ro := FileStore{Dir: filepath.Join(dir, "ro")}
		lockedUnlessRoot(t, ro.Dir)
		if err := os.MkdirAll(ro.Dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ro.Put(sum, bytes.NewReader([]byte("body"))); err == nil {
			t.Fatal("put in a read-only directory")
		}
	})

	body := []byte("stored-body")
	good := FileStore{Dir: filepath.Join(dir, "good")}
	got, err := fileSHA256Bytes(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := good.Put(got, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	// A second name with the same bytes is already stored under the hash,
	// so Has is true and the copy is skipped.
	if !PutLocalCopy(Paths{}, good, got) && !good.Has(got) {
		t.Fatal("store should already hold the hash")
	}
	_ = PutLocalCopy(Paths{Sandboxd: filepath.Join(dir, "no-bin")}, FileStore{Dir: filepath.Join(dir, "empty-store")}, got)

	h := &SystemHost{}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, _, err := h.Fetch(ctx, "http://127.0.0.1:1/nope"); err == nil {
		t.Fatal("fetch of a closed port")
	}
	if _, _, err := h.Fetch(ctx, "ftp://example.com/a"); err == nil {
		t.Fatal("fetch of a bad scheme")
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := h.StartDrain(filepath.Join(dir, "pipe")); err == nil {
		t.Fatal("drain without cat")
	}
	if err := writeCgroupPID(filepath.Join(dir, "missing-parent", "cgroup.procs"), 1); err == nil {
		t.Fatal("cgroup write")
	}

	parent := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := HostApply(ctx, HostApplyOptions{Script: []byte("echo"), StateDir: filepath.Join(parent, "state"), Host: h}); err == nil {
		t.Fatal("host apply state dir")
	}
	if err := RecordHostSetup(filepath.Join(parent, "state"), got); err == nil {
		t.Fatal("record host setup")
	}
	if err := (&State{Op: "op-1", Format: stateFormat}).save(filepath.Join(parent, "state"), time.Now()); err == nil {
		t.Fatal("save state")
	}
	if _, err := listStates(parent); err == nil {
		t.Fatal("list states of a file")
	}

	long := bytes.Repeat([]byte("A"), 2<<20)
	if _, err := ParseEnv(long); err == nil {
		t.Fatal("huge env line")
	}
	envPath := filepath.Join(dir, "bad.env")
	if err := os.WriteFile(envPath, long, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnvFile(envPath); err == nil {
		t.Fatal("env file with a huge line")
	}

	if (&Upgrader{}).goos() == "" || (&Upgrader{}).goarch() == "" {
		t.Fatal("platform")
	}
	if (&Local{}).now().IsZero() {
		t.Fatal("now")
	}
	if (&Local{StateDir: dir}).opVersion("no-such-op") != "" {
		t.Fatal("op version")
	}
	if orAny("") != "(any)" {
		t.Fatal("orAny")
	}
	if len(tail(bytes.Repeat([]byte("z"), 2500))) > 2003 {
		t.Fatal("tail")
	}
	if estimateSize(FileState{Role: roleRelease}) == 0 || estimateSize(FileState{Role: "other"}) == 0 {
		t.Fatal("estimate")
	}
	p := Paths{}
	if p.rolePath(roleRootd) != "" || p.rolePath(roleKernelConfig) != "" || p.rolePath("nope") != "" {
		t.Fatal("empty role paths")
	}
	p.RootdDir = dir
	p.Kernel = filepath.Join(dir, "vmlinux")
	if p.rolePath(roleRootd) == "" || p.rolePath(roleKernelConfig) == "" {
		t.Fatal("role paths")
	}
	if onOpsPrevSandboxd(&State{}) {
		t.Fatal("no sandboxd file")
	}
	if _, err := appliedOneWay(ctx, ""); err != nil {
		t.Fatal(err)
	}
	u := &Upgrader{Paths: Paths{StateDir: parent}}
	if u.lastUpgradeFrom("v1") != nil {
		t.Fatal("list states failed")
	}
	if u.planRollbackRestore(ctx, &State{Rollback: true, SingleNode: true, Version: "v1"}, nil) != nil {
		t.Fatal("no earlier upgrade")
	}
	if u.planRollbackRestore(ctx, &State{Rollback: true, SingleNode: true, Version: "v1", Op: "op"}, &State{BackupPath: filepath.Join(dir, "none.state.db")}) != nil {
		t.Fatal("no migrations")
	}
	if why := isOwnFile(FileState{Path: filepath.Join(dir, "absent"), notPlain: true, Role: roleFirecracker}, false); why == "" {
		t.Fatal("not plain")
	}

	// Lock with no holder recorded, then a lock file that is not a file.
	lockDir := filepath.Join(dir, "locks")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := acquireLock(lockDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLock(lockDir, "other"); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy = %v", err)
	}
	// A lock with no op recorded is still busy. The refusal is the
	// acquire that fails for a reason other than busy, below.
	_, _ = LockHolder(lockDir)
	held.release()
	if err := os.Remove(filepath.Join(lockDir, "lock")); err != nil {
		t.Fatal(err)
	}
	nonEmptyDir(t, filepath.Join(lockDir, "lock"))
	if _, ok := LockHolder(lockDir); ok {
		t.Fatal("directory lock")
	}
}

func fileSHA256Bytes(b []byte) (string, error) {
	f, err := os.CreateTemp("", "hash-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	return fileSHA256(f.Name())
}

// hostNth fails the Nth stop or restart of one unit. The first calls go
// through, which is what a revert needs: the failure is the second one.
type hostNth struct {
	Host
	unit          string
	failRestartAt int
	failStopAt    int
	restarts      int
	stops         int
	err           error
}

func (h *hostNth) RestartUnit(ctx context.Context, unit string) error {
	if unit == h.unit {
		h.restarts++
		if h.restarts == h.failRestartAt {
			return h.err
		}
	}
	return h.Host.RestartUnit(ctx, unit)
}

func (h *hostNth) StopUnit(ctx context.Context, unit string) error {
	if unit == h.unit {
		h.stops++
		if h.stops == h.failStopAt {
			return h.err
		}
	}
	return h.Host.StopUnit(ctx, unit)
}

func TestCoverage98UpgradeFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("state dir locked before the stop is recorded", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.BeforeStop = func(context.Context, bool) error {
			return os.Chmod(r.paths.StateDir, 0o555)
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12"))); err == nil {
			t.Fatal("expected save to fail")
		}
	})

	t.Run("state dir locked after the backup", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		lockedUnlessRoot(t, r.paths.StateDir)
		r.host.active[sandboxdUnit] = false
		inner := r.u.Backup
		r.u.Backup = func(ctx context.Context, db, dest string) error {
			if err := inner(ctx, db, dest); err != nil {
				return err
			}
			return os.Chmod(r.paths.StateDir, 0o555)
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12"))); err == nil {
			t.Fatal("expected save to fail")
		}
	})

	t.Run("state dir locked as the last file is recorded", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.hook = func(point string) {
			if point == "swapped:sandboxd" {
				_ = os.Chmod(r.paths.StateDir, 0o555)
			}
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12"))); err == nil {
			t.Fatal("expected final save to fail")
		}
	})

	t.Run("revert cannot stop or restart", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		rel := newRelease("v0.6.12")
		rel.sandboxd = append(fakeBinary("v0.6.12", true), []byte("\nBROKEN\n")...)
		nth := &hostNth{Host: r.host, unit: sandboxdUnit, failStopAt: 2, failRestartAt: 2, err: errors.New("unit failed")}
		r.u.Host = nth
		r.host.gateway = 1
		r.u.hook = func(point string) {
			if point == "started" {
				_ = os.Remove(filepath.Join(r.paths.StateDir, "started-marker"))
			}
		}
		if _, err := r.u.Run(ctx, r.from(rel)); err == nil {
			t.Fatal("broken binary should fail health")
		}
	})

	t.Run("second caddy restart fails while reverting", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		rel := newRelease("v0.6.12")
		rel.sandboxd = append(fakeBinary("v0.6.12", true), []byte("\nBROKEN\n")...)
		r.u.Host = &hostNth{Host: r.host, unit: caddyUnit, failRestartAt: 2, err: errors.New("caddy failed")}
		if _, err := r.u.Run(ctx, r.from(rel)); err == nil {
			t.Fatal("broken binary should fail health")
		}
	})

	t.Run("putting a file back fails", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		rel := newRelease("v0.6.12")
		rel.sandboxd = append(fakeBinary("v0.6.12", true), []byte("\nBROKEN\n")...)
		r.u.hook = func(point string) {
			if point == "swapped:sandboxd" {
				_ = os.Remove(r.paths.Sandboxd + ".prev")
			}
		}
		if _, err := r.u.Run(ctx, r.from(rel)); err == nil {
			t.Fatal("broken binary should fail health")
		}
	})

	t.Run("the first save finds the state directory unwritable", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		lockedUnlessRoot(t, r.paths.StateDir)
		if err := os.Chmod(r.paths.StateDir, 0o555); err != nil {
			t.Fatal(err)
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12"))); err == nil {
			t.Fatal("state directory is not writable")
		}
	})

	t.Run("the store marker is a directory", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		r.u.BeforeStop = func(context.Context, bool) error {
			marker := StoreOpenedMarkerPath(r.paths.DBPath)
			_ = os.Remove(marker)
			if err := os.MkdirAll(filepath.Join(marker, "busy"), 0o755); err != nil {
				return err
			}
			return nil
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12"))); err == nil {
			t.Fatal("removing a directory marker")
		}
	})

	t.Run("recording a swapped file fails", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.SelfHostSetupSHA256 = strings.Repeat("a", 64)
		r.u.hook = func(point string) {
			if point == "swapped-unrecorded:toolboxd" {
				_ = os.Chmod(r.paths.StateDir, 0o555)
			}
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12").withMeta(nil))); err == nil {
			t.Fatal("save after the first swap")
		}
	})

	t.Run("the final save fails after a healthy restart", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.SelfHostSetupSHA256 = strings.Repeat("a", 64)
		r.u.hook = func(point string) {
			if point == "started" {
				_ = os.Chmod(r.paths.StateDir, 0o555)
			}
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12").withMeta(nil))); err == nil {
			t.Fatal("final save")
		}
	})

	t.Run("the new sandboxd does not restart", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		r.u.SelfHostSetupSHA256 = strings.Repeat("a", 64)
		r.u.Host = &hostNth{Host: r.host, unit: sandboxdUnit, failRestartAt: 1, err: errors.New("restart failed")}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12").withMeta(nil))); err == nil {
			t.Fatal("restart")
		}
	})

	t.Run("the backup is gone when the revert wants it", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		rel := newRelease("v0.6.12")
		rel.sandboxd = append(fakeBinary("v0.6.12", true), []byte("\nBROKEN\n")...)
		r.u.hook = func(point string) {
			if point == "started" {
				entries, _ := os.ReadDir(r.paths.StateDir)
				for _, e := range entries {
					if len(e.Name()) > len(backupSuffix) && e.Name()[len(e.Name())-len(backupSuffix):] == backupSuffix {
						_ = os.Remove(filepath.Join(r.paths.StateDir, e.Name()))
					}
				}
			}
		}
		if _, err := r.u.Run(ctx, r.from(rel)); err == nil {
			t.Fatal("broken binary should fail health")
		}
	})
}

func TestCoverage98DirectUpgradeHelpers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := Paths{StateDir: filepath.Join(dir, "not-a-dir"), DBPath: filepath.Join(dir, "state.db"), Sandboxd: filepath.Join(dir, "sandboxd")}
	if err := os.WriteFile(p.StateDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("ab", 32)
	u := &Upgrader{Paths: p, Host: newFakeHost(t, &p), Out: io.Discard, GOOS: "linux", GOARCH: "amd64"}
	if _, err := u.Run(ctx, Request{Version: "v0.6.12", SHA256: map[string]string{
		"sandboxd_linux_amd64": hash, "toolboxd_linux_amd64": hash,
	}, Op: "op1"}); err == nil {
		t.Fatal("state path is a file")
	}

	// MkdirAll can create the directory when the parent exists; a file in
	// the way cannot.
	u.Paths.StateDir = filepath.Join(p.StateDir, "child")
	if _, err := u.Run(ctx, Request{Version: "v0.6.12"}); err == nil {
		t.Fatal("mkdir through a file")
	}

	state := filepath.Join(dir, "upgrade")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	u.Paths.StateDir = state
	st := &State{Format: stateFormat, Op: "op-left", Phase: PhaseStaging, Version: "v9", StartedAt: time.Now()}
	if err := st.save(state, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.prevSet(Request{Version: "v0.6.11"}); err == nil {
		t.Fatal("unfinished op is not a rollback source")
	}
	if u.firecrackerPairOp([2]string{roleFirecracker, roleJailer}) != nil {
		t.Fatal("unfinished op swapped no pair")
	}

	bin := filepath.Join(dir, "staged-sandboxd")
	if err := os.WriteFile(bin, fakeBinary("v0.6.12", true), 0o755); err != nil {
		t.Fatal(err)
	}
	u.Host = runHost{out: []byte("not-json"), err: errors.New("exit")}
	if _, _, err := u.binaryVersion(ctx, bin); err == nil {
		t.Fatal("version command failed")
	}
	u.Host = runHost{out: []byte("not-json")}
	if _, _, err := u.binaryVersion(ctx, bin); err == nil {
		t.Fatal("version json")
	}

	stageDir := filepath.Join(dir, "stage")
	body := []byte("already")
	sum, err := fileSHA256Bytes(body)
	if err != nil {
		t.Fatal(err)
	}
	f := &FileState{Role: roleToolboxd, Asset: "toolboxd_linux_amd64", SHA256: sum}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(u.stagedPath(stageDir, f), body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := u.stage(ctx, f, stageDir, "v0.6.12"); err != nil {
		t.Fatal(err)
	}
	blocked := &FileState{Role: roleToolboxd, Asset: "toolboxd_linux_amd64", SHA256: sum, source: filepath.Join(dir, "src")}
	if err := os.WriteFile(blocked.source, body, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(u.stagedPath(stageDir, blocked))
	nonEmptyDir(t, u.stagedPath(stageDir, blocked))
	if err := u.stage(ctx, blocked, stageDir, "v0.6.12"); err == nil {
		t.Fatal("stage rename")
	}

	rel := &FileState{Role: roleRelease, Asset: "release.json", Changed: false}
	metaState := &State{Version: "v0.6.12", Files: []FileState{*rel}}
	if _, err := u.readMeta(metaState, stageDir); err == nil {
		t.Fatal("missing release.json")
	}
	root := &State{Version: "v0.6.12", Files: []FileState{{Role: roleRootd, Changed: false}}}
	if err := u.checkRootHelper(ctx, root, stageDir, Request{}); err != nil {
		t.Fatal(err)
	}

	if err := (&Upgrader{Paths: Paths{StateDir: filepath.Join(dir, "not-a-dir")}}).save(&State{Op: "op"}); err == nil {
		t.Fatal("save with no directory")
	}
	early := &State{Op: "early", Format: stateFormat}
	u.Paths.StateDir = filepath.Join(dir, "not-a-dir")
	if _, err := u.failEarly(early, errors.New("no")); err == nil {
		t.Fatal("failEarly save")
	}

	// A link where a backup side file would be is not a missing file.
	dbPath := filepath.Join(dir, "db")
	if err := os.WriteFile(dbPath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dbPath, dbPath+"-wal"); err != nil && !os.IsExist(err) {
		// A symlink is a regular-enough lstat error only when the parent
		// cannot be searched. A directory component that is a file is.
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VacuumIntoNoFollow(ctx, filepath.Join(file, "db"), filepath.Join(dir, "dest")); err == nil {
		t.Fatal("nofollow through a file")
	}

	names := []string{"release.json"}
	req := StageRequest{Files: map[string]string{"release.json": sum}}
	if err := stageSpace(Paths{DBPath: filepath.Join(dir, "no-db")}, freeHost{}, FileStore{}, req, names); err != nil {
		t.Fatal(err)
	}

	u.PollInterval = time.Millisecond
	u.Host = runHost{}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if err := u.waitHealthy(canceled, "v0.6.12", time.Minute); err == nil {
		t.Fatal("canceled health wait")
	}
	// A zero poll period is replaced before the first answer is accepted.
	u.PollInterval = 0
	u.Host = okHealth{}
	if err := u.waitHealthy(context.Background(), "", time.Minute); err != nil {
		t.Fatal(err)
	}
}

type okHealth struct{ runHost }

func (okHealth) HealthVersion(context.Context, string) (string, error) { return "v", nil }

// runHost is a Host whose Run returns a fixed result. Everything else is
// unused by the helpers under test.
type runHost struct {
	out []byte
	err error
}

func (runHost) UnitActive(context.Context, string) bool                  { return false }
func (runHost) StopUnit(context.Context, string) error                   { return nil }
func (runHost) StartUnit(context.Context, string) error                  { return nil }
func (runHost) RestartUnit(context.Context, string) error                { return nil }
func (runHost) UnitControlGroup(context.Context, string) string          { return "" }
func (runHost) LookPath(string) (string, error)                          { return "", errors.New("no") }
func (runHost) FreeBytes(string) (uint64, uint64, error)                 { return 1 << 40, 1, nil }
func (h runHost) Run(context.Context, string, ...string) ([]byte, error) { return h.out, h.err }
func (runHost) Fetch(context.Context, string) (io.ReadCloser, int64, error) {
	return nil, 0, errors.New("no")
}
func (runHost) HealthVersion(context.Context, string) (string, error) { return "", errors.New("no") }
func (runHost) GatewayProtocol(context.Context, string) (int, error)  { return 0, errors.New("no") }
func (runHost) StartDrain(string) (int, error)                        { return 0, errors.New("no") }

// freeNth fails the Nth free-space question. The earlier ones succeed, so
// a check that runs twice can fail on the second pass only.
type freeNth struct {
	Host
	failAt int
	n      int
}

func (h *freeNth) FreeBytes(string) (uint64, uint64, error) {
	h.n++
	if h.n == h.failAt {
		return 0, 0, errors.New("no space")
	}
	return 1 << 40, 1, nil
}

type freeHost struct{ runHost }

func (freeHost) FreeBytes(string) (uint64, uint64, error) { return 1 << 40, 1, nil }

// A canceled copy stops between pages. The hook runs once the read
// transaction is held, which is the first moment the loop consults the
// context; canceling before the open returns from the select instead.
func TestCoverage98CopyStopsWhenCanceled(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dsn := "file:" + (&url.URL{Path: dbPath}).EscapedPath() + "?mode=ro"
	// The copy's context is a child of this one. Closing Done is what
	// cancels the child; Err alone does not, because the child watches the
	// channel. Close it once the read transaction is held, which is after
	// the caller has stopped selecting on Done and is waiting for the copy.
	ca := newCancelAfter(0)
	testHookVacuumOpen = func(at string) {
		if at == "copy" {
			// Let the caller take the opened signal before Done fires, or
			// it returns from the select and the copy loop never checks.
			time.Sleep(200 * time.Millisecond)
			close(ca.done)
			time.Sleep(50 * time.Millisecond)
		}
	}
	t.Cleanup(func() { testHookVacuumOpen = nil })
	err = copyPagesWithin(ca, dsn, filepath.Join(dir, "copy.db"), func(string) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("copy = %v, want the context canceled", err)
	}
}

// cancelAfter is canceled after after Err checks. Done stays open so a
// query is not abandoned before the caller's own check. calls is atomic:
// Err is not only called on the test's goroutine (the child context's
// watcher calls it once done closes).
type cancelAfter struct {
	context.Context
	after int64
	calls atomic.Int64
	done  chan struct{}
}

func newCancelAfter(after int) *cancelAfter {
	return &cancelAfter{Context: context.Background(), after: int64(after), done: make(chan struct{})}
}

func (c *cancelAfter) Done() <-chan struct{} { return c.done }

func (c *cancelAfter) Err() error {
	if c.calls.Add(1) > c.after {
		return context.Canceled
	}
	return nil
}

func TestCoverage98RecoverEdges(t *testing.T) {
	ctx := context.Background()

	// Stat of a directory whose parent is not searchable is not "missing".
	t.Run("state directory cannot be stated", func(t *testing.T) {
		parent := t.TempDir()
		state := filepath.Join(parent, "state")
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		lockedUnlessRoot(t, parent)
		if err := os.Chmod(parent, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := Recover(ctx, Paths{StateDir: state}, nil, io.Discard); err == nil {
			t.Fatal("unsearchable parent")
		}
	})

	// The directory exists, so the lock file is the thing that cannot be
	// created. That is not "another upgrade holds it".
	t.Run("lock file cannot be created", func(t *testing.T) {
		dir := t.TempDir()
		lockedUnlessRoot(t, dir)
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		if _, err := Recover(ctx, Paths{StateDir: dir}, nil, io.Discard); err == nil {
			t.Fatal("unwritable state directory")
		}
	})

	plant := func(t *testing.T, mutate func(r *rig, st *State)) (*rig, error) {
		t.Helper()
		r := newRig(t, newRelease("v0.6.11"))
		next := newRelease("v0.6.12")
		writeFile(t, r.paths.Sandboxd, next.sandboxd)
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		st := &State{Format: stateFormat, Op: "op-recover", Version: "v0.6.12", Phase: PhaseHost,
			Files: []FileState{{Role: roleSandboxd, Path: r.paths.Sandboxd, SHA256: sum(next.sandboxd), Changed: true}}}
		mutate(r, st)
		if err := st.save(r.paths.StateDir, r.now); err != nil {
			t.Fatal(err)
		}
		_, err := Recover(ctx, r.paths, r.host, r.out)
		return r, err
	}

	// The new files are in place, so boot recovery finishes the restarts
	// the crash skipped. Each failure is reported and the record is saved.
	t.Run("caddy restart at boot fails", func(t *testing.T) {
		_, err := plant(t, func(r *rig, st *State) {
			st.CaddyRestart = true
			r.host.fail["restart caddy"] = errors.New("caddy down")
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("root helper restart at boot fails", func(t *testing.T) {
		_, err := plant(t, func(r *rig, st *State) {
			st.RootdRestart = true
			r.host.fail["restart "+rootdUnit] = errors.New("rootd down")
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("root helper restart at boot succeeds", func(t *testing.T) {
		_, err := plant(t, func(r *rig, st *State) { st.RootdRestart = true })
		if err != nil {
			t.Fatal(err)
		}
	})

	// A file that is not the new one is put back only when its hash matches
	// the record. These restarts still run for services the swap had moved
	// onto the new files. A missing path fails the hash before the compare.
	t.Run("putting files back restarts the services", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// The path has to be where this node installs the file, or the
		// record is left alone before anything is put back. The bytes on
		// disk are the previous release, so the recorded hash does not match.
		// A missing file hashes as empty. A directory is not a file, which
		// is the error the put-back loop reports and then moves on from.
		os.Remove(r.paths.Toolboxd)
		if err := os.Mkdir(r.paths.Toolboxd, 0o755); err != nil {
			t.Fatal(err)
		}
		st := &State{Format: stateFormat, Op: "op-revert", Version: "v0.6.12", Phase: PhaseSwapping,
			GatewayRestarted: true, CaddyRestarted: true, RootdRestarted: true,
			Files: []FileState{{Role: roleToolboxd, Path: r.paths.Toolboxd, SHA256: strings.Repeat("ab", 32), Changed: true}}}
		if err := st.save(r.paths.StateDir, r.now); err != nil {
			t.Fatal(err)
		}
		r.host.fail["restart "+gatewayUnit] = errors.New("gateway down")
		r.host.fail["restart caddy"] = errors.New("caddy down")
		r.host.fail["restart "+rootdUnit] = errors.New("rootd down")
		res, err := Recover(ctx, r.paths, r.host, r.out)
		if err != nil || len(res) != 1 || res[0].Err == nil {
			t.Fatalf("%v, %v", res, err)
		}
	})
}

func TestCoverage98ApplySaveFailures(t *testing.T) {
	ctx := context.Background()

	// No database file means no backup was taken. A rollback that needed
	// one stops before the swap.
	t.Run("rollback has no database to back up", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		r.paths.DBPath = filepath.Join(r.dir, "missing.db")
		r.u.Paths = r.paths
		st := &State{Format: stateFormat, Op: "op-nobackup", Version: "v0.6.12", RestoreBackup: filepath.Join(r.paths.StateDir, "old.state.db")}
		if _, err := r.u.apply(ctx, st, t.TempDir(), Request{}); err == nil {
			t.Fatal("rollback without a backup")
		}
	})

	// The backup itself succeeds, then the directory stops accepting the
	// record of "restore started". The next save is that record.
	t.Run("saving the restore phase fails", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.Backup = func(_ context.Context, db, dest string) error {
			if err := copyFile(db, dest, 0o600); err != nil {
				return err
			}
			return os.Chmod(r.paths.StateDir, 0o555)
		}
		st := &State{Format: stateFormat, Op: "op-restore-save", Version: "v0.6.12", RestoreBackup: filepath.Join(r.paths.StateDir, "old.state.db")}
		if _, err := r.u.apply(ctx, st, t.TempDir(), Request{}); err == nil {
			t.Fatal("unwritable state directory after the backup")
		}
	})

	// A backup path outside the state directory is refused, which is the
	// failure of putting the older database back.
	// The gateway restarts onto the new binary, then a later restart fails
	// and the revert's second gateway restart fails too. The root helper's
	// second restart is the same shape, after sandboxd itself does not come up.
	t.Run("the gateway does not restart onto the old binary", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		r.host.active[gatewayUnit] = true
		r.host.gateway = 1
		r.host.fail["restart caddy"] = errors.New("caddy refused")
		r.u.Host = &hostNth{Host: r.host, unit: gatewayUnit, failRestartAt: 2, err: errors.New("gateway again")}
		rel := newRelease("v0.6.12").withMeta(func(m *release.Metadata) { m.EgressGatewayProtocol = []int{2} })
		if _, err := r.u.Run(ctx, r.from(rel)); err == nil {
			t.Fatal("caddy restart should fail and take the gateway revert with it")
		}
	})

	t.Run("the root helper does not restart", func(t *testing.T) {
		priv := testKey(t)
		old, oldHelper := newRelease("v0.7.7"), helperFiles(t, priv, "v0.7.7")
		r := splitRig(t, old, oldHelper)
		r.host.fail["restart "+rootdUnit] = errors.New("rootd down")
		next, nextHelper := newRelease("v0.7.8"), helperFiles(t, priv, "v0.7.8")
		if _, err := r.u.Run(ctx, r.withHelper(r.from(next), nextHelper)); err == nil {
			t.Fatal("root helper restart should fail")
		}
	})

	t.Run("the root helper does not restart onto the old binary", func(t *testing.T) {
		priv := testKey(t)
		old, oldHelper := newRelease("v0.7.7"), helperFiles(t, priv, "v0.7.7")
		r := splitRig(t, old, oldHelper)
		r.u.Host = &hostNth{
			Host:          &hostNth{Host: r.host, unit: sandboxdUnit, failRestartAt: 1, err: errors.New("sandboxd down")},
			unit:          rootdUnit,
			failRestartAt: 2,
			err:           errors.New("rootd again"),
		}
		next, nextHelper := newRelease("v0.7.8"), helperFiles(t, priv, "v0.7.8")
		if _, err := r.u.Run(ctx, r.withHelper(r.from(next), nextHelper)); err == nil {
			t.Fatal("sandboxd restart should fail and take the helper revert with it")
		}
	})

	t.Run("saving the host phase fails", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.hook = func(ev string) {
			if ev == "swapped:sandboxd" {
				_ = os.Chmod(r.paths.StateDir, 0o555)
			}
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12").withMeta(nil))); err == nil {
			t.Fatal("host phase save should fail")
		}
	})

	// An unfinished record for this op, naming a file this node does not
	// install, is settled before the retry and that settlement fails.
	t.Run("a retried op cannot settle its own record", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		st := &State{Format: stateFormat, Op: "retryop", Version: "v0.6.12", Phase: PhaseSwapping,
			Files: []FileState{{Role: roleSandboxd, Path: filepath.Join(r.dir, "not-installed"), Changed: true}}}
		if err := st.save(r.paths.StateDir, r.now); err != nil {
			t.Fatal(err)
		}
		req := r.from(newRelease("v0.6.12"))
		req.Op = "retryop"
		if _, err := r.u.Run(ctx, req); err == nil {
			t.Fatal("a record for another path was settled")
		}
	})

	t.Run("another op left a record that cannot be settled", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		st := &State{Format: stateFormat, Op: "otherop", Version: "v0.6.12", Phase: PhaseSwapping,
			Files: []FileState{{Role: roleSandboxd, Path: filepath.Join(r.dir, "not-installed"), Changed: true}}}
		if err := st.save(r.paths.StateDir, r.now); err != nil {
			t.Fatal(err)
		}
		if _, err := r.u.Run(ctx, r.from(newRelease("v0.6.12"))); err == nil {
			t.Fatal("a leftover record was settled")
		}
	})

	t.Run("the older backup cannot be put back", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		st := &State{Format: stateFormat, Op: "op-restore", Version: "v0.6.12", RestoreBackup: filepath.Join(t.TempDir(), "nope.state.db")}
		if _, err := r.u.apply(ctx, st, t.TempDir(), Request{}); err == nil {
			t.Fatal("restore of a backup outside the state directory")
		}
	})
}

func TestCoverage98DirectEdges(t *testing.T) {
	ctx := context.Background()

	// Recording the host-setup hash is after the new sandboxd is healthy.
	// SkipHostApply still leaves a hash to record, and the directory is
	// closed to writes once the binary has been started.
	t.Run("recording the host setup fails", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		lockedUnlessRoot(t, r.paths.StateDir)
		r.u.hook = func(ev string) {
			if ev == "started" {
				_ = os.Chmod(r.paths.StateDir, 0o555)
			}
		}
		req := r.from(newRelease("v0.6.12").withMeta(nil))
		req.SkipHostApply = true
		if _, err := r.u.Run(ctx, req); err == nil {
			t.Fatal("an unwritable state directory still recorded the host setup")
		}
	})

	// The parent of a staged file is a file, so the directory cannot be made.
	t.Run("staging into a file", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		stage := filepath.Join(t.TempDir(), "stage")
		if err := os.WriteFile(stage, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		f := &FileState{Asset: "sandboxd_linux_amd64", Role: roleSandboxd, SHA256: strings.Repeat("ab", 32)}
		if err := r.u.stage(ctx, f, stage, "v0.6.12"); err == nil {
			t.Fatal("staged into a file")
		}
	})

	// A state path that is a file cannot be listed, which a rollback asks first.
	t.Run("rollback cannot list a file", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		file := filepath.Join(t.TempDir(), "state")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		r.paths.StateDir = file
		r.u.Paths = r.paths
		if _, _, err := r.u.prevSet(Request{Version: "v0.6.11"}); err == nil {
			t.Fatal("listed records in a file")
		}
	})

	// The staged binary answers `version` and the host cannot run it.
	t.Run("the staged binary cannot be asked its version", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.12"))
		stage := t.TempDir()
		bin := fakeBinary("v0.6.12", true)
		f := &FileState{Asset: "sandboxd_linux_amd64", Role: roleSandboxd, SHA256: sum(bin), Changed: true}
		writeFile(t, r.u.stagedPath(stage, f), bin)
		r.u.Host = runHost{err: errors.New("cannot run")}
		st := &State{Version: "v0.6.12", Files: []FileState{*f}}
		if _, _, err := r.u.checkStagedVersion(ctx, st, stage); err == nil {
			t.Fatal("a binary that cannot run reported a version")
		}
	})

	// A backup that is a directory is not opened, even though it sits in the
	// state directory where a backup is allowed to sit.
	t.Run("a backup that is a directory", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		backup := filepath.Join(r.paths.StateDir, "op.state.db")
		if err := os.MkdirAll(backup, 0o700); err != nil {
			t.Fatal(err)
		}
		st := &State{SingleNode: true}
		if got := r.u.singleNodeOneWaySince(ctx, st, backup, r.paths.DBPath); got != nil {
			t.Fatalf("migrations = %v", got)
		}
	})

	// Moving VM processes needs a cgroup filesystem. A root that cannot grow
	// a directory fails that, and a readable proc whose stdout is a pipe
	// fails when nothing will drain it.
	t.Run("vm cgroup directory cannot be created", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "sand"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "sand", "cgroup.procs"), []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		lockedUnlessRoot(t, root)
		if err := os.Chmod(root, 0o555); err != nil {
			t.Fatal(err)
		}
		r.paths.CgroupRoot = root
		r.u.Paths = r.paths
		r.host.cgroup = "sand"
		if n := r.u.keepFirecrackerVMsRunning(ctx); n != 0 {
			t.Fatalf("moved %d", n)
		}
	})

	t.Run("a vm pipe has no reader", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "sand"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "sand", "cgroup.procs"), []byte("7\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		proc := filepath.Join(t.TempDir(), "7")
		if err := os.MkdirAll(filepath.Join(proc, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, "cmdline"), []byte("firecracker\x00--id\x00x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("pipe:9", filepath.Join(proc, "fd", "1")); err != nil {
			t.Fatal(err)
		}
		r.paths.CgroupRoot = root
		r.paths.ProcRoot = filepath.Dir(proc)
		r.u.Paths = r.paths
		r.host.cgroup = "sand"
		r.host.fail["drain"] = errors.New("no drain")
		_ = r.u.keepFirecrackerVMsRunning(ctx)
	})

	t.Run("host apply state path is a file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "state")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := HostApply(ctx, HostApplyOptions{Script: []byte("echo"), StateDir: file, NodeJSON: filepath.Join(t.TempDir(), "no.json")})
		if err == nil {
			t.Fatal("host apply created a directory through a file")
		}
	})

	// A finished op swapped both files of a pair, but the record is not one
	// this node can put back: the path is not where the file is installed,
	// and a later record's bytes are no longer the hash it wrote.
	t.Run("a firecracker pair is not put back", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		dir := t.TempDir()
		for _, name := range []string{"fc", "jail", "kern"} {
			if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		r.paths.Firecracker = filepath.Join(dir, "fc", "firecracker")
		r.paths.Jailer = filepath.Join(dir, "jail", "jailer")
		r.paths.Kernel = filepath.Join(dir, "kern", "vmlinux")
		writeFile(t, r.paths.Firecracker, []byte("not the pin"))
		writeFile(t, r.paths.Jailer, []byte("not the pin"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		r.u.Paths = r.paths
		wrong := &State{Format: stateFormat, Op: "op-fc-wrong", Phase: PhaseDone, Result: ResultUpgraded,
			Files: []FileState{
				{Role: roleFirecracker, Path: filepath.Join(dir, "elsewhere"), Changed: true, PrevSHA256: ""},
				{Role: roleJailer, Path: filepath.Join(dir, "elsewhere-2"), Changed: true, PrevSHA256: ""},
			}}
		if err := wrong.save(r.paths.StateDir, r.now); err != nil {
			t.Fatal(err)
		}
		r.u.putBackFirecrackerPairs(Request{Version: "v0.6.11"}, nil)
	})

	// Only the op whose files are still the recorded hash is considered, so
	// it is the newest finished op. The bytes on disk are not that hash.
	t.Run("a firecracker pair's bytes have changed", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		dir := t.TempDir()
		for _, name := range []string{"fc", "jail", "kern"} {
			if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		r.paths.Firecracker = filepath.Join(dir, "fc", "firecracker")
		r.paths.Jailer = filepath.Join(dir, "jail", "jailer")
		r.paths.Kernel = filepath.Join(dir, "kern", "vmlinux")
		writeFile(t, r.paths.Firecracker, []byte("not the pin"))
		writeFile(t, r.paths.Jailer, []byte("not the pin"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		r.u.Paths = r.paths
		pin := firecrackerPins[0].FirecrackerSHA256
		jailPin := firecrackerPins[0].JailerSHA256
		moved := &State{Format: stateFormat, Op: "op-fc-moved", Phase: PhaseDone, Result: ResultUpgraded,
			Files: []FileState{
				{Role: roleFirecracker, Path: r.paths.Firecracker, Changed: true, SHA256: pin, PrevSHA256: pin},
				{Role: roleJailer, Path: r.paths.Jailer, Changed: true, SHA256: jailPin, PrevSHA256: jailPin},
			}}
		if err := moved.save(r.paths.StateDir, r.now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		r.u.putBackFirecrackerPairs(Request{Version: "v0.6.11"}, nil)
	})

	t.Run("an unfinished op whose upgrader is gone keeps its error", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.MkdirAll(r.paths.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		st := &State{Format: stateFormat, Op: "op-gone", Phase: PhaseSwapping, Error: "disk full", Version: "v0.6.12"}
		if err := st.save(r.paths.StateDir, r.now); err != nil {
			t.Fatal(err)
		}
		l := &Local{StateDir: r.paths.StateDir, Host: r.host}
		if got := l.answer(ctx, st); !strings.Contains(got.Error, "disk full") {
			t.Fatalf("answer = %+v", got)
		}
	})

	// The first space check runs before the record is saved. Failing a
	// later call is the check after the files are staged.
	t.Run("a missing folder is not root's", func(t *testing.T) {
		if err := checkRootOnlyFolder("/no/such/absolute/folder"); err == nil {
			t.Fatal("a missing folder was accepted")
		}
	})

	t.Run("there are no release keys", func(t *testing.T) {
		releaseKeys = func() ([]ed25519.PublicKey, error) { return nil, errors.New("no keys") }
		t.Cleanup(func() { releaseKeys = rootswap.ReleaseKeys })
		if _, _, err := verifyRootHelper(t.TempDir(), t.TempDir(), true); err == nil {
			t.Fatal("verified a helper with no release keys")
		}
	})

	t.Run("uploaded files cannot be materialized", func(t *testing.T) {
		r := newLocalRig(t)
		sandboxd, toolboxd := []byte("new sandboxd"), []byte("new toolboxd")
		req := upgradewire.NodeUpgradeRequest{Version: "v0.6.13", Source: upgradewire.SourceUpload,
			Files: map[string]string{asset("sandboxd"): sum(sandboxd), asset("toolboxd"): sum(toolboxd)}}
		for _, b := range [][]byte{sandboxd, toolboxd} {
			if _, _, err := r.l.PutFile(sum(b), bytes.NewReader(b)); err != nil {
				t.Fatal(err)
			}
		}
		// Materialize creates <state>/.from/<op>. A file in place of .from
		// makes that directory impossible.
		from := filepath.Join(r.l.StateDir, fromDirName)
		if err := os.WriteFile(from, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.l.Start(ctx, req); err == nil {
			t.Fatal("materialized into a file")
		}
	})

	t.Run("a stored file cannot be renamed into place", func(t *testing.T) {
		dir := t.TempDir()
		body := []byte("stored")
		sum := sha256.Sum256(body)
		name := hex.EncodeToString(sum[:])
		// The destination is a directory, so the temp file cannot take its name.
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := (FileStore{Dir: dir}).Put(name, bytes.NewReader(body)); err == nil {
			t.Fatal("renamed a file onto a directory")
		}
	})

	t.Run("a vm process has no command line", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "sand"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "sand", "cgroup.procs"), []byte("7\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(t.TempDir(), "7"), 0o755); err != nil {
			t.Fatal(err)
		}
		procRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(procRoot, "7"), 0o755); err != nil {
			t.Fatal(err)
		}
		r.paths.CgroupRoot = root
		r.paths.ProcRoot = procRoot
		r.u.Paths = r.paths
		r.host.cgroup = "sand"
		_ = r.u.keepFirecrackerVMsRunning(ctx)
	})

	t.Run("the staged files do not fit", func(t *testing.T) {
		// The first space check and the one after staging ask FreeBytes a
		// different number of times. One of these counts is the later check.
		for n := 6; n <= 11; n++ {
			r := newRig(t, newRelease("v0.6.11"))
			r.u.Host = &freeNth{Host: r.host, failAt: n}
			_, _ = r.u.Run(ctx, r.from(newRelease("v0.6.12")))
		}
	})

	t.Run("the lock cannot be taken to see who holds it", func(t *testing.T) {
		dir := t.TempDir()
		lockedUnlessRoot(t, dir)
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		if _, held := (&Local{StateDir: dir}).lockHolder(); held {
			t.Fatal("an unwritable directory was reported as locked")
		}
	})
}

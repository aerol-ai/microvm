package worker

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// grantWorker is a worker uid/gid that is not the test's own, so the test's
// folders count as not the worker's unless they are open to everyone.
var grantWorker = Confinement{UID: 4242, GID: 4242}

func withGrantPolicy(t *testing.T, p GrantPolicy) {
	t.Helper()
	prev := grantPolicy.Load()
	SetGrantPolicy(p)
	t.Cleanup(func() { grantPolicy.Store(prev) })
}

// R2: a path sandboxd passes is opened from its trusted folder one name at
// a time: no link is followed, no folder the worker could write is passed
// through, and a file must be a plain one the worker cannot change.
func TestOpenGrantPathConfined(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	mk := func(rel string, mode os.FileMode) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // past the umask
			t.Fatal(err)
		}
		return p
	}
	if err := os.WriteFile(secret, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := mk("modules/m.wasm", 0o600)
	work := filepath.Join(root, "run", "sb-1")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(work, 0o777); err != nil { // the worker's own /work
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "modules", "link.wasm")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "run", "dirlink")); err != nil {
		t.Fatal(err)
	}
	open := mk("open/inner/f", 0o600)
	if err := os.Chmod(filepath.Dir(open), 0o777); err != nil {
		t.Fatal(err)
	}
	everyone := mk("modules/everyone.wasm", 0o666)
	hard := filepath.Join(root, "modules", "hard.wasm")
	if err := os.Link(secret, hard); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "modules", "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	withGrantPolicy(t, GrantPolicy{Roots: []string{root, "relative", ""}, Worker: grantWorker})

	for _, tc := range []struct {
		name   string
		path   string
		strict bool
		ok     bool
	}{
		{"plain module", plain, false, true},
		{"root-owned snapshot file", plain, true, true},
		{"the worker's own folder last", work, false, true},
		{"a root itself", root, false, true},
		{"link as the last name", filepath.Join(root, "modules", "link.wasm"), false, false},
		{"link on the way", filepath.Join(root, "run", "dirlink", "secret"), false, false},
		{"through a folder open to everyone", filepath.Join(filepath.Dir(open), "f"), false, false},
		{"through the worker's folder", filepath.Join(work, "x"), false, false},
		{"file the worker may write", everyone, false, false},
		{"file with a second name", hard, false, false},
		{"not a file or folder", fifo, false, false},
		{"missing", filepath.Join(root, "modules", "none"), false, false},
		{"relative", "modules/m.wasm", false, false},
	} {
		f, err := openGrantPath(tc.path, tc.strict)
		if (err == nil) != tc.ok {
			t.Fatalf("%s: open = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if f != nil {
			_ = f.Close()
		}
	}
	// A snapshot file must be root's: as root, one owned by another uid is
	// refused.
	if os.Geteuid() == 0 {
		if err := os.Chown(plain, 4343, 4343); err != nil {
			t.Fatal(err)
		}
		if _, err := openGrantPath(plain, true); !errors.Is(err, errGrantRefused) {
			t.Fatalf("snapshot file of another uid = %v", err)
		}
		// And a folder of the worker's own on the way is refused.
		mid := filepath.Join(root, "mine", "x")
		if err := os.MkdirAll(mid, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(filepath.Dir(mid), grantWorker.UID, grantWorker.GID); err != nil {
			t.Fatal(err)
		}
		if _, err := openGrantPath(mid, false); !errors.Is(err, errGrantRefused) {
			t.Fatalf("through a folder the worker owns = %v", err)
		}
	}
	// Without a confinement, paths open as they always did (a link too).
	withGrantPolicy(t, GrantPolicy{Roots: []string{root}})
	f, err := openGrantPath(filepath.Join(root, "modules", "link.wasm"), false)
	if err != nil {
		t.Fatalf("unconfined open: %v", err)
	}
	_ = f.Close()
	if _, err := openGrantPath(fifo, false); err == nil {
		t.Fatal("unconfined open took a FIFO")
	}
}

// F-G: a folder or file the worker owns counts as one it can write whatever
// its mode (it can chmod it back), and so does one that carries an access
// ACL, which the mode bits do not show.
func TestWorkerWritable(t *testing.T) {
	me := Confinement{UID: os.Getuid(), GID: 4242}
	other := grantWorker
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	fd, err := syscall.Open(dir, syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	if w, err := workerWritable(fd, st, me); err != nil || !w {
		t.Fatalf("a read-only folder the worker owns: writable %v, %v; want writable", w, err)
	}
	if w, err := workerWritable(fd, st, other); err != nil || w {
		t.Fatalf("a read-only folder of another uid: writable %v, %v; want not", w, err)
	}
	if acl, err := hasAccessACL(fd); err != nil || acl {
		t.Fatalf("a plain temp folder: ACL %v, %v; want none and no error", acl, err)
	}
	stubFgetxattr(t, func(int, string, []byte) (int, error) { return 28, nil })
	if w, err := workerWritable(fd, st, other); err != nil || !w {
		t.Fatalf("a folder with an ACL: writable %v, %v; want writable", w, err)
	}
	group, world := st, st
	group.Mode &^= 0o777
	group.Mode |= 0o020
	group.Gid = uint32(other.GID)
	world.Mode &^= 0o777
	world.Mode |= 0o002
	for _, s := range []unix.Stat_t{group, world} {
		if w, err := workerWritable(-1, s, other); err != nil || !w {
			t.Fatalf("a group- or world-writable folder: writable %v, %v; want writable", w, err)
		}
	}
}

// stubFgetxattr stands in f for the fgetxattr hasAccessACL makes, until the
// test ends.
func stubFgetxattr(t *testing.T, f func(fd int, attr string, dest []byte) (int, error)) {
	t.Helper()
	prev := fgetxattr
	t.Cleanup(func() { fgetxattr = prev })
	fgetxattr = f
}

// stubFstat stands in f for the fstat the walk makes, until the test ends.
func stubFstat(t *testing.T, f func(fd int, st *unix.Stat_t) error) {
	t.Helper()
	prev := fstat
	t.Cleanup(func() { fstat = prev })
	fstat = f
}

// #2323: only "no such attribute" and "not supported" mean a file has no
// access ACL. Any other error from reading it is returned, so the walk
// refuses the grant (an EIO used to count as no ACL), and EINTR is tried
// again, as the opens are.
func TestHasAccessACLErrors(t *testing.T) {
	type answer struct {
		n   int
		err error
	}
	for _, tc := range []struct {
		name    string
		answers []answer // in turn; the last one repeats
		acl     bool
		err     error
		calls   int
	}{
		{name: "an ACL", answers: []answer{{28, nil}}, acl: true, calls: 1},
		{name: "an empty attribute", answers: []answer{{0, nil}}, calls: 1},
		{name: "no such attribute", answers: []answer{{-1, noAttrErrno}}, calls: 1},
		{name: "ENOTSUP", answers: []answer{{-1, unix.ENOTSUP}}, calls: 1},
		{name: "EOPNOTSUPP", answers: []answer{{-1, unix.EOPNOTSUPP}}, calls: 1},
		{name: "EIO is an error", answers: []answer{{-1, unix.EIO}}, err: unix.EIO, calls: 1},
		{name: "EACCES is an error", answers: []answer{{-1, unix.EACCES}}, err: unix.EACCES, calls: 1},
		{name: "EINTR, then no such attribute", answers: []answer{{-1, unix.EINTR}, {-1, unix.EINTR}, {-1, noAttrErrno}}, calls: 3},
		{name: "EINTR, then an ACL", answers: []answer{{-1, unix.EINTR}, {28, nil}}, acl: true, calls: 2},
		{name: "EINTR, then EIO", answers: []answer{{-1, unix.EINTR}, {-1, unix.EIO}}, err: unix.EIO, calls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			stubFgetxattr(t, func(_ int, attr string, dest []byte) (int, error) {
				if attr != posixACLAccess || dest != nil {
					t.Errorf("fgetxattr(%q, %v), want the size of %q", attr, dest, posixACLAccess)
				}
				a := tc.answers[min(calls, len(tc.answers)-1)]
				calls++
				return a.n, a.err
			})
			acl, err := hasAccessACL(7)
			if acl != tc.acl || !errors.Is(err, tc.err) || (err == nil) != (tc.err == nil) || calls != tc.calls {
				t.Fatalf("ACL %v, err %v after %d calls; want %v, %v after %d", acl, err, calls, tc.acl, tc.err, tc.calls)
			}
		})
	}
}

// #2323, through the walk: a folder on the way or the file itself whose
// ACL cannot be read is refused, and the error says why; "no such
// attribute" opens it; and EINTR from fstat or fgetxattr is tried again,
// not taken for a refusal.
func TestOpenGrantPathACLReadErrors(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "modules", "m.wasm")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	withGrantPolicy(t, GrantPolicy{Roots: []string{root}, Worker: grantWorker})
	// failOn has fgetxattr fail with errno on call number nth (from 1) and
	// answer "no such attribute" otherwise. The walk reads the ACL of the
	// root, of modules, then of m.wasm.
	failOn := func(t *testing.T, nth int, errno error) *int {
		calls := 0
		stubFgetxattr(t, func(int, string, []byte) (int, error) {
			calls++
			if calls == nth {
				return -1, errno
			}
			return -1, noAttrErrno
		})
		return &calls
	}
	for _, tc := range []struct {
		name  string
		nth   int
		errno error
	}{
		{"the root's ACL", 1, unix.EIO},
		{"a folder's ACL on the way", 2, unix.EIO},
		{"the file's ACL", 3, unix.EIO},
	} {
		t.Run(tc.name+" unreadable: refused", func(t *testing.T) {
			failOn(t, tc.nth, tc.errno)
			f, err := openGrantPath(file, false)
			if f != nil {
				_ = f.Close()
			}
			if !errors.Is(err, errGrantRefused) || !errors.Is(err, tc.errno) {
				t.Fatalf("open = %v, want a refusal for %v", err, tc.errno)
			}
		})
	}
	t.Run("no such attribute anywhere: opened", func(t *testing.T) {
		calls := failOn(t, 0, nil)
		f, err := openGrantPath(file, false)
		if err != nil {
			t.Fatalf("open = %v", err)
		}
		_ = f.Close()
		if *calls != 3 {
			t.Fatalf("%d ACL reads, want 3 (root, modules, m.wasm)", *calls)
		}
	})
	t.Run("EINTR from fgetxattr: tried again, opened", func(t *testing.T) {
		calls := failOn(t, 2, unix.EINTR)
		f, err := openGrantPath(file, false)
		if err != nil {
			t.Fatalf("open = %v", err)
		}
		_ = f.Close()
		if *calls != 4 {
			t.Fatalf("%d ACL reads, want 4 (one tried again)", *calls)
		}
	})
	t.Run("EINTR from fstat: tried again, opened", func(t *testing.T) {
		stubFgetxattr(t, func(int, string, []byte) (int, error) { return -1, noAttrErrno })
		calls := 0
		stubFstat(t, func(fd int, st *unix.Stat_t) error {
			calls++
			if calls%2 == 1 {
				return unix.EINTR
			}
			return unix.Fstat(fd, st)
		})
		f, err := openGrantPath(file, false)
		if err != nil {
			t.Fatalf("open = %v", err)
		}
		_ = f.Close()
		// root, modules (checkFolder), m.wasm (the last stat): each once
		// interrupted.
		if calls != 6 {
			t.Fatalf("%d fstat calls, want 6 (3, each tried again once)", calls)
		}
	})
	t.Run("EIO from fstat: refused", func(t *testing.T) {
		stubFgetxattr(t, func(int, string, []byte) (int, error) { return -1, noAttrErrno })
		stubFstat(t, func(int, *unix.Stat_t) error { return unix.EIO })
		if f, err := openGrantPath(file, false); err == nil || !errors.Is(err, unix.EIO) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("open = %v, want the EIO", err)
		}
	})
}

// The #2327 review: each retry helper tries a call at most maxEINTR times,
// then fails closed with errInterrupted, which wraps EINTR. The stand-ins
// answer EINTR for the first k calls, then succeed: a helper without the
// cap succeeds on call maxEINTR+1, and a cap that fails open returns no
// error.
func TestRetryHelpersCapEINTR(t *testing.T) {
	helpers := []struct {
		name string
		stub func(t *testing.T, calls *int, k int)
		call func() error
	}{
		{"fstat", func(t *testing.T, calls *int, k int) {
			stubFstat(t, func(int, *unix.Stat_t) error {
				*calls++
				if *calls <= k {
					return unix.EINTR
				}
				return nil
			})
		}, func() error { var st unix.Stat_t; return fstatRetry(3, &st) }},
		{"fgetxattr", func(t *testing.T, calls *int, k int) {
			stubFgetxattr(t, func(int, string, []byte) (int, error) {
				*calls++
				if *calls <= k {
					return -1, unix.EINTR
				}
				return 0, nil
			})
		}, func() error { _, err := fgetxattrRetry(3, posixACLAccess); return err }},
		{"openat", func(t *testing.T, calls *int, k int) {
			prev := openat
			t.Cleanup(func() { openat = prev })
			openat = func(int, string, int, uint32) (int, error) {
				*calls++
				if *calls <= k {
					return -1, unix.EINTR
				}
				return 9, nil
			}
		}, func() error { _, err := openatRetry(3, "x", 0); return err }},
	}
	for _, h := range helpers {
		t.Run(h.name+": interrupted maxEINTR-1 times, then done", func(t *testing.T) {
			calls := 0
			h.stub(t, &calls, maxEINTR-1)
			if err := h.call(); err != nil || calls != maxEINTR {
				t.Fatalf("err %v after %d calls; want none after %d", err, calls, maxEINTR)
			}
		})
		t.Run(h.name+": interrupted every time: fails after maxEINTR", func(t *testing.T) {
			calls := 0
			h.stub(t, &calls, maxEINTR)
			err := h.call()
			if !errors.Is(err, errInterrupted) || !errors.Is(err, unix.EINTR) || calls != maxEINTR {
				t.Fatalf("err %v after %d calls; want errInterrupted and EINTR after %d", err, calls, maxEINTR)
			}
		})
	}
}

// Through openGrant: an ACL read or a stat interrupted every time is a
// refusal, at once, and leaves nothing running (the path is not marked
// stuck, so the next message tries it again).
func TestOpenGrantRefusesAnEINTRStorm(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "modules", "m.wasm")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	withGrantPolicy(t, GrantPolicy{Roots: []string{root}, Worker: grantWorker})
	for _, tc := range []struct {
		name string
		stub func(t *testing.T)
	}{
		{"fgetxattr", func(t *testing.T) {
			stubFgetxattr(t, func(int, string, []byte) (int, error) { return -1, unix.EINTR })
		}},
		{"fstat", func(t *testing.T) {
			stubFstat(t, func(int, *unix.Stat_t) error { return unix.EINTR })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.stub(t)
			start := time.Now()
			f, err := openGrant(file, 2*time.Second, false)
			if f != nil {
				_ = f.Close()
			}
			if !errors.Is(err, errInterrupted) || time.Since(start) > time.Second {
				t.Fatalf("openGrant = %v after %v; want errInterrupted at once", err, time.Since(start))
			}
			grantOpensMu.Lock()
			_, stuck := grantStuck[file]
			grantOpensMu.Unlock()
			if stuck {
				t.Fatal("the path is stuck: the open is still running")
			}
		})
	}
}

// TestPlainGrantName: the plain open's name is the path itself for every
// clean path that does not climb above the working folder, absolute or
// relative, ".." inside a name included; anything else is refused.
func TestPlainGrantName(t *testing.T) {
	for _, tc := range []struct {
		path string
		ok   bool
	}{
		{"/", true},
		{"/var/lib/sandboxd/wasm/modules/app.wasm", true},
		{"/srv/v1..2/app.wasm", true},
		{"/srv/..hidden", true},
		{"modules/app.wasm", true},
		{"mods/v1..2/app.wasm", true},
		{".", true},
		{"..", false},
		{"../x", false},
		{"../../srv/app.wasm", false},
		{"/srv/../etc", false}, // not clean: openGrants cleans first
		{"a/./b", false},
		{"a//b", false},
		{"/srv/", false},
		{"", false},
	} {
		name, ok := plainGrantName(tc.path)
		if ok != tc.ok || ok && name != tc.path {
			t.Errorf("plainGrantName(%q) = %q, %v; want ok %v and the path itself", tc.path, name, ok, tc.ok)
		}
	}
}

// TestOpenGrantPathPlain: with workers not confined, a clean path opens as
// it always did, by the same name; a relative path that climbs above the
// working folder is refused, and openGrants leaves it out (the worker then
// opens it itself).
func TestOpenGrantPathPlain(t *testing.T) {
	withGrantPolicy(t, GrantPolicy{})
	dir := t.TempDir()
	file := filepath.Join(dir, "m.wasm")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, dir, "grant_open.go"} { // the last relative to the test's folder
		f, err := openGrantPath(p, false)
		if err != nil {
			t.Fatalf("open %q: %v", p, err)
		}
		if f.Name() != p {
			t.Errorf("open %q named %q", p, f.Name())
		}
		_ = f.Close()
	}
	climb := filepath.Join("..", filepath.Base(mustGetwd(t)), "grant_open.go")
	if _, err := os.Stat(climb); err != nil {
		t.Fatalf("the climbing path should name a real file: %v", err)
	}
	if _, err := openGrantPath(climb, false); !errors.Is(err, errGrantRefused) {
		t.Fatalf("open %q = %v, want a refusal", climb, err)
	}
	files, names := openGrants([]string{file, climb})
	defer closeFiles(files)
	if len(files) != 1 || len(names) != 1 || names[0] != file {
		t.Fatalf("granted %v", names)
	}
}

// TestOpenGrantPathConfinedName: the confined walk names the file it opens
// by the clean path, as before.
func TestOpenGrantPathConfinedName(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "m.wasm")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	withGrantPolicy(t, GrantPolicy{Roots: []string{root}, Worker: grantWorker})
	f, err := openGrantPath(file+"/", false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if f.Name() != file {
		t.Fatalf("named %q, want %q", f.Name(), file)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

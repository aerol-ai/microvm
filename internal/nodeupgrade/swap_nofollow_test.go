package nodeupgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// swapRoles are every role the upgrader swaps a file for.
var swapRoles = []string{
	roleSandboxd, roleToolboxd, roleCaddy,
	roleRootd, roleRootdManifest, roleRootdSig,
	roleFirecracker, roleJailer, roleKernel, roleKernelConfig,
}

// victim is a file a planted name points at; unchanged checks nothing was
// written, given an owner or given a mode through the name.
type victim struct {
	path string
	data []byte
	mode os.FileMode
}

func newVictim(t *testing.T, dir string) victim {
	t.Helper()
	v := victim{path: filepath.Join(dir, "victim"), data: []byte("a file only root should write\n"), mode: 0o600}
	writeMode(t, v.path, v.data, v.mode)
	return v
}

func (v victim) unchanged(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(v.path)
	if err != nil || string(got) != string(v.data) {
		t.Fatalf("the link's target now holds %q, %v", got, err)
	}
	if m := modeOf(t, v.path); m != v.mode {
		t.Fatalf("the link's target mode is %v, want %v", m, v.mode)
	}
}

func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// plantBeforeCreate plants a name at path right before the upgrader
// creates it: after its own remove, so only the open's flags stand
// between the write and the name.
func plantBeforeCreate(t *testing.T, path string, plant func(string) error) {
	t.Helper()
	orig := beforeCreate
	t.Cleanup(func() { beforeCreate = orig })
	beforeCreate = func(p string) {
		if p == path {
			if err := plant(p); err != nil {
				t.Error(err)
			}
		}
	}
}

// The upgrader writes <file>.new and <file>.prev as root in folders it
// does not own, for every role. A name already there, or one planted
// between its remove and its create, is removed or refused: nothing is
// ever written, chowned or chmodded through it (hardening).
func TestSwapNeverWritesThroughALink(t *testing.T) {
	if newFileFlags&os.O_EXCL == 0 || newFileFlags&syscall.O_NOFOLLOW == 0 {
		t.Fatal("the temporary and *.prev files must be created with O_EXCL and O_NOFOLLOW")
	}
	old, next := []byte("old file\n"), []byte("new file\n")
	type setup struct {
		dir, dst, staged string
		v                victim
	}
	newSetup := func(t *testing.T) setup {
		dir := t.TempDir()
		s := setup{dir: dir, dst: filepath.Join(dir, "file"), staged: filepath.Join(dir, "staged"), v: newVictim(t, dir)}
		writeMode(t, s.dst, old, 0o755)
		writeFile(t, s.staged, next)
		return s
	}
	hardlink := func(v victim) func(string) error { return func(p string) error { return os.Link(v.path, p) } }
	softlink := func(v victim) func(string) error { return func(p string) error { return os.Symlink(v.path, p) } }

	for _, role := range swapRoles {
		t.Run(role, func(t *testing.T) {
			t.Run("a link at .new is replaced", func(t *testing.T) {
				s := newSetup(t)
				symlink(t, s.v.path, s.dst+".new")
				if err := swapIn(s.staged, s.dst, role); err != nil {
					t.Fatal(err)
				}
				s.v.unchanged(t)
				if readFile(t, s.dst) != string(next) || readFile(t, s.dst+".prev") != string(old) {
					t.Fatalf("after the swap: %q / %q", readFile(t, s.dst), readFile(t, s.dst+".prev"))
				}
				if _, err := os.Lstat(s.dst + ".new"); !os.IsNotExist(err) {
					t.Fatalf(".new is still there: %v", err)
				}
			})
			t.Run("a link at .prev is replaced, on a file system with no hard links too", func(t *testing.T) {
				s := newSetup(t)
				symlink(t, s.v.path, s.dst+".prev")
				orig := linkFile
				t.Cleanup(func() { linkFile = orig })
				linkFile = func(string, string) error { return errors.New("no hard links here (fake)") }
				if err := swapIn(s.staged, s.dst, role); err != nil {
					t.Fatal(err)
				}
				s.v.unchanged(t)
				if m := modeOf(t, s.dst+".prev"); !m.IsRegular() || readFile(t, s.dst+".prev") != string(old) {
					t.Fatalf(".prev is %v %q", m, readFile(t, s.dst+".prev"))
				}
			})
			for name, plant := range map[string]func(victim) func(string) error{"a link": softlink, "a hard link": hardlink} {
				t.Run(name+" planted at .new before the create is refused", func(t *testing.T) {
					s := newSetup(t)
					plantBeforeCreate(t, s.dst+".new", plant(s.v))
					if err := swapIn(s.staged, s.dst, role); err == nil {
						t.Fatal("swapped through a planted name")
					}
					s.v.unchanged(t)
					if readFile(t, s.dst) != string(old) {
						t.Fatalf("dst = %q", readFile(t, s.dst))
					}
				})
				t.Run(name+" planted at .prev before the copy is refused", func(t *testing.T) {
					s := newSetup(t)
					orig := linkFile
					t.Cleanup(func() { linkFile = orig })
					linkFile = func(string, string) error { return errors.New("no hard links here (fake)") }
					plantBeforeCreate(t, s.dst+".prev", plant(s.v))
					if err := swapIn(s.staged, s.dst, role); err == nil {
						t.Fatal("kept .prev through a planted name")
					}
					s.v.unchanged(t)
					if readFile(t, s.dst) != string(old) {
						t.Fatalf("dst = %q", readFile(t, s.dst))
					}
				})
				t.Run(name+" planted at .new before a put back is refused", func(t *testing.T) {
					s := newSetup(t)
					if err := swapIn(s.staged, s.dst, role); err != nil {
						t.Fatal(err)
					}
					plantBeforeCreate(t, s.dst+".new", plant(s.v))
					if err := putBack(s.dst, sum(old), role); err == nil {
						t.Fatal("put back through a planted name")
					}
					s.v.unchanged(t)
				})
			}
			t.Run("a put back replaces an old .new and never follows .prev", func(t *testing.T) {
				s := newSetup(t)
				if err := swapIn(s.staged, s.dst, role); err != nil {
					t.Fatal(err)
				}
				symlink(t, s.v.path, s.dst+".new")
				if err := putBack(s.dst, sum(old), role); err != nil {
					t.Fatal(err)
				}
				s.v.unchanged(t)
				if readFile(t, s.dst) != string(old) {
					t.Fatalf("after the put back: %q", readFile(t, s.dst))
				}
				// .prev is now a link to a file with the right bytes: not
				// the file the upgrader kept, so it is not put back.
				if err := swapIn(s.staged, s.dst, role); err != nil {
					t.Fatal(err)
				}
				good := filepath.Join(s.dir, "elsewhere")
				writeMode(t, good, old, 0o600)
				if err := os.Remove(s.dst + ".prev"); err != nil {
					t.Fatal(err)
				}
				symlink(t, good, s.dst+".prev")
				if err := putBack(s.dst, sum(old), role); !errors.Is(err, errNotPlainFile) {
					t.Fatalf("put back through a link at .prev: %v", err)
				}
				if readFile(t, s.dst) != string(next) || modeOf(t, good) != 0o600 {
					t.Fatalf("dst = %q, target mode %v", readFile(t, s.dst), modeOf(t, good))
				}
			})
		})
	}
}

// A whole upgrade and its rollback with a link at every file's .new and
// .prev: both run, and no link's target changes.
func TestUpgradeWithLinksPlantedAtEveryTemporaryName(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	pinned(t, old)
	r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
	v := newVictim(t, r.dir)
	paths := []string{r.paths.Sandboxd, r.paths.Toolboxd, r.paths.Caddy}
	for _, role := range fcRoles {
		paths = append(paths, r.u.rolePath(role))
	}
	plant := func() {
		for _, p := range paths {
			for _, ext := range []string{".new", ".prev"} {
				_ = os.Remove(p + ext)
				symlink(t, v.path, p+ext)
			}
		}
	}
	plant()
	if st, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil || st.Result != ResultUpgraded {
		t.Fatalf("%+v, %v\n%s", st, err, r.out)
	}
	v.unchanged(t)
	r.assertFC(next.byRole())
	for _, p := range paths {
		if m := modeOf(t, p+".prev"); !m.IsRegular() {
			t.Fatalf("%s.prev is %v", p, m)
		}
	}
	// Links at .new only: .prev is the rollback's to read.
	for _, p := range paths {
		symlink(t, v.path, p+".new")
	}
	if st, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true}); err != nil || st.Result != ResultUpgraded {
		t.Fatalf("%+v, %v\n%s", st, err, r.out)
	}
	v.unchanged(t)
	r.assertFC(old.byRole())
}

// runWithin runs the upgrade and fails the test if it has not ended in
// d. A FIFO left blocking it is opened for writing, so the test ends.
func runWithin(t *testing.T, r *rig, req Request, d time.Duration, fifo string) (*State, error) {
	t.Helper()
	type result struct {
		st  *State
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := r.u.Run(context.Background(), req)
		done <- result{st, err}
	}()
	select {
	case res := <-done:
		return res.st, res.err
	case <-time.After(d):
		if fifo != "" {
			if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				_ = f.Close()
			}
		}
		t.Fatalf("the upgrade is still running after %v", d)
		return nil, nil
	}
}

// A Firecracker path that holds no plain file is the operator's own and is
// never opened: a FIFO there must not block the upgrade (it holds the
// upgrade lock), a link to a device must not be read, and a folder must
// not fail it. The pair is kept, the other pair upgraded.
func TestFirecrackerPathThatIsNoPlainFile(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	for _, tc := range []struct {
		name string
		make func(t *testing.T, path string)
		mode os.FileMode // the type left at the path
	}{
		{"a FIFO", func(t *testing.T, path string) {
			if err := syscall.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}, os.ModeNamedPipe},
		{"a link to /dev/zero", func(t *testing.T, path string) { symlink(t, "/dev/zero", path) }, os.ModeSymlink},
		{"a folder", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}, os.ModeDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned(t, old)
			r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
			if err := os.Remove(r.paths.Kernel); err != nil {
				t.Fatal(err)
			}
			tc.make(t, r.paths.Kernel)
			st, err := runWithin(t, r, r.withFC(r.from(newRelease("v0.6.12")), next), 10*time.Second, r.paths.Kernel)
			if err != nil || st.Result != ResultUpgraded {
				t.Fatalf("%+v, %v\n%s", st, err, r.out)
			}
			if got := modeOf(t, r.paths.Kernel).Type(); got != tc.mode {
				t.Fatalf("the kernel path is now %v, want %v", got, tc.mode)
			}
			r.assertFC(map[string][]byte{roleFirecracker: next.firecracker, roleJailer: next.jailer, roleKernelConfig: old.config})
			if k := st.file(roleKernel); k == nil || k.Kept == "" || k.Changed || k.PrevSHA256 != "" {
				t.Fatalf("kernel = %+v", k)
			}
			if c := st.file(roleKernelConfig); c == nil || !strings.Contains(c.Kept, "kept with "+roleKernel) {
				t.Fatalf("kernel config = %+v", c)
			}
			done := make(chan error, 1)
			var got map[string]string
			go func() {
				var err error
				got, err = InstalledFiles(r.paths, true)
				done <- err
			}()
			select {
			case err := <-done:
				if _, ok := got[roleKernel]; err != nil || ok || got[roleFirecracker] != sum(next.firecracker) {
					t.Fatalf("InstalledFiles = %v, %v", got, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("InstalledFiles is still running")
			}
		})
	}
	// The other files are hashed as before, but a FIFO there fails the
	// upgrade at once instead of blocking it.
	t.Run("a FIFO at toolboxd's path", func(t *testing.T) {
		r := newRig(t, newRelease("v0.6.11"))
		if err := os.Remove(r.paths.Toolboxd); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(r.paths.Toolboxd, 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := runWithin(t, r, r.from(newRelease("v0.6.12")), 10*time.Second, r.paths.Toolboxd)
		if err == nil || !strings.Contains(err.Error(), "not a plain file") || st.Result != ResultFailed {
			t.Fatalf("%+v, %v", st, err)
		}
		r.never("stop sandboxd")
		if _, err := InstalledFiles(r.paths, false); err == nil || !strings.Contains(err.Error(), "not a plain file") {
			t.Fatalf("InstalledFiles = %v", err)
		}
	})
}

// A cluster stage hashes the Firecracker files only when the step names
// some for this node to install, and leaves out one this process cannot
// read (a split node's root-only jailer) instead of failing the stage.
func TestInstalledFilesFirecracker(t *testing.T) {
	old := newFCSet("v1.15.1")
	r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
	got, err := InstalledFiles(r.paths, false)
	if err != nil || len(got) != 3 || got[roleFirecracker] != "" {
		t.Fatalf("no Firecracker files in the step: %v, %v", got, err)
	}
	if got, err := InstalledFiles(r.paths, true); err != nil || len(got) != 7 || got[roleJailer] != sum(old.jailer) {
		t.Fatalf("the step names them: %v, %v", got, err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads a file at mode 0000")
	}
	if err := os.Chmod(r.paths.Jailer, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(r.paths.Jailer, 0o755) })
	if got, err := InstalledFiles(r.paths, true); err != nil || len(got) != 6 || got[roleJailer] != "" || got[roleFirecracker] != sum(old.firecracker) {
		t.Fatalf("an unreadable jailer: %v, %v", got, err)
	}
	// Another role's unreadable file still fails, as before.
	if err := os.Chmod(r.paths.Toolboxd, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(r.paths.Toolboxd, 0o755) })
	if _, err := InstalledFiles(r.paths, false); err == nil {
		t.Fatal("an unreadable toolboxd was left out")
	}
}

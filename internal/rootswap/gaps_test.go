package rootswap

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootfolder"
	"golang.org/x/sys/unix"
)

// refusedUnlessRoot runs check in a subtest that is skipped as root. Root
// has CAP_DAC_OVERRIDE, so the kernel refuses none of the folder modes the
// check relies on (#2383).
func refusedUnlessRoot(t *testing.T, name string, check func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root has CAP_CHOWN and CAP_DAC_OVERRIDE: the kernel refuses nothing here")
		}
		check(t)
	})
}

func stageReady(t *testing.T) (layout, release) {
	t.Helper()
	l := newLayout(t)
	r := l.stageRelease(t, []byte("helper-bytes"), "v1.2.3")
	return l, r
}

func TestInstallSymlinkAndRename(t *testing.T) {
	l, r := stageReady(t)
	if err := os.Remove(filepath.Join(l.stage, BinaryName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(l.stage, BinaryName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(l.stage, l.bin, r.m); err == nil {
		t.Fatal("a symlink was installed as the helper")
	}

	l, r = stageReady(t)
	if err := os.MkdirAll(l.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// The copy's final name is fixed by the manifest. A directory there
	// is what rename finds after the copy has been checked.
	if err := os.Mkdir(filepath.Join(l.bin, copyName(r.m)), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(l.stage, l.bin, r.m); err == nil {
		t.Fatal("renamed the copy onto a directory")
	}
}

func TestInstallCopyRefuses(t *testing.T) {
	t.Run("shorter than the manifest", func(t *testing.T) {
		l, r := stageReady(t)
		afterOpen = func() { _ = os.Truncate(filepath.Join(l.stage, BinaryName), 0) }
		t.Cleanup(func() { afterOpen = nil })
		if _, err := Install(l.stage, l.bin, r.m); err == nil || !strings.Contains(err.Error(), "gave") {
			t.Fatalf("a truncated staged file: %v", err)
		}
	})
	t.Run("longer than the manifest", func(t *testing.T) {
		l, r := stageReady(t)
		afterOpen = func() {
			f, err := os.OpenFile(filepath.Join(l.stage, BinaryName), os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return
			}
			_, _ = f.Write(bytes.Repeat([]byte{1}, int(r.m.Size)+8))
			_ = f.Close()
		}
		t.Cleanup(func() { afterOpen = nil })
		if _, err := Install(l.stage, l.bin, r.m); err == nil || !strings.Contains(err.Error(), "grew") {
			t.Fatalf("a staged file that grew: %v", err)
		}
	})
	refusedUnlessRoot(t, "folder not writable", func(t *testing.T) {
		l, r := stageReady(t)
		if err := os.MkdirAll(l.bin, 0o700); err != nil {
			t.Fatal(err)
		}
		afterOpen = func() { _ = os.Chmod(l.bin, 0o555) }
		t.Cleanup(func() {
			afterOpen = nil
			_ = os.Chmod(l.bin, 0o700)
		})
		if _, err := Install(l.stage, l.bin, r.m); err == nil {
			t.Fatal("copied into a folder the owner cannot write")
		}
	})
	t.Run("file size limit", func(t *testing.T) {
		l, r := stageReady(t)
		signal.Ignore(unix.SIGXFSZ)
		t.Cleanup(func() { signal.Reset(unix.SIGXFSZ) })
		var old unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
		afterOpen = func() {
			_ = unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: old.Max})
		}
		t.Cleanup(func() {
			afterOpen = nil
			_ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old)
		})
		if _, err := Install(l.stage, l.bin, r.m); err == nil {
			t.Fatal("copied a binary past the file-size limit")
		}
	})
}

func TestStageOneReadOfADirectory(t *testing.T) {
	// A directory opens, and reading it is not a copy of a file.
	if _, err := stageOne(t.TempDir(), shortDir(t), BinaryName); err == nil {
		t.Fatal("staged a directory")
	}
}

func TestRemoveAndSweepFailures(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&Installed{Path: nested}).Remove(); err == nil {
		t.Fatal("removed a directory that still holds a file")
	}

	bin := filepath.Join(shortDir(t), "copies")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(bin, BinaryName+"-stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if err := Sweep(bin); err == nil {
		t.Fatal("swept an immutable copy")
	}
}

func TestFloorWriteAndSyncEdges(t *testing.T) {
	_, priv := throwaway(t)
	s := signedFor(t, priv, []byte("helper"), "v1.0.0")
	bin := filepath.Join(shortDir(t), "copies")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// 0555 still passes the folder rule (nobody else can write it) and
	// then the create of the floor file fails.
	refusedUnlessRoot(t, "folder not writable", func(t *testing.T) {
		if err := os.Chmod(bin, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(bin, 0o700) })
		if err := WriteFloor(bin, s); err == nil {
			t.Fatal("wrote a floor into a folder the owner cannot write")
		}
	})
	if err := syncFolder(-1); err == nil {
		t.Fatal("synced a folder that is not open")
	}
}

// Search permission is checked when the name is opened, not when the
// directory descriptor was taken. 000 is neither a missing file nor a link.
func TestOpenStagedWhenTheFolderCannotBeSearched(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root has CAP_DAC_OVERRIDE: it searches a 000 folder anyway (#2383)")
	}
	dir := shortDir(t)
	if err := os.WriteFile(filepath.Join(dir, BinaryName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		_ = unix.Close(dfd)
	})
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openStaged(dfd, BinaryName); err == nil {
		t.Fatal("opened a staged file in a folder that cannot be searched")
	}
}

// The kernel RNG does not fail. The draw is what names the staged copy,
// the installed copy and the floor file, so each of those stops there.
func TestNamesThatCannotBeDrawn(t *testing.T) {
	l, r := stageReady(t)
	dir := shortDir(t)
	src := filepath.Join(dir, "from")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })

	saved := rootfolder.ReadRand
	rootfolder.ReadRand = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	t.Cleanup(func() { rootfolder.ReadRand = saved })

	if _, err := stageOne(src, dir, BinaryName); err == nil {
		t.Fatal("staged a file it could not name")
	}
	if _, err := Install(l.stage, l.bin, r.m); err == nil {
		t.Fatal("installed a copy it could not name")
	}
	if err := replaceFile(dfd, FloorName, []byte("x")); err == nil {
		t.Fatal("wrote a floor it could not name")
	}
}

// The copy is checked after it is closed. Swapping that name for a FIFO
// once the bytes are there is a file the check did not just write.
func TestCheckCopySeesAFileSwappedIn(t *testing.T) {
	l := newLayout(t)
	body := bytes.Repeat([]byte("x"), 4<<20)
	r := l.stageRelease(t, body, "v9.9.9")
	if err := os.MkdirAll(l.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				ents, _ := os.ReadDir(l.bin)
				for _, e := range ents {
					if !strings.HasPrefix(e.Name(), ".") {
						continue
					}
					p := filepath.Join(l.bin, e.Name())
					fi, err := os.Lstat(p)
					if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
						continue
					}
					if err := os.Remove(p); err != nil {
						continue
					}
					// A FIFO opened for reading here would wait for a
					// writer. A directory does not, and it is not the
					// regular file the copy just wrote.
					_ = os.Mkdir(p, 0o700)
				}
			}
		}
	}()
	defer close(stop)
	deadline := time.Now().Add(3 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		_, last = Install(l.stage, l.bin, r.m)
		if last != nil && strings.Contains(last.Error(), "not the file just written") {
			return
		}
	}
	t.Fatalf("the copy was not swapped out from under the check, last error %v", last)
}

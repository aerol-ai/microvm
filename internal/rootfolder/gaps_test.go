package rootfolder

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"golang.org/x/sys/unix"
)

// An immutable socket still takes a no-op chown (uid -1, our own group)
// and then refuses chmod. That is the only way the mode set fails while
// the socket is still the one just bound.
func TestListenChmodOfAnImmutableSocket(t *testing.T) {
	if fileflag.Set(t.TempDir(), false) != nil {
		t.Skip("chmod is refused here by the user-immutable flag, which this OS does not have")
	}
	dir := shortDir(t)
	var tmp string
	afterBind = func(_ int, name string) {
		tmp = name
		// The flag has to be set on the path. The same flag on the
		// descriptor this open returns does not stick, and chmod then
		// succeeds.
		_ = fileflag.Set(filepath.Join(dir, name), true)
	}
	t.Cleanup(func() {
		afterBind = nil
		if tmp != "" {
			_ = fileflag.Set(filepath.Join(dir, tmp), false)
		}
	})
	ln, _, err := Listen(filepath.Join(dir, "root.sock"), os.Getgid())
	if err == nil {
		_ = ln.Close()
		t.Fatal("chmod of an immutable socket succeeded")
	}
	if !strings.Contains(err.Error(), "operation not permitted") {
		t.Fatalf("Listen = %v, want the chmod refused", err)
	}
}

// The destination name is checked before the bind. A directory put there
// afterwards is what rename finds, and rename will not replace it.
func TestListenRenameOntoADirectory(t *testing.T) {
	dir := shortDir(t)
	afterBind = func(dfd int, _ string) {
		_ = unix.Mkdirat(dfd, "root.sock", 0o700)
	}
	t.Cleanup(func() { afterBind = nil })
	ln, _, err := Listen(filepath.Join(dir, "root.sock"), os.Getgid())
	if err == nil {
		_ = ln.Close()
		t.Fatal("renamed a socket onto a directory")
	}
}

// The socket is renamed through the directory handle. The path Listen
// stats afterwards is the caller's path: if that directory has been
// replaced by a file, the stat fails and the socket is not returned.
func TestListenStatAfterTheFolderMoved(t *testing.T) {
	dir := shortDir(t)
	moved := dir + ".moved"
	afterBind = func(int, string) {
		if err := os.Rename(dir, moved); err != nil {
			return
		}
		_ = os.WriteFile(dir, []byte("x"), 0o600)
	}
	t.Cleanup(func() {
		afterBind = nil
		_ = os.RemoveAll(moved)
		_ = os.Remove(dir)
	})
	ln, _, err := Listen(filepath.Join(dir, "root.sock"), os.Getgid())
	if err == nil {
		_ = ln.Close()
		t.Fatal("Listen statted a path whose folder was gone")
	}
}

// Opening / is the first step of a walk. With every descriptor in use it
// fails before any name is opened, which is the only failure stat of a
// live directory fd does not cover.
func TestWalkFolderWhenNoDescriptorIsLeft(t *testing.T) {
	var files []*os.File
	for {
		f, err := os.Open("/dev/null")
		if err != nil {
			break
		}
		files = append(files, f)
	}
	_, err := WalkFolder("/tmp", false, func(string, *unix.Stat_t, bool) error { return nil })
	for _, f := range files {
		_ = f.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "open /") {
		t.Fatalf("WalkFolder = %v, want the open of / to fail", err)
	}
}

// TmpName refuses when the RNG does. Listen must stop before it binds:
// a name it could not draw is not a socket it should leave behind.
func TestTmpNameAndListenWhenRandFails(t *testing.T) {
	ReadRand = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	t.Cleanup(func() { ReadRand = randRead })
	if _, err := TmpName("root.sock"); err == nil {
		t.Fatal("TmpName drew a name with no entropy")
	}
	dir := shortDir(t)
	ln, _, err := Listen(filepath.Join(dir, "root.sock"), os.Getgid())
	if err == nil {
		_ = ln.Close()
		t.Fatal("Listen bound a socket it could not name")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left %v", ents)
	}
}

// randRead is the real source, captured before a test replaces ReadRand.
var randRead = ReadRand

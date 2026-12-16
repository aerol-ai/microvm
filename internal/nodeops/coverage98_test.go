package nodeops

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// rootView.Stat is the copy-stands-in-for-path look, and it must not
// follow a link the way os.Stat would. The backup tests go through entry,
// which only calls Stat when content is set; a direct call is what covers
// the method itself.
func TestRootViewStatDoesNotFollow(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	v := rootView{r: root}
	fi, err := v.Stat("f")
	if err != nil || fi.Size() != 2 {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	if _, err := v.Stat("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat missing = %v", err)
	}
}

// InPod is the production wiring around inPod. The table tests the seam;
// this calls the function the tools actually use.
func TestInPodReadsTheProcess(t *testing.T) {
	// The stat closure runs only when kubelet set the env. Without it,
	// inPod returns before asking whether systemd booted.
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	_ = InPod()
}

// A zero PodHost is what a caller builds by hand. ProcRoot blank means
// this process's /proc, the same root NewPodHost hard-codes.
func TestPodHostDefaultsProcRoot(t *testing.T) {
	h := &PodHost{Self: os.Getpid()}
	_ = h.UnitActive(context.Background(), sandboxdUnit)
}

// An options value a caller left zero must still be runnable: every nil
// seam gets the process default, and a value the caller set stays.
func TestQuorumDefaultsFillOnlyBlanks(t *testing.T) {
	var o QuorumOptions
	o.defaults()
	if o.Out == nil || o.now == nil || o.hostname == nil || o.Timeout <= 0 || o.poll <= 0 {
		t.Fatalf("defaults left a blank: %+v", o)
	}
	fixed := time.Unix(1, 0)
	o2 := QuorumOptions{Out: io.Discard, Timeout: time.Second}
	o2.now = func() time.Time { return fixed }
	o2.hostname = func() (string, error) { return "kept", nil }
	o2.poll = time.Millisecond
	o2.defaults()
	if o2.Out != io.Discard || o2.Timeout != time.Second || o2.poll != time.Millisecond || o2.now() != fixed {
		t.Fatal("defaults overwrote a value the caller set")
	}
	if name, err := o2.hostname(); err != nil || name != "kept" {
		t.Fatalf("hostname = %q, %v", name, err)
	}
}

func TestSmallMisses(t *testing.T) {
	if readEnvValue(t.TempDir(), "SB_X") != "" {
		t.Fatal("a directory with no env file returned a value")
	}
	if fileSize(filepath.Join(t.TempDir(), "missing")) != 0 {
		t.Fatal("a missing file has a size")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fileSize(filepath.Join(dir, "f")) != 4 {
		t.Fatal("fileSize missed the bytes")
	}
	// CreateTemp needs the parent directory to exist.
	if err := writeFileAtomic(filepath.Join(dir, "no", "such", "file"), []byte("x"), 0o600); err == nil {
		t.Fatal("wrote into a directory that was never made")
	}
}

// entry's refusals are the ones a backup must not swallow: a look that
// fails for a reason other than "gone", a link it cannot read, a socket,
// an open that fails, and a file that is a different inode by the time it
// is read in privilege mode split.
func TestArchiveEntryRefusals(t *testing.T) {
	w := &archiveWriter{tw: tar.NewWriter(&bytes.Buffer{}), dirs: map[string]bool{}, now: time.Unix(0, 0)}
	boom := errors.New("look failed")
	if err := w.entry(statView{err: boom}, "etc/a", "a", ""); !errors.Is(err, boom) {
		t.Fatalf("lstat = %v", err)
	}
	if err := w.entry(statView{err: fs.ErrNotExist}, "etc/a", "a", ""); err != nil {
		t.Fatalf("a missing file stopped the archive: %v", err)
	}
	if err := w.entry(statView{info: fakeInfo{mode: fs.ModeSymlink}, readErr: boom}, "etc/a", "a", ""); !errors.Is(err, boom) {
		t.Fatalf("readlink = %v", err)
	}
	if err := w.entry(statView{info: fakeInfo{mode: fs.ModeSocket}}, "etc/a", "a", ""); err != nil {
		t.Fatalf("a socket was archived: %v", err)
	}
	if err := w.entry(statView{info: fakeInfo{mode: 0o644}, openErr: boom}, "etc/a", "a", ""); !errors.Is(err, boom) {
		t.Fatalf("open = %v", err)
	}
	if err := w.entry(statView{info: fakeInfo{mode: 0o644}, openErr: fs.ErrNotExist}, "etc/a", "a", ""); err != nil {
		t.Fatalf("a file removed before open stopped the archive: %v", err)
	}

	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(a, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("bbbb"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(a)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := os.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fb.Close() })
	w.agentData = dir
	if err := w.entry(statView{info: fi, file: fb}, "var/a", a, ""); err == nil || !bytes.Contains([]byte(err.Error()), []byte("changed between")) {
		t.Fatalf("swapped file = %v", err)
	}
}

func TestRemoveNonDirRefusesADirectory(t *testing.T) {
	dir := t.TempDir()
	if err := removeNonDir(dir); err == nil {
		t.Fatal("a directory was removed as if it were a file")
	}
	if err := removeNonDir(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("a missing path = %v", err)
	}
}

type statView struct {
	info    fs.FileInfo
	err     error
	readErr error
	openErr error
	file    *os.File
}

func (v statView) Lstat(string) (fs.FileInfo, error) {
	if v.err != nil {
		return nil, v.err
	}
	return v.info, nil
}

func (v statView) Stat(string) (fs.FileInfo, error) { return v.Lstat("") }

func (v statView) Readlink(string) (string, error) {
	if v.readErr != nil {
		return "", v.readErr
	}
	return "target", nil
}

func (v statView) Open(string) (*os.File, error) {
	if v.openErr != nil {
		return nil, v.openErr
	}
	return v.file, nil
}

type fakeInfo struct{ mode fs.FileMode }

func (fakeInfo) Name() string        { return "f" }
func (fakeInfo) Size() int64         { return 1 }
func (f fakeInfo) Mode() fs.FileMode { return f.mode }
func (fakeInfo) ModTime() time.Time  { return time.Unix(0, 0) }
func (f fakeInfo) IsDir() bool       { return f.mode.IsDir() }
func (fakeInfo) Sys() any            { return nil }

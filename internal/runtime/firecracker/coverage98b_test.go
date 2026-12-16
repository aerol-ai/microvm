package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"golang.org/x/sys/unix"
)

// cov98Dest is a copy destination whose later steps fail on purpose.
type cov98Dest struct {
	writeErr error
	truncErr error
	syncErr  error
	closeErr error
}

func (d *cov98Dest) WriteAt(p []byte, _ int64) (int, error) {
	if d.writeErr != nil {
		return 0, d.writeErr
	}
	return len(p), nil
}
func (d *cov98Dest) Truncate(int64) error { return d.truncErr }
func (d *cov98Dest) Sync() error          { return d.syncErr }
func (d *cov98Dest) Close() error         { return d.closeErr }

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

func cov98File(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCoverage98CopyFailures(t *testing.T) {
	src := cov98File(t, "hello")
	empty := cov98File(t, "")
	prevOpen := copyFileOpenDst
	t.Cleanup(func() { copyFileOpenDst = prevOpen })

	copyFileOpenDst = func(string, os.FileMode) (copyFileDest, error) {
		return &cov98Dest{truncErr: errors.New("trunc")}, nil
	}
	if err := copyFromChroot(empty, filepath.Join(t.TempDir(), "a")); err == nil {
		t.Fatal("copy truncate")
	}
	copyFileOpenDst = func(string, os.FileMode) (copyFileDest, error) {
		return &cov98Dest{syncErr: errors.New("sync")}, nil
	}
	if err := copyFromChroot(empty, filepath.Join(t.TempDir(), "b")); err == nil {
		t.Fatal("copy sync")
	}

	prevPriv := openPrivateRootfs
	prevClone := cloneFileFn
	t.Cleanup(func() {
		openPrivateRootfs = prevPriv
		cloneFileFn = prevClone
	})
	cloneFileFn = func(string, string) error { return errors.New("no reflink") }
	openPrivateRootfs = func(string) (copyFileDest, error) {
		return &cov98Dest{writeErr: errors.New("write")}, nil
	}
	if err := copyOverlayImage(src, filepath.Join(t.TempDir(), "ov")); err == nil {
		t.Fatal("overlay write")
	}
	openPrivateRootfs = func(string) (copyFileDest, error) {
		return &cov98Dest{closeErr: errors.New("close")}, nil
	}
	if err := copyOverlayImage(empty, filepath.Join(t.TempDir(), "ov2")); err == nil {
		t.Fatal("overlay close")
	}

	prevFrom := cloneFromFn
	t.Cleanup(func() { cloneFromFn = prevFrom })
	d := &Driver{}
	out := filepath.Join(t.TempDir(), "saved")
	cloneFromFn = func(*os.File, string) error { return nil }
	if err := d.saveTemplateOverlay(context.Background(), "", src, out); err == nil {
		t.Fatal("sync missing")
	}
	cloneFromFn = func(_ *os.File, path string) error {
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			return err
		}
		return fileflag.Set(path, true)
	}
	t.Cleanup(func() { _ = fileflag.Set(out, false) })
	if err := d.saveTemplateOverlay(context.Background(), "", src, out); err == nil {
		t.Fatal("chmod immutable")
	}
}

func TestCoverage98Writes(t *testing.T) {
	dir := t.TempDir()
	cov98WithFsize(t, 0, func() {
		if err := writeGuestAttestation(dir, guestAttestation{}); err == nil {
			t.Fatal("attestation write")
		}
		if err := writeMoveEntry(filepath.Join(dir, "mem"), &tar.Header{Name: "mem", Size: 4}, bytes.NewReader([]byte("abcd"))); err == nil {
			t.Fatal("move write")
		}
	})
	cov98WithFsize(t, 64, func() {
		table := sparseTable([]byteRange{{0, 1}})
		body := append(append([]byte{}, table...), 'x')
		h := &tar.Header{Name: "mem", Size: int64(len(body)), PAXRecords: map[string]string{sparseSizeKey: strconv.FormatInt(1<<20, 10)}}
		if err := writeMoveEntry(filepath.Join(t.TempDir(), "sparse"), h, bytes.NewReader(body)); err == nil {
			t.Fatal("move truncate")
		}
	})
}

package safetar

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExtractDirectoryWhereAFileIs(t *testing.T) {
	s := newSandbox(t)
	// A file already occupies the name, so the directory cannot be made.
	_, err := Extract(bytes.NewReader(archive(t, file("foo", "x"), dir("foo"))), s.dest, Limits{})
	if err == nil {
		t.Fatal("a directory on top of a file must fail")
	}
	s.assertOutsideUntouched(t)
}

// skipIfRoot skips a test whose failure is a write the kernel refuses:
// root has CAP_DAC_OVERRIDE and writes into a 0555 folder anyway (#2383).
// TestExtractDirectoryWhereAFileIs and TestExtractSymlinkParentIsAFile
// cover a failed create for every user.
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root has CAP_DAC_OVERRIDE: the kernel refuses nothing here")
	}
}

func TestExtractFileInReadOnlyDirectory(t *testing.T) {
	skipIfRoot(t)
	s := newSandbox(t)
	ro := filepath.Join(s.dest, "ro")
	if err := os.Mkdir(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
	// The directory exists, so creating it is a no-op; the temp file
	// cannot be created in a directory the process cannot write.
	if _, err := Extract(bytes.NewReader(archive(t, file("ro/a.txt", "hi"))), s.dest, Limits{}); err == nil {
		t.Fatal("a file in a read-only directory must fail")
	}
}

func TestExtractSymlinkParentIsAFile(t *testing.T) {
	s := newSandbox(t)
	if _, err := Extract(bytes.NewReader(archive(t, file("foo", "x"), symlink("foo/link", "t"))), s.dest, Limits{}); err == nil {
		t.Fatal("a symlink under a file must fail")
	}
	s.assertOutsideUntouched(t)
}

func TestExtractSymlinkInReadOnlyDirectory(t *testing.T) {
	skipIfRoot(t)
	s := newSandbox(t)
	ro := filepath.Join(s.dest, "ro")
	if err := os.Mkdir(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
	if _, err := Extract(bytes.NewReader(archive(t, symlink("ro/link", "t"))), s.dest, Limits{}); err == nil {
		t.Fatal("a symlink in a read-only directory must fail")
	}
}

func TestExtractFolderModeOnImmutableDirectory(t *testing.T) {
	s := newSandbox(t)
	locked := filepath.Join(s.dest, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("chflags", "uchg", locked).Run(); err != nil {
		t.Skip("chflags uchg is not available")
	}
	t.Cleanup(func() { _ = exec.Command("chflags", "nouchg", locked).Run() })
	// The folder is already there, so extraction only applies the archive
	// mode, which an immutable directory refuses.
	_, err := Extract(bytes.NewReader(archive(t, dir("locked"))), s.dest, Limits{})
	if err == nil {
		t.Fatal("chmod of an immutable folder must fail")
	}
	if errors.Is(err, ErrUnsafe) {
		t.Fatalf("err = %v, want a filesystem error", err)
	}
}

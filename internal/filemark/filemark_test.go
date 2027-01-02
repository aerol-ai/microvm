package filemark

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// bareInfo is a FileInfo whose Sys is not the platform's stat: the key is
// then its modification time and size alone.
type bareInfo struct{ os.FileInfo }

func (bareInfo) Sys() any { return nil }

func TestOfWithoutThePlatformStat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := Of(bareInfo{fi}), Of(fi); got == want || got == "" {
		t.Fatalf("without the platform stat: %q (with it %q)", got, want)
	}
}

func mark(t *testing.T, path string) string {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return Of(fi)
}

// A read is not a change; a write is, even one of the same size that puts
// the old modification time back; and so is a new file at the path with
// the same time and size (the kubelet's swap, an atomic rename).
func TestOf(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(path, []byte("root copy A"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	before := mark(t, path)
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if after := mark(t, path); after != before {
		t.Fatalf("a read moved the key: %s → %s", before, after)
	}

	// The same size, the old modification time put back: the change time
	// still moves. It has a one-second grain on some file systems, so wait
	// past it.
	time.Sleep(1100 * time.Millisecond)
	if err := os.WriteFile(path, []byte("root copy B"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	rewritten := mark(t, path)
	if rewritten == before {
		t.Fatal("a write of the same size with the old modification time back left the key as it was")
	}

	// A new file, renamed over the path, with the same time and size.
	next := filepath.Join(dir, "next")
	if err := os.WriteFile(next, []byte("root copy C"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(next, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if mark(t, path) == rewritten {
		t.Fatal("a new file at the path with the same time and size left the key as it was")
	}
}

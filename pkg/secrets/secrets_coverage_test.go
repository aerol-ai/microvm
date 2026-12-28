package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrGenerateKeyMkdirFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blocker, "nested", "key")
	if _, err := loadOrGenerateKey("", path); err == nil {
		t.Fatal("expected mkdir failure when parent path is a file")
	}
}

func TestLoadOrGenerateKeyRandFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fresh", "key")
	old := randReader
	randReader = errReader{}
	t.Cleanup(func() { randReader = old })
	if _, err := loadOrGenerateKey("", path); err == nil {
		t.Fatal("expected error when random source fails during key generation")
	}
}

func TestNewCipherLoadKeyFailure(t *testing.T) {
	// The key's folder is a link to nothing, so no user can make it. A
	// missing path at / would not do: root makes it, and leaves it on the
	// host (#2383).
	dir := t.TempDir()
	parent := filepath.Join(dir, "parent")
	if err := os.Symlink(filepath.Join(dir, "missing", "dir"), parent); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCipher("", filepath.Join(parent, "key")); err == nil {
		t.Fatal("expected error from loadOrGenerateKey failure")
	}
}

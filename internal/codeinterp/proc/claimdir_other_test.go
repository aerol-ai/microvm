//go:build !linux

package proc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/internal/fileflag"
)

// chmodRefusedDir returns a folder of ours, mode 0755, whose user-immutable
// flag makes claimDir's chmod to 0700 fail.
func chmodRefusedDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(dir, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fileflag.Set(dir, false) })
	return dir
}

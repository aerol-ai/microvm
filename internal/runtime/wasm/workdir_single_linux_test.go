//go:build linux

package wasm

import (
	"os"
	"path/filepath"
	"testing"
)

// TestShareSingleWorkDirLeavesOthersFiles: a file or folder in /work that
// sandboxd does not own (a worker's, say) keeps its owner, group and mode,
// and the walk does not enter the folder.
func TestShareSingleWorkDirLeavesOthersFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a file of another user")
	}
	d, _, _, _ := splitDriver(t)
	d.cfg.Worker.GID = workGroup()
	work := filepath.Join(d.cfg.RunDir, "sb-1")
	theirs := filepath.Join(work, "theirs")
	inside := filepath.Join(work, "theirdir", "f")
	if err := os.MkdirAll(filepath.Dir(inside), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{theirs, inside} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{theirs, filepath.Dir(inside)} {
		if err := os.Lchown(p, 70002, 70002); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{theirs: 0o600, filepath.Dir(inside): 0o700, inside: 0o600} {
		if mode, gid := fileState(t, path); mode != want || (path != inside && gid != 70002) {
			t.Errorf("%s: %v group %d, want it left", path, mode, gid)
		}
	}
}

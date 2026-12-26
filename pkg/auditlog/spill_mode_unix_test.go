//go:build unix

package auditlog

import (
	"io/fs"
	"os"
	"syscall"
	"testing"
)

// TestSpillFileMode: a spill file and its lock are 0600 unless the writer
// asks for more. A WASM worker in privilege mode split asks for 0640, so
// sandboxd's drain, in the worker's group, can read what it spilled.
func TestSpillFileMode(t *testing.T) {
	umask := syscall.Umask(0)
	syscall.Umask(umask)
	for _, tc := range []struct {
		name string
		mode fs.FileMode
		want fs.FileMode
	}{
		{"the default", 0, 0o600},
		{"shared with the group", 0o640, 0o640},
		{"type bits are not kept", fs.ModeDir | 0o640, 0o640},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sp := SpillFileIn(t.TempDir())
			sp.Mode = tc.mode
			if err := sp.Append([]Event{{Kind: "gap"}}); err != nil {
				t.Fatal(err)
			}
			want := tc.want &^ fs.FileMode(umask)
			for _, p := range []string{sp.Path, sp.LockPath} {
				st, err := os.Lstat(p)
				if err != nil {
					t.Fatal(err)
				}
				if !st.Mode().IsRegular() || st.Mode().Perm() != want {
					t.Fatalf("%s is %v, want a regular file %v", p, st.Mode(), want)
				}
			}
		})
	}
}

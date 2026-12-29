package nodeops

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/internal/rootfolder"
)

// setReadRand replaces rootfolder.ReadRand, which names writeFileAt's
// temporary file, for one test.
func setReadRand(t *testing.T, f func([]byte) (int, error)) {
	t.Helper()
	saved := rootfolder.ReadRand
	rootfolder.ReadRand = f
	t.Cleanup(func() { rootfolder.ReadRand = saved })
}

// openDir opens path as writeFileAt's folder handle.
func openDir(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

var errNoEntropy = errors.New("no entropy")

// TestWriteFileAtFailures (#2169 follow-up): each step of writeFileAt that
// can fail returns its error, writes nothing in the name's place, and
// leaves no temporary file of its own behind. A file of that temporary
// name that was there before is not its own, and stays.
func TestWriteFileAtFailures(t *testing.T) {
	const base = "request"
	zeros := func(b []byte) (int, error) { clear(b); return len(b), nil }
	taken := "." + base + ".0000000000000000"
	cases := []struct {
		name    string
		rand    func([]byte) (int, error)
		setup   func(t *testing.T, dir string)
		wantErr error
		want    map[string]string
	}{
		{
			name:    "no name for the temp file",
			rand:    func([]byte) (int, error) { return 0, errNoEntropy },
			wantErr: errNoEntropy,
			want:    map[string]string{},
		},
		{
			name: "a file of the temp name is there already",
			rand: zeros,
			setup: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, taken), "theirs")
			},
			wantErr: fs.ErrExist,
			want:    map[string]string{taken: "theirs"},
		},
		{
			name: "a folder in the name's place",
			setup: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, base, "kept"), "x")
			},
			wantErr: syscall.EISDIR,
			want:    map[string]string{base: "/", filepath.Join(base, "kept"): "x"},
		},
		{
			name: "written",
			want: map[string]string{base: "restored\n"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rand != nil {
				setReadRand(t, tc.rand)
			}
			dir := t.TempDir()
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			err := writeFileAt(openDir(t, dir), base, []byte("restored\n"), filepath.Join(dir, base))
			if tc.wantErr == nil && err != nil || tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if got := files(t, dir); !maps.Equal(got, tc.want) {
				t.Fatalf("folder holds %v, want %v", got, tc.want)
			}
			if tc.wantErr == nil {
				if m := mode(t, filepath.Join(dir, base)); m != 0o600 {
					t.Fatalf("mode %o, want 600", m)
				}
			}
		})
	}
}

// TestRestoreRequestWriteFails (#2169 follow-up): when the request cannot
// be written, the restore says so and names the file to create by hand;
// it does not report the generation as if the next start will look.
func TestRestoreRequestWriteFails(t *testing.T) {
	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	writeSnapshotMeta(t, filepath.Join(src.lib, "raft"), 12, "node-a")
	archive := src.backup(t, BackupOptions{}).Output

	dst := t.TempDir()
	raftDir := filepath.Join(dst, "var", "lib", "sandboxd", "raft")
	setRestoreHook(t, func(stage, _ string) {
		if stage == "keys" {
			write(t, filepath.Join(raftDir, raftlogdir.RestoreRequestName, "kept"), "x")
		}
	})
	_, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: dst})
	if err == nil || !strings.Contains(err.Error(), "could not be written") ||
		!strings.Contains(err.Error(), filepath.Join(raftDir, raftlogdir.RestoreRequestName)) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if strings.Contains(out, "generation id") {
		t.Fatalf("the report ran after a failed request:\n%s", out)
	}
	entries, err := os.ReadDir(raftDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if rootfolder.IsTmpName(e.Name(), raftlogdir.RestoreRequestName) {
			t.Fatalf("temp file left in the Raft folder: %s", e.Name())
		}
	}
}

// TestNewestSnapshotVotersNoFolder: a Raft folder that is not there has no
// snapshot to read.
func TestNewestSnapshotVotersNoFolder(t *testing.T) {
	if got, ok := newestSnapshotVoters(filepath.Join(t.TempDir(), "missing")); ok || got != nil {
		t.Fatalf("voters = %v, %v", got, ok)
	}
}

// TestSnapshotVotersAtListingFails: a listing of the snapshots folder that
// fails part way gives no answer, even when the names it read hold a
// snapshot: a newer one may be among the names it did not read.
func TestSnapshotVotersAtListingFails(t *testing.T) {
	dir := t.TempDir()
	writeSnapshotMeta(t, dir, 9, "node-a")
	saved := readDirNames
	t.Cleanup(func() { readDirNames = saved })
	readDirNames = func(f *os.File, n int) ([]string, error) {
		names, err := saved(f, n)
		if err != nil {
			t.Fatal(err)
		}
		return names, errors.New("readdirent: input/output error")
	}
	if got, ok := newestSnapshotVoters(dir); ok || got != nil {
		t.Fatalf("a failed listing gave voters %v, %v", got, ok)
	}
	// The same folder, listed whole, has the snapshot: the answer above is
	// the failed listing's.
	readDirNames = saved
	if got, ok := newestSnapshotVoters(dir); !ok || strings.Join(got, ",") != "node-a" {
		t.Fatalf("voters = %v, %v", got, ok)
	}
}

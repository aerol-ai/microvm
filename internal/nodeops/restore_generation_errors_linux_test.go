package nodeops

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// fdOf is the number of this process's descriptor open on path, from
// /proc/self/fd, which names the file by its path with no link in it.
func fdOf(t *testing.T, path string) int {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == resolved {
			n, err := strconv.Atoi(e.Name())
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("no descriptor open on %s", path)
	return -1
}

// TestWriteFileAtSyncFails (#2169 follow-up): a temp file whose content
// cannot be made durable is never renamed into the name's place, and is
// removed. The hook puts a pipe in place of the temp file's descriptor
// once its content is written; fsync of a pipe fails with EINVAL, as a
// disk that fails the flush would fail it.
func TestWriteFileAtSyncFails(t *testing.T) {
	const base = "request"
	dir := t.TempDir()
	p := make([]int, 2)
	if err := unix.Pipe2(p, unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) })
	swapped := false
	setRestoreHook(t, func(stage, path string) {
		if stage == "temp" {
			if err := unix.Dup3(p[0], fdOf(t, path), unix.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			swapped = true
		}
	})
	err := writeFileAt(openDir(t, dir), base, []byte("restored\n"), filepath.Join(dir, base))
	if !swapped || !errors.Is(err, unix.EINVAL) {
		t.Fatalf("err = %v (swapped %v), want EINVAL", err, swapped)
	}
	if got := files(t, dir); len(got) != 0 {
		t.Fatalf("folder holds %v after a failed sync, want nothing", got)
	}
}

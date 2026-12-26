//go:build linux

package wasm

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestShareSingleWorkDirSkipsBindMount: a bind mount in /work from the
// same disk is not entered, and its root is not changed. The device check
// cannot tell it from /work's own folders; the mount-root check
// (STATX_ATTR_MOUNT_ROOT) does.
func TestShareSingleWorkDirSkipsBindMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to bind-mount")
	}
	d, _, _, _ := splitDriver(t)
	g := workGroup()
	d.cfg.Worker.GID = g
	work := filepath.Join(d.cfg.RunDir, "sb-1")
	mnt := filepath.Join(work, "mnt")
	own := filepath.Join(work, "own")
	// Beside /work, in the same run dir: the same file system.
	outside := filepath.Join(d.cfg.RunDir, "outside")
	target := filepath.Join(outside, "f")
	for _, dir := range []string{mnt, outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{own, target} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var a, b syscall.Stat_t
	if err := syscall.Stat(work, &a); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Stat(outside, &b); err != nil {
		t.Fatal(err)
	}
	if a.Dev != b.Dev {
		t.Fatalf("set up: /work (dev %d) and the folder beside it (dev %d) are on two file systems", a.Dev, b.Dev)
	}
	if err := syscall.Mount(outside, mnt, "", syscall.MS_BIND, ""); err != nil {
		t.Skipf("bind mount: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(mnt, syscall.MNT_DETACH) })
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, mnt, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &stx); err != nil ||
		stx.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		t.Skipf("this kernel does not say which folder is a mount's root (Linux 5.8): %v", err)
	}
	if stx.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		t.Fatal("set up: the bind mount is not a mount root")
	}
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	if mode, gid := fileState(t, own); mode != 0o660 || gid != g {
		t.Fatalf("/work's own file: %v group %d, want 0660 group %d: not walked", mode, gid, g)
	}
	for _, p := range []string{outside, target} {
		if mode, gid := fileState(t, p); mode&0o070 != 0 || gid == g {
			t.Errorf("%s, behind the bind mount, went %v group %d", p, mode, gid)
		}
	}
}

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

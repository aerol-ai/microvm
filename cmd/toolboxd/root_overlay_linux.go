//go:build linux

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// overlayfsMagic is OVERLAYFS_SUPER_MAGIC from <linux/magic.h>.
const overlayfsMagic = 0x794c7630

// linuxRootOverlayOps makes the real system calls.
type linuxRootOverlayOps struct{}

func newRootOverlayOps() rootOverlayOps { return linuxRootOverlayOps{} }

func (linuxRootOverlayOps) rootIsOverlay() (bool, error) {
	var st unix.Statfs_t
	if err := unix.Statfs("/", &st); err != nil {
		return false, fmt.Errorf("statfs /: %w", err)
	}
	return int64(st.Type) == overlayfsMagic, nil
}

func (linuxRootOverlayOps) makeRootPrivate() error {
	return unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
}

func (linuxRootOverlayOps) mkdirAll(dir string, perm os.FileMode) error {
	return os.MkdirAll(dir, perm)
}

// mountDisk: noinit_itable keeps ext4 from starting its thread that zeroes
// inode tables in the background, which would write to the disk after the
// snapshot (and into every sandbox's copy). The host formats the disk with
// its inode tables already zeroed, so there is nothing for it to do.
func (linuxRootOverlayOps) mountDisk(device, dir string) error {
	return unix.Mount(device, dir, "ext4", 0, "noinit_itable")
}

func (linuxRootOverlayOps) mountOverlay(lower, upper, work, dir string) error {
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work)
	return unix.Mount("overlay", dir, "overlay", 0, opts)
}

func (linuxRootOverlayOps) unmount(dir string) error {
	return unix.Unmount(dir, 0)
}

// pivotInto is runc's pivot_root(".", "."): it needs no folder for the old
// root, which ends up mounted on top of the new one and is then detached.
func (linuxRootOverlayOps) pivotInto(dir string) error {
	oldRoot, err := unix.Open("/", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /: %w", err)
	}
	defer unix.Close(oldRoot)
	newRoot, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer unix.Close(newRoot)
	if err := unix.Fchdir(newRoot); err != nil {
		return fmt.Errorf("chdir %s: %w", dir, err)
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		_ = unix.Fchdir(oldRoot)
		return fmt.Errorf("pivot_root: %w", err)
	}
	// The old root is now stacked on the new one, at ".". Detach it; the
	// overlayfs keeps its own hold on it as its lower layer.
	if err := unix.Fchdir(oldRoot); err != nil {
		return fmt.Errorf("%w: chdir to the old root: %v", errAfterPivot, err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("%w: detach the old root: %v", errAfterPivot, err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("%w: chdir /: %v", errAfterPivot, err)
	}
	return nil
}

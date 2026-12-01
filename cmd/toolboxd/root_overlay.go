package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
)

// root_overlay.go gives a Firecracker template VM a writable root.
//
// A template's root disk is shared by every sandbox made from it, so it is
// attached read-only, and each VM also gets an overlay disk of its own
// (/dev/vdb). toolboxd-init runs `toolboxd --root-overlay /dev/vdb` first
// thing when the kernel command line asks for it (the template's snapshot
// VM only): the overlay disk becomes the upper layer of an overlayfs whose
// lower layer is the read-only root, and that overlayfs becomes the root.
// From then on every write outside /tmp lands on the overlay disk.
//
// It runs before toolboxd itself, while toolboxd-init is the only process,
// so nothing holds a file or a directory on the old root when it moves. The
// snapshot is taken later with the mount live in memory; each sandbox
// resumes with it, on a copy of the template's overlay disk as it was then
// (internal/runtime/firecracker, SnapshotTemplate). Nothing ever moves a
// root under running programs.
//
// Any failure before the move leaves the root as it was (read-only) and
// says why; toolboxd then reports a read-only root when asked (the
// root_overlay vsock op), so the host records a template whose sandboxes
// cannot write, exactly as before this existed.

// rootOverlayFlag is toolboxd's argument for this mode; toolboxd-init.sh
// passes it with the device.
const rootOverlayFlag = "--root-overlay"

// rootOverlayDir is where the overlay disk is mounted while the root
// moves: on the tmpfs toolboxd-init has put on /tmp. Its upper and work
// folders sit on the disk; the overlayfs is mounted on its "root" folder.
// The old root goes, with its /tmp, once the move is done; the disk stays
// mounted through the overlayfs, which holds its own reference to it.
const rootOverlayDir = "/tmp/.aerolvm-root"

// overlayDevicePattern is the only kind of device the mode takes: a
// virtio-blk disk. The kernel command line names it, so it is checked.
var overlayDevicePattern = regexp.MustCompile(`^/dev/vd[a-z]$`)

// rootOverlayOps is the system calls the move makes, so the steps and
// their unwinding can be tested without a kernel.
type rootOverlayOps interface {
	// rootIsOverlay reports whether / is an overlayfs.
	rootIsOverlay() (bool, error)
	// makeRootPrivate stops mount events from leaving / (pivot_root
	// refuses a shared root).
	makeRootPrivate() error
	mkdirAll(dir string, perm os.FileMode) error
	// mountDisk mounts the ext4 filesystem on device at dir.
	mountDisk(device, dir string) error
	// mountOverlay mounts an overlayfs of lower, upper and work at dir.
	mountOverlay(lower, upper, work, dir string) error
	unmount(dir string) error
	// pivotInto makes dir the root of every process and drops the old
	// root.
	pivotInto(dir string) error
}

// errAfterPivot marks a failure after pivot_root itself succeeded: the
// mounts are the root's now, so they are not unmounted.
var errAfterPivot = errors.New("after pivot_root")

// errNotOverlayRoot answers the root_overlay op on a read-only root.
var errNotOverlayRoot = errors.New("the root is not a writable overlay")

// runRootOverlay is `toolboxd --root-overlay <device>`. It succeeds when
// the root moved, even if the old root could not be let go after the move
// (errAfterPivot): / is the overlay then, so toolboxd-init must mount the
// pseudo-filesystems again, and the root_overlay op will say so.
func runRootOverlay(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("%s: want one device, got %d arguments", rootOverlayFlag, len(args))
	}
	err := setupRootOverlay(rootOverlayOpsFn(), args[0])
	if errors.Is(err, errAfterPivot) {
		fmt.Fprintln(rootOverlayStderr, "toolboxd: the root is the overlay now;", err)
		return nil
	}
	return err
}

// rootOverlayOpsFn and rootOverlayStderr are runRootOverlay's system calls
// and where it warns; tests replace them.
var (
	rootOverlayOpsFn            = newRootOverlayOps
	rootOverlayStderr io.Writer = os.Stderr
)

// setupRootOverlay moves the root onto an overlayfs whose upper layer is
// on device. A root that is an overlayfs already is left as it is.
func setupRootOverlay(ops rootOverlayOps, device string) error {
	if !overlayDevicePattern.MatchString(device) {
		return fmt.Errorf("%s: %q is not a virtio disk (/dev/vdX)", rootOverlayFlag, device)
	}
	if over, err := ops.rootIsOverlay(); err == nil && over {
		return nil
	}
	if err := ops.makeRootPrivate(); err != nil {
		return fmt.Errorf("make / private: %w", err)
	}
	if err := ops.mkdirAll(rootOverlayDir, 0o700); err != nil {
		return fmt.Errorf("make %s (is /tmp a tmpfs?): %w", rootOverlayDir, err)
	}
	if err := ops.mountDisk(device, rootOverlayDir); err != nil {
		return fmt.Errorf("mount %s on %s: %w", device, rootOverlayDir, err)
	}
	upper, work, merged := path.Join(rootOverlayDir, "upper"), path.Join(rootOverlayDir, "work"), path.Join(rootOverlayDir, "root")
	undo := func(cause error, dirs ...string) error {
		for _, dir := range dirs {
			if err := ops.unmount(dir); err != nil {
				return fmt.Errorf("%w (and unmount %s: %v)", cause, dir, err)
			}
		}
		return cause
	}
	for _, dir := range []string{upper, work, merged} {
		// 0755: the upper folder's mode and owner become the new root's.
		if err := ops.mkdirAll(dir, 0o755); err != nil {
			return undo(fmt.Errorf("make %s: %w", dir, err), rootOverlayDir)
		}
	}
	if err := ops.mountOverlay("/", upper, work, merged); err != nil {
		return undo(fmt.Errorf("mount the overlay (does the kernel have overlayfs?): %w", err), rootOverlayDir)
	}
	if err := ops.pivotInto(merged); err != nil {
		if errors.Is(err, errAfterPivot) {
			// The mounts are in use as the root now; nothing to undo.
			return fmt.Errorf("move the root: %w", err)
		}
		return undo(fmt.Errorf("move the root: %w", err), merged, rootOverlayDir)
	}
	return nil
}

// rootIsOverlayFn reports whether the guest's root is the writable overlay,
// for the root_overlay vsock op and freeze_fs. A var so tests can stand in.
var rootIsOverlayFn = func() (bool, error) { return newRootOverlayOps().rootIsOverlay() }

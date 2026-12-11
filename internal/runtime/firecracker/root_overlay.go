package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aerol-ai/microvm/internal/sparsefile"
	"github.com/aerol-ai/microvm/internal/toolboxwire"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A sandbox made from a template has a writable root (bug: it used to be
// read-only, so `pip install` or `echo > /root/x` failed with EROFS).
//
// The template's rootfs is shared by every one of its sandboxes, so it
// stays attached read-only, root's with the jailer's group, mode 0640
// (chrootSharedFile). Each VM's second disk, the overlay (/dev/vdb), takes
// the writes instead:
//
//  1. Template build (SnapshotTemplate). The snapshot VM's overlay disk is
//     formatted as ext4, TemplateOverlayGB in size, and the kernel command
//     line carries rootOverlayBootArg. toolboxd-init has toolboxd mount an
//     overlayfs (lower: the read-only root; upper and work: the overlay
//     disk) and move the root onto it, before anything else runs. The
//     host checks with the root_overlay op that the guest did, then takes
//     the snapshot with that mount live in memory, and saves the overlay
//     disk, as it was at the snapshot, next to the snapshot's memory and
//     state (firecracker.SnapshotOverlayPath). The checksum gets a third
//     part, the image's digest (firecracker.JoinRootOverlayChecksum).
//  2. Every clone (a cold load in Create, a warm slot in WarmSpawn) gets its
//     own overlay disk as a copy of that image (copyOverlayImage), before
//     LoadSnapshot opens it: the guest's page cache and ext4 state in the
//     snapshot memory describe exactly that disk, so a fresh empty disk
//     would corrupt it. A warm claim uses the copy its slot was loaded
//     with. The guest does nothing at resume, so the create path gains no
//     guest work and no mount.
//
// A snapshot whose guest kept a read-only root (a template built before
// this, whose disk holds an older toolboxd; a kernel without overlayfs) has
// a two-part checksum, and its clones get the 1 MiB placeholder as before:
// read-only root, nothing mixed up.

// rootOverlayBootArg asks toolboxd-init for the writable root, on the disk
// after the root (vdb, the overlay drive). It must match the case pattern
// in assets/toolboxd-init.sh.
const rootOverlayBootArg = "aerolvm.root_overlay=vdb"

// rootOverlayOp asks the guest agent whether its root is the writable
// overlay (cmd/toolboxd OpRootOverlay): acked when it is.
const rootOverlayOp = "root_overlay"

// rootOverlayRefusal is in the agent's answer to freeze_fs on a writable
// overlay root (cmd/toolboxd errRootOverlayFreeze); toolboxd takes it from
// the same place.
const rootOverlayRefusal = toolboxwire.RootOverlayRefusal

// maxOverlayImageBytes bounds a template's overlay image: SB_FIRECRACKER_
// TEMPLATE_OVERLAY_GB's cap.
const maxOverlayImageBytes = int64(1024) << 30

// guestHasRootOverlay asks the template VM whether toolboxd-init moved its
// root onto the overlay. Any answer the agent gives other than yes means
// no: an agent from before the op says "unknown op", one whose move failed
// says its root is not an overlay. An error with no answer (the guest did
// not reply) is returned: guessing either way could pair a snapshot whose
// guest has the overlay mounted with an empty disk.
func (d *Driver) guestHasRootOverlay(ctx context.Context, vsockPath string, guestCID uint32) (bool, error) {
	err := d.sendVsockOpAck(ctx, vsockPath, guestCID, rootOverlayOp, nil)
	if err == nil {
		return true, nil
	}
	var rejected *guestRejectedError
	if errors.As(err, &rejected) {
		return false, nil
	}
	return false, fmt.Errorf("ask the guest whether its root is the overlay: %w", err)
}

// isRootOverlayRefusal reports the agent refusing freeze_fs because the
// root is a writable overlay.
func isRootOverlayRefusal(err error) bool {
	var rejected *guestRejectedError
	return errors.As(err, &rejected) && strings.Contains(rejected.msg, rootOverlayRefusal)
}

// isRootOverlaySynced reports an overlay-root refusal from an agent that
// synced its disks before it refused (guest_sync.go).
func isRootOverlaySynced(err error) bool {
	var rejected *guestRejectedError
	return errors.As(err, &rejected) && strings.Contains(rejected.msg, rootOverlayRefusal) &&
		strings.Contains(rejected.msg, rootOverlaySynced)
}

// makeTemplateOverlay makes the template snapshot VM's overlay disk: a
// sparse file of TemplateOverlayGB formatted as ext4 (mkfs.ext4 as root in
// single mode, the root helper in split mode). mkfs on a regular file
// punches its blocks out and marks the inode tables zeroed, so the image
// holds only a few MiB of metadata and the guest's ext4 has no table to
// zero later.
func (d *Driver) makeTemplateOverlay(ctx context.Context, path string) error {
	if d.split == nil && d.cfg.Mkfs4Bin == "" {
		return errors.New("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB needs SB_FIRECRACKER_MKFS_BIN")
	}
	if err := allocateSparse(path, int64(d.cfg.TemplateOverlayGB)<<30); err != nil {
		return err
	}
	if err := d.makeOverlayFS(ctx, path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("mkfs.ext4: %w", err)
	}
	return nil
}

// overlayImageDigest is the digest a root-overlay snapshot's checksum
// carries for its overlay image.
func overlayImageDigest(path string) (string, error) {
	return sparsefile.BlockDigest(path)
}

// verifyOverlayImage checks a snapshot's overlay image against the digest
// in its checksum. A mismatch is corruption, so the template is rebuilt.
func verifyOverlayImage(path, wantDigest string) error {
	got, err := overlayImageDigest(path)
	if err != nil {
		return fmt.Errorf("hash overlay image: %w", err)
	}
	if got != wantDigest {
		return fmt.Errorf("overlay image %s digest=%s expected=%s: %w", path, got, wantDigest, models.ErrSnapshotCorrupt)
	}
	return nil
}

// cloneFileFn makes dst a reflink of src (FICLONE): the two share their
// blocks until either writes, so no data is copied. It works where the
// filesystem has reflinks (xfs, btrfs) and src and dst share one; a test
// swaps it.
var cloneFileFn = cloneFile

// cloneFromFn is cloneFileFn from a source already open.
var cloneFromFn = cloneFrom

// copyOverlayImage gives a VM its overlay disk: a copy of the snapshot's
// overlay image, its own file. A reflink where the filesystem has them,
// else a sparse copy of the blocks that hold data (a few MiB). No fsync:
// the copy lives as long as the VM. Whatever is at dst is removed first and
// the copy is made with O_EXCL, as copyRootfsPrivate does, so a link left
// by a crashed create can never let a VM write into the template's image.
func copyOverlayImage(src, dst string) error {
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("overlay image: clear %s: %w", dst, err)
	}
	if err := cloneFileFn(src, dst); err == nil {
		return nil
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("overlay image: clear %s after a failed reflink: %w", dst, err)
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("overlay image: %w", err)
	}
	defer in.Close()
	info, err := in.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", src)
	}
	if err != nil {
		return fmt.Errorf("overlay image: %w", err)
	}
	out, err := openPrivateRootfs(dst)
	if err != nil {
		return fmt.Errorf("overlay image: create %s: %w", dst, err)
	}
	if err := copySparse(out, in, dataRanges(in, info.Size()), info.Size()); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return fmt.Errorf("overlay image: copy: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("overlay image: close %s: %w", dst, err)
	}
	return nil
}

// overlayCopy is a copyOverlayImage running in the background, so a cold
// load does it while the VM process and its TAP come up.
type overlayCopy struct {
	path string
	done chan struct{}
	err  error
}

func startOverlayCopy(src, dst string) *overlayCopy {
	c := &overlayCopy{path: dst, done: make(chan struct{})}
	go func() {
		c.err = copyOverlayImage(src, dst)
		close(c.done)
	}()
	return c
}

// wait returns once the copy is done, with its error; it can be called
// more than once.
func (c *overlayCopy) wait() error {
	<-c.done
	return c.err
}

// openTemplateOverlayFn is saveTemplateOverlay's one open of the disk.
// A test swaps it, to count the opens and to change the name as soon as
// the disk is open.
var openTemplateOverlayFn = func(path string, jailed bool) (*os.File, os.FileInfo, error) {
	if jailed {
		return openNoFollow(path)
	}
	return openCopySource(path)
}

// saveTemplateOverlay saves the template snapshot VM's overlay disk, as it
// was when the VM paused for the snapshot, to out: the image every clone's
// overlay disk is copied from. The paused VM issues no more I/O, so the
// disk is the one the snapshot's memory describes. In split mode the disk
// is the jailer's user's in the chroot, and the helper lets sandboxd read
// it first. The image is sandboxd's own, mode 0600: it is only ever copied,
// never given to a VM.
func (d *Driver) saveTemplateOverlay(ctx context.Context, runDir, overlayPath, out string) error {
	if d.split != nil {
		return d.splitCopyOut(ctx, runDir, chrootFile{overlayFileName, out})
	}
	if err := os.Remove(out); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear %s: %w", out, err)
	}
	// Under the jailer the disk is in the VM's chroot, whose names the
	// jailer's user can change: the source is opened as the stop's copy
	// opens it (openNoFollow), and the reflink and the copy both read that
	// one open file.
	in, info, err := openTemplateOverlayFn(overlayPath, d.cfg.UseJailer)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := cloneFromFn(in, out); err != nil {
		_ = os.Remove(out)
		if err := copyOpened(in, info, overlayPath, out, nil); err != nil {
			return err
		}
	} else if err := syncFile(out); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("sync %s: %w", out, err)
	}
	if err := os.Chmod(out, 0o600); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("chmod %s: %w", out, err)
	}
	return nil
}

// rootOverlayChecksum is the checksum of a snapshot whose guest has a
// writable root: the memory and state digests and the overlay image's.
func rootOverlayChecksum(memHex, stateHex, overlayHex string) string {
	return firecracker.JoinRootOverlayChecksum(formatSnapshotChecksum(memHex, stateHex), overlayHex)
}

// overlayRequestError refuses an overlay_size_gb request the template's
// snapshot cannot serve: one without an overlay drive (a PR-A template),
// or one whose overlay disk is the root's write layer, whose size the
// template fixed when it was built.
func overlayRequestError(req int, snap *TemplateResolution) error {
	if req <= 0 || snap == nil || !snap.HasSnapshot {
		return nil
	}
	if !snap.HasOverlay {
		return fmt.Errorf("firecracker runtime: template %q has no overlay drive in its snapshot state; rebuild template via POST /v1/templates to use overlay_size_gb",
			snap.TemplateID)
	}
	if snap.SnapshotOverlayPath != "" {
		return fmt.Errorf("firecracker runtime: template %q gives each sandbox a writable root on its overlay disk, sized when the template was built; overlay_size_gb cannot be set for it",
			snap.TemplateID)
	}
	return nil
}

// rootOverlaySlot is a warm slot's handle that knows how its slot was
// loaded: from a snapshot whose clones have a writable root, with the
// overlay image already copied into its jail.
type rootOverlaySlot interface{ hasRootOverlay() bool }

// slotHasRootOverlay reports how a warm slot was loaded. A handle that
// does not say was loaded without one.
func slotHasRootOverlay(h any) bool {
	s, ok := h.(rootOverlaySlot)
	return ok && s.hasRootOverlay()
}

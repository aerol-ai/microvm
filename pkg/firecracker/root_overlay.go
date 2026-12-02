package firecracker

import "strings"

// A template's snapshot comes in two kinds, told apart by its checksum.
//
// The guest of a template snapshotted by this release mounts its overlay
// disk (/dev/vdb) as the upper layer of an overlayfs over the read-only
// root before the snapshot is taken, so its root is writable and every
// write lands on the overlay disk. That mount is in the snapshot's memory:
// each clone resumes with it live, and its overlay disk must start as a
// byte-for-byte copy of the template's overlay disk as it was at the
// snapshot. The snapshot therefore has a third file, the overlay image,
// and its checksum a third part, the image's digest:
//
//	sha256:<memory>|sha256:<state>|sha256-blocks:<overlay image>
//
// A snapshot from before (or one whose guest kept a read-only root: an old
// agent in the template's disk, a kernel without overlayfs) has the usual
// two parts, and its clones get the 1 MiB placeholder as before.
//
// The third part is also what keeps a rollback safe. A release that does
// not know it reads "<state>|sha256-blocks:..." as the state's digest,
// finds the file does not match, treats the snapshot as corrupt and saves
// it again its own way, instead of loading it with an empty overlay disk
// under a guest that has a filesystem mounted on it.

// OverlayDigestPrefix starts a snapshot checksum's third part: a sha256
// over the overlay image's size and its blocks that hold data (see
// internal/sparsefile.BlockDigest), so a copy that keeps its zeros as holes
// hashes the same as one that wrote them.
const OverlayDigestPrefix = "sha256-blocks:"

// SplitRootOverlayChecksum splits a template snapshot's checksum into the
// usual memory|state part and the overlay image's digest (without its
// prefix). ok is false for a two-part checksum: a snapshot whose clones
// keep a read-only root.
func SplitRootOverlayChecksum(checksum string) (base, overlayDigest string, ok bool) {
	i := strings.LastIndex(checksum, "|")
	if i < 0 {
		return checksum, "", false
	}
	digest, found := strings.CutPrefix(checksum[i+1:], OverlayDigestPrefix)
	if !found || digest == "" || !strings.Contains(checksum[:i], "|") {
		return checksum, "", false
	}
	return checksum[:i], digest, true
}

// JoinRootOverlayChecksum is the checksum of a snapshot whose guest has a
// writable root: base (memory|state) and the overlay image's digest.
func JoinRootOverlayChecksum(base, overlayDigest string) string {
	return base + "|" + OverlayDigestPrefix + overlayDigest
}

// HasRootOverlay reports whether a template snapshot's clones have a
// writable root on their overlay disk.
func HasRootOverlay(checksum string) bool {
	_, _, ok := SplitRootOverlayChecksum(checksum)
	return ok
}

// SnapshotOverlayPath names a snapshot's overlay image after its memory
// file, in the same folder: snapshot.memory -> snapshot.overlay,
// snapshot.<gen>.memory -> snapshot.<gen>.overlay. One rule names it where
// it is written (the template build, a rebuild, a re-save) and where it is
// read (a create, the warm pool), so the three files of one snapshot are
// always found together.
func SnapshotOverlayPath(memoryPath string) string {
	if memoryPath == "" {
		return ""
	}
	return strings.TrimSuffix(memoryPath, ".memory") + ".overlay"
}

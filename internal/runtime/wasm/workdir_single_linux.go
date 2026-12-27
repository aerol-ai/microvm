//go:build linux

package wasm

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// openWorkEntry opens one entry of the folder dfd without following a link
// (O_PATH|O_NOFOLLOW: no open side effects on a device or a FIFO, and a
// link gives a handle on the link itself) and reads its stat from that
// handle, as aerolvm-rootd's walk does (internal/rootd openEntry).
func openWorkEntry(dfd int, name string) (*workEntry, error) {
	fd, err := unix.Openat(dfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	e := &workEntry{dfd: dfd, name: name, fd: fd}
	if err := unix.Fstat(fd, &e.st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return e, nil
}

func (e *workEntry) close() { _ = unix.Close(e.fd) }

// chgrp changes the group through the handle (AT_EMPTY_PATH works on an
// O_PATH handle, where fchown gives EBADF).
func (e *workEntry) chgrp(gid int) error {
	return unix.Fchownat(e.fd, "", -1, gid, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
}

// chmod changes the mode through the handle's /proc/self/fd name, which
// names the file looked at, not whatever is at its name now: fchmod
// refuses an O_PATH handle, and fchmodat takes AT_EMPTY_PATH only from
// Linux 6.6. The walk calls it on a folder or a plain file only.
func (e *workEntry) chmod(mode uint32) error {
	return unix.Chmod("/proc/self/fd/"+strconv.Itoa(e.fd), mode)
}

// mountRoot reports whether the entry is the root of a mount, a bind mount
// from the same disk included (STATX_ATTR_MOUNT_ROOT, Linux 5.8; before,
// the device check alone decides).
func (e *workEntry) mountRoot() bool {
	var stx unix.Statx_t
	if err := unix.Statx(e.fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &stx); err != nil {
		return false
	}
	return stx.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT != 0 && stx.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
}

// openDir opens the entry, a folder, to read: through its handle, so it is
// the folder looked at, never another one renamed into its place.
func (e *workEntry) openDir(uint64) (int, error) {
	return unix.Openat(e.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

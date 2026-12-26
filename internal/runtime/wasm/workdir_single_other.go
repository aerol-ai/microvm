//go:build unix && !linux

package wasm

import (
	"golang.org/x/sys/unix"
)

// Privilege mode split runs on Linux only; this is so the walk's tests run
// on a developer's Mac. There is no O_PATH here: the entry is looked at
// and changed by name, with no link followed, and a folder opened is
// checked to be the one looked at.

func openWorkEntry(dfd int, name string) (*workEntry, error) {
	e := &workEntry{dfd: dfd, name: name, fd: -1}
	if err := unix.Fstatat(dfd, name, &e.st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *workEntry) close() {}

func (e *workEntry) chgrp(gid int) error {
	return unix.Fchownat(e.dfd, e.name, -1, gid, unix.AT_SYMLINK_NOFOLLOW)
}

func (e *workEntry) chmod(mode uint32) error {
	return unix.Fchmodat(e.dfd, e.name, mode, unix.AT_SYMLINK_NOFOLLOW)
}

func (e *workEntry) mountRoot() bool { return false }

func (e *workEntry) openDir(dev uint64) (int, error) {
	sub, err := unix.Openat(e.dfd, e.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(sub, &st); err != nil || uint64(st.Dev) != dev || st.Ino != e.st.Ino {
		_ = unix.Close(sub)
		return -1, nil
	}
	return sub, nil
}

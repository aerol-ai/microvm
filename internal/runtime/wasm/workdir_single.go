//go:build unix

package wasm

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

// A /work privilege mode single made (#2341).
//
// Single makes /run/sandboxd as root and gives each /work to the worker's
// uid; what the guest writes there is the worker's, with the modes it
// asked for. Split's unit has RuntimeDirectory=sandboxd, and systemd, on
// the first start after the switch, gives that whole tree to sandboxd
// before anything runs (a folder there whose owner is not User= is chowned
// with everything in it; checked on systemd 257). So every file in a
// /work single made is sandboxd's, in sandboxd's group, with single's
// modes. The worker that split starts for the sandbox (aerolvm-rootd
// agent-folders stopped single's) runs as the worker's user, in the
// workers' group and no other: it may read what others may, and write
// nothing it had.
//
// So the first split start of such a /work gives it split's layout, as a
// worker of split's own leaves it (pkg/wasm ShareFilesWithGroup): each
// folder and plain file sandboxd owns goes to the workers' group, with the
// group's bits matched to the owner's, and each folder setgid. sandboxd owns
// them, so it needs no root for it. The guest wrote this tree: the walk
// follows no link (each entry is looked at, and changed, through one
// handle opened with O_NOFOLLOW), leaves a link, a device, a socket and a
// FIFO as they are, a file with a second name (the other name may be
// outside the tree), another file system, and anything sandboxd does not
// own. /work itself is given split's layout last (handToWorker), and that
// is what says the walk is done: a sandboxd stopped half way walks again
// at the next start, and what it already changed it finds right and leaves.

// maxWorkShareDepth bounds the walk, which holds two descriptors for each
// level. A folder deeper than this keeps single's layout. A var for tests.
var maxWorkShareDepth = 64

// workShare is one walk of a /work single made.
type workShare struct {
	uid, gid int
	dev      uint64
	// changed are the folders and files now in split's layout, left the
	// entries the walk could not or would not change.
	changed, left int
}

// shareSingleWorkDir gives dir, an existing /work in privilege mode
// split, split's layout, when it does not have it yet.
func (d *Driver) shareSingleWorkDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s to give it split's layout: %w", dir, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if int(st.Gid) == d.cfg.Worker.GID && st.Mode&unix.S_ISGID != 0 {
		// Split's layout: made by split, or walked to the end before.
		return nil
	}
	w := &workShare{uid: os.Geteuid(), gid: d.cfg.Worker.GID, dev: uint64(st.Dev)}
	w.walk(fd, 0)
	if d.logger != nil {
		d.logger.Info("wasm: gave a /work privilege mode single made split's layout; its new worker can write its files",
			"dir", dir, "changed", w.changed, "left_as_they_were", w.left)
	}
	return nil
}

// walk changes each entry of the open folder dfd.
func (w *workShare) walk(dfd, depth int) {
	if depth >= maxWorkShareDepth {
		w.left++
		return
	}
	names, err := workDirNames(dfd)
	if err != nil {
		w.left++
		return
	}
	for _, name := range names {
		w.entry(dfd, name, depth)
	}
}

// entry gives one entry split's layout, and walks into it when it is a
// folder.
func (w *workShare) entry(dfd int, name string, depth int) {
	e, err := openWorkEntry(dfd, name)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			w.left++
		}
		return
	}
	defer e.close()
	typ := e.st.Mode & unix.S_IFMT
	switch {
	case typ == unix.S_IFLNK:
		// Never followed, never changed: a link has no mode of its own.
		return
	case typ != unix.S_IFDIR && typ != unix.S_IFREG,
		uint64(e.st.Dev) != w.dev || e.mountRoot(),
		typ == unix.S_IFREG && e.st.Nlink > 1,
		int(e.st.Uid) != w.uid:
		w.left++
		return
	}
	dir := typ == unix.S_IFDIR
	mode := uint32(e.st.Mode) & 0o7777
	want := splitWorkMode(dir, mode)
	if int(e.st.Gid) != w.gid || mode != want {
		// The group first: a chown may clear a file's setgid bit, and the
		// mode after it is the whole of it.
		if err := e.chgrp(w.gid); err != nil {
			w.left++
			return
		}
		if err := e.chmod(want); err != nil {
			w.left++
			return
		}
		w.changed++
	}
	if !dir {
		return
	}
	sub, err := e.openDir(w.dev)
	if err != nil || sub < 0 {
		w.left++
		return
	}
	defer unix.Close(sub)
	w.walk(sub, depth+1)
}

// splitWorkMode is the mode split gives what a worker writes in /work
// (pkg/wasm sharedFileMode, sharedDirMode): the group's read and write
// matched to the owner's on a file; read, write and search for the group
// on a folder, which is setgid so what is made in it stays the group's.
// A file's set-id and sticky bits are not kept.
func splitWorkMode(dir bool, mode uint32) uint32 {
	perm := mode & 0o777
	if dir {
		return perm | 0o070 | unix.S_ISGID
	}
	return perm | (perm&0o600)>>3
}

// workDirNames lists the open folder fd.
func workDirNames(fd int) ([]string, error) {
	dup, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), ".")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

// workEntry is one name in a folder the walk holds open, looked at once.
type workEntry struct {
	dfd  int    // the folder
	name string // its name there
	fd   int    // a handle on the entry itself, or -1 (workdir_single_other.go)
	st   unix.Stat_t
}

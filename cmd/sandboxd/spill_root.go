package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// `sandboxd spill-root <data dir>` makes the WASM workers' audit spill
// root on a Kubernetes worker in privilege mode split (#2273): <data
// dir>/audit and <data dir>/audit/wasm-spill, each this user's alone
// (0700), as sandboxd makes them itself (newFileAuditSinkFrom,
// prepareWorkerSpillDir). The chart runs it in the spill-root init
// container, as the agent's uid with no rights, after split-folders gave
// the agent the state volume's top and before any other container starts.
//
// The runtime container, where the root helper runs, mounts that one
// folder of the state volume (subPath audit/wasm-spill), so the helper
// can hand each worker its spill folder there (internal/rootd
// openSpillFolder). It must be made first: the kubelet would make a
// missing subPath as root, and the agent could not then write in it.
//
// It follows no link. A folder already there must be a folder, this
// user's, and closed to everyone else (the rules openSpillFolder holds
// the spill root to); anything else stops the pod here, with what is
// wrong and how to fix it, rather than being changed: a link there could
// point the helper's mount at another folder of the volume.

const spillRootSubcommand = "spill-root"

const spillRootUsage = `usage: sandboxd spill-root <data dir>

Makes <data dir>/audit and <data dir>/audit/wasm-spill, each this user's
alone (0700), or checks that they already are. The chart's spill-root init
container runs it; it is not meant to be run by hand.
`

// runSpillRootCLI returns the exit code: 0 done, 1 a folder is wrong, 2 a
// usage error.
func runSpillRootCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, spillRootUsage)
		return 0
	}
	if len(args) != 1 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] {
		fmt.Fprint(stderr, spillRootUsage)
		return 2
	}
	made, err := prepareSpillRoot(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "spill-root: %v\n", err)
		return 1
	}
	for _, m := range made {
		fmt.Fprintf(stdout, "spill-root: made %s (0700)\n", m)
	}
	fmt.Fprintf(stdout, "spill-root: %s is ready\n", filepath.Join(args[0], "audit", auditlog.WorkerSpillDirName))
	return 0
}

// spillRootUID is whose the folders must be: this process's user, the
// agent's in the pod. Tests change it to play a folder of another user's,
// which they cannot make.
var spillRootUID = unix.Geteuid

// prepareSpillRoot makes or checks data/audit and data/audit/wasm-spill,
// one name at a time through the folder above, and returns the folders it
// made.
func prepareSpillRoot(data string) ([]string, error) {
	fd, err := unix.Open(data, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open the data folder %s: %w", data, err)
	}
	var made []string
	at := data
	for _, name := range []string{"audit", auditlog.WorkerSpillDirName} {
		at = filepath.Join(at, name)
		next, mk, err := ownFolderAt(fd, name, at)
		_ = unix.Close(fd)
		if err != nil {
			return made, err
		}
		if mk {
			made = append(made, at)
		}
		fd = next
	}
	_ = unix.Close(fd)
	return made, nil
}

// ownFolderAt makes name in the open folder dfd, 0700, unless something is
// there, then opens it with no link followed and checks it: a folder, this
// user's, closed to everyone else.
func ownFolderAt(dfd int, name, at string) (int, bool, error) {
	made := true
	if err := unix.Mkdirat(dfd, name, 0o700); errors.Is(err, unix.EEXIST) {
		made = false
	} else if err != nil {
		return -1, false, fmt.Errorf("make %s: %w", at, err)
	}
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		var st unix.Stat_t
		switch {
		case unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil:
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			return -1, false, fmt.Errorf("%s is a link; sandboxd makes a folder there: remove the link, and check what wrote it", at)
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			return -1, false, fmt.Errorf("%s is not a folder; sandboxd makes a folder there: move it away", at)
		}
		return -1, false, fmt.Errorf("open %s without following a link: %w", at, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, false, fmt.Errorf("%s: %w", at, err)
	}
	uid, mode := uint32(spillRootUID()), uint32(st.Mode)&0o7777
	if st.Uid != uid || mode&0o077 != 0 {
		_ = unix.Close(fd)
		return -1, false, fmt.Errorf("%s is uid %d, mode %#o: want the agent's alone (uid %d, 0700), as sandboxd makes it: set its owner and mode, and check what changed them", at, st.Uid, mode, uid)
	}
	return fd, made, nil
}

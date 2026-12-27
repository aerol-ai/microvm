//go:build unix

package oci

import (
	"os"
	"syscall"
)

// injectOpenFlags are added to writeInjectFile's open. O_NONBLOCK: a FIFO
// with no reader fails the open at once (ENXIO) instead of waiting for one
// for ever (#1944). It changes nothing for the regular file the open is
// for. No O_NOFOLLOW: the open goes through an os.Root, which sets it on
// every open itself and then follows a symlink that stays inside the root,
// so writeInjectFile refuses a symlink before it opens.
const injectOpenFlags = syscall.O_NONBLOCK

// injectLinks returns how many names (hard links) the file has.
func injectLinks(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}

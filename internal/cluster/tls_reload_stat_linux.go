//go:build linux

package cluster

import (
	"fmt"
	"os"
	"syscall"
)

// fileChange is what tells a changed file from the same one, beside its
// modification time and size: its device and inode (a new file at the
// path: the kubelet's volume swap, an atomic rename) and its change time
// (set by the kernel on any write, even one that puts the old
// modification time back). Never the access time: reading a file is not
// a change, and a key with it would read the files again after every read.
func fileChange(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d/%d/%d.%d", st.Dev, st.Ino, st.Ctim.Sec, st.Ctim.Nsec)
}

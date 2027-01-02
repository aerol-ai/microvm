//go:build linux

package filemark

import (
	"fmt"
	"os"
	"syscall"
)

// change is the device, inode and change time. Never the access time.
func change(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d/%d/%d.%d", st.Dev, st.Ino, st.Ctim.Sec, st.Ctim.Nsec)
}

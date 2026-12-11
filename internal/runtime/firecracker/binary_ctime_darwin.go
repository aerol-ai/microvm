package firecracker

import (
	"os"
	"syscall"
	"time"
)

// changeTime is fi's status-change time (ctime). See sameBinary.
func changeTime(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec)
	}
	return time.Time{}
}

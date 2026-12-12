package firecracker

import (
	"os"
	"syscall"
	"time"
)

// changeTime is fi's status-change time (ctime). See sameBinary.
func changeTime(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		// Timespec.Unix, not the fields: they are int32 on 32-bit Linux
		// (386, arm), where time.Unix's int64 arguments refuse them.
		return time.Unix(st.Ctim.Unix())
	}
	return time.Time{}
}

//go:build darwin

package filemark

import (
	"fmt"
	"os"
	"syscall"
)

// change: as on Linux (filemark_linux.go), with Darwin's field names.
func change(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d/%d/%d.%d", st.Dev, st.Ino, st.Ctimespec.Sec, st.Ctimespec.Nsec)
}

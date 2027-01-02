//go:build darwin

package cluster

import (
	"fmt"
	"os"
	"syscall"
)

// fileChange: as on Linux (tls_reload_stat_linux.go), with Darwin's field
// names. Never the access time.
func fileChange(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d/%d/%d.%d", st.Dev, st.Ino, st.Ctimespec.Sec, st.Ctimespec.Nsec)
}

//go:build linux

package firecracker

import (
	"os"

	"golang.org/x/sys/unix"
)

// fadviseWillNeed asks the kernel to start reading [off, off+n) of f into
// the page cache (posix_fadvise WILLNEED) and returns without waiting. It
// is only a hint: when it fails, the read fetches the pages itself.
func fadviseWillNeed(f *os.File, off, n int64) {
	_ = unix.Fadvise(int(f.Fd()), off, n, unix.FADV_WILLNEED)
}

//go:build linux

package firecracker

import (
	"os"

	"golang.org/x/sys/unix"
)

// cloneFile makes dst, a new file (mode 0600), a reflink of src with
// FICLONE. It fails where the filesystem has no reflinks or src and dst
// are on two; the caller then copies. A failed clone leaves dst for the
// caller to remove.
func cloneFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return cloneFrom(in, dst)
}

// cloneFrom is cloneFile from a source the caller has opened.
func cloneFrom(in *os.File, dst string) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cloneErr := unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
	if err := out.Close(); cloneErr == nil {
		cloneErr = err
	}
	return cloneErr
}

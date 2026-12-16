//go:build darwin

package fileflag

import "golang.org/x/sys/unix"

// Set turns the BSD user-immutable flag on or off. A non-root caller can
// set it on a file they own, which is what makes a later unlink or chmod
// fail in tests. Linux has no such flag a test can set.
func Set(path string, on bool) error {
	if on {
		return unix.Chflags(path, unix.UF_IMMUTABLE)
	}
	return unix.Chflags(path, 0)
}

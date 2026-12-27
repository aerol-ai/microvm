//go:build !linux

package worker

import (
	"errors"

	"golang.org/x/sys/unix"
)

// noACL reports whether err, from reading an access ACL, means there is
// none: ENOATTR (no such attribute; macOS has no system.posix_acl_access),
// or ENOTSUP or EOPNOTSUPP (a file system without extended attributes).
func noACL(err error) bool {
	return errors.Is(err, unix.ENOATTR) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

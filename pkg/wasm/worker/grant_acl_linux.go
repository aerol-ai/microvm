//go:build linux

package worker

import (
	"errors"

	"golang.org/x/sys/unix"
)

// noACL reports whether err, from reading an access ACL, means there is
// none: ENODATA (the file has no such attribute) or ENOTSUP, the same
// number as EOPNOTSUPP on Linux (its file system has no ACLs: some FUSE
// and NFS mounts).
func noACL(err error) bool {
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

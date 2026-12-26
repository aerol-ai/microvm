//go:build !linux

package worker

import "golang.org/x/sys/unix"

// noAttrErrno is how fgetxattr says the file has no such attribute here.
var noAttrErrno error = unix.ENOATTR

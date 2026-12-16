//go:build !darwin

package fileflag

import "errors"

// ErrUnsupported is returned where the user-immutable flag does not exist.
// Tests that need the flag skip on that error instead of failing the Linux
// build, which has no unix.Chflags.
var ErrUnsupported = errors.New("user-immutable flag is not available on this OS")

// Set is the Linux (and other non-Darwin) form. It never changes the file.
func Set(string, bool) error { return ErrUnsupported }

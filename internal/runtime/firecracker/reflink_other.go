//go:build !linux

package firecracker

import (
	"errors"
	"os"
)

// cloneFile has no FICLONE off Linux: the caller copies.
func cloneFile(string, string) error {
	return errors.ErrUnsupported
}

// cloneFrom has no FICLONE off Linux: the caller copies.
func cloneFrom(*os.File, string) error {
	return errors.ErrUnsupported
}

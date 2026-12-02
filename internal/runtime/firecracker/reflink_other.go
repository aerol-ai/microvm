//go:build !linux

package firecracker

import "errors"

// cloneFile has no FICLONE off Linux: the caller copies.
func cloneFile(string, string) error {
	return errors.ErrUnsupported
}

//go:build !linux

package nsm

// call has no NSM to ask off Linux.
func call([]byte) ([]byte, error) { return nil, ErrUnavailable }

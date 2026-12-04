//go:build !linux

package nsbuild

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// Network namespaces exist only on Linux, the one place the containerd
// engine runs. These keep the package building elsewhere; unit tests stub
// the steps instead.
var ErrNeedsLinux = errors.New("netns: network namespaces need Linux")

// CreateNamed needs Linux.
func CreateNamed(string, string) error { return ErrNeedsLinux }

// Mark is the root helper's marks (Linux only).
type Mark struct {
	File  func(fd int) error
	Netns func() error
}

// CreateNamedMarked needs Linux.
func CreateNamedMarked(context.Context, string, string, Mark) error { return ErrNeedsLinux }

// LoopbackUp needs Linux.
func LoopbackUp(string) error { return ErrNeedsLinux }

// DeleteNamed needs Linux.
func DeleteNamed(string, string) error { return ErrNeedsLinux }

// PinAt: with no namespaces outside Linux, a file at path is never one.
func PinAt(path string) (Pin, error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return PinMissing, nil
	case err != nil:
		return PinMissing, err
	case fi.Mode()&fs.ModeSymlink != 0:
		return PinMissing, errors.New("netns path " + path + " is a link, not a namespace")
	}
	return PinStale, nil
}

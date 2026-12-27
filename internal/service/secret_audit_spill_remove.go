package service

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// What else a broken WASM worker spill folder holds is removed the way
// os.RemoveAll removes it, by descriptor with no link followed, but with
// a bound. os.RemoveAll keeps reading a folder while each read returns a
// full batch of names, so a worker that keeps adding files to a folder it
// made would keep the cap pass in it for as long as it writes: no other
// pass would run, and Close, on sandboxd's way down, would wait (#2397
// review). Here a pass removes at most workerSpillRemoveBudget entries,
// checks the cap's stop before each one, and leaves the rest to the next
// pass.

// removeBatch is how many names one read of a folder takes. As in
// os.RemoveAll, the folder is opened again after each batch: removing
// entries can reorder it, so reading on could skip some.
const removeBatch = 256

// removeBudget is what one pass may still remove.
type removeBudget struct {
	left int
	stop <-chan struct{}
}

// take spends one entry; false when the pass may remove no more.
func (b *removeBudget) take() bool {
	if b.left <= 0 {
		return false
	}
	select {
	case <-b.stop:
		b.left = 0
		return false
	default:
	}
	b.left--
	return true
}

// removeAt removes name in the folder parent and everything under it. It
// reports done when name is gone; when the budget runs out first it
// reports neither done nor an error, and the next pass goes on.
func removeAt(parent int, name string, b *removeBudget) (done bool, err error) {
	if !b.take() {
		return false, nil
	}
	// A file, a link or an empty folder goes in one call.
	err = unix.Unlinkat(parent, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return true, nil
	}
	if !errors.Is(err, unix.EISDIR) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
		return false, err
	}
	unlinkErr := err
	for {
		fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return true, nil
			}
			if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
				// Not a folder: a file sandboxd may not remove.
				return false, unlinkErr
			}
			return false, err
		}
		dir := os.NewFile(uintptr(fd), name)
		names, rerr := dir.Readdirnames(removeBatch)
		if rerr != nil && rerr != io.EOF {
			_ = dir.Close()
			return false, rerr
		}
		var firstErr error
		failed := 0
		for _, n := range names {
			gone, err := removeAt(fd, n, b)
			if err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if !gone {
				_ = dir.Close()
				return false, nil
			}
		}
		_ = dir.Close()
		if len(names) > 0 && failed == len(names) {
			// Nothing in this batch would go: reading again finds the
			// same names.
			return false, firstErr
		}
		if len(names) == removeBatch {
			continue
		}
		err = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return true, nil
		}
		if firstErr != nil {
			return false, firstErr
		}
		if !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.EEXIST) {
			return false, err
		}
		// Not empty: something was added while it was read. Read again,
		// on the same budget.
		if !b.take() {
			return false, nil
		}
	}
}

package service

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"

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
// pass. It goes at most removeDepth folders deep, so a deeper chain also
// goes over passes.

// removeBatch is how many names one read of a folder takes. As in
// os.RemoveAll, the folder is opened again after each batch: removing
// entries can reorder it, so reading on could skip some.
const removeBatch = 256

// removeBudget is what one pass may still remove.
type removeBudget struct {
	left int
	stop <-chan struct{}
	// movedOut is set once the pass, out of budget inside a chain of
	// folders, moved the deepest one it reached up (removeDepth): one
	// such move a pass.
	movedOut bool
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

// removeDepth is how deep removeAt goes into one entry. A worker can nest
// folders past PATH_MAX with fd-relative mkdirat, so a chain can be
// deeper than the whole budget. Each folder on the way down takes a unit
// and holds a descriptor, so such a chain once spent every pass's budget
// before its bottom: nothing was ever removed, every pass began again at
// the top, and the folders sorted after it never got a turn (#2397
// review). The walk down still takes its units: the budget and this depth
// are what bound the descriptors and the recursion. Where the walk stops
// inside a chain, at this depth or when the budget runs out, the folder
// it reached is moved up into the folder removeAt was called on, under a
// new name (removeMovedName). The part above goes on the way back, or on
// the next pass, and the next pass starts the moved part from its top.
// A move can run while the folder's worker still runs: stopBroken waits
// for a quarantine no longer than its limit, and finds no worker it has
// not taken over yet. Every step is by descriptor inside the folder, so a
// racing worker can only make a move fail, and the next pass tries again.
// A var so a test can lower it.
var removeDepth = 1024

// removeMoved numbers the folders moved up, so each gets its own name.
var removeMoved atomic.Uint64

// removeMovedName is the name of a folder moved up (removeDepth): never a
// spill file's or a lock's, so the next pass sees it as foreign.
func removeMovedName() string {
	return fmt.Sprintf(".aerolvm-removing-%d", removeMoved.Add(1))
}

// removeAt removes name in the folder parent and everything under it. It
// reports done when name is gone; when the budget runs out first it
// reports neither done nor an error, and the next pass goes on. A chain
// deeper than removeDepth goes over several passes.
func removeAt(parent int, name string, b *removeBudget) (done bool, err error) {
	return removeAtDepth(parent, parent, name, 0, b)
}

// moveUp moves name in parent up into top under a new name (removeDepth).
// done is true once name is gone from parent.
func moveUp(top, parent int, name string) (done bool, err error) {
	err = unix.Renameat(parent, name, top, removeMovedName())
	if err == nil || errors.Is(err, unix.ENOENT) {
		return true, nil
	}
	return false, err
}

// removeAtDepth is removeAt for name, depth folders below top, the folder
// removeAt was called on.
func removeAtDepth(top, parent int, name string, depth int, b *removeBudget) (done bool, err error) {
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
	if depth >= removeDepth {
		// As deep as a pass goes: the rest goes on the next (removeDepth).
		return moveUp(top, parent, name)
	}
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
			gone, err := removeAtDepth(top, fd, n, depth+1, b)
			if err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if !gone {
				_ = dir.Close()
				if depth > 0 && b.left == 0 && !b.movedOut {
					// Out of budget below: this is the deepest folder
					// reached, so the next pass starts here (removeDepth).
					b.movedOut = true
					return moveUp(top, parent, name)
				}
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

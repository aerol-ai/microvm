package worker

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// workerStopState is what a stopped worker's stop file says about its last
// write (auditlog.WorkerStopDraining and the others, #2057).
type workerStopState int

const (
	// stopStateNone: no stop file. A worker from before #2057, one with no
	// folder of its own, or one that could not make the file.
	stopStateNone workerStopState = iota
	// stopStateDraining: it took SIGTERM and had not begun its last write.
	stopStateDraining
	// stopStateWriting: it had begun its last write and not finished it.
	stopStateWriting
	// stopStateDone: its last write landed.
	stopStateDone
	// stopStateUnexpected: something a worker following the protocol does
	// not leave: two stop files, one that is not an empty regular file, a
	// folder that is not one, an error reading them.
	stopStateUnexpected
)

// stopFiles are the only names readStopState looks at, with what each says.
var stopFiles = []struct {
	name  string
	state workerStopState
}{
	{auditlog.WorkerStopDraining, stopStateDraining},
	{auditlog.WorkerStopWriting, stopStateWriting},
	{auditlog.WorkerStopDone, stopStateDone},
}

// stopStateRead, when set, hears what Stop read from each worker's stop
// file (tests: a confined worker's, under its real filter).
var stopStateRead func(key string, state workerStopState)

// stopFileLstated runs between a stop file's lstat and its open (tests: a
// worker that swaps the file in between).
var stopFileLstated = func(string) {}

// errStopFileShape: a stop file that is not an empty regular file.
var errStopFileShape = errors.New("worker stop file is not an empty regular file")

// spillFolderPath is the path of the spill folder named label, in sandboxd's
// spill root; "" when there is no root or the name is not one sandboxd
// makes.
func spillFolderPath(label string) string {
	root := strings.TrimSpace(os.Getenv(spillEnv))
	if root == "" || !validSpillLabel(label) {
		return ""
	}
	return filepath.Join(root, label)
}

// readStopState reads which stop file the worker left in its spill folder
// dir, then removes the stop files, so the folder can go and a later
// worker in it starts with none. The worker owns the files and may lie, so
// sandboxd reads them with care: it looks only at the fixed names, lstat
// first, then opens with O_NOFOLLOW|O_NONBLOCK (a FIFO put there must not
// block the stop) and checks the opened file is the one it saw, a regular
// file of size 0. It never reads one. Anything else is
// stopStateUnexpected, which stopEndOf reads as today's rules.
func readStopState(dir string) workerStopState {
	if dir == "" {
		return stopStateNone
	}
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return stopStateNone
	case err != nil || !fi.IsDir():
		return stopStateUnexpected
	}
	defer clearWorkerStopFiles(dir)
	state := stopStateNone
	for _, f := range stopFiles {
		there, err := stopFileThere(filepath.Join(dir, f.name))
		switch {
		case err != nil:
			return stopStateUnexpected
		case !there:
		case state != stopStateNone:
			return stopStateUnexpected
		default:
			state = f.state
		}
	}
	return state
}

// stopFileThere reports whether an empty regular file is at path, and an
// error when something else is.
func stopFileThere(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() != 0 {
		return false, errStopFileShape
	}
	stopFileLstated(path)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	// The worker can swap the name between the lstat and the open: what
	// was opened must be the file the lstat saw, still empty.
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Size() != 0 || !os.SameFile(fi, opened) {
		return false, errStopFileShape
	}
	return true, nil
}

// clearWorkerStopFiles removes the stop files in dir: after a worker
// stopped, and before one starts with dir as its folder, so a file an
// earlier worker left is never read as the new one's. A worker from before
// #2057 makes none, and must not be read by an old one's.
func clearWorkerStopFiles(dir string) {
	if dir == "" {
		return
	}
	for _, f := range stopFiles {
		_ = os.Remove(filepath.Join(dir, f.name))
	}
}

// stopEndOf is workerEndOf's verdict for a stopped worker, end, with what
// its stop file says. A quarantined worker is marked whatever it says: it
// broke the protocol. Otherwise:
//
//   - done: no mark. The last write landed; a kill after it cost nothing.
//   - writing: worker_killed_writing when Stop had to kill it; when it
//     exited by itself, unwritten (its last write failed) unless its exit
//     status says more.
//   - draining: it never began its last write. A kill is still killed;
//     an exit by itself that its status does not explain is unwritten.
//   - none or unexpected: end, as before the stop file.
//
// So the file can take a mark away only by saying done. A worker that lies
// can say done; it could already keep records back without a mark, as it
// holds them. Marks are for the honest worker's failures.
func stopEndOf(end WorkerEnd, state workerStopState, quarantined, killed bool) WorkerEnd {
	if quarantined {
		return end
	}
	switch state {
	case stopStateDone:
		return ""
	case stopStateWriting:
		if killed {
			return WorkerEndKilledWriting
		}
		if end == "" {
			return WorkerEndUnwritten
		}
	case stopStateDraining:
		if end == "" {
			return WorkerEndUnwritten
		}
	}
	return end
}

// AdoptedWorkerEnd is the end of a worker a previous sandboxd started,
// which this one stopped itself (hostproc.StopKilled) instead of through a
// Supervisor: killed says the stop had to send SIGKILL (#2382). Its exit
// status is not this sandboxd's to read, so it is read as Stop reads a
// worker it did not start (workerEndOf), with the stop file the worker
// left in the first of labels' spill folders that holds one. A worker that
// ended without writing what it held is counted in
// aerolvm_wasm_worker_ended_undrained_total, as Stop counts one; the
// caller marks the sandboxes it served.
func AdoptedWorkerEnd(killed bool, labels ...string) WorkerEnd {
	state := stopStateNone
	for _, label := range labels {
		if state = readStopState(spillFolderPath(label)); state != stopStateNone {
			break
		}
	}
	end := stopEndOf(workerEndOf(workerExitStatus{}, false, true, killed), state, false, killed)
	if end != "" {
		workerEndedUndrained.Add(string(end), 1)
	}
	return end
}

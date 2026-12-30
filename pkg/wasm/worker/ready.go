package worker

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// A worker tells sandboxd it serves, so a create waits for the worker
// rather than for the next readiness poll (the poll steps are 2, 4, 8 and
// 16 ms, and a start that misses one waits out the next). At each start
// the Supervisor makes a pipe and gives the worker its write end, named by
// ReadyFDEnv; the worker writes one byte right before it accepts its first
// connection, and closes the pipe. sandboxd treats the byte as a hint and
// nothing more:
//
//   - it reads the pipe in Go's poller (a parked goroutine, never a
//     blocked thread), one byte at most, and drops its end once the byte
//     came, the worker exited, or the slot stopped;
//   - the byte only wakes the driver's readiness wait early: the worker is
//     used once a ping answers, as before, and a byte from a worker that
//     does not serve only moves that ping (waitWorker);
//   - a worker that never writes (one started by an older sandboxd and
//     adopted, or a hostile one) is found by the same poll as before;
//   - the pipe is close-on-exec in sandboxd and, once the worker has taken
//     it, in the worker too: only that one child ever holds it across exec.
//
// The worker keeps the pipe after its ready byte. When a stop's last write
// landed it writes workerDrainedByte, then exits (#2620). Stop reads that
// as a stop file that says done: a worker it had to kill after that byte
// lost nothing. Unlike the stop file, every worker sandboxd starts has the
// pipe, confined or not; an unconfined worker shares its spill folder and
// keeps no stop file (workerOwnsSpillFolder), so without the byte its
// clean drain read as "killed" whenever its exit outlasted the grace. The
// byte is trusted as far as the stop file is (stopEndOf), and no further.
// A worker that sent no byte is read as before: an older worker, whose
// pipe closes after the ready byte, or one killed before its drain ended.
// A worker whose stop began before its ready byte sends neither byte
// (workerStopBegan): it never served.

// ReadyFDEnv names the descriptor a worker writes its ready byte to.
const ReadyFDEnv = "AEROL_WASM_WORKER_READY_FD"

// workerDrainedByte is the second byte on the ready pipe: the worker's
// stop drained, and its last write landed (signalDrained).
const workerDrainedByte = 'D'

// readyWatchers counts the goroutines waiting on a ready pipe (tests check
// that a slot's end takes its watcher with it).
var readyWatchers atomic.Int64

// attachReadyPipe gives cmd the write end of a new pipe as its last extra
// descriptor, named by ReadyFDEnv, and returns both ends: the caller keeps
// r and closes w once cmd has started (or failed to).
func attachReadyPipe(cmd *exec.Cmd) (r, w *os.File, err error) {
	r, w, err = os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, w)
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	// The last value of a repeated variable wins (os/exec).
	cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%d", ReadyFDEnv, 2+len(cmd.ExtraFiles)))
	return r, w, nil
}

// watchReady closes ready once the worker writes its byte, then reads one
// more: drained says it was workerDrainedByte. It returns after that
// second byte, or when the worker's end closed (it exited) or r was closed
// (the slot ended); r is closed on the way out, so the worker's later
// writes fail rather than fill a pipe nobody reads. It reads two bytes at
// most, whatever the worker writes.
func watchReady(r *os.File, ready chan struct{}) (drained bool) {
	readyWatchers.Add(1)
	defer readyWatchers.Add(-1)
	defer r.Close()
	var b [1]byte
	if n, _ := r.Read(b[:]); n != 1 {
		return false
	}
	close(ready)
	n, _ := r.Read(b[:])
	return n == 1 && b[0] == workerDrainedByte
}

// takeReadyFD takes the ready pipe sandboxd passed (ReadyFDEnv), before the
// worker drops: nil when none was passed, or when the descriptor is not a
// pipe (a write to anything else would be a write to whatever holds that
// number). It is made close-on-exec, and the variable is dropped, so
// nothing the worker might start holds it.
func takeReadyFD() *os.File {
	raw := strings.TrimSpace(os.Getenv(ReadyFDEnv))
	if raw == "" {
		return nil
	}
	_ = os.Unsetenv(ReadyFDEnv)
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return nil
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || uint32(st.Mode)&syscall.S_IFMT != syscall.S_IFIFO {
		return nil
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "ready pipe")
}

// workerReadyPipe is the ready pipe once its byte is written: the worker
// keeps it for signalDrained.
var workerReadyPipe atomic.Pointer[os.File]

// workerReadyMu makes signalReady's ready byte and its keeping of the pipe
// one step, as signalDrained sees them. sandboxd may stop a worker as soon
// as it reads the ready byte, so a stop's drain can run before the pipe is
// kept. It then found no pipe and sent no drained byte, and a worker whose
// exit outlasted the grace was marked killed though its drain landed.
var workerReadyMu sync.Mutex

// readyByteWritten, when set, runs after the ready byte is written and
// before the pipe is kept (tests: a stop that comes in between).
var readyByteWritten func()

// workerStopBegan says a stop began (stopWorker). Guarded by workerReadyMu.
// runWorker takes SIGTERM before it says ready, so a stop can begin, and
// even end, before the ready byte. That stop found no pipe and sent no
// drained byte, and the ready byte after it read as "served": a worker
// whose exit then outlasted the grace was marked killed, and one whose
// last write failed was marked unwritten. Neither had served a sandbox, so
// neither held a record. Now the worker never says ready once a stop
// began: sandboxd reads the pipe's end as "never served" (neverServed) and
// marks nothing.
var workerStopBegan bool

// markWorkerStopBegan is a stop's first step. It waits for a ready byte
// that is going out: a stop that comes after it still finds the pipe.
func markWorkerStopBegan() {
	workerReadyMu.Lock()
	workerStopBegan = true
	workerReadyMu.Unlock()
}

// signalReady writes the ready byte and keeps the pipe for signalDrained.
// A failed write (the slot already ended) changes nothing: sandboxd's poll
// still finds the worker, and the pipe is closed. After a stop began it
// closes the pipe unwritten, and says stopped: the worker must not serve
// then (runWorker). f is nil when sandboxd passed no pipe.
func signalReady(f *os.File) (stopped bool) {
	workerReadyMu.Lock()
	defer workerReadyMu.Unlock()
	// The check stays under the lock, with the write. Checked before it, a
	// stop could begin and drain between the check and the write: it would
	// find no pipe and send no drained byte, and the ready byte after it
	// would read as "served", #2680's false "killed" again. No test can
	// hold that gap open, so keep this order.
	if workerStopBegan {
		if f != nil {
			_ = f.Close()
		}
		return true
	}
	if f == nil {
		return false
	}
	if _, err := f.Write([]byte{1}); err != nil {
		_ = f.Close()
		return false
	}
	if hook := readyByteWritten; hook != nil {
		hook()
	}
	workerReadyPipe.Store(f)
	return false
}

// signalDrained tells sandboxd the stop's last write landed
// (workerDrainedByte), and closes the pipe. The worker exits next; Stop
// may kill it before that exit ends, and marks nothing then. A failed write
// leaves sandboxd the stop file, or the exit status, as before. A drain
// that runs while the ready byte goes out waits for the pipe to be kept.
func signalDrained() {
	workerReadyMu.Lock()
	f := workerReadyPipe.Swap(nil)
	workerReadyMu.Unlock()
	if f == nil {
		return
	}
	_, _ = f.Write([]byte{workerDrainedByte})
	_ = f.Close()
}

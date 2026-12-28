package worker

import (
	"expvar"
	"fmt"
	"os"
	"syscall"
)

// WorkerEnd says why a worker ended without writing the egress records it
// held (#2335). Those records are gone, and so is their count: the worker
// kept both in memory. The supervisor tells its end observer
// (SetEndObserver), and sandboxd files a mark of a possible gap under each
// sandbox the worker served.
type WorkerEnd string

const (
	// WorkerEndKilled: Stop had to SIGKILL the worker after
	// workerStopGrace.
	WorkerEndKilled WorkerEnd = "killed"
	// WorkerEndQuarantined: the worker broke the protocol and was killed
	// with no grace (reaper.go).
	WorkerEndQuarantined WorkerEnd = "quarantined"
	// WorkerEndUnwritten: the worker drained on SIGTERM, but its last
	// write failed and it exited workerStopUnwritten. It logged the
	// failure; nothing it held reached the spill file.
	WorkerEndUnwritten WorkerEnd = "unwritten"
	// WorkerEndCrashed: the worker ended by itself: a non-zero exit (a
	// panic, a fatal runtime error) or a signal it did not catch (an OOM
	// kill, its syscall filter). For a worker whose exit status sandboxd
	// cannot see, any end Stop did not ask for.
	WorkerEndCrashed WorkerEnd = "crashed"
	// WorkerEndKilledWriting: Stop had to SIGKILL the worker while its
	// stop file said it was in its last write (auditlog.WorkerStopWriting,
	// #2057). Some of what it held may be in the spill file; sandboxd's
	// mark has its own reason, auditlog.LossWorkerKilledWriting.
	WorkerEndKilledWriting WorkerEnd = "killed_writing"
)

// workerEndedUndrained counts the worker ends that may have lost records,
// by WorkerEnd. aerolvm_wasm_worker_stop_killed_total counts only Stop's
// kills; this one counts every end that leaves a mark.
var workerEndedUndrained = expvar.NewMap("aerolvm_wasm_worker_ended_undrained_total")

// workerExitStatus is a worker's exit status, as its watch saw it.
type workerExitStatus struct {
	// known is false for a worker this supervisor does not wait on: one
	// adopted from an earlier sandboxd (init reaps it) or one the root
	// helper holds (the helper reaps it). Its status never reaches
	// sandboxd; only its pidfd's end does.
	known bool
	code  int
	// signal is the signal that killed it, 0 if it exited.
	signal syscall.Signal
}

// String says how the worker ended, for an error or a log line.
func (e workerExitStatus) String() string {
	switch {
	case !e.known:
		return "an unknown exit status"
	case e.signal != 0:
		return "signal " + e.signal.String()
	default:
		return fmt.Sprintf("exit status %d", e.code)
	}
}

// exitStatusOf reads a waited command's status.
func exitStatusOf(ps *os.ProcessState) workerExitStatus {
	if ps == nil {
		return workerExitStatus{}
	}
	st := workerExitStatus{known: true, code: ps.ExitCode()}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		st.signal = ws.Signal()
	}
	return st
}

// workerEndOf says whether a worker's end may have lost egress records,
// and why; "" when the worker's own last write landed or it had served
// nothing. stopped: Stop ended it; otherwise it ended while its slot was
// still wanted. killed: Stop had to send SIGKILL.
//
// The exit status tells a drained worker from the rest: only stopWorker
// exits 0, and only after its last write landed (a runWorker that returns
// exits 1, through RunCLI's caller). So exit 0 means the worker's own
// records and loss counts are in its spill file, and a mark from the node
// would count the same end twice. Without a status, a Stop that did not
// have to kill the worker saw it exit by itself within the grace, which
// only its stop handler does, after the drain; it may have exited
// workerStopUnwritten, which only its log shows then.
func workerEndOf(exit workerExitStatus, quarantined, stopped, killed bool) WorkerEnd {
	switch {
	case quarantined:
		return WorkerEndQuarantined
	case !exit.known:
		switch {
		case killed:
			return WorkerEndKilled
		case stopped:
			return ""
		}
		return WorkerEndCrashed
	case exit.signal == 0 && exit.code == 0:
		return ""
	case exit.signal == syscall.SIGTERM:
		// SIGTERM's own action, so it came before watchStopSignal was
		// installed: the worker had not served yet, and held nothing.
		return ""
	case exit.signal == 0 && exit.code == workerStopUnwritten:
		return WorkerEndUnwritten
	case killed && exit.signal == syscall.SIGKILL:
		return WorkerEndKilled
	}
	return WorkerEndCrashed
}

// SetEndObserver sets obs to hear of each worker that ended without
// writing the egress records it held: once per worker process, with the
// key it was started under. obs runs before Stop returns for that worker
// (on the worker's watch for an end Stop did not ask for), so a caller that
// forgets a sandbox and then stops its worker still hears of the end. obs
// must not call the supervisor, nor wait for anything a Stop caller may
// hold.
func (s *Supervisor) SetEndObserver(obs func(key string, end WorkerEnd)) {
	s.mu.Lock()
	s.onEnd = obs
	s.mu.Unlock()
}

// noteEnd counts an end that may have lost records and tells the observer.
func (s *Supervisor) noteEnd(key string, end WorkerEnd) {
	if end == "" {
		return
	}
	workerEndedUndrained.Add(string(end), 1)
	s.mu.Lock()
	obs := s.onEnd
	s.mu.Unlock()
	if obs != nil {
		obs(key, end)
	}
}

package worker

import (
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// workerStopUnwritten is a worker's exit status when its last egress audit
// write failed: neither its records nor their count reached the spill file
// (#2315). Distinct from 1 (a start-up error) and 2 (Go's own signal and
// panic exits).
const workerStopUnwritten = 4

// workerExit ends the worker after a stop. Tests stand it in.
var workerExit = os.Exit

// workerStopRefused, when set, runs after the worker refuses new
// connections and before it drains (tests: a dial in between).
var workerStopRefused func(workerServer)

// watchStopSignal turns SIGTERM into stopWorker and an exit. Installed
// after prepare, so the mediator and the audit queue it drains exist, and
// before the drop, so a stop never depends on what the filter allows for a
// new handler. A SIGTERM before it is installed ends the worker as Go
// does by default: it has served no sandbox yet, so it holds no record.
// The root e2e test (TestConfinedWorkerDrainsOnStop) checks that the
// signal reaches a worker that is PID 1 of its own PID namespace
// (setOwnPIDNamespace) and dropped, and that it exits by itself.
//
// unwatch removes the handler, for a runWorker that returns (a test that
// runs a worker inside its own process). exited closes once a stop's
// workerExit returned: never in a real worker, whose exit ends the
// process, so a wait on it lasts until the stop exits the worker.
func watchStopSignal(srv workerServer) (unwatch func(), exited <-chan struct{}) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			workerExit(stopWorker(srv))
			close(done)
		case <-quit:
		}
	}()
	return func() {
		signal.Stop(sig)
		close(quit)
	}, done
}

// errStoppedBeforeReady is what runWorker returns for a worker stopped
// before it served, once its stop's exit returned (tests only).
var errStoppedBeforeReady = errors.New("wasm worker: stopped before it served")

// stopWorker refuses new connections, then drains the egress records into
// the last spill write. It returns the worker's exit status. A worker that
// has not said ready yet never says it now (workerStopBegan).
func stopWorker(srv workerServer) int {
	markWorkerStopBegan()
	srv.refuseEgress()
	if hook := workerStopRefused; hook != nil {
		hook(srv)
	}
	if err := drainWorkerEgress(); err != nil {
		slog.Warn("wasm worker stop: the last egress audit write failed; records may be missing", "err", err)
		return workerStopUnwritten
	}
	// Said before the exit, which can outlast the grace on a busy host
	// (#2620): a kill after this costs nothing.
	signalDrained()
	return 0
}

func (s *Server) refuseEgress() { s.net.Load().refuseNewEgress() }

func (s *ResidentServer) refuseEgress() {
	s.mu.Lock()
	m := s.net
	s.mu.Unlock()
	m.refuseNewEgress()
}

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

// logQueueDepth is how many log records wait for a sink that is slow or has
// stopped. Past it a record is dropped (and counted), never waited for.
const logQueueDepth = 1024

// logExitWait bounds how long an exit waits for queued log lines. The line
// that says why toolboxd stops is the one most worth keeping, but a console
// that stopped draining must not hold the exit for good.
const logExitWait = 2 * time.Second

// newAgentLogger is toolboxd's logger. Its records go to w through an
// asyncWriter, so writing a log line can never block the code that logs.
//
// In a Firecracker guest, w is the serial console. After a snapshot restore
// the console can stop draining; a log write then blocks in the kernel's tty
// layer. The vsock loop writes an op's ack only after the op's handler
// returns, and the handlers log before they return (adopt logs "adopt
// applied"), so a blocked log line used to hold the ack back for good: the
// host saw "read ack: i/o timeout" on every retry and lost the sandbox (M2
// spike SP-A, 2026-11-26: 1 in 60 resumes on bare metal, 3 in 60 nested).
//
// The returned writer's Flush must run before any exit (exitAfterLogs):
// a line still queued when the process ends is lost.
func newAgentLogger(w io.Writer) (*slog.Logger, *asyncWriter) {
	a := newAsyncWriter(w, logQueueDepth)
	return slog.New(slog.NewTextHandler(a, &slog.HandlerOptions{})), a
}

// asyncWriter hands each write to one goroutine that copies it to the sink.
// A write returns at once: queued when there is room, dropped and counted
// when the queue is full. Once the sink takes writes again, the goroutine
// first writes how many lines were dropped.
type asyncWriter struct {
	queue   chan logItem
	dropped atomic.Uint64
}

// logItem is a line to write, or (flushed set) a Flush marker: the drain
// goroutine closes flushed once every line queued before it is written.
type logItem struct {
	line    []byte
	flushed chan struct{}
}

func newAsyncWriter(sink io.Writer, depth int) *asyncWriter {
	a := &asyncWriter{queue: make(chan logItem, depth)}
	go a.drain(sink)
	return a
}

func (a *asyncWriter) drain(sink io.Writer) {
	for it := range a.queue {
		if n := a.dropped.Swap(0); n > 0 {
			_, _ = fmt.Fprintf(sink, "toolboxd: %d log line(s) dropped while the log sink was not taking writes\n", n)
		}
		if it.flushed != nil {
			close(it.flushed)
			continue
		}
		_, _ = sink.Write(it.line)
	}
}

// Write copies p: slog reuses its buffer after Write returns.
func (a *asyncWriter) Write(p []byte) (int, error) {
	line := append([]byte(nil), p...)
	select {
	case a.queue <- logItem{line: line}:
	default:
		a.dropped.Add(1)
	}
	return len(p), nil
}

// Flush waits, for at most wait, until every line queued before it has been
// written to the sink. It reports whether they all were; false means the
// sink is stuck or slow, and the caller goes on without them.
func (a *asyncWriter) Flush(wait time.Duration) bool {
	done := make(chan struct{})
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case a.queue <- logItem{flushed: done}:
	case <-timer.C:
		return false
	}
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// osExit is os.Exit; tests replace it.
var osExit = os.Exit

// exitAfterLogs ends toolboxd with code once its queued log lines are
// written, or once logExitWait has passed.
func exitAfterLogs(logs *asyncWriter, code int) {
	logs.Flush(logExitWait)
	osExit(code)
}

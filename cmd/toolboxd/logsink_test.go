package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// stuckSink blocks every Write until release is closed, like a guest serial
// console that stopped draining after a snapshot restore.
type stuckSink struct {
	release chan struct{}
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (s *stuckSink) Write(p []byte) (int, error) {
	<-s.release
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *stuckSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type acceptingAdopter struct{}

func (acceptingAdopter) adoptOverVsock(string, string) (bool, error) { return true, nil }

// The adopt handler logs before it returns, and the vsock loop acks only
// after that. With the console stuck, the ack must still come back.
func TestAdoptAckIsNotHeldByAStuckLogSink(t *testing.T) {
	sink := &stuckSink{release: make(chan struct{})}
	logger, _ := newAgentLogger(sink)
	h := newQuiesceHandler(logger, nil, nil)
	h.identity = acceptingAdopter{}

	host, guest := newPipePair()
	done := runHandlerInBackground(t, guest, h)
	// Unstick the sink first: without the fix the handler is blocked in a
	// log write, and waiting for it before releasing would hang the test.
	defer func() {
		close(sink.release)
		closePipeWriter(host)
		<-done
	}()

	if _, err := host.Write([]byte(`{"op":"adopt","data":{"sandbox_id":"sb-0123456789abcdef","token":"t"}}` + "\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make(chan VsockResponse, 1)
	go func() {
		var resp VsockResponse
		if err := json.NewDecoder(host).Decode(&resp); err == nil {
			got <- resp
		}
	}()
	select {
	case resp := <-got:
		if !resp.Ok {
			t.Fatalf("adopt answered %+v, want ok", resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no adopt ack within 3 s while the log sink is stuck: a log write held the ack back")
	}
}

// A full queue drops lines instead of waiting, and the sink is told how many
// once it takes writes again.
func TestAsyncWriterDropsWhenFullAndSaysSo(t *testing.T) {
	sink := &stuckSink{release: make(chan struct{})}
	w := newAsyncWriter(sink, 2)
	start := time.Now()
	// One line is taken by the drain goroutine (stuck in Write), two wait in
	// the queue, and the rest are dropped.
	for i := 0; i < 10; i++ {
		if n, err := w.Write([]byte("line\n")); n != 5 || err != nil {
			t.Fatalf("write %d: n=%d err=%v", i, n, err)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("writes to a stuck sink took %v; they must not wait", took)
	}
	close(sink.release)
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(sink.String(), "dropped") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	out := sink.String()
	if !strings.Contains(out, "log line(s) dropped while the log sink was not taking writes") {
		t.Fatalf("no drop note in sink output:\n%s", out)
	}
	if strings.Count(out, "line\n") < 2 {
		t.Fatalf("queued lines lost:\n%s", out)
	}
}

// The writer copies what it is given: slog reuses its buffer.
func TestAsyncWriterCopiesTheBuffer(t *testing.T) {
	sink := &stuckSink{release: make(chan struct{})}
	close(sink.release)
	w := newAsyncWriter(sink, 4)
	buf := []byte("first\n")
	_, _ = w.Write(buf)
	copy(buf, "XXXXX\n")
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(sink.String(), "\n") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := sink.String(); got != "first\n" {
		t.Fatalf("sink got %q, want %q", got, "first\n")
	}
}

// slowSink takes every write, but slowly, like a busy serial console.
type slowSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *slowSink) Write(p []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *slowSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// Flush returns once every line queued before it is written, and the lines
// keep their order.
func TestAsyncWriterFlushWritesWhatWasQueued(t *testing.T) {
	sink := &slowSink{}
	w := newAsyncWriter(sink, 64)
	for i := 0; i < 20; i++ {
		fmt.Fprintf(w, "line %02d\n", i)
	}
	if !w.Flush(5 * time.Second) {
		t.Fatal("Flush gave up on a sink that takes writes")
	}
	var want strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&want, "line %02d\n", i)
	}
	if got := sink.String(); got != want.String() {
		t.Fatalf("after Flush the sink holds %q, want %q", got, want.String())
	}
}

// A stuck sink cannot hold a Flush past its wait, whether the queue has
// room for the marker or not.
func TestAsyncWriterFlushGivesUpOnAStuckSink(t *testing.T) {
	for _, depth := range []int{1, 8} {
		sink := &stuckSink{release: make(chan struct{})}
		w := newAsyncWriter(sink, depth)
		for i := 0; i < depth+2; i++ {
			_, _ = w.Write([]byte("x\n"))
		}
		start := time.Now()
		if w.Flush(100 * time.Millisecond) {
			t.Fatalf("depth %d: Flush says done while the sink is stuck", depth)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("depth %d: Flush took %v on a stuck sink", depth, took)
		}
		close(sink.release)
	}
}

// exitAfterLogs writes the queued lines before it exits.
func TestExitAfterLogsFlushesFirst(t *testing.T) {
	old := osExit
	t.Cleanup(func() { osExit = old })
	sink := &slowSink{}
	logger, logs := newAgentLogger(sink)
	var atExit string
	code := -1
	osExit = func(c int) { code, atExit = c, sink.String() }
	logger.Error("toolboxd listen failed", "error", "address in use")
	exitAfterLogs(logs, 1)
	if code != 1 || !strings.Contains(atExit, "toolboxd listen failed") {
		t.Fatalf("exit %d with the sink holding %q; want 1 after the error line", code, atExit)
	}
}

// The real process: a failed listen must leave its reason on stdout. Before
// the flush the line was lost in about 99 of 100 exits, so a few runs are
// enough to see it.
func TestMainListenFailureLineIsNotLost(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_LISTEN_FAIL") == "1" {
		os.Args = []string{"toolboxd"}
		netListenFn = func(string, string) (net.Listener, error) {
			return nil, errors.New("address already in use")
		}
		main()
		os.Exit(3) // main must have exited
	}
	for i := 0; i < 5; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainListenFailureLineIsNotLost$")
		cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS_LISTEN_FAIL=1", "SB_TOOLBOX_PORT=0")
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Fatalf("run %d: exit = %v, want 1; output %s", i, err, out.String())
		}
		if !strings.Contains(out.String(), "toolboxd listen failed") {
			t.Fatalf("run %d: the reason for the exit was lost; output %q", i, out.String())
		}
	}
}

// Once the logger exists, every exit in main must go through exitAfterLogs,
// or the line that says why toolboxd stopped is lost in the queue. Two pod
// mode exits slipped in as plain os.Exit when #1489 and #1493 met on main.
func TestMainExitsOnlyThroughExitAfterLogs(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, "newAgentLogger(")
	if start < 0 {
		t.Fatal("main.go no longer makes the logger with newAgentLogger")
	}
	if i := strings.Index(text[start:], "os.Exit("); i >= 0 {
		line := strings.Count(text[:start+i], "\n") + 1
		t.Fatalf("main.go:%d calls os.Exit after the logger exists; use exitAfterLogs", line)
	}
}

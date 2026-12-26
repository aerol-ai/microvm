package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sessions"
)

// Issue #2255: a line a client sends just before it disconnects reaches
// toolboxd's socket, but the reader may not have run since. A frame write
// to the gone client fails, and the pump must not close the socket until
// the reader has taken that line. These tests drive both terminal pumps
// with a fake connection that orders the steps: the write fails first,
// and only then can the reader take the queued line.

var errFakeConnClosed = errors.New("use of closed network connection")

// fakeConnOpts sets how a fakeTerminalConn behaves.
type fakeConnOpts struct {
	writeErr   error         // WriteMessage's error; nil writes succeed
	gate       chan struct{} // when set, reads wait for the first failed write...
	lateBy     time.Duration // ...and the first then waits this long (a reader not yet run)
	clientGone bool          // the client left: once input is taken, a read ends with EOF; else it waits for Close
	closeLag   time.Duration // a read that Close ends returns this much later
}

// fakeTerminalConn is a client's WebSocket as a terminal pump sees it.
type fakeTerminalConn struct {
	fakeConnOpts
	input chan []byte // what the client sent, queued in the socket

	failOnce, closeOnce sync.Once
	lateTaken           atomic.Bool
	closed              chan struct{}
	reading             atomic.Int32 // reads in progress
	lostInput           atomic.Int32 // lines still queued when the connection was closed
}

func newFakeTerminalConn(opts fakeConnOpts, input ...string) *fakeTerminalConn {
	f := &fakeTerminalConn{fakeConnOpts: opts, closed: make(chan struct{}), input: make(chan []byte, len(input))}
	for _, line := range input {
		f.input <- []byte(line)
	}
	return f
}

func (c *fakeTerminalConn) ReadMessage() (int, []byte, error) {
	c.reading.Add(1)
	defer c.reading.Add(-1)
	if c.gate != nil {
		select {
		case <-c.gate:
		case <-c.closed:
			return c.closedRead()
		}
		if c.lateBy > 0 && c.lateTaken.CompareAndSwap(false, true) {
			select {
			case <-time.After(c.lateBy):
			case <-c.closed:
				return c.closedRead()
			}
		}
	}
	select {
	case <-c.closed:
		// A closed socket's queued input is gone.
		return c.closedRead()
	default:
	}
	select {
	case line := <-c.input:
		return websocket.BinaryMessage, line, nil
	default:
	}
	if c.clientGone {
		return 0, nil, io.EOF
	}
	<-c.closed
	return c.closedRead()
}

func (c *fakeTerminalConn) closedRead() (int, []byte, error) {
	time.Sleep(c.closeLag)
	return 0, nil, errFakeConnClosed
}

func (c *fakeTerminalConn) WriteMessage(int, []byte) error {
	select {
	case <-c.closed:
		return errFakeConnClosed
	default:
	}
	if c.writeErr != nil {
		c.failOnce.Do(func() {
			if c.gate != nil {
				close(c.gate)
			}
		})
		return c.writeErr
	}
	return nil
}

func (c *fakeTerminalConn) WriteJSON(any) error                       { return nil }
func (c *fakeTerminalConn) WriteControl(int, []byte, time.Time) error { return nil }

func (c *fakeTerminalConn) Close() error {
	c.closeOnce.Do(func() {
		c.lostInput.Store(int32(len(c.input)))
		close(c.closed)
	})
	return nil
}

func (c *fakeTerminalConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// fakeTerminalSession is the shell side: it records the input it gets.
type fakeTerminalSession struct {
	frames chan sessions.Frame
	done   chan struct{}
	block  chan struct{} // when set, Write waits for it (a shell that reads no input)
	mu     sync.Mutex
	got    []string
}

func newFakeTerminalSession(output ...string) *fakeTerminalSession {
	s := &fakeTerminalSession{frames: make(chan sessions.Frame, len(output)), done: make(chan struct{})}
	for _, o := range output {
		s.frames <- sessions.Frame{Stream: sessions.StreamStdout, Data: []byte(o)}
	}
	return s
}

func (s *fakeTerminalSession) Subscribe() (<-chan sessions.Frame, func()) { return s.frames, func() {} }
func (s *fakeTerminalSession) Resize(int, int) error                      { return nil }
func (s *fakeTerminalSession) Signal(string) error                        { return nil }
func (s *fakeTerminalSession) Done() <-chan struct{}                      { return s.done }
func (s *fakeTerminalSession) ExitInfo() (int, string)                    { return 0, "" }

func (s *fakeTerminalSession) Write(p []byte) (int, error) {
	if s.block != nil {
		<-s.block
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, string(p))
	return len(p), nil
}

func (s *fakeTerminalSession) input() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

// terminalPumps are the two pumps under test.
var terminalPumps = []struct {
	name string
	run  func(terminalConn, terminalSession)
}{
	{"daytona terminal", func(c terminalConn, s terminalSession) { pumpDaytonaPTY(c, s, func() {}) }},
	{"session attach", func(c terminalConn, s terminalSession) { pumpSession(nil, c, s) }},
}

// runTerminalPump runs a pump and returns how long it took.
func runTerminalPump(t *testing.T, run func(terminalConn, terminalSession), conn terminalConn, sess terminalSession) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(conn, sess)
	}()
	select {
	case <-done:
	case <-time.After(3*terminalDrainWait + 5*time.Second):
		t.Fatal("the pump did not end")
	}
	return time.Since(start)
}

var errBrokenPipe = errors.New("write tcp 127.0.0.1:2280->127.0.0.1:50000: write: broken pipe")

// The client sent a line and left. The write of the shell's next output
// fails before the reader has run: the shell still gets the line, and the
// pump ends as soon as the reader has it, not after the bound.
func TestTerminalPumpsDeliverInputQueuedWhenTheClientLeaves(t *testing.T) {
	for _, pump := range terminalPumps {
		t.Run(pump.name, func(t *testing.T) {
			conn := newFakeTerminalConn(fakeConnOpts{
				writeErr: errBrokenPipe, gate: make(chan struct{}), lateBy: 100 * time.Millisecond, clientGone: true,
			}, "echo sent\n")
			sess := newFakeTerminalSession("prompt$ ")
			took := runTerminalPump(t, pump.run, conn, sess)
			if got := sess.input(); !slices.Equal(got, []string{"echo sent\n"}) {
				t.Fatalf("the shell got %q, want the line sent before the client left", got)
			}
			if n := conn.lostInput.Load(); n != 0 {
				t.Fatalf("the connection was closed with %d line(s) unread", n)
			}
			if took >= terminalDrainWait {
				t.Fatalf("the pump took %v: a client that left must not hold it for the bound (%v)", took, terminalDrainWait)
			}
			if !conn.isClosed() || conn.reading.Load() != 0 {
				t.Fatalf("closed=%v, reads in progress=%d: want closed and no reader left", conn.isClosed(), conn.reading.Load())
			}
		})
	}
}

// The write fails (a timeout) while the client is still connected and
// sends nothing: its read never ends by itself. The pump closes the
// connection after the bound, not before, and within 2 s in all: the
// limit is absolute, so a larger bound fails here. The reader is gone
// when the pump returns.
func TestTerminalPumpsCutOffAClientThatStaysConnected(t *testing.T) {
	for _, pump := range terminalPumps {
		t.Run(pump.name, func(t *testing.T) {
			conn := newFakeTerminalConn(fakeConnOpts{
				writeErr: errors.New("write tcp 127.0.0.1:2280->127.0.0.1:50000: i/o timeout"), closeLag: 50 * time.Millisecond,
			})
			sess := newFakeTerminalSession("prompt$ ")
			took := runTerminalPump(t, pump.run, conn, sess)
			if took < terminalDrainWait || took > 2*time.Second {
				t.Fatalf("the pump took %v, want at least the bound (%v) and at most 2s", took, terminalDrainWait)
			}
			if !conn.isClosed() || conn.reading.Load() != 0 {
				t.Fatalf("closed=%v, reads in progress=%d: want closed and no reader left", conn.isClosed(), conn.reading.Load())
			}
			if got := sess.input(); len(got) != 0 {
				t.Fatalf("the shell got %q, want nothing", got)
			}
		})
	}
}

// A reader stuck writing to a shell that reads no input is not waited for
// past the two bounds: one for the input, one after the close. That is at
// most 3 s, whatever the bound says.
func TestTerminalPumpsLeaveAReaderStuckOnTheShell(t *testing.T) {
	for _, pump := range terminalPumps {
		t.Run(pump.name, func(t *testing.T) {
			conn := newFakeTerminalConn(fakeConnOpts{
				writeErr: errBrokenPipe, gate: make(chan struct{}), clientGone: true,
			}, "echo sent\n")
			sess := newFakeTerminalSession("prompt$ ")
			sess.block = make(chan struct{})
			defer close(sess.block)
			took := runTerminalPump(t, pump.run, conn, sess)
			if took < 2*terminalDrainWait || took > 3*time.Second {
				t.Fatalf("the pump took %v, want at least twice the bound (%v) and at most 3s", took, 2*terminalDrainWait)
			}
			if !conn.isClosed() {
				t.Fatal("the connection was not closed")
			}
		})
	}
}

// A client that leaves with nothing queued ends the pump at once: the
// wait for input runs only when a write fails.
func TestTerminalPumpsEndAtOnceWhenTheClientLeaves(t *testing.T) {
	for _, pump := range terminalPumps {
		t.Run(pump.name, func(t *testing.T) {
			conn := newFakeTerminalConn(fakeConnOpts{clientGone: true})
			sess := newFakeTerminalSession()
			if took := runTerminalPump(t, pump.run, conn, sess); took >= terminalDrainWait/2 {
				t.Fatalf("the pump took %v after the client left", took)
			}
			if !conn.isClosed() || conn.reading.Load() != 0 {
				t.Fatalf("closed=%v, reads in progress=%d", conn.isClosed(), conn.reading.Load())
			}
		})
	}
}

// The same as the first test with a real shell: the line the client sent
// just before it left runs.
func TestDaytonaPTYShellGetsInputSentAsTheClientLeft(t *testing.T) {
	env := newPTYTestEnv(t, 1<<16)
	ctx := ptyCtx(t)
	if _, err := env.proc.CreatePtySession(ctx, "drain"); err != nil {
		t.Fatal(err)
	}
	pty, ok := ptyRecord(env, "drain")
	if !ok {
		t.Fatal("no terminal record")
	}
	marker := filepath.Join(t.TempDir(), "marker")
	conn := newFakeTerminalConn(fakeConnOpts{
		writeErr: errBrokenPipe, gate: make(chan struct{}), lateBy: 100 * time.Millisecond, clientGone: true,
	}, "echo sent > "+marker+"\n")
	runTerminalPump(t, func(c terminalConn, s terminalSession) { pumpDaytonaPTY(c, s, func() {}) }, conn, pty.sess)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == "sent" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the shell never ran the line sent as the client left (lost at close: %d)", conn.lostInput.Load())
}

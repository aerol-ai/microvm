package toolhost

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/toolboxwire"
	"golang.org/x/sys/unix"
)

func TestListFilesOfAFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := New(Config{WorkDir: dir})
	rec := httptest.NewRecorder()
	h.handleListFiles(rec, httptest.NewRequest(http.MethodGet, "/files?path=f.txt", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMkdirAllOwnedOfTheRoot(t *testing.T) {
	// An owner set on "." is a no-op: the workdir already exists and is
	// not this call's to chown.
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := mkdirAllOwned(root, ".", Owner{UID: 1, GID: 1}); err != nil {
		t.Fatal(err)
	}
}

func TestMkdirAllOwnedCannotGiveTheDirectoryAway(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can chown")
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := mkdirAllOwned(root, "sub", Owner{UID: 1, GID: 1}); err == nil {
		t.Fatal("lchown of another user succeeded")
	}
}

func TestAtomicWriteFileCannotGiveTheFileAway(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can chown")
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	err = atomicWriteFile(root, "f.txt", &mockMultipartFile{Reader: bytes.NewReader([]byte("x"))}, Owner{UID: 1, GID: 1})
	if err == nil {
		t.Fatal("lchown of another user succeeded")
	}
}

func TestSessionLogsError(t *testing.T) {
	f := newFakeSessions()
	f.addCommand("s", CommandInfo{ID: "c", Command: "mod"})
	f.logsErr = errors.New("log store down")
	rec := sessionCall(t, f, http.MethodGet, "/process/session/s/command/c/logs", "")
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "log store down") {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestServeFollowWithoutAHijacker(t *testing.T) {
	closed := false
	serveFollow(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logs", nil), &LogFollow{
		Close: func() { closed = true },
	})
	if !closed {
		t.Fatal("follow was not closed when the upgrade was refused")
	}
}

func TestExecStreamStderrWriteFailure(t *testing.T) {
	// Stdout is empty, so the write that fails is the stderr frame. The
	// client never reads, and neither its receive buffer nor the server's
	// send buffer can hold the frame, so the server's write blocks until
	// the short deadline fails it. Both buffers are set small: on Linux
	// the send buffer autotunes up to tcp_wmem's 4 MiB, the frame of 1 MiB
	// of stderr fit, the write never blocked and the run was never closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	setSockBuf(t, ln.(*net.TCPListener), unix.SO_SNDBUF) // accepted conns inherit it
	procs := &fakeProcs{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := New(Config{
			SandboxID:       "sb",
			WorkDir:         t.TempDir(),
			AuthToken:       "tok",
			Procs:           procs,
			StreamLiveness:  toolboxwire.Liveness{PingInterval: time.Hour, PongWait: time.Hour},
			StreamWriteWait: 200 * time.Millisecond,
		})
		h.Handler().ServeHTTP(w, r)
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	conn := dialStream(t, "ws"+strings.TrimPrefix(srv.URL, "http")+"/process/exec/stream")
	if tc, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
		setSockBuf(t, tc, unix.SO_RCVBUF)
	}
	if err := conn.WriteJSON(toolboxwire.ExecStreamStart{Command: "x"}); err != nil {
		t.Fatal(err)
	}
	run := procs.run(t, 0)
	select {
	case run.events <- ProcessEvent{Stderr: bytes.Repeat([]byte("e"), 1<<20)}:
	case <-time.After(2 * time.Second):
		t.Fatal("stderr frame was not accepted")
	}
	run.waitClosed(t)
}

// setSockBuf sets a socket buffer (SO_SNDBUF or SO_RCVBUF) to 1 KiB; the
// kernel rounds it up to its minimum.
func setSockBuf(t *testing.T, c syscall.Conn, opt int) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt, 1024)
	}); err != nil {
		t.Fatal(err)
	}
}

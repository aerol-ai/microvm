package kubepod

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// holdPort returns a 127.0.0.1 port held until the test ends by a TCP
// socket that is bound but never listens. A dial to it is refused, as a
// pod's adopt port is before toolboxd listens. The fake toolboxd listens on
// the same port beside it (SO_REUSEPORT on both sockets).
//
// Before, stop() freed the port. go test runs many test binaries on one
// machine at once, and the kernel could give the freed port to any of them.
// A dial that wanted a refusal then reached another test's plain HTTP
// server ("tls: first record does not look like a TLS handshake", CI run
// 49753540123), and a serve on the old port could fail with "address already
// in use". The holder sets SO_REUSEPORT but not SO_REUSEADDR, so a plain
// bind to the port, which is what net.Listen does, fails while it is held.
//
// Linux only: Linux refuses a dial to a socket that is bound but does not
// listen. macOS drops it, so the dial would time out instead of being
// refused; there the port is freed on stop as before (heldport_other_test.go).
func holdPort(t *testing.T) int {
	t.Helper()
	// SOCK_CLOEXEC: set in the same call, so a child started in between
	// cannot inherit the fd (and the port).
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("hold port: socket: %v", err)
	}
	fail := func(step string, err error) {
		_ = unix.Close(fd)
		t.Fatalf("hold port: %s: %v", step, err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		fail("SO_REUSEPORT", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		fail("bind", err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		fail("getsockname", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return sa.(*unix.SockaddrInet4).Port
}

// reusePort is the ListenConfig.Control that lets the fake toolboxd listen
// on the port holdPort holds.
func reusePort(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return serr
}

// A stopped fake toolboxd keeps its port: a dial is refused, nothing else
// can listen there, and a serve starts again on it.
func TestStoppedToolboxdKeepsItsPort(t *testing.T) {
	h := newHarness(t)
	addr := "127.0.0.1:" + strconv.Itoa(h.tb.port)
	h.tb.stop()
	// What another test binary on the same machine does with a free port.
	if ln, err := net.Listen("tcp", addr); err == nil {
		_ = ln.Close()
		t.Fatalf("another listener took the stopped toolboxd's port %s", addr)
	}
	if _, err := net.DialTimeout("tcp", addr, time.Second); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial a stopped toolboxd = %v, want the refusal", err)
	}
	h.tb.serve(h.pool)
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial after serving again = %v", err)
	}
	_ = conn.Close()
}

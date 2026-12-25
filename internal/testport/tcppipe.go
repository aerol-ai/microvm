package testport

import (
	"net"
	"testing"
	"time"
)

// TCPPipe is net.Pipe over loopback TCP: the two ends of one connection,
// each with a deadline d from now, closed when the test ends. Use it in
// place of net.Pipe for a TLS handshake.
//
// net.Pipe holds no bytes: a write returns only once the other end has read
// all of it. When one side refuses the other's certificate partway through
// a flight, it writes its alert while the other side is still writing the
// rest of the flight, and neither reads. Whether the reads happened to drain
// the flight first depends on the certificate sizes, so such a test hangs
// only now and then (TestEndpointSNI at -count=10). A socket's buffer takes
// both writes, as on a real connection. The deadline turns any other stall
// into a failure instead of a hang.
func TCPPipe(t testing.TB, d time.Duration) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	fatalIf(t, err)
	defer ln.Close()
	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()
	// A dial that fails fails the test; the deferred Close ends the Accept.
	a, err := net.DialTimeout("tcp", ln.Addr().String(), d)
	fatalIf(t, err)
	t.Cleanup(func() { _ = a.Close() })
	got := <-ch
	fatalIf(t, got.err)
	t.Cleanup(func() { _ = got.c.Close() })
	deadline := time.Now().Add(d)
	_ = a.SetDeadline(deadline)
	_ = got.c.SetDeadline(deadline)
	return a, got.c
}

// fatalIf ends the test on err.
func fatalIf(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

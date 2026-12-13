package cluster

import (
	"errors"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"
)

// downAddr is the address of a peer that is down, for tests: no server is
// at it for the whole test run. A dial to it fails at once, before any
// connection, as a dial error: "connection refused" on Linux, "can't
// assign requested address" on macOS. No listener can be at port 0: a
// listen on port 0 picks some other free port.
//
// A freed port is not down. Tests used to listen on 127.0.0.1:0, keep the
// address and close the listener. The next listen on port 0 anywhere in
// the test binary may get that same port, and then the "down" peer
// answers. TestAgentServerSelectionUnchangedByPeerErrors failed so in CI
// run 49087249982: its own harness's TLS server got the port, the agent's
// node pin refused that server's certificate ("tls: bad certificate"),
// and a refused certificate is not a dial error, so the agent did not
// move on to the next server.
//
// Nor is a socket that is bound but never listens: Linux refuses a
// connect to it, but macOS drops the connect, and the dial waits for its
// timeout.
const downAddr = "127.0.0.1:0"

// A dial to downAddr is a dial error at once, on every system the tests
// run on, and a peer call to it never reached the peer: the agent moves
// on to its next server.
func TestDownAddrIsADialErrorAtOnce(t *testing.T) {
	conn, err := net.DialTimeout("tcp", downAddr, 5*time.Second)
	if err == nil {
		conn.Close()
		t.Fatalf("a dial to %s connected", downAddr)
	}
	var errno syscall.Errno
	if !neverReachedPeer(err) || !errors.As(err, &errno) {
		t.Fatalf("a dial to %s = %v, want a dial error from the system, not a timeout", downAddr, err)
	}

	req, err := http.NewRequest(http.MethodPost, "https://"+downAddr+InternalAPIPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DoPeer(&http.Client{Timeout: 5 * time.Second}, req); !errors.Is(err, ErrPeerUnavailable) || !neverReachedPeer(err) {
		t.Fatalf("a peer call to %s = %v, want ErrPeerUnavailable from a dial error", downAddr, err)
	}
}

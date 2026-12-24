package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// A gateway's calls to an orchestrator node reuse pooled connections, each
// one a call stream on the link, and none comes back as a lost answer. The
// BYOC lab saw about one create in five fail with "may have run, and its
// answer was lost: EOF" at the reserve step, and a new stream and mTLS
// handshake for every call: http.Server ends its background read with a
// deadline in the past, yamux's timeout error is not temporary, and
// crypto/tls kept it as the connection's error, so the server closed each
// connection after one request.
func TestLinkPooledCallsKeepTheirAnswers(t *testing.T) {
	rig := newLinkCellRig(t)
	base := &http.Client{Timeout: 10 * time.Second, Transport: newInternalTransport(rig.tls["gw-1"].clientConfig())}
	client := ClientForPeer(base, "orch-1")
	var dials atomic.Int32
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dials.Add(1)
		return rig.gw.Open(ctx, "orch-1", LinkStreamCall, "")
	}
	call := func() error {
		req, _ := http.NewRequest(http.MethodPost, "https://unused.invalid:7002/v1/x", strings.NewReader(`{"a":1}`))
		resp, err := DoPeer(client, req)
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return err
	}
	const callers, each = 4, 50
	var mu sync.Mutex
	var errs []error
	var wg sync.WaitGroup
	for g := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				if err := call(); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
				// Back-to-back calls, and short gaps: a call sent right
				// as a closing connection went back to the pool lost its
				// answer.
				time.Sleep(time.Duration((g*7+i*13)%20) * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("%d of %d calls failed; first: %v", len(errs), callers*each, errs[0])
	}
	// Each caller keeps its connection: a few dials, not one per call.
	if n := dials.Load(); n > 2*callers {
		t.Fatalf("%d calls dialed %d streams; pooled connections were not reused", callers*each, n)
	}
}

// The mechanism alone: a TLS connection over a link stream outlives a read
// deadline that has passed, as one over TCP does.
func TestLinkStreamDeadlineKeepsTLS(t *testing.T) {
	if linkDeadlineError(yamux.ErrTimeout) != os.ErrDeadlineExceeded {
		t.Fatal("yamux's timeout is not reported as the net package's")
	}
	other := errors.New("other")
	if linkDeadlineError(other) != other || linkDeadlineError(nil) != nil {
		t.Fatal("another error was changed")
	}

	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	served := make(chan error, 1)
	cleared := make(chan struct{}) // the read at the passed deadline failed
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{Handlers: map[string]LinkStreamHandler{
		LinkStreamCall: func(context.Context, string, string) (func(net.Conn), error) {
			return func(c net.Conn) {
				conn := tls.Server(c, tlsByID["orch-1"].serverConfig())
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err != nil {
					served <- err
					return
				}
				// What http.Server does to end its background read.
				_ = conn.SetReadDeadline(time.Now().Add(-time.Second))
				if _, err := conn.Read(buf); err == nil {
					served <- errors.New("read past the deadline worked")
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				close(cleared)
				if _, err := io.ReadFull(conn, buf); err != nil {
					served <- err
					return
				}
				_, err := conn.Write(buf)
				served <- err
			}, nil
		},
	}})
	gw := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
	// Each end registers the session after its own handshake, so the
	// server can list it before the gateway does, and Open reads the
	// gateway's end: wait for both.
	linkWait(t, "linked", func() bool {
		_, ok := gw.reg.get("orch-1")
		return ok && srv.IsLinked("gw-1")
	})
	raw, err := gw.Open(context.Background(), "orch-1", LinkStreamCall, "")
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, tlsByID["gw-1"].clientConfig())
	defer conn.Close()
	if _, err := conn.Write([]byte("one.")); err != nil {
		t.Fatal(err)
	}
	// The second only once the server's read at the passed deadline has
	// failed. Sent sooner, both can reach the server in one read of the
	// stream; that read then returns the second from its own buffer
	// without reaching the stream's deadline, and the test fails. A
	// sleep here was too short when the server ran late, as it does on a
	// loaded machine.
	select {
	case <-cleared:
	case err := <-served:
		t.Fatalf("the TLS connection died at the passed deadline: %v", err)
	}
	if _, err := conn.Write([]byte("two.")); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatalf("the TLS connection died at the passed deadline: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "two." {
		t.Fatalf("answer = %q, %v", got, err)
	}
}

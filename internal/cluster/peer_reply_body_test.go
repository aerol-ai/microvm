package cluster

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// cutReply answers 200, sends part of body, and drops the connection: the
// peer got the call, ran it, and its answer broke off. With length set,
// the answer declares more bytes than it sends; without, it is chunked.
func cutReply(body string, length bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if length {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)+100))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
}

// resetAfterConn fails a read with the error a reset gives, after left
// bytes: net/http's read error, which names both ends of the connection.
type resetAfterConn struct {
	net.Conn
	left int
}

func (c *resetAfterConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, &net.OpError{Op: "read", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

// A peer's answer whose body fails partway is a reply lost like one lost
// before its headers: ErrPeerReplyLost (a 502, or a 504 when the client's
// timeout ran out), never ErrPeerUnavailable (a 503 an SDK sends again),
// and its text names no address while the error inside keeps it for the
// log. The caller's own cancel and deadline pass as is, as before this
// wrapper: the caller ended the read, not the peer, and a client that went
// away is no failed call between nodes. The whole body still reads to
// io.EOF as is.
func TestDoPeerReplyBodyFailures(t *testing.T) {
	const part = `{"sandbox_id":"sb-1","st`
	release := make(chan struct{})
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, part)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer stalled.Close()
	defer close(release) // before Close, which waits for the handler
	lengthCut := httptest.NewServer(cutReply(part, true))
	defer lengthCut.Close()
	chunkCut := httptest.NewServer(cutReply(part, false))
	defer chunkCut.Close()
	big := strings.Repeat("x", 16<<10)
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, big) }))
	defer long.Close()
	resetting := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &resetAfterConn{Conn: conn, left: 1024}, nil
	}}}

	for _, tc := range []struct {
		name   string
		client *http.Client
		url    string
		ctx    func() (context.Context, context.CancelFunc)
		// cancelAfterHeaders cancels the caller's context once the
		// headers came: a client that went away mid-answer.
		cancelAfterHeaders bool
		// asIs is the caller's own error, passed through untouched;
		// nil for a lost reply (ErrPeerReplyLost).
		asIs         error
		wantTimedOut bool
		check        func(t *testing.T, err error)
	}{
		{name: "cut before its length", client: &http.Client{}, url: lengthCut.URL, check: func(t *testing.T, err error) {
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%v: lost the read error", err)
			}
		}},
		{name: "chunked and cut", client: &http.Client{}, url: chunkCut.URL, check: func(t *testing.T, err error) {
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%v: lost the read error", err)
			}
		}},
		{name: "peer reset", client: resetting, url: long.URL, check: func(t *testing.T, err error) {
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("%v: lost the reset", err)
			}
			if !strings.Contains(err.Error(), "read tcp: connection reset by peer") {
				t.Fatalf("%q: want the operation and the reason", err)
			}
			// The log's text keeps both ends.
			if host := strings.TrimPrefix(long.URL, "http://"); !strings.Contains(peerCallDetail(err), host) {
				t.Fatalf("detail %q lacks the peer %s", peerCallDetail(err), host)
			}
		}},
		{name: "client timeout", client: &http.Client{Timeout: 200 * time.Millisecond}, url: stalled.URL, wantTimedOut: true, check: func(t *testing.T, err error) {}},
		{name: "caller cancel", client: &http.Client{}, url: stalled.URL, cancelAfterHeaders: true, asIs: context.Canceled},
		{name: "caller deadline", client: &http.Client{}, url: stalled.URL, asIs: context.DeadlineExceeded,
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 200*time.Millisecond)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			if tc.ctx != nil {
				ctx, cancel = tc.ctx()
			}
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url+"/internal/apply", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := DoPeer(tc.client, req)
			if err != nil {
				t.Fatalf("DoPeer = %v; the headers came", err)
			}
			defer resp.Body.Close()
			if tc.cancelAfterHeaders {
				cancel()
			}
			got, err := io.ReadAll(resp.Body)
			if tc.asIs != nil {
				// The caller's own error, the very value: what the API
				// answered before this wrapper, not a 502 or a 504.
				if err != tc.asIs || errors.Is(err, ErrPeerReplyLost) || PeerCallTimedOut(err) {
					t.Fatalf("reading the body = %#v; want the caller's own %v as is", err, tc.asIs)
				}
				return
			}
			if !errors.Is(err, ErrPeerReplyLost) || errors.Is(err, ErrPeerUnavailable) || errors.Is(err, ErrClusterTLS) {
				t.Fatalf("reading the body = %v; want ErrPeerReplyLost only (the peer got the call)", err)
			}
			if !strings.HasPrefix(string(got), part[:10]) && !strings.HasPrefix(string(got), "xxxxxxxxxx") {
				t.Fatalf("read %q before the failure; want the bytes that came", got)
			}
			if PeerCallTimedOut(err) != tc.wantTimedOut {
				t.Fatalf("PeerCallTimedOut(%v) = %v, want %v", err, PeerCallTimedOut(err), tc.wantTimedOut)
			}
			if peerAddress.MatchString(err.Error()) || strings.Contains(err.Error(), "/internal/apply") {
				t.Fatalf("reading the body = %q names an address", err)
			}
			tc.check(t, err)
		})
	}

	// A whole body ends with io.EOF itself, which readers compare with ==.
	req, _ := http.NewRequest(http.MethodGet, long.URL, nil)
	resp, err := DoPeer(&http.Client{}, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	var n int
	for {
		m, err := resp.Body.Read(buf)
		n += m
		if err != nil {
			if err != io.EOF || n != len(big) {
				t.Fatalf("whole body: read %d of %d bytes, ended with %v; want io.EOF as is", n, len(big), err)
			}
			break
		}
	}
}

// The agent's read before the secret seal decodes the control plane's
// answer as it reads it: a body cut off there is ErrPeerReplyLost, final
// (the next server is not tried: the call may have run) and with no URL,
// like the same call dropped before its headers.
func TestAgentPreSealReadCutBodyIsReplyLost(t *testing.T) {
	agent := newAgentControlPlaneHarness(t, cutReply(`{"sb-1":{"node_id":"wor`, true))
	_, err := agent.AuthoritativePlacementsByIDs(context.Background(), []string{"sb-1"})
	if !errors.Is(err, ErrPeerReplyLost) || errors.Is(err, ErrPeerUnavailable) || IsLeaderUnavailable(err) {
		t.Fatalf("pre-seal read over a cut body = %v, want ErrPeerReplyLost only", err)
	}
	if strings.Contains(err.Error(), "https://") || strings.Contains(err.Error(), "/internal") || peerAddress.MatchString(err.Error()) {
		t.Fatalf("pre-seal read = %q names an address", err)
	}
}

// The readers that used to drop a 2xx body's read error now return it:
// the audit page (where a body cut before its first byte read as an empty
// page, as if the peer held no events), the audit export status and the
// rollout's step calls. Each answers ErrPeerReplyLost with no address.
func TestPeerReadersReturnACutBody(t *testing.T) {
	srv := httptest.NewServer(cutReply("", true))
	defer srv.Close()
	c := &Cluster{nodeID: "self", internalClient: &http.Client{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.peerClients.m.Store("peer", &http.Client{})
	for name, call := range map[string]func() error{
		"audit page": func() error {
			page, err := fetchSandboxAuditFromPeer(context.Background(), &http.Client{}, "", "self", srv.URL, "sb-1", 10, "", "", "", "", false)
			if err == nil {
				t.Errorf("audit page over a cut body = %+v, nil; want the read error, not an empty page", page)
			}
			return err
		},
		"audit export status": func() error {
			_, err := fetchAuditExportStatusFromPeer(context.Background(), &http.Client{}, "", "self", srv.URL)
			return err
		},
		"rollout step": func() error {
			var out map[string]any
			return c.peerJSON(context.Background(), Member{NodeID: "peer", InternalURL: srv.URL}, http.MethodGet, "/internal/upgrade/status", nil, &out)
		},
	} {
		err := call()
		if !errors.Is(err, ErrPeerReplyLost) || errors.Is(err, ErrPeerUnavailable) {
			t.Fatalf("%s over a cut body = %v, want ErrPeerReplyLost", name, err)
		}
		if peerAddress.MatchString(err.Error()) || strings.Contains(err.Error(), "http://") {
			t.Fatalf("%s = %q names an address", name, err)
		}
	}
}

// The reverse-proxy forward streams the owner's answer to the caller as it
// comes, so a body that breaks off there has already passed its status on:
// net/http cuts the caller's connection (ErrAbortHandler), and the caller
// gets at most the owner's 200 and the bytes that came, never an answer of
// this node's naming the owner. The read error goes to the node's log.
func TestForwardCutBodyCutsTheCaller(t *testing.T) {
	const part = `{"sandbox_id":"sb-1","st`
	owner, client := newNodeBoundForwardServer(t, "edge-1", "owner-1", cutReply(part, true))
	c := newForwardingCluster(t, client.Transport)
	c.nodeID = "edge-1"
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.ForwardHTTP(Endpoint{NodeID: "owner-1", InternalURL: owner.URL}, w, r)
	}))
	defer edge.Close()
	conn, err := net.Dial("tcp", edge.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "GET /v1/sandboxes/sb-1 HTTP/1.1\r\nHost: edge\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the caller's connection was not cut: %v", err)
	}
	if len(raw) > 0 && !strings.HasPrefix(string(raw), "HTTP/1.1 200 ") {
		t.Fatalf("caller got %q; want nothing or the owner's 200", raw)
	}
	if host := strings.TrimPrefix(owner.URL, "https://"); strings.Contains(string(raw), host) || strings.Contains(string(raw), "owner-1") {
		t.Fatalf("caller got %q, which names the owner", raw)
	}
}

package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// peerCallError is what an HTTP call to url with client returns, for tests
// that need a real transport error.
func peerCallError(t *testing.T, client *http.Client, url string) error {
	t.Helper()
	resp, err := client.Get(url)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("GET %s answered %d, want a transport error", url, resp.StatusCode)
	}
	return err
}

// Which transport errors are TLS failures no retry fixes, from real
// handshakes, and which are a peer going away.
func TestIsPeerTLSFailure(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	tlsSrv := httptest.NewTLSServer(ok)
	defer tlsSrv.Close()
	plainSrv := httptest.NewServer(ok)
	defer plainSrv.Close()
	mutual := httptest.NewUnstartedServer(ok)
	mutual.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	mutual.StartTLS()
	defer mutual.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedURL := "https://" + closed.Addr().String()
	closed.Close()
	trusting := tlsSrv.Client()
	plain := &http.Client{Timeout: 5 * time.Second} // trusts only the system roots

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"peer certificate from an unknown authority", peerCallError(t, plain, tlsSrv.URL), true},
		{"peer refused this node's certificate", peerCallError(t, mutual.Client(), mutual.URL), true},
		{"address does not speak TLS", peerCallError(t, trusting, strings.Replace(plainSrv.URL, "http://", "https://", 1)), true},
		{"connection refused: the peer went away", peerCallError(t, trusting, closedURL), false},
		{"peer node id mismatch: the address moved", &url.Error{Op: "Post", URL: closedURL, Err: errors.New("cluster tls: peer node id mismatch: want node:a")}, false},
		{"deadline", context.DeadlineExceeded, false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPeerTLSFailure(tc.err); got != tc.want {
				t.Fatalf("isPeerTLSFailure(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// A leader forward that fails in TLS is answered at once as ErrClusterTLS,
// not as "not leader": a retry loop stops after one try, the error names
// no address, and this node logs the endpoint (once per 15 s). A leader that
// is really gone is still "not leader", and the retry gets through.
func TestLeaderForwardTLSFailureIsNotALeaderChange(t *testing.T) {
	var applied int
	leader := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applied++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer leader.Close()
	var logs bytes.Buffer
	c := &Cluster{nodeID: "fol", logger: slog.New(slog.NewTextHandler(&logs, nil))}
	untrusting := &http.Client{Timeout: 5 * time.Second}
	endpoint := leader.URL + InternalAPIPath

	calls := 0
	err := whileLeaderUnavailable(t, func() error {
		calls++
		return c.doLeaderApply(context.Background(), untrusting, endpoint, []byte("x"))
	})
	if !errors.Is(err, ErrClusterTLS) || IsLeaderUnavailable(err) {
		t.Fatalf("forward = %v, want ErrClusterTLS and not a leader change", err)
	}
	if calls != 1 {
		t.Fatalf("the forward was tried %d times, want once: a TLS failure is not retried", calls)
	}
	host := strings.TrimPrefix(leader.URL, "https://")
	if strings.Contains(err.Error(), host) {
		t.Fatalf("error %q names the leader's address", err)
	}
	// The log keeps what the answer drops: the endpoint, and the
	// certificate's reason (peerCallDetail), not "TLS handshake failed".
	if !strings.Contains(logs.String(), host) || !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "x509") {
		t.Fatalf("log %q lacks the endpoint or the certificate's reason at Error", logs.String())
	}
	if got := classifyClusterMetricError(err); got != "tls" {
		t.Fatalf("metric kind = %q, want tls", got)
	}
	before := strings.Count(logs.String(), "TLS to the leader failed")
	_ = c.doLeaderApply(context.Background(), untrusting, endpoint, []byte("x"))
	if after := strings.Count(logs.String(), "TLS to the leader failed"); after != before {
		t.Fatalf("logged %d lines for two failures within %d s, want 1", after, peerTLSLogEverySeconds)
	}

	// A leader that went away: "not leader", retried until a leader answers.
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goneURL := "https://" + gone.Addr().String() + InternalAPIPath
	gone.Close()
	calls = 0
	err = whileLeaderUnavailable(t, func() error {
		calls++
		target := goneURL
		if calls > 1 {
			target = endpoint // the new leader
		}
		return c.doLeaderApply(context.Background(), leader.Client(), target, []byte("x"))
	})
	if err != nil || calls != 2 || applied != 1 {
		t.Fatalf("forward after a leader change = %v after %d tries (%d applied), want nil after 2", err, calls, applied)
	}
}

// The rate limit itself: a node with no logger does not panic, and the
// next line comes once the gap has passed.
func TestLogLeaderTLSFailureSpacing(t *testing.T) {
	(&Cluster{}).logLeaderTLSFailure("https://x", errors.New("boom"))
	var nilCluster *Cluster
	nilCluster.logLeaderTLSFailure("https://x", errors.New("boom"))
	var logs bytes.Buffer
	c := &Cluster{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	c.logLeaderTLSFailure("https://x", errors.New("boom"))
	c.logLeaderTLSFailure("https://x", errors.New("boom"))
	c.lastLeaderTLSLogUnix.Store(time.Now().Unix() - peerTLSLogEverySeconds)
	c.logLeaderTLSFailure("https://x", fmt.Errorf("boom again"))
	if n := strings.Count(logs.String(), "TLS to the leader failed"); n != 2 {
		t.Fatalf("logged %d lines, want 2 (one, then one after the gap)", n)
	}
}

// The shared log helper with nothing to log to, and an agent with no
// logger, do not panic; failures that land at once (every create fails
// the same way while the certificates are wrong) log one line, whichever
// of them wins the compare-and-swap.
func TestLogPeerFailureNilAndConcurrent(t *testing.T) {
	var last atomic.Int64
	logPeerFailure(nil, &last, "msg", "https://x", errors.New("boom"))
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	logPeerFailure(logger, nil, "msg", "https://x", errors.New("boom"))
	var nilAgent *Agent
	nilAgent.logControlPlaneTLSFailure("https://x", errors.New("boom"))
	(&Agent{}).logControlPlaneTLSFailure("https://x", errors.New("boom"))
	// The server forward builds its proxy with no cache (it logs for
	// itself), so a nil cache must not log or panic.
	var nilCache *proxyCache
	nilCache.logForwardFailure("https://x", errors.New("boom"))
	newProxyCache(nil).logForwardFailure("https://x", errors.New("boom"))
	if logs.Len() != 0 || last.Load() != 0 {
		t.Fatalf("logged %q (last %d) with no logger or no clock", logs.String(), last.Load())
	}

	var concurrent bytes.Buffer
	lw := &lockedWriter{w: &concurrent}
	c := &Cluster{logger: slog.New(slog.NewTextHandler(lw, nil))}
	for round := 0; round < 20; round++ {
		c.lastLeaderTLSLogUnix.Store(0)
		lw.mu.Lock()
		concurrent.Reset()
		lw.mu.Unlock()
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				c.logLeaderTLSFailure("https://x", errors.New("boom"))
			}()
		}
		close(start)
		wg.Wait()
		lw.mu.Lock()
		n := strings.Count(concurrent.String(), "TLS to the leader failed")
		lw.mu.Unlock()
		if n != 1 {
			t.Fatalf("round %d: 64 failures at once logged %d lines, want 1", round, n)
		}
	}
}

// A server that fails its own side of the handshake (its GetCertificate
// errs) answers "remote error: tls: internal error". That is a server
// fault, not this node's certificate refused: not a TLS failure for the
// leader forward, which keeps retrying it.
func TestIsPeerTLSFailureServerInternalError(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(raw, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("no certificate for you")
	}})
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: 5 * time.Second, ErrorLog: nil}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	callErr := peerCallError(t, &http.Client{Timeout: 5 * time.Second}, "https://"+raw.Addr().String())
	if !strings.Contains(callErr.Error(), "internal error") {
		t.Fatalf("call = %v, want the server's internal_error alert", callErr)
	}
	if isPeerTLSFailure(callErr) {
		t.Fatalf("isPeerTLSFailure(%v) = true, want false: the server failed, not this node's certificate", callErr)
	}
}

// The caller's deadline ending during a leader forward (a slow leader)
// comes back as its context error without the URL, which names the
// leader's internal address.
func TestLeaderForwardDeadlineDropsTheURL(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release) // before Close, which waits for the handler
	c := &Cluster{nodeID: "fol"}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.doLeaderApply(ctx, slow.Client(), slow.URL+InternalAPIPath, []byte("x"))
	if !errors.Is(err, context.DeadlineExceeded) || IsLeaderUnavailable(err) {
		t.Fatalf("forward = %v, want the context deadline, not a leader change", err)
	}
	if host := strings.TrimPrefix(slow.URL, "https://"); strings.Contains(err.Error(), host) {
		t.Fatalf("forward = %q names the leader's address", err)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		t.Fatalf("forward = %v still holds the *url.Error", err)
	}
	if plain := errors.New("no URL here"); withoutURL(plain) != plain {
		t.Fatal("withoutURL changed an error that holds no *url.Error")
	}
}

// A worker or ingress node's control-plane call that fails in TLS is
// ErrClusterTLS too, without the server's address, and logged with it; so
// a create entering there gets the same fixed 500 as on a server.
func TestAgentControlPlaneTLSFailureIsClusterTLS(t *testing.T) {
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	var logs bytes.Buffer
	agent.logger = slog.New(slog.NewTextHandler(&logs, nil))
	agent.internalClient = &http.Client{Timeout: 5 * time.Second} // does not trust the server's CA
	err := agent.ReserveOnTarget(context.Background(), "sb-x", PlacementTarget{NodeID: "node2"}, teamSpec(1, 1),
		PlacementSecrets{IncarnationID: "inc"}, time.Minute)
	if !errors.Is(err, ErrClusterTLS) || IsLeaderUnavailable(err) {
		t.Fatalf("reserve over the control plane = %v, want ErrClusterTLS", err)
	}
	// The TLS error stays in the chain: only the URL around it is dropped.
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) {
		t.Fatalf("reserve over the control plane = %v, lost the *tls.CertificateVerificationError", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "https://") {
		t.Fatalf("error %q names the server's address", err)
	}
	if !strings.Contains(logs.String(), "TLS to a server failed") || !strings.Contains(logs.String(), "127.0.0.1") {
		t.Fatalf("agent log %q lacks the endpoint", logs.String())
	}
	// A server that is just not there is still the plain dial error the
	// control-plane loop moves past.
	if isPeerTLSFailure(peerCallError(t, &http.Client{Timeout: time.Second}, "https://127.0.0.1:1")) {
		t.Fatal("a refused dial counted as TLS")
	}
}

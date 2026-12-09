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
	if !strings.Contains(logs.String(), host) || !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("log %q lacks the endpoint at Error", logs.String())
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

package nodejoin

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// joinTestProxy is an HTTP CONNECT proxy on loopback that records each
// tunnel it is asked for. mode "" opens the tunnel; "inspect" answers the
// TLS handshake itself, with a certificate of its own, as a proxy that
// inspects TLS does; "deny" answers 403.
func joinTestProxy(t *testing.T, mode string) (addr string, seen func() []string) {
	t.Helper()
	var own *tls.Config
	if mode == "inspect" {
		srv := httptest.NewTLSServer(http.NotFoundHandler())
		own = srv.TLS
		srv.Close()
	}
	var mu sync.Mutex
	var targets []string
	// The join's own transports keep their connections idle, so a tunnel
	// outlives its call: the test's end closes them, before serve waits
	// for its handlers (cleanups run last first).
	var open []net.Conn
	defer t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	})
	addr = serve(t, listen(t), func(c net.Conn) {
		mu.Lock()
		open = append(open, c)
		mu.Unlock()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		mu.Lock()
		targets = append(targets, req.Host)
		mu.Unlock()
		switch mode {
		case "deny":
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			return
		case "inspect":
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
			_ = tls.Server(c, own).Handshake()
			return
		}
		up, err := net.Dial("tcp", req.Host)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer up.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
		_, _ = io.Copy(c, up)
	})
	return addr, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(targets) }
}

// useJoinProxy names proxyAddr as every remote join's proxy for the test.
func useJoinProxy(t *testing.T, proxyAddr string) {
	t.Helper()
	old := joinProxy
	joinProxy = func(*http.Request) (*url.URL, error) { return url.Parse("http://" + proxyAddr) }
	t.Cleanup(func() { joinProxy = old })
}

// #2128: a remote join goes out through the proxy HTTPS_PROXY names, by
// token (cluster-info, the preflight and the join) and by certificate,
// with its TLS end to end in the tunnel. A join to an orchestrator on
// this side never takes the proxy.
func TestJoinThroughHTTPConnectProxy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		run   func(t *testing.T, r *joinRig) error
		calls int // CONNECTs the proxy sees
	}{
		{name: "a remote join by token", calls: 3, run: func(t *testing.T, r *joinRig) error {
			_, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleIngress), Remote: true, GossipKey: dataPlaneKey})
			return err
		}},
		{name: "a remote join by certificate", calls: 1, run: func(t *testing.T, r *joinRig) error {
			r.host.notRoot = true
			writeExternalCATLS(t, r, "pod-g1", cluster.JoinRoleIngress)
			_, err := r.run(t, JoinOptions{ByCertificate: true, FilesOnly: true, Remote: true, GossipKey: dataPlaneKey})
			return err
		}},
		{name: "a join on this side", calls: 0, run: func(t *testing.T, _ *joinRig) error {
			r := newJoinRig(t)
			_, err := r.run(t, JoinOptions{Token: r.srv.token(cluster.JoinRoleWorker)})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := remoteRig(t)
			proxy, seen := joinTestProxy(t, "")
			useJoinProxy(t, proxy)
			if err := tc.run(t, r); err != nil {
				t.Fatalf("join: %v\n%s", err, r.out.String())
			}
			got := seen()
			if len(got) != tc.calls {
				t.Fatalf("the proxy opened %d tunnels %v, want %d", len(got), got, tc.calls)
			}
			for _, target := range got {
				if "https://"+target != r.srv.url {
					t.Errorf("a tunnel to %s, want the join port %s", target, r.srv.url)
				}
			}
		})
	}
}

// A remote join's failure through a proxy names the proxy and its fix: a
// proxy that refuses the tunnel, and one that inspects TLS, whose own
// certificate the join refuses by design.
func TestJoinThroughProxyFailures(t *testing.T) {
	f := newFakeJoinServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(f.ca.Certificate())
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(f.url, "https://"))
	for _, tc := range []struct {
		name   string
		mode   string
		detail []string
		fix    string
	}{
		{name: "a proxy that refuses the tunnel", mode: "deny",
			detail: []string{"can't reach the join server " + f.url + " through the proxy http://", "Forbidden"},
			fix:    "let the proxy http://"},
		{name: "a proxy that inspects TLS", mode: "inspect",
			detail: []string{"through the proxy http://", "certificate", "a proxy that inspects TLS shows a certificate of its own, which the join refuses by design"},
			fix:    "exempt " + host + " from TLS inspection on the proxy http://"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy, seen := joinTestProxy(t, tc.mode)
			useJoinProxy(t, proxy)
			var out cluster.JoinResponse
			err := postJoin(context.Background(), pinnedClient(pool, f.url, true), f.url, cluster.JoinPath, struct{}{}, &out)
			var unreachable *unreachableError
			if !errors.As(err, &unreachable) {
				t.Fatalf("postJoin = %v, want an unreachable join server", err)
			}
			for _, d := range tc.detail {
				if !strings.Contains(err.Error(), d) {
					t.Errorf("error %q lacks %q", err, d)
				}
			}
			if fix := unreachable.fix(); !strings.Contains(fix, tc.fix) {
				t.Errorf("fix %q lacks %q", fix, tc.fix)
			}
			if got := seen(); len(got) != 1 || got[0] != host+":"+port {
				t.Errorf("the proxy saw %v", got)
			}
		})
	}
	// With no proxy, the fix is the join port's.
	direct := &unreachableError{url: f.url, err: errors.New("connection refused")}
	if direct.fix() != "open TCP 7003 to the servers, and check the join URL" || strings.Contains(direct.Error(), "proxy") {
		t.Fatalf("a direct failure = %q / %q", direct.Error(), direct.fix())
	}
	// The preflight row takes the same fix.
	proxy, _ := joinTestProxy(t, "deny")
	useJoinProxy(t, proxy)
	checks := remoteChecksInner2(t, f)
	if len(checks) != 1 || checks[0].Status != StatusFail || !strings.Contains(checks[0].Fix, "let the proxy http://"+proxy) {
		t.Fatalf("preflight through a refusing proxy = %+v", checks)
	}
}

// remoteChecksInner2 runs the join-server checks of a remote node against
// f with the real clients.
func remoteChecksInner2(t *testing.T, f *fakeJoinServer) []Check {
	t.Helper()
	_, _, checks := remoteChecksInner(context.Background(), nil, remoteInput{
		joinURL: f.url, token: f.token(cluster.JoinRoleWorker), role: cluster.JoinRoleWorker, nodeID: "node-a", remote: true,
	})
	return checks
}

// Only a remote join's transport takes a proxy.
func TestJoinTransportProxy(t *testing.T) {
	if joinTransport(&tls.Config{}, false).Proxy != nil {
		t.Fatal("a join on this side takes a proxy")
	}
	if joinTransport(&tls.Config{}, true).Proxy == nil {
		t.Fatal("a remote join takes no proxy")
	}
	req := &http.Request{URL: &url.URL{Scheme: "https", Host: "x:1"}}
	if got := proxyOf(&http.Client{Transport: roundTripFunc(nil)}, req); got != "" {
		t.Fatalf("a transport of another kind names proxy %q", got)
	}
	// The join's error names the proxy its transport took, by name only,
	// and none when the transport's Proxy names none or fails.
	pu, _ := url.Parse("http://user:s3cret@proxy.example:3128")
	for _, tc := range []struct {
		name  string
		proxy func(*http.Request) (*url.URL, error)
		want  string
	}{
		{"a proxy", http.ProxyURL(pu), "http://proxy.example:3128"},
		{"no proxy for this address", func(*http.Request) (*url.URL, error) { return nil, nil }, ""},
		{"a proxy setting that does not parse", func(*http.Request) (*url.URL, error) { return nil, errors.New("bad HTTPS_PROXY") }, ""},
	} {
		if got := proxyOf(&http.Client{Transport: &http.Transport{Proxy: tc.proxy}}, req); got != tc.want {
			t.Errorf("%s: proxyOf = %q, want %q", tc.name, got, tc.want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

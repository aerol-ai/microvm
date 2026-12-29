package cluster

import (
	"bufio"
	"context"
	"crypto/tls"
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
)

// linkTestProxy is an HTTP CONNECT proxy on loopback. It records each
// CONNECT target. With inspect set it opens no tunnel: it answers the TLS
// handshake itself, with a certificate of its own, as a proxy that
// inspects TLS does.
type linkTestProxy struct {
	addr    string
	mu      sync.Mutex
	targets []string
}

func (p *linkTestProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.targets)
}

func startLinkTestProxy(t *testing.T, inspect bool) *linkTestProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var own *tls.Config
	if inspect {
		srv := httptest.NewUnstartedServer(nil)
		srv.StartTLS()
		own = srv.TLS
		srv.Close()
	}
	p := &linkTestProxy{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				p.mu.Lock()
				p.targets = append(p.targets, req.Host)
				p.mu.Unlock()
				if inspect {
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
		}
	})
	return p
}

// useLinkProxy points the link's default dialer at proxy for the test.
func useLinkProxy(t *testing.T, proxy func(*http.Request) (*url.URL, error)) {
	t.Helper()
	old := linkProxy
	linkProxy = proxy
	t.Cleanup(func() { linkProxy = old })
}

// #2128: a gateway whose network lets it out only through an HTTP CONNECT
// proxy links through the proxy's tunnel, with the link's mutual TLS end
// to end inside it, and streams flow both ways as on a direct link. With
// no proxy named for the endpoint (NO_PROXY), it dials direct.
func TestLinkThroughHTTPConnectProxy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proxied bool
	}{
		{name: "a proxy named for the endpoint: through its tunnel", proxied: true},
		{name: "no proxy for the endpoint: direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
			srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
				Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler},
			})
			proxy := startLinkTestProxy(t, false)
			var asked []string
			var mu sync.Mutex
			useLinkProxy(t, func(r *http.Request) (*url.URL, error) {
				mu.Lock()
				asked = append(asked, r.URL.String())
				mu.Unlock()
				if !tc.proxied {
					return nil, nil
				}
				return url.Parse("http://" + proxy.addr)
			})
			cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
				Endpoints: []string{addr},
				Handlers:  map[string]LinkStreamHandler{LinkStreamRelay: echoHandler},
			})
			linkWait(t, "gateway linked", func() bool { return srv.IsLinked("gw-1") && len(cli.Linked()) == 1 })

			conn, err := srv.Open(context.Background(), "gw-1", LinkStreamRelay, "worker-7")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got, err := roundTrip(t, conn, "ping", len("orch-1|worker-7|ping")); err != nil || got != "orch-1|worker-7|ping" {
				t.Fatalf("relay through the link = %q, %v", got, err)
			}
			conn2, err := cli.Open(context.Background(), "orch-1", LinkStreamCall, "")
			if err != nil {
				t.Fatal(err)
			}
			defer conn2.Close()
			if got, err := roundTrip(t, conn2, "pong", len("gw-1||pong")); err != nil || got != "gw-1||pong" {
				t.Fatalf("call through the link = %q, %v", got, err)
			}

			mu.Lock()
			first := asked[0]
			mu.Unlock()
			if first != "https://"+addr {
				t.Errorf("the proxy was asked for %q, want https://%s", first, addr)
			}
			seen := proxy.seen()
			if tc.proxied && (len(seen) == 0 || seen[0] != addr) {
				t.Fatalf("the proxy saw CONNECT %v, want %s", seen, addr)
			}
			if !tc.proxied && len(seen) != 0 {
				t.Fatalf("a direct link went through the proxy: %v", seen)
			}
		})
	}
}

// A proxy that inspects TLS answers the link's handshake with its own
// certificate. The link refuses it by design, and the error says why and
// names the host to exempt, while keeping its kind for the dial loop: an
// aimed dial still counts as a missed aim (errLinkAimMissed).
func TestLinkThroughInspectingProxyNamesTheFix(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	_, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	proxy := startLinkTestProxy(t, true)
	useLinkProxy(t, func(*http.Request) (*url.URL, error) { return url.Parse("http://u:s3cret@" + proxy.addr) })
	c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	host, _, _ := net.SplitHostPort(addr)
	for _, tc := range []struct {
		name   string
		target linkTarget
		is     error
	}{
		{name: "an unaimed dial"},
		{name: "an aimed dial", target: linkTarget{id: "orch-1"}, is: errLinkAimMissed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.dial(context.Background(), addr, tc.target)
			if err == nil {
				t.Fatal("linked through a proxy that inspects TLS")
			}
			for _, want := range []string{"tls handshake", "through the proxy http://" + proxy.addr, "breaks the link's mutual TLS by design", "exempt " + host + " from TLS inspection"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error shows the proxy's password: %q", err)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error %v is not %v", err, tc.is)
			}
		})
	}
	if len(c.Linked()) != 0 {
		t.Fatal("linked through a proxy that inspects TLS")
	}
}

// A handshake that fails on a direct connection says nothing of a proxy.
func TestLinkThroughProxyOnlyWhenProxied(t *testing.T) {
	base := errors.New("tls handshake: remote error")
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	if got := linkThroughProxy(base, raw, "link.example:443"); got != base {
		t.Fatalf("a direct dial's error = %v, want it unchanged", got)
	}
}

// A custom Dial is used as given: the proxy is the default dialer's alone.
func TestLinkCustomDialTakesNoProxy(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	useLinkProxy(t, func(*http.Request) (*url.URL, error) {
		t.Error("a client with its own Dial asked for a proxy")
		return nil, nil
	})
	var dials int
	var mu sync.Mutex
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Dial: func(ctx context.Context, network, a string) (net.Conn, error) {
			mu.Lock()
			dials++
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, a)
		},
	})
	linkWait(t, "gateway linked", func() bool { return srv.IsLinked("gw-1") })
	mu.Lock()
	defer mu.Unlock()
	if dials == 0 {
		t.Fatal("the client's own Dial was not used")
	}
}

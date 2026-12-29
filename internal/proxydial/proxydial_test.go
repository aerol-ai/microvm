package proxydial

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// proxyLog is what a fake proxy saw: one entry per CONNECT.
type proxyLog struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (l *proxyLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r)
}

func (l *proxyLog) all() []*http.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*http.Request(nil), l.reqs...)
}

// fakeProxy is an HTTP CONNECT proxy on 127.0.0.1. answer is the status
// line it gives a CONNECT ("" for 200, "-" to close without one, "hang"
// to say nothing); on 200 it pipes the tunnel to the target named.
func fakeProxy(t *testing.T, ln net.Listener, answer string) *proxyLog {
	t.Helper()
	log := &proxyLog{}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				log.add(req)
				switch answer {
				case "-":
					return
				case "hang":
					_, _ = io.Copy(io.Discard, br)
					return
				case "":
				default:
					_, _ = io.WriteString(c, "HTTP/1.1 "+answer+"\r\nContent-Length: 0\r\n\r\n")
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return log
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// echoTarget answers each connection with "hello" and then echoes it.
func echoTarget(t *testing.T) string {
	t.Helper()
	ln := listen(t)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 5)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				_, _ = c.Write(append([]byte("echo:"), buf...))
			}()
		}
	}()
	return ln.Addr().String()
}

func roundTrip(t *testing.T, c net.Conn) string {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("echo:hello"))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	return string(got)
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A dial goes straight to the target when no proxy is named for it, and
// through a CONNECT tunnel to it when one is: the target's bytes pass
// through unchanged, and the proxy saw only CONNECT host:port.
func TestDialerDirectOrThroughTheProxy(t *testing.T) {
	target := echoTarget(t)
	pln := listen(t)
	log := fakeProxy(t, pln, "")
	proxyURL := "http://user:s3cret@" + pln.Addr().String()
	for _, tc := range []struct {
		name    string
		proxy   func(*http.Request) (*url.URL, error)
		via     string
		connect int
	}{
		{name: "no proxy named: direct", proxy: func(*http.Request) (*url.URL, error) { return nil, nil }},
		{name: "a proxy named: through its tunnel", proxy: http.ProxyURL(mustURL(t, proxyURL)), via: "http://" + pln.Addr().String(), connect: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(log.all())
			d := Dialer{Proxy: tc.proxy}
			c, err := d.DialContext(context.Background(), "tcp", target)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if got := roundTrip(t, c); got != "echo:hello" {
				t.Fatalf("through the dial: %q", got)
			}
			if got := Via(c); got != tc.via {
				t.Errorf("Via = %q, want %q", got, tc.via)
			}
			reqs := log.all()[before:]
			if len(reqs) != tc.connect {
				t.Fatalf("the proxy saw %d requests, want %d", len(reqs), tc.connect)
			}
			if tc.connect == 0 {
				return
			}
			r := reqs[0]
			if r.Method != http.MethodConnect || r.Host != target {
				t.Errorf("the proxy saw %s %s, want CONNECT %s", r.Method, r.Host, target)
			}
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:s3cret"))
			if got := r.Header.Get("Proxy-Authorization"); got != want {
				t.Errorf("Proxy-Authorization = %q, want %q", got, want)
			}
		})
	}
}

// The link's own TLS runs inside the tunnel, end to end: the client checks
// the target's certificate, which the proxy never holds.
func TestTLSRunsEndToEndInsideTheTunnel(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "node") }))
	defer srv.Close()
	pln := listen(t)
	fakeProxy(t, pln, "")
	target := strings.TrimPrefix(srv.URL, "https://")
	d := Dialer{Proxy: http.ProxyURL(mustURL(t, "http://"+pln.Addr().String()))}
	raw, err := d.DialContext(context.Background(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	defer tc.Close()
	if err := tc.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("TLS through the tunnel: %v", err)
	}
	if got := tc.ConnectionState().PeerCertificates[0]; !got.Equal(srv.Certificate()) {
		t.Fatal("the certificate inside the tunnel is not the target's")
	}
}

// Each way the proxy can fail is an error that names the proxy, never its
// password, and leaves no connection open.
func TestConnectFailures(t *testing.T) {
	refused := listen(t)
	refusedAddr := refused.Addr().String()
	_ = refused.Close()
	for _, tc := range []struct {
		name   string
		answer string // fake proxy's answer; "" with noProxy: none listening
		scheme string
		down   bool
		want   string
		is     error
	}{
		{name: "the proxy refuses the tunnel", answer: "403 Forbidden", want: "answers CONNECT target.example:443 with 403 Forbidden"},
		{name: "the proxy wants other credentials", answer: "407 Proxy Authentication Required", want: "with 407 Proxy Authentication Required"},
		{name: "the proxy hangs up", answer: "-", want: "no answer to CONNECT target.example:443"},
		{name: "nothing listens at the proxy", down: true, want: "does not answer"},
		{name: "a socks proxy", scheme: "socks5", want: "only an http or https proxy", is: ErrScheme},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := refusedAddr
			if !tc.down && tc.scheme == "" {
				pln := listen(t)
				fakeProxy(t, pln, tc.answer)
				addr = pln.Addr().String()
			}
			scheme := tc.scheme
			if scheme == "" {
				scheme = "http"
			}
			pu := mustURL(t, scheme+"://user:s3cret@"+addr)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := Connect(ctx, (&net.Dialer{}).DialContext, pu, "target.example:443")
			if err == nil {
				c.Close()
				t.Fatal("Connect succeeded")
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), scheme+"://"+addr) {
				t.Errorf("error %q, want it to name the proxy and say %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error shows the proxy's password: %q", err)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error %v is not %v", err, tc.is)
			}
		})
	}
}

// A proxy that says nothing does not hold the dial past ctx: its deadline,
// or its end.
func TestConnectIsBoundedByCtx(t *testing.T) {
	pln := listen(t)
	fakeProxy(t, pln, "hang")
	pu := mustURL(t, "http://"+pln.Addr().String())
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{name: "deadline", ctx: func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 200*time.Millisecond)
		}},
		{name: "cancelled", ctx: func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(200*time.Millisecond, cancel)
			return ctx, cancel
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := tc.ctx()
			defer cancel()
			start := time.Now()
			c, err := Connect(ctx, (&net.Dialer{}).DialContext, pu, "target.example:443")
			if err == nil {
				c.Close()
				t.Fatal("Connect succeeded against a silent proxy")
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("Connect took %s past its ctx", took)
			}
		})
	}
}

// An https proxy is spoken to over TLS, checked like any server; the
// CONNECT then goes inside that TLS.
func TestHTTPSProxy(t *testing.T) {
	target := echoTarget(t)
	inner := listen(t)
	fakeProxy(t, inner, "")
	// A TLS front for the fake proxy, with httptest's certificate (for
	// 127.0.0.1 among others).
	front := httptest.NewTLSServer(http.NotFoundHandler())
	cert, cfg := front.Certificate(), front.TLS
	front.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", inner.Addr().String())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	pu := mustURL(t, "https://"+ln.Addr().String())
	t.Run("an untrusted proxy certificate", func(t *testing.T) {
		_, err := Connect(context.Background(), (&net.Dialer{}).DialContext, pu, target)
		if err == nil || !strings.Contains(err.Error(), "TLS to proxy https://"+ln.Addr().String()) {
			t.Fatalf("err = %v, want a TLS failure to the proxy", err)
		}
	})
	t.Run("a trusted proxy certificate", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		httpsProxyRoots = pool
		defer func() { httpsProxyRoots = nil }()
		c, err := Connect(context.Background(), (&net.Dialer{}).DialContext, pu, target)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if got := roundTrip(t, c); got != "echo:hello" {
			t.Fatalf("through the https proxy: %q", got)
		}
		if got := Via(c); got != "https://"+ln.Addr().String() {
			t.Errorf("Via = %q", got)
		}
	})
}

// ProxyFor asks for an https request to the address, and a proxy func's
// error stops the dial.
func TestProxyFor(t *testing.T) {
	var asked *url.URL
	d := Dialer{Proxy: func(r *http.Request) (*url.URL, error) { asked = r.URL; return nil, nil }}
	if _, err := d.ProxyFor("link.example:443"); err != nil {
		t.Fatal(err)
	}
	if asked == nil || asked.String() != "https://link.example:443" {
		t.Fatalf("asked for %v, want https://link.example:443", asked)
	}
	bad := Dialer{Proxy: func(*http.Request) (*url.URL, error) { return nil, errors.New("bad HTTPS_PROXY") }}
	if _, err := bad.DialContext(context.Background(), "tcp", "link.example:443"); err == nil || !strings.Contains(err.Error(), "bad HTTPS_PROXY") {
		t.Fatalf("err = %v, want the proxy func's error", err)
	}
	if got := Name(mustURL(t, "http://u:p@proxy.example:3128")); got != "http://proxy.example:3128" {
		t.Errorf("Name = %q", got)
	}
	if Via(nil) != "" {
		t.Error("Via(nil) names a proxy")
	}
	// No Proxy func is the environment's (http.ProxyFromEnvironment), which
	// never sends a loopback address through a proxy, whatever HTTPS_PROXY
	// this test runs under.
	if pu, err := (Dialer{}).ProxyFor("127.0.0.1:443"); pu != nil || err != nil {
		t.Errorf("the default proxy for a loopback address: %v, %v; want none", pu, err)
	}
}

// cancelOnRead is the proxy connection of a caller whose ctx ends while
// the proxy's answer arrives: the answer is read, and ctx has ended.
type cancelOnRead struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelOnRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.cancel()
	return n, err
}

// closeLog records whether Connect closed the connection it dialed.
type closeLog struct {
	net.Conn
	mu     sync.Mutex
	closed bool
}

func (c *closeLog) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

// The connection to the proxy fails Connect, and is closed, when the
// CONNECT cannot be sent, and when ctx ends as the proxy's 200 arrives: a
// tunnel the caller no longer waits for is not handed back.
func TestConnectOverABrokenConnection(t *testing.T) {
	for _, tc := range []struct {
		name string
		// proxy is the proxy's end of the pipe; nil closes it at once.
		proxy func(c net.Conn)
		want  string
		is    error
	}{
		{name: "the CONNECT cannot be sent",
			want: "proxy http://proxy.example:3128: CONNECT target.example:443: ", is: io.ErrClosedPipe},
		{name: "ctx ends as the 200 arrives", proxy: func(c net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
			}
		}, is: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ours, theirs := net.Pipe()
			t.Cleanup(func() { _ = theirs.Close() })
			if tc.proxy == nil {
				_ = theirs.Close()
			} else {
				go tc.proxy(theirs)
			}
			conn := &closeLog{Conn: &cancelOnRead{Conn: ours, cancel: cancel}}
			dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
			c, err := Connect(ctx, dial, mustURL(t, "http://proxy.example:3128"), "target.example:443")
			if err == nil {
				c.Close()
				t.Fatal("Connect handed back a tunnel")
			}
			if !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q, want %v and %q", err, tc.is, tc.want)
			}
			conn.mu.Lock()
			defer conn.mu.Unlock()
			if !conn.closed {
				t.Error("the connection to the proxy was left open")
			}
		})
	}
}

package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// newExplicitRig serves ServeExplicit with spec attached at peer; a spec
// with no ID attaches nothing (an unknown source).
func newExplicitRig(t *testing.T, spec egress.Spec, cfg Config) *rig {
	t.Helper()
	return newExplicitRigOn(t, spec, cfg, nil)
}

// newExplicitRigOn is newExplicitRig serving through wrap's listener.
func newExplicitRigOn(t *testing.T, spec egress.Spec, cfg Config, wrap func(net.Listener) net.Listener) *rig {
	t.Helper()
	gw := egress.New(egress.Options{Backend: egress.NewMemBackend()})
	if err := gw.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if spec.ID != "" {
		spec.IP = peer
		if err := gw.Attach(spec); err != nil {
			t.Fatal(err)
		}
	}
	r := &rig{gw: gw, dialer: &fakeDialer{resolve: map[string]string{}, backend: map[string]string{}}}
	cfg.Dialer = r.dialer
	cfg.OriginalDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.AddrPort{}, errors.New("an explicit proxy has no original destination")
	}
	r.proxy = New(gw, func(d Decision) {
		r.mu.Lock()
		r.decisions = append(r.decisions, d)
		r.mu.Unlock()
	}, cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	served := ln
	if wrap != nil {
		served = wrap(ln)
	}
	go func() { _ = r.proxy.ServeExplicit(served) }()
	r.addr = ln.Addr().String()
	return r
}

// viaProxy is an HTTP client that uses the rig as its proxy, as a program
// in a pod-mode sandbox does from HTTP_PROXY and HTTPS_PROXY.
func viaProxy(r *rig) *http.Client {
	u := &url.URL{Scheme: "http", Host: r.addr}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test backend's own certificate
		},
	}
}

func get(c *http.Client, u string) (int, string, error) {
	resp, err := c.Get(u)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

// connect sends a raw CONNECT and returns the connection and the status
// line's code.
func connect(t *testing.T, addr, target string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	return c, br, resp.StatusCode
}

func TestExplicitHTTPSAllowedThroughConnect(t *testing.T) {
	r := newExplicitRig(t, allowSpec("pypi.org"), Config{})
	r.dialer.resolve["pypi.org"] = "151.101.0.223"
	r.dialer.backend["pypi.org"] = tlsBackend(t)
	code, body, err := get(viaProxy(r), "https://pypi.org/simple/")
	if err != nil || code != 200 || body != "secure-ok" {
		t.Fatalf("allowed https: %d %q %v", code, body, err)
	}
	if d := r.last(); !d.Allowed || d.Host != "pypi.org" || d.Port != 443 || d.Rule != "pypi.org" || d.SandboxID != "sb" {
		t.Fatalf("decision = %+v", d)
	}
}

func TestExplicitHTTPSRefusedHost(t *testing.T) {
	r := newExplicitRig(t, allowSpec("pypi.org"), Config{})
	r.dialer.resolve["evil.example"] = "198.51.100.9"
	r.dialer.backend["evil.example"] = tlsBackend(t)
	_, _, err := get(viaProxy(r), "https://evil.example/")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("refused https err = %v, want a 403 on CONNECT", err)
	}
	if d := r.last(); d.Allowed || d.Reason != ReasonHostNotAllowed || d.Host != "evil.example" {
		t.Fatalf("decision = %+v", d)
	}
	r.dialer.mu.Lock()
	defer r.dialer.mu.Unlock()
	if len(r.dialer.dialed) != 0 {
		t.Fatalf("a refused CONNECT dialed %v", r.dialer.dialed)
	}
}

// The hello must name the host the CONNECT named: a tunnel opened for an
// allowed name cannot carry a hello for another one.
func TestExplicitConnectHelloMustMatch(t *testing.T) {
	r := newExplicitRig(t, allowSpec("pypi.org"), Config{HelloTimeout: time.Second})
	r.dialer.resolve["pypi.org"] = "151.101.0.223"
	r.dialer.backend["pypi.org"] = tlsBackend(t)
	c, _, code := connect(t, r.addr, "pypi.org:443")
	if code != 200 {
		t.Fatalf("CONNECT pypi.org:443 = %d", code)
	}
	err := tls.Client(c, &tls.Config{ServerName: "evil.example", InsecureSkipVerify: true}).Handshake() //nolint:gosec // test
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("mismatched hello err = %v, want access_denied", err)
	}
	if d := r.last(); d.Allowed || d.Reason != ReasonSNINotAllowed {
		t.Fatalf("decision = %+v", d)
	}
	// Bytes that are not a TLS hello are refused the same way.
	c2, _, code := connect(t, r.addr, "pypi.org:443")
	if code != 200 {
		t.Fatalf("CONNECT = %d", code)
	}
	_, _ = c2.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	buf := make([]byte, 8)
	n, _ := c2.Read(buf)
	if n == 0 || buf[0] != 0x15 {
		t.Fatalf("non-TLS in a :443 tunnel must get an alert record, got %x", buf[:n])
	}
}

func TestExplicitPlainHTTP(t *testing.T) {
	r := newExplicitRig(t, allowSpec("files.example", "api.example:8080"), Config{})
	r.dialer.resolve["files.example"] = "198.51.100.10"
	r.dialer.backend["files.example"] = httpBackend(t)
	r.dialer.resolve["api.example"] = "198.51.100.11"
	r.dialer.backend["api.example"] = httpBackend(t)
	c := viaProxy(r)
	code, body, err := get(c, "http://files.example/a")
	if err != nil || code != 200 || !strings.Contains(body, "plain-ok host=files.example") {
		t.Fatalf("allowed http: %d %q %v", code, body, err)
	}
	code, body, err = get(c, "http://api.example:8080/v1")
	if err != nil || code != 200 || !strings.Contains(body, "host=api.example:8080") {
		t.Fatalf("host:port rule over http: %d %q %v", code, body, err)
	}
	if d := r.last(); !d.Allowed || d.Port != 8080 || d.Rule != "api.example:8080" {
		t.Fatalf("decision = %+v", d)
	}
	code, _, err = get(c, "http://files.example:8080/a")
	if err != nil || code != 403 {
		t.Fatalf("a bare host rule must not open 8080: %d %v", code, err)
	}
	code, _, err = get(c, "http://evil.example/")
	if err != nil || code != 403 {
		t.Fatalf("refused http: %d %v", code, err)
	}
	if d := r.last(); d.Allowed || d.Reason != ReasonHostNotAllowed || d.Host != "evil.example" {
		t.Fatalf("decision = %+v", d)
	}
}

// The URL decides, not the Host header: the request is decided and sent on
// the URL's host, and the proxy's own headers never leave the gateway.
func TestExplicitPlainHTTPURLDecides(t *testing.T) {
	r := newExplicitRig(t, allowSpec("files.example"), Config{})
	r.dialer.resolve["files.example"] = "198.51.100.10"
	seen := make(chan http.Header, 1)
	backend := httpBackendFunc(t, func(w http.ResponseWriter, req *http.Request) {
		seen <- req.Header.Clone()
		_, _ = io.WriteString(w, "host="+req.Host)
	})
	r.dialer.backend["files.example"] = backend
	c, br, _ := rawRequest(t, r.addr, "GET http://files.example/x HTTP/1.1\r\nHost: evil.example\r\nProxy-Authorization: Basic eDp5\r\nProxy-Connection: keep-alive\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = c.Close()
	if resp.StatusCode != 200 || string(b) != "host=files.example" {
		t.Fatalf("got %d %q, want the URL's host", resp.StatusCode, b)
	}
	h := <-seen
	if h.Get("Proxy-Authorization") != "" || h.Get("Proxy-Connection") != "" {
		t.Fatalf("proxy headers reached the server: %v", h)
	}
}

func TestExplicitBadRequests(t *testing.T) {
	r := newExplicitRig(t, allowSpec("files.example"), Config{HelloTimeout: time.Second})
	for _, tc := range []struct {
		name, raw string
		want      int
	}{
		{"origin form", "GET /x HTTP/1.1\r\nHost: files.example\r\n\r\n", 400},
		{"https url", "GET https://files.example/ HTTP/1.1\r\nHost: files.example\r\n\r\n", 400},
		{"connect without port", "CONNECT files.example HTTP/1.1\r\nHost: files.example\r\n\r\n", 400},
		{"connect port zero", "CONNECT files.example:0 HTTP/1.1\r\nHost: files.example:0\r\n\r\n", 400},
		{"not http", "\x16\x03\x01\x00\x05hello\r\n\r\n", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, br, _ := rawRequest(t, r.addr, tc.raw)
			defer c.Close()
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode != tc.want {
				t.Fatalf("got %v %v, want %d", resp, err, tc.want)
			}
		})
	}
}

func TestExplicitConnectOtherPorts(t *testing.T) {
	echo := echoBackend(t)
	r := newExplicitRig(t, allowSpec("git.example:22", "pypi.org", "198.51.100.0/24"), Config{})
	r.dialer.resolve["git.example"] = "203.0.113.20"
	r.dialer.backend["git.example"] = echo
	r.dialer.resolve["pypi.org"] = "151.101.0.223"
	r.dialer.backend["pypi.org"] = echo
	r.dialer.backend["198.51.100.4"] = echo

	c, br, code := connect(t, r.addr, "git.example:22")
	if code != 200 {
		t.Fatalf("CONNECT git.example:22 = %d", code)
	}
	if got := roundTrip(t, c, br, "ssh-hello"); got != "ssh-hello" {
		t.Fatalf("echo through the tunnel = %q", got)
	}
	if d := r.last(); !d.Allowed || d.Port != 22 || d.Rule != "git.example:22" {
		t.Fatalf("decision = %+v", d)
	}
	// A bare host rule admits 80 and 443 only.
	if _, _, code := connect(t, r.addr, "pypi.org:22"); code != 403 {
		t.Fatalf("CONNECT pypi.org:22 = %d, want 403", code)
	}
	// An address an allow CIDR covers, on any port.
	c, br, code = connect(t, r.addr, "198.51.100.4:5432")
	if code != 200 {
		t.Fatalf("CONNECT to an allowed CIDR = %d", code)
	}
	if got := roundTrip(t, c, br, "pg"); got != "pg" {
		t.Fatalf("echo = %q", got)
	}
	if _, _, code := connect(t, r.addr, "203.0.113.20:5432"); code != 403 {
		t.Fatalf("CONNECT to an address no CIDR allows = %d, want 403", code)
	}
}

// A name no rule allows is dialed when the policy has allow CIDRs, and the
// guard admits it only at an address one of them covers: what nft does for
// a redirected sandbox's flow to an allowed CIDR.
func TestExplicitConnectByAddress(t *testing.T) {
	echo := echoBackend(t)
	r := newExplicitRig(t, allowSpec("pypi.org", "198.51.100.0/24"), Config{})
	r.dialer.resolve["inside.example"] = "198.51.100.30"
	r.dialer.backend["inside.example"] = echo
	r.dialer.resolve["outside.example"] = "203.0.113.30"
	r.dialer.backend["outside.example"] = echo
	c, br, code := connect(t, r.addr, "inside.example:443")
	if code != 200 {
		t.Fatalf("CONNECT to a name inside an allowed CIDR = %d", code)
	}
	if got := roundTrip(t, c, br, "raw"); got != "raw" {
		t.Fatalf("echo = %q", got)
	}
	if _, _, code := connect(t, r.addr, "outside.example:443"); code != 403 {
		t.Fatalf("CONNECT to a name outside every allowed CIDR = %d, want 403", code)
	}
	if d := r.last(); d.Reason != ReasonBlockedIP {
		t.Fatalf("decision = %+v, want blocked_ip from the guard", d)
	}
}

func TestExplicitConnectPlainHTTPTunnel(t *testing.T) {
	r := newExplicitRig(t, allowSpec("files.example"), Config{})
	r.dialer.resolve["files.example"] = "198.51.100.10"
	r.dialer.backend["files.example"] = httpBackend(t)
	c, br, code := connect(t, r.addr, "files.example:80")
	if code != 200 {
		t.Fatalf("CONNECT files.example:80 = %d", code)
	}
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: files.example\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("allowed Host in the tunnel: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	// Each request is decided on its own Host.
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	resp, err = http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("another Host in the same tunnel: %v %v", resp, err)
	}
}

func TestExplicitRefusesWhatItCannotHold(t *testing.T) {
	spec := allowSpec("pypi.org", "api.example")
	spec.Rules = []egresspolicy.RuleSpec{
		{Host: "pypi.org", Ports: []uint16{443}, Binaries: []string{"/usr/bin/pip"}},
		{Host: "api.example", Ports: []uint16{443}, Methods: []string{"GET"}, Inspect: true},
	}
	r := newExplicitRig(t, spec, Config{})
	if _, _, code := connect(t, r.addr, "pypi.org:443"); code != 403 {
		t.Fatalf("a per-binary rule's host = %d, want 403", code)
	}
	if d := r.last(); d.Reason != ReasonBinaryUnknown {
		t.Fatalf("decision = %+v", d)
	}
	if _, _, code := connect(t, r.addr, "api.example:443"); code != 403 {
		t.Fatalf("a method rule's host = %d, want 403", code)
	}
	if d := r.last(); d.Reason != ReasonRuleDenied {
		t.Fatalf("decision = %+v", d)
	}
}

// A method and path rule on plain HTTP is held request by request, in a
// :80 tunnel as in a plain proxy request.
func TestExplicitHoldsPlainHTTPRules(t *testing.T) {
	spec := allowSpec("files.example")
	spec.Rules = []egresspolicy.RuleSpec{{Host: "files.example", Methods: []string{"GET"}, Paths: []string{"/pub/**"}}}
	r := newExplicitRig(t, spec, Config{})
	r.dialer.resolve["files.example"] = "198.51.100.10"
	r.dialer.backend["files.example"] = httpBackend(t)
	c := viaProxy(r)
	if code, _, err := get(c, "http://files.example/pub/a"); err != nil || code != 200 {
		t.Fatalf("a request the rule allows: %d %v", code, err)
	}
	if code, _, err := get(c, "http://files.example/private"); err != nil || code != 403 {
		t.Fatalf("a request the rule does not allow: %d %v", code, err)
	}
	tc, br, code := connect(t, r.addr, "files.example:80")
	if code != 200 {
		t.Fatalf("CONNECT files.example:80 = %d", code)
	}
	fmt.Fprintf(tc, "GET /private HTTP/1.1\r\nHost: files.example\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("a request the rule does not allow, in a :80 tunnel: %v %v", resp, err)
	}
	if d := r.last(); d.Reason != ReasonRuleDenied {
		t.Fatalf("decision = %+v", d)
	}
}

func TestExplicitUnknownBlockedAndCapped(t *testing.T) {
	unknown := newExplicitRig(t, egress.Spec{}, Config{})
	if _, _, code := connect(t, unknown.addr, "pypi.org:443"); code != 403 {
		t.Fatalf("unknown source = %d, want 403", code)
	}
	if d := unknown.last(); d.Reason != ReasonUnknownSource {
		t.Fatalf("decision = %+v", d)
	}

	r := newExplicitRig(t, allowSpec("git.example:22"), Config{MaxConnsPerSandbox: 1})
	echo := echoBackend(t)
	r.dialer.resolve["git.example"] = "203.0.113.20"
	r.dialer.backend["git.example"] = echo
	c, br, code := connect(t, r.addr, "git.example:22")
	if code != 200 {
		t.Fatalf("first CONNECT = %d", code)
	}
	if got := roundTrip(t, c, br, "x"); got != "x" {
		t.Fatalf("echo = %q", got)
	}
	if _, _, code := connect(t, r.addr, "git.example:22"); code != 429 {
		t.Fatalf("over the cap = %d, want 429", code)
	}
	if err := r.gw.SetBlocked("sb", egress.BlockHold, true); err != nil {
		t.Fatal(err)
	}
	// The block closes the open tunnel and refuses the next one.
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a block must close the open tunnel")
	}
	waitActive(t, r.proxy, 0)
	if _, _, code := connect(t, r.addr, "git.example:22"); code != 403 {
		t.Fatalf("blocked = %d, want 403", code)
	}
	if d := r.last(); d.Reason != ReasonBlocked {
		t.Fatalf("decision = %+v", d)
	}
}

// spyConn records how the proxy ends a connection: how much of the
// client's input it had read, and whether it had half-closed, at Close.
type spyConn struct {
	net.Conn
	closed chan struct{}

	mu                      sync.Mutex
	read, readAtClose       int
	halfClosed, halfAtClose bool
	once                    sync.Once
}

func (c *spyConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.read += n
	c.mu.Unlock()
	return n, err
}

func (c *spyConn) CloseWrite() error {
	c.mu.Lock()
	c.halfClosed = true
	c.mu.Unlock()
	return c.Conn.(*net.TCPConn).CloseWrite()
}

func (c *spyConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.readAtClose, c.halfAtClose = c.read, c.halfClosed
		c.mu.Unlock()
		close(c.closed)
	})
	return c.Conn.Close()
}

// gatedListener hands the proxy a connection only once the test's client
// has sent its request, so the proxy decides with the request waiting.
type gatedListener struct {
	net.Listener
	sent  chan struct{}
	conns chan *spyConn
}

func (l *gatedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	select {
	case <-l.sent:
	case <-time.After(5 * time.Second):
	}
	s := &spyConn{Conn: c, closed: make(chan struct{})}
	l.conns <- s
	return s, nil
}

// A client the proxy refuses before reading its request (its address is
// not, or no longer, an attached sandbox; it is blocked) gets the whole
// 403. The order is forced: the request is sent before the proxy decides.
// Closing then, with the request unread, made Linux reset the connection
// and drop the end of the answer still waiting to go out: right after a
// detach, a loaded client read half a 403 and EOF. The proxy must end the
// answer with a FIN and read the client's input until the client closes,
// or until the hello timeout for a client that never does.
func TestExplicitRefusalBeforeTheRequestIsRead(t *testing.T) {
	const req = "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"
	for _, tc := range []struct {
		name, reason, msg string
		spec              egress.Spec
		block, holdOpen   bool
	}{
		{name: "unknown source", reason: ReasonUnknownSource, msg: "not a sandbox this gateway serves"},
		{name: "blocked", reason: ReasonBlocked, msg: "egress is blocked", spec: allowSpec("pypi.org"), block: true},
		{name: "a client that never closes", reason: ReasonUnknownSource, msg: "not a sandbox this gateway serves", holdOpen: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gl := &gatedListener{sent: make(chan struct{}), conns: make(chan *spyConn, 1)}
			cfg := Config{}
			if tc.holdOpen {
				cfg.HelloTimeout = 50 * time.Millisecond
			}
			r := newExplicitRigOn(t, tc.spec, cfg, func(ln net.Listener) net.Listener { gl.Listener = ln; return gl })
			if tc.block {
				if err := r.gw.SetBlocked("sb", egress.BlockHold, true); err != nil {
					t.Fatal(err)
				}
			}
			c, err := net.Dial("tcp", r.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, req); err != nil {
				t.Fatal(err)
			}
			close(gl.sent)
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatalf("no whole answer: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), tc.msg) {
				t.Fatalf("answer = %d %q %v, want a whole 403", resp.StatusCode, body, err)
			}
			if _, err := br.ReadByte(); err != io.EOF {
				t.Fatalf("after the answer: %v, want EOF (a FIN, not a reset)", err)
			}
			sc := <-gl.conns
			if !tc.holdOpen {
				_ = c.Close()
			}
			select {
			case <-sc.closed:
			case <-time.After(5 * time.Second):
				t.Fatal("the proxy never closed the refused connection")
			}
			sc.mu.Lock()
			read, half := sc.readAtClose, sc.halfAtClose
			sc.mu.Unlock()
			if !half || read != len(req) {
				t.Fatalf("closed after a half-close %v, with %d of the request's %d bytes read: want both", half, read, len(req))
			}
			if d := r.last(); d.Reason != tc.reason {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

// The drain reads and drops at most maxRefusedInput: a refused client that
// keeps sending is cut off there, not read for as long as it sends.
func TestExplicitRefusalDrainStopsAtItsSizeCap(t *testing.T) {
	gl := &gatedListener{sent: make(chan struct{}), conns: make(chan *spyConn, 1)}
	r := newExplicitRigOn(t, egress.Spec{}, Config{}, func(ln net.Listener) net.Listener { gl.Listener = ln; return gl })
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, "CONNECT pypi.org:443 HTTP/1.1\r\nX-Pad: "+strings.Repeat("x", 4*maxRefusedInput))
	}()
	close(gl.sent)
	sc := <-gl.conns
	select {
	case <-sc.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy never closed the refused connection")
	}
	sc.mu.Lock()
	read, half := sc.readAtClose, sc.halfAtClose
	sc.mu.Unlock()
	if !half || read != maxRefusedInput {
		t.Fatalf("closed after a half-close %v, with %d bytes read: want a drain of exactly %d", half, read, maxRefusedInput)
	}
	_ = c.Close()
	<-wrote
}

// With every drain slot taken, a refusal closes at once: no half-close, no
// read. The client still gets the whole 403, which went out in one write.
func TestExplicitRefusalWithEveryDrainSlotTaken(t *testing.T) {
	const req = "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"
	gl := &gatedListener{sent: make(chan struct{}), conns: make(chan *spyConn, 1)}
	r := newExplicitRigOn(t, egress.Spec{}, Config{}, func(ln net.Listener) net.Listener { gl.Listener = ln; return gl })
	for range refuseDrainSlots {
		r.proxy.refuseDrain <- struct{}{}
	}
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	close(gl.sent)
	sc := <-gl.conns
	select {
	case <-sc.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy never closed the refused connection")
	}
	sc.mu.Lock()
	read, half := sc.readAtClose, sc.halfAtClose
	sc.mu.Unlock()
	if half || read != 0 {
		t.Fatalf("with no slot free: half-close %v, %d bytes read; want a plain close", half, read)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("no whole answer: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "not a sandbox this gateway serves") {
		t.Fatalf("answer = %d %q %v, want a whole 403", resp.StatusCode, body, err)
	}
}

// drainCountingListener counts, across its connections, how many the proxy
// is draining at once: from a connection's half-close to its close.
type drainCountingListener struct {
	net.Listener

	mu                                   sync.Mutex
	draining, maxDraining, closed, plain int
}

func (l *drainCountingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &drainCountingConn{Conn: c, l: l}, nil
}

type drainCountingConn struct {
	net.Conn
	l    *drainCountingListener
	half bool // under l.mu
	once sync.Once
}

func (c *drainCountingConn) CloseWrite() error {
	c.l.mu.Lock()
	c.half = true
	c.l.draining++
	c.l.maxDraining = max(c.l.maxDraining, c.l.draining)
	c.l.mu.Unlock()
	return c.Conn.(*net.TCPConn).CloseWrite()
}

func (c *drainCountingConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		if c.half {
			c.l.draining--
		} else {
			c.l.plain++
		}
		c.l.closed++
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

// A flood of refused clients that never close holds at most
// refuseDrainSlots drains (each a goroutine and a descriptor) at a time;
// the rest are closed at once. The drain runs before the connection caps,
// so nothing else bounds it.
func TestExplicitRefusalFloodDrainsAtMostTheSlots(t *testing.T) {
	const n = 2*refuseDrainSlots + 32
	cl := &drainCountingListener{}
	r := newExplicitRigOn(t, egress.Spec{}, Config{}, func(ln net.Listener) net.Listener { cl.Listener = ln; return cl })
	clients := make([]net.Conn, 0, n)
	t.Cleanup(func() {
		for _, c := range clients {
			_ = c.Close()
		}
	})
	for range n {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
		_, _ = io.WriteString(c, "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		cl.mu.Lock()
		closed, most, plain := cl.closed, cl.maxDraining, cl.plain
		cl.mu.Unlock()
		if most > refuseDrainSlots {
			t.Fatalf("%d refused connections drained at once, want at most %d", most, refuseDrainSlots)
		}
		if closed == n {
			if plain == 0 {
				t.Fatalf("no refusal found the drain slots full (%d drained at most at once)", most)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d refused connections closed", closed, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestExplicitLearnMode(t *testing.T) {
	r := newExplicitRig(t, egress.Spec{ID: "sb", Learn: true}, Config{})
	r.dialer.resolve["new.example"] = "198.51.100.8"
	r.dialer.backend["new.example"] = tlsBackend(t)
	if code, body, err := get(viaProxy(r), "https://new.example/"); err != nil || code != 200 || body != "secure-ok" {
		t.Fatalf("learn mode: %d %q %v", code, body, err)
	}
	if d := r.last(); !d.Allowed || d.Mode != egress.ModeLearn {
		t.Fatalf("decision = %+v", d)
	}
}

func TestExplicitDialFailure(t *testing.T) {
	r := newExplicitRig(t, allowSpec("git.example:22", "pypi.org"), Config{})
	r.dialer.resolve["git.example"] = "203.0.113.20" // no backend: the dial fails
	if _, _, code := connect(t, r.addr, "git.example:22"); code != 502 {
		t.Fatalf("a failed dial = %d, want 502", code)
	}
	if d := r.last(); d.Reason != ReasonDialFailed {
		t.Fatalf("decision = %+v", d)
	}
	r.dialer.resolve["pypi.org"] = "151.101.0.223" // no backend either
	c, _, code := connect(t, r.addr, "pypi.org:443")
	if code != 200 {
		t.Fatalf("CONNECT = %d", code)
	}
	err := tls.Client(c, &tls.Config{ServerName: "pypi.org", InsecureSkipVerify: true}).Handshake() //nolint:gosec // test
	if err == nil || !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("a failed :443 dial err = %v, want internal_error: the policy allowed it, the dial failed", err)
	}
}

func TestExplicitTargets(t *testing.T) {
	for _, tc := range []struct {
		host     string
		wantHost string
		wantPort uint16
		ok       bool
	}{
		{"pypi.org:443", "pypi.org", 443, true},
		{"PyPI.org.:22", "pypi.org", 22, true},
		{"[2001:db8::1]:443", "2001:db8::1", 443, true},
		{"pypi.org", "", 0, false},
		{"pypi.org:http", "", 0, false},
		{":443", "", 0, false},
	} {
		h, p, ok := connectTarget(&http.Request{Host: tc.host})
		if h != tc.wantHost || p != tc.wantPort || ok != tc.ok {
			t.Errorf("connectTarget(%q) = %q %d %v", tc.host, h, p, ok)
		}
	}
	for _, tc := range []struct {
		raw      string
		wantHost string
		wantPort uint16
		ok       bool
	}{
		{"http://files.example/x", "files.example", 80, true},
		{"http://Files.Example.:8080/x", "files.example", 8080, true},
		{"https://files.example/x", "", 0, false},
		{"/x", "", 0, false},
		{"http://files.example:0/", "", 0, false},
	} {
		u, _ := url.Parse(tc.raw)
		h, p, ok := absoluteTarget(&http.Request{URL: u})
		if h != tc.wantHost || p != tc.wantPort || ok != tc.ok {
			t.Errorf("absoluteTarget(%q) = %q %d %v", tc.raw, h, p, ok)
		}
	}
	if _, _, ok := absoluteTarget(&http.Request{}); ok {
		t.Error("a request with no URL has no target")
	}
}

// --- helpers ---

func rawRequest(t *testing.T, addr, raw string) (net.Conn, *bufio.Reader, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(c, raw)
	return c, bufio.NewReader(c), err
}

func roundTrip(t *testing.T, c net.Conn, br *bufio.Reader, msg string) string {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func echoBackend(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func httpBackendFunc(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func waitActive(t *testing.T, p *Proxy, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for p.Active() != want {
		if time.Now().After(deadline) {
			t.Fatalf("active = %d, want %d", p.Active(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// scriptedListener returns its errors in turn, then net.ErrClosed.
type scriptedListener struct {
	net.Listener
	errs []error
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "accept timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (l *scriptedListener) Accept() (net.Conn, error) {
	if len(l.errs) == 0 {
		return nil, net.ErrClosed
	}
	err := l.errs[0]
	l.errs = l.errs[1:]
	return nil, err
}

// ServeExplicit keeps serving past a timeout, stops cleanly on a closed
// listener, and returns any other accept error.
func TestServeExplicitAcceptErrors(t *testing.T) {
	p := New(egress.New(egress.Options{Backend: egress.NewMemBackend()}), nil, Config{})
	if err := p.ServeExplicit(&scriptedListener{errs: []error{timeoutErr{}}}); err != nil {
		t.Fatalf("a timeout then a close = %v, want nil", err)
	}
	boom := errors.New("too many open files")
	if err := p.ServeExplicit(&scriptedListener{errs: []error{boom}}); !errors.Is(err, boom) {
		t.Fatalf("an accept failure = %v, want it returned", err)
	}
}

func TestDialReason(t *testing.T) {
	for err, want := range map[error]string{
		&egresspolicy.DialError{Addr: "10.0.0.1", Reason: egresspolicy.DialReasonPrivate}: ReasonBlockedIP,
		fmt.Errorf("x: %w", egresspolicy.ErrUpstreamProxy):                                ReasonUpstreamProxy,
		errors.New("connection refused"):                                                  ReasonDialFailed,
	} {
		if got := dialReason(err); got != want {
			t.Errorf("dialReason(%v) = %s, want %s", err, got, want)
		}
	}
}

// A CONNECT after a plain request on the same connection is refused: a
// tunnel needs a connection of its own.
func TestExplicitConnectAfterAPlainRequest(t *testing.T) {
	r := newExplicitRig(t, allowSpec("files.example"), Config{})
	r.dialer.resolve["files.example"] = "198.51.100.10"
	r.dialer.backend["files.example"] = httpBackend(t)
	c, br, _ := rawRequest(t, r.addr, "GET http://files.example/ HTTP/1.1\r\nHost: files.example\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("first request: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	fmt.Fprintf(c, "CONNECT files.example:443 HTTP/1.1\r\nHost: files.example:443\r\n\r\n")
	resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("CONNECT second = %v %v, want 400", resp, err)
	}
}

// Review regression: the strict guard pod mode's gateway runs with refuses a
// private address a tenant's allow CIDR covers; the container gateway's
// guard would dial it (so the case is not vacuous).
func TestExplicitStrictGuardRefusesTenantPrivateRanges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		guard egresspolicy.DialGuard
		want  int
	}{
		{"container gateway's guard", egresspolicy.DialGuard{}, 200},
		{"pod mode's strict guard", egresspolicy.DialGuard{Strict: true}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newExplicitRig(t, allowSpec("10.96.0.0/12"), Config{Guard: tc.guard})
			r.dialer.backend["10.96.0.1"] = echoBackend(t)
			if _, _, code := connect(t, r.addr, "10.96.0.1:443"); code != tc.want {
				t.Fatalf("CONNECT 10.96.0.1:443 = %d, want %d", code, tc.want)
			}
			if tc.want == 403 {
				if d := r.last(); d.Reason != ReasonBlockedIP {
					t.Fatalf("decision = %+v", d)
				}
			}
		})
	}
}

package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
)

// The join listener behind a TLS-passthrough proxy (#2785): a trusted
// proxy's connection starts with a PROXY protocol v2 header, and the
// source the listener limits and audits is the header's, with the proxy
// beside it. Tests for the listener, a fake service, and a client that
// writes any header, or none, before TLS.

// proxyTestJoin refuses every call, so each is audited and answered fast.
type proxyTestJoin struct{}

func (proxyTestJoin) ClusterInfo(string) (ClusterInfo, error) {
	return ClusterInfo{}, ErrJoinTokenInvalid
}
func (proxyTestJoin) Join(context.Context, JoinRequest, netip.Addr) (JoinResponse, error) {
	return JoinResponse{}, ErrJoinTokenInvalid
}
func (proxyTestJoin) JoinPreflight(context.Context, PreflightRequest, netip.Addr) (PreflightResponse, error) {
	return PreflightResponse{}, ErrJoinTokenInvalid
}
func (proxyTestJoin) JoinByCert(context.Context, *x509.Certificate, JoinByCertRequest, netip.Addr) (JoinResponse, error) {
	return JoinResponse{}, ErrJoinTokenInvalid
}

// proxyAudit keeps the audited events.
type proxyAudit struct {
	mu     sync.Mutex
	events []JoinAuditEvent
}

func (a *proxyAudit) record(ev JoinAuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
}

func (a *proxyAudit) all() []JoinAuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]JoinAuditEvent(nil), a.events...)
}

// startProxyJoin is a join listener on loopback that trusts trusted, and
// requires their header.
func startProxyJoin(t *testing.T, trusted ...string) (*joinServer, *proxyAudit) {
	t.Helper()
	return startProxyJoinMode(t, false, trusted...)
}

// startProxyJoinMode is startProxyJoin, with the header optional or not.
func startProxyJoinMode(t *testing.T, optional bool, trusted ...string) (*joinServer, *proxyAudit) {
	t.Helper()
	var ps []netip.Prefix
	for _, s := range trusted {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	audit := &proxyAudit{}
	w := newPinWorld(t)
	js, err := startJoinServerWith("127.0.0.1:0", w.load(t, w.aerol, "srv-0", JoinRoleServer), proxyTestJoin{}, audit.record,
		slog.New(slog.NewTextHandler(io.Discard, nil)), joinServerOptions{trustedProxies: ps, proxyHeaderOptional: optional})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	return js, audit
}

// joinVia is one GET of cluster-info on a fresh connection to js: before
// TLS the client writes prefix, in chunks of chunk bytes (all at once when
// 0), as a proxy would. It answers the status, or the error when the
// listener refused the connection.
func joinVia(t *testing.T, js *joinServer, prefix []byte, chunk int) (int, error) {
	t.Helper()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		for rest := prefix; len(rest) > 0; {
			n := len(rest)
			if chunk > 0 && chunk < n {
				n = chunk
			}
			if _, err := c.Write(rest[:n]); err != nil {
				c.Close()
				return nil, err
			}
			rest = rest[n:]
			if chunk > 0 {
				time.Sleep(20 * time.Millisecond)
			}
		}
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the test asks who the listener takes the caller for, not who it is
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return tc, nil
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialTLSContext: dial, DisableKeepAlives: true}}
	resp, err := client.Get("https://" + js.Addr() + JoinClusterInfoPath + "?token_id=abcdef")
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// proxyHeader is a PROXY header of version from src to the listener.
func proxyHeader(t *testing.T, version byte, src string) []byte {
	t.Helper()
	ap := netip.MustParseAddrPort(src)
	dst := netip.MustParseAddrPort("10.0.0.1:7003")
	if ap.Addr().Is6() {
		dst = netip.MustParseAddrPort("[2001:db8::1]:7003")
	}
	b, err := proxyproto.HeaderProxyFromAddrs(version, net.TCPAddrFromAddrPort(ap), net.TCPAddrFromAddrPort(dst)).Format()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A trusted proxy's header names the caller: the audit's source is the
// header's, and the proxy's own address is beside it. A header split over
// many small writes is read whole.
func TestJoinProxyTrustedHeader(t *testing.T) {
	js, audit := startProxyJoin(t, "127.0.0.0/8")
	for _, chunk := range []int{0, 1, 7} {
		if code, err := joinVia(t, js, proxyHeader(t, 2, "203.0.113.7:51000"), chunk); err != nil || code != http.StatusForbidden {
			t.Fatalf("chunk %d: %d %v, want the service's 403", chunk, code, err)
		}
	}
	evs := audit.all()
	if len(evs) != 3 {
		t.Fatalf("%d audited, want 3", len(evs))
	}
	for _, ev := range evs {
		if ev.Source != "203.0.113.7" || ev.Proxy != "127.0.0.1" {
			t.Errorf("audited source %q proxy %q, want the header's caller and the proxy", ev.Source, ev.Proxy)
		}
	}
}

// The limiter keys on the header's caller: two callers through one proxy
// each get their own bucket, and IPv6 callers share a /64.
func TestJoinProxyLimitsPerCaller(t *testing.T) {
	js, _ := startProxyJoin(t, "127.0.0.0/8")
	js.limiter.burst = 1
	for _, tc := range []struct {
		src  string
		want int
	}{
		{"203.0.113.7:1", http.StatusForbidden},
		{"203.0.113.7:2", http.StatusTooManyRequests},
		{"203.0.113.8:1", http.StatusForbidden},
		{"[2001:db8:1:2::1]:1", http.StatusForbidden},
		{"[2001:db8:1:2::99]:1", http.StatusTooManyRequests}, // the same /64
		{"[2001:db8:1:3::1]:1", http.StatusForbidden},        // another /64
	} {
		if code, err := joinVia(t, js, proxyHeader(t, 2, tc.src), 0); err != nil || code != tc.want {
			t.Errorf("%s: %d %v, want %d", tc.src, code, err, tc.want)
		}
	}
}

// What is refused before TLS, and never audited: a header from a peer that
// is not a trusted proxy; a trusted proxy's connection without one; a v1
// header; a LOCAL header, which names no caller; a header that does not
// parse.
func TestJoinProxyRefusals(t *testing.T) {
	local, err := (&proxyproto.Header{Version: 2, Command: proxyproto.LOCAL, TransportProtocol: proxyproto.UNSPEC}).Format()
	if err != nil {
		t.Fatal(err)
	}
	junk := append(append([]byte(nil), proxyproto.SIGV2...), 0x21, 0x11, 0xff, 0xff, 1, 2, 3)
	for _, tc := range []struct {
		name    string
		trusted string
		prefix  []byte
	}{
		{"a header from a peer not trusted", "10.9.9.0/28", proxyHeader(t, 2, "203.0.113.7:1")},
		{"a trusted proxy with no header", "127.0.0.0/8", nil},
		{"a v1 header", "127.0.0.0/8", proxyHeader(t, 1, "203.0.113.7:1")},
		{"a LOCAL header", "127.0.0.0/8", local},
		{"a header that does not parse", "127.0.0.0/8", junk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js, audit := startProxyJoin(t, tc.trusted)
			if code, err := joinVia(t, js, tc.prefix, 0); err == nil {
				t.Fatalf("answered %d, want the connection refused", code)
			}
			if n := len(audit.all()); n != 0 {
				t.Fatalf("%d audited", n)
			}
		})
	}
}

// A peer that is not a trusted proxy and sends no header is served as
// before: its own address is the source, and no proxy is named. With no
// trusted proxy at all, the listener reads no header: one is only the
// start of a TLS handshake that fails.
func TestJoinProxyDirectCallers(t *testing.T) {
	js, audit := startProxyJoin(t, "10.9.9.0/28")
	if code, err := joinVia(t, js, nil, 0); err != nil || code != http.StatusForbidden {
		t.Fatalf("a direct caller: %d %v", code, err)
	}
	if evs := audit.all(); len(evs) != 1 || evs[0].Source != "127.0.0.1" || evs[0].Proxy != "" {
		t.Fatalf("audited %+v", evs)
	}

	plain, audit := startProxyJoin(t)
	if code, err := joinVia(t, plain, nil, 0); err != nil || code != http.StatusForbidden {
		t.Fatalf("no trusted proxy, no header: %d %v", code, err)
	}
	if _, err := joinVia(t, plain, proxyHeader(t, 2, "203.0.113.7:1"), 0); err == nil {
		t.Fatal("no trusted proxy: a header was taken")
	}
	if evs := audit.all(); len(evs) != 1 || evs[0].Source != "127.0.0.1" || evs[0].Proxy != "" {
		t.Fatalf("audited %+v", evs)
	}
}

// With the header optional, a trusted proxy may send it (its caller is the
// source) or not (it is its own address, as before); any other peer is
// still refused if it sends one. The rollout: the ranges with optional
// while the proxies send no header, then the header, then required; no
// join is refused on the way.
func TestJoinProxyOptionalAndTheFlip(t *testing.T) {
	// Step 1: optional, and the proxy sends no header yet.
	js, audit := startProxyJoinMode(t, true, "127.0.0.0/8")
	if code, err := joinVia(t, js, nil, 0); err != nil || code != http.StatusForbidden {
		t.Fatalf("optional, no header: %d %v", code, err)
	}
	// Step 2: the proxy turns its header on.
	if code, err := joinVia(t, js, proxyHeader(t, 2, "203.0.113.7:1"), 0); err != nil || code != http.StatusForbidden {
		t.Fatalf("optional, a header: %d %v", code, err)
	}
	evs := audit.all()
	if len(evs) != 2 || evs[0].Source != "127.0.0.1" || evs[0].Proxy != "" || evs[1].Source != "203.0.113.7" || evs[1].Proxy != "127.0.0.1" {
		t.Fatalf("optional: audited %+v", evs)
	}
	// Still refused in optional mode: a v1 header, and a header from a
	// peer that is not trusted.
	if _, err := joinVia(t, js, proxyHeader(t, 1, "203.0.113.7:1"), 0); err == nil {
		t.Error("optional: a v1 header was taken")
	}
	other, _ := startProxyJoinMode(t, true, "10.9.9.0/28")
	if _, err := joinVia(t, other, proxyHeader(t, 2, "203.0.113.7:1"), 0); err == nil {
		t.Error("optional: a header from a peer not trusted was taken")
	}
	// Step 3: the flip to required. The header is still taken; a trusted
	// peer without it is now refused.
	req, audit := startProxyJoinMode(t, false, "127.0.0.0/8")
	if code, err := joinVia(t, req, proxyHeader(t, 2, "203.0.113.7:1"), 0); err != nil || code != http.StatusForbidden {
		t.Fatalf("required, a header: %d %v", code, err)
	}
	if _, err := joinVia(t, req, nil, 0); err == nil {
		t.Fatal("required, no header: served")
	}
	if evs := audit.all(); len(evs) != 1 || evs[0].Source != "203.0.113.7" {
		t.Fatalf("required: audited %+v", evs)
	}
}

// A trusted proxy's header that comes slowly holds only its own
// connection, for joinProxyHeaderTimeout: the listener serves others
// meanwhile, and then closes it.
func TestJoinProxySlowHeader(t *testing.T) {
	old := joinProxyHeaderTimeout
	joinProxyHeaderTimeout = 300 * time.Millisecond
	t.Cleanup(func() { joinProxyHeaderTimeout = old })
	js, _ := startProxyJoin(t, "127.0.0.0/8")
	slow, err := net.Dial("tcp", js.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	if _, err := slow.Write(proxyproto.SIGV2[:6]); err != nil {
		t.Fatal(err)
	}
	if code, err := joinVia(t, js, proxyHeader(t, 2, "203.0.113.7:1"), 0); err != nil || code != http.StatusForbidden {
		t.Fatalf("another caller while one is slow: %d %v", code, err)
	}
	_ = slow.SetReadDeadline(time.Now().Add(5 * time.Second))
	started := time.Now()
	if _, err := slow.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || time.Since(started) > 4*time.Second {
		t.Fatalf("the slow connection: %v after %s; want it closed at the header timeout", err, time.Since(started))
	}
}

// The pieces: which peers are trusted, and which headers are taken.
func TestJoinProxyPolicyParts(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28"), netip.MustParsePrefix("2001:db8::/64")}
	for _, tc := range []struct {
		peer net.Addr
		want bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("10.40.102.5"), Port: 1}, true},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:10.40.102.5"), Port: 1}, true},
		{&net.TCPAddr{IP: net.ParseIP("10.40.102.16"), Port: 1}, false},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 1}, true},
		{&net.UnixAddr{Name: "/x", Net: "unix"}, false},
		{nil, false},
	} {
		if got := joinPeerTrusted(tc.peer, trusted); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.peer, got, tc.want)
		}
	}
	ok := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1}, &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 7003})
	udp := proxyproto.HeaderProxyFromAddrs(2, &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1}, &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 7003})
	v1 := proxyproto.HeaderProxyFromAddrs(1, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1}, &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 7003})
	for _, tc := range []struct {
		name string
		h    *proxyproto.Header
		want string
	}{
		{"v2 TCP", ok, ""},
		{"none", nil, "no PROXY header"},
		{"v1", v1, "v1 header"},
		{"LOCAL", &proxyproto.Header{Version: 2, Command: proxyproto.LOCAL}, "LOCAL"},
		{"UDP", udp, "not TCP"},
	} {
		err := validJoinProxyHeader(tc.h)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	// A request with no PROXY-aware connection names no proxy.
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	if p := joinProxyAddr(r); p.IsValid() {
		t.Errorf("no connection: proxy %v", p)
	}
	if ctx := joinConnContext(context.Background(), &net.TCPConn{}); ctx.Value(joinConnKey{}) != nil {
		t.Error("a plain connection was kept")
	}
}

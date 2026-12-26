package caddymod

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/mholt/caddy-l4/layer4"
	"github.com/mholt/caddy-l4/modules/l4proxyprotocol"
	"github.com/pires/go-proxyproto"
	"github.com/pires/go-proxyproto/tlvparse"
)

const (
	vpceA = "vpce-0123456789abcdef0"
	vpceB = "vpce-0fedcba9876543210"
	vpceC = "vpce-01234567" // the older, 8-digit form
)

// newLimit provisions h in a zone of the test's own unless it names one.
func newLimit(t testing.TB, h L4Limit) *L4Limit {
	t.Helper()
	if h.Zone == "" {
		h.Zone = t.Name()
	}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Cleanup() })
	return &h
}

// stat reads one of the handler's counters.
func stat(name string) int64 {
	if v, ok := limitStats.Get(name).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func tcp(s string) *net.TCPAddr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

// vpceTLV is the TLV the NLB adds for a PrivateLink flow.
func vpceTLV(id string) proxyproto.TLV {
	return proxyproto.TLV{Type: tlvTypeAWS, Value: append([]byte{tlvSubtypeAWSVPCE}, id...)}
}

// header is a PROXY v2 header from src, with tlvs.
func header(t testing.TB, src string, tlvs ...proxyproto.TLV) *proxyproto.Header {
	t.Helper()
	h := proxyproto.HeaderProxyFromAddrs(2, tcp(src), tcp("10.20.0.9:443"))
	if len(tlvs) > 0 {
		if err := h.SetTLVs(tlvs); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// localHeader is a v2 LOCAL header, as the NLB sends on a health check.
// Its addresses differ from any peer, so a key taken from them shows.
func localHeader() *proxyproto.Header {
	h := proxyproto.HeaderProxyFromAddrs(2, tcp("203.0.113.50:31000"), tcp("10.20.0.9:443"))
	h.Command = proxyproto.LOCAL
	return h
}

// withTLV is a copy of h with tlvs set.
func withTLV(t testing.TB, h *proxyproto.Header, tlvs ...proxyproto.TLV) *proxyproto.Header {
	t.Helper()
	c := *h
	if err := c.SetTLVs(tlvs); err != nil {
		t.Fatal(err)
	}
	return &c
}

func headerBytes(t testing.TB, h *proxyproto.Header) []byte {
	t.Helper()
	b, err := h.Format()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestL4LimitModuleRegistered(t *testing.T) {
	if _, err := caddy.GetModule(LimitModuleID); err != nil {
		t.Fatal(err)
	}
	if LimitModuleID != "layer4.handlers.aerolvm_limit" {
		t.Fatalf("module id %q: the link routers name it", LimitModuleID)
	}
}

func TestL4LimitProvision(t *testing.T) {
	for _, tc := range []struct {
		name    string
		h       L4Limit
		err     string
		trusted []string
	}{
		{name: "per_key 0", h: L4Limit{PerKey: 0, Total: 1}, err: "at least 1"},
		{name: "total 0", h: L4Limit{PerKey: 1, Total: 0}, err: "at least 1"},
		{name: "negative", h: L4Limit{PerKey: -1, Total: 5}, err: "at least 1"},
		{name: "per_key above total", h: L4Limit{PerKey: 3, Total: 2}, err: "above total"},
		{name: "not an address", h: L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"nlb"}}, err: "trusted_proxies"},
		{name: "prefix too long", h: L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"10.0.0.0/33"}}, err: "trusted_proxies"},
		{name: "mapped prefix", h: L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"::ffff:10.0.0.0/104"}}, err: "IPv4 form"},
		{name: "mapped address", h: L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"::ffff:10.0.0.1"}}, err: "IPv4 form"},
		{name: "zone", h: L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"fe80::1%eth0"}}, err: "no zone"},
		{name: "equal", h: L4Limit{PerKey: 2, Total: 2}},
		{
			name:    "ranges and single addresses, masked",
			h:       L4Limit{PerKey: 1, Total: 10, TrustedProxies: []string{"10.20.0.5/24", "10.20.1.7", "2001:db8::/32"}},
			trusted: []string{"10.20.0.0/24", "10.20.1.7/32", "2001:db8::/32"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.h
			h.Zone = t.Name()
			err := h.Provision(caddy.Context{})
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("Provision: %v, want an error with %q", err, tc.err)
				}
				if h.zone != nil {
					t.Fatal("a refused config joined a zone")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.Cleanup() })
			var got []string
			for _, p := range h.trusted {
				got = append(got, p.String())
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.trusted) {
				t.Fatalf("trusted = %v, want %v", got, tc.trusted)
			}
		})
	}
}

func TestL4LimitDefaultZone(t *testing.T) {
	h := L4Limit{PerKey: 1, Total: 1}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if h.Zone != defaultLimitZone {
		t.Fatalf("zone %q, want %q", h.Zone, defaultLimitZone)
	}
	if n, ok := limitZones.References(defaultLimitZone); !ok || n != 1 {
		t.Fatalf("default zone references %d, %v; want 1", n, ok)
	}
	if err := h.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, ok := limitZones.References(defaultLimitZone); ok {
		t.Fatal("the zone outlived its last handler")
	}
	if err := (&L4Limit{}).Cleanup(); err != nil {
		t.Fatalf("Cleanup of a handler never provisioned: %v", err)
	}
}

func TestEndpointID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tlvs  []proxyproto.TLV
		id    string
		found bool
	}{
		{name: "none"},
		{name: "17 digits", tlvs: []proxyproto.TLV{vpceTLV(vpceA)}, id: vpceA, found: true},
		{name: "8 digits", tlvs: []proxyproto.TLV{vpceTLV(vpceC)}, id: vpceC, found: true},
		{name: "after another TLV", tlvs: []proxyproto.TLV{{Type: 0x04}, vpceTLV(vpceA)}, id: vpceA, found: true},
		{name: "upper case", tlvs: []proxyproto.TLV{vpceTLV(strings.ToUpper(vpceA))}, found: true},
		{name: "upper-case hex", tlvs: []proxyproto.TLV{vpceTLV("vpce-0123456789ABCDEF0")}, found: true},
		{name: "16 digits", tlvs: []proxyproto.TLV{vpceTLV("vpce-0123456789abcdef")}, found: true},
		{name: "18 digits", tlvs: []proxyproto.TLV{vpceTLV("vpce-0123456789abcdef01")}, found: true},
		{name: "no prefix", tlvs: []proxyproto.TLV{vpceTLV("0123456789abcdef0")}, found: true},
		{name: "empty id", tlvs: []proxyproto.TLV{vpceTLV("")}, found: true},
		{name: "long", tlvs: []proxyproto.TLV{vpceTLV("vpce-" + strings.Repeat("a", 4000))}, found: true},
		{name: "first one decides", tlvs: []proxyproto.TLV{vpceTLV("vpce-x"), vpceTLV(vpceA)}, found: true},
		{name: "two good ones", tlvs: []proxyproto.TLV{vpceTLV(vpceB), vpceTLV(vpceA)}, id: vpceB, found: true},
		{name: "another AWS subtype", tlvs: []proxyproto.TLV{{Type: tlvTypeAWS, Value: append([]byte{0x02}, vpceA...)}}},
		{name: "AWS type, no value", tlvs: []proxyproto.TLV{{Type: tlvTypeAWS}}},
		{name: "another type", tlvs: []proxyproto.TLV{{Type: 0xE0, Value: append([]byte{tlvSubtypeAWSVPCE}, vpceA...)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, found := endpointID(tc.tlvs)
			if id != tc.id || found != tc.found {
				t.Fatalf("endpointID = %q, %v; want %q, %v", id, found, tc.id, tc.found)
			}
		})
	}
}

func TestConnKey(t *testing.T) {
	peer := tcp("10.20.0.5:31000") // an NLB node
	// A LOCAL header's addresses mean nothing; give it one that differs
	// from the peer, so a key taken from it shows.
	local := localHeader()
	v1 := proxyproto.HeaderProxyFromAddrs(1, tcp("203.0.113.7:5000"), tcp("10.20.0.9:443"))
	unix := &proxyproto.Header{
		Version: 2, Command: proxyproto.PROXY, TransportProtocol: proxyproto.UnixStream,
		SourceAddr:      &net.UnixAddr{Net: "unix", Name: "/" + strings.Repeat("s", 100)},
		DestinationAddr: &net.UnixAddr{Net: "unix", Name: "/d"},
	}
	for _, tc := range []struct {
		name    string
		peer    net.Addr
		hdr     *proxyproto.Header
		trusted bool
		key     string
		stats   map[string]int64
	}{
		{name: "no header", peer: peer, key: "ip:10.20.0.5"},
		{name: "no header, trusted peer", peer: peer, trusted: true, key: "", stats: map[string]int64{statNoClient: 1}},
		{name: "endpoint", peer: peer, trusted: true, hdr: header(t, "172.31.4.4:5000", vpceTLV(vpceA)), key: "vpce:" + vpceA, stats: map[string]int64{statKeyedEndpoint: 1}},
		{name: "endpoint from an untrusted peer", peer: peer, hdr: header(t, "172.31.4.4:5000", vpceTLV(vpceA)), key: "ip:10.20.0.5", stats: map[string]int64{statUntrusted: 1}},
		{name: "internet", peer: peer, trusted: true, hdr: header(t, "203.0.113.7:5000"), key: "ip:203.0.113.7"},
		{name: "internet from an untrusted peer", peer: peer, hdr: header(t, "203.0.113.7:5000"), key: "ip:10.20.0.5", stats: map[string]int64{statUntrusted: 1}},
		{name: "a bad endpoint id", peer: peer, trusted: true, hdr: header(t, "203.0.113.7:5000", vpceTLV("vpce-../../x")), key: "ip:203.0.113.7", stats: map[string]int64{statBadTLV: 1}},
		{name: "another TLV", peer: peer, trusted: true, hdr: header(t, "203.0.113.7:5000", proxyproto.TLV{Type: 0x04, Value: []byte("x")}), key: "ip:203.0.113.7"},
		{name: "IPv6 source", peer: peer, trusted: true, hdr: header(t, "[2001:db8::7]:5000"), key: "ip:2001:db8::7"},
		{name: "LOCAL", peer: peer, trusted: true, hdr: local, key: "", stats: map[string]int64{statNoClient: 1}},
		{name: "LOCAL from an untrusted peer", peer: peer, hdr: local, key: "ip:10.20.0.5", stats: map[string]int64{statUntrusted: 1}},
		{name: "unix source", peer: peer, trusted: true, hdr: unix, key: "", stats: map[string]int64{statNoClient: 1}},
		{name: "unix source with an endpoint", peer: peer, trusted: true, hdr: withTLV(t, unix, vpceTLV(vpceA)), key: "vpce:" + vpceA, stats: map[string]int64{statKeyedEndpoint: 1}},
		{name: "mapped peer", peer: tcp("[::ffff:10.20.0.5]:31000"), key: "ip:10.20.0.5"},
		{name: "pipe peer", peer: pipeAddr{}, key: "addr:pipe"},
		{name: "no peer", key: "addr:none"},
		{name: "PROXY v1", peer: peer, trusted: true, hdr: v1, key: "", stats: map[string]int64{statRefusedV1: 1}},
		{name: "PROXY v1 from an untrusted peer", peer: peer, hdr: v1, key: "", stats: map[string]int64{statRefusedV1: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := map[string]int64{}
			for _, s := range []string{statKeyedEndpoint, statUntrusted, statBadTLV, statRefusedV1, statNoClient} {
				before[s] = stat(s)
			}
			if got := connKey(tc.peer, tc.hdr, tc.trusted); got != tc.key {
				t.Fatalf("key %q, want %q", got, tc.key)
			}
			for s, b := range before {
				if d := stat(s) - b; d != tc.stats[s] {
					t.Errorf("%s moved by %d, want %d", s, d, tc.stats[s])
				}
			}
		})
	}
}

// The address forms a peer or a header source can take.
func TestAddrKeyAndTrustedPeer(t *testing.T) {
	h := newLimit(t, L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"10.20.0.0/24"}})
	for _, tc := range []struct {
		name    string
		addr    net.Addr
		key     string
		trusted bool
	}{
		{name: "TCP in range", addr: tcp("10.20.0.5:31000"), key: "ip:10.20.0.5", trusted: true},
		{name: "TCP out of range", addr: tcp("10.20.1.5:31000"), key: "ip:10.20.1.5"},
		{name: "UDP in range", addr: &net.UDPAddr{IP: net.ParseIP("10.20.0.6"), Port: 53}, key: "ip:10.20.0.6", trusted: true},
		{name: "IPv6 with a zone", addr: &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 443, Zone: "eth0"}, key: "ip:fe80::1"},
		{name: "TCP with no IP", addr: &net.TCPAddr{Port: 443}, key: "addr::443"},
		{name: "pipe", addr: pipeAddr{}, key: "addr:pipe"},
		{name: "nil", key: "addr:none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := addrKey(tc.addr); got != tc.key {
				t.Errorf("addrKey %q, want %q", got, tc.key)
			}
			if got := h.trustedPeer(tc.addr); got != tc.trusted {
				t.Errorf("trustedPeer %v, want %v", got, tc.trusted)
			}
		})
	}
}

func TestConnKeyMalformedTLVs(t *testing.T) {
	// A v2 header whose TLV section claims more bytes than it holds.
	raw := headerBytes(t, header(t, "203.0.113.7:5000"))
	tlv := []byte{tlvTypeAWS, 0x00, 0x30, tlvSubtypeAWSVPCE, 'v'}
	raw = append(raw, tlv...)
	raw[14], raw[15] = 0, byte(12+len(tlv)) // the length field covers the TLV
	hdr, err := proxyproto.Read(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatalf("the header does not read: %v", err)
	}
	if _, err := hdr.TLVs(); err == nil {
		t.Fatal("the TLV section reads; the test needs a malformed one")
	}
	before := stat(statBadTLV)
	if got := connKey(tcp("10.20.0.5:31000"), hdr, true); got != "ip:203.0.113.7" {
		t.Fatalf("key %q, want the header's source", got)
	}
	if stat(statBadTLV) != before+1 {
		t.Fatal("a malformed TLV section was not counted")
	}
}

// pipeAddr is net.Pipe's address.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// peerConn gives a pipe a TCP peer address, as a real connection from
// that peer would have.
type peerConn struct {
	net.Conn
	peer net.Addr
}

func (c peerConn) RemoteAddr() net.Addr { return c.peer }

// connFrom is a layer4 connection from peer whose client end writes
// payload and then waits for the test to end.
func connFrom(t testing.TB, peer net.Addr, payload []byte) *layer4.Connection {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close(); _ = client.Close() })
	if len(payload) > 0 {
		go func() { _, _ = client.Write(payload) }()
	}
	if peer == nil {
		return layer4.WrapConnection(server, nil, nil)
	}
	return layer4.WrapConnection(peerConn{Conn: server, peer: peer}, nil, nil)
}

// The key as the handler finds it behind caddy-l4's real proxy_protocol
// handler, which wraps the connection and keeps the header in a var.
func TestL4LimitKeyBehindProxyProtocol(t *testing.T) {
	lim := newLimit(t, L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"10.20.0.0/24"}})
	pp := &l4proxyprotocol.Handler{FallbackPolicy: l4proxyprotocol.PolicyREQUIRE, Timeout: caddy.Duration(5 * time.Second)}
	if err := pp.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		peer string
		hdr  *proxyproto.Header
		key  string
	}{
		{name: "PrivateLink through the NLB", peer: "10.20.0.5:31000", hdr: header(t, "172.31.4.4:5000", vpceTLV(vpceA)), key: "vpce:" + vpceA},
		{name: "internet through the NLB", peer: "10.20.0.5:31000", hdr: header(t, "203.0.113.7:5000"), key: "ip:203.0.113.7"},
		{name: "a TLV from elsewhere", peer: "198.51.100.9:31000", hdr: header(t, "172.31.4.4:5000", vpceTLV(vpceA)), key: "ip:198.51.100.9"},
		{name: "PROXY v1 through the NLB's range", peer: "10.20.0.5:31000", hdr: proxyproto.HeaderProxyFromAddrs(1, tcp("203.0.113.7:5000"), tcp("10.20.0.9:443")), key: ""},
		{name: "LOCAL through the NLB's range", peer: "10.20.0.5:31000", hdr: localHeader(), key: ""},
		{name: "LOCAL from elsewhere", peer: "198.51.100.9:31000", hdr: localHeader(), key: "ip:198.51.100.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cx := connFrom(t, tcp(tc.peer), append(headerBytes(t, tc.hdr), "hello"...))
			var got string
			err := pp.Handle(cx, layer4.HandlerFunc(func(cx *layer4.Connection) error {
				got = lim.key(cx)
				return nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.key {
				t.Fatalf("key %q, want %q", got, tc.key)
			}
		})
	}
}

// With no proxy_protocol handler before it, a connection from a trusted
// proxy names no client and is closed; any other counts against its peer.
func TestL4LimitKeyWithoutProxyProtocol(t *testing.T) {
	lim := newLimit(t, L4Limit{PerKey: 1, Total: 1, TrustedProxies: []string{"10.20.0.0/24"}})
	for peer, want := range map[string]string{"10.20.0.5:31000": "", "198.51.100.9:31000": "ip:198.51.100.9"} {
		if got := lim.key(connFrom(t, tcp(peer), nil)); got != want {
			t.Errorf("from %s: key %q, want %q", peer, got, want)
		}
	}
}

// held runs connections through h. Each one that gets through stays open
// until the test lets it go; one that is closed comes back at once.
type held struct {
	t       testing.TB
	h       *L4Limit
	mu      sync.Mutex
	release map[*layer4.Connection]chan struct{}
	done    map[*layer4.Connection]chan error
}

func newHeld(t testing.TB, h *L4Limit) *held {
	return &held{t: t, h: h, release: map[*layer4.Connection]chan struct{}{}, done: map[*layer4.Connection]chan error{}}
}

// open sends a connection from peer through the handler and reports
// whether it got through.
func (c *held) open(peer string) (*layer4.Connection, bool) {
	c.t.Helper()
	cx := connFrom(c.t, tcp(peer), nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.h.Handle(cx, layer4.HandlerFunc(func(*layer4.Connection) error {
			close(entered)
			<-release
			return nil
		}))
	}()
	select {
	case <-entered:
		c.mu.Lock()
		c.release[cx], c.done[cx] = release, done
		c.mu.Unlock()
		return cx, true
	case err := <-done:
		if err != nil {
			c.t.Fatalf("a closed connection returned %v; want nil, so caddy-l4 logs no error", err)
		}
		return nil, false
	case <-time.After(5 * time.Second):
		c.t.Fatal("the handler neither passed the connection on nor closed it")
		return nil, false
	}
}

// close ends a connection that got through and waits for its slot to go.
func (c *held) close(cx *layer4.Connection) {
	c.t.Helper()
	c.mu.Lock()
	release, done := c.release[cx], c.done[cx]
	c.mu.Unlock()
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		c.t.Fatal("the handler did not return after its connection ended")
	}
}

func TestL4LimitHandle(t *testing.T) {
	h := newLimit(t, L4Limit{PerKey: 2, Total: 3})
	c := newHeld(t, h)
	accepted, perKey, total, open := stat(statAccepted), stat(statClosedPerKey), stat(statClosedTotal), stat(statOpen)

	a1, ok1 := c.open("198.51.100.1:1000")
	a2, ok2 := c.open("198.51.100.1:1001")
	if !ok1 || !ok2 {
		t.Fatal("the first two connections from one source were closed")
	}
	if _, ok := c.open("198.51.100.1:1002"); ok {
		t.Fatal("a third connection from the source got through; per_key is 2")
	}
	b1, ok := c.open("198.51.100.2:1000")
	if !ok {
		t.Fatal("another source was closed with room left in the zone")
	}
	if _, ok := c.open("198.51.100.3:1000"); ok {
		t.Fatal("a fourth connection got through; total is 3")
	}
	if got := stat(statOpen) - open; got != 3 {
		t.Fatalf("open moved by %d, want 3", got)
	}

	c.close(a1)
	b2, ok := c.open("198.51.100.2:1001")
	if !ok {
		t.Fatal("a slot given back was not taken")
	}
	for _, cx := range []*layer4.Connection{a2, b1, b2} {
		c.close(cx)
	}

	if d := stat(statAccepted) - accepted; d != 4 {
		t.Errorf("accepted moved by %d, want 4", d)
	}
	if d := stat(statClosedPerKey) - perKey; d != 1 {
		t.Errorf("closed_per_key moved by %d, want 1", d)
	}
	if d := stat(statClosedTotal) - total; d != 1 {
		t.Errorf("closed_total moved by %d, want 1", d)
	}
	if d := stat(statOpen) - open; d != 0 {
		t.Errorf("open moved by %d after every connection ended, want 0", d)
	}
	h.zone.mu.Lock()
	defer h.zone.mu.Unlock()
	if h.zone.total != 0 || len(h.zone.open) != 0 {
		t.Fatalf("zone total %d, keys %v after every connection ended; want none", h.zone.total, h.zone.open)
	}
}

// A slot is given back however the rest of the chain ends.
func TestL4LimitReleasesOnError(t *testing.T) {
	h := newLimit(t, L4Limit{PerKey: 1, Total: 1})
	boom := errors.New("upstream refused")
	cx := connFrom(t, tcp("198.51.100.1:1000"), nil)
	if err := h.Handle(cx, layer4.HandlerFunc(func(*layer4.Connection) error { return boom })); !errors.Is(err, boom) {
		t.Fatalf("Handle = %v, want the next handler's error", err)
	}
	if _, ok := newHeld(t, h).open("198.51.100.1:1001"); !ok {
		t.Fatal("the slot was not given back after the next handler failed")
	}
}

// Caddy reloads its whole config for every route change, while links stay
// open on the old handler. The counts must carry over.
func TestL4LimitCountsSurviveAReload(t *testing.T) {
	cfg := L4Limit{Zone: t.Name(), PerKey: 1, Total: 5}
	old := cfg
	if err := old.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	c := newHeld(t, &old)
	link, ok := c.open("198.51.100.1:1000")
	if !ok {
		t.Fatal("the first connection was closed")
	}

	// The new config is provisioned first, then the old one cleaned up.
	cur := cfg
	if err := cur.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cur.Cleanup() })
	if err := old.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if cur.zone != old.zone {
		t.Fatal("the new config got a zone of its own; the open link is not counted")
	}
	after := newHeld(t, &cur)
	if _, ok := after.open("198.51.100.1:1001"); ok {
		t.Fatal("after the reload the source got a second connection; per_key is 1")
	}
	c.close(link) // the old handler gives the slot back to the shared zone
	if _, ok := after.open("198.51.100.1:1002"); !ok {
		t.Fatal("the slot the old handler gave back did not reach the new one")
	}
}

// Many connections at once never get past the limits, and every slot comes
// back. Run with -race.
func TestL4LimitConcurrent(t *testing.T) {
	const perKey, total, keys, workers, each = 3, 10, 5, 40, 25
	h := newLimit(t, L4Limit{PerKey: perKey, Total: total})
	accepted, closedKey, closedTotal := stat(statAccepted), stat(statClosedPerKey), stat(statClosedTotal)
	var live atomic.Int64
	var perLive [keys]atomic.Int64
	var maxLive, maxKey atomic.Int64
	bump := func(m *atomic.Int64, v int64) {
		for {
			cur := m.Load()
			if v <= cur || m.CompareAndSwap(cur, v) {
				return
			}
		}
	}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				k := (w + i) % keys
				cx := connFrom(t, tcp(fmt.Sprintf("198.51.100.%d:%d", k+1, 1000+i)), nil)
				err := h.Handle(cx, layer4.HandlerFunc(func(*layer4.Connection) error {
					bump(&maxLive, live.Add(1))
					bump(&maxKey, perLive[k].Add(1))
					time.Sleep(100 * time.Microsecond)
					perLive[k].Add(-1)
					live.Add(-1)
					return nil
				}))
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if maxLive.Load() > total || maxKey.Load() > perKey {
		t.Fatalf("at most %d open and %d for one key, want at most %d and %d", maxLive.Load(), maxKey.Load(), total, perKey)
	}
	got := (stat(statAccepted) - accepted) + (stat(statClosedPerKey) - closedKey) + (stat(statClosedTotal) - closedTotal)
	if got != workers*each {
		t.Fatalf("accepted + closed = %d, want %d: every connection is counted once", got, workers*each)
	}
	h.zone.mu.Lock()
	defer h.zone.mu.Unlock()
	if h.zone.total != 0 || len(h.zone.open) != 0 {
		t.Fatalf("zone total %d, keys %v at the end; want none", h.zone.total, h.zone.open)
	}
}

// End to end through a real Caddy, in the shape the link routers run:
// proxy_protocol (REQUIRE), this handler, then the stock proxy. Links are
// held open by an echo upstream.
func TestL4LimitThroughCaddy(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	echo := echoServer(t)
	adminAddr, trustedAddr, untrustedAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	server := func(listen, zone, trusted string) map[string]any {
		return map[string]any{
			"listen": []string{listen},
			"routes": []any{map[string]any{"handle": []any{
				map[string]any{"handler": "proxy_protocol", "fallback_policy": "REQUIRE", "timeout": "5s"},
				map[string]any{"handler": LimitName, "zone": zone, "per_key": 2, "total": 3, "trusted_proxies": []string{trusted}},
				map[string]any{"handler": "proxy", "upstreams": []any{map[string]any{"dial": []string{echo}}}},
			}}},
		}
	}
	load := func() {
		t.Helper()
		cfg := map[string]any{
			"admin":   map[string]any{"listen": adminAddr, "config": map[string]any{"persist": false}},
			"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR", "writer": map[string]any{"output": "discard"}}}},
			"apps": map[string]any{"layer4": map[string]any{"servers": map[string]any{
				"link":      server(trustedAddr, "e2e-trusted", "127.0.0.0/8"),
				"elsewhere": server(untrustedAddr, "e2e-untrusted", "10.20.0.0/24"),
			}}},
		}
		raw, _ := json.Marshal(cfg)
		if err := caddy.Load(raw, true); err != nil { // forced: a reload even when unchanged
			t.Fatal(err)
		}
	}
	load()
	t.Cleanup(func() { _ = caddy.Stop() })

	dialRaw := func(addr string, hdr []byte) (net.Conn, bool) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		msg := append(hdr, "ping\n"...)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(msg); err != nil {
			_ = c.Close()
			return nil, false
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "ping\n" {
			_ = c.Close()
			return nil, false
		}
		_ = c.SetDeadline(time.Time{})
		t.Cleanup(func() { _ = c.Close() })
		return c, true
	}
	dial := func(addr, src, vpce string) (net.Conn, bool) {
		t.Helper()
		var tlvs []proxyproto.TLV
		if vpce != "" {
			tlvs = append(tlvs, vpceTLV(vpce))
		}
		return dialRaw(addr, headerBytes(t, header(t, src, tlvs...)))
	}
	must := func(c net.Conn, ok bool) net.Conn {
		t.Helper()
		if !ok {
			t.Fatal("a connection within the limits was closed")
		}
		return c
	}
	refused := func(what string) func(net.Conn, bool) {
		return func(_ net.Conn, ok bool) {
			t.Helper()
			if ok {
				t.Fatalf("%s got through", what)
			}
		}
	}
	waitOpen := func(zone string, want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			var got int
			limitZones.Range(func(k, v any) bool {
				if k == zone {
					z := v.(*limitZone)
					z.mu.Lock()
					got = z.total
					z.mu.Unlock()
				}
				return true
			})
			if got == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("zone %s holds %d, want %d", zone, got, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// From the trusted proxy, a LOCAL header names no client: closed, and
	// with the zone empty, so only that rule can close it.
	noClient := stat(statNoClient)
	refused("a LOCAL header from the trusted proxy")(dialRaw(trustedAddr, headerBytes(t, localHeader())))
	if d := stat(statNoClient) - noClient; d != 1 {
		t.Fatalf("refused_no_client moved by %d, want 1", d)
	}

	// Through the trusted path, a PrivateLink flow counts against its
	// endpoint and an internet one against its source.
	a1 := must(dial(trustedAddr, "172.31.4.4:5000", vpceA))
	must(dial(trustedAddr, "172.31.4.5:5000", vpceA))
	refused("a third link from one endpoint")(dial(trustedAddr, "172.31.4.6:5000", vpceA))
	must(dial(trustedAddr, "203.0.113.7:5000", ""))
	refused("a fourth link in the zone")(dial(trustedAddr, "203.0.113.8:5000", vpceB))
	untrusted := stat(statUntrusted)

	// A reload, as a route change makes: the three open links still count.
	load()
	refused("a link after the reload, with the zone full")(dial(trustedAddr, "203.0.113.9:5000", ""))
	// And a link opened before the reload still carries bytes.
	_ = a1.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := a1.Write([]byte("again\n")); err != nil {
		t.Fatalf("a link open across the reload: %v", err)
	}
	if line, err := bufio.NewReader(a1).ReadString('\n'); err != nil || line != "again\n" {
		t.Fatalf("a link open across the reload read %q, %v; want it still carried", line, err)
	}
	_ = a1.Close()
	waitOpen("e2e-trusted", 2)
	must(dial(trustedAddr, "203.0.113.9:5000", vpceB))

	// A PROXY v1 header is closed, with the zone empty: the NLB sends v2.
	v1 := stat(statRefusedV1)
	refused("a PROXY v1 header")(dialRaw(untrustedAddr, []byte("PROXY TCP4 203.0.113.7 10.20.0.9 5000 443\r\n")))
	if d := stat(statRefusedV1) - v1; d != 1 {
		t.Fatalf("refused_v1 moved by %d, want 1", d)
	}

	// From a peer outside trusted_proxies, the endpoint TLV is ignored:
	// every link counts against the TCP peer, 127.0.0.1.
	must(dial(untrustedAddr, "172.31.4.4:5000", vpceA))
	must(dial(untrustedAddr, "172.31.9.9:5000", vpceB))
	refused("a third link from one TCP peer, whatever its TLV says")(dial(untrustedAddr, "172.31.7.7:5000", vpceC))
	if stat(statUntrusted)-untrusted < 3 {
		t.Fatalf("untrusted_header moved by %d, want at least 3", stat(statUntrusted)-untrusted)
	}

	// The counters are on Caddy's admin API, by reason and never by key.
	resp, err := http.Get("http://" + adminAddr + "/debug/vars")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var vars map[string]json.RawMessage
	if err := json.Unmarshal(body, &vars); err != nil {
		t.Fatal(err)
	}
	var counters map[string]int64
	if err := json.Unmarshal(vars["aerolvm_l4_limit"], &counters); err != nil {
		t.Fatalf("aerolvm_l4_limit on /debug/vars: %v (%s)", err, vars["aerolvm_l4_limit"])
	}
	known := map[string]bool{statAccepted: true, statOpen: true, statClosedPerKey: true, statClosedTotal: true, statKeyedEndpoint: true, statUntrusted: true, statBadTLV: true, statRefusedV1: true, statNoClient: true}
	for name := range counters {
		if !known[name] {
			t.Errorf("counter %q is not one of the fixed reasons; a key must never be a counter name", name)
		}
	}
	if counters[statClosedPerKey] == 0 || counters[statClosedTotal] == 0 || counters[statKeyedEndpoint] == 0 {
		t.Fatalf("counters %v: want closed_per_key, closed_total and keyed_endpoint counted", counters)
	}
}

// echoServer echoes each connection's bytes back until it closes.
func echoServer(t *testing.T) string {
	t.Helper()
	ln := listenLoopback(t)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func FuzzEndpointID(f *testing.F) {
	for _, tlvs := range [][]proxyproto.TLV{
		nil,
		{vpceTLV(vpceA)},
		{vpceTLV(vpceC)},
		{{Type: 0x04, Value: []byte("x")}, vpceTLV(vpceB)},
		{vpceTLV("vpce-ZZZ")},
		{{Type: tlvTypeAWS}},
		{{Type: tlvTypeAWS, Value: []byte{0x02, 'v'}}},
	} {
		raw, err := proxyproto.JoinTLVs(tlvs)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte{tlvTypeAWS, 0x00, 0x30, tlvSubtypeAWSVPCE}) // claims more than it holds
	f.Fuzz(func(t *testing.T, raw []byte) {
		tlvs, err := proxyproto.SplitTLVs(raw)
		if err != nil {
			return
		}
		id, found := endpointID(tlvs)
		anyVPCE := false
		for _, tlv := range tlvs {
			anyVPCE = anyVPCE || tlvparse.IsAWSVPCEndpointID(tlv)
		}
		if found != anyVPCE {
			t.Fatalf("found = %v, but a VPC endpoint TLV is present: %v", found, anyVPCE)
		}
		if id == "" {
			return
		}
		if !isEndpointID(id) || len(id) > len("vpce-")+17 {
			t.Fatalf("id %q is not an endpoint id", id)
		}
		if lib := tlvparse.FindAWSVPCEndpointID(tlvs); lib != id {
			t.Fatalf("id %q, go-proxyproto's tlvparse finds %q", id, lib)
		}
	})
}

func FuzzConnKey(f *testing.F) {
	for _, h := range []*proxyproto.Header{
		header(f, "203.0.113.7:5000"),
		header(f, "172.31.4.4:5000", vpceTLV(vpceA)),
		header(f, "[2001:db8::7]:5000", vpceTLV("vpce-x")),
	} {
		f.Add(headerBytes(f, h), true)
		f.Add(headerBytes(f, h), false)
	}
	f.Add([]byte("PROXY TCP4 203.0.113.7 10.20.0.9 5000 443\r\n"), true)
	f.Add([]byte("PROXY UNKNOWN\r\n"), true)
	f.Add(headerBytes(f, localHeader()), true)
	f.Add(headerBytes(f, localHeader()), false)
	f.Add([]byte("GET / HTTP/1.1\r\n"), true)
	peer := tcp("10.20.0.5:31000")
	f.Fuzz(func(t *testing.T, data []byte, trusted bool) {
		hdr, err := proxyproto.Read(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			hdr = nil
		}
		key := connKey(peer, hdr, trusted)
		v1 := hdr != nil && hdr.Version == 1
		local := hdr != nil && hdr.Version == 2 && !hdr.Command.IsProxy()
		if key == "" {
			_, clientIP := tcpAddrPort(nil)
			if hdr != nil {
				_, clientIP = tcpAddrPort(hdr.SourceAddr)
			}
			if !v1 && !(trusted && (hdr == nil || local || !clientIP)) {
				t.Fatalf("refused a connection that names a client (trusted %v, header %+v)", trusted, hdr)
			}
			return
		}
		if v1 {
			t.Fatalf("a PROXY v1 header keyed %q; want it refused", key)
		}
		if trusted && (hdr == nil || local) {
			t.Fatalf("a trusted connection with no client keyed %q; want it refused", key)
		}
		if len(key) > 64 {
			t.Fatalf("key %d bytes long: %q", len(key), key)
		}
		if !trusted && key != "ip:10.20.0.5" {
			t.Fatalf("an untrusted connection keyed %q, not its TCP peer", key)
		}
		switch {
		case strings.HasPrefix(key, "vpce:"):
			if !isEndpointID(strings.TrimPrefix(key, "vpce:")) {
				t.Fatalf("key %q", key)
			}
		case strings.HasPrefix(key, "ip:"):
			if _, err := netip.ParseAddr(strings.TrimPrefix(key, "ip:")); err != nil {
				t.Fatalf("key %q: %v", key, err)
			}
		default:
			t.Fatalf("key %q is neither an endpoint nor an IP", key)
		}
	})
}

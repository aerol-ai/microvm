package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// deadConn fails every write. The established-tunnel replies are what a
// client that has already gone hits.
type deadConn struct{}

func (deadConn) Read([]byte) (int, error)         { return 0, errors.New("closed") }
func (deadConn) Write([]byte) (int, error)        { return 0, errors.New("closed") }
func (deadConn) Close() error                     { return nil }
func (deadConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (deadConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9} }
func (deadConn) SetDeadline(time.Time) error      { return nil }
func (deadConn) SetReadDeadline(time.Time) error  { return nil }
func (deadConn) SetWriteDeadline(time.Time) error { return nil }

// pipeDial returns a connection without consulting the dialer's Control, so
// the guard records no address.
type pipeDial struct{}

func (pipeDial) DialContext(context.Context, *net.Dialer, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

type namedSrc struct{ name string }

func (n namedSrc) Source(netip.Addr) (egress.Source, bool) {
	return egress.Source{Spec: egress.Spec{ID: "sb"}, Policy: &egresspolicy.Policy{}}, true
}
func (n namedSrc) Track(string, string, uint16, net.Conn) *egress.TrackedConn {
	return &egress.TrackedConn{}
}
func (n namedSrc) BinName(string, netip.AddrPort) (string, bool) { return n.name, n.name != "" }

type noLeaf struct{}

func (noLeaf) Leaf(string) (*tls.Certificate, error) { return nil, errors.New("no") }

func TestDirectPieces(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := OriginalDst(a); err == nil {
		t.Fatal("a pipe has no host:port")
	}
	if peerAddr(a).IsValid() {
		t.Fatal("a pipe has no TCP peer")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got, err := (directDialer{}).DialContext(context.Background(), &net.Dialer{Timeout: time.Second}, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OriginalDst(got); err != nil {
		t.Fatalf("tcp original dst = %v", err)
	}
	got.Close()

	p := New(fixedSrc{ok: true, src: egress.Source{Spec: egress.Spec{ID: "sb"}}}, nil, Config{
		OriginalDst: func(net.Conn) (netip.AddrPort, error) { return netip.AddrPort{}, errors.New("no dst") },
	})
	if p.InspectorForTest() != nil {
		t.Fatal("inspector was set")
	}
	p.SetInspector(noLeaf{})
	if p.InspectorForTest() == nil {
		t.Fatal("inspector was not installed")
	}
	p.handle(a)

	c, d := net.Pipe()
	defer d.Close()
	p.overCapClose(c, egress.Source{Spec: egress.Spec{ID: "sb"}}, 80)
}

func TestTunnelWritesThatFail(t *testing.T) {
	src := egress.Source{Spec: egress.Spec{ID: "sb"}, Policy: &egresspolicy.Policy{}}
	p := New(namedSrc{}, nil, Config{Dialer: pipeDial{}, DialTimeout: time.Second})
	p.connectTLS(deadConn{}, nil, src, "example.com", "", false)
	p.connectRaw(deadConn{}, nil, src, "example.com", 8080, "", false)

	traced := New(namedSrc{name: "evil.example"}, nil, Config{DialTimeout: time.Second})
	down, up := net.Pipe()
	defer up.Close()
	traced.serveTraced(down, src, netip.MustParseAddrPort("1.2.3.4:443"))
}

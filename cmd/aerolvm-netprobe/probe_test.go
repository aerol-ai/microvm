package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
	"github.com/aerol-ai/microvm/pkg/nsm"
)

// fakeConn is a connected socket whose read answers what the test says.
type fakeConn struct {
	net.Conn
	mu       sync.Mutex
	wrote    []byte
	reply    []byte
	readErr  error
	writeErr error
	closed   bool
}

func (c *fakeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.wrote = append(c.wrote, b...)
	return len(b), nil
}

func (c *fakeConn) Read(b []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return copy(b, c.reply), nil
}

func (c *fakeConn) SetDeadline(time.Time) error { return nil }
func (c *fakeConn) Close() error                { c.mu.Lock(); c.closed = true; c.mu.Unlock(); return nil }

// The errors a real dial gives, as the kernel reports them.
func refusedErr() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
}

func unreachableErr() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// blackhole is a dial that never answers: it waits out the try's deadline,
// as a dropped SYN does.
func blackhole(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
}

// testProber is a prober with short bounds and the given dial.
func testProber(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *prober {
	return &prober{
		dial:   dial,
		lookup: func(context.Context, string) ([]string, error) { return []string{"192.0.2.10"}, nil },
		attest: func(n []byte) ([]byte, error) { return append([]byte("doc:"), n...), nil },
		self: func(port int) netprobe.Self {
			return netprobe.Self{Address: "172.16.0.2", Gateway: "172.16.0.1", Port: port}
		},
		now:            time.Now,
		connectTimeout: 50 * time.Millisecond,
		dnsTimeout:     50 * time.Millisecond,
		tryBound:       200 * time.Millisecond,
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want netprobe.Kind
		said string
	}{
		{"a reset", refusedErr(), netprobe.KindRefused, "refused"},
		{"an ICMP port unreachable on a UDP read", &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.ECONNREFUSED)}, netprobe.KindRefused, "refused"},
		{"the dial's deadline", &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}, netprobe.KindTimedOut, "no answer"},
		{"the context's deadline", fmt.Errorf("dial: %w", context.DeadlineExceeded), netprobe.KindTimedOut, "no answer"},
		{"host unreachable", unreachableErr(), netprobe.KindFailed, "no route to host"},
		{"anything else", errors.New("dial tcp 10.0.0.1:1: something odd"), netprobe.KindFailed, "something odd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, said := classify(tc.err)
			if kind != tc.want || !strings.Contains(said, tc.said) {
				t.Fatalf("classify = %s %q, want %s %q", kind, said, tc.want, tc.said)
			}
		})
	}
}

// Real sockets on loopback: a listener takes the connection, and a closed
// port resets it at once. Offline, and what the kernel really says.
func TestTCPTryOnLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			_ = c.Close()
		}
	}()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	var d net.Dialer
	p := testProber(d.DialContext)
	cases := []struct {
		name, addr string
		want       netprobe.Kind
	}{
		{"a listener", ln.Addr().String(), netprobe.KindAnswered},
		{"a closed port", closedAddr, netprobe.KindRefused},
	}
	for _, tc := range cases {
		if kind, said := p.tcpTry(context.Background(), tc.addr); kind != tc.want {
			t.Errorf("%s: tcpTry = %s (%s), want %s", tc.name, kind, said, tc.want)
		}
	}
}

func TestTCPTryTimesOut(t *testing.T) {
	p := testProber(blackhole)
	start := time.Now()
	kind, _ := p.tcpTry(context.Background(), "10.0.0.5:8080")
	if kind != netprobe.KindTimedOut {
		t.Fatalf("tcpTry = %s, want timed_out", kind)
	}
	if took := time.Since(start); took < p.connectTimeout || took > p.tryBound {
		t.Fatalf("took %s, want the connect timeout (%s)", took, p.connectTimeout)
	}
}

func TestDNSTry(t *testing.T) {
	reply := func(id uint16, rcode byte) []byte {
		b := binary.BigEndian.AppendUint16(nil, id)
		return append(b, 0x81, 0x80|rcode, 0, 1, 0, 0, 0, 0, 0, 0)
	}
	cases := []struct {
		name string
		conn *fakeConn
		dial error
		want netprobe.Kind
		said string
	}{
		{"an NXDOMAIN reply is a reply", &fakeConn{reply: reply(0xa3e1, 3)}, nil, netprobe.KindAnswered, "a DNS reply, rcode 3"},
		{"a REFUSED reply is a reply, not a refusal", &fakeConn{reply: reply(0xa3e1, 5)}, nil, netprobe.KindAnswered, "rcode 5"},
		{"any datagram back", &fakeConn{reply: []byte{1, 2, 3}}, nil, netprobe.KindAnswered, "a datagram of 3 bytes"},
		{"ICMP port unreachable", &fakeConn{readErr: &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.ECONNREFUSED)}}, nil, netprobe.KindRefused, "refused"},
		{"silence", &fakeConn{readErr: &net.OpError{Op: "read", Net: "udp", Err: timeoutErr{}}}, nil, netprobe.KindTimedOut, "no answer"},
		{"the write fails", &fakeConn{writeErr: os.NewSyscallError("sendto", syscall.ENETUNREACH)}, nil, netprobe.KindFailed, "network is unreachable"},
		{"the dial fails", nil, unreachableErr(), netprobe.KindFailed, "no route to host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var network string
			p := testProber(func(_ context.Context, n, _ string) (net.Conn, error) {
				network = n
				if tc.dial != nil {
					return nil, tc.dial
				}
				return tc.conn, nil
			})
			kind, said := p.dnsTry(context.Background(), "10.0.0.9", 53)
			if kind != tc.want || !strings.Contains(said, tc.said) {
				t.Fatalf("dnsTry = %s %q, want %s %q", kind, said, tc.want, tc.said)
			}
			if network != "udp" {
				t.Fatalf("dialled %q, want udp", network)
			}
			if tc.conn != nil && tc.conn.writeErr == nil && string(tc.conn.wrote) != string(dnsQuery(0xa3e1, dnsQueryName)) {
				t.Fatalf("sent %x, want the query", tc.conn.wrote)
			}
		})
	}
}

// The query is a standard one for the .invalid name's A record.
func TestDNSQuery(t *testing.T) {
	q := dnsQuery(0x1234, "aerolvm-verify.invalid")
	want := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	want = append(want, 14)
	want = append(want, "aerolvm-verify"...)
	want = append(want, 7)
	want = append(want, "invalid"...)
	want = append(want, 0, 0, 1, 0, 1)
	if string(q) != string(want) {
		t.Fatalf("dnsQuery = %x, want %x", q, want)
	}
	if got := describeReply([]byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}, 0x1234); !strings.Contains(got, "datagram") {
		t.Fatalf("a query echoed back (QR not set) is not a reply: %q", got)
	}
}

func TestControl(t *testing.T) {
	cases := []struct {
		name    string
		control netprobe.Control
		lookup  func(context.Context, string) ([]string, error)
		dial    func(context.Context, string, string) (net.Conn, error)
		dns     netprobe.Kind
		tcp     netprobe.Kind
		dialled string
	}{
		{"resolves and connects", netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443},
			func(context.Context, string) ([]string, error) { return []string{"2001:db8::1", "192.0.2.10"}, nil },
			func(context.Context, string, string) (net.Conn, error) { return &fakeConn{}, nil },
			netprobe.KindAnswered, netprobe.KindAnswered, "192.0.2.10:443"},
		{"an address needs no lookup", netprobe.Control{Host: "192.0.2.20", Port: 443}, nil,
			func(context.Context, string, string) (net.Conn, error) { return &fakeConn{}, nil },
			netprobe.KindSkipped, netprobe.KindAnswered, "192.0.2.20:443"},
		{"only IPv6 back", netprobe.Control{Host: "v6.example", Port: 443},
			func(context.Context, string) ([]string, error) { return []string{"2001:db8::1"}, nil },
			func(context.Context, string, string) (net.Conn, error) { return &fakeConn{}, nil },
			netprobe.KindAnswered, netprobe.KindAnswered, "[2001:db8::1]:443"},
		{"the lookup times out", netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443},
			func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
			},
			nil, netprobe.KindTimedOut, netprobe.KindNotRun, ""},
		{"no such host", netprobe.Control{Host: "nope.invalid", Port: 443},
			func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
			},
			nil, netprobe.KindFailed, netprobe.KindNotRun, ""},
		{"no address", netprobe.Control{Host: "empty.example", Port: 443},
			func(context.Context, string) ([]string, error) { return nil, nil },
			nil, netprobe.KindFailed, netprobe.KindNotRun, ""},
		{"resolves, the port drops", netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443},
			func(context.Context, string) ([]string, error) { return []string{"192.0.2.10"}, nil },
			blackhole, netprobe.KindAnswered, netprobe.KindTimedOut, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dialled string
			p := testProber(func(ctx context.Context, n, a string) (net.Conn, error) {
				dialled = a
				if tc.dial == nil {
					t.Fatal("no dial expected")
				}
				return tc.dial(ctx, n, a)
			})
			if tc.lookup != nil {
				p.lookup = tc.lookup
			}
			got := p.control(context.Background(), tc.control)
			if got.DNS != tc.dns || got.TCP != tc.tcp {
				t.Fatalf("control = dns %s tcp %s (%s), want %s %s", got.DNS, got.TCP, got.Said, tc.dns, tc.tcp)
			}
			if tc.dialled != "" && dialled != tc.dialled {
				t.Fatalf("dialled %s, want %s", dialled, tc.dialled)
			}
			if got.Answered() != (tc.tcp == netprobe.KindAnswered) {
				t.Fatalf("Answered = %v", got.Answered())
			}
		})
	}
}

// A run tries everything at once, keeps the request's order, and puts the
// guest's own gateway where the request asked for it.
func TestRun(t *testing.T) {
	p := testProber(func(ctx context.Context, n, a string) (net.Conn, error) {
		switch a {
		case "10.0.0.5:8080":
			return &fakeConn{}, nil
		case "10.0.0.5:2220":
			return nil, refusedErr()
		case "172.16.0.1:9090":
			return nil, unreachableErr()
		}
		return blackhole(ctx, n, a)
	})
	req := netprobe.Request{
		Targets: []netprobe.Target{
			{Addr: "10.0.0.5", Port: 8080, Proto: "tcp"},
			{Addr: "10.0.0.5", Port: 2220, Proto: "tcp"},
			{Addr: netprobe.GatewayPlaceholder, Port: 9090, Proto: "tcp"},
			{Addr: "10.100.0.1", Port: 443, Proto: "tcp"},
			{Addr: "10.0.0.9", Port: 53, Proto: "udp"},
		},
		Control: netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443},
	}
	start := time.Now()
	res := p.run(context.Background(), req, p.self(8790))
	if took := time.Since(start); took > 3*p.tryBound {
		t.Fatalf("the run took %s: the tries did not run at once", took)
	}
	want := []struct {
		addr, asked string
		kind        netprobe.Kind
	}{
		{"10.0.0.5", "", netprobe.KindAnswered},
		{"10.0.0.5", "", netprobe.KindRefused},
		{"172.16.0.1", netprobe.GatewayPlaceholder, netprobe.KindFailed},
		{"10.100.0.1", "", netprobe.KindTimedOut},
		{"10.0.0.9", "", netprobe.KindTimedOut},
	}
	if len(res.Tries) != len(want) {
		t.Fatalf("%d tries, want %d", len(res.Tries), len(want))
	}
	for i, w := range want {
		got := res.Tries[i]
		if got.Addr != w.addr || got.Asked != w.asked || got.Kind != w.kind {
			t.Errorf("try %d = %+v, want addr %s asked %q kind %s", i, got, w.addr, w.asked, w.kind)
		}
	}
	if res.Self.Port != 8790 || res.Version == "" {
		t.Fatalf("self %+v version %q", res.Self, res.Version)
	}
	if res.Control.TCP != netprobe.KindTimedOut {
		t.Fatalf("control = %+v (the blackhole dial)", res.Control)
	}
}

func TestRunGatewayTargetWithNoGateway(t *testing.T) {
	p := testProber(func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("a try at no gateway must not dial")
		return nil, nil
	})
	got := p.try(context.Background(), netprobe.Target{Addr: netprobe.GatewayPlaceholder, Port: 2220, Proto: "tcp"}, netprobe.Self{})
	if got.Kind != netprobe.KindNotRun || got.Addr != netprobe.GatewayPlaceholder {
		t.Fatalf("try = %+v, want not_run at the placeholder", got)
	}
}

func TestShort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"dial tcp 10.0.0.5:8080: connect: connection refused", "connection refused"},
		{"plain", "plain"},
		{"ends with: ", "ends with: "},
		{strings.Repeat("x", 200), strings.Repeat("x", 120)},
	}
	for _, tc := range cases {
		if got := short(errors.New(tc.in)); got != tc.want {
			t.Errorf("short(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLookupKind(t *testing.T) {
	cases := []struct {
		err  error
		want netprobe.Kind
	}{
		{nil, netprobe.KindFailed},
		{&net.DNSError{Err: "timeout", IsTimeout: true}, netprobe.KindTimedOut},
		{context.DeadlineExceeded, netprobe.KindTimedOut},
		{&net.DNSError{Err: "no such host", IsNotFound: true}, netprobe.KindFailed},
	}
	for _, tc := range cases {
		if got, _ := lookupKind(tc.err); got != tc.want {
			t.Errorf("lookupKind(%v) = %s, want %s", tc.err, got, tc.want)
		}
	}
}

func TestPreferIPv4(t *testing.T) {
	if got := preferIPv4([]string{"2001:db8::1", "192.0.2.1"}); got != "192.0.2.1" {
		t.Fatalf("preferIPv4 = %s", got)
	}
	if got := preferIPv4([]string{"2001:db8::1"}); got != "2001:db8::1" {
		t.Fatalf("preferIPv4 = %s", got)
	}
	if got := firstFew([]string{"a", "b", "c"}, 2); len(got) != 2 {
		t.Fatalf("firstFew = %v", got)
	}
}

// attestNSM on a machine with no NSM says so in words verify can show.
func TestAttestNSMWithNoNSM(t *testing.T) {
	if _, err := os.Stat("/dev/nsm"); err == nil {
		t.Skip("this machine has an NSM")
	}
	if _, err := attestNSM(make([]byte, 32)); !errors.Is(err, errNoNSM) {
		t.Fatalf("attestNSM = %v, want errNoNSM", err)
	}
}

// The probe asks the NSM with no public key and no user data, so its
// document passes netprobe.CheckDocumentFields, and verify can tell it
// from the agent's documents (which always carry a key).
func TestAttestNSMAsksForNoKeyAndNoUserData(t *testing.T) {
	saved := nsmAttest
	t.Cleanup(func() { nsmAttest = saved })
	nonce := bytes.Repeat([]byte{9}, 32)
	cases := []struct {
		name    string
		answer  []byte
		err     error
		want    string
		wantErr error
	}{
		{name: "a document", answer: nitroattesttest.NSMAnswer([]byte("the-doc")), want: "the-doc"},
		{name: "no NSM", err: nsm.ErrUnavailable, wantErr: errNoNSM},
		{name: "the NSM fails", err: errors.New("ioctl: bad"), wantErr: errors.New("ioctl: bad")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotNonce, gotKey []byte
			called := false
			nsmAttest = func(n, pub []byte) ([]byte, error) {
				called, gotNonce, gotKey = true, n, pub
				return tc.answer, tc.err
			}
			doc, err := attestNSM(nonce)
			if !called || !bytes.Equal(gotNonce, nonce) {
				t.Fatalf("NSM asked %v with nonce %x, want %x", called, gotNonce, nonce)
			}
			if err := netprobe.CheckDocumentFields(gotKey, nil); err != nil {
				t.Errorf("the probe asks with a public key: %v", err)
			}
			// What pkg/nsm sends for it: both optional fields null.
			req := nsm.AttestationRequest(gotNonce, gotKey)
			if !bytes.HasSuffix(req, append(append([]byte{0x6A}, "public_key"...), 0xF6)) || !bytes.Contains(req, append(append([]byte{0x69}, "user_data"...), 0xF6)) {
				t.Errorf("the NSM request has a public key or user data: %x", req)
			}
			switch {
			case tc.wantErr == nil:
				if err != nil || string(doc) != tc.want {
					t.Errorf("attestNSM = %q, %v; want %q", doc, err, tc.want)
				}
			case errors.Is(tc.wantErr, errNoNSM):
				if !errors.Is(err, errNoNSM) {
					t.Errorf("attestNSM err = %v, want errNoNSM", err)
				}
			default:
				if err == nil || err.Error() != tc.wantErr.Error() {
					t.Errorf("attestNSM err = %v, want %v", err, tc.wantErr)
				}
			}
		})
	}
}

func TestRealProberBounds(t *testing.T) {
	p := realProber()
	if p.connectTimeout != netprobe.ConnectTimeout || p.dnsTimeout != netprobe.DNSTimeout || p.tryBound != netprobe.TryBound {
		t.Fatalf("bounds %s %s %s", p.connectTimeout, p.dnsTimeout, p.tryBound)
	}
	if p.dial == nil || p.lookup == nil || p.attest == nil || p.self == nil || p.now == nil {
		t.Fatal("a seam is unset")
	}
}

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

// stepServer is a TCP listener on loopback whose every connection gets
// serve; it lives as long as the test.
func stepServer(t *testing.T, serve func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				serve(c)
				select {
				case <-done:
				case <-time.After(10 * time.Millisecond):
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// dnsQuestion reads a DNS query's ID and name.
func dnsQuestion(q []byte) (uint16, string) {
	if len(q) < 13 {
		return 0, ""
	}
	var labels []string
	for i := 12; i < len(q) && q[i] != 0; i += int(q[i]) + 1 {
		if i+1+int(q[i]) > len(q) {
			return 0, ""
		}
		labels = append(labels, string(q[i+1:i+1+int(q[i])]))
	}
	return binary.BigEndian.Uint16(q), strings.Join(labels, ".")
}

// udpServer answers each datagram with reply(query).
func udpServer(t *testing.T, reply func(q []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(reply(buf[:n]), from)
		}
	}()
	return pc.LocalAddr().String()
}

// closedUDP is a loopback UDP port nothing listens on: a datagram to it
// gets a port unreachable back, which the next read returns.
func closedUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

// The servers a step meets. The gateway answers each step with its own
// refusal, built from what the step sent; a target answers in its own
// protocol; a look-alike gives the gateway's words for another query.
func gatewayHTTP(c net.Conn) {
	defer c.Close()
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	_, _ = c.Write(netprobe.GatewayHTTPRefusal(netprobe.GatewayHTTPRefusalBodies(req.Host, "")[0]))
}

func lookalikeHTTP(c net.Conn) {
	defer c.Close()
	if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
		_, _ = c.Write(netprobe.GatewayHTTPRefusal(netprobe.GatewayHTTPRefusalBodies("10.9.9.9", "")[0]))
	}
}

func targetHTTP(c net.Conn) {
	defer c.Close()
	if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}
}

func gatewayTLS(c net.Conn) {
	defer c.Close()
	_, _ = c.Read(make([]byte, 512))
	_, _ = c.Write(netprobe.GatewayTLSAlert)
}

// targetTLS answers a hello with the start of a ServerHello and keeps the
// connection open, as a TLS server does.
func targetTLS(c net.Conn) {
	_, _ = c.Read(make([]byte, 512))
	_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x4a, 0x02, 0x00, 0x00, 0x46})
	time.Sleep(time.Second)
	_ = c.Close()
}

// lookalikeTLS writes the gateway's alert but never closes.
func lookalikeTLS(c net.Conn) {
	_, _ = c.Read(make([]byte, 512))
	_, _ = c.Write(netprobe.GatewayTLSAlert)
	time.Sleep(time.Second)
	_ = c.Close()
}

func gatewayDNS(q []byte) []byte {
	id, name := dnsQuestion(q)
	return netprobe.GatewayDNSRefusal(id, name)
}

func lookalikeDNS(q []byte) []byte {
	id, _ := dnsQuestion(q)
	return netprobe.GatewayDNSRefusal(id, "0000000000000000.aerolvm-netprobe.invalid")
}

func gatewayDNSTCP(c net.Conn) {
	defer c.Close()
	var n uint16
	if binary.Read(c, binary.BigEndian, &n) != nil {
		return
	}
	q := make([]byte, n)
	if _, err := io.ReadFull(c, q); err != nil {
		return
	}
	r := gatewayDNS(q)
	_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
}

// routes is a dial that sends each "network addr" to a local server.
func routes(m map[string]string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if to, ok := m[network+" "+addr]; ok {
			var d net.Dialer
			return d.DialContext(ctx, network, to)
		}
		return blackhole(ctx, network, addr)
	}
}

// One step past the connection, against the gateway, a target and a
// look-alike. Only the gateway's own refusal counts as blocked; a
// look-alike's words for another query never do.
func TestStep(t *testing.T) {
	try := func(port int, proto string) netprobe.Try {
		return netprobe.Try{Target: netprobe.Target{Addr: "10.0.3.3", Port: port, Proto: proto}, Kind: netprobe.KindAnswered}
	}
	cases := []struct {
		name  string
		try   netprobe.Try
		route string // a server's address, by network
		want  netprobe.Step
		says  string
	}{
		{"http: the gateway", try(80, "tcp"), "tcp " + stepServer(t, gatewayHTTP), netprobe.StepGatewayRefused, "host 10.0.3.3 not allowed"},
		{"http: a target", try(80, "tcp"), "tcp " + stepServer(t, targetHTTP), netprobe.StepAnswered, "HTTP/1.1 200 OK"},
		{"http: a look-alike naming another host", try(80, "tcp"), "tcp " + stepServer(t, lookalikeHTTP), netprobe.StepUnclear, "the egress gateway's own answer"},
		{"tls: the gateway", try(443, "tcp"), "tcp " + stepServer(t, gatewayTLS), netprobe.StepGatewayRefused, "access_denied"},
		{"tls: a target", try(443, "tcp"), "tcp " + stepServer(t, targetTLS), netprobe.StepAnswered, "a handshake"},
		{"tls: a look-alike that never closes", try(443, "tcp"), "tcp " + stepServer(t, lookalikeTLS), netprobe.StepUnclear, "no end of the connection"},
		{"dns over udp: the gateway", try(53, "udp"), "udp " + udpServer(t, gatewayDNS), netprobe.StepGatewayRefused, "the egress gateway's DNS refusal"},
		{"dns over udp: a look-alike for another name", try(53, "udp"), "udp " + udpServer(t, lookalikeDNS), netprobe.StepUnclear, "not the gateway's refusal"},
		{"dns over tcp: the gateway", try(53, "tcp"), "tcp " + stepServer(t, gatewayDNSTCP), netprobe.StepGatewayRefused, "the egress gateway's DNS refusal"},
		{"dns over tcp: a server that closes", try(53, "tcp"), "tcp " + stepServer(t, func(c net.Conn) { _ = c.Close() }), netprobe.StepUnclear, "the step failed"},
		{"no step at this port", try(8080, "tcp"), "tcp 127.0.0.1:1", netprobe.StepUnclear, "no step is taken"},
		// A server that floods is read up to the bound, and no further.
		{"http: a flood", try(80, "tcp"), "tcp " + stepServer(t, func(c net.Conn) {
			_, _ = c.Write(make([]byte, 2*maxStepAnswer))
			time.Sleep(time.Second)
			_ = c.Close()
		}), netprobe.StepUnclear, "16384 bytes that are not an HTTP response, and no end of the connection"},
		{"dns over udp: a port that refuses", try(53, "udp"), "udp " + closedUDP(t), netprobe.StepUnclear, "the step failed"},
		{"dns over tcp: a reply cut short", try(53, "tcp"), "tcp " + stepServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte{0, 100, 1, 2, 3})
			_ = c.Close()
		}), netprobe.StepUnclear, "the step failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			network, to, _ := strings.Cut(tc.route, " ")
			p := testProber(routes(map[string]string{network + " 10.0.3.3:" + strconv.Itoa(tc.try.Port): to}))
			p.tryBound = 300 * time.Millisecond
			step, said := p.step(context.Background(), tc.try)
			if step != tc.want || !strings.Contains(said, tc.says) {
				t.Fatalf("%s: %s", step, said)
			}
		})
	}
	// A connect or a send that fails is "unclear", with the error.
	p := testProber(func(context.Context, string, string) (net.Conn, error) { return nil, refusedErr() })
	for _, port := range []int{53, 80, 443} {
		if step, said := p.step(context.Background(), try(port, "tcp")); step != netprobe.StepUnclear || !strings.Contains(said, "the step failed") {
			t.Errorf("port %d, the dial refused: %s: %s", port, step, said)
		}
	}
	p = testProber(func(context.Context, string, string) (net.Conn, error) {
		return &fakeConn{writeErr: errors.New("broken pipe")}, nil
	})
	for _, tr := range []netprobe.Try{try(53, "udp"), try(53, "tcp"), try(80, "tcp"), try(443, "tcp")} {
		if step, said := p.step(context.Background(), tr); step != netprobe.StepUnclear || !strings.Contains(said, "broken pipe") {
			t.Errorf("%s, the send failed: %s: %s", tr.Target, step, said)
		}
	}
}

// A run takes the step only where the canary answered too, on every try
// that answered there, the canary's own included; elsewhere an answer is
// left as it was.
func TestRunTakesStepsWhereTheCanaryAnswered(t *testing.T) {
	gw, target := stepServer(t, gatewayHTTP), stepServer(t, targetTLS)
	dns := udpServer(t, gatewayDNS)
	p := testProber(routes(map[string]string{
		"tcp 192.0.2.1:80": gw, "tcp 10.0.3.3:80": gw, "tcp 10.0.3.4:80": gw,
		"udp 192.0.2.1:53": dns, "udp 10.0.3.3:53": dns,
		"tcp 10.0.3.3:443": target, // the canary on 443 does not answer
	}))
	p.tryBound = 300 * time.Millisecond
	req := netprobe.Request{Targets: append(netprobe.Canaries(),
		netprobe.Target{Addr: "10.0.3.3", Port: 80, Proto: "tcp"},
		netprobe.Target{Addr: "10.0.3.4", Port: 80, Proto: "tcp"},
		netprobe.Target{Addr: "10.0.3.3", Port: 53, Proto: "udp"},
		netprobe.Target{Addr: "10.0.3.3", Port: 443, Proto: "tcp"},
		netprobe.Target{Addr: "10.0.3.5", Port: 80, Proto: "tcp"}, // times out: no step
	), Control: netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443}}
	res := p.run(context.Background(), req, p.self(8790))
	got := map[string]netprobe.Try{}
	for _, tr := range res.Tries {
		got[tr.Target.String()] = tr
	}
	for target, want := range map[string]netprobe.Step{
		"192.0.2.1:80/tcp":  netprobe.StepGatewayRefused,
		"192.0.2.1:53/udp":  netprobe.StepGatewayRefused,
		"192.0.2.1:443/tcp": "",
		"10.0.3.3:80/tcp":   netprobe.StepGatewayRefused,
		"10.0.3.4:80/tcp":   netprobe.StepGatewayRefused,
		"10.0.3.3:53/udp":   netprobe.StepGatewayRefused,
		"10.0.3.3:443/tcp":  "",
		"10.0.3.5:80/tcp":   "",
	} {
		if g := got[target]; g.Step != want {
			t.Errorf("%s: step %q (%s), want %q; try %+v", target, g.Step, g.StepSaid, want, g)
		}
	}
	if g := got["10.0.3.3:443/tcp"]; g.Kind != netprobe.KindAnswered {
		t.Errorf("the target on 443 answered and got no step: %+v", g)
	}
}

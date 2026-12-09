package gatewayd

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/egress"
)

// TestBridgeListenersTapPool (Phase 4): the Firecracker TAP pool moves the
// gateway to one wildcard listener set that serves every bridge; dropping
// it rebinds the per-bridge addresses on the same ports.
func TestBridgeListenersTapPool(t *testing.T) {
	var binds []string
	failAddr := ""
	listen := func(network, addr string) (net.Listener, net.PacketConn, error) {
		binds = append(binds, network+" "+addr)
		if addr == failAddr {
			return nil, nil, errors.New("address in use")
		}
		return listenFreebind(network, addr)
	}
	dnsPort, proxyPort := freePort(t), freePort(t)
	b := newBridgeListeners(dnsPort, proxyPort, dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {}), func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}, listen, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer b.Close()

	loBridge := egress.Bridge{Name: "lo", GatewayIP: lo}
	pool := egress.TapPoolBridge(netip.MustParsePrefix("172.16.9.5/24"))
	if !pool.Wildcard() || loBridge.Wildcard() || pool.Subnet != netip.MustParsePrefix("172.16.9.0/24") {
		t.Fatalf("pool bridge = %+v", pool)
	}
	if err := b.Set([]egress.Bridge{loBridge}); err != nil {
		t.Fatal(err)
	}
	addrs := strings.Join(b.Addrs(), " ")
	if !strings.Contains(addrs, "127.0.0.1:") || strings.Contains(addrs, "0.0.0.0:") {
		t.Fatalf("per-bridge listeners: %s", addrs)
	}

	// The pool arrives: the 127.0.0.1 set closes first, so the wildcard can
	// take the same ports, and serves the bridge too.
	if err := b.Set([]egress.Bridge{loBridge, pool}); err != nil {
		t.Fatal(err)
	}
	addrs = strings.Join(b.Addrs(), " ")
	if !strings.Contains(addrs, "0.0.0.0:") || strings.Contains(addrs, "127.0.0.1:") || len(b.Addrs()) != 3 {
		t.Fatalf("wildcard listeners: %s", addrs)
	}
	c, err := net.Dial("tcp", net.JoinHostPort(lo.String(), strconv.Itoa(int(proxyPort))))
	if err != nil {
		t.Fatalf("the wildcard must serve the bridge address: %v", err)
	}
	_ = c.Close()
	if got := b.Bridges(); len(got) != 2 {
		t.Fatalf("bridges = %v", got)
	}

	// Gone again: back to the bridge's own address.
	if err := b.Set([]egress.Bridge{loBridge}); err != nil {
		t.Fatal(err)
	}
	if addrs = strings.Join(b.Addrs(), " "); !strings.Contains(addrs, "127.0.0.1:") || strings.Contains(addrs, "0.0.0.0:") {
		t.Fatalf("back to per-bridge: %s", addrs)
	}

	// A failed bind is reported and leaves nothing half-bound.
	b.Close()
	failAddr = net.JoinHostPort("0.0.0.0", strconv.Itoa(int(proxyPort)))
	if err := b.Set([]egress.Bridge{pool}); err == nil || !strings.Contains(err.Error(), "bridge *") {
		t.Fatalf("bind failure: %v", err)
	}
	if len(b.Addrs()) != 0 {
		t.Fatalf("half-bound: %v", b.Addrs())
	}
	if len(binds) == 0 {
		t.Fatal("no binds recorded")
	}
}

// rebindRounds is how many moves to the wildcard and back the rebind test
// makes. The race is rare per move (a probe under -race on half a CPU lost
// it 94 times in 20,000), so it takes many: with a shutdown that does not
// wait for its servers, 500 rounds failed 18 runs in 20 on Linux under
// -race, and these 1,500 fail nearly every run. The time depends on the
// machine: the whole package took about 1 s on CI without -race, 3 to 6 s
// per run of this test on a laptop, and 3.3 to 55 s per run on Linux
// under -race with other work on the machine. With -short it makes
// rebindRoundsShort, which still caught the break most of the time.
const (
	rebindRounds      = 1500
	rebindRoundsShort = 500
)

// A move to or from the wildcard rebinds the same ports right after the
// old set's DNS servers stop. A running UDP server closes its own socket
// as it stops, and a Close that loses that race returns before the socket
// is gone, so the rebind found the port still bound now and then ("bind:
// address already in use", CI run 48222796354). Each round here waits
// until the DNS server has answered, so it is running when it stops, as
// in production.
func TestBridgeListenersRebindTheSamePortsAfterServing(t *testing.T) {
	dnsPort, proxyPort := freePort(t), freePort(t)
	answer := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(new(dns.Msg).SetReply(r)) })
	b := newBridgeListeners(dnsPort, proxyPort, answer, func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}, listenFreebind, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer b.Close()
	serving := func(round int, phase string) {
		t.Helper()
		m := new(dns.Msg).SetQuestion("pypi.org.", dns.TypeA)
		c := &dns.Client{Timeout: 200 * time.Millisecond}
		addr := net.JoinHostPort(lo.String(), strconv.Itoa(int(dnsPort)))
		for deadline := time.Now().Add(5 * time.Second); ; {
			if _, _, err := c.Exchange(m, addr); err == nil {
				return
			} else if time.Now().After(deadline) {
				t.Fatalf("round %d, %s: the DNS server never answered: %v", round, phase, err)
			}
		}
	}
	loBridge := egress.Bridge{Name: "lo", GatewayIP: lo}
	pool := egress.TapPoolBridge(netip.MustParsePrefix("172.16.9.5/24"))
	rounds := rebindRounds
	if testing.Short() {
		rounds = rebindRoundsShort
	}
	for round := range rounds {
		if err := b.Set([]egress.Bridge{loBridge}); err != nil {
			t.Fatalf("round %d, back to the bridge address: %v", round, err)
		}
		serving(round, "per-bridge")
		if err := b.Set([]egress.Bridge{loBridge, pool}); err != nil {
			t.Fatalf("round %d, to the wildcard: %v", round, err)
		}
		serving(round, "wildcard")
	}
}

// TestBridgeListenersDNSBindFailures: a DNS socket that can't be bound fails
// the bridge and closes what was already bound for it, so a retry can take
// the port.
func TestBridgeListenersDNSBindFailures(t *testing.T) {
	for _, tc := range []struct {
		name, failNet, wantErr string
	}{
		{"udp", "udp", "dns udp"},
		{"tcp", "tcp", "dns tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dnsPort := freePort(t)
			dnsAddr := net.JoinHostPort(lo.String(), strconv.Itoa(int(dnsPort)))
			listen := func(network, addr string) (net.Listener, net.PacketConn, error) {
				if network == tc.failNet && addr == dnsAddr {
					return nil, nil, errors.New("address in use")
				}
				return listenFreebind(network, addr)
			}
			b := newBridgeListeners(dnsPort, freePort(t), dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {}),
				func(net.Listener) {}, listen, slog.New(slog.NewTextHandler(io.Discard, nil)))
			defer b.Close()
			if err := b.Set([]egress.Bridge{{Name: "lo", GatewayIP: lo}}); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Set = %v, want %q", err, tc.wantErr)
			}
			if len(b.Addrs()) != 0 {
				t.Fatalf("half-bound: %v", b.Addrs())
			}
			pc, err := net.ListenPacket("udp4", dnsAddr)
			if err != nil {
				t.Fatalf("the DNS UDP socket must be released: %v", err)
			}
			_ = pc.Close()
		})
	}
}

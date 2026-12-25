package caddymod

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// Tests never depend on the machine they run on: its interface addresses are
// a documentation address, unless a test sets its own, and an owner's name
// is never sent to the system resolver (fakeOwnerNames answers it).
func TestMain(m *testing.M) {
	nodeAddrs = &addrSet{now: time.Now, list: func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(24, 32)}}, nil
	}}
	lookupOwnerName = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return nil, fmt.Errorf("test resolved %s without fakeOwnerNames", host)
	}
	os.Exit(m.Run())
}

// fakeOwnerNames answers owner names from zone for the test (a name not in
// it is not found) and counts the lookups.
func fakeOwnerNames(t testing.TB, zone map[string][]string) *atomic.Int64 {
	t.Helper()
	n := new(atomic.Int64)
	prev := lookupOwnerName
	lookupOwnerName = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		n.Add(1)
		if network != "ip" {
			return nil, fmt.Errorf("network %q, want ip (both families, in the resolver's order)", network)
		}
		ips, ok := zone[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
	t.Cleanup(func() { lookupOwnerName = prev })
	return n
}

// allowLoopbackSandbox lets a test's stand-in sandbox, which can only listen
// on loopback, be dialled: that one address, on top of the real check.
func allowLoopbackSandbox(t testing.TB, ip string) {
	t.Helper()
	allowed := net.ParseIP(ip)
	prev := answerAllowed
	answerAllowed = func(a net.IP) bool { return a.Equal(allowed) || prev(a) }
	t.Cleanup(func() { answerAllowed = prev })
}

// fakeNodeAddrs makes the machine's interface addresses addrs (plus a read
// count) for the test.
func fakeNodeAddrs(t *testing.T, addrs ...string) *int {
	t.Helper()
	reads := new(int)
	prev := nodeAddrs
	nodeAddrs = &addrSet{now: time.Now, list: func() ([]net.Addr, error) {
		*reads++
		var out []net.Addr
		for _, a := range addrs {
			out = append(out, &net.IPNet{IP: net.ParseIP(a), Mask: net.CIDRMask(24, 32)})
		}
		return out, nil
	}}
	t.Cleanup(func() { nodeAddrs = prev })
	return reads
}

// The owner route dials only a sandbox's own address: never loopback,
// link-local, multicast, unspecified, or one of this machine's own
// interface addresses, whatever the responder answers.
func TestSandboxAddress(t *testing.T) {
	fakeNodeAddrs(t, "10.0.0.1", "172.17.0.1", "fd00::1")
	for ip, want := range map[string]bool{
		"10.0.0.7": true, "172.17.0.2": true, "203.0.113.9": true, "fd00::7": true,
		"127.0.0.1": false, "127.0.0.5": false, "::1": false, "169.254.10.20": false, "fe80::1": false,
		"0.0.0.0": false, "::": false, "224.0.0.1": false, "ff02::1": false, "ff01::1": false,
		"10.0.0.1": false, "172.17.0.1": false, "fd00::1": false, "::ffff:10.0.0.1": false,
	} {
		if got := sandboxAddress(net.ParseIP(ip)); got != want {
			t.Fatalf("sandboxAddress(%s) = %v, want %v", ip, got, want)
		}
	}
	if sandboxAddress(nil) {
		t.Fatal("sandboxAddress(nil) = true")
	}
}

// The interface list is read at most once per nodeAddrsTTL, and a failed
// read keeps the last set rather than turning the check off.
func TestNodeAddrsRefresh(t *testing.T) {
	now := time.Unix(1000, 0)
	var reads int
	fail := false
	s := &addrSet{now: func() time.Time { return now }, list: func() ([]net.Addr, error) {
		reads++
		if fail {
			return nil, errors.New("netlink busy")
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.1"), Mask: net.CIDRMask(24, 32)}, &net.IPAddr{IP: net.ParseIP("10.0.0.2")}}, nil
	}}
	one := netip.MustParseAddr("10.0.0.1")
	for range 3 {
		if !s.has(one) {
			t.Fatal("a node address is not in the set")
		}
	}
	if reads != 1 {
		t.Fatalf("%d reads within the TTL, want 1", reads)
	}
	if s.has(netip.MustParseAddr("10.0.0.2")) {
		t.Fatal("a non-IPNet address was taken")
	}
	now = now.Add(nodeAddrsTTL)
	fail = true
	if !s.has(one) || reads != 2 {
		t.Fatalf("after a failed re-read: has %v, reads %d; want the last set kept", s.has(one), reads)
	}
}

// Through the source: an answer that is not a sandbox's address takes the
// router, is counted as refused, and is cached like a not-found.
func TestRefusedAnswersTakeTheRouter(t *testing.T) {
	fakeNodeAddrs(t, "10.0.0.1")
	stub, addr := startResponder(t, map[string]answer{
		"lo.example.test.":    {ip: "127.0.0.5"},
		"ll.example.test.":    {ip: "169.254.10.20"},
		"zero.example.test.":  {ip: "0.0.0.0"},
		"mcast.example.test.": {ip: "224.0.0.1"},
		"node.example.test.":  {ip: "10.0.0.1"},
		"sb1.example.test.":   {ip: "10.0.0.7"},
	})
	ru := newSource(t, addr, 0)
	before := counters.refused.Load()
	for _, host := range []string{"lo.example.test", "ll.example.test", "zero.example.test", "mcast.example.test", "node.example.test"} {
		for i := range 2 {
			if got, err := dialOf(ru, host); err != nil || got != testFallback {
				t.Fatalf("%s ask %d: %q, %v; want the router", host, i, got, err)
			}
		}
		if n := stub.count(host + "."); n != 1 {
			t.Fatalf("%s: %d lookups, want 1 (cached)", host, n)
		}
	}
	if got := counters.refused.Load() - before; got != 5 {
		t.Fatalf("refused counted %d, want 5", got)
	}
	if got, err := dialOf(ru, "sb1.example.test"); err != nil || got != "10.0.0.7:3000" {
		t.Fatalf("a sandbox address: %q, %v", got, err)
	}
}

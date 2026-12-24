package edgedns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answer is a DNS server's reply to query: edge.test. has A 192.0.2.7,
// any other name does not exist.
func answer(t *testing.T, query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		t.Errorf("query: %v", err)
		return nil
	}
	q, err := p.Question()
	if err != nil {
		t.Errorf("question: %v", err)
		return nil
	}
	resp := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeNameError}, Questions: []dnsmessage.Question{q}}
	if strings.EqualFold(q.Name.String(), "edge.test.") {
		resp.RCode = dnsmessage.RCodeSuccess
		if q.Type == dnsmessage.TypeA {
			resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 5},
				Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
		}
	}
	out, err := resp.Pack()
	if err != nil {
		t.Errorf("pack: %v", err)
	}
	return out
}

// udpDNS serves answer on a loopback UDP port.
func udpDNS(t *testing.T) string {
	addr, _ := countedUDPDNS(t, true)
	return addr
}

// countedUDPDNS is udpDNS that counts the queries it gets; with reply
// false it never replies, like a server behind a firewall that drops.
func countedUDPDNS(t *testing.T, reply bool) (string, *atomic.Int32) {
	addr, asked, on := switchedUDPDNS(t)
	on.Store(reply)
	return addr, asked
}

// switchedUDPDNS is countedUDPDNS whose replies can be turned on and off;
// they start off.
func switchedUDPDNS(t *testing.T) (string, *atomic.Int32, *atomic.Bool) {
	return udpDNSWith(t, func(q []byte) []byte { return answer(t, q) })
}

// refusingUDPDNS replies "refused" to every query, as a zone's own name
// server does for a name in another zone, and counts the queries.
func refusingUDPDNS(t *testing.T) (string, *atomic.Int32) {
	addr, asked, on := udpDNSWith(t, func(query []byte) []byte {
		var p dnsmessage.Parser
		h, err := p.Start(query)
		if err != nil {
			t.Errorf("query: %v", err)
			return nil
		}
		q, err := p.Question()
		if err != nil {
			t.Errorf("question: %v", err)
			return nil
		}
		out, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RCode: dnsmessage.RCodeRefused},
			Questions: []dnsmessage.Question{q}}).Pack()
		if err != nil {
			t.Errorf("pack: %v", err)
		}
		return out
	})
	on.Store(true)
	return addr, asked
}

// udpDNSWith serves reply's answers on a loopback UDP port while the
// returned switch is on, and counts the queries it gets.
func udpDNSWith(t *testing.T, reply func([]byte) []byte) (string, *atomic.Int32, *atomic.Bool) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var asked atomic.Int32
	var on atomic.Bool
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			if on.Load() {
				_, _ = pc.WriteTo(reply(buf[:n]), from)
			}
		}
	}()
	return pc.LocalAddr().String(), &asked, &on
}

// settled is how many queries a server got, read once none have arrived
// for a moment: a query sent just before a lookup moved on to the next
// server may be read a little after the lookup returned.
func settled(asked *atomic.Int32) int32 {
	for {
		n := asked.Load()
		time.Sleep(50 * time.Millisecond)
		if asked.Load() == n {
			return n
		}
	}
}

// tcpDNS serves answer on a loopback TCP port, as DNS over TCP frames it.
func tcpDNS(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var n uint16
					if binary.Read(c, binary.BigEndian, &n) != nil {
						return
					}
					q := make([]byte, n)
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					a := answer(t, q)
					_ = binary.Write(c, binary.BigEndian, uint16(len(a)))
					_, _ = c.Write(a)
				}
			}()
		}
	}()
	return l.Addr().String()
}

// NewResolver asks the servers it is given, over UDP or, with tcp://, TCP
// alone (through kubectl port-forward), and the next one when a server
// does not answer. All on loopback: no test reaches the network.
func TestNewResolver(t *testing.T) {
	if r, err := NewResolver(nil); err != nil || r != net.DefaultResolver {
		t.Fatalf("no servers = %v, %v; want the machine's own", r, err)
	}
	// A loopback UDP port with nothing on it: the query is refused at once.
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.LocalAddr().String()
	dead.Close()
	for _, tc := range []struct {
		name    string
		servers []string
	}{
		{"UDP", []string{udpDNS(t)}},
		{"TCP alone", []string{"tcp://" + tcpDNS(t)}},
		{"a server that does not answer, then one that does", []string{deadAddr, udpDNS(t)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewResolver(tc.servers)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			ips, err := r.LookupHost(ctx, "edge.test.")
			if err != nil || len(ips) != 1 || ips[0] != "192.0.2.7" {
				t.Fatalf("LookupHost = %v, %v", ips, err)
			}
			if cname, err := r.LookupCNAME(ctx, "edge.test."); err != nil || cname != "edge.test." {
				t.Fatalf("LookupCNAME = %q, %v", cname, err)
			}
			// No deadline: each server is asked with the caller's context.
			if _, err := r.LookupHost(context.Background(), "missing.test."); !notFound(err) {
				t.Fatalf("a missing name: %v", err)
			}
		})
	}
	for _, s := range []string{"1.1.1.1", "[2606:4700:4700::1111]:53", "dns.example.net", "tcp://10.96.53.53:53"} {
		if _, err := NewResolver([]string{s}); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "not a host!", "tcp://"} {
		if _, err := NewResolver([]string{s}); err == nil || !strings.Contains(err.Error(), "not an address, a host name or host:port") {
			t.Errorf("%q: %v, want refused", s, err)
		}
	}
}

// A first server that drops every query gets half the caller's time, not
// all of it: the second server still answers before the deadline.
func TestNewResolverSharesTheDeadline(t *testing.T) {
	silent, asked := countedUDPDNS(t, false)
	r, err := NewResolver([]string{silent, udpDNS(t)})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := r.LookupHost(ctx, "edge.test.")
		cancel()
		if err != nil || len(ips) != 1 || ips[0] != "192.0.2.7" {
			t.Fatalf("lookup %d = %v, %v; want the second server's answer", i, ips, err)
		}
	}
	if asked.Load() == 0 {
		t.Fatal("the silent server was never asked: the lookups did not go in order")
	}

	// No server answers: the lookup fails by the deadline, and not as "no
	// such name", which would read as a missing record.
	other, _ := countedUDPDNS(t, false)
	r, err = NewResolver([]string{silent, other})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if ips, err := r.LookupHost(ctx, "edge.test."); err == nil || notFound(err) {
		t.Fatalf("no server answers: %v, %v; want a failed lookup", ips, err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("took %v, past the caller's deadline", took)
	}
}

// A name the first server says does not exist is an answer: the next
// server is not asked, so a split-horizon zone's first answer stands.
func TestNewResolverStopsAtNoSuchName(t *testing.T) {
	first, firstAsked := countedUDPDNS(t, true)
	second, secondAsked := countedUDPDNS(t, true)
	r, err := NewResolver([]string{first, second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := r.LookupHost(ctx, "missing.test."); !notFound(err) {
		t.Fatalf("a missing name: %v", err)
	}
	if firstAsked.Load() == 0 || secondAsked.Load() != 0 {
		t.Fatalf("asked first %d, second %d times; want only the first", firstAsked.Load(), secondAsked.Load())
	}
}

// Review of #1940, P3-R2-2: a server whose query timed out is asked after
// the others from then on. A check makes 4 to 6 lookups under one
// deadline, and asking the silent server first each time took half the
// time left on every lookup. When the server that replied goes silent
// too, the first one is asked first again.
func TestNewResolverAsksASilentServerLast(t *testing.T) {
	a, aAsked, aOn := switchedUDPDNS(t)
	b, bAsked, bOn := switchedUDPDNS(t)
	bOn.Store(true)
	r, err := NewResolver([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ips, err := r.LookupHost(ctx, name)
		if err == nil && (len(ips) != 1 || ips[0] != "192.0.2.7") {
			t.Fatalf("LookupHost(%s) = %v", name, ips)
		}
		return err
	}
	if err := lookup("edge.test."); err != nil {
		t.Fatalf("a silent, b answers: %v", err)
	}
	aBefore := settled(aAsked)
	if aBefore == 0 {
		t.Fatal("a, the first server, was never asked")
	}
	for i := range 5 {
		if err := lookup("edge.test."); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := r.LookupCNAME(ctx, "edge.test.")
		cancel()
		if err != nil {
			t.Fatalf("LookupCNAME %d: %v", i, err)
		}
	}
	// b's "no such name" is an answer too. a, listed before b, gets one
	// more chance at it (P3-R3-1), times out a second time, and is then
	// down: the next "no such name" from b is final without it. The second
	// chance has half the time left, so the caller's next lookup keeps the
	// other half.
	start := time.Now()
	if err := lookup("missing.test."); !notFound(err) {
		t.Fatalf("a missing name: %v", err)
	}
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("a's second chance took %s of the lookup's 2 s, want half", took)
	}
	if got := settled(aAsked); got == aBefore {
		t.Fatal("a, silent once, was not asked again before b's no such name stood")
	}
	aBefore = settled(aAsked)
	start = time.Now()
	if err := lookup("missing.test."); !notFound(err) {
		t.Fatalf("a missing name: %v", err)
	}
	if got := settled(aAsked); got != aBefore {
		t.Fatalf("a was asked %d more times after it timed out twice", got-aBefore)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("b's final no such name took %s", took)
	}

	// b goes silent, a answers again: b, which replied last time, is asked
	// first; then a, and from then on a first.
	aOn.Store(true)
	bOn.Store(false)
	bBefore := settled(bAsked)
	if err := lookup("edge.test."); err != nil {
		t.Fatalf("b silent, a answers: %v", err)
	}
	if settled(bAsked) == bBefore {
		t.Fatal("b, the server that replied, was not asked before a")
	}
	bBefore = settled(bAsked)
	if err := lookup("edge.test."); err != nil {
		t.Fatal(err)
	}
	if got := settled(bAsked); got != bBefore {
		t.Fatalf("b was asked %d more times after it went silent", got-bBefore)
	}
}

// Review of #1940, P3-R3-1, the runbook's advice after a fix: the zone's
// own server first, then a recursive resolver that still caches "no such
// name" for the fixed record. The zone's server misses one query (a short
// blip), so it is asked last from then on, and the resolver's cached "no
// such name" came back as final: a fixed edge read as NoRecord. Now the
// zone's server is asked again before that answer stands, and its record
// wins. Once it answers, it is first again.
func TestNewResolverBlipThenStaleNegativeCache(t *testing.T) {
	zone, zoneAsked, zoneOn := switchedUDPDNS(t) // off: the blip
	stale, staleAsked := nxUDPDNS(t)
	r, err := NewResolver([]string{zone, stale})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func() ([]string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return r.LookupHost(ctx, "edge.test.")
	}
	if _, err := lookup(); !notFound(err) {
		t.Fatalf("during the blip, the resolver's answer: %v", err)
	}
	zoneOn.Store(true)
	start := time.Now()
	if ips, err := lookup(); err != nil || len(ips) != 1 || ips[0] != "192.0.2.7" {
		t.Fatalf("after the blip = %v, %v; want the zone's record over the cached no such name", ips, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the second chance took %s", took)
	}
	if settled(staleAsked) == 0 {
		t.Fatal("the resolver, asked first while the zone's server was silent, was not asked")
	}
	zoneBefore, staleBefore := settled(zoneAsked), settled(staleAsked)
	if _, err := lookup(); err != nil {
		t.Fatal(err)
	}
	if settled(zoneAsked) == zoneBefore || settled(staleAsked) != staleBefore {
		t.Fatal("the zone's server, which answered, is not first again")
	}
}

// nxUDPDNS answers "no such name" to every query, as a resolver that
// caches a record's absence does, and counts the queries.
func nxUDPDNS(t *testing.T) (string, *atomic.Int32) {
	addr, asked, on := udpDNSWith(t, func(query []byte) []byte {
		var p dnsmessage.Parser
		h, err := p.Start(query)
		if err != nil {
			t.Errorf("query: %v", err)
			return nil
		}
		q, err := p.Question()
		if err != nil {
			t.Errorf("question: %v", err)
			return nil
		}
		out, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError},
			Questions: []dnsmessage.Question{q}}).Pack()
		if err != nil {
			t.Errorf("pack: %v", err)
		}
		return out
	})
	on.Store(true)
	return addr, asked
}

// A server that replies, even "refused", keeps its place. The runbook
// puts the zone's own name servers before a recursive resolver: they
// refuse the load balancer's name (another zone), which a check looks up
// first, and must still be asked first for the zone's own names, where
// the recursive resolver may hold a cached "no such name".
func TestNewResolverKeepsAServerThatReplies(t *testing.T) {
	refuser, refused := refusingUDPDNS(t)
	r, err := NewResolver([]string{refuser, udpDNS(t)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		before := refused.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := r.LookupHost(ctx, "edge.test.")
		cancel()
		if err != nil || len(ips) != 1 {
			t.Fatalf("lookup %d = %v, %v; want the second server's answer", i, ips, err)
		}
		// The refusal was read before it was sent, so before the lookup
		// moved on: no wait needed.
		if refused.Load() == before {
			t.Fatalf("lookup %d did not ask the server that refused first", i)
		}
	}
}

// Review of #1940, P3-R2-5: an error names the server that was asked, not
// the first server in the host's resolv.conf, which is never dialed.
func TestNewResolverErrorsNameTheServerAsked(t *testing.T) {
	silent, _ := countedUDPDNS(t, false)
	other, _ := countedUDPDNS(t, false)
	live := udpDNS(t)
	for _, tc := range []struct {
		name     string
		servers  []string
		host     string
		want     string
		notFound bool
	}{
		{"no answer", []string{silent}, "edge.test.", silent, false},
		{"no answer from either: the last asked", []string{silent, other}, "edge.test.", other, false},
		{"no such name", []string{live}, "missing.test.", live, true},
		{"no such name from the second", []string{silent, live}, "missing.test.", live, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewResolver(tc.servers)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
			defer cancel()
			_, err = r.LookupHost(ctx, tc.host)
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || dnsErr.Server != tc.want || !strings.Contains(err.Error(), " on "+tc.want+": ") {
				t.Fatalf("error %v (server %q), want it to name %s", err, serverOf(dnsErr), tc.want)
			}
			if notFound(err) != tc.notFound {
				t.Fatalf("notFound = %v, want %v: %v", notFound(err), tc.notFound, err)
			}
		})
	}
}

func serverOf(e *net.DNSError) string {
	if e == nil {
		return ""
	}
	return e.Server
}

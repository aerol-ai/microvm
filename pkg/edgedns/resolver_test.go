package edgedns

import (
	"context"
	"encoding/binary"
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
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			if reply {
				_, _ = pc.WriteTo(answer(t, buf[:n]), from)
			}
		}
	}()
	return pc.LocalAddr().String(), &asked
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
// all of it: the second server still answers before the deadline. Every
// lookup asks the dead one first, again and again, so a resolver that
// shares one round-robin over both fails here too.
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

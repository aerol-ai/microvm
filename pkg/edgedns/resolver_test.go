package edgedns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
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
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answer(t, buf[:n]), from)
		}
	}()
	return pc.LocalAddr().String()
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
			if _, err := r.LookupHost(ctx, "missing.test."); !notFound(err) {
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

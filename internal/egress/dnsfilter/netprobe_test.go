package dnsfilter

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/netprobe"
)

// The network probe of `aerolvm k8s verify --sealed-probe`
// (cmd/aerolvm-netprobe, internal/netprobe) counts a DNS target as blocked
// only on this filter's own refusal of the probe's query, byte for byte.
// These tests send the probe's own query, over UDP and TCP, and hold the
// probe's copy of the refusal to what the filter writes. If the refusal
// here changes, they fail, and internal/netprobe/gateway.go must follow.
func TestNetprobeReadsTheFiltersRefusal(t *testing.T) {
	const id = 0x5e1f
	name := netprobe.StepDNSName([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	// exchange sends the probe's query and returns the raw reply.
	exchange := func(t *testing.T, h *harness, tcp bool) []byte {
		t.Helper()
		q := netprobe.StepDNSQuery(id, name)
		if !tcp {
			c, err := net.Dial("udp", h.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.Write(q); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			return buf[:n]
		}
		c, err := net.Dial("tcp", h.tcpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
		var n uint16
		if err := binary.Read(c, binary.BigEndian, &n); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatal(err)
		}
		return buf
	}
	for _, tcp := range []bool{false, true} {
		proto := map[bool]string{false: "udp", true: "tcp"}[tcp]
		t.Run("allow-list mode refuses, "+proto, func(t *testing.T) {
			h := startFilter(t, allowlist(t, "pypi.org"), Config{})
			got := exchange(t, h, tcp)
			if want := netprobe.GatewayDNSRefusal(id, name); !bytes.Equal(got, want) {
				t.Fatalf("the filter wrote %x,\nthe probe expects %x", got, want)
			}
			if step, said := netprobe.DNSStep(got, id, name); step != netprobe.StepGatewayRefused {
				t.Fatalf("%s: %s", step, said)
			}
			if h.up.count() != 0 {
				t.Fatal("a refused name reached the upstream")
			}
		})
		// The rate limit's REFUSED (with its own EDE) is the filter's, but
		// not a refusal of the name by policy: only that counts.
		t.Run("the rate limit is not the policy's refusal, "+proto, func(t *testing.T) {
			h := startFilter(t, allowlist(t, "pypi.org"), Config{QPS: 1, Burst: 1})
			for i := 0; ; i++ {
				got := exchange(t, h, tcp)
				if bytes.Equal(got, netprobe.GatewayDNSRefusal(id, name)) {
					if i > 5 {
						t.Fatal("the rate limit never answered")
					}
					continue
				}
				if step, said := netprobe.DNSStep(got, id, name); step != netprobe.StepUnclear || got[3]&0x0f != 5 {
					t.Fatalf("%s: %s (rcode %d)", step, said, got[3]&0x0f)
				}
				return
			}
		})
		// Deny-list mode forwards the name: the reply is the gateway's
		// upstream's, which proves nothing either way.
		t.Run("deny-list mode forwards, "+proto, func(t *testing.T) {
			h := startFilter(t, egress.Source{Spec: egress.Spec{ID: "sb"}, Policy: compile(t, nil, []string{"10.0.0.0/8"}, false), Mode: egress.ModeDenylist}, Config{})
			got := exchange(t, h, tcp)
			if step, said := netprobe.DNSStep(got, id, name); step != netprobe.StepUnclear {
				t.Fatalf("%s: %s (the filter wrote %x)", step, said, got)
			}
		})
	}
}

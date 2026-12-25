package routedns

import (
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// The owner route asks in its own zone, and the responder answers that zone
// only from the owner table, with a sandbox's own address. So the owner
// route never dials a loopback or node-internal address, and never gets an
// ingress-zone answer, whatever Host a request carries.
func TestOwnerZoneAnswersOnlySandboxAddresses(t *testing.T) {
	r := newTestResponder()
	r.Owner.Set("sb1.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 2280})
	r.Owner.Set("sb1-8080.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 8080})
	// Owner-table rows that are not a sandbox's own address.
	for host, ip := range map[string]string{
		"lo-8080.sandbox.test":    "127.0.0.5",
		"ll-8080.sandbox.test":    "169.254.10.20",
		"zero-8080.sandbox.test":  "0.0.0.0",
		"mcast-8080.sandbox.test": "224.0.0.1",
		"v6lo-8080.sandbox.test":  "::1",
	} {
		r.Owner.Set(host, OwnerTarget{IP: net.ParseIP(ip), Port: 8080})
	}
	// Placements this node routes as an ingress: they answer loopback
	// (owner == self) or another node's address.
	r.Ingress.Replace([]cluster.Placement{
		{SandboxID: "sb1", OwnerNodeID: "self", OwnerDataPlaneHost: "10.9.0.1", PublicTraffic: true},
		{SandboxID: "sb2", OwnerNodeID: "node-b", OwnerDataPlaneHost: "10.9.0.2", PublicTraffic: true, ExposedPorts: map[int]string{8080: "http"}},
	}, testDomain)
	addr, _ := startResponder(t, r)

	cases := []struct {
		name  string
		qname string
		wantA string
	}{
		{"a sandbox host", "sb1.sandbox.test." + OwnerZone, "10.0.0.5"},
		{"a sandbox port host", "sb1-8080.sandbox.test." + OwnerZone, "10.0.0.5"},
		{"a loopback row", "lo-8080.sandbox.test." + OwnerZone, ""},
		{"a link-local row", "ll-8080.sandbox.test." + OwnerZone, ""},
		{"an unspecified row", "zero-8080.sandbox.test." + OwnerZone, ""},
		{"a multicast row", "mcast-8080.sandbox.test." + OwnerZone, ""},
		{"an IPv6 loopback row", "v6lo-8080.sandbox.test." + OwnerZone, ""},
		// Names of the other zone, carried inside the owner zone.
		{"an ingress name of this node's sandbox", "sb1.sandbox.test." + IngressZone + "." + OwnerZone, ""},
		{"an ingress name of another node's sandbox", "sb2-8080.sandbox.test." + IngressZone + "." + OwnerZone, ""},
		{"an unknown platform ingress name", "nope-8080.sandbox.test." + IngressZone + "." + OwnerZone, ""},
		{"the probe name", ProbeName + "." + OwnerZone, ""},
		// Outside both zones: no route asks these.
		{"a bare host", "sb1.sandbox.test", ""},
		{"the owner zone itself", OwnerZone, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := query(t, addr, tc.qname, dns.TypeA)
			got := aOf(in)
			if got != tc.wantA {
				t.Fatalf("%s: A %q (rcode %s), want %q", tc.qname, got, dns.RcodeToString[in.Rcode], tc.wantA)
			}
			if tc.wantA == "" && in.Rcode != dns.RcodeNameError {
				t.Fatalf("%s: rcode %s, want NXDOMAIN (the router)", tc.qname, dns.RcodeToString[in.Rcode])
			}
			if ip := net.ParseIP(got); ip != nil && !sandboxAddress(ip) {
				t.Fatalf("%s: answered %s, not a sandbox address", tc.qname, got)
			}
		})
	}

	// The ingress zone still answers the SNI route as before: loopback for
	// this node's sandbox (tls-mux's route 0 takes that), the owner's
	// address for another node's.
	for qname, want := range map[string]string{
		"sb1.sandbox.test." + IngressZone:      "127.0.0.2",
		"sb2-8080.sandbox.test." + IngressZone: "10.9.0.2",
		ProbeName:                              ProbeIP,
	} {
		if got := aOf(query(t, addr, qname, dns.TypeA)); got != want {
			t.Fatalf("%s: A %q, want %q", qname, got, want)
		}
	}
}

func TestSandboxAddress(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.0.0.5": true, "172.17.0.2": true, "192.168.1.9": true, "203.0.113.7": true, "fd00::5": true,
		"127.0.0.1": false, "127.0.0.5": false, "::1": false, "169.254.10.20": false, "fe80::1": false,
		"0.0.0.0": false, "::": false, "224.0.0.1": false, "ff02::1": false, "ff01::1": false,
	} {
		if got := sandboxAddress(net.ParseIP(ip)); got != want {
			t.Fatalf("sandboxAddress(%s) = %v, want %v", ip, got, want)
		}
	}
	if sandboxAddress(nil) {
		t.Fatal("sandboxAddress(nil) = true")
	}
}

package edgedns

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// goodReport is a report the cell for sandboxes.bank.example.com takes.
func goodReport() Report {
	return Report{
		Domain:           "sandboxes.bank.example.com",
		Addresses:        []string{"34.120.7.10", "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"},
		DNS:              DNSState{Status: DNSStatusTrue, Reason: "Pointed", Message: "sandboxes.bank.example.com and *.sandboxes.bank.example.com point at the edge"},
		CertNotAfterUnix: 1798761600,
	}
}

// The cell takes a report only for its own domain, with addresses Aerol
// may point a public name at, a DNS state it can read, and nothing past
// the caps. Each refusal says why.
func TestReportCheck(t *testing.T) {
	// The last entry is Aerol's own load balancer, in a zone the cell takes.
	denied, err := ParseDenied("SB_CLUSTER_EDGE_DENY", "44.200.0.0/16, 2600:1f18::/32, 3.4.5.6, ::ffff:52.94.0.0/112, aerol.cloud, k8s-aerol-edge-9z.elb.us-east-1.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	// The load balancer zones this cell takes host names under.
	hostZones := []string{"elb.us-east-1.amazonaws.com", "example.net", "notaerol.cloud"}
	const recorded = "sandboxes.bank.example.com"
	for _, tc := range []struct {
		name   string
		change func(*Report)
		want   []string // the canonical addresses
		err    string
	}{
		{name: "a good report", want: []string{"34.120.7.10", "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"}},
		{name: "no address yet", change: func(r *Report) { r.Addresses = nil }, want: []string{}},
		{name: "names and addresses made canonical, sorted, once each", change: func(r *Report) {
			r.Domain = "Sandboxes.Bank.Example.com."
			r.Addresses = []string{" LB.Example.net. ", "::ffff:34.120.7.10", "2600:1f14::5", "34.120.7.10", "lb.example.net"}
		}, want: []string{"2600:1f14::5", "34.120.7.10", "lb.example.net"}},
		{name: "another domain", change: func(r *Report) { r.Domain = "sandboxes.other.example.com" }, err: `domain "sandboxes.other.example.com" is not this cell's domain`},
		{name: "a parent of the domain", change: func(r *Report) { r.Domain = "bank.example.com" }, err: "is not this cell's domain"},
		{name: "too many addresses", change: func(r *Report) {
			r.Addresses = nil
			for i := range MaxReportAddresses + 1 {
				r.Addresses = append(r.Addresses, netip.AddrFrom4([4]byte{34, 120, 7, byte(i + 1)}).String())
			}
		}, err: "9 addresses, at most 8"},
		{name: "a private address", change: func(r *Report) { r.Addresses = []string{"10.0.0.5"} }, err: "10.0.0.5 is not a public address"},
		{name: "a private IPv6 address", change: func(r *Report) { r.Addresses = []string{"fd00::5"} }, err: "fd00::5 is not a public address"},
		{name: "loopback", change: func(r *Report) { r.Addresses = []string{"127.0.0.1"} }, err: "is not a public address"},
		{name: "loopback, IPv4-mapped", change: func(r *Report) { r.Addresses = []string{"::ffff:127.0.0.1"} }, err: "127.0.0.1 is not a public address"},
		{name: "link-local (the metadata endpoint)", change: func(r *Report) { r.Addresses = []string{"169.254.169.254"} }, err: "is not a public address"},
		{name: "IPv6 link-local", change: func(r *Report) { r.Addresses = []string{"fe80::1"} }, err: "is not a public address"},
		{name: "an address with a zone", change: func(r *Report) { r.Addresses = []string{"fe80::1%eth0"} }, err: "has a zone"},
		{name: "unspecified", change: func(r *Report) { r.Addresses = []string{"0.0.0.0"} }, err: "is not a public address"},
		{name: "multicast", change: func(r *Report) { r.Addresses = []string{"224.0.0.1"} }, err: "is not a public address"},
		{name: "shared address space (CGNAT)", change: func(r *Report) { r.Addresses = []string{"100.64.1.1"} }, err: "is not a public address"},
		{name: "documentation", change: func(r *Report) { r.Addresses = []string{"203.0.113.9"} }, err: "is not a public address"},
		{name: "IPv6 documentation", change: func(r *Report) { r.Addresses = []string{"2001:db8::1"} }, err: "is not a public address"},
		{name: "NAT64", change: func(r *Report) { r.Addresses = []string{"64:ff9b::a00:5"} }, err: "is not a public address"},
		{name: "reserved", change: func(r *Report) { r.Addresses = []string{"250.1.2.3"} }, err: "is not a public address"},
		{name: "an Aerol range", change: func(r *Report) { r.Addresses = []string{"44.200.9.9"} }, err: "44.200.9.9 is in a range no edge may use"},
		{name: "an Aerol IPv6 range", change: func(r *Report) { r.Addresses = []string{"2600:1f18::9"} }, err: "is in a range no edge may use"},
		{name: "an Aerol address", change: func(r *Report) { r.Addresses = []string{"3.4.5.6"} }, err: "3.4.5.6 is in a range no edge may use"},
		{name: "an Aerol address, IPv4-mapped", change: func(r *Report) { r.Addresses = []string{"::ffff:3.4.5.6"} }, err: "3.4.5.6 is in a range no edge may use"},
		// The deny list names this range IPv4-mapped: it still holds.
		{name: "in an Aerol range denied IPv4-mapped", change: func(r *Report) { r.Addresses = []string{"52.94.7.7"} }, err: "52.94.7.7 is in a range no edge may use"},
		{name: "in an Aerol range denied IPv4-mapped, IPv4-mapped", change: func(r *Report) { r.Addresses = []string{"::ffff:52.94.7.7"} }, err: "52.94.7.7 is in a range no edge may use"},
		{name: "6to4, with a private address inside", change: func(r *Report) { r.Addresses = []string{"2002:a00:5::1"} }, err: "is not a public address"},
		{name: "6to4, with an Aerol address inside", change: func(r *Report) { r.Addresses = []string{"2002:2cc8:101::1"} }, err: "is not a public address"},
		{name: "the 6to4 relay range", change: func(r *Report) { r.Addresses = []string{"192.88.99.1"} }, err: "is not a public address"},
		{name: "IPv6 site-local", change: func(r *Report) { r.Addresses = []string{"fec0::1"} }, err: "is not a public address"},
		// An IPv4 address in a form the address parser does not take must
		// not pass as a host name.
		{name: "an Aerol address with a trailing dot", change: func(r *Report) { r.Addresses = []string{"44.200.1.1."} }, err: "neither an IP address nor a full DNS name"},
		{name: "a private address with a trailing dot", change: func(r *Report) { r.Addresses = []string{"10.0.0.5."} }, err: "neither an IP address nor a full DNS name"},
		{name: "loopback with a trailing dot", change: func(r *Report) { r.Addresses = []string{"127.0.0.1."} }, err: "neither an IP address nor a full DNS name"},
		{name: "the metadata endpoint with a trailing dot", change: func(r *Report) { r.Addresses = []string{"169.254.169.254."} }, err: "neither an IP address nor a full DNS name"},
		{name: "an address in octal", change: func(r *Report) { r.Addresses = []string{"010.0.0.5"} }, err: "neither an IP address nor a full DNS name"},
		{name: "an address in hex", change: func(r *Report) { r.Addresses = []string{"0x2c.0xc8.1.1"} }, err: "neither an IP address nor a full DNS name"},
		{name: "an address in short form", change: func(r *Report) { r.Addresses = []string{"44.13107457"} }, err: "neither an IP address nor a full DNS name"},
		{name: "digit labels before the last", change: func(r *Report) { r.Addresses = []string{"10.0.0.5.lb.example.net"} }, want: []string{"10.0.0.5.lb.example.net"}},
		{name: "a name in an Aerol zone", change: func(r *Report) { r.Addresses = []string{"api.aerol.cloud"} }, err: "api.aerol.cloud is in a zone no edge may use"},
		{name: "an Aerol zone itself", change: func(r *Report) { r.Addresses = []string{"Aerol.Cloud."} }, err: "aerol.cloud is in a zone no edge may use"},
		{name: "a name that only ends like an Aerol zone", change: func(r *Report) { r.Addresses = []string{"lb.notaerol.cloud"} }, want: []string{"lb.notaerol.cloud"}},
		// A host name only under a load balancer zone the cell takes: the
		// customer runs no DNS there, so the name cannot move to Aerol's
		// machines after the check.
		{name: "Aerol's own load balancer in a listed zone", change: func(r *Report) { r.Addresses = []string{"K8s-Aerol-Edge-9z.elb.us-east-1.amazonaws.com."} }, err: "k8s-aerol-edge-9z.elb.us-east-1.amazonaws.com is in a zone no edge may use"},
		{name: "a name under no listed zone", change: func(r *Report) { r.Addresses = []string{"44-200-1-1.sslip.io"} }, err: "host name 44-200-1-1.sslip.io is not under a load balancer zone this cell takes"},
		{name: "a listed zone itself", change: func(r *Report) { r.Addresses = []string{"Example.net."} }, err: "host name example.net is not under a load balancer zone"},
		{name: "a name that only ends like a listed zone", change: func(r *Report) { r.Addresses = []string{"lb.notexample.net"} }, err: "is not under a load balancer zone"},
		{name: "a load balancer in another region", change: func(r *Report) { r.Addresses = []string{"k8s-edge-1a2b.elb.eu-west-1.amazonaws.com"} }, err: "is not under a load balancer zone"},
		{name: "the domain itself", change: func(r *Report) { r.Addresses = []string{recorded} }, err: "is under the edge's own domain"},
		{name: "a name under the domain", change: func(r *Report) { r.Addresses = []string{"lb.sandboxes.bank.example.com"} }, err: "is under the edge's own domain"},
		{name: "a special-use name", change: func(r *Report) { r.Addresses = []string{"gw.svc.cluster.local"} }, err: "special-use"},
		{name: "localhost", change: func(r *Report) { r.Addresses = []string{"edge.localhost"} }, err: "special-use"},
		{name: "a private-use name", change: func(r *Report) { r.Addresses = []string{"lb.corp.internal"} }, err: "special-use"},
		{name: "a reverse name", change: func(r *Report) { r.Addresses = []string{"5.0.0.10.in-addr.arpa"} }, err: "special-use"},
		{name: "a single label", change: func(r *Report) { r.Addresses = []string{"edge"} }, err: "neither an IP address nor a full DNS name"},
		{name: "not a name", change: func(r *Report) { r.Addresses = []string{"lb example.net"} }, err: "neither an IP address nor a full DNS name"},
		{name: "a URL", change: func(r *Report) { r.Addresses = []string{"https://lb.example.net"} }, err: "neither an IP address nor a full DNS name"},
		{name: "an empty address", change: func(r *Report) { r.Addresses = []string{" "} }, err: "neither an IP address nor a full DNS name"},
		{name: "a name too long", change: func(r *Report) { r.Addresses = []string{strings.Repeat("a.", 127) + "net"} }, err: "neither an IP address nor a full DNS name"},
		{name: "a label too long", change: func(r *Report) { r.Addresses = []string{strings.Repeat("a", 64) + ".example.net"} }, err: "neither an IP address nor a full DNS name"},
		{name: "a label starting with a dash", change: func(r *Report) { r.Addresses = []string{"-lb.example.net"} }, err: "neither an IP address nor a full DNS name"},
		{name: "an empty label", change: func(r *Report) { r.Addresses = []string{"lb..example.net"} }, err: "neither an IP address nor a full DNS name"},
		{name: "a DNS status that is not one", change: func(r *Report) { r.DNS.Status = "true" }, err: `dns status "true" is not True, False or Unknown`},
		{name: "no DNS status", change: func(r *Report) { r.DNS = DNSState{} }, err: "dns status"},
		{name: "DNS false", change: func(r *Report) { r.DNS = DNSState{Status: DNSStatusFalse, Reason: "WrongAddress"} }, want: []string{"34.120.7.10", "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"}},
		{name: "a reason that is not a key", change: func(r *Report) { r.DNS.Reason = "Pointed At" }, err: "dns reason"},
		{name: "a reason too long", change: func(r *Report) { r.DNS.Reason = strings.Repeat("A", maxReportReason+1) }, err: "dns reason"},
		{name: "a message too long", change: func(r *Report) { r.DNS.Message = strings.Repeat("x", maxReportMessage+1) }, err: "dns message"},
		{name: "a message with a control character", change: func(r *Report) { r.DNS.Message = "ok\x1b[2J" }, err: "dns message"},
		{name: "a message with a bidi control", change: func(r *Report) { r.DNS.Message = "ok \u202eeurt" }, err: "dns message"},
		{name: "a message with a zero-width space", change: func(r *Report) { r.DNS.Message = "o\u200bk" }, err: "dns message"},
		{name: "a message in another script", change: func(r *Report) { r.DNS.Message = "Ελέγχθηκε: ok" }, want: []string{"34.120.7.10", "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"}},
		{name: "a message that is not UTF-8", change: func(r *Report) { r.DNS.Message = "\xff" }, err: "dns message"},
		{name: "no certificate yet", change: func(r *Report) { r.CertNotAfterUnix = 0 }, want: []string{"34.120.7.10", "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"}},
		{name: "a certificate time before 1970", change: func(r *Report) { r.CertNotAfterUnix = -1 }, err: "is not a certificate's time"},
		{name: "a certificate time past 9999", change: func(r *Report) { r.CertNotAfterUnix = maxCertNotAfter + 1 }, err: "is not a certificate's time"},
		// The operator orders its reports; the leader reads the order.
		{name: "a generation", change: func(r *Report) { r.Generation = 42 }, want: []string{"34.120.7.10", "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodReport()
			if tc.change != nil {
				tc.change(&r)
			}
			got, err := r.Check(Rules{Domain: recorded, Denied: denied, HostZones: hostZones})
			if tc.err != "" {
				if !errors.Is(err, ErrReportInvalid) || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want ErrReportInvalid with %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Domain != recorded || !slices.Equal(got.Addresses, tc.want) || got.DNS != r.DNS || got.CertNotAfterUnix != r.CertNotAfterUnix || got.Generation != r.Generation {
				t.Fatalf("Check = %+v, want domain %q, addresses %q and the rest as sent", got, recorded, tc.want)
			}
		})
	}
}

// A cell with no host zones takes IP addresses only.
func TestReportCheckIPAddressesOnly(t *testing.T) {
	r := goodReport()
	r.Addresses = []string{"34.120.7.10", "2600:1f14::5"}
	ipOnly := Rules{Domain: "sandboxes.bank.example.com"}
	if got, err := r.Check(ipOnly); err != nil || !slices.Equal(got.Addresses, []string{"2600:1f14::5", "34.120.7.10"}) {
		t.Fatalf("Check = %+v, %v; want the two addresses", got, err)
	}
	r.Addresses = append(r.Addresses, "k8s-aerolvm-edge-1a2b.elb.us-east-1.amazonaws.com")
	if _, err := r.Check(ipOnly); !errors.Is(err, ErrReportInvalid) || !strings.Contains(err.Error(), "this cell takes IP addresses only") {
		t.Fatalf("a host name on a cell with no host zones: %v", err)
	}
}

// The host zones the fleet manager sets: DNS zones of two labels at least,
// in canonical form, and an entry that is not one is refused by name.
func TestParseHostZones(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      []string
		err       string
	}{
		{name: "empty", raw: " , "},
		{name: "made canonical", raw: "ELB.us-east-1.AmazonAWS.com., example.net", want: []string{"elb.us-east-1.amazonaws.com", "example.net"}},
		{name: "a top-level domain", raw: "elb.us-east-1.amazonaws.com,com", err: `SB_X: "com" is a single label`},
		{name: "a special-use zone", raw: "svc.cluster.local", err: `SB_X: "svc.cluster.local" is a special-use name`},
		{name: "not a zone", raw: "elb amazonaws.com", err: `SB_X: "elb amazonaws.com" is not a DNS zone`},
		{name: "an address", raw: "10.0.0.5", err: `SB_X: "10.0.0.5" is not a DNS zone`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseHostZones("SB_X", tc.raw)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("ParseHostZones = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// Check leaves the report it was called on as it was: the handler keeps
// only what Check returns.
func TestReportCheckCopies(t *testing.T) {
	r := goodReport()
	r.Addresses = []string{"LB.example.net", "34.120.7.10"}
	if _, err := r.Check(Rules{Domain: "sandboxes.bank.example.com", HostZones: []string{"example.net"}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Addresses, []string{"LB.example.net", "34.120.7.10"}) {
		t.Fatalf("Check changed its input: %q", r.Addresses)
	}
}

// The deny list the fleet manager sets: CIDRs, single addresses and DNS
// zones, and an entry that is none of them is refused by name.
func TestParseDenied(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      Denied
		err       string
	}{
		{name: "empty", raw: " , "},
		{name: "each kind", raw: "44.200.1.0/16, 3.4.5.6, ::ffff:3.4.5.7, 2600:1f18::/32, 2600:1f18::9, Aerol.Cloud., rt",
			want: Denied{
				Prefixes: []netip.Prefix{netip.MustParsePrefix("44.200.0.0/16"), netip.MustParsePrefix("3.4.5.6/32"), netip.MustParsePrefix("3.4.5.7/32"), netip.MustParsePrefix("2600:1f18::/32"), netip.MustParsePrefix("2600:1f18::9/128")},
				Zones:    []string{"aerol.cloud", "rt"},
			}},
		{name: "a /0", raw: "0.0.0.0/0", err: `SB_X: "0.0.0.0/0" would deny every address`},
		{name: "an IPv6 /0", raw: "::/0", err: "would deny every address"},
		{name: "an address with a zone", raw: "fe80::1%eth0", err: "has a zone"},
		{name: "not anything", raw: "44.200.0.0/16,not a zone", err: `SB_X: "not a zone" is not a CIDR, an address or a DNS zone`},
		// Check unmaps each address, so a mapped range is kept as IPv4.
		{name: "an IPv4-mapped range", raw: "::ffff:3.4.0.0/112, ::ffff:3.5.6.7/128",
			want: Denied{Prefixes: []netip.Prefix{netip.MustParsePrefix("3.4.0.0/16"), netip.MustParsePrefix("3.5.6.7/32")}}},
		{name: "an IPv4-mapped range wider than the mapped range", raw: "::ffff:3.4.0.0/80", err: `"::ffff:3.4.0.0/80" is wider than the IPv4-mapped range`},
		{name: "every IPv4 address, mapped", raw: "::ffff:0.0.0.0/96", err: "would deny every address"},
		{name: "an address with a trailing dot", raw: "44.200.1.1.", err: `"44.200.1.1." is not a CIDR, an address or a DNS zone`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseDenied("SB_X", tc.raw)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Prefixes, tc.want.Prefixes) || !slices.Equal(got.Zones, tc.want.Zones) {
				t.Fatalf("ParseDenied = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The recorded domain: a full public DNS name.
func TestValidDomain(t *testing.T) {
	for _, tc := range []struct {
		d   string
		err string
	}{
		{d: "sandboxes.bank.example.com"},
		{d: "Sandboxes.Bank.Example.com."},
		{d: "acme.aerol.cloud"},
		{d: "", err: "is not a DNS name"},
		{d: "bank", err: "is a single label"},
		{d: "sandboxes bank.com", err: "is not a DNS name"},
		{d: "*.bank.example.com", err: "is not a DNS name"},
		{d: "edge.cluster.local", err: "special-use"},
		{d: "edge.internal", err: "special-use"},
		{d: "10.0.0.5.", err: "is not a DNS name"},
	} {
		err := ValidDomain(tc.d)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("ValidDomain(%q) = %v, want %q", tc.d, err, tc.err)
		}
	}
}

package edgedns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// fakeResolver answers from maps, as a DNS server would: a name in cnames
// has that canonical name, a name in hosts has those addresses, and any
// other name does not exist. Every name it is asked must be rooted (end in
// a dot), as Check sends them.
type fakeResolver struct {
	hosts  map[string][]string
	cnames map[string]string
	errs   map[string]error
}

func unroot(h string) string {
	if !strings.HasSuffix(h, ".") {
		panic("asked for " + h + ", which is not rooted")
	}
	return strings.TrimSuffix(h, ".")
}

func (f fakeResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	h = unroot(h)
	if err := f.errs[h]; err != nil {
		return nil, err
	}
	if c, ok := f.cnames[h]; ok {
		h = strings.TrimSuffix(c, ".")
	}
	if ips, ok := f.hosts[h]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func (f fakeResolver) LookupCNAME(_ context.Context, h string) (string, error) {
	h = unroot(h)
	if err := f.errs[h]; err != nil {
		return "", err
	}
	if c, ok := f.cnames[h]; ok {
		return c, nil
	}
	if _, ok := f.hosts[h]; ok {
		return h + ".", nil
	}
	return "", &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

const (
	domain = "sbx.example.com"
	probe  = "aerolvm-dns-check-abc"
	lb     = "k8s-aerolvm-gw-1234.elb.eu-west-1.amazonaws.com"
)

var wild = probe + "." + domain

// The DNS check table (plan Phase 6 item 2, ER15): matches, an old address,
// a proxy in front and no answer, with the edges around them.
func TestCheck(t *testing.T) {
	lbIPs := []string{"198.51.100.10", "198.51.100.11"}
	timeout := &net.DNSError{Err: "i/o timeout", Name: domain, IsTimeout: true}
	for _, tc := range []struct {
		name       string
		r          fakeResolver
		domain     string
		edge       []string
		known, ok  bool
		reason     string
		msg        []string
		notInMsg   []string
		probeLabel string
		opts       Options
	}{
		{name: "A records on the load balancer's addresses",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: lbIPs, wild: {"198.51.100.11"}}},
			edge:  []string{lb},
			known: true, ok: true, reason: OnEdge, msg: []string{domain + " and *." + domain + " point at the edge's load balancer (CNAME " + lb + ")"}},
		{name: "CNAMEs to the load balancer's name, whatever its addresses read now",
			// A load balancer's name answers with its healthy zones only: the
			// name's own addresses may differ from a lookup a moment later.
			r: fakeResolver{hosts: map[string][]string{lb: {"198.51.100.10"}, "elsewhere": {"198.51.100.99"}},
				cnames: map[string]string{domain: lb + ".", wild: strings.ToUpper(lb) + "."}},
			edge:  []string{lb},
			known: true, ok: true, reason: OnEdge},
		{name: "a load balancer with an IP address only (GKE, AKS)",
			r:     fakeResolver{hosts: map[string][]string{domain: {"203.0.113.5"}, wild: {"203.0.113.5"}}},
			edge:  []string{"203.0.113.5"},
			known: true, ok: true, reason: OnEdge, msg: []string{"(A/AAAA 203.0.113.5)"}},
		{name: "names written in another case, with trailing dots, and an IPv4-mapped answer",
			r:      fakeResolver{hosts: map[string][]string{domain: {"::ffff:203.0.113.5"}, wild: {"203.0.113.5"}}},
			domain: "SBX.Example.com.",
			edge:   []string{" 203.0.113.5 ", ""},
			known:  true, ok: true, reason: OnEdge},
		{name: "an old load balancer's address",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"203.0.113.9"}, wild: {"203.0.113.9"}}},
			edge:  []string{lb},
			known: true, reason: WrongAddress,
			msg: []string{domain + " resolves to 203.0.113.9; *." + domain + " resolves to 203.0.113.9; expected the edge's load balancer, CNAME " + lb + " (198.51.100.10, 198.51.100.11). If those addresses are not the edge",
				"a proxy in front, which breaks SSH and TCP ports), point " + domain + " and *." + domain + " at the load balancer; if they reach the edge for some clients", "edge.dnsCheck.alsoAccept"}},
		{name: "a proxy in front (Cloudflare's orange cloud)",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"104.16.2.1", "104.16.1.1"}, wild: {"104.16.1.1"}}},
			edge:  []string{lb},
			known: true, reason: WrongAddress, msg: []string{domain + " resolves to 104.16.1.1, 104.16.2.1;", "a proxy in front"}},
		{name: "one address of two is not the edge's",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"198.51.100.10", "203.0.113.9"}, wild: lbIPs}},
			edge:  []string{lb},
			known: true, reason: WrongAddress, msg: []string{domain + " resolves to 203.0.113.9;"}, notInMsg: []string{"*." + domain + " resolves"}},
		{name: "no answer for either name",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs}},
			edge:  []string{lb},
			known: true, reason: NoRecord, msg: []string{"no record for " + domain + " and *." + domain + "; point"}},
		{name: "the wildcard is missing",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: lbIPs}},
			edge:  []string{lb},
			known: true, reason: NoRecord, msg: []string{"no record for *." + domain + ";"}},
		{name: "a name with no addresses counts as no record",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: lbIPs, wild: {}}},
			edge:  []string{lb},
			known: true, reason: NoRecord, msg: []string{"no record for *." + domain}},
		{name: "one name missing and one on the wrong address",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"203.0.113.9"}}},
			edge:  []string{lb},
			known: true, reason: WrongAddress, msg: []string{"no record for *." + domain + "; " + domain + " resolves to 203.0.113.9"}},
		{name: "a lookup that times out cannot tell",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, wild: lbIPs}, errs: map[string]error{domain: timeout}},
			edge:  []string{lb},
			known: false, reason: LookupFailed, msg: []string{"cannot look up " + domain + " ("}},
		{name: "a missing record wins over a lookup that could not ask",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs}, errs: map[string]error{domain: timeout}},
			edge:  []string{lb},
			known: true, reason: NoRecord, msg: []string{"no record for *." + domain}},
		{name: "no load balancer address yet",
			edge:  nil,
			known: false, reason: NoEdgeAddress, msg: []string{"has no address yet"}},
		{name: "only empty load balancer entries",
			edge:  []string{" ", ""},
			known: false, reason: NoEdgeAddress},
		{name: "the load balancer's name does not resolve, but the records name it",
			r:     fakeResolver{cnames: map[string]string{domain: lb, wild: lb}},
			edge:  []string{lb},
			known: true, ok: true, reason: OnEdge},
		{name: "the load balancer's name does not resolve and the records are addresses",
			r:     fakeResolver{hosts: map[string][]string{domain: lbIPs, wild: lbIPs}, errs: map[string]error{lb: errors.New("server misbehaving")}},
			edge:  []string{lb},
			known: false, reason: LookupFailed, msg: []string{"cannot look up the edge's load balancer " + lb + " (server misbehaving), so " + domain + " and *." + domain + " cannot be compared"}},
		{name: "an answer that is not an address is not the edge's",
			r:     fakeResolver{hosts: map[string][]string{domain: {"not-an-ip"}, wild: {"203.0.113.5"}}},
			edge:  []string{"203.0.113.5"},
			known: true, reason: WrongAddress, msg: []string{domain + " resolves to not-an-ip"}},
		{name: "a hostname and an address both published",
			r:     fakeResolver{hosts: map[string][]string{lb: {"198.51.100.10"}, domain: {"203.0.113.5"}, wild: {"198.51.100.10"}}},
			edge:  []string{lb, "203.0.113.5"},
			known: true, ok: true, reason: OnEdge, msg: []string{"(CNAME " + lb + "; A/AAAA 203.0.113.5)"}},
		// A DNS that cannot see public names (review of #1940, P2-2).
		{name: "a DNS firewall: the load balancer's own name does not resolve either",
			edge:  []string{lb},
			known: false, reason: EdgeNameNotFound,
			msg: []string{"the edge's load balancer name " + lb + " does not resolve from this DNS", "cannot tell whether " + domain + " and *." + domain,
				"edge.dnsCheck.nameservers"}},
		{name: "the load balancer has an address too: a missing record is known",
			edge:  []string{lb, "198.51.100.10"},
			known: true, reason: NoRecord},
		{name: "the load balancer's name resolves to nothing",
			r:     fakeResolver{hosts: map[string][]string{lb: {}, domain: lbIPs, wild: lbIPs}},
			edge:  []string{lb},
			known: false, reason: LookupFailed, msg: []string{"cannot look up the edge's load balancer " + lb + " (no addresses)"}},
		{name: "split horizon: private answers and a public load balancer cannot tell",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"10.0.12.34"}, wild: {"10.0.12.34", "fd00::7"}}},
			edge:  []string{lb},
			known: false, reason: PrivateAnswer,
			msg: []string{domain + " resolves to 10.0.12.34; *." + domain + " resolves to 10.0.12.34, fd00::7: private addresses, while the edge's load balancer, CNAME " + lb + " (198.51.100.10, 198.51.100.11), is public",
				"edge.dnsCheck.nameservers", "edge.dnsCheck.alsoAccept"},
			notInMsg: []string{"point " + domain}},
		{name: "a shared (CGNAT) answer counts as private",
			r:     fakeResolver{hosts: map[string][]string{domain: {"100.64.1.2"}, wild: {"203.0.113.5"}}},
			edge:  []string{"203.0.113.5"},
			known: false, reason: PrivateAnswer},
		{name: "split horizon with its CIDR accepted",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"10.0.12.34"}, wild: {"10.0.12.35"}}},
			edge:  []string{lb},
			opts:  Options{AlsoAccept: []string{" 10.0.12.0/24 ", ""}},
			known: true, ok: true, reason: OnEdge},
		{name: "split horizon with its address accepted",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"10.0.12.34"}, wild: {"198.51.100.10"}}},
			edge:  []string{lb},
			opts:  Options{AlsoAccept: []string{"10.0.12.34"}},
			known: true, ok: true, reason: OnEdge},
		{name: "an internal load balancer accepted by name: its addresses and CNAMEs to it",
			r: fakeResolver{hosts: map[string][]string{lb: lbIPs, "internal-gw.elb.example": {"10.0.3.4"}, domain: {"10.0.3.4"}},
				cnames: map[string]string{wild: "Internal-GW.elb.example."}},
			edge:  []string{lb},
			opts:  Options{AlsoAccept: []string{"internal-gw.elb.example."}},
			known: true, ok: true, reason: OnEdge},
		{name: "with something accepted, a private answer outside it is known wrong",
			r:     fakeResolver{hosts: map[string][]string{lb: lbIPs, domain: {"10.9.9.9"}, wild: {"10.0.12.34"}}},
			edge:  []string{lb},
			opts:  Options{AlsoAccept: []string{"10.0.12.0/24", "gone.elb.example"}},
			known: true, reason: WrongAddress, msg: []string{domain + " resolves to 10.9.9.9;"}, notInMsg: []string{"*." + domain + " resolves"}},
		{name: "an internal load balancer: another private answer is known wrong",
			r:     fakeResolver{hosts: map[string][]string{domain: {"10.0.9.9"}, wild: {"10.0.1.5"}}},
			edge:  []string{"10.0.1.5"},
			known: true, reason: WrongAddress},
		{name: "DNS64: a synthesized AAAA with the well-known prefix is the IPv4 it carries",
			r:     fakeResolver{hosts: map[string][]string{domain: {"203.0.113.5", "64:ff9b::cb00:7105"}, wild: {"64:ff9b::203.0.113.5"}}},
			edge:  []string{"203.0.113.5"},
			known: true, ok: true, reason: OnEdge},
		{name: "DNS64 on the load balancer's own name too",
			r:     fakeResolver{hosts: map[string][]string{lb: {"198.51.100.10", "64:ff9b::c633:640a"}, domain: {"64:ff9b::c633:640a"}, wild: {"198.51.100.10"}}},
			edge:  []string{lb},
			known: true, ok: true, reason: OnEdge},
		{name: "DNS64 with the network's own prefix",
			r:     fakeResolver{hosts: map[string][]string{domain: {"2001:db8:122:344::cb00:7105"}, wild: {"2001:db8:122:344:cb:71:500:0"}}},
			edge:  []string{"203.0.113.5"},
			opts:  Options{NAT64: []netip.Prefix{netip.MustParsePrefix("2001:db8:122:344::/96"), netip.MustParsePrefix("2001:db8:122:344::/64")}},
			known: true, ok: true, reason: OnEdge},
		{name: "a DNS64 address under a prefix not named is not the edge",
			r:     fakeResolver{hosts: map[string][]string{domain: {"2001:db8:122:344::cb00:7105"}, wild: {"203.0.113.5"}}},
			edge:  []string{"203.0.113.5"},
			known: true, reason: WrongAddress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.domain
			if d == "" {
				d = domain
			}
			got := Check(context.Background(), tc.r, d, tc.edge, probe, tc.opts)
			if got.Known != tc.known || got.OK != tc.ok || got.Reason != tc.reason {
				t.Fatalf("Check = %+v, want known=%v ok=%v reason=%s", got, tc.known, tc.ok, tc.reason)
			}
			for _, want := range tc.msg {
				if !strings.Contains(got.Message, want) {
					t.Errorf("message %q lacks %q", got.Message, want)
				}
			}
			for _, not := range tc.notInMsg {
				if strings.Contains(got.Message, not) {
					t.Errorf("message %q has %q", got.Message, not)
				}
			}
		})
	}
}

// RFC 6052 section 2.4's own examples: 192.0.2.33 under each prefix length.
func TestNAT64Embedded(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	for _, tc := range []struct{ prefix, addr string }{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"},
		{"64:ff9b::/96", "64:ff9b::192.0.2.33"},
	} {
		got, ok := nat64Embedded(netip.MustParseAddr(tc.addr), netip.MustParsePrefix(tc.prefix))
		if !ok || got != v4 {
			t.Errorf("%s under %s = %v, %v; want %v", tc.addr, tc.prefix, got, ok, v4)
		}
	}
	for _, tc := range []struct{ prefix, addr string }{
		{"2001:db8::/80", "2001:db8::c000:221"}, // not a length RFC 6052 allows
		{"64:ff9b::/96", "2001:db8::1"},         // outside the prefix
		{"64:ff9b::/96", "192.0.2.33"},          // already IPv4
		{"192.0.2.0/24", "192.0.2.33"},          // an IPv4 prefix
	} {
		if got, ok := nat64Embedded(netip.MustParseAddr(tc.addr), netip.MustParsePrefix(tc.prefix)); ok {
			t.Errorf("%s under %s = %v; want no IPv4", tc.addr, tc.prefix, got)
		}
	}
}

// The _acme-challenge CNAME (ER15): it must end at the acme-dns account's
// fulldomain, as written, through any chain; a missing record, an old
// account's name or a TXT record put there by hand are told apart from a
// lookup that failed.
func TestCheckChallenge(t *testing.T) {
	const (
		full  = "d420c923-bbd7-4056-ab64-c3ca54c9b3cf.auth.acme-dns.example"
		chall = "_acme-challenge." + domain
	)
	for _, tc := range []struct {
		name      string
		r         fakeResolver
		domain    string
		full      string
		known, ok bool
		reason    string
		msg       string
	}{
		{name: "a CNAME to the account",
			r:     fakeResolver{cnames: map[string]string{chall: full + "."}},
			known: true, ok: true, reason: ChallengeOnAccount, msg: chall + " points at " + full + ", the acme-dns account"},
		{name: "the domain and the fulldomain as written in values and Secrets: upper case, rooted",
			r:      fakeResolver{cnames: map[string]string{chall: strings.ToUpper(full) + "."}},
			domain: "SBX.Example.com.", full: " " + strings.ToUpper(full) + ". ",
			known: true, ok: true, reason: ChallengeOnAccount},
		{name: "a canonical name without its trailing dot (the end of a chain)",
			r:     fakeResolver{cnames: map[string]string{chall: full}},
			known: true, ok: true, reason: ChallengeOnAccount},
		{name: "no record",
			known: true, reason: ChallengeNoRecord, msg: chall + " has no CNAME; point " + chall + " (CNAME) at " + full},
		{name: "a TXT or A record in place of the CNAME",
			r:     fakeResolver{hosts: map[string][]string{chall: {"192.0.2.7"}}},
			known: true, reason: ChallengeNoRecord},
		{name: "an empty answer",
			r:     fakeResolver{cnames: map[string]string{chall: ""}},
			known: true, reason: ChallengeNoRecord},
		{name: "an old account's name",
			r:     fakeResolver{cnames: map[string]string{chall: "0ld.auth.acme-dns.example."}},
			known: true, reason: ChallengeWrongTarget, msg: chall + " points at 0ld.auth.acme-dns.example, not at the acme-dns account; point"},
		{name: "a lookup that timed out",
			r:      fakeResolver{errs: map[string]error{chall: &net.DNSError{Err: "i/o timeout", Name: chall, IsTimeout: true}}},
			reason: LookupFailed, msg: "cannot look up " + chall + " (lookup " + chall + ": i/o timeout)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, f := cmpOr(tc.domain, domain), cmpOr(tc.full, full)
			got := CheckChallenge(context.Background(), tc.r, d, f)
			if got.Known != tc.known || got.OK != tc.ok || got.Reason != tc.reason || !strings.HasPrefix(got.Message, tc.msg) {
				t.Errorf("CheckChallenge = %+v, want known %v ok %v reason %s message %q…", got, tc.known, tc.ok, tc.reason, tc.msg)
			}
		})
	}
	if n := ChallengeName("SBX.Example.com."); n != chall {
		t.Errorf("ChallengeName = %q, want %q", n, chall)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// The wildcard's test name is new each time, so a record made for one
// fixed name cannot stand in for the wildcard.
func TestProbeLabel(t *testing.T) {
	a, b := ProbeLabel(), ProbeLabel()
	if a == b || !strings.HasPrefix(a, "aerolvm-dns-check-") || len(a) != len("aerolvm-dns-check-")+12 {
		t.Fatalf("ProbeLabel() = %q, %q", a, b)
	}
}

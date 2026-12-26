package edgedns

import (
	"slices"
	"strings"
	"testing"
)

// NewDNSState turns any condition into a DNS part that Check takes.
func TestNewDNSState(t *testing.T) {
	long := strings.Repeat("é", maxReportMessage) // 2 bytes each: the cut lands mid-rune
	for _, tc := range []struct {
		name                    string
		status, reason, message string
		want                    DNSState
	}{
		{"as it is", "True", "Pointed", "acme.aerol.cloud points at the edge", DNSState{Status: DNSStatusTrue, Reason: "Pointed", Message: "acme.aerol.cloud points at the edge"}},
		{"False", "False", "WrongAddress", "x", DNSState{Status: DNSStatusFalse, Reason: "WrongAddress", Message: "x"}},
		{"an unknown status", "Maybe", "", "", DNSState{Status: DNSStatusUnknown}},
		{"no status", "", "", "", DNSState{Status: DNSStatusUnknown}},
		{"a reason with other runes", "Unknown", "Lookup_Failed: timeout,2", "", DNSState{Status: DNSStatusUnknown, Reason: "LookupFailedtimeout2"}},
		{"a long reason", "Unknown", strings.Repeat("ab", 40), "", DNSState{Status: DNSStatusUnknown, Reason: strings.Repeat("ab", 32)}},
		{"control characters", "False", "R", "line one\nline two\tend\x00", DNSState{Status: DNSStatusFalse, Reason: "R", Message: "line one line two end "}},
		{"bad UTF-8", "False", "R", "a\xffb", DNSState{Status: DNSStatusFalse, Reason: "R", Message: "ab"}},
		{"format characters", "False", "R", "ok \u202eeurt\u200b", DNSState{Status: DNSStatusFalse, Reason: "R", Message: "ok  eurt "}},
		{"a long message", "False", "R", "x" + long, DNSState{Status: DNSStatusFalse, Reason: "R", Message: "x" + strings.Repeat("é", (maxReportMessage-1)/2)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := NewDNSState(tc.status, tc.reason, tc.message)
			if got != tc.want {
				t.Fatalf("NewDNSState = %+v, want %+v", got, tc.want)
			}
			if _, err := (Report{Domain: "acme.aerol.cloud", DNS: got}).Check(Rules{Domain: "acme.aerol.cloud"}); err != nil {
				t.Fatalf("Check refused what NewDNSState made: %v", err)
			}
		})
	}
}

// SortAddresses: IP addresses first, IPv4 before IPv6, each in address
// order, then host names in string order (#2234). The order is total:
// every order of the same list sorts to the same result, so the
// operator's cut at MaxReportAddresses is the same on every pass.
func TestSortAddresses(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		// A dual-stack NLB in 5 zones, as string order has it: the IPv4
		// addresses go first, so a cut at 8 drops IPv6 ones.
		{"a dual-stack NLB", []string{"2600:1f18::1", "2600:1f18::2", "2600:1f18::3", "2600:1f18::4", "2600:1f18::5", "3.4.5.1", "3.4.5.2", "3.4.5.3", "3.4.5.4", "3.4.5.5"},
			[]string{"3.4.5.1", "3.4.5.2", "3.4.5.3", "3.4.5.4", "3.4.5.5", "2600:1f18::1", "2600:1f18::2", "2600:1f18::3", "2600:1f18::4", "2600:1f18::5"}},
		// Address order, not string order: 9.x before 18.x, ::9 before ::10.
		{"address order", []string{"18.1.1.1", "9.9.9.9", "2600::10", "2600::9"}, []string{"9.9.9.9", "18.1.1.1", "2600::9", "2600::10"}},
		// Host names after every address, in string order, even one that
		// starts with a digit.
		{"host names last", []string{"lb.example.net", "2600::1", "1.lb.example.net", "34.120.7.10", "a.example"},
			[]string{"34.120.7.10", "2600::1", "1.lb.example.net", "a.example", "lb.example.net"}},
		// An IPv4-mapped address sorts as its IPv4 address, among the
		// IPv4 ones: the cell takes it as IPv4. Read as IPv6, it would
		// sort after 3.4.5.6 and could be cut. The same address written
		// two ways goes by its text.
		{"IPv4-mapped", []string{"2600::1", "3.4.5.6", "::ffff:1.1.1.1", "::ffff:4.4.4.4"}, []string{"::ffff:1.1.1.1", "3.4.5.6", "::ffff:4.4.4.4", "2600::1"}},
		{"one address written two ways", []string{"::ffff:3.4.5.6", "3.4.5.6"}, []string{"3.4.5.6", "::ffff:3.4.5.6"}},
		{"a zone after the same address", []string{"fe80::1%eth0", "fe80::1"}, []string{"fe80::1", "fe80::1%eth0"}},
		{"duplicates stay next to each other", []string{"3.4.5.6", "lb.example.net", "3.4.5.6"}, []string{"3.4.5.6", "3.4.5.6", "lb.example.net"}},
		{"none", []string{}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.Clone(tc.in)
			SortAddresses(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("SortAddresses(%q) = %q, want %q", tc.in, got, tc.want)
			}
			// Every rotation, and each reversed, sorts the same way.
			for i := range tc.in {
				for _, rev := range []bool{false, true} {
					p := append(slices.Clone(tc.in[i:]), tc.in[:i]...)
					if rev {
						slices.Reverse(p)
					}
					q := slices.Clone(p)
					SortAddresses(q)
					if !slices.Equal(q, tc.want) {
						t.Fatalf("SortAddresses(%q) = %q, want %q: the order is not total", p, q, tc.want)
					}
				}
			}
		})
	}
}

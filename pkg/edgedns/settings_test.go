package edgedns

import (
	"strings"
	"testing"
)

// The chart's edge.dnsCheck values, as the AerolCluster's annotations carry
// them: each read the same way by the operator and by verify, and an entry
// that cannot be used is refused by name.
func TestSettingsFrom(t *testing.T) {
	for _, tc := range []struct {
		name string
		ann  map[string]string
		want Settings
		key  string
		err  string
	}{
		{name: "nothing set: on, the pod's DNS, nothing more accepted", key: "||"},
		{name: "on, said so", ann: map[string]string{AnnotationCheck: "on"}, key: "||"},
		{name: "off", ann: map[string]string{AnnotationCheck: " off "}, want: Settings{Off: true}, key: "||"},
		{name: "every list, with spaces and empty entries",
			ann: map[string]string{AnnotationNameservers: "1.1.1.1, tcp://10.96.53.53:53,,", AnnotationAlsoAccept: "10.0.0.0/8, internal-gw.elb.example ,192.0.2.1",
				AnnotationNAT64: "2001:db8:122:344::1/96"},
			key: "1.1.1.1,tcp://10.96.53.53:53|10.0.0.0/8,internal-gw.elb.example,192.0.2.1|2001:db8:122:344::/96"},
		{name: "a switch that is neither on nor off", ann: map[string]string{AnnotationCheck: "false"}, err: `aerolvm.io/edge-dns-check: "false" is neither on nor off`},
		{name: "a nameserver that is not one", ann: map[string]string{AnnotationNameservers: "1.1.1.1,dns server"}, err: `aerolvm.io/edge-dns-nameservers: DNS server "dns server"`},
		{name: "an accepted entry that is not one", ann: map[string]string{AnnotationAlsoAccept: "10.0.0.0/8,a b"}, err: `aerolvm.io/edge-dns-also-accept: "a b" is not an address, a CIDR or a host name`},
		{name: "a NAT64 prefix that is not IPv6", ann: map[string]string{AnnotationNAT64: "192.0.2.0/24"}, err: `aerolvm.io/edge-dns-nat64-prefixes: "192.0.2.0/24" is not an IPv6 prefix`},
		{name: "a NAT64 prefix that is not a prefix", ann: map[string]string{AnnotationNAT64: "64:ff9b::"}, err: "is not an IPv6 prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SettingsFrom(tc.ann)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Off != tc.want.Off || got.Key() != tc.key {
				t.Fatalf("SettingsFrom = %+v (key %q), want off %v key %q", got, got.Key(), tc.want.Off, tc.key)
			}
		})
	}
}

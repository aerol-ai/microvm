package edgedns

import (
	"slices"
	"strings"
	"testing"
)

// Who answers each zone's DNS, by the Public Suffix List and the cloud
// apexes (#2207). The rows are the issue's, plus the neighbours that keep
// each rule honest.
func TestHostZoneKind(t *testing.T) {
	for _, tc := range []struct {
		zone string
		want ZoneKind
		err  string
	}{
		{zone: "com", err: `"com" is a public suffix`},
		{zone: "internal", err: `"internal" is a public suffix`},
		{zone: "co.uk", err: `"co.uk" is a public suffix`},
		{zone: "github.io", err: `"github.io" is a public suffix`},
		{zone: "amazonaws.com", err: `"amazonaws.com" is a cloud provider's whole domain`},
		{zone: "amazonaws.com.cn", err: `"amazonaws.com.cn" is a cloud provider's whole domain`},
		{zone: "azure.com", err: `"azure.com" is a cloud provider's whole domain`},
		// EC2 public names and the ALB / Classic ELB parent: wildcard rules.
		{zone: "compute-1.amazonaws.com", err: `every name right under "compute-1.amazonaws.com" is a public suffix`},
		{zone: "elb.amazonaws.com", err: `every name right under "elb.amazonaws.com" is a public suffix`},
		// The ALB and Classic ELB zone of a region is a suffix itself.
		{zone: "us-east-1.elb.amazonaws.com", err: `"us-east-1.elb.amazonaws.com" is a public suffix`},
		{zone: "edge.corp", err: `"edge.corp" is under the top-level domain "corp"`},
		// The NLB zones: in the private section.
		{zone: "elb.us-east-1.amazonaws.com", want: ZoneSharedCloud},
		{zone: "elb.eu-west-1.amazonaws.com", want: ZoneSharedCloud},
		// Under a cloud apex, whatever its suffix's section.
		{zone: "edge.amazonaws.com", want: ZoneSharedCloud},
		{zone: "eastus.cloudapp.azure.com", want: ZoneSharedCloud},
		// A site the platform answers for.
		{zone: "acme.github.io", want: ZoneSharedCloud},
		// A customer's own.
		{zone: "edge.example.com", want: ZoneOwn},
		{zone: "example.com", want: ZoneOwn},
		{zone: "lb.example.co.uk", want: ZoneOwn},
	} {
		t.Run(tc.zone, func(t *testing.T) {
			got, err := HostZoneKind(tc.zone)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("HostZoneKind = %v, %v; want the error %q", got, err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("HostZoneKind = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestCheckHostZones(t *testing.T) {
	names := HostZoneSettings{Zones: "SB_Z", Deny: "SB_D", AllowShared: "SB_A"}
	const nlb = "elb.us-east-1.amazonaws.com"
	const aerolLB = "aerol-edge-0123.elb.us-east-1.amazonaws.com"
	for _, tc := range []struct {
		name   string
		zones  string
		deny   string
		shared bool
		err    string
	}{
		{name: "no zones"},
		{name: "no zones, the opt-in", shared: true},
		{name: "a customer's own zone", zones: "edge.example.com"},
		{name: "a customer's own zone, the opt-in", zones: "edge.example.com", shared: true},
		{name: "a public suffix", zones: "co.uk", err: `SB_Z: "co.uk" is a public suffix`},
		{name: "under an unknown top-level domain", zones: "edge.corp", shared: true, err: `SB_Z: "edge.corp" is under the top-level domain "corp"`},
		{name: "a cloud apex", zones: "amazonaws.com", err: `SB_Z: "amazonaws.com" is a cloud provider's whole domain`},
		{name: "a cloud apex, the opt-in and a name", zones: "amazonaws.com", deny: aerolLB, shared: true, err: `cloud provider's whole domain`},
		{name: "a wildcard parent, the opt-in and a name", zones: "compute-1.amazonaws.com", deny: "ec2-1-2-3-4.compute-1.amazonaws.com", shared: true, err: `every name right under`},
		{name: "a public suffix, the opt-in and a name", zones: "us-east-1.elb.amazonaws.com", deny: "aerol.us-east-1.elb.amazonaws.com", shared: true, err: `is a public suffix`},
		{name: "the NLB zone", zones: nlb, deny: aerolLB, err: `SB_Z: "elb.us-east-1.amazonaws.com" is a zone a cloud runs for all its customers`},
		{name: "the NLB zone, the opt-in and a name", zones: nlb, deny: aerolLB, shared: true},
		{name: "the NLB zone, the opt-in, no deny list", zones: nlb, shared: true, err: `SB_A takes the shared cloud zone elb.us-east-1.amazonaws.com only when SB_D names an Aerol load balancer`},
		{name: "the NLB zone, the opt-in, ranges only", zones: nlb, deny: "44.200.0.0/16,203.0.114.7", shared: true, err: `only when SB_D names`},
		{name: "the NLB zone, the opt-in, a name elsewhere", zones: nlb, deny: "aerol.cloud", shared: true, err: `only when SB_D names`},
		{name: "the NLB zone, the opt-in, the zone itself denied", zones: nlb, deny: nlb, shared: true, err: `only when SB_D names`},
		{name: "the NLB zone, the opt-in, a name in another region", zones: nlb, deny: "aerol.elb.eu-west-1.amazonaws.com", shared: true, err: `only when SB_D names`},
		{name: "two NLB zones, a name under one", zones: nlb + ",elb.eu-west-1.amazonaws.com", deny: "aerol.cloud," + aerolLB, shared: true},
		{name: "own and shared, the opt-in and a name", zones: "edge.example.com," + nlb, deny: aerolLB, shared: true},
		{name: "a refused zone after a good one", zones: "edge.example.com,elb.amazonaws.com", deny: aerolLB, shared: true, err: `SB_Z: every name right under "elb.amazonaws.com"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zones, err := ParseHostZones("SB_Z", tc.zones)
			if err != nil {
				t.Fatal(err)
			}
			denied, err := ParseDenied("SB_D", tc.deny)
			if err != nil {
				t.Fatal(err)
			}
			err = CheckHostZones(names, zones, denied, tc.shared)
			if tc.err == "" {
				if err != nil {
					t.Fatalf("CheckHostZones = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("CheckHostZones = %v, want %q", err, tc.err)
			}
		})
	}
}

// Without the opt-in, the error says what to do: list no zones, or set
// the opt-in and deny the Aerol load balancers by name.
func TestCheckHostZonesNamesTheWayOut(t *testing.T) {
	err := CheckHostZones(HostZoneSettings{Zones: "SB_Z", Deny: "SB_D", AllowShared: "SB_A"}, []string{"elb.us-east-1.amazonaws.com"}, Denied{}, false)
	for _, want := range []string{"List no zones", "IP addresses", "set SB_A", "in SB_D"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("CheckHostZones = %v, want %q in it", err, want)
		}
	}
}

func TestSplitHostZones(t *testing.T) {
	shared, own := SplitHostZones([]string{"edge.example.com", "elb.us-east-1.amazonaws.com", "amazonaws.com", "lb.example.net", "elb.eu-west-1.amazonaws.com"})
	if !slices.Equal(shared, []string{"elb.us-east-1.amazonaws.com", "elb.eu-west-1.amazonaws.com"}) || !slices.Equal(own, []string{"edge.example.com", "lb.example.net"}) {
		t.Fatalf("SplitHostZones = %q, %q", shared, own)
	}
	if shared, own := SplitHostZones(nil); shared != nil || own != nil {
		t.Fatalf("SplitHostZones(nil) = %q, %q", shared, own)
	}
}

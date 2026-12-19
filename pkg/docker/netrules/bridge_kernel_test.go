//go:build linux && kerneltest

package netrules

// The bridge ACCEPTs' repair on a real kernel, in a privileged Linux
// container:
//
//	go test -tags kerneltest ./pkg/docker/netrules/ -run KernelBridgeAccept -v

import (
	"slices"
	"strings"
	"testing"
)

// TestKernelBridgeAcceptRepaired: a chain an older daemon left with the
// bridge ACCEPTs above the sandboxes' DROPs, or with a spare copy at the
// bottom, has one copy of each, below every DROP, after one re-assert, on
// either backend; the next re-assert commits nothing.
func TestKernelBridgeAcceptRepaired(t *testing.T) {
	const subnet = "10.99.0.0/16"
	s, d := "-A "+ChainAerolvmUser+" -s "+subnet+" -j ACCEPT", "-A "+ChainAerolvmUser+" -d "+subnet+" -j ACCEPT"
	for _, backend := range []string{BackendNetlink, BackendExec} {
		for _, tc := range []struct {
			name  string
			setup []RuleInsert // made with the backend's own Insert, as an older daemon made them
		}{
			// The chain is [DROP .6, DROP .5, -s ACCEPT, -d ACCEPT]; an
			// older daemon's re-assert that missed the ACCEPTs put a copy
			// of each on top.
			{"top copies", []RuleInsert{
				{Pos: 1, RuleRef: RuleRef{Spec: []string{"-s", subnet, "-j", "ACCEPT"}}},
				{Pos: 1, RuleRef: RuleRef{Spec: []string{"-d", subnet, "-j", "ACCEPT"}}},
			}},
			{"a spare copy at the bottom", []RuleInsert{
				{Pos: 5, RuleRef: RuleRef{Spec: []string{"-s", subnet, "-j", "ACCEPT"}}},
			}},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				freshFilter(t)
				m, err := NewWithOptions(true, backend, ChainAerolvmUser)
				if err != nil {
					t.Fatal(err)
				}
				m.SetBridgeSubnet(subnet)
				if err := m.EnsureChain(); err != nil {
					t.Fatal(err)
				}
				for _, ip := range []string{"10.99.0.5", "10.99.0.6"} {
					if err := m.BlockAllEgress(ip); err != nil {
						t.Fatal(err)
					}
				}
				for _, in := range tc.setup {
					if err := m.ipt.Insert("filter", ChainAerolvmUser, in.Pos, in.Spec...); err != nil {
						t.Fatal(err)
					}
				}
				if err := m.ReassertChain(); err != nil {
					t.Fatal(err)
				}
				var rules []string
				for _, l := range strings.Split(iptablesS(t, ChainAerolvmUser), "\n") {
					if strings.HasPrefix(l, "-A ") {
						rules = append(rules, l)
					}
				}
				n := len(rules)
				if n != 4 || strings.Count(strings.Join(rules, "\n"), " -j DROP") != 2 ||
					!slices.Contains(rules[n-2:], s) || !slices.Contains(rules[n-2:], d) {
					t.Fatalf("after one re-assert: %q; want the two DROPs, then one copy of each ACCEPT", rules)
				}
				gen := ktGen(t)
				if err := m.ReassertChain(); err != nil {
					t.Fatal(err)
				}
				if got := ktGen(t); got != gen {
					t.Fatalf("a re-assert of a chain in order committed: generation %d → %d", gen, got)
				}
			})
		}
	}
}

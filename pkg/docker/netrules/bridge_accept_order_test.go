package netrules

import (
	"slices"
	"strings"
	"testing"
)

// keepLastOn runs KeepLast's plan on a fake as the exec backend does: one
// listing (rule keys in order), the copies the plan adds appended, then one
// delete of the first copy from the top for each copy it names.
func keepLastOn(listed, keys []string, add, del func(key string)) {
	match := make([]int, len(listed))
	for i, r := range listed {
		match[i] = slices.Index(keys, r)
	}
	adds, dels := planKeepLast(match, len(keys))
	for _, s := range adds {
		add(keys[s])
	}
	for _, i := range dels {
		del(listed[i])
	}
}

// TestPlanKeepLast: what one pass adds and deletes for each shape of
// chain (rules as the indexes of the specs they copy, -1 for any other).
func TestPlanKeepLast(t *testing.T) {
	for _, tc := range []struct {
		name     string
		match    []int
		add, del []int
	}{
		{"empty chain", nil, []int{0, 1}, nil},
		{"in order", []int{-1, -1, 0, 1}, nil, nil},
		{"in order the other way round", []int{-1, 1, 0}, nil, nil},
		{"only the bridge rules", []int{0, 1}, nil, nil},
		{"an older daemon's top copies", []int{0, 1, -1, -1}, []int{0, 1}, []int{0, 1}},
		{"one misplaced, the other in place", []int{0, -1, 1}, []int{0}, []int{0}},
		{"a misplaced copy above one in place", []int{0, -1, 0, 1}, nil, []int{0}},
		{"duplicates at the bottom", []int{-1, 0, 1, 0, 1}, nil, []int{1, 2}},
		{"one missing", []int{-1, 1}, []int{0}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			add, del := planKeepLast(tc.match, 2)
			if !slices.Equal(add, tc.add) || !slices.Equal(del, tc.del) {
				t.Fatalf("add %v del %v, want add %v del %v", add, del, tc.add, tc.del)
			}
		})
	}
	// Bounded: one pass deletes maxDupSweep copies at most, the top ones.
	many := slices.Repeat([]int{0}, maxDupSweep+10)
	many = append(many, -1, 0)
	if add, del := planKeepLast(many, 1); len(add) != 0 || len(del) != maxDupSweep || del[0] != 0 {
		t.Fatalf("add %v del %v; want none added and the top %d deleted", add, del, maxDupSweep)
	}
}

// bridgeBlindListing leaves the bridge ACCEPTs out of KeepLast's listing,
// as a netlink dump that other commits interrupted can (deleteUntilGone).
type bridgeBlindListing struct {
	*orderedBackend
	subnet string
}

func (b bridgeBlindListing) KeepLast(chain string, specs [][]string) error {
	return b.keepLast(chain, specs, func(r string) bool { return strings.Contains(r, b.subnet) })
}

// bridgeAboveAPerIPRule reports whether a bridge ACCEPT sits above a
// per-IP rule in chain, and how many copies of each there are.
func bridgeAboveAPerIPRule(chain []string, subnet string) (above bool, s, d int) {
	lastPerIP, firstBridge := -1, len(chain)
	for i, r := range chain {
		switch r {
		case "-s " + subnet + " -j ACCEPT":
			s++
			firstBridge = min(firstBridge, i)
		case "-d " + subnet + " -j ACCEPT":
			d++
			firstBridge = min(firstBridge, i)
		default:
			lastPerIP = i
		}
	}
	return lastPerIP > firstBridge, s, d
}

// TestBridgeAcceptStaysBelowPerIPRules (F8 review P2): the ticker's
// re-assert, with a listing that misses the bridge ACCEPTs every time,
// never puts one above a sandbox's DROP. It used to insert at the top,
// and every allow and deny list on the node stopped applying. The extra
// copies a missed listing costs sit at the bottom, and the next pass that
// sees them takes them back to one.
func TestBridgeAcceptStaysBelowPerIPRules(t *testing.T) {
	const subnet = "10.88.0.0/16"
	be := &orderedBackend{chains: map[string][]string{}}
	m := NewWithBackend(bridgeBlindListing{be, subnet})
	m.userChain = ChainAerolvmUser
	m.SetBridgeSubnet(subnet)
	if err := m.EnsureChain(); err != nil {
		t.Fatal(err)
	}
	if err := m.BlockAllEgress("10.88.0.5"); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyEgressPolicy("10.88.0.6", []string{"10.1.0.0/16"}, nil); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := m.ReassertChain(); err != nil {
			t.Fatal(err)
		}
	}
	// A sandbox that comes after the re-asserts goes above them too.
	if err := m.BlockAllEgress("10.88.0.7"); err != nil {
		t.Fatal(err)
	}
	chain := be.chains[ChainAerolvmUser]
	if above, s, d := bridgeAboveAPerIPRule(chain, subnet); above || s == 0 || d == 0 {
		t.Fatalf("a bridge ACCEPT sits above a per-IP rule (or one is missing): %q", chain)
	}
	// A pass that sees the whole chain keeps one of each, at the bottom.
	seeing := NewWithBackend(be)
	seeing.userChain = ChainAerolvmUser
	seeing.SetBridgeSubnet(subnet)
	if err := seeing.ReassertChain(); err != nil {
		t.Fatal(err)
	}
	chain = be.chains[ChainAerolvmUser]
	if above, s, d := bridgeAboveAPerIPRule(chain, subnet); above || s != 1 || d != 1 {
		t.Fatalf("after a full pass: %q; want one copy of each, last", chain)
	}
}

// TestBridgeAcceptRepaired (F8 review P2): a node an older daemon left with
// a bridge ACCEPT above sandboxes' DROPs (it inserted one at the top when a
// listing missed it, and kept it, since it only added what was missing) is
// repaired by one re-assert: one copy of each at the end, none above a
// per-IP rule. The copy goes in at the bottom before the misplaced one
// goes, so the bridge is never without one. A chain in order is not
// written to, pass after pass.
func TestBridgeAcceptRepaired(t *testing.T) {
	const subnet = "10.88.0.0/16"
	s, d := "-s "+subnet+" -j ACCEPT", "-d "+subnet+" -j ACCEPT"
	drop5, drop6 := "-s 10.88.0.5 -j DROP", "-s 10.88.0.6 -j DROP"
	allow6 := "-s 10.88.0.6 -d 10.1.0.0/16 -m comment --comment sbx-egress -j ACCEPT"
	for _, tc := range []struct {
		name   string
		chain  []string
		want   []string
		writes int
	}{
		{"an older daemon's top copies", []string{d, s, drop5, allow6, drop6}, []string{drop5, allow6, drop6, s, d}, 4},
		{"one misplaced, the other in place", []string{s, drop5, d}, []string{drop5, d, s}, 2},
		{"a misplaced copy above one in place", []string{s, drop5, s, d}, []string{drop5, s, d}, 1},
		{"duplicates at the bottom", []string{drop5, s, d, s, d}, []string{drop5, s, d}, 2},
		{"in order", []string{drop5, drop6, s, d}, []string{drop5, drop6, s, d}, 0},
		{"in order the other way round", []string{drop5, d, s}, []string{drop5, d, s}, 0},
		{"empty", nil, []string{s, d}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be := &orderedBackend{chains: map[string][]string{ChainAerolvmUser: slices.Clone(tc.chain)}}
			m := &Manager{enabled: true, ipt: be, userChain: ChainAerolvmUser}
			m.SetBridgeSubnet("10.88.3.0/16") // a host address in the setting: the listing has the network
			if err := m.ReassertChain(); err != nil {
				t.Fatal(err)
			}
			if got := be.chains[ChainAerolvmUser]; !slices.Equal(got, tc.want) || be.writes != tc.writes {
				t.Fatalf("chain %q after %d writes; want %q after %d", got, be.writes, tc.want, tc.writes)
			}
			// The ticker's next passes write nothing.
			be.writes = 0
			for range 3 {
				if err := m.ReassertChain(); err != nil {
					t.Fatal(err)
				}
			}
			if be.writes != 0 {
				t.Fatalf("a chain in order was written %d times", be.writes)
			}
		})
	}
}

// insertOnlyBackend cannot keep rules at the bottom.
type insertOnlyBackend struct{ inserts int }

func (*insertOnlyBackend) Exists(string, string, ...string) (bool, error) { return false, nil }
func (b *insertOnlyBackend) Insert(string, string, int, ...string) error {
	b.inserts++
	return nil
}
func (*insertOnlyBackend) Delete(string, string, ...string) error { return nil }

// A backend that can't keep the ACCEPTs at the bottom is refused, never
// given them at the top.
func TestBridgeAcceptNeedsKeepLast(t *testing.T) {
	be := &insertOnlyBackend{}
	m := &Manager{enabled: true, ipt: be, userChain: ChainAerolvmUser}
	m.SetBridgeSubnet("10.88.0.0/16")
	if err := m.ensureBridgeForwardAccept(); err == nil || !strings.Contains(err.Error(), "cannot keep") || be.inserts != 0 {
		t.Fatalf("err = %v, inserts = %d; want a refusal and no insert", err, be.inserts)
	}
}

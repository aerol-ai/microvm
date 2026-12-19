//go:build linux

package netrules

import (
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

type fakeNFT struct {
	rules      []*nftables.Rule
	chains     []*nftables.Chain
	getErr     error
	flushErr   error
	delErr     error
	inserted   []*nftables.Rule
	appended   []*nftables.Rule
	deleted    []*nftables.Rule
	addedChain []*nftables.Chain
	// flushedChains records FlushChain calls (the floor chain).
	flushedChains []string
	// tables are the tables that exist; addedTable records AddTable calls.
	tables        []*nftables.Table
	addedTable    []*nftables.Table
	listTablesErr error
}

func (f *fakeNFT) ListTablesOfFamily(family nftables.TableFamily) ([]*nftables.Table, error) {
	if f.listTablesErr != nil {
		return nil, f.listTablesErr
	}
	var out []*nftables.Table
	for _, t := range f.tables {
		if t.Family == family {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeNFT) AddTable(t *nftables.Table) *nftables.Table {
	f.addedTable = append(f.addedTable, t)
	f.tables = append(f.tables, t)
	return t
}

func (f *fakeNFT) GetRules(*nftables.Table, *nftables.Chain) ([]*nftables.Rule, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	out := make([]*nftables.Rule, len(f.rules))
	copy(out, f.rules)
	return out, nil
}

func (f *fakeNFT) InsertRule(r *nftables.Rule) *nftables.Rule {
	f.inserted = append(f.inserted, r)
	// Mirror into rules so a subsequent Exists sees it.
	cp := *r
	cp.Handle = uint64(len(f.rules) + 1)
	f.rules = append([]*nftables.Rule{&cp}, f.rules...)
	return &cp
}

func (f *fakeNFT) AddRule(r *nftables.Rule) *nftables.Rule {
	f.appended = append(f.appended, r)
	cp := *r
	cp.Handle = uint64(len(f.rules) + 1)
	f.rules = append(f.rules, &cp)
	return &cp
}

func (f *fakeNFT) DelRule(r *nftables.Rule) error {
	if f.delErr != nil {
		return f.delErr
	}
	f.deleted = append(f.deleted, r)
	kept := f.rules[:0]
	for _, existing := range f.rules {
		if existing.Handle != r.Handle {
			kept = append(kept, existing)
		}
	}
	f.rules = kept
	return nil
}

func (f *fakeNFT) ListChains() ([]*nftables.Chain, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	out := make([]*nftables.Chain, len(f.chains))
	copy(out, f.chains)
	return out, nil
}

func (f *fakeNFT) AddChain(c *nftables.Chain) *nftables.Chain {
	f.addedChain = append(f.addedChain, c)
	f.chains = append(f.chains, c)
	return c
}

func (f *fakeNFT) Flush() error { return f.flushErr }

func (f *fakeNFT) FlushChain(c *nftables.Chain) {
	f.flushedChains = append(f.flushedChains, c.Name)
	f.rules = nil
}

// TestNetlinkEnsureUserChainIdempotent covers the C1 bootstrap logic offline:
// AddChain on an absent chain, no-op when it already exists. (Live nftables
// realization is integration-only.)
func TestNetlinkEnsureUserChainIdempotent(t *testing.T) {
	fake := &fakeNFT{}
	b := testNetlinkBackend(fake)
	if err := b.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	if len(fake.addedChain) != 1 {
		t.Fatalf("chain not created on first call: added=%d", len(fake.addedChain))
	}
	if err := b.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	if len(fake.addedChain) != 1 {
		t.Fatalf("chain must not be re-created when present: added=%d", len(fake.addedChain))
	}
}

// Regression (Kubernetes Phase 0, finding F1): a fresh network namespace, as
// in a worker pod, has no ip filter table, and adding the user chain to it
// failed with ENOENT, so sandboxd exited. The table is created, in the same
// batch as the chain, and only when it is missing.
func TestNetlinkEnsureUserChainCreatesMissingFilterTable(t *testing.T) {
	fake := &fakeNFT{}
	b := testNetlinkBackend(fake)
	if err := b.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	if len(fake.addedTable) != 1 || fake.addedTable[0].Name != "filter" || fake.addedTable[0].Family != nftables.TableFamilyIPv4 {
		t.Fatalf("added tables = %+v, want the ip filter table once", fake.addedTable)
	}
	if len(fake.addedChain) != 1 || fake.addedChain[0].Table.Name != "filter" {
		t.Fatalf("added chains = %+v, want the user chain in filter", fake.addedChain)
	}
}

func TestNetlinkEnsureChainsLeaveAnExistingTableAlone(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ensure func(*netlinkBackend) error
	}{
		{"user chain", func(b *netlinkBackend) error { return b.EnsureUserChain(ChainAerolvmUser) }},
		{"FORWARD base chain", func(b *netlinkBackend) error { return b.EnsureForwardJump(ChainAerolvmUser) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeNFT{tables: []*nftables.Table{
				{Name: "filter", Family: nftables.TableFamilyIPv6},
				{Name: "filter", Family: nftables.TableFamilyIPv4},
			}}
			if err := tc.ensure(testNetlinkBackend(fake)); err != nil {
				t.Fatal(err)
			}
			if len(fake.addedTable) != 0 {
				t.Fatalf("an existing table was added again: %+v", fake.addedTable)
			}
		})
	}
}

func TestNetlinkEnsureForwardJumpCreatesMissingFilterTable(t *testing.T) {
	fake := &fakeNFT{}
	if err := testNetlinkBackend(fake).EnsureForwardJump(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	if len(fake.addedTable) != 1 || fake.addedTable[0].Name != "filter" {
		t.Fatalf("added tables = %+v, want the ip filter table once", fake.addedTable)
	}
	if len(fake.addedChain) != 1 || fake.addedChain[0].Name != "FORWARD" || fake.addedChain[0].Hooknum == nil {
		t.Fatalf("added chains = %+v, want the FORWARD base chain", fake.addedChain)
	}
}

func TestNetlinkEnsureChainsReportTableListingError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ensure func(*netlinkBackend) error
	}{
		{"user chain", func(b *netlinkBackend) error { return b.EnsureUserChain(ChainAerolvmUser) }},
		{"FORWARD base chain", func(b *netlinkBackend) error { return b.EnsureForwardJump(ChainAerolvmUser) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeNFT{listTablesErr: errors.New("netlink: permission denied")}
			err := tc.ensure(testNetlinkBackend(fake))
			if err == nil || !strings.Contains(err.Error(), "nft list tables") {
				t.Fatalf("err = %v, want the table listing error", err)
			}
			if len(fake.addedChain) != 0 {
				t.Fatalf("a chain was queued after the listing failed: %+v", fake.addedChain)
			}
		})
	}
}

func TestNetlinkEnsureForwardJumpIdempotent(t *testing.T) {
	fake := &fakeNFT{}
	b := testNetlinkBackend(fake)
	if err := b.EnsureForwardJump(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	if len(fake.inserted) != 1 {
		t.Fatalf("jump not inserted on first call: %d", len(fake.inserted))
	}
	// InsertRule mirrors the jump into f.rules, so the second call sees it.
	if err := b.EnsureForwardJump(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	if len(fake.inserted) != 1 {
		t.Fatalf("jump must not be duplicated: %d", len(fake.inserted))
	}
	found := false
	for _, r := range fake.inserted {
		for _, e := range r.Exprs {
			if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictJump && v.Chain == ChainAerolvmUser {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("inserted FORWARD rule is not a jump to the user chain")
	}
}

// testNetlinkBackend wires a backend whose per-op connection factory always
// hands back the same fake, so tests can assert on its recorded calls.
func testNetlinkBackend(fake *fakeNFT) *netlinkBackend {
	return &netlinkBackend{newConn: func() (nftAPI, error) { return fake, nil }}
}

func TestNetlinkBackendExistsInsertDelete(t *testing.T) {
	spec := []string{"-s", "10.0.0.2", "-j", "DROP"}
	want, err := exprsFromRulespec(spec...)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{}
	b := testNetlinkBackend(fake)

	ok, err := b.Exists("filter", "DOCKER-USER", spec...)
	if err != nil || ok {
		t.Fatalf("Exists empty = %v, %v; want false,nil", ok, err)
	}

	if err := b.Insert("filter", "DOCKER-USER", 1, spec...); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if len(fake.inserted) != 1 {
		t.Fatalf("inserted = %d, want 1", len(fake.inserted))
	}
	ok, err = b.Exists("filter", "DOCKER-USER", spec...)
	if err != nil || !ok {
		t.Fatalf("Exists after insert = %v, %v", ok, err)
	}

	// Non-matching rule in the chain must not confuse Exists.
	fake.rules = append(fake.rules, &nftables.Rule{
		Handle: 99,
		Exprs:  []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
	})
	ok, err = b.Exists("filter", "DOCKER-USER", spec...)
	if err != nil || !ok {
		t.Fatalf("Exists with distractor = %v, %v", ok, err)
	}

	if err := b.Delete("filter", "DOCKER-USER", spec...); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(fake.deleted) != 1 {
		t.Fatalf("deleted = %d, want 1", len(fake.deleted))
	}
	_ = want
}

func TestNetlinkBackendInsertAtPosition(t *testing.T) {
	spec := []string{"-d", "10.0.0.3", "-j", "DROP"}
	fake := &fakeNFT{rules: []*nftables.Rule{
		{Handle: 10, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}},
		{Handle: 20, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}},
	}}
	b := testNetlinkBackend(fake)
	if err := b.Insert("filter", "DOCKER-USER", 2, spec...); err != nil {
		t.Fatalf("Insert pos=2: %v", err)
	}
	// iptables -I chain 2 → the place of the current 2nd rule, reached as
	// "after the 1st rule" (an add with Position rules[pos-2].Handle), so a
	// neighbour deleting the 2nd rule meanwhile cannot fail it (F8).
	if len(fake.appended) != 1 || len(fake.inserted) != 0 || fake.appended[0].Position != 10 {
		t.Fatalf("appended %d inserted %d; want one add after handle 10 (rules[pos-2])", len(fake.appended), len(fake.inserted))
	}
}

// TestNetlinkKeepLast: one listing and, when the chain is out of order,
// one commit that adds the bottom copies and deletes the others by handle
// together; a chain in order gets no commit. A commit that met a handle
// gone since the listing is listed and tried again.
func TestNetlinkKeepLast(t *testing.T) {
	s := []string{"-s", "10.88.0.0/16", "-j", "ACCEPT"}
	d := []string{"-d", "10.88.0.0/16", "-j", "ACCEPT"}
	drop := []string{"-s", "10.88.0.5", "-j", "DROP"}
	specs := [][]string{s, d}
	for _, tc := range []struct {
		name          string
		chain, want   [][]string
		stale         int
		gets, flushes int
	}{
		{"an older daemon's top copies", [][]string{d, s, drop}, [][]string{drop, s, d}, 0, 1, 1},
		{"duplicates at the bottom", [][]string{drop, s, d, s, d}, [][]string{drop, s, d}, 0, 1, 1},
		{"in order", [][]string{drop, d, s}, [][]string{drop, d, s}, 0, 1, 0},
		{"a stale commit", [][]string{s, drop, d}, [][]string{drop, d, s}, 1, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainNFT()
			for _, r := range tc.chain {
				f.add(ChainAerolvmUser, r...)
			}
			f.staleFlushes = tc.stale
			if err := netlinkChainBackend(f).KeepLast(ChainAerolvmUser, specs); err != nil {
				t.Fatal(err)
			}
			if f.gets[ChainAerolvmUser] != tc.gets || f.flushes != tc.flushes {
				t.Fatalf("%d listings, %d commits; want %d, %d", f.gets[ChainAerolvmUser], f.flushes, tc.gets, tc.flushes)
			}
			got := f.chains[ChainAerolvmUser]
			if len(got) != len(tc.want) {
				t.Fatalf("%d rules, want %d", len(got), len(tc.want))
			}
			for i, w := range tc.want {
				if want, _ := exprsFromRulespec(w...); !exprsEqualIgnoringCounters(want, got[i].Exprs) {
					t.Fatalf("rule %d is not %v", i, w)
				}
			}
		})
	}
	misplaced := func() *chainNFT {
		f := newChainNFT()
		f.add(ChainAerolvmUser, s...)
		f.add(ChainAerolvmUser, drop...)
		return f
	}
	for name, tc := range map[string]struct {
		f     *chainNFT
		specs [][]string
		conn  bool
	}{
		"parse":   {newChainNFT(), [][]string{{"-p", "tcp"}}, true},
		"conn":    {newChainNFT(), specs, false},
		"listing": {&chainNFT{chains: map[string][]*nftables.Rule{}, gets: map[string]int{}, getErr: errors.New("get boom")}, specs, true},
		"delete":  {func() *chainNFT { f := misplaced(); f.delErr = errors.New("del boom"); return f }(), specs, true},
		"commit":  {func() *chainNFT { f := misplaced(); f.flushErr = errors.New("flush boom"); return f }(), specs, true},
		"stale":   {func() *chainNFT { f := misplaced(); f.staleFlushes = batchAttempts; return f }(), specs, true},
	} {
		b := netlinkChainBackend(tc.f)
		if !tc.conn {
			b.newConn = func() (nftAPI, error) { return nil, errors.New("no conn") }
		}
		if err := b.KeepLast(ChainAerolvmUser, tc.specs); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestNetlinkBackendErrorPaths(t *testing.T) {
	b := testNetlinkBackend(&fakeNFT{})

	if _, err := b.Exists("nat", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want unsupported table error")
	}
	if _, err := b.Exists("filter", "DOCKER-USER", "-p", "tcp"); err == nil {
		t.Fatal("want rulespec parse error")
	}
	if err := b.Insert("filter", "DOCKER-USER", 1, "-p", "tcp"); err == nil {
		t.Fatal("want insert parse error")
	}
	if err := b.Insert("nat", "PREROUTING", 1, "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want insert lookup error")
	}
	if err := b.Delete("nat", "PREROUTING", "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want delete lookup error")
	}

	b = testNetlinkBackend(&fakeNFT{getErr: errors.New("get failed")})
	if _, err := b.Exists("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want get rules error")
	}
	if err := b.Insert("filter", "DOCKER-USER", 2, "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want insert get-for-pos error")
	}
	if err := b.Delete("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want delete get rules error")
	}

	b = testNetlinkBackend(&fakeNFT{flushErr: errors.New("flush boom")})
	if err := b.Insert("filter", "DOCKER-USER", 1, "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want insert flush error")
	}

	want, _ := exprsFromRulespec("-s", "10.0.0.1", "-j", "DROP")
	b = testNetlinkBackend(&fakeNFT{
		rules:    []*nftables.Rule{{Handle: 1, Exprs: want}},
		delErr:   errors.New("del boom"),
		flushErr: nil,
	})
	if err := b.Delete("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want del rule error")
	}

	b = testNetlinkBackend(&fakeNFT{
		rules:    []*nftables.Rule{{Handle: 1, Exprs: want}},
		flushErr: syscall.ENOENT,
	})
	if err := b.Delete("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("flush ENOENT = %v, want ENOENT passthrough", err)
	}

	b = testNetlinkBackend(&fakeNFT{
		rules:    []*nftables.Rule{{Handle: 1, Exprs: want}},
		flushErr: errors.New("flush other"),
	})
	if err := b.Delete("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); err == nil {
		t.Fatal("want wrapped flush del error")
	}

	b = testNetlinkBackend(&fakeNFT{rules: []*nftables.Rule{{Handle: 1, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}}}})
	if err := b.Delete("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("no match = %v, want ENOENT", err)
	}

	connErr := errors.New("factory boom")
	b = &netlinkBackend{newConn: func() (nftAPI, error) { return nil, connErr }}
	if _, err := b.Exists("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); !errors.Is(err, connErr) {
		t.Fatalf("Exists conn error = %v, want factory error", err)
	}
	if err := b.Insert("filter", "DOCKER-USER", 1, "-s", "10.0.0.1", "-j", "DROP"); !errors.Is(err, connErr) {
		t.Fatalf("Insert conn error = %v, want factory error", err)
	}
	if err := b.Delete("filter", "DOCKER-USER", "-s", "10.0.0.1", "-j", "DROP"); !errors.Is(err, connErr) {
		t.Fatalf("Delete conn error = %v, want factory error", err)
	}
}

func TestNetlinkBackendInsertPosBeyondLen(t *testing.T) {
	fake := &fakeNFT{rules: []*nftables.Rule{{Handle: 1}}}
	b := testNetlinkBackend(fake)
	if err := b.Insert("filter", "DOCKER-USER", 99, "-s", "10.0.0.1", "-j", "DROP"); err != nil {
		t.Fatal(err)
	}
	// Past the end appends, matching `iptables -I chain N` with N > len.
	if len(fake.appended) != 1 || len(fake.inserted) != 0 {
		t.Fatalf("appended=%d inserted=%d, want an append when idx is past the end", len(fake.appended), len(fake.inserted))
	}
}

// Rules created by the exec backend (iptables-nft CLI) carry a counter expr
// with live packet/byte totals. Exists and Delete must still match them, or
// an operator flipping SB_NETRULES_BACKEND strands the old backend's
// ACCEPT/DROP rules on recycled container IPs.
func TestNetlinkBackendMatchesExecCreatedRules(t *testing.T) {
	spec := []string{"-s", "10.0.0.7", "-j", "DROP"}
	ours, err := exprsFromRulespec(spec...)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the iptables-nft encoding: same match exprs, but the counter
	// has accumulated non-zero totals (ours is zero-valued).
	theirs := make([]expr.Any, 0, len(ours))
	for _, e := range ours {
		if _, ok := e.(*expr.Counter); ok {
			theirs = append(theirs, &expr.Counter{Packets: 42, Bytes: 4096})
			continue
		}
		theirs = append(theirs, e)
	}
	fake := &fakeNFT{rules: []*nftables.Rule{{Handle: 7, Exprs: theirs}}}
	b := testNetlinkBackend(fake)

	ok, err := b.Exists("filter", "DOCKER-USER", spec...)
	if err != nil || !ok {
		t.Fatalf("Exists(exec-created) = %v, %v; want true", ok, err)
	}
	if err := b.Delete("filter", "DOCKER-USER", spec...); err != nil {
		t.Fatalf("Delete(exec-created): %v", err)
	}
	if len(fake.deleted) != 1 || fake.deleted[0].Handle != 7 {
		t.Fatalf("deleted = %+v, want handle 7", fake.deleted)
	}

	// Rules written by a pre-counter netlink build (no counter expr at all)
	// must also stay matchable across an upgrade.
	legacy := stripCounters(ours)
	fake = &fakeNFT{rules: []*nftables.Rule{{Handle: 8, Exprs: legacy}}}
	b = testNetlinkBackend(fake)
	ok, err = b.Exists("filter", "DOCKER-USER", spec...)
	if err != nil || !ok {
		t.Fatalf("Exists(legacy netlink) = %v, %v; want true", ok, err)
	}
	if err := b.Delete("filter", "DOCKER-USER", spec...); err != nil {
		t.Fatalf("Delete(legacy netlink): %v", err)
	}
}

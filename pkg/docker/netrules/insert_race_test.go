//go:build linux

package netrules

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// The F8 race (live EKS run fu2, 2026-12-18): a sandbox's egress rule went
// in at position 2 of the user chain, below the floor's jump, as "before
// the rule now at position 2", named by that rule's handle. That rule is
// most often another sandbox's newest one, and that sandbox's teardown
// deletes it under its own address lock. When the delete committed between
// the insert's listing and its commit, the kernel answered ENOENT and the
// create failed. These tests land that delete in exactly that gap
// (chainNFT.beforeCommit).

// policyRule is one ApplyEgressPolicy rule of ip for cidr.
func policyRule(ip, cidr, verdict string) []string {
	return []string{"-s", ip, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", verdict}
}

// tearDownOneLocked deletes the first rule of chain keyed by ip, as that
// address's teardown does. f.mu is held (it runs as beforeCommit).
func tearDownOneLocked(f *chainNFT, chain, ip string) {
	rules := f.chains[chain]
	if i := slices.IndexFunc(rules, func(r *nftables.Rule) bool { return ruleKeyedBy(r.Exprs, ip) }); i >= 0 {
		f.chains[chain] = slices.Delete(slices.Clone(rules), i, i+1)
	}
}

func isJumpTo(r *nftables.Rule, child string) bool {
	return slices.ContainsFunc(r.Exprs, func(e expr.Any) bool {
		v, ok := e.(*expr.Verdict)
		return ok && v.Kind == expr.VerdictJump && v.Chain == child
	})
}

// TestNetlinkInsertSurvivesNeighbourTeardown: the neighbour's rule at
// position 2 goes between the listing and the commit. The insert lands
// right below the floor's jump all the same, on its first commit.
func TestNetlinkInsertSurvivesNeighbourTeardown(t *testing.T) {
	f := newChainNFT()
	addJump(f, ChainAerolvmUser, "AEROLVM-FLOOR-0")
	f.add(ChainAerolvmUser, policyRule("10.0.0.9", "10.0.0.0/8", "DROP")...)
	f.beforeCommit = func() {
		tearDownOneLocked(f, ChainAerolvmUser, "10.0.0.9")
		f.beforeCommit = nil
	}
	mine := policyRule("10.0.0.2", "10.0.0.0/8", "DROP")
	if err := netlinkChainBackend(f).Insert("filter", ChainAerolvmUser, 2, mine...); err != nil {
		t.Fatalf("insert while a neighbour's rule went: %v", err)
	}
	if i := f.indexOf(ChainAerolvmUser, mine...); i != 1 {
		t.Fatalf("rule at %d, want 1 (right below the floor's jump)", i)
	}
	if !isJumpTo(f.chains[ChainAerolvmUser][0], "AEROLVM-FLOOR-0") || f.flushes != 1 {
		t.Fatalf("floor jump must stay first and one commit must do: %d commits", f.flushes)
	}
}

// TestApplyEgressPolicySurvivesNeighbourTeardown is F8 end to end on the
// per-rule path the create takes: a private-default policy (deny the
// private ranges, allow the DNS resolver) going in while the sandbox
// below the floor's jump is torn down, one of its rules per commit. Before
// the fix this failed with the live error, "insert egress policy rule: nft
// insert: conn.Receive: no such file or directory". After it, every rule
// is in, once, below the floor's jump, with the ACCEPT above each DROP.
func TestApplyEgressPolicySurvivesNeighbourTeardown(t *testing.T) {
	deny := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
	allow := []string{"10.96.0.10/32"}
	f := newChainNFT()
	addJump(f, ChainAerolvmUser, "AEROLVM-FLOOR-0")
	for _, c := range deny {
		f.add(ChainAerolvmUser, policyRule("10.0.0.9", c, "DROP")...)
	}
	f.add(ChainAerolvmUser, policyRule("10.0.0.9", allow[0], "ACCEPT")...)
	f.beforeCommit = func() { tearDownOneLocked(f, ChainAerolvmUser, "10.0.0.9") }
	m := &Manager{enabled: true, ipt: netlinkChainBackend(f), userChain: ChainAerolvmUser}
	m.floorFirst.Store(true)
	m.inputReady.Store(true)

	if err := m.ApplyEgressPolicy("10.0.0.2", allow, deny); err != nil {
		t.Fatalf("apply while a neighbour is torn down: %v", err)
	}
	if !isJumpTo(f.chains[ChainAerolvmUser][0], "AEROLVM-FLOOR-0") {
		t.Fatal("the floor's jump must stay the first rule")
	}
	accept := policyRule("10.0.0.2", allow[0], "ACCEPT")
	if n := f.count(ChainAerolvmUser, accept...); n != 1 {
		t.Fatalf("ACCEPT installed %d times, want once", n)
	}
	for _, c := range deny {
		drop := policyRule("10.0.0.2", c, "DROP")
		if n := f.count(ChainAerolvmUser, drop...); n != 1 {
			t.Fatalf("DROP %s installed %d times, want once", c, n)
		}
		if f.indexOf(ChainAerolvmUser, accept...) > f.indexOf(ChainAerolvmUser, drop...) {
			t.Fatalf("ACCEPT below DROP %s: allow must win", c)
		}
	}
}

// TestNetlinkInsertRetriesAStaleCommit: a commit that met ENOENT applied
// nothing (an nft batch is all or nothing), so the insert lists again and
// commits again, at most batchAttempts times. This covers the one anchor a
// neighbour does not delete going too: the floor's jump replaced by a
// floor swap between the listing and the commit.
func TestNetlinkInsertRetriesAStaleCommit(t *testing.T) {
	mine := policyRule("10.0.0.2", "10.0.0.0/8", "DROP")

	t.Run("anchor replaced", func(t *testing.T) {
		f := newChainNFT()
		addJump(f, ChainAerolvmUser, "AEROLVM-FLOOR-0")
		f.add(ChainAerolvmUser, policyRule("10.0.0.9", "10.0.0.0/8", "DROP")...)
		f.beforeCommit = func() {
			// renderFloor's swap: the new jump goes on top, the old one out.
			f.beforeCommit = nil
			f.next++
			tbl := &nftables.Table{Family: nftables.TableFamilyIPv4, Name: "filter"}
			swapped := &nftables.Rule{Table: tbl, Chain: &nftables.Chain{Name: ChainAerolvmUser, Table: tbl}, Handle: f.next,
				Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: "AEROLVM-FLOOR-1"}}}
			f.chains[ChainAerolvmUser] = append([]*nftables.Rule{swapped}, f.chains[ChainAerolvmUser][1:]...)
		}
		if err := netlinkChainBackend(f).Insert("filter", ChainAerolvmUser, 2, mine...); err != nil {
			t.Fatal(err)
		}
		rules := f.chains[ChainAerolvmUser]
		if !isJumpTo(rules[0], "AEROLVM-FLOOR-1") || f.indexOf(ChainAerolvmUser, mine...) != 1 || f.gets[ChainAerolvmUser] != 2 {
			t.Fatalf("listings %v, rule at %d; want the redo below the new jump", f.gets, f.indexOf(ChainAerolvmUser, mine...))
		}
	})

	t.Run("bounded", func(t *testing.T) {
		f := newChainNFT()
		addJump(f, ChainAerolvmUser, "AEROLVM-FLOOR-0")
		f.add(ChainAerolvmUser, policyRule("10.0.0.9", "10.0.0.0/8", "DROP")...)
		f.staleFlushes = 1
		b := netlinkChainBackend(f)
		if err := b.Insert("filter", ChainAerolvmUser, 2, mine...); err != nil || f.gets[ChainAerolvmUser] != 2 {
			t.Fatalf("err %v listings %v; want one redo", err, f.gets)
		}
		other := policyRule("10.0.0.3", "10.0.0.0/8", "DROP")
		f.staleFlushes = batchAttempts
		err := b.Insert("filter", ChainAerolvmUser, 2, other...)
		if !errors.Is(err, errBatchStale) || !strings.Contains(err.Error(), "nft insert") {
			t.Fatalf("err = %v, want the stale insert error after %d attempts", err, batchAttempts)
		}
		if f.count(ChainAerolvmUser, other...) != 0 {
			t.Fatal("a failed insert must leave nothing")
		}
	})

	t.Run("another error is not redone", func(t *testing.T) {
		boom := errors.New("boom")
		// Top, after the floor's jump, and past the end (an append).
		for _, pos := range []int{1, 2, 9} {
			f := newChainNFT()
			addJump(f, ChainAerolvmUser, "AEROLVM-FLOOR-0")
			f.add(ChainAerolvmUser, policyRule("10.0.0.9", "10.0.0.0/8", "DROP")...)
			f.flushErr = boom
			if err := netlinkChainBackend(f).Insert("filter", ChainAerolvmUser, pos, mine...); !errors.Is(err, boom) || f.flushes != 1 {
				t.Fatalf("pos %d: err %v after %d commits; want boom after one", pos, err, f.flushes)
			}
		}
	})
}

// TestNetlinkEnsureAllSurvivesNeighbourTeardowns: the batch path had the
// same anchor, with a redo: three teardowns in a row, each taking the rule
// at position 2 just before the commit (a node tearing down many
// sandboxes), still failed it. It now goes below the chain's first rule,
// the established-return, which nothing per-sandbox deletes.
func TestNetlinkEnsureAllSurvivesNeighbourTeardowns(t *testing.T) {
	f := newChainNFT()
	f.add(ChainAerolvmInput, "-s", "10.0.0.8", "-j", "RETURN") // stands in for the established-return
	for _, ip := range []string{"10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"} {
		f.add(ChainAerolvmInput, inputBlockSpec(ip)...)
	}
	f.beforeCommit = func() {
		if rules := f.chains[ChainAerolvmInput]; len(rules) > 1 && !ruleKeyedBy(rules[1].Exprs, "10.0.0.2") {
			f.chains[ChainAerolvmInput] = slices.Delete(slices.Clone(rules), 1, 2)
		}
	}
	got, err := netlinkChainBackend(f).EnsureAll(RuleInsert{RuleRef: RuleRef{Table: "filter", Chain: ChainAerolvmInput, Spec: inputBlockSpec("10.0.0.2")}, Pos: 2})
	if err != nil || !got[0] {
		t.Fatalf("ensure while neighbours go: %v %v", got, err)
	}
	if i := f.indexOf(ChainAerolvmInput, inputBlockSpec("10.0.0.2")...); i != 1 || f.flushes != 1 {
		t.Fatalf("rule at %d after %d commits; want position 2 on the first", i, f.flushes)
	}
}

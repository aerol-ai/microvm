//go:build linux

package netrules

import (
	"fmt"
	"slices"
	"sync"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/xt"
)

// nftAPI is the Conn surface netlinkBackend needs. *nftables.Conn satisfies
// it; tests inject a fake so Exists/Insert/Delete/bootstrap are covered without
// CAP_NET_ADMIN or a live nftables socket.
type nftAPI interface {
	GetRules(t *nftables.Table, c *nftables.Chain) ([]*nftables.Rule, error)
	InsertRule(r *nftables.Rule) *nftables.Rule
	AddRule(r *nftables.Rule) *nftables.Rule
	DelRule(r *nftables.Rule) error
	ListChains() ([]*nftables.Chain, error)
	AddChain(c *nftables.Chain) *nftables.Chain
	ListTablesOfFamily(family nftables.TableFamily) ([]*nftables.Table, error)
	AddTable(t *nftables.Table) *nftables.Table
	FlushChain(c *nftables.Chain)
	Flush() error
}

// netlinkBackend drives DOCKER-USER via google/nftables (netlink), translating
// the Manager's iptables-shaped argv into nft expressions. Rules land in the
// iptables-nft compat filter/DOCKER-USER chain so iptables -L still lists them.
//
// Every operation runs on its own Conn: nftables.Conn buffers messages until
// Flush, so a shared instance would need a backend-wide mutex — which would
// re-serialize all container IPs behind one lock and undo the Manager's
// per-IP sharding. Per-op conns are cheap in non-lasting mode (the netlink
// socket opens per Flush/GetRules, not per New), and same-IP mutual exclusion
// is already the Manager's job via lockIP.
type netlinkBackend struct {
	newConn func() (nftAPI, error)
	// newSetConn dials the block sets' conn (netlink_blockset.go). Nil keeps
	// the manager on the per-address block rules.
	newSetConn func() (nftSetAPI, error)
	// setMu guards setC, the one block-set conn kept open between
	// operations (withSetConn). Every block-set write is a commit, and
	// commits on a node run one at a time in the kernel anyway.
	setMu sync.Mutex
	setC  nftSetAPI
}

// NewNetlinkBackend wires the per-operation nftables connection factory.
// Callers must be on linux; non-linux builds use the stub that always errors.
func NewNetlinkBackend() (RuleBackend, error) {
	return &netlinkBackend{
		newConn: func() (nftAPI, error) {
			c, err := nftables.New()
			if err != nil {
				return nil, fmt.Errorf("nftables conn: %w", err)
			}
			return c, nil
		},
		newSetConn: func() (nftSetAPI, error) {
			c, err := nftables.New(nftables.AsLasting())
			if err != nil {
				return nil, fmt.Errorf("nftables conn: %w", err)
			}
			return c, nil
		},
	}, nil
}

func (b *netlinkBackend) Exists(table, chain string, rulespec ...string) (bool, error) {
	want, err := exprsFromRulespec(rulespec...)
	if err != nil {
		return false, err
	}
	tbl, ch, err := lookupTableChain(table, chain)
	if err != nil {
		return false, err
	}
	conn, err := b.newConn()
	if err != nil {
		return false, err
	}
	rules, err := conn.GetRules(tbl, ch)
	if err != nil {
		return false, fmt.Errorf("nft get rules: %w", err)
	}
	for _, r := range rules {
		if exprsEqualIgnoringCounters(want, r.Exprs) {
			return true, nil
		}
	}
	return false, nil
}

// Insert puts a rule at an iptables-style position (the RuleBackend
// contract). A commit that meets ENOENT applied nothing (an nft batch is
// all or nothing), so it lists the chain again and retries, batchAttempts
// times at most, as the batch paths do.
func (b *netlinkBackend) Insert(table, chain string, pos int, rulespec ...string) error {
	exprs, err := exprsFromRulespec(rulespec...)
	if err != nil {
		return err
	}
	tbl, ch, err := lookupTableChain(table, chain)
	if err != nil {
		return err
	}
	return retryStale(func() error { return b.insertOnce(tbl, ch, pos, exprs) })
}

func (b *netlinkBackend) insertOnce(tbl *nftables.Table, ch *nftables.Chain, pos int, exprs []expr.Any) error {
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	// The top needs no listing. Any other position does (queueAt): a
	// position-2 insert into a one-rule chain placed without it would land
	// ABOVE that rule, and for AEROLVM-INPUT that puts a per-IP DROP above
	// the established-return rule and cuts sandboxd's toolbox replies.
	var rules []*nftables.Rule
	if pos > 1 {
		if rules, err = conn.GetRules(tbl, ch); err != nil {
			return fmt.Errorf("nft get rules for insert pos: %w", err)
		}
	}
	queueAt(conn, rules, pos, &nftables.Rule{Table: tbl, Chain: ch, Exprs: exprs})
	if err := conn.Flush(); err != nil {
		if isNetlinkNotExist(err) {
			// The anchor went too (a floor swap moves the jump), or the
			// chain did: list again.
			return fmt.Errorf("%w: nft insert: %v", errBatchStale, err)
		}
		return fmt.Errorf("nft insert: %w", err)
	}
	return nil
}

// KeepLast implements bottomBackend in one commit: the copies the plan adds
// (an add with no position goes at the end) and the deletes, by handle, go
// together, so the chain is never without a copy and a rule the deletes
// name can only be the one listed. A handle gone since the listing
// (ENOENT) applied nothing: list again, as the batch paths do.
func (b *netlinkBackend) KeepLast(chain string, specs [][]string) error {
	want := make([][]expr.Any, len(specs))
	for i, s := range specs {
		exprs, err := exprsFromRulespec(s...)
		if err != nil {
			return err
		}
		want[i] = exprs
	}
	tbl, ch, _ := lookupTableChain("filter", chain) // fails only for another table
	return retryStale(func() error { return b.keepLastOnce(tbl, ch, want) })
}

func (b *netlinkBackend) keepLastOnce(tbl *nftables.Table, ch *nftables.Chain, want [][]expr.Any) error {
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	rules, err := conn.GetRules(tbl, ch)
	if err != nil {
		return fmt.Errorf("nft get rules: %w", err)
	}
	match := make([]int, len(rules))
	for i, r := range rules {
		match[i] = slices.IndexFunc(want, func(w []expr.Any) bool { return exprsEqualIgnoringCounters(w, r.Exprs) })
	}
	add, del := planKeepLast(match, len(want))
	if len(add)+len(del) == 0 {
		return nil
	}
	for _, s := range add {
		conn.AddRule(&nftables.Rule{Table: tbl, Chain: ch, Exprs: want[s]})
	}
	for _, i := range del {
		if err := conn.DelRule(rules[i]); err != nil {
			return fmt.Errorf("nft del rule: %w", err)
		}
	}
	if err := conn.Flush(); err != nil {
		if isNetlinkNotExist(err) {
			return fmt.Errorf("%w: nft keep last: %v", errBatchStale, err)
		}
		return fmt.Errorf("nft keep last: %w", err)
	}
	return nil
}

func (b *netlinkBackend) Delete(table, chain string, rulespec ...string) error {
	want, err := exprsFromRulespec(rulespec...)
	if err != nil {
		return err
	}
	tbl, ch, err := lookupTableChain(table, chain)
	if err != nil {
		return err
	}
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	rules, err := conn.GetRules(tbl, ch)
	if err != nil {
		return fmt.Errorf("nft get rules: %w", err)
	}
	for _, r := range rules {
		if !exprsEqualIgnoringCounters(want, r.Exprs) {
			continue
		}
		if err := conn.DelRule(r); err != nil {
			return fmt.Errorf("nft del rule: %w", err)
		}
		if err := conn.Flush(); err != nil {
			// ENOENT mid-flush means a concurrent clear already removed it.
			if isNetlinkNotExist(err) {
				return err
			}
			return fmt.Errorf("nft flush del: %w", err)
		}
		return nil
	}
	return syscall.ENOENT
}

// EnsureUserChain creates the regular filter chain (e.g. AEROLVM-USER) if it is
// absent, in the iptables-nft compat `ip filter` table so `iptables -L` lists
// it and the Manager's per-IP DROP/ACCEPT rules land there. Idempotent: an
// existing chain (including a docker-created DOCKER-USER) is a no-op.
//
// NOTE: exercised offline only against the fake nftAPI (chain-exists idempotency
// + AddChain-on-absent). Live nftables realization requires CAP_NET_ADMIN and is
// covered by the containerd integration suite, not `make test`.
func (b *netlinkBackend) EnsureUserChain(chain string) error {
	tbl, _, err := lookupTableChain("filter", chain)
	if err != nil {
		return err
	}
	if chain == "" {
		return fmt.Errorf("ensure user chain: empty chain name")
	}
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	chains, err := conn.ListChains()
	if err != nil {
		return fmt.Errorf("nft list chains: %w", err)
	}
	for _, c := range chains {
		if c != nil && c.Name == chain && c.Table != nil &&
			c.Table.Name == tbl.Name && c.Table.Family == tbl.Family {
			return nil
		}
	}
	if err := ensureTable(conn, tbl); err != nil {
		return err
	}
	conn.AddChain(&nftables.Chain{Name: chain, Table: tbl})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft add chain %s: %w", chain, err)
	}
	return nil
}

// EnsureForwardJump inserts a `-j <userChain>` verdict at the top of the FORWARD
// base chain if absent, so bridged sandbox↔sandbox and egress traffic traverses
// our chain. Idempotent: an existing jump to userChain is a no-op. Re-runnable
// (see Manager.ReassertChain) because a dockerd restart can flush/reorder
// FORWARD and drop the jump.
//
// NOTE: same offline-coverage caveat as EnsureUserChain.
func (b *netlinkBackend) EnsureForwardJump(userChain string) error {
	tbl, _, err := lookupTableChain("filter", userChain)
	if err != nil {
		return err
	}
	if userChain == "" {
		return fmt.Errorf("ensure forward jump: empty chain name")
	}
	fwd := &nftables.Chain{Name: "FORWARD", Table: tbl}
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	// iptables-nft creates base chains lazily; a containerd-only host may
	// have the filter table but no FORWARD chain until something adds a
	// rule. Create it the way iptables-nft would, as EnsureInputChain does
	// for INPUT.
	if err := ensureBaseChain(conn, tbl, "FORWARD", nftables.ChainHookForward); err != nil {
		return err
	}
	rules, err := conn.GetRules(tbl, fwd)
	if err != nil {
		return fmt.Errorf("nft get FORWARD rules: %w", err)
	}
	for _, r := range rules {
		for _, e := range r.Exprs {
			if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictJump && v.Chain == userChain {
				return nil
			}
		}
	}
	// Counter before verdict mirrors iptables-nft's rule shape (see translator).
	conn.InsertRule(&nftables.Rule{
		Table: tbl,
		Chain: fwd,
		Exprs: []expr.Any{
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: userChain},
		},
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft insert FORWARD jump to %s: %w", userChain, err)
	}
	return nil
}

// inputEstablishedReturnExprs is the established-return rule in exactly the
// shape iptables-nft writes for `-m conntrack --ctstate RELATED,ESTABLISHED
// -j RETURN`: the xt conntrack match (rev 3), not a native ct expression.
// Matching iptables-nft byte for byte keeps `iptables -S` able to list the
// chain (a native rule it can't render breaks its listing) and lets the exec
// backend find and reuse a rule this backend created, and vice versa.
func inputEstablishedReturnExprs() []expr.Any {
	info := &xt.ConntrackMtinfo3{}
	info.MatchFlags = uint16(xt.ConntrackState)
	info.StateMask = uint16(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
	return []expr.Any{
		&expr.Match{Name: "conntrack", Rev: 3, Info: info},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}
}

func isEstablishedReturn(r *nftables.Rule) bool {
	var ct, ret bool
	for _, e := range r.Exprs {
		switch x := e.(type) {
		case *expr.Match:
			ct = ct || x.Name == "conntrack"
		case *expr.Verdict:
			ret = ret || x.Kind == expr.VerdictReturn
		}
	}
	return ct && ret
}

// EnsureInputChain creates the input chain (see inputBootstrapBackend), its
// established-return first rule, and the INPUT jump. Each step is idempotent.
//
// NOTE: same offline-coverage caveat as EnsureUserChain; the live kernel
// path is exercised by the integration-tagged test.
func (b *netlinkBackend) EnsureInputChain(chain string) error {
	if err := b.EnsureUserChain(chain); err != nil {
		return err
	}
	tbl, ch, err := lookupTableChain("filter", chain)
	if err != nil {
		return err
	}
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	rules, err := conn.GetRules(tbl, ch)
	if err != nil {
		return fmt.Errorf("nft get %s rules: %w", chain, err)
	}
	hasReturn := false
	for _, r := range rules {
		if isEstablishedReturn(r) {
			hasReturn = true
			break
		}
	}
	if !hasReturn {
		conn.InsertRule(&nftables.Rule{Table: tbl, Chain: ch, Exprs: inputEstablishedReturnExprs()})
		if err := conn.Flush(); err != nil {
			return fmt.Errorf("nft insert %s established return: %w", chain, err)
		}
	}
	input := &nftables.Chain{Name: "INPUT", Table: tbl}
	// iptables-nft creates base chains lazily, on the first rule added to
	// them, and dockerd never adds one to INPUT. So on a docker or containerd
	// host the filter table usually has FORWARD but no INPUT chain yet.
	if err := ensureBaseChain(conn, tbl, "INPUT", nftables.ChainHookInput); err != nil {
		return err
	}
	inRules, err := conn.GetRules(tbl, input)
	if err != nil {
		return fmt.Errorf("nft get INPUT rules: %w", err)
	}
	for _, r := range inRules {
		for _, e := range r.Exprs {
			if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictJump && v.Chain == chain {
				return nil
			}
		}
	}
	conn.InsertRule(&nftables.Rule{
		Table: tbl,
		Chain: input,
		Exprs: []expr.Any{
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: chain},
		},
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft insert INPUT jump to %s: %w", chain, err)
	}
	return nil
}

func lookupTableChain(table, chain string) (*nftables.Table, *nftables.Chain, error) {
	if table != "filter" {
		return nil, nil, fmt.Errorf("netlink backend: unsupported table %q (want filter)", table)
	}
	tbl := &nftables.Table{Family: nftables.TableFamilyIPv4, Name: table}
	ch := &nftables.Chain{Name: chain, Table: tbl}
	return tbl, ch, nil
}

// EnsureJumpChain implements floorBackend: child exists and parent's first
// rule jumps to it.
//
// NOTE: same offline-coverage caveat as EnsureUserChain; the live kernel
// path is exercised by the kerneltest-tagged floor test.
func (b *netlinkBackend) EnsureJumpChain(parent, child string) error {
	if err := b.EnsureUserChain(child); err != nil {
		return err
	}
	tbl, pch, err := lookupTableChain("filter", parent)
	if err != nil {
		return err
	}
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	rules, err := conn.GetRules(tbl, pch)
	if err != nil {
		return fmt.Errorf("nft get %s rules: %w", parent, err)
	}
	isJump := func(r *nftables.Rule) bool {
		for _, e := range r.Exprs {
			if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictJump && v.Chain == child {
				return true
			}
		}
		return false
	}
	var lower []*nftables.Rule
	for i, r := range rules {
		if isJump(r) {
			if i == 0 {
				return nil
			}
			lower = append(lower, r)
		}
	}
	// One batch: the new top jump goes in and any lower one comes out by its
	// handle (stable, unlike a position), so there is no moment without it.
	conn.InsertRule(&nftables.Rule{Table: tbl, Chain: pch, Exprs: []expr.Any{
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictJump, Chain: child},
	}})
	for _, r := range lower {
		if err := conn.DelRule(r); err != nil {
			return fmt.Errorf("nft delete lower %s jump to %s: %w", parent, child, err)
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft insert %s jump to %s: %w", parent, child, err)
	}
	return nil
}

// FlushChain implements floorBackend.
func (b *netlinkBackend) FlushChain(chain string) error {
	tbl, ch, err := lookupTableChain("filter", chain)
	if err != nil {
		return err
	}
	conn, err := b.newConn()
	if err != nil {
		return err
	}
	conn.FlushChain(&nftables.Chain{Name: ch.Name, Table: tbl})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft flush %s: %w", chain, err)
	}
	return nil
}

// ensureBaseChain adds a filter base chain (policy accept, priority 0) when
// the table has none of that name yet.
// ensureTable queues the table's creation, in the caller's batch, when it
// does not exist yet. On a host with Docker or iptables-nft in use, the ip
// filter table is always there; in a network namespace nothing has touched
// (a Kubernetes worker pod's), there are no tables at all, and adding a
// chain to a missing table failed with ENOENT, so sandboxd exited at boot
// (Kubernetes Phase 0, finding F1). Listed first, not added blindly: adding
// an existing table is an update, and nothing here should change a table
// someone else made.
func ensureTable(conn nftAPI, tbl *nftables.Table) error {
	tables, err := conn.ListTablesOfFamily(tbl.Family)
	if err != nil {
		return fmt.Errorf("nft list tables: %w", err)
	}
	for _, t := range tables {
		if t != nil && t.Name == tbl.Name {
			return nil
		}
	}
	conn.AddTable(tbl)
	return nil
}

func ensureBaseChain(conn nftAPI, tbl *nftables.Table, name string, hook *nftables.ChainHook) error {
	chains, err := conn.ListChains()
	if err != nil {
		return fmt.Errorf("nft list chains: %w", err)
	}
	for _, c := range chains {
		if c != nil && c.Name == name && c.Table != nil && c.Table.Name == tbl.Name && c.Table.Family == tbl.Family {
			return nil
		}
	}
	if err := ensureTable(conn, tbl); err != nil {
		return err
	}
	accept := nftables.ChainPolicyAccept
	conn.AddChain(&nftables.Chain{
		Name:     name,
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  hook,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft add %s base chain: %w", name, err)
	}
	return nil
}

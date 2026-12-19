package netrules

import (
	"fmt"
	"net/netip"
	"strings"
)

// EnsureChain bootstraps the filter user chain and its FORWARD jump once per
// Manager lifetime. Idempotent and latched like EnsureLayer4Ready: concurrent
// callers single-flight through chainMu; success sets chainReady.
func (m *Manager) EnsureChain() error {
	if !m.Enabled() {
		return nil
	}
	if m.chainReady.Load() {
		return nil
	}
	m.chainMu.Lock()
	defer m.chainMu.Unlock()
	if m.chainReady.Load() {
		return nil
	}
	boot, ok := m.ipt.(bootstrapBackend)
	if !ok {
		// Fail loud, never silently latch success. A backend that cannot create
		// the user chain + FORWARD jump means every per-IP egress rule the driver
		// later inserts is either rejected (missing chain) or never traversed
		// (missing jump) — i.e. requested isolation silently fails. Both shipped
		// backends (exec, netlink) implement bootstrapBackend; this guards against
		// a future backend regressing the contract.
		return fmt.Errorf("netrules: backend %T cannot bootstrap the %s chain; containerd egress isolation would be silently ineffective", m.ipt, m.filterChain())
	}
	chain := m.filterChain()
	if err := boot.EnsureUserChain(chain); err != nil {
		return err
	}
	if err := boot.EnsureForwardJump(chain); err != nil {
		return err
	}
	if err := m.ensureBridgeForwardAccept(); err != nil {
		return err
	}
	m.chainReady.Store(true)
	return nil
}

// bottomBackend keeps rules at the bottom of a chain. Both shipped
// backends have it.
type bottomBackend interface {
	// KeepLast leaves exactly one copy of each spec in chain, every one of
	// them below all other rules, from one listing of chain: the plan of
	// planKeepLast, with any copy it adds in before any it deletes goes. A
	// chain that already ends in one copy of each is not written to.
	KeepLast(chain string, specs [][]string) error
}

// planKeepLast is the work that leaves one copy of each spec at the bottom
// of a chain. match holds, for each rule of the listing in order, the index
// of the spec it is a copy of, or -1 for any other rule. A copy is in place
// when no other rule sits below it; add is every spec with no copy in place,
// del every copy but the lowest one in place of its spec, top first and
// maxDupSweep at most (a later pass takes the rest). The copy kept is the
// lowest of its spec, the one added included, so a backend that deletes by
// spec (iptables -D takes the first match from the top) can delete as many
// copies as del names for that spec and keep the right one.
func planKeepLast(match []int, specs int) (add, del []int) {
	tail := len(match)
	for tail > 0 && match[tail-1] >= 0 {
		tail--
	}
	keep := make([]int, specs)
	for s := range keep {
		keep[s] = -1
	}
	for i := tail; i < len(match); i++ {
		keep[match[i]] = i
	}
	for s, i := range keep {
		if i < 0 {
			add = append(add, s)
		}
	}
	for i, s := range match {
		if s >= 0 && i != keep[s] && len(del) < maxDupSweep {
			del = append(del, i)
		}
	}
	return add, del
}

// ensureBridgeForwardAccept keeps the subnet-scoped FORWARD ACCEPT rules for
// the sandbox bridge, so its traffic survives dockerd's FORWARD DROP policy,
// at the END of the user chain, BELOW every per-IP rule (those go in at the
// top): a blocked or egress-policied sandbox is still dropped, while an
// unrestricted sandbox gets egress + sandbox↔sandbox connectivity. The chain
// is ours and has no other rule that must stay last.
//
// One listing, then KeepLast's plan. A copy above any per-IP rule matches
// that sandbox's packets first, so its allow and deny lists stop applying;
// an older daemon could put one there (it inserted at the top whenever a
// listing missed the ACCEPT, see deleteUntilGone) and kept it, since it only
// added what was missing. The re-assert now moves it: a copy goes in at the
// bottom before the misplaced one goes, so the bridge is never without one
// (the netlink backend does both in one commit). It never adds anywhere but
// the bottom, so a listing that missed a copy costs a duplicate there, which
// the next pass removes. A chain already in order is read, not written, on
// every tick. No-op when no bridge subnet is set (dockerd path). Uses only
// -s/-d matches so it is expressible on both the exec and netlink backends.
func (m *Manager) ensureBridgeForwardAccept() error {
	if m == nil || strings.TrimSpace(m.bridgeSubnet) == "" {
		return nil
	}
	kb, ok := m.ipt.(bottomBackend)
	if !ok {
		// Fail loud, as EnsureChain does: the top is the one place these
		// ACCEPTs must never go.
		return fmt.Errorf("netrules: backend %T cannot keep the bridge forward accept below the per-IP rules", m.ipt)
	}
	// The listing shows the network address (iptables -S masks it), and
	// the exec backend matches specs to it as text: a host address in the
	// setting would match no listed copy and add one on every pass.
	subnet := m.bridgeSubnet
	if p, err := netip.ParsePrefix(subnet); err == nil {
		subnet = p.Masked().String()
	}
	// One pass at a time: two exec passes that both saw a misplaced copy
	// would each add one and delete as many as they saw, which can leave
	// none (rootd's EnsureHost runs the re-assert beside its ticker).
	m.bridgeMu.Lock()
	defer m.bridgeMu.Unlock()
	if err := kb.KeepLast(m.filterChain(), [][]string{
		{"-s", subnet, "-j", "ACCEPT"},
		{"-d", subnet, "-j", "ACCEPT"},
	}); err != nil {
		return fmt.Errorf("keep bridge forward accept last: %w", err)
	}
	return nil
}

// ReassertChain re-runs the chain + FORWARD-jump bootstrap WITHOUT the latch, so
// a caller (e.g. the containerd netns reconcile ticker) can re-assert the jump
// after a dockerd restart flushes/reorders FORWARD and drops it. Both steps are
// idempotent; a no-op when disabled or the backend cannot bootstrap.
func (m *Manager) ReassertChain() error {
	if m == nil || !m.Enabled() {
		return nil
	}
	boot, ok := m.ipt.(bootstrapBackend)
	if !ok {
		return nil
	}
	chain := m.filterChain()
	if err := boot.EnsureUserChain(chain); err != nil {
		return err
	}
	if err := boot.EnsureForwardJump(chain); err != nil {
		return err
	}
	if err := m.ensureBridgeForwardAccept(); err != nil {
		return err
	}
	// A flushed or reordered chain gets the floor's jump back on top.
	if fb, ok := m.ipt.(floorBackend); ok && m.floorFirst.Load() {
		if floor, _ := m.floorChain.Load().(string); floor != "" {
			return fb.EnsureJumpChain(chain, floor)
		}
	}
	return nil
}

// ResetChainLatch clears the bootstrap latch. Test-only seam.
func (m *Manager) ResetChainLatch() {
	if m == nil {
		return
	}
	m.chainReady.Store(false)
}

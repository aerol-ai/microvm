// Package hostport forwards raw-TCP host ports in the kernel
// (plans/ingress-proxy-routing.md §3.5, task T7, decision "kernel DNAT").
//
// Raw-TCP exposures used to be one Caddy layer4 server per host port. Every
// expose, unexpose, stop and failover was a Caddy config write, and each write
// reloads Caddy's whole config. Moving them into sandboxd userspace would have
// reset every TCP session on each sandboxd restart, because an accepted socket
// dies with its process. Kernel forwarding avoids both: bytes never touch
// sandboxd, sessions live in conntrack and survive any sandboxd restart, and
// sandboxd only programs rules.
//
//	nat    PREROUTING / OUTPUT (dst-type LOCAL) ─▶ AEROLVM-HOSTPORT
//	         -p tcp --dport HP  -j DNAT --to ip:port    owner → container
//	                                                    ingress → owner:HP
//	         -p tcp --dport HP  -j REDIRECT --to-ports R  wake / WASM / isolate
//	                                                    (sandboxd splices; it
//	                                                    reads SO_ORIGINAL_DST)
//	nat    POSTROUTING ─▶ AEROLVM-HOSTPORT-POST
//	         -p tcp -d ip --dport port -j MASQUERADE    ingress → owner hop only,
//	                                                    so replies return here
//	filter FORWARD (pos 1) ─▶ AEROLVM-HOSTPORT-FWD
//	         -p tcp -m conntrack --ctstate DNAT --ctorigdstport HP -j ACCEPT
//	         both directions of the DNAT'd connection, ahead of any DROP policy
//
// net.ipv4.ip_forward is switched on at bootstrap. A pure ingress node runs
// no sandbox runtime, so nothing else enables it, and the kernel silently
// dropped every DNAT'd packet bound for a remote owner. Found live on
// cluster-hetero-lite-routing: every raw-TCP dial through the ingress-only
// node timed out.
//
// Every rule carries the comment "aerolvm-hp-<HP>", so Reconcile can find
// drift after a restart without trusting in-memory state. Removing a port
// also flushes its conntrack entries: without that, DNAT'd sessions outlive
// the rule and an unexpose would not actually cut access.
package hostport

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ChainNAT  = "AEROLVM-HOSTPORT"
	ChainPost = "AEROLVM-HOSTPORT-POST"
	ChainFwd  = "AEROLVM-HOSTPORT-FWD"

	commentPrefix = "aerolvm-hp-"
)

// Backend is the iptables subset the forwarder needs. It is implemented by
// NewIPTablesBackend in production and by an in-memory table in tests.
type Backend interface {
	ChainExists(table, chain string) (bool, error)
	NewChain(table, chain string) error
	Exists(table, chain string, spec ...string) (bool, error)
	Insert(table, chain string, pos int, spec ...string) error
	Append(table, chain string, spec ...string) error
	Delete(table, chain string, spec ...string) error
	// List returns a chain's rules in iptables-save form ("-A CHAIN ...").
	List(table, chain string) ([]string, error)
}

// ConntrackFlusher drops tracked TCP connections whose original destination
// port is hostPort. Linux uses netlink; elsewhere it is a no-op.
type ConntrackFlusher func(hostPort int) error

// StaleFlowFlusher drops tracked TCP connections whose original destination
// port is hostPort and that reach none of keep, told by their reply source
// (Target.repliesFrom). It is the owed flush of a host port that has a
// target again (owed.go). Linux uses netlink; elsewhere it is a no-op.
type StaleFlowFlusher func(hostPort int, keep []Target) error

// Kind is how a host port is forwarded.
type Kind int

const (
	// DNAT rewrites to Addr. Masquerade is set for a remote target (the
	// ingress → owner hop), so the owner replies to this node.
	DNAT Kind = iota
	// Redirect delivers to the local sandboxd listener on RedirectPort, for
	// targets the kernel can't reach directly: stopped/wake sandboxes, and
	// WASM/isolate loopback mediators.
	Redirect
)

// Target is where one host port goes.
type Target struct {
	Kind         Kind
	Addr         netip.AddrPort
	Masquerade   bool
	RedirectPort int
}

func (t Target) valid() error {
	switch t.Kind {
	case DNAT:
		if !t.Addr.IsValid() || t.Addr.Port() == 0 {
			return fmt.Errorf("hostport: DNAT target needs ip:port")
		}
		if t.Addr.Addr().IsLoopback() {
			return fmt.Errorf("hostport: cannot DNAT external traffic to loopback %s; use Redirect", t.Addr)
		}
	case Redirect:
		if t.RedirectPort <= 0 || t.RedirectPort > 65535 {
			return fmt.Errorf("hostport: invalid redirect port %d", t.RedirectPort)
		}
	default:
		return fmt.Errorf("hostport: unknown kind %d", t.Kind)
	}
	return nil
}

// Forwarder owns the three chains and the per-port rules.
type Forwarder struct {
	b     Backend
	flush ConntrackFlusher

	ready  atomic.Bool
	bootMu sync.Mutex

	mu    sync.Mutex
	rules map[int]Target
	// foreign are the rules of ours another process wrote, by host port,
	// read once by the first Set (foreignRead); Reconcile settles them all.
	foreign     map[int][]foreignRule
	foreignRead bool

	// owed are the host ports whose rules are gone and whose tracked
	// connections still wait for a flush (owed.go).
	owed map[int]bool
	// owedKeep holds, for an owed port that has a target again, every
	// target it has had since: its owed flush cuts only the flows that
	// reach none of them (flushStale). Memory only: the file keeps ports.
	owedKeep   map[int][]Target
	flushStale StaleFlowFlusher
	owedPath   string // PersistOwed's file, "" to keep the set in memory only
	owedSaved  bool   // the file holds a set (so an empty set removes it)
	owedOnDisk string // what the file holds, so an unchanged set is not written again
	owedNoted  int    // this forwarder's share of the gauge
	log        *slog.Logger
	owedLogged time.Time // the last failed-retry line
	now        func() time.Time
	after      func(time.Duration) <-chan time.Time // RetryOwedFlushes's clock
}

func New(b Backend, flush ConntrackFlusher) *Forwarder {
	return &Forwarder{b: b, flush: flush, rules: map[int]Target{}, owed: map[int]bool{}, owedKeep: map[int][]Target{}, now: time.Now, after: time.After}
}

// SetStaleFlowFlusher sets how an owed host port that has a target again
// is flushed: only its flows that reach none of its targets since (#2137).
// Without one such a port leaves the owed set unflushed, as before.
func (f *Forwarder) SetStaleFlowFlusher(fn StaleFlowFlusher) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushStale = fn
}

func comment(hp int) []string {
	return []string{"-m", "comment", "--comment", commentPrefix + strconv.Itoa(hp)}
}

// ensureChains creates the chains and their jumps once. The atomic.Bool fast
// path plus mutex single-flight follows the EnsureLayer4Ready pattern.
func (f *Forwarder) ensureChains() error {
	if f.ready.Load() {
		return nil
	}
	f.bootMu.Lock()
	defer f.bootMu.Unlock()
	if f.ready.Load() {
		return nil
	}
	for _, c := range []struct{ table, chain string }{{"nat", ChainNAT}, {"nat", ChainPost}, {"filter", ChainFwd}} {
		ok, err := f.b.ChainExists(c.table, c.chain)
		if err != nil {
			return fmt.Errorf("hostport: check chain %s/%s: %w", c.table, c.chain, err)
		}
		if !ok {
			if err := f.b.NewChain(c.table, c.chain); err != nil {
				return fmt.Errorf("hostport: create chain %s/%s: %w", c.table, c.chain, err)
			}
		}
	}
	local := []string{"-m", "addrtype", "--dst-type", "LOCAL", "-j", ChainNAT}
	jumps := []struct {
		table, chain string
		spec         []string
	}{
		{"nat", "PREROUTING", local},
		{"nat", "OUTPUT", local},
		{"nat", "POSTROUTING", []string{"-j", ChainPost}},
		{"filter", "FORWARD", []string{"-j", ChainFwd}},
	}
	for _, j := range jumps {
		ok, err := f.b.Exists(j.table, j.chain, j.spec...)
		if err != nil {
			return fmt.Errorf("hostport: check jump %s/%s: %w", j.table, j.chain, err)
		}
		if !ok {
			// Position 1: ahead of Docker/CNI chains, which may DROP or
			// DNAT the same traffic first.
			if err := f.b.Insert(j.table, j.chain, 1, j.spec...); err != nil {
				return fmt.Errorf("hostport: insert jump %s/%s: %w", j.table, j.chain, err)
			}
		}
	}
	if err := enableIPForward(); err != nil {
		return fmt.Errorf("hostport: enable net.ipv4.ip_forward (DNAT to a remote owner needs it): %w", err)
	}
	f.ready.Store(true)
	return nil
}

// Ready sets up the chains and their jumps (once) and says whether this
// node can write them. Ingress proxy routing calls it before it engages,
// so a node without iptables rights (a pod without root) refuses routing at
// once instead of failing at the commit's prune.
func (f *Forwarder) Ready() error { return f.ensureChains() }

// enableIPForward is a seam over the platform sysctl write (tests replace it).
var enableIPForward = platformEnableIPForward

func natSpec(hp int, t Target) []string {
	s := []string{"-p", "tcp", "--dport", strconv.Itoa(hp)}
	s = append(s, comment(hp)...)
	if t.Kind == Redirect {
		return append(s, "-j", "REDIRECT", "--to-ports", strconv.Itoa(t.RedirectPort))
	}
	return append(s, "-j", "DNAT", "--to-destination", t.Addr.String())
}

// fwdSpec accepts BOTH directions of hp's DNAT'd connections. The conntrack
// match keys on the connection's original destination port (the host port),
// so replies from the owner pass too. Matching "-d target --dport port"
// covered only the original direction, and relied on some other rule to
// accept the replies. A pure ingress node has no such rule.
func fwdSpec(hp int, _ Target) []string {
	s := []string{"-p", "tcp", "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdstport", strconv.Itoa(hp)}
	return append(append(s, comment(hp)...), "-j", "ACCEPT")
}

func postSpec(hp int, t Target) []string {
	s := []string{"-p", "tcp", "-d", t.Addr.Addr().String(), "--dport", strconv.Itoa(int(t.Addr.Port()))}
	return append(append(s, comment(hp)...), "-j", "MASQUERADE")
}

// Ensure forwards hp to t, idempotently. A changed target replaces the old
// rules. Sessions already tracked keep their original mapping until they
// end; that is how a sandbox wake (Redirect → DNAT) keeps the connection
// that woke it.
func (f *Forwarder) Ensure(hp int, t Target) error {
	if hp <= 0 || hp > 65535 {
		return fmt.Errorf("hostport: invalid host port %d", hp)
	}
	if err := t.valid(); err != nil {
		return err
	}
	if err := f.ensureChains(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.rules[hp]; ok {
		if cur == t {
			// Re-assert (someone may have flushed). A Remove whose delete
			// failed left the port owed; it is wanted again.
			if err := f.ensureRulesLocked(hp, t); err != nil {
				return err
			}
			f.retargetOwedLocked(hp, t)
			return nil
		}
		if err := f.deleteRulesLocked(hp, cur); err != nil {
			return err
		}
	}
	if err := f.ensureRulesLocked(hp, t); err != nil {
		return err
	}
	f.rules[hp] = t
	f.retargetOwedLocked(hp, t)
	return nil
}

func (f *Forwarder) ensureRulesLocked(hp int, t Target) error {
	add := func(table, chain string, spec []string) error {
		ok, err := f.b.Exists(table, chain, spec...)
		if err != nil {
			return fmt.Errorf("hostport: check %s/%s hp=%d: %w", table, chain, hp, err)
		}
		if ok {
			return nil
		}
		if err := f.b.Append(table, chain, spec...); err != nil {
			return fmt.Errorf("hostport: append %s/%s hp=%d: %w", table, chain, hp, err)
		}
		return nil
	}
	// Accept/masquerade before the DNAT, so the moment traffic is rewritten
	// it is already allowed through.
	if t.Kind == DNAT {
		if err := add("filter", ChainFwd, fwdSpec(hp, t)); err != nil {
			return err
		}
		if t.Masquerade {
			if err := add("nat", ChainPost, postSpec(hp, t)); err != nil {
				return err
			}
		}
	}
	return add("nat", ChainNAT, natSpec(hp, t))
}

func (f *Forwarder) deleteRulesLocked(hp int, t Target) error {
	del := func(table, chain string, spec []string) error {
		ok, err := f.b.Exists(table, chain, spec...)
		if err != nil {
			return fmt.Errorf("hostport: check %s/%s hp=%d: %w", table, chain, hp, err)
		}
		if !ok {
			return nil
		}
		if err := f.b.Delete(table, chain, spec...); err != nil {
			return fmt.Errorf("hostport: delete %s/%s hp=%d: %w", table, chain, hp, err)
		}
		return nil
	}
	// DNAT first: once it is gone no new traffic is rewritten, so removing
	// the accept/masquerade next cannot strand a half-forwarded flow.
	if err := del("nat", ChainNAT, natSpec(hp, t)); err != nil {
		return err
	}
	if t.Kind == DNAT {
		if err := del("filter", ChainFwd, fwdSpec(hp, t)); err != nil {
			return err
		}
		if t.Masquerade {
			if err := del("nat", ChainPost, postSpec(hp, t)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Set makes host port hp's rules in the kernel exactly t's, or none when
// t is nil, whatever process wrote them. With t nil it also flushes hp's
// tracked connections, as Remove does, so an unexpose cuts access. It is
// the root helper's Ensure and Remove (privilege mode split): a helper
// that restarts keeps no memory of the rules, and must still replace or
// remove what an earlier helper process left, which Ensure and Remove,
// trusting memory, would not. So the first Set reads the three chains
// once and keeps the rules this process did not write, by host port
// (foreign); a Set of such a port removes those that do not match t. Every
// other Set is Ensure or Remove at their cost: the helper is the one
// writer, and calls Set one at a time.
func (f *Forwarder) Set(hp int, t *Target) error {
	if hp <= 0 || hp > 65535 {
		return fmt.Errorf("hostport: invalid host port %d", hp)
	}
	if t != nil {
		if err := t.valid(); err != nil {
			return err
		}
	}
	if err := f.ensureChains(); err != nil {
		return err
	}
	f.mu.Lock()
	if err := f.readForeignLocked(); err != nil {
		f.mu.Unlock()
		return err
	}
	if t == nil {
		f.oweAheadLocked(hp)
	}
	// Each rule is forgotten as it goes, so a delete that fails half way
	// leaves only the rules still there for the retry to delete.
	for rules := f.foreign[hp]; len(rules) > 0; rules = rules[1:] {
		r := rules[0]
		if t != nil && ruleMatches(r.chain, r.spec, hp, *t) {
			continue
		}
		if err := f.b.Delete(r.table, r.chain, r.spec...); err != nil {
			f.foreign[hp] = rules
			f.mu.Unlock()
			return fmt.Errorf("hostport: delete %s/%s hp=%d: %w", r.table, r.chain, hp, err)
		}
	}
	delete(f.foreign, hp)
	cur, known := f.rules[hp]
	if known && (t == nil || cur != *t) {
		if err := f.deleteRulesLocked(hp, cur); err != nil {
			f.mu.Unlock()
			return err
		}
		delete(f.rules, hp)
	}
	if t != nil {
		err := f.ensureRulesLocked(hp, *t)
		if err == nil {
			f.rules[hp] = *t
			f.retargetOwedLocked(hp, *t)
		}
		f.mu.Unlock()
		return err
	}
	f.mu.Unlock()
	if f.flush == nil {
		return nil
	}
	return f.flushPort(hp)
}

// foreignRule is one rule of ours (by its comment) in the kernel that this
// process did not write.
type foreignRule struct {
	table, chain string
	spec         []string
}

// readForeignLocked reads the three chains once per process: every rule of
// ours for a port this process has not written is foreign. Caller holds
// f.mu.
func (f *Forwarder) readForeignLocked() error {
	if f.foreignRead {
		return nil
	}
	foreign := map[int][]foreignRule{}
	for _, c := range []struct{ table, chain string }{{"nat", ChainNAT}, {"nat", ChainPost}, {"filter", ChainFwd}} {
		rules, err := f.b.List(c.table, c.chain)
		if err != nil {
			return fmt.Errorf("hostport: list %s/%s: %w", c.table, c.chain, err)
		}
		for _, r := range rules {
			spec, hp, ours := parseRule(r, c.chain)
			if _, mine := f.rules[hp]; ours && !mine {
				foreign[hp] = append(foreign[hp], foreignRule{c.table, c.chain, spec})
			}
		}
	}
	f.foreign, f.foreignRead = foreign, true
	return nil
}

// Remove stops forwarding hp and flushes its tracked connections, so an
// unexpose actually cuts access. It is idempotent, and a call after a
// failed flush flushes again.
func (f *Forwarder) Remove(hp int) error {
	f.mu.Lock()
	cur, ok := f.rules[hp]
	if ok {
		f.oweAheadLocked(hp)
		if err := f.deleteRulesLocked(hp, cur); err != nil {
			// Still owed: some rules may be gone, and the retry deletes
			// the rest and flushes.
			f.mu.Unlock()
			return err
		}
		delete(f.rules, hp)
	}
	owed := f.owed[hp]
	f.mu.Unlock()
	if !owed {
		// Not ours in memory, and no flush owed. After a restart a stale
		// rule may still exist in the kernel; Reconcile is the authority
		// for those.
		return nil
	}
	return f.flushPort(hp)
}

// Reconcile makes the kernel match desired exactly. Rules this forwarder owns
// (by comment) that are not desired, or no longer match, are deleted, and
// their conntrack entries flushed. Every desired rule is ensured. It runs at
// boot and periodically, so drift from a restart, a manual flush or a
// crashed apply heals, and nothing is inferred from in-memory state alone.
func (f *Forwarder) Reconcile(desired map[int]Target) error {
	for hp, t := range desired {
		if hp <= 0 || hp > 65535 {
			return fmt.Errorf("hostport: invalid host port %d", hp)
		}
		if err := t.valid(); err != nil {
			return fmt.Errorf("hostport: hp=%d: %w", hp, err)
		}
	}
	if err := f.ensureChains(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reconcileLocked(desired)
}

// PruneUnasserted is Reconcile with desired = every rule asserted through
// Ensure since this process started. Call it after the boot re-assert pass
// (owner reconcile + ingress reconcile) has replayed every live exposure:
// what's left in the kernel belongs to exposures that went away while
// sandboxd was down. Stale rules are dangerous: a reused container IP
// would expose the new sandbox's port. The desired set is taken under the
// same lock, so a concurrent Ensure is never pruned.
func (f *Forwarder) PruneUnasserted() error {
	if err := f.ensureChains(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	desired := make(map[int]Target, len(f.rules))
	for hp, t := range f.rules {
		desired[hp] = t
	}
	return f.reconcileLocked(desired)
}

// Clear removes every rule of ours and creates nothing: no chain, no jump,
// no ip_forward change. A node that no longer forwards host ports
// (SB_HOSTPORT_FORWARDING=false) calls it for the rules an earlier boot
// wrote. Left in place they would keep sending each host port to the owner
// it had then, and host ports are reused, so a connection could reach
// another sandbox than its link names. A chain that is not there holds
// nothing to remove.
func (f *Forwarder) Clear() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.deleteUndesiredLocked(nil, true); err != nil {
		return err
	}
	f.rules = map[int]Target{}
	f.foreign, f.foreignRead = nil, true
	return f.flushOwedLocked()
}

func (f *Forwarder) reconcileLocked(desired map[int]Target) error {
	if err := f.deleteUndesiredLocked(desired, false); err != nil {
		return err
	}
	next := make(map[int]Target, len(desired))
	for hp, t := range desired {
		if err := f.ensureRulesLocked(hp, t); err != nil {
			f.settleOwedLocked()
			return err
		}
		next[hp] = t
		// Wanted again: only its old flows are flushed, below (owed.go).
		f.keepOwedLocked(hp, t)
	}
	f.rules = next
	// The kernel now holds exactly desired: nothing foreign is left.
	f.foreign, f.foreignRead = nil, true
	return f.flushOwedLocked()
}

// deleteUndesiredLocked deletes every rule of ours that desired does not
// hold. It lists the three chains first, owes a flush to every host port
// that is not desired and has rules to go (write-ahead, so a delete that
// fails half way or a crash still leaves them owed), then deletes. With
// skipMissing, a chain that does not exist is skipped (Clear); otherwise
// the chains were just ensured, and listing one that is gone fails.
func (f *Forwarder) deleteUndesiredLocked(desired map[int]Target, skipMissing bool) error {
	type stale struct {
		table, chain, rule string
		spec               []string
	}
	var dels []stale
	var gone []int
	for _, c := range []struct{ table, chain string }{{"nat", ChainNAT}, {"nat", ChainPost}, {"filter", ChainFwd}} {
		if skipMissing {
			ok, err := f.b.ChainExists(c.table, c.chain)
			if err != nil {
				return fmt.Errorf("hostport: check chain %s/%s: %w", c.table, c.chain, err)
			}
			if !ok {
				continue
			}
		}
		rules, err := f.b.List(c.table, c.chain)
		if err != nil {
			return fmt.Errorf("hostport: list %s/%s: %w", c.table, c.chain, err)
		}
		for _, r := range rules {
			spec, hp, ours := parseRule(r, c.chain)
			if !ours {
				continue
			}
			// Compare by MEANING, not text: iptables normalizes what it lists
			// ("-m tcp" after "-p tcp", "-d 10.0.0.5/32"), so a textual
			// compare would call every rule stale and churn it, leaving a
			// window with no forwarding for new connections.
			if t, ok := desired[hp]; ok && ruleMatches(c.chain, spec, hp, t) {
				continue
			}
			dels = append(dels, stale{c.table, c.chain, r, spec})
			if _, keep := desired[hp]; !keep {
				gone = append(gone, hp)
			}
		}
	}
	f.oweAheadLocked(gone...)
	for _, d := range dels {
		if err := f.b.Delete(d.table, d.chain, d.spec...); err != nil {
			return fmt.Errorf("hostport: delete stale %s/%s %q: %w", d.table, d.chain, d.rule, err)
		}
	}
	return nil
}

// ruleMatches reports whether a listed rule in chain is exactly what target t
// needs, read semantically from its spec.
func ruleMatches(chain string, spec []string, hp int, t Target) bool {
	val := func(flag string) string {
		for i := 0; i+1 < len(spec); i++ {
			if spec[i] == flag {
				return strings.TrimSuffix(spec[i+1], "/32")
			}
		}
		return ""
	}
	jump := val("-j")
	switch chain {
	case ChainNAT:
		if t.Kind == Redirect {
			return jump == "REDIRECT" && val("--to-ports") == strconv.Itoa(t.RedirectPort)
		}
		return jump == "DNAT" && val("--to-destination") == t.Addr.String()
	case ChainFwd:
		return t.Kind == DNAT && jump == "ACCEPT" &&
			val("--ctstate") == "DNAT" && val("--ctorigdstport") == strconv.Itoa(hp)
	case ChainPost:
		return t.Kind == DNAT && t.Masquerade && jump == "MASQUERADE" &&
			val("-d") == t.Addr.Addr().String() && val("--dport") == strconv.Itoa(int(t.Addr.Port()))
	}
	return false
}

// parseRule reads an iptables-save line ("-A CHAIN <spec>"). It reports
// whether the rule is ours (it carries our comment) and for which host port.
func parseRule(line, chain string) (spec []string, hp int, ours bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "-A" || fields[1] != chain {
		return nil, 0, false
	}
	spec = fields[2:]
	for i := 0; i+1 < len(spec); i++ {
		if spec[i] == "--comment" {
			c := strings.Trim(spec[i+1], `"`)
			spec[i+1] = c
			if n, ok := strings.CutPrefix(c, commentPrefix); ok {
				if v, err := strconv.Atoi(n); err == nil {
					return spec, v, true
				}
			}
		}
	}
	return spec, 0, false
}

// Ports lists the host ports currently forwarded (in memory), sorted.
func (f *Forwarder) Ports() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int, 0, len(f.rules))
	for hp := range f.rules {
		out = append(out, hp)
	}
	sort.Ints(out)
	return out
}

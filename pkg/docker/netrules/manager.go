package netrules

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/coreos/go-iptables/iptables"
)

// ruleNotExist reports whether a delete failed only because the rule was
// already absent. The message differs by iptables flavor: legacy says
// "No chain/target/match by that name", iptables-nft (Ubuntu 22.04's
// default) says "Bad rule (does a matching rule exist in that chain?)".
// go-iptables' typed error knows every flavor; the string fallback covers
// backends that return plain errors (the RuleBackend test seam). Matching
// only the legacy string here is exactly the bug that made every warm-pool
// adopt fail on iptables-nft hosts: the duplicate-sweep loop's terminating
// "rule gone" probe read as a fatal error.
func ruleNotExist(err error) bool {
	if err == nil {
		return false
	}
	var iptErr *iptables.Error
	if errors.As(err, &iptErr) {
		return iptErr.IsNotExist()
	}
	msg := err.Error()
	return strings.Contains(msg, "No chain/target/match") ||
		strings.Contains(msg, "does a matching rule exist") ||
		strings.Contains(msg, "does not exist")
}

// RuleBackend is the subset of iptables operations the Manager drives.
// Production always wraps *go-iptables' IPTables; tests substitute an
// in-memory backend so rule-state semantics (which rules survive an adopt,
// a clear, a reapply) are assertable without root or a linux host.
type RuleBackend interface {
	Exists(table, chain string, rulespec ...string) (bool, error)
	Insert(table, chain string, pos int, rulespec ...string) error
	Delete(table, chain string, rulespec ...string) error
}

type Manager struct {
	enabled bool
	ipt     RuleBackend
	// userChain is the filter-table chain for per-IP rules (DOCKER-USER on
	// dockerd hosts, AEROLVM-USER under containerd). Empty defaults to
	// ChainDockerUser so existing docker-only wiring is unchanged.
	userChain string
	// ipMu guards ipLocks. Per-IP mutexes serialize Exists+Insert for one
	// container IP (poller / reconcile / SetNetworkLimits / Destroy can all
	// drive the same IP concurrently). Without per-IP exclusion, two callers
	// can both pass Exists and both Insert, leaving a duplicate that a
	// single Delete in Clear* won't fully remove.
	//
	// Sharding by IP (vs one global mu) lets concurrent creates for different
	// sandboxes proceed in parallel so netrules does not head-of-line-block
	// warm-create p99 under burst. Same-IP mutual exclusion is preserved.
	ipMu    sync.Mutex
	ipLocks map[string]*ipLock
	// chainReady latches true once EnsureChain has created the user chain and
	// FORWARD jump. Same atomic.Bool + chainMu single-flight shape as
	// Service.EnsureLayer4Ready.
	chainReady atomic.Bool
	chainMu    sync.Mutex
	// inputReady latches true once the AEROLVM-INPUT chain, its
	// established-return rule and the INPUT jump exist. Separate from
	// chainReady because the dockerd manager never runs EnsureChain (dockerd
	// owns DOCKER-USER) yet still needs host-INPUT protection (P0-5).
	inputReady atomic.Bool
	inputMu    sync.Mutex
	// bridgeSubnet, when set (containerd engine, e.g. 10.88.0.0/16), makes
	// EnsureChain also install subnet-scoped FORWARD ACCEPT rules for our
	// bridge. dockerd sets the FORWARD policy to DROP and only ACCEPTs docker0
	// traffic; without our own ACCEPTs, all aerolvm0 egress and sandbox↔sandbox
	// traffic is dropped by that policy. The CNI bridge plugin sets up the
	// bridge + NAT but not FORWARD ACCEPTs (libnetwork did that for docker0),
	// so it is ours (plan §4 item #5).
	bridgeSubnet string
	// bridgeMu runs one bridge ACCEPT pass at a time
	// (ensureBridgeForwardAccept).
	bridgeMu sync.Mutex
	// floorFirst is set once SetFloor runs: the user chain's first rule is
	// then the jump to the deny floor, and every other rule goes below it
	// (topPos). A per-sandbox ACCEPT above the jump would let that sandbox
	// past the floor (the cloud metadata endpoints, the operator's
	// deny_cidrs) by naming a floor address, or 0.0.0.0/0, in its allowlist.
	floorFirst atomic.Bool
	// floorChain is this manager's floor chain (FloorChainFor its subnet),
	// set with floorFirst; ReassertChain puts its jump back on top.
	floorChain atomic.Value // string
	// legacyFloorEmptied: the shared AEROLVM-FLOOR chain of an older daemon
	// has been emptied (once per manager).
	legacyFloorEmptied atomic.Bool
	// nodeGuard is the subnet and allowlist SetNodeGuard last installed,
	// which ReassertNodeGuard restores.
	nodeGuard atomic.Pointer[nodeGuardState]
	// setsReady: PrepareBlockSets succeeded, so block-alls are membership in
	// the block sets (blockset.go) rather than per-address rules.
	setsReady atomic.Bool
	// legacyConverted: PrepareBlockSets turned the per-address block rules
	// of an older daemon into set elements, so Lift needn't look for them.
	legacyConverted atomic.Bool
}

// topPos is the position of a rule that belongs at the top of the user
// chain: 1, or 2 below the floor's jump once there is one.
func (m *Manager) topPos() int {
	if m.floorFirst.Load() {
		return 2
	}
	return 1
}

// SetBridgeSubnet records the sandbox bridge subnet whose forwarded traffic
// EnsureChain/ReassertChain must ACCEPT (below any per-IP DROP). Empty = no-op.
func (m *Manager) SetBridgeSubnet(subnet string) {
	if m == nil {
		return
	}
	m.bridgeSubnet = strings.TrimSpace(subnet)
}

// ipLock is a refcounted per-IP mutex. Refs track in-flight holders so idle
// entries can be dropped — docker bridge IPs churn over a daemon lifetime.
type ipLock struct {
	mu   sync.Mutex
	refs int
}

// Backend names for SB_NETRULES_BACKEND.
const (
	BackendExec    = "exec"
	BackendNetlink = "netlink"

	ChainDockerUser  = "DOCKER-USER"
	ChainAerolvmUser = "AEROLVM-USER"
	// ChainAerolvmFC holds the per-guest-IP rules for Firecracker VMs (egress
	// Phase 4), apart from the container engines' chains: its FORWARD
	// accepts are scoped to the TAP subnet.
	ChainAerolvmFC = "AEROLVM-FC"
	// ChainAerolvmInput holds per-IP drops for traffic from restricted
	// sandboxes to the host itself (sandboxd API, SSH gateway, cluster port).
	// Shared by the dockerd and containerd managers: rules are keyed by
	// sandbox IP and the two bridges never share an IP.
	ChainAerolvmInput = "AEROLVM-INPUT"
)

// Comments on AEROLVM-INPUT rules. The block-all drop and the allowlist's
// input rules must stay disjoint for the same reason egressPolicyComment
// exists: a quota-driven ClearBlockAllEgress must never remove the
// allowlist's input drop, and ClearEgressPolicy must never lift a block.
const (
	inputBlockComment  = "sbx-input-block"
	inputPolicyComment = "sbx-egress"
)

func (m *Manager) filterChain() string {
	if m == nil || strings.TrimSpace(m.userChain) == "" {
		return ChainDockerUser
	}
	return m.userChain
}

func New(enabled bool) (*Manager, error) {
	return NewWithOptions(enabled, BackendExec, "")
}

// NewWithOptions builds a Manager with the chosen RuleBackend. userChain
// selects the filter chain for per-IP rules; empty defaults to DOCKER-USER.
// Unknown backend names error so misconfig is loud. Enabled backends are
// linux-only (see newEnabledManager); other platforms always return a
// disabled manager.
func NewWithOptions(enabled bool, backend, userChain string) (*Manager, error) {
	if strings.TrimSpace(userChain) == "" {
		userChain = ChainDockerUser
	}
	if !enabled || runtime.GOOS != "linux" {
		recordBackendSelected("disabled")
		return &Manager{enabled: false, userChain: userChain}, nil
	}
	return newEnabledManager(backend, userChain)
}

// NewWithBackend builds an enabled Manager over an injected backend. Test
// seam only — production wiring goes through New.
func NewWithBackend(backend RuleBackend) *Manager {
	return &Manager{enabled: backend != nil, ipt: backend}
}

func (m *Manager) Enabled() bool {
	return m != nil && m.enabled
}

// lockIP acquires the per-container-IP mutex and returns the unlock func.
// Callers must defer the result. Empty IP is a no-op (public methods already
// short-circuit before locking).
func (m *Manager) lockIP(ip string) func() {
	if m == nil || ip == "" {
		return func() {}
	}
	m.ipMu.Lock()
	if m.ipLocks == nil {
		m.ipLocks = make(map[string]*ipLock)
	}
	l := m.ipLocks[ip]
	if l == nil {
		l = &ipLock{}
		m.ipLocks[ip] = l
	}
	l.refs++
	m.ipMu.Unlock()

	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		m.ipMu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(m.ipLocks, ip)
		}
		m.ipMu.Unlock()
	}
}

// BlockAllEgress installs a DROP rule for traffic originating from
// containerIP. The rule lives in DOCKER-USER, the chain Docker explicitly
// reserves for operator-defined firewall rules. DOCKER-USER is jumped from
// FORWARD *before* DOCKER-FORWARD, so our DROP fires before Docker's
// blanket "iifname docker0 accept" rule that would otherwise short-circuit
// any rule appended directly to FORWARD. This works on iptables-legacy and
// on Docker 28+/iptables-nft (which writes through to nftables) alike.
func (m *Manager) BlockAllEgress(containerIP string) error {
	_, err := m.BlockAllEgressReport(containerIP)
	return err
}

// BlockAllEgressReport is BlockAllEgress with the idempotency outcome
// surfaced: inserted is true only when the rule was genuinely absent and had
// to be re-installed. Reconcile reapplies unconditionally (the Exists guard
// below is what makes that safe), so "we called Apply" is a constant rate and
// useless as a signal — "the rule was missing when we looked" is the actual
// isolation-drift event worth counting. Disabled manager and empty IP report
// inserted=false: nothing was installed, so nothing drifted.
func (m *Manager) BlockAllEgressReport(containerIP string) (bool, error) {
	if !m.Enabled() || containerIP == "" {
		return false, nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()
	if b := m.setsFor(containerIP); b != nil {
		return m.blockInSets(b, containerIP)
	}
	if b, ok := m.ipt.(batchBackend); ok {
		return m.blockAllEgressBatch(b, containerIP)
	}

	exists, err := m.ipt.Exists("filter", m.filterChain(), "-s", containerIP, "-j", "DROP")
	if err != nil {
		return false, fmt.Errorf("check existing egress rule: %w", err)
	}

	inserted := false
	if !exists {
		if err := m.ipt.Insert("filter", m.filterChain(), m.topPos(), "-s", containerIP, "-j", "DROP"); err != nil {
			return false, fmt.Errorf("insert egress rule: %w", err)
		}
		inserted = true
	}
	// Block-all also covers the host itself: without this drop a blocked
	// sandbox still reaches sandboxd's API, the SSH gateway and the cluster
	// port on its bridge gateway IP, which the FORWARD drop never sees.
	inputInserted, err := m.ensureInputRule(inputBlockSpec(containerIP))
	if err != nil {
		return inserted, err
	}
	return inserted || inputInserted, nil
}

// ClearBlockAllEgress removes containerIP's block-all for good, when the
// address is let go or about to be (destroy, a failed create, a stop): on
// the block sets it is Forget (the delete that pays the grace period); a
// sandbox that keeps its address and only stops being blocked is lifted
// instead (LiftBlockAllEgress).
func (m *Manager) ClearBlockAllEgress(containerIP string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()
	if b := m.setsFor(containerIP); b != nil {
		return m.forgetInSets(b, containerIP)
	}
	if b, ok := m.ipt.(batchBackend); ok {
		return m.clearBlockAllEgressBatch(b, containerIP)
	}

	if err := m.deleteUntilGone("filter", m.filterChain(), "-s", containerIP, "-j", "DROP"); err != nil {
		return fmt.Errorf("delete egress rule: %w", err)
	}
	return m.deleteInputRules(inputBlockSpec(containerIP))
}

// BlockAllIngress installs a DROP rule for traffic destined for containerIP,
// the mirror of BlockAllEgress on the destination axis. Used by the network
// quota enforcer when net_bytes_in_limit is crossed. The honest caveat (also
// documented in plans/network-usage-tracking.md): host-side ingress is
// counted after the NIC has accepted the packet, so the meter is "what the
// container would have seen" rather than "bytes spent on the wire." Same
// chain (DOCKER-USER) and idempotency check pattern as the egress mirror.
func (m *Manager) BlockAllIngress(containerIP string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()

	exists, err := m.ipt.Exists("filter", m.filterChain(), "-d", containerIP, "-j", "DROP")
	if err != nil {
		return fmt.Errorf("check existing ingress rule: %w", err)
	}
	if exists {
		return nil
	}

	if err := m.ipt.Insert("filter", m.filterChain(), m.topPos(), "-d", containerIP, "-j", "DROP"); err != nil {
		return fmt.Errorf("insert ingress rule: %w", err)
	}

	return nil
}

func (m *Manager) ClearBlockAllIngress(containerIP string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()

	if err := m.deleteUntilGone("filter", m.filterChain(), "-d", containerIP, "-j", "DROP"); err != nil {
		return fmt.Errorf("delete ingress rule: %w", err)
	}
	return nil
}

// egressPolicyComment tags every selective-egress rule (allowlist/blocklist) so
// it is distinguishable from the blanket BlockAllEgress / quota DROP, which
// carry no comment. This matters because an allowlist's catch-all is also
// "-s IP -j DROP": without the comment it would be the *same* iptables rule as
// the full-block DROP, and a quota-driven ClearBlockAllEgress would silently
// punch a hole in the allowlist. The comment keeps the two mechanisms disjoint.
const egressPolicyComment = "sbx-egress"

// ApplyEgressPolicy installs a per-container selective egress policy in
// DOCKER-USER, scoped by source IP and comment-tagged (see egressPolicyComment).
// The mode follows the shared allow-wins precedence (plans/
// egress-domain-filtering.md D4):
//   - allowCIDRs only → allowlist: ACCEPT each CIDR, DROP everything else.
//   - denyCIDRs only  → blocklist: DROP each CIDR, leave the rest to
//     Docker's default ACCEPT.
//   - both            → allow wins, then deny, then default ACCEPT: ACCEPTs
//     sit above the DROPs and there is no catch-all.
//
// "allow + deny 0.0.0.0/0" is the portable allowlist spelling (E2B's
// allowOut + denyOut all): normalizeLists maps it to allow-only here, in the
// one place every apply and clear goes through, so a clear from the stored
// row always mirrors what the apply installed.
//
// Re-apply is idempotent: every rule is Exists-checked before Insert, so the
// start/reconcile reapply paths can call this repeatedly without duplicating.
func (m *Manager) ApplyEgressPolicy(containerIP string, allowCIDRs, denyCIDRs []string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()
	allowCIDRs, denyCIDRs = normalizeLists(allowCIDRs, denyCIDRs)

	if len(allowCIDRs) > 0 && len(denyCIDRs) > 0 {
		// Mixed lists: DROPs first, then each ACCEPT at position 1 so every
		// ACCEPT lands above every DROP (allow wins). Default accept, so no
		// catch-all and no host-INPUT rules (same as a deny list).
		for _, cidr := range denyCIDRs {
			if err := m.ensurePolicyRule("-s", containerIP, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", "DROP"); err != nil {
				return err
			}
		}
		for _, cidr := range allowCIDRs {
			if err := m.ensurePolicyRule("-s", containerIP, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", "ACCEPT"); err != nil {
				return err
			}
		}
		return nil
	}
	if len(allowCIDRs) > 0 {
		// The catch-all DROP must sit BELOW the per-CIDR ACCEPTs. Insert the
		// DROP first, then each ACCEPT at position 1 so it lands above the DROP.
		if err := m.ensurePolicyRule("-s", containerIP, "-m", "comment", "--comment", egressPolicyComment, "-j", "DROP"); err != nil {
			return err
		}
		for _, cidr := range allowCIDRs {
			if err := m.ensurePolicyRule("-s", containerIP, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", "ACCEPT"); err != nil {
				return err
			}
		}
		// An allowlist is default-deny, so the host is off limits too unless
		// an allowed CIDR covers the host address. Same ordering trick: the
		// drop goes in first, then each allowed CIDR's RETURN lands above it.
		// RETURN (not ACCEPT) hands allowed traffic back to INPUT so host
		// firewalls such as ufw still apply.
		if _, err := m.ensureInputRule(inputPolicyDropSpec(containerIP)); err != nil {
			return err
		}
		for _, cidr := range allowCIDRs {
			if _, err := m.ensureInputRule(inputPolicyReturnSpec(containerIP, cidr)); err != nil {
				return err
			}
		}
		return nil
	}
	for _, cidr := range denyCIDRs {
		if err := m.ensurePolicyRule("-s", containerIP, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", "DROP"); err != nil {
			return err
		}
	}
	return nil
}

// ClearEgressPolicy removes the rules ApplyEgressPolicy would have installed for
// the same (containerIP, allowCIDRs, denyCIDRs). The caller passes the policy
// persisted on the sandbox row so cleanup is exact and comment-scoped — the
// blanket BlockAllEgress DROP (no comment) is left untouched.
func (m *Manager) ClearEgressPolicy(containerIP string, allowCIDRs, denyCIDRs []string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()
	allowCIDRs, denyCIDRs = normalizeLists(allowCIDRs, denyCIDRs)

	var specs [][]string
	for _, cidr := range allowCIDRs {
		specs = append(specs, []string{"-s", containerIP, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", "ACCEPT"})
	}
	allowlist := len(allowCIDRs) > 0 && len(denyCIDRs) == 0
	if allowlist {
		specs = append(specs, []string{"-s", containerIP, "-m", "comment", "--comment", egressPolicyComment, "-j", "DROP"})
	}
	for _, cidr := range denyCIDRs {
		specs = append(specs, []string{"-s", containerIP, "-d", cidr, "-m", "comment", "--comment", egressPolicyComment, "-j", "DROP"})
	}
	for _, spec := range specs {
		if err := m.deletePolicyRule(spec...); err != nil {
			return err
		}
	}
	if !allowlist {
		return nil
	}
	inputSpecs := [][]string{inputPolicyDropSpec(containerIP)}
	for _, cidr := range allowCIDRs {
		inputSpecs = append(inputSpecs, inputPolicyReturnSpec(containerIP, cidr))
	}
	return m.deleteInputRules(inputSpecs...)
}

// egressHoldComment tags the fail-closed hold DROP (plans/
// egress-domain-filtering.md CEO D16). It is its own rule, not the shared
// block-all/quota DROP, so quota and limits code (ClearBlockAllEgress) can
// never lift a hold, and a hold never lifts a block.
const egressHoldComment = "sbx-egress-hold"

func holdSpec(ip string) []string {
	return []string{"-s", ip, "-m", "comment", "--comment", egressHoldComment, "-j", "DROP"}
}

// HoldEgress installs the hold DROP for containerIP. Idempotent.
func (m *Manager) HoldEgress(containerIP string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()
	return m.ensurePolicyRule(holdSpec(containerIP)...)
}

// ClearHoldEgress removes the hold DROP. Only a successful attach lifts a
// hold; callers enforce that.
func (m *Manager) ClearHoldEgress(containerIP string) error {
	if !m.Enabled() || containerIP == "" {
		return nil
	}
	unlock := m.lockIP(containerIP)
	defer unlock()
	return m.deletePolicyRule(holdSpec(containerIP)...)
}

// normalizeLists maps "allow + deny 0.0.0.0/0" to allow-only (D4).
func normalizeLists(allow, deny []string) ([]string, []string) {
	if len(allow) == 0 {
		return allow, deny
	}
	for _, d := range deny {
		if strings.TrimSpace(d) == "0.0.0.0/0" {
			return allow, nil
		}
	}
	return allow, deny
}

func inputBlockSpec(ip string) []string {
	return []string{"-s", ip, "-m", "comment", "--comment", inputBlockComment, "-j", "DROP"}
}

func inputPolicyDropSpec(ip string) []string {
	return []string{"-s", ip, "-m", "comment", "--comment", inputPolicyComment, "-j", "DROP"}
}

func inputPolicyReturnSpec(ip, cidr string) []string {
	return []string{"-s", ip, "-d", cidr, "-m", "comment", "--comment", inputPolicyComment, "-j", "RETURN"}
}

// ensureInputChain bootstraps AEROLVM-INPUT once per Manager lifetime, with
// the same atomic.Bool + mutex single-flight shape as EnsureChain. It is
// lazy because the dockerd manager has no EnsureChain call and most
// sandboxes never need it.
func (m *Manager) ensureInputChain() error {
	if m.inputReady.Load() {
		return nil
	}
	m.inputMu.Lock()
	defer m.inputMu.Unlock()
	if m.inputReady.Load() {
		return nil
	}
	boot, ok := m.ipt.(inputBootstrapBackend)
	if !ok {
		// Same fail-loud contract as EnsureChain: never pretend host
		// protection is in place.
		return fmt.Errorf("netrules: backend %T cannot bootstrap the %s chain; block-all sandboxes would still reach host services", m.ipt, ChainAerolvmInput)
	}
	if err := boot.EnsureInputChain(ChainAerolvmInput); err != nil {
		return fmt.Errorf("bootstrap %s: %w", ChainAerolvmInput, err)
	}
	m.inputReady.Store(true)
	return nil
}

// ensureInputRule installs one per-IP AEROLVM-INPUT rule at position 2, just
// below the established-return rule, so replies to host-initiated
// connections (sandboxd→toolboxd) are never dropped. Callers hold the IP lock.
func (m *Manager) ensureInputRule(spec []string) (bool, error) {
	if err := m.ensureInputChain(); err != nil {
		return false, err
	}
	exists, err := m.ipt.Exists("filter", ChainAerolvmInput, spec...)
	if err != nil {
		return false, fmt.Errorf("check input rule: %w", err)
	}
	if exists {
		return false, nil
	}
	if err := m.ipt.Insert("filter", ChainAerolvmInput, 2, spec...); err != nil {
		return false, fmt.Errorf("insert input rule: %w", err)
	}
	return true, nil
}

// deleteInputRules removes per-IP AEROLVM-INPUT rules. If the chain can't be
// bootstrapped, no rule can be in it, so the clear is a no-op rather than an
// error that would fail the caller's whole teardown.
func (m *Manager) deleteInputRules(specs ...[]string) error {
	if err := m.ensureInputChain(); err != nil {
		return nil
	}
	for _, spec := range specs {
		if err := m.deleteUntilGone("filter", ChainAerolvmInput, spec...); err != nil {
			return fmt.Errorf("delete input rule: %w", err)
		}
	}
	return nil
}

// ensurePolicyRule inserts a DOCKER-USER rule at the top if it is not already
// present. Insert-at-1 plus the Exists guard is the same idempotency contract
// the BlockAll* methods use.
func (m *Manager) ensurePolicyRule(spec ...string) error {
	exists, err := m.ipt.Exists("filter", m.filterChain(), spec...)
	if err != nil {
		return fmt.Errorf("check egress policy rule: %w", err)
	}
	if exists {
		return nil
	}
	if err := m.ipt.Insert("filter", m.filterChain(), m.topPos(), spec...); err != nil {
		return fmt.Errorf("insert egress policy rule: %w", err)
	}
	return nil
}

// deletePolicyRule deletes a DOCKER-USER rule, looping to clear any duplicate a
// prior race may have left (Delete removes one match per call), and tolerating
// an already-absent rule.
func (m *Manager) deletePolicyRule(spec ...string) error {
	if err := m.deleteUntilGone("filter", m.filterChain(), spec...); err != nil {
		return fmt.Errorf("delete egress policy rule: %w", err)
	}
	return nil
}

// deleteUntilGone sweeps Delete until the rule is confirmed gone. The exec
// (iptables) path short-circuits on ruleNotExist after the terminating probe
// (2 Deletes, 0 Exists for a single present rule). The netlink path returns
// unrecognized errors (e.g. ENOENT) that ruleNotExist does not classify — the
// Exists fallback confirms absence without teaching ruleNotExist new strings.
// That Exists path is exactly the manager.go:13 memorialized adopt-breakage
// bug on a new backend.
// maxDupSweep bounds deleteUntilGone's sweep of duplicate rules: a chain
// never holds this many copies of one rule.
const maxDupSweep = 64

// missedDeleteRetries bounds deleteUntilGone's deletes again after one that
// missed a rule Exists then found (as batchAttempts bounds a stale batch).
const missedDeleteRetries = 3

func (m *Manager) deleteUntilGone(table, chain string, spec ...string) error {
	for swept, missed := 0, 0; ; swept++ {
		err := m.ipt.Delete(table, chain, spec...)
		if err == nil {
			if swept < maxDupSweep {
				continue // swept one, retry (dup-sweep intact)
			}
			// A backend that keeps answering success for a rule that is
			// gone would spin here for good: past any real number of
			// duplicates, ask whether the rule is still there.
			ex, e := m.ipt.Exists(table, chain, spec...)
			if e == nil && !ex {
				return nil
			}
			if e != nil {
				return e
			}
			return fmt.Errorf("netrules: %s %s still holds %v after %d deletes", table, chain, spec, swept+1)
		}
		if ruleNotExist(err) {
			return nil // exec path: recognized, UNCHANGED cost
		}
		ex, e := m.ipt.Exists(table, chain, spec...)
		if e == nil && !ex {
			return nil // netlink: confirm gone
		}
		// A netlink "no such rule" while Exists still finds it: the listing
		// the delete matched against missed it. nf_tables resumes a rule
		// dump that spans several reads by count, so a commit for another
		// address between two reads (a create's insert, a destroy's
		// delete) shifts a rule out of view; the kernel flags such a dump
		// NLM_F_DUMP_INTR, which google/nftables does not read. A fresh
		// listing sees it. Failing here would leave the rule on an address
		// the next sandbox may get: delete again, a bounded number of
		// times. No cost on the common path, where Exists answers gone.
		if e == nil && isNetlinkNotExist(err) && missed < missedDeleteRetries {
			missed++
			continue
		}
		return err
	}
}

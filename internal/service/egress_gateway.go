package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/observability"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
	"go.opentelemetry.io/otel/attribute"
)

// Hold reasons stored in sandbox_egress.hold_reason (CEO D16).
const (
	egressHoldAttachFailed = "attach_failed"
	// egressHoldApplyFailed: a stored policy change (live PUT, profile
	// re-apply) didn't finish applying, so what is enforced may not be what
	// is stored. The sandbox is shut until a retry applies it (review
	// finding 2).
	egressHoldApplyFailed   = "apply_failed"
	egressHoldUnavailable   = "gateway_unavailable"
	egressHoldLayoutLost    = "layout_lost"
	egressHoldPolicyInvalid = "policy_invalid"
	// egressHoldProfileUnavailable: a referenced profile couldn't be read or
	// is gone. Only the profile re-apply pass lifts it.
	egressHoldProfileUnavailable = "profile_unavailable"
	// egressHoldOrgProfileInvalid: a referenced org profile left the operator
	// file, or its entries pushed the sandbox past the union cap (§5.10
	// PC-3). Only the profile re-apply pass lifts it.
	egressHoldOrgProfileInvalid = "org_profile_invalid"
)

// isProfileHold reports whether only the profile re-apply pass may lift a
// hold: re-attaching the stored list can't fix what the profiles broke.
func isProfileHold(reason string) bool {
	return reason == egressHoldProfileUnavailable || reason == egressHoldOrgProfileInvalid
}

// Hold classes (PR #622 review 2): every writer and recovery path agrees on
// who may lift a restriction. A hold is released only by what resolves its
// cause, and a weaker hold never overwrites a stronger one (the column holds
// one reason), so a gateway reattach can't lift a profile or apply hold.
var (
	// holdRank orders reasons: gateway < apply < profile.
	holdRank = map[string]int{
		egressHoldAttachFailed: 1, egressHoldUnavailable: 1, egressHoldLayoutLost: 1,
		egressHoldApplyFailed: 2, egressHoldPolicyInvalid: 2,
		egressHoldProfileUnavailable: 3, egressHoldOrgProfileInvalid: 3,
	}
	// gatewayHolds are lifted by a successful gateway attach.
	gatewayHolds = []string{egressHoldAttachFailed, egressHoldUnavailable, egressHoldLayoutLost}
	// applyHolds are lifted by applying the stored policy.
	applyHolds = append(append([]string(nil), gatewayHolds...), egressHoldApplyFailed, egressHoldPolicyInvalid)
	// allHolds are lifted by an apply that also resolved the profiles (a
	// live PUT, the profile re-apply pass).
	allHolds = append(append([]string(nil), applyHolds...), egressHoldProfileUnavailable, egressHoldOrgProfileInvalid)
)

// Egress status shown on GET (egress_status).
const (
	EgressStatusActive      = "active"
	EgressStatusHeld        = "held"
	EgressStatusUnavailable = "unavailable"
	// EgressStatusUnenforced: the sandbox's runtime enforces its policy with
	// the host firewall, which is off on this node, so nothing filters its
	// traffic. Only a sandbox accepted under SB_ALLOW_UNENFORCED_NETWORK_POLICY,
	// or created before the firewall was turned off, shows it.
	EgressStatusUnenforced = "unenforced"
)

// egressAttachTimeout bounds one UDS round trip on the create path.
const egressAttachTimeout = 5 * time.Second

// egressCounters are the sandboxd-side egress metrics (P1-12).
type egressCounters struct {
	attachFailed  atomic.Uint64
	held          atomic.Int64
	gatewayUp     atomic.Bool
	lastSync      atomic.Int64 // unix nanos
	lastHeartbeat atomic.Int64
	auditDropped  atomic.Uint64
	fqdnSandboxes atomic.Int64
	proxyConns    atomic.Int64
	proxyConnCap  atomic.Int64
	layoutLost    atomic.Uint64
	denied        reasonCounts
	totals        gatewayTotals
}

// reasonCounts counts this Service's denials by reason, the per-node view
// of aerolvm_egress_denied_total.
type reasonCounts struct {
	mu sync.Mutex
	m  map[string]uint64
}

func (r *reasonCounts) addN(reason string, n uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]uint64{}
	}
	r.m[reason] += n
}

func (r *reasonCounts) snapshot() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]uint64, len(r.m))
	for k, v := range r.m {
		out[k] = v
	}
	return out
}

// egressWiring is what SetEgressGateway publishes.
type egressWiring struct {
	api     egress.API
	bridges func(context.Context) []egress.Bridge
}

// SetEgressGateway wires the gateway client and the bridge discovery. A nil
// api leaves the feature off (Noop).
func (s *Service) SetEgressGateway(api egress.API, bridges func(context.Context) []egress.Bridge) {
	s.egressWired.Store(&egressWiring{api: api, bridges: bridges})
	if api != nil {
		activeEgressStats.Store(&s.egressStats)
	}
}

// gatewayBridges lists what the gateway listens on: the container bridges
// the daemon discovers and, when the Firecracker guests have a firewall,
// the TAP pool (Phase 4). ok is false when nothing wires any (tests).
func (s *Service) gatewayBridges(ctx context.Context) (bridges []egress.Bridge, ok bool) {
	if w := s.egressWired.Load(); w != nil && w.bridges != nil {
		bridges, ok = w.bridges(ctx), true
	}
	if subnet, on := s.tapPool(); on {
		bridges, ok = append(bridges, egress.TapPoolBridge(subnet)), true
	}
	return bridges, ok
}

// tapPool is the Firecracker TAP subnet when the guests have a firewall:
// the gateway's TAP pool bridge, and the block of host addresses (one per
// guest TAP) the control-port guard covers whole.
func (s *Service) tapPool() (netip.Prefix, bool) {
	if fc, isFC := s.firecracker.(interface{ EgressTapSubnet() (netip.Prefix, bool) }); isFC {
		return fc.EgressTapSubnet()
	}
	return netip.Prefix{}, false
}

// egressClient is the wired gateway client, nil until SetEgressGateway.
func (s *Service) egressClient() egress.API {
	if w := s.egressWired.Load(); w != nil {
		return w.api
	}
	return nil
}

// egressGateway returns the client, or Noop when the feature is off.
func (s *Service) egressGateway() egress.API {
	if s == nil || !s.cfg.EgressFQDNEnabled {
		return egress.Noop{}
	}
	if api := s.egressClient(); api != nil {
		return api
	}
	return egress.Noop{}
}

// egressEnabled reports whether hostname filtering can run on this node:
// the feature is on, a gateway client is wired, and the node is not running
// privileged sandboxes (they hold NET_RAW/NET_ADMIN and could step around
// the gateway, CEO D18).
func (s *Service) egressEnabled() bool {
	return s != nil && s.egressClient() != nil && s.cfg.EgressFQDNEnabled && !s.cfg.ContainerPrivileged
}

// EnsureEgressGatewayReady connects to the gateway and pushes the node's full
// state: the sandbox bridges, then a Sync of every gateway-mode sandbox. Same
// atomic.Bool + mutex single-flight shape as EnsureLayer4Ready; called
// best-effort at daemon start and lazily before the first attach. A failure
// leaves the latch unset.
func (s *Service) EnsureEgressGatewayReady(ctx context.Context) error {
	if !s.egressEnabled() {
		return fmt.Errorf("%w: hostname egress filtering is disabled on this node", egress.ErrUnavailable)
	}
	if s.egressReady.Load() {
		return nil
	}
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	if s.egressReady.Load() {
		return nil
	}
	if err := s.syncEgressGatewayLocked(ctx); err != nil {
		s.egressStats.gatewayUp.Store(false)
		return err
	}
	s.egressReady.Store(true)
	s.egressStats.gatewayUp.Store(true)
	// Holds persist across sandboxd restarts; seed the gauge the supervisor
	// keys its retries on.
	s.refreshHeldGauge(ctx)
	s.egressSubOnce.Do(func() { go s.consumeEgressEvents(context.WithoutCancel(ctx)) })
	return nil
}

// syncEgressGatewayLocked hands over bridges and replaces the gateway's state
// with the store's. Callers hold egressMu.
func (s *Service) syncEgressGatewayLocked(ctx context.Context) (err error) {
	ctx, span := observability.StartSpan(ctx, "egress.sync")
	defer func() { observability.EndSpan(span, err) }()
	gw := s.egressGateway()
	if _, err := gw.Ready(ctx); err != nil {
		return err
	}
	if bridges, ok := s.gatewayBridges(ctx); ok {
		if err := gw.SetBridges(ctx, bridges); err != nil {
			return fmt.Errorf("egress gateway bridges: %w", err)
		}
	}
	// Before the Sync: an inspect sandbox it re-attaches must never meet a
	// gateway without the CA (it would be refused, not passed through).
	if err := s.resyncEgressCA(ctx); err != nil {
		return err
	}
	// No attach or detach runs between reading the state and the gateway
	// applying it, and the attaches the store doesn't show yet are included.
	//
	// Block writers aren't held off (a hold takes effect at once): the
	// gateway's sync token, read before the snapshot, tells it which writes
	// are newer than the specs, and those keep their effect (review 3
	// finding 1). Writes that never reached the gateway are re-applied after
	// the replacement; one still failing fails the Sync, so the gateway isn't
	// reported ready on a state missing a block.
	s.egressSyncMu.Lock()
	var specs []egress.Spec
	tok, err := gw.SyncToken(ctx)
	if err == nil {
		specs, err = s.localEgressSpecs(ctx)
	}
	if err == nil {
		// A gateway that restarted since the token refuses it (another
		// process's write numbers order nothing here): the Sync fails and
		// the supervisor runs a new one (review 4 finding 3). The warm
		// pool's parked pods go in shut (egress_pod_park.go).
		err = gw.Sync(ctx, append(specs, s.parkedEgressSpecs(s.podAddressHolders(), specs)...), tok)
	}
	if err == nil {
		err = s.retryPendingBlocks(ctx)
	}
	if err == nil {
		s.retainLearnedLocked(ctx)
	}
	s.egressSyncMu.Unlock()
	if err != nil {
		return err
	}
	// Every full sync asks for a re-test of every bridge: it runs at startup
	// and after a gateway restart, the two times the redirect path may have
	// changed. The supervisor runs it, off any create path. A restarted
	// gateway also needs the control-port guard list again.
	s.requestEgressSelfTests()
	s.egressControlPushed.Store(nil)
	s.egressStats.lastSync.Store(time.Now().UnixNano())
	s.egressStats.fqdnSandboxes.Store(int64(len(specs)))
	return nil
}

// EgressGatewayReady reports whether this node can attach a hostname-filtered
// sandbox right now. It is advertised in the capacity heartbeat, so cluster
// placement sends gateway-mode creates only to nodes where it holds
// (plans/egress-domain-filtering.md CEO D20). Two atomic loads: it runs on
// every heartbeat and every /v1/capacity read.
func (s *Service) EgressGatewayReady() bool {
	return s.egressEnabled() && s.egressReady.Load() && s.egressStats.gatewayUp.Load() &&
		!s.egressSelfTestFailed() && !s.egressSelfTestPending()
}

// SuperviseEgressGateway re-runs the gateway bootstrap whenever the latch is
// down (at startup before the gateway is up, and after its event stream
// breaks on a gateway restart), and re-attaches held sandboxes once it is
// back. The lazy retry on create is not enough in
// cluster mode, where placement stops sending gateway-mode creates to a node
// that isn't ready, so nothing else would bring it back. One atomic load per
// tick while ready; logs only when the failure changes.
func (s *Service) SuperviseEgressGateway(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	lastErr := ""
	// Holds persist across restarts: count them now, gateway or not.
	s.refreshHeldGauge(ctx)
	for {
		// Applying stored policies and clearing the rules sandboxes left at
		// an address don't need the gateway (WASM, isolate, CIDR
		// containers), so they run on every node (review 2 finding 10).
		s.retryUnappliedPolicies(ctx)
		if !s.egressEnabled() {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			continue
		}
		if !s.egressReady.Load() {
			msg := ""
			if err := s.EnsureEgressGatewayReady(ctx); err != nil {
				msg = err.Error()
			}
			switch {
			case msg != "" && msg != lastErr:
				s.logger.Warn("egress gateway not ready; hostname-filtered creates are refused here until it is", "error", msg)
			case msg == "" && lastErr != "":
				s.logger.Info("egress gateway ready")
			}
			lastErr = msg
		}
		s.retryEgressSelfTests(ctx, false)
		s.syncNodeControl(ctx)
		if s.egressReady.Load() && time.Since(time.Unix(0, s.egressRetainedAt.Load())) > egressRetainInterval {
			s.egressSyncMu.Lock()
			s.retainLearnedLocked(ctx)
			s.egressSyncMu.Unlock()
		}
		if s.EgressGatewayReady() {
			s.retryTerminalDetaches(ctx)
			if err := s.retryPendingBlocks(ctx); err != nil {
				s.logger.Warn("egress: gateway blocks still pending", "error", err)
			}
			if s.egressStats.held.Load() > 0 {
				s.retryEgressHolds(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.egressSelfTestKick():
			s.retryEgressSelfTests(ctx, true)
		}
	}
}

// ResyncEgressGateway forces a full Sync (gateway restart, table loss).
func (s *Service) ResyncEgressGateway(ctx context.Context) error {
	if !s.egressEnabled() {
		return nil
	}
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	err := s.syncEgressGatewayLocked(ctx)
	s.egressReady.Store(err == nil)
	s.egressStats.gatewayUp.Store(err == nil)
	return err
}

// localEgressSpecs builds a Spec for every started gateway-mode sandbox on
// this node, with its current block reasons.
func (s *Service) localEgressSpecs(ctx context.Context) ([]egress.Spec, error) {
	rows, err := s.store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list sandboxes for egress sync: %w", err)
	}
	holds, err := s.store.ListEgressHolds(ctx)
	if err != nil {
		return nil, err
	}
	var specs []egress.Spec
	started := map[string]netip.Addr{}
	holders := s.podAddressHolders()
	for _, sb := range rows {
		if sb.Status != models.SandboxStatusStarted || sb.ContainerIP == "" {
			continue
		}
		if podAddressTaken(sb, holders) {
			// A stale row: its pod is gone and the address another pod's
			// (egress_pod_park.go). Reconcile settles the row.
			s.logger.Warn("egress: a stored pod sandbox's address is another pod's now; left out of the gateway's state",
				"sandbox_id", sb.ID, "ip", sb.ContainerIP, "holder", holders[sb.ContainerIP])
			continue
		}
		if ip, err := netip.ParseAddr(sb.ContainerIP); err == nil {
			started[sb.ID] = ip
		}
		spec, ok := s.egressSpecFor(sb, holds[sb.ID] != "")
		if !ok {
			continue
		}
		spec.Secrets = s.egressSecrets(ctx, sb)
		spec.Pid = s.egressPid(ctx, sb)
		specs = append(specs, spec)
	}
	return s.egressInflight.merge(specs, started, time.Now()), nil
}

// egressRetainInterval is how often sandboxd sends the gateway its
// inventory, besides after every full Sync, so recordings of sandboxes
// destroyed while the gateway was away don't wait for its next restart.
const egressRetainInterval = time.Hour

// retainLearnedLocked sends the gateway the inventory of every sandbox this
// node still holds (any status, so a stopped one keeps its recording) plus
// the attaches the store doesn't show yet; the gateway drops every other
// recording (review finding 13). Callers hold egressSyncMu exclusively, so
// no attach starts recording between the inventory and its use.
func (s *Service) retainLearnedLocked(ctx context.Context) {
	rows, err := s.store.List(ctx)
	if err != nil {
		return
	}
	ids := make([]string, 0, len(rows)+s.egressInflight.len())
	held := make(map[string]bool, len(rows))
	for _, sb := range rows {
		ids = append(ids, sb.ID)
		held[sb.ID] = true
	}
	// The per-binary pid cache goes the same way: a sandbox gone from the
	// store by any path (an event, a reconcile reap) is dropped here
	// (review 2 finding 9).
	s.egressPids.Range(func(k, _ any) bool {
		if !held[k.(string)] {
			s.egressPids.Delete(k)
		}
		return true
	})
	// Attach numbers likewise, unless a terminal detach still waits on one.
	pending := s.egressDetachPending.snapshot()
	s.egressAttached.Range(func(k, _ any) bool {
		if _, waits := pending[k.(string)]; !held[k.(string)] && !waits && !s.egressInflight.has(k.(string)) {
			s.egressAttached.Delete(k)
		}
		return true
	})
	ids = append(ids, s.egressInflight.ids()...)
	if err := s.egressGateway().RetainLearned(ctx, ids); err != nil {
		s.logger.Warn("egress: learn recordings not collected; retried later", "error", err)
		return
	}
	s.egressRetainedAt.Store(time.Now().UnixNano())
}

// sandboxPolicy compiles a stored sandbox's egress policy.
func sandboxPolicy(sb *models.Sandbox) (*egresspolicy.Policy, error) {
	return egresspolicy.Compile(egresspolicy.Spec{AllowOut: sb.NetworkAllowOut, DenyOut: sb.NetworkDenyOut, BlockAll: sb.NetworkBlockAll,
		Mode: egresspolicy.Mode(sb.NetworkEgressMode), MaxHostnames: egresspolicy.MaxUnionHostnames})
}

// isGatewayMode reports whether a stored sandbox runs in gateway mode:
// hostname rules (or, in Phase 2, learn mode / profiles) and not block-all.
func isGatewayMode(sb *models.Sandbox) bool {
	if sb == nil || sb.NetworkBlockAll {
		return false
	}
	pol, err := sandboxPolicy(sb)
	return err == nil && pol.GatewayMode()
}

// egressSpecFor builds the gateway Spec for a gateway-mode sandbox, and for
// every pod-mode sandbox whose egress the gateway holds (egress_pod.go).
func (s *Service) egressSpecFor(sb *models.Sandbox, held bool) (egress.Spec, bool) {
	if !s.gatewayRouted(sb) {
		return egress.Spec{}, false
	}
	ip, err := netip.ParseAddr(sb.ContainerIP)
	if err != nil {
		return egress.Spec{}, false
	}
	if isPodSandbox(sb) && podShut(sb) {
		// A shut pod still holds its address at the gateway, so no earlier
		// sandbox's entry for it survives (egress_pod.go).
		spec := egress.Spec{ID: sb.ID, IP: ip, Blocked: egress.BlockAll}
		if held {
			spec.Blocked |= egress.BlockHold
		}
		return spec, true
	}
	spec := egress.Spec{ID: sb.ID, IP: ip, AllowOut: sb.NetworkAllowOut, DenyOut: sb.NetworkDenyOut,
		Learn: sb.NetworkEgressMode == models.NetworkEgressModeLearn, Rules: egressRuleSpecs(sb.NetworkEgressRules)}
	if gatewayQuotaBlocked(sb) {
		spec.Blocked |= egress.BlockQuota
	}
	if held {
		spec.Blocked |= egress.BlockHold
	}
	return spec, true
}

// attachSandboxEgress puts a started gateway-mode sandbox under the gateway
// and lifts the driver's temporary block-all. The driver installed that DROP
// at create (the driver-facing copy) so the sandbox was shut until now; on any
// failure it stays shut and the sandbox is held (CEO D16).
func (s *Service) attachSandboxEgress(ctx context.Context, sb *models.Sandbox, cr runtime.ContainerRuntime) (err error) {
	ctx, span := observability.StartSpan(ctx, "egress.attach", attribute.String("sandbox_id", sb.ID))
	defer func() { observability.EndSpan(span, err) }()
	stages := s.newAttachStages(ctx, span)
	ctx, cancel := context.WithTimeout(ctx, egressAttachTimeout)
	defer cancel()
	attached, held, err := s.attachGateway(ctx, sb, stages)
	if err != nil || !attached {
		return err
	}
	return s.liftDriverBlock(ctx, sb, cr, held, stages)
}

// attachGateway is the gateway half of an attach: the spec, the bootstrap
// latch and the Attach itself. attached is false (with no error) for a
// sandbox that isn't in gateway mode; held reports the hold the spec was
// built with. Nothing here touches the host firewall, so the sandbox stays
// behind the driver's block-all whatever happens.
func (s *Service) attachGateway(ctx context.Context, sb *models.Sandbox, stages *attachStages) (attached, held bool, err error) {
	// A held sandbox attaches shut, whatever the hold's class: only the
	// release that resolves it lifts the gateway's block. An unreadable
	// record counts as held.
	held, _ = s.egressHeld(ctx, sb)
	spec, ok := s.egressSpecFor(sb, held)
	if !ok {
		return false, held, nil
	}
	if podAddressTaken(sb, s.podAddressHolders()) {
		// A stale row must not take over a pod's address (egress_pod_park.go).
		return false, held, fmt.Errorf("%w: sandbox %s at %s", errPodAddressTaken, sb.ID, sb.ContainerIP)
	}
	spec.Secrets = s.egressSecrets(ctx, sb)
	spec.Pid = s.egressPid(ctx, sb)
	stages.mark(attachStageLookup)
	if err := s.EnsureEgressGatewayReady(ctx); err != nil {
		s.egressStats.recordAttachFailed()
		return false, held, err
	}
	s.kickEgressSelfTest()
	stages.mark(attachStageReady)
	s.egressSyncMu.RLock()
	err = s.egressGateway().Attach(ctx, spec)
	if err == nil {
		s.egressInflight.put(spec)
		s.noteAttached(sb.ID)
	}
	s.egressSyncMu.RUnlock()
	stages.mark(attachStageRPC)
	if err != nil {
		s.egressStats.recordAttachFailed()
		if errors.Is(err, egress.ErrUnavailable) || errors.Is(err, egress.ErrVersionMismatch) {
			s.egressReady.Store(false)
		}
		return false, held, err
	}
	return true, held, nil
}

// liftDriverBlock is the host-firewall half of an attach, run once the
// gateway enforces for sb's address: the gateway-hold release and the lift
// of the driver's block-all.
func (s *Service) liftDriverBlock(ctx context.Context, sb *models.Sandbox, cr runtime.ContainerRuntime, held bool, stages *attachStages) error {
	// Only a hold seen above can need lifting. One recorded since is left
	// in place, which is fail-closed and is what its own retry lifts
	// (retryEgressHolds re-attaches held sandboxes); a create therefore
	// skips this second read of the store, which on the single SQLite
	// connection queues behind the create's own row persist.
	if held {
		if err := s.releaseEgressHold(ctx, sb, cr, gatewayHolds...); err != nil {
			return err
		}
	}
	stages.mark(attachStageRelease)
	// The driver's block-all DROP has done its job; quota and real block-all
	// keep their own DROPs (applyNetworkQuotaState, NetworkBlockAll). A pod
	// (cr nil) has no DROP: the gateway refused its address until now.
	if cr != nil && !sb.NetworkBlockAll && !sb.NetworkQuotaExceeded {
		if err := cr.ClearNetworkBlockEgress(sb.ContainerIP); err != nil {
			return fmt.Errorf("lift driver block after egress attach: %w", err)
		}
	}
	stages.mark(attachStageUnblock)
	return nil
}

// holdSandboxEgress records and enforces the fail-closed hold: the store
// row, the hold DROP in the host firewall, and the gateway's blocked bit for
// the redirect path (S3). Each layer alone keeps the sandbox shut, so every
// step is best-effort after the first; a gateway write that fails stays
// pending until it lands.
func (s *Service) holdSandboxEgress(ctx context.Context, sb *models.Sandbox, cr runtime.ContainerRuntime, reason string) {
	unlock := s.egressHoldLocks.lock(sb.ID)
	defer unlock()
	s.holdSandboxEgressLocked(ctx, sb, cr, reason)
}

func (s *Service) holdSandboxEgressLocked(ctx context.Context, sb *models.Sandbox, cr runtime.ContainerRuntime, reason string) {
	if err := s.recordHold(ctx, sb.ID, reason); err != nil {
		s.logger.Warn("egress: persist hold failed", "sandbox_id", sb.ID, "reason", reason, "error", err)
	}
	if holder, ok := cr.(runtime.EgressHolder); ok && sb.ContainerIP != "" {
		if err := holder.ApplyEgressHold(sb.ContainerIP); err != nil {
			s.logger.Warn("egress: install hold DROP failed", "sandbox_id", sb.ID, "error", err)
		}
	}
	if err := s.setGatewayBlock(ctx, sb.ID, egress.BlockHold, true); err != nil {
		s.logger.Warn("egress: gateway hold failed; retried until it lands", "sandbox_id", sb.ID, "error", err)
	}
	s.refreshHeldGauge(ctx)
	s.logger.Warn("egress: sandbox held", "sandbox_id", sb.ID, "reason", reason)
}

// recordHold persists a hold reason unless a stronger one is already there.
// Callers hold the sandbox's hold lock.
func (s *Service) recordHold(ctx context.Context, id, reason string) error {
	if reason == egressHoldApplyFailed {
		s.egressApplyIdle.Store(false)
	}
	return s.store.SetEgressHoldRanked(ctx, id, reason, holdRank, time.Now().UTC())
}

// recordHoldOnly records a hold with nothing to enforce yet (a stopped
// sandbox, one still being created).
func (s *Service) recordHoldOnly(ctx context.Context, id, reason string) error {
	unlock := s.egressHoldLocks.lock(id)
	defer unlock()
	return s.recordHold(ctx, id, reason)
}

// releaseEgressHold lifts a container sandbox's hold, if its reason is one
// the caller resolved (allowed): a gateway attach lifts gateway holds, an
// applied policy apply holds, and only an apply that resolved the profiles
// lifts a profile hold.
func (s *Service) releaseEgressHold(ctx context.Context, sb *models.Sandbox, cr runtime.ContainerRuntime, allowed ...string) error {
	unlock := s.egressHoldLocks.lock(sb.ID)
	defer unlock()
	return s.releaseEgressHoldLocked(ctx, sb, cr, allowed...)
}

// releaseEgressHoldLocked runs under the sandbox's hold lock, so no hold
// can land between reading the reason and lifting what enforces it
// (review 3 finding 2); the record is cleared only if it still holds the
// reason read, as a second guard.
func (s *Service) releaseEgressHoldLocked(ctx context.Context, sb *models.Sandbox, cr runtime.ContainerRuntime, allowed ...string) error {
	st, err := s.store.GetEgressState(ctx, sb.ID)
	if err != nil {
		return err
	}
	if st.HoldReason == "" || !slices.Contains(allowed, st.HoldReason) {
		return nil
	}
	holder, _ := cr.(runtime.EgressHolder)
	if holder != nil && sb.ContainerIP != "" {
		if err := holder.ClearEgressHold(sb.ContainerIP); err != nil {
			return fmt.Errorf("lift egress hold DROP: %w", err)
		}
	}
	cleared, err := s.store.ClearEgressHoldIf(ctx, sb.ID, st.HoldReason, time.Now().UTC())
	if err != nil || !cleared {
		// The record still holds: put its DROP back.
		if holder != nil && sb.ContainerIP != "" {
			if herr := holder.ApplyEgressHold(sb.ContainerIP); herr != nil {
				s.logger.Warn("egress: hold DROP not restored", "sandbox_id", sb.ID, "error", herr)
			}
		}
		return err
	}
	if err := s.setGatewayBlock(ctx, sb.ID, egress.BlockHold, false); err != nil {
		return err
	}
	s.refreshHeldGauge(ctx)
	return nil
}

// retryEgressHolds re-attaches held, running sandboxes once the gateway is
// ready, so a hold from a gateway outage lifts within one supervisor tick
// rather than on the next reconcile pass. An invalid stored policy can never
// attach and is left for its owner to replace; stopped sandboxes re-attach
// on start.
func (s *Service) retryEgressHolds(ctx context.Context) {
	holds, err := s.store.ListEgressHolds(ctx)
	if err != nil {
		return
	}
	for id, reason := range holds {
		// Only gateway holds are this pass's to lift; the apply retry and the
		// profile pass own the others.
		if !slices.Contains(gatewayHolds, reason) {
			continue
		}
		sb, err := s.store.Get(ctx, id)
		if err != nil || sb.Status != models.SandboxStatusStarted {
			continue
		}
		s.reconcileSandboxEgress(ctx, sb)
	}
	s.refreshHeldGauge(ctx)
}

// retryUnappliedPolicies re-applies the stored policy of every sandbox held
// apply_failed, on every runtime and whether or not this node has a gateway:
// a WASM or isolate apply recovers when its mediator does (review 2 finding
// 10). A container that needs the gateway (to attach, or to detach what a
// partial apply left) waits for a ready one. The pass reads the store until
// it finds no apply hold left, from the first tick after a restart: the
// held gauge is a report, not the record (review 3 finding 8).
func (s *Service) retryUnappliedPolicies(ctx context.Context) {
	// The address ledger first: its own pass is a map snapshot when empty.
	s.retryRuleClears(ctx)
	if s.egressApplyIdle.Load() {
		return
	}
	// Cleared before the reads: a hold or transition recorded after them
	// sets it again.
	s.egressApplyIdle.Store(true)
	holds, err := s.store.ListEgressHolds(ctx)
	if err != nil {
		s.egressApplyIdle.Store(false)
		return
	}
	// The work: apply_failed holds, and transitions with no hold to show
	// for them (a crash after the stored policy changed, review 5 finding
	// 3), found by their installed record.
	work := map[string]bool{}
	for id, reason := range holds {
		if reason == egressHoldApplyFailed {
			work[id] = true
		}
	}
	unfinished, err := s.store.ListInstalledEgress(ctx)
	if err != nil {
		s.egressApplyIdle.Store(false)
		return
	}
	for _, id := range unfinished {
		work[id] = true
	}
	left := false
	for id := range work {
		left = true
		sb, err := s.store.Get(ctx, id)
		if err != nil {
			continue
		}
		mediated := s.isWasmSandbox(sb) || s.isIsolateSandbox(sb)
		if !mediated && sb.Status != models.SandboxStatusStarted {
			continue
		}
		if !mediated && !s.EgressGatewayReady() && s.needsGateway(ctx, sb) {
			continue
		}
		if err := s.reapplyStoredPolicy(ctx, id); err != nil {
			s.logger.Debug("egress: held policy still not applied", "sandbox_id", id, "error", err)
		}
	}
	if left {
		s.egressApplyIdle.Store(false)
	}
}

// needsGateway reports whether applying a container sandbox's stored policy
// talks to the gateway: to attach it, or to detach an attachment a partial
// apply may have left.
func (s *Service) needsGateway(ctx context.Context, sb *models.Sandbox) bool {
	if s.gatewayRouted(sb) {
		return true
	}
	inst, _, err := s.installedEgress(ctx, sb)
	return err != nil || inst.Gateway
}

// endGaugeBatch closes a batch opened with egressGaugeBatch.Add(1) and runs
// the one gauge refresh the batch deferred.
func (s *Service) endGaugeBatch(ctx context.Context) {
	if s.egressGaugeBatch.Add(-1) == 0 && s.egressGaugeDirty.Swap(false) {
		s.refreshHeldGauge(ctx)
	}
}

// refreshHeldGauge recounts the held sandboxes. Inside a batch (a table-loss
// recovery holds and re-attaches every gateway sandbox) the recount is
// deferred to the batch's end: per sandbox it would be quadratic.
func (s *Service) refreshHeldGauge(ctx context.Context) {
	if s.egressGaugeBatch.Load() > 0 {
		s.egressGaugeDirty.Store(true)
		return
	}
	if holds, err := s.store.ListEgressHolds(ctx); err == nil {
		s.egressStats.held.Store(int64(len(holds)))
	}
}

// shutStoppedGuest blocks a stopped gateway-mode Firecracker guest's IP.
// The guest keeps its slot (and IP) while stopped, a full gateway Sync drops
// stopped sandboxes, and Start resumes the VM before it re-attaches, so
// without this a restart in between would leave a resumed guest unfiltered
// until the attach. Start lifts it when the policy no longer needs it
// (liftStartedGuest). Best effort: the attach on Start still shuts it.
func (s *Service) shutStoppedGuest(rt runtime.Runtime, sb *models.Sandbox) {
	if !isGatewayMode(sb) || sb.ContainerIP == "" {
		return
	}
	cr, ok := runtime.AsContainerRuntime(rt)
	if !ok {
		return
	}
	if err := cr.ApplyNetworkBlockAll(sb.ContainerIP); err != nil {
		s.logger.Warn("egress: stopped guest not shut; it is shut again on start", "sandbox_id", sb.ID, "error", err)
	}
}

// liftStartedGuest lifts shutStoppedGuest's block from a Firecracker guest
// whose policy changed, while it was stopped, to one without a block.
func (s *Service) liftStartedGuest(rt runtime.Runtime, sb *models.Sandbox) error {
	if !s.isFirecrackerSandbox(sb) || sb.NetworkBlockAll || isGatewayMode(sb) || sb.ContainerIP == "" {
		return nil
	}
	cr, ok := runtime.AsContainerRuntime(rt)
	if !ok {
		return nil
	}
	if err := cr.ClearNetworkBlockEgress(sb.ContainerIP); err != nil && !errors.Is(err, models.ErrRuntimeNotImplemented) {
		return err
	}
	return nil
}

// detachSandboxEgress removes a sandbox from the gateway at the end of its
// life on a source. The gateway checks the IP still belongs to it (D5), so
// a late call after IP reuse is safe. A failure is kept as an intent naming
// the attach it undoes, retried every supervisor tick until it lands (PR
// #622 review 4 finding 5). held is egress.AddressHeld only when the
// sandbox surely still has ip as this runs (the runtime has not freed it):
// the gateway then keeps the sandbox's time at ip, so the flows it made
// there still go to it. Everywhere else it is egress.AddressFreed, and so
// is the retry of a failed call: by then the address may be another
// sandbox's.
func (s *Service) detachSandboxEgress(ctx context.Context, sb *models.Sandbox, ip string, held bool) {
	attached := s.attachSeq(sb.ID)
	if err := s.detachEgress(ctx, sb, ip, held); err != nil {
		if addr, perr := netip.ParseAddr(ip); perr == nil {
			s.egressDetachPending.add(sb.ID, detachIntent{ip: addr, after: attached})
		}
		s.logger.Warn("egress: detach failed; retried until it lands", "sandbox_id", sb.ID, "error", err)
		return
	}
	s.egressAttached.CompareAndDelete(sb.ID, attached)
}

// mayBeAttached reports whether the gateway may hold sb: its stored policy
// is gateway mode, or the installed record says a gateway attachment may
// be left from a transition that didn't finish. Unknown counts as yes; a
// detach of a sandbox the gateway doesn't have is a no-op.
func (s *Service) mayBeAttached(ctx context.Context, sb *models.Sandbox) bool {
	if s.gatewayRouted(sb) {
		return true
	}
	inst, _, err := s.installedEgress(ctx, sb)
	return err != nil || inst.Gateway
}

// noteAttached records a successful attach of id with a new, increasing
// number. A terminal detach names the attach it undoes, so only a newer one
// cancels it: a row that still says started does not (review 5 finding 4).
func (s *Service) noteAttached(id string) {
	s.egressAttached.Store(id, s.egressAttachSeq.Add(1))
}

// attachSeq is the number of id's newest successful attach, 0 for none.
func (s *Service) attachSeq(id string) uint64 {
	if v, ok := s.egressAttached.Load(id); ok {
		return v.(uint64)
	}
	return 0
}

// detachIntent is a terminal detach that failed: the source it was attached
// at, and the attach it undoes.
type detachIntent struct {
	ip    netip.Addr
	after uint64
}

// egressDetachPending is the set of terminal detaches that failed, by
// sandbox.
type egressDetachPending struct {
	mu sync.Mutex
	m  map[string]detachIntent
}

func (p *egressDetachPending) add(id string, in detachIntent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]detachIntent{}
	}
	p.m[id] = in
}

func (p *egressDetachPending) snapshot() map[string]detachIntent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return maps.Clone(p.m)
}

func (p *egressDetachPending) removeIf(id string, in detachIntent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m[id] == in {
		delete(p.m, id)
	}
}

// retryTerminalDetaches retries every failed terminal detach.
func (s *Service) retryTerminalDetaches(ctx context.Context) {
	for id, in := range s.egressDetachPending.snapshot() {
		if err := s.retryTerminalDetach(ctx, id, in); err != nil {
			s.logger.Debug("egress: terminal detach still failing", "sandbox_id", id, "error", err)
			continue
		}
		s.egressDetachPending.removeIf(id, in)
	}
}

// retryTerminalDetach runs under the full-sync lock, which every attach
// holds shared while it attaches and records its number: an attach of the
// same sandbox after the failed detach owns the gateway entry now, and the
// intent is dropped instead of undoing it.
func (s *Service) retryTerminalDetach(ctx context.Context, id string, in detachIntent) error {
	ctx, cancel := context.WithTimeout(ctx, egressAttachTimeout)
	defer cancel()
	s.egressSyncMu.Lock()
	defer s.egressSyncMu.Unlock()
	if s.attachSeq(id) > in.after {
		return nil
	}
	// Freed: the address may have reached another sandbox since the
	// detach failed.
	if err := s.egressGateway().Detach(ctx, id, in.ip, egress.AddressFreed); err != nil && !errors.Is(err, egress.ErrNotAttached) {
		return err
	}
	s.egressAttached.CompareAndDelete(id, in.after)
	return nil
}

// detachEgress removes a sandbox from the gateway and reports a failure. A
// running sandbox leaving gateway mode needs it acknowledged (review 3
// finding 4); terminal cleanup (destroy, stop) goes through
// detachSandboxEgress, which leaves a failure to the next full Sync. Without
// a gateway on this node nothing can be attached. held is as for
// detachSandboxEgress.
func (s *Service) detachEgress(ctx context.Context, sb *models.Sandbox, ip string, held bool) error {
	if !s.egressEnabled() || ip == "" {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, egressAttachTimeout)
	defer cancel()
	s.egressSyncMu.RLock()
	defer s.egressSyncMu.RUnlock()
	s.egressInflight.drop(sb.ID)
	if err := s.egressGateway().Detach(ctx, sb.ID, addr, held); err != nil && !errors.Is(err, egress.ErrNotAttached) {
		return err
	}
	return nil
}

// settleEgressAttach marks a create's or start's attach as covered by its
// store row, once that row is written.
func (s *Service) settleEgressAttach(id string) { s.egressInflight.drop(id) }

// setEgressQuotaBlock mirrors a quota block into the gateway's @blocked_src
// for a gateway-mode sandbox (eng re-review D2).
func (s *Service) setEgressQuotaBlock(ctx context.Context, sb *models.Sandbox, on bool) {
	if !s.egressEnabled() || !isGatewayMode(sb) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, egressAttachTimeout)
	defer cancel()
	unlock := s.egressHoldLocks.lock(sb.ID)
	defer unlock()
	if err := s.setGatewayBlock(ctx, sb.ID, egress.BlockQuota, on); err != nil {
		s.logger.Warn("egress: quota block not mirrored to the gateway", "sandbox_id", sb.ID, "on", on, "error", err)
	}
}

// EgressStatus reports a sandbox's egress status for GET: "" for a sandbox
// outside gateway mode and not held, otherwise active, held or unavailable.
// A hold shows on every runtime: a policy that failed to apply, or profiles
// that can't be resolved, hold WASM, isolate and CIDR sandboxes too. A policy
// on a runtime whose host firewall is off is unenforced, ahead of all of
// those: neither an attach nor a hold filters anything there.
func (s *Service) EgressStatus(ctx context.Context, sb *models.Sandbox) string {
	if sb == nil || !hasEgressConfig(sb) {
		return ""
	}
	if s.sandboxNetRulesOff(sb) {
		return EgressStatusUnenforced
	}
	gw := models.RuntimeUsesEgressGateway(sb.Runtime) && s.gatewayRouted(sb)
	if st, err := s.store.GetEgressState(ctx, sb.ID); err == nil && st.HoldReason != "" {
		switch st.HoldReason {
		case egressHoldUnavailable, egressHoldLayoutLost, egressHoldProfileUnavailable:
			// A failover replay whose profiles this node can't resolve runs
			// block-all, held, until they can (CEO D11): no policy of the
			// owner's is in force.
			return EgressStatusUnavailable
		}
		return EgressStatusHeld
	}
	if gw {
		return EgressStatusActive
	}
	return ""
}

// hasEgressConfig reports whether a sandbox has any egress setting, so a
// sandbox with none skips the egress state read.
func hasEgressConfig(sb *models.Sandbox) bool {
	return sb.NetworkBlockAll || len(sb.NetworkAllowOut) > 0 || len(sb.NetworkDenyOut) > 0 ||
		sb.NetworkEgressMode != "" || len(sb.NetworkEgressRules) > 0 || len(sb.EgressProfiles) > 0
}

// consumeEgressEvents streams gateway events into the audit log and metrics,
// resubscribing with backoff while the gateway is away.
func (s *Service) consumeEgressEvents(ctx context.Context) {
	sub, ok := s.egressClient().(interface {
		Subscribe(context.Context) (<-chan egress.Event, error)
	})
	if !ok {
		return
	}
	backoff := time.Second
	for ctx.Err() == nil {
		events, err := sub.Subscribe(ctx)
		if err != nil {
			s.egressStats.gatewayUp.Store(false)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		for ev := range events {
			s.handleEgressEvent(ctx, ev)
		}
		// The stream broke: the gateway restarted or went away. Its state
		// may be a snapshot behind ours, so re-sync once it is back.
		s.egressReady.Store(false)
	}
}

// handleEgressEvent records one gateway event.
func (s *Service) handleEgressEvent(ctx context.Context, ev egress.Event) {
	switch ev.Kind {
	case "audit":
		// Audit only: denials are counted from the heartbeat's totals,
		// which stay exact when the audit ring drops events. A learn-mode
		// connection is open egress by design, so the audit says so on
		// every one of them (CEO D2).
		reason := ev.Reason
		if ev.Mode == string(egress.ModeLearn) && ev.Result == "allowed" {
			reason = egressAuditReasonLearnMode
		}
		s.emitEgressDecision(ev.SandboxID, "tcp", ev.Destination, ev.Result == "allowed", reason)
	case "heartbeat":
		s.egressStats.gatewayUp.Store(true)
		s.egressStats.lastHeartbeat.Store(time.Now().UnixNano())
		s.egressStats.observeHeartbeat(ev)
		s.egressStats.fqdnSandboxes.Store(int64(ev.FQDNSandboxes))
		s.egressStats.proxyConns.Store(int64(ev.ProxyConns))
		s.egressStats.proxyConnCap.Store(int64(ev.ProxyConnCap))
		s.observeGatewayOperator(ev.OperatorHash)
		if ev.LayoutLostSeen {
			s.onEgressLayoutLost(ctx)
		}
	}
}

// onEgressLayoutLost answers a lost nft table (CEO D17): every gateway-mode
// sandbox is held (its host-firewall hold DROP covers the window), then a
// full Sync re-applies the gateway state and successful attaches release
// the holds.
func (s *Service) onEgressLayoutLost(ctx context.Context) {
	// One recovery at a time: heartbeats keep reporting the loss until the
	// gateway sees this recovery's Sync succeed.
	if !s.egressRecovering.CompareAndSwap(false, true) {
		return
	}
	defer s.egressRecovering.Store(false)
	s.egressStats.recordLayoutLost()
	s.egressGaugeBatch.Add(1)
	defer s.endGaugeBatch(ctx)
	rows, err := s.store.List(ctx)
	if err != nil {
		return
	}
	for _, sb := range rows {
		if sb.Status != models.SandboxStatusStarted || !s.gatewayRouted(sb) {
			continue
		}
		if cr, ok := s.egressRuntimeFor(sb); ok {
			s.holdSandboxEgress(ctx, sb, cr, egressHoldLayoutLost)
		}
	}
	if err := s.ResyncEgressGateway(ctx); err != nil {
		s.logger.Error("egress: re-sync after table loss failed; sandboxes stay held", "error", err)
		return
	}
	for _, sb := range rows {
		if sb.Status != models.SandboxStatusStarted || !s.gatewayRouted(sb) {
			continue
		}
		if cr, ok := s.egressRuntimeFor(sb); ok {
			if err := s.attachSandboxEgress(ctx, sb, cr); err != nil {
				s.logger.Warn("egress: re-attach after table loss failed; sandbox stays held", "sandbox_id", sb.ID, "error", err)
			}
		}
	}
}

// egressAuditReasonLearnMode marks an allowed connection a learn-mode
// sandbox made.
const egressAuditReasonLearnMode = "learn_mode"

// emitEgressDecision writes a gateway decision into the hash-chained audit
// log: allowed connections as success, denials as failure with the reason.
func (s *Service) emitEgressDecision(sandboxID, network, destination string, allowed bool, reason string) {
	if s == nil || !s.cfg.EgressAttributionEnabled {
		return
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return
	}
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	result, why := secretAuditResultSuccess, secretAuditReasonOK
	if !allowed {
		result, why = secretAuditResultFailure, reason
	} else if reason == egressAuditReasonLearnMode {
		why = reason
	}
	actor := s.auditActor()
	incarnationID, ownerRef := s.auditIdentityFor(sandboxID)
	sink.Emit(SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         actor,
		SandboxID:     sandboxID,
		Result:        result,
		Reason:        why,
		NodeID:        actor,
		Kind:          secretAuditKindEgress,
		Destination:   strings.TrimSpace(destination),
		Network:       network,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
	})
}

// reconcileSandboxEgress retries the attach of a held gateway-mode sandbox;
// the hold lifts only when the attach succeeds (CEO D16). Only gateway holds
// are retried this way: re-attaching the stored list would reopen what an
// unresolved profile or an unapplied policy holds shut (review 2 finding 3);
// the profile pass and retryUnappliedPolicies own those.
func (s *Service) reconcileSandboxEgress(ctx context.Context, sb *models.Sandbox) {
	if !s.egressEnabled() || sb.ContainerIP == "" {
		return
	}
	st, err := s.store.GetEgressState(ctx, sb.ID)
	if err != nil || !slices.Contains(gatewayHolds, st.HoldReason) {
		return
	}
	cr, ok := s.egressRuntimeFor(sb)
	if !ok {
		return
	}
	if isPodSandbox(sb) {
		err = s.applyPodPolicy(ctx, sb)
	} else {
		err = s.attachSandboxEgress(ctx, sb, cr)
	}
	if err != nil {
		s.logger.Debug("egress: held sandbox still not attachable", "sandbox_id", sb.ID, "reason", st.HoldReason, "error", err)
	}
}

package service

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// ErrEgressSpecCommitFailed means a policy update could not be committed to
// the cluster's replicated spec, so nothing changed (503
// spec_commit_failed). Committing first and strictly (D10) is what keeps a
// failover from resurrecting the old policy.
var ErrEgressSpecCommitFailed = errors.New("egress policy update not committed to the cluster; nothing changed")

// ErrEgressApplyFailedHeld means a policy update is stored but could not be
// made live. A running container sandbox is held without egress (D16) until
// a retry of the idempotent PUT or the reconcile pass applies it (503
// apply_failed_held).
var ErrEgressApplyFailedHeld = errors.New("egress policy stored but not applied; the sandbox is held until it can be")

// ErrEgressPolicyBusy means the sandbox is mid-create or mid-transition, so
// a policy written now could be overtaken by the request it was created
// with (409, retry shortly).
var ErrEgressPolicyBusy = errors.New("sandbox is changing state; retry the egress policy update shortly")

// wasmEgressPolicySetter replaces a WASM sandbox's mediator policy live.
type wasmEgressPolicySetter interface {
	SetEgressPolicy(sandboxID string, allow, deny []string, learn bool) error
}

// isolateEgressPolicyUpdater replaces an isolate sandbox's egress proxy
// policy live.
type isolateEgressPolicyUpdater interface {
	UpdateEgressPolicy(sandboxID string, blockAll bool, allow, deny []string, learn bool, rules []egresspolicy.RuleSpec, secrets map[string]string) error
}

// egressPolicyLocks serializes policy updates per sandbox (§5.8 step 2). A
// fixed set of stripes keeps memory flat across sandbox churn; two sandboxes
// sharing a stripe only queue behind each other.
//
// Lock order: a sandbox's lifecycle lock first, then this one. The start
// and the stop take this lock while they hold the lifecycle lock; nothing
// takes a lifecycle lock while it holds this one, and nothing holding it
// takes it again (it is not reentrant). Because of the stripes this holds
// across sandboxes too: a policy change that waited on any lifecycle lock
// could deadlock with a start of another sandbox on its stripe.
type egressPolicyLocks [64]sync.Mutex

func (l *egressPolicyLocks) lock(id string) func() {
	mu := l.stripe(id)
	mu.Lock()
	return mu.Unlock
}

// tryLock takes id's stripe only if it is free. A background pass uses it
// so it never waits behind a step that holds the stripe for seconds; it
// skips the sandbox and a later pass tries again.
func (l *egressPolicyLocks) tryLock(id string) (func(), bool) {
	mu := l.stripe(id)
	if !mu.TryLock() {
		return nil, false
	}
	return mu.Unlock, true
}

func (l *egressPolicyLocks) stripe(id string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return &l[h.Sum32()%uint32(len(l))]
}

// getAfterPolicyChange reads a sandbox's row once no policy change for it
// is under way. The start reads its row back this way: a change that read
// the row while it still said stopped stores its policy before this read,
// and one that starts later reads started and applies itself.
func (s *Service) getAfterPolicyChange(ctx context.Context, id string) (*models.Sandbox, error) {
	unlock := s.egressPolicyLocks.lock(id)
	defer unlock()
	return s.store.Get(ctx, id)
}

// UpdateNetworkPolicy replaces a sandbox's egress policy live
// (plans/egress-domain-filtering.md §5.8). Steps, under a per-sandbox mutex:
// validate with the create grammar and the operator ceiling; in a cluster,
// commit the patched spec first and strictly (a failure returns 503 and
// changes nothing, D10); write the store; apply the transition, tightening
// before loosening. A 2xx means the policy is stored, replicated and live. A
// stopped container is only stored; Start applies it. Sending the current
// policy again is a no-op, so the PUT is safe to retry.
func (s *Service) UpdateNetworkPolicy(ctx context.Context, id string, req models.NetworkPolicyRequest) (*models.NetworkPolicy, error) {
	return s.updateNetworkPolicy(ctx, id, req, false)
}

// UpdateNetworkLists replaces a sandbox's block-all flag and allow and deny
// lists and keeps its profile references, for facades whose APIs can't
// express profiles (E2B updateNetwork, D19). The references are read under
// the same per-sandbox lock as the write, so a concurrent native PUT can't
// be undone. Block-all on a sandbox that references profiles is a 409:
// clearing them is the owner's call, through the native API.
func (s *Service) UpdateNetworkLists(ctx context.Context, id string, blockAll bool, allowOut, denyOut []string) (*models.NetworkPolicy, error) {
	return s.updateNetworkPolicy(ctx, id, models.NetworkPolicyRequest{NetworkBlockAll: blockAll, NetworkAllowOut: allowOut, NetworkDenyOut: denyOut}, true)
}

// ErrEgressLearnConflict is a facade update that sets lists on a learn-mode
// sandbox (409): learn mode needs empty lists, and switching it to enforce is
// the owner's call, through the native API.
var ErrEgressLearnConflict = errors.New("sandbox is in egress learn mode; switch it to enforce with the native policy API before setting lists")

// ErrEgressProfilesConflict is a facade block-all on a sandbox that
// references egress profiles (409).
var ErrEgressProfilesConflict = errors.New("sandbox references egress profiles; clear them with the native policy API before blocking all egress")

func (s *Service) updateNetworkPolicy(ctx context.Context, id string, req models.NetworkPolicyRequest, keepProfiles bool) (*models.NetworkPolicy, error) {
	if s.egressOperatorWatcher != nil {
		if err := s.egressOperatorWatcher.BootError(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEgressOperatorConfigInvalid, err)
		}
	}
	unlock := s.egressPolicyLocks.lock(id)
	defer unlock()

	old, err := s.scopedGet(ctx, id)
	if err != nil {
		return nil, err
	}
	switch old.Status {
	case models.SandboxStatusCreating, models.SandboxStatusAwaitingRuntime, models.SandboxStatusPassivateFailed:
		return nil, fmt.Errorf("%w (status %s)", ErrEgressPolicyBusy, old.Status)
	}
	if err := s.refuseStuckInstance(old); err != nil {
		return nil, err
	}
	prior, err := s.store.GetSandboxEgressProfiles(ctx, id)
	if err != nil {
		return nil, err
	}
	if keepProfiles {
		req.EgressProfiles = nil
		for _, r := range prior.Refs {
			req.EgressProfiles = append(req.EgressProfiles, r.Name)
		}
		if req.NetworkBlockAll && len(req.EgressProfiles) > 0 {
			return nil, ErrEgressProfilesConflict
		}
		// Learn mode needs empty lists, so a facade that sets lists on a
		// learn-mode sandbox is told so rather than silently switched to
		// enforce (D19). Rules ride along like profiles.
		req.NetworkEgressMode = old.NetworkEgressMode
		req.NetworkEgressRules = old.NetworkEgressRules
		if req.NetworkEgressMode == models.NetworkEgressModeLearn && (req.NetworkBlockAll || len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0) {
			return nil, ErrEgressLearnConflict
		}
	} else if err := s.refuseDisabledBuiltins(req.EgressProfiles); err != nil {
		return nil, err
	}
	create := models.CreateSandboxRequest{NetworkBlockAll: req.NetworkBlockAll, NetworkAllowOut: req.NetworkAllowOut, NetworkDenyOut: req.NetworkDenyOut,
		EgressProfiles: req.EgressProfiles, NetworkEgressMode: req.NetworkEgressMode, NetworkEgressRules: req.NetworkEgressRules}
	// A new policy keeps STS and KMS open for a confidential guest on a KMS
	// node, as its create did: its next start needs them (confidential.go).
	if s.isConfidentialSandbox(old) && s.confidentialKMS() {
		s.withConfidentialKMSEgress(&create)
	}
	if _, err := compileCreateEgress(&create); err != nil {
		return nil, err
	}
	if s.isFirecrackerSandbox(old) {
		if err := s.checkFirecrackerEgress(&create); err != nil {
			return nil, err
		}
	}
	// Profiles resolve in the sandbox owner's namespace, whoever calls.
	resolved, err := s.resolveEgressProfiles(ctx, old.OwnerRef, create.NetworkAllowOut, create.EgressProfiles)
	if err != nil {
		return nil, err
	}
	// The replicated spec keeps built-ins pinned (CEO D11): a bare
	// builtin:<name> here moves the sandbox to this node's newest version.
	create.EgressProfiles = resolved.Refs
	effective := create
	effective.NetworkAllowOut = resolved.Effective
	pol, err := compileCreateEgressEffective(&effective)
	if err != nil {
		return nil, err
	}
	if op := s.egressOperator(); op != nil {
		if err := checkEgressOperatorLimits(op, &effective); err != nil {
			return nil, err
		}
	}
	next := *old
	next.NetworkBlockAll, next.NetworkAllowOut, next.NetworkDenyOut = effective.NetworkBlockAll, effective.NetworkAllowOut, effective.NetworkDenyOut
	next.NetworkEgressMode = effective.NetworkEgressMode
	next.NetworkEgressRules = effective.NetworkEgressRules
	containerRT := !s.isWasmSandbox(old) && !s.isIsolateSandbox(old)
	// The new policy only: clearing a policy needs no firewall, so a sandbox
	// on a node without one can always be loosened. Firecracker was held to
	// its own check above.
	if !s.isFirecrackerSandbox(old) {
		if err := s.checkSandboxNetRules(old, "update_network_policy", firewallPolicyFields(&effective)); err != nil {
			return nil, err
		}
	}
	if len(next.NetworkEgressRules) > 0 && s.isWasmSandbox(old) {
		return nil, unsupportedWasmEgressRules()
	}
	if hasBinariesRule(next.NetworkEgressRules) && (s.isIsolateSandbox(old) || old.Runtime == models.RuntimeGvisor) {
		return nil, unsupportedBinaries(old.Runtime)
	}
	if isPodSandbox(old) {
		if err := podEgressUnsupported(&models.CreateSandboxRequest{NetworkEgressRules: next.NetworkEgressRules}); err != nil {
			return nil, err
		}
		// Every policy but block-all is the gateway's to hold.
		if s.podGateway() && !next.NetworkBlockAll {
			if err := s.requireEgressGateway(); err != nil {
				return nil, err
			}
		}
	}
	if containerRT && hasInspectRule(next.NetworkEgressRules) {
		st, err := s.store.GetEgressState(ctx, id)
		if err != nil {
			return nil, err
		}
		if !st.InspectCA {
			return nil, ErrEgressInspectRecreate
		}
		// A key the sandbox holds in clear is already exposed: injecting it
		// now would protect nothing (P3-2).
		for _, k := range injectKeys(next.NetworkEgressRules) {
			if !slices.Contains(st.Withheld, k) {
				return nil, fmt.Errorf("%w: the sandbox holds %s in clear", ErrEgressInjectRecreate, k)
			}
		}
	} else if keys := injectKeys(next.NetworkEgressRules); len(keys) > 0 {
		if err := s.checkInjectKeys(ctx, old, keys); err != nil {
			return nil, err
		}
	}
	if containerRT && pol.GatewayMode() {
		if err := s.requireEgressGateway(); err != nil {
			return nil, err
		}
	}
	// Before anything is stored: the apply would fail at the host firewall
	// and leave the sandbox held on a policy it can never take.
	if containerRT && !s.gatewayRouted(&next) {
		if err := refuseFirewallIPv6(next.NetworkAllowOut, next.NetworkDenyOut); err != nil {
			return nil, err
		}
	}
	st, err := s.store.GetEgressState(ctx, id)
	if err != nil {
		return nil, err
	}
	// The no-op is only for a policy known to be applied: any hold means the
	// stored policy may not be the enforced one, so an identical retry
	// applies it (review finding 2).
	// An installed record means a transition didn't finish (a failed apply,
	// a crash after the stored write): the identical PUT completes it
	// (review 5 finding 3).
	if samePolicy(old, &next) && sameProfiles(prior, resolved) && st.HoldReason == "" && st.Installed == nil {
		return s.effectivePolicy(ctx, old, resolved), nil
	}
	if err := s.commitPolicySpec(ctx, id, &create, st.Withheld); err != nil {
		return nil, err
	}
	if err := s.markTransition(ctx, old, &next, st); err != nil {
		return nil, err
	}
	if err := s.store.WriteNetworkPolicy(ctx, id, store.NetworkPolicyWrite{
		BlockAll: next.NetworkBlockAll, AllowOut: next.NetworkAllowOut, DenyOut: next.NetworkDenyOut,
		Inline: resolved.Inline, Profiles: resolved.Refs, OwnerRef: old.OwnerRef, Mode: next.NetworkEgressMode,
		Rules: next.NetworkEgressRules,
	}); err != nil {
		return nil, err
	}
	// The profiles were resolved for this request, so it may lift any hold.
	if err := s.applyStoredTransition(ctx, old, &next, allHolds); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEgressApplyFailedHeld, err)
	}
	if err := s.store.SetEgressProfilesApplied(ctx, id, resolved.Applied); err != nil {
		return nil, err
	}
	return s.effectivePolicy(ctx, &next, resolved), nil
}

// applyStoredTransition applies a policy change already in the store. A
// container's transition starts from the enforcement that may be installed
// (the installed record), not from the stored row or the last policy that
// fully applied: before any side effect the record grows to include the
// target, so after a partial apply it holds both, and the next transition,
// to this target or another, tears down everything either left (review 3
// finding 3). A failure holds the sandbox (apply_failed) on every runtime,
// so it is shut rather than left on a half-applied transition, and the hold
// tells a retry and the supervisor that the stored policy still has to be
// applied. Success narrows the record to the target and releases the holds
// in release, the ones the caller resolved.
func (s *Service) applyStoredTransition(ctx context.Context, old, next *models.Sandbox, release []string) error {
	inst, durable, err := s.installedEgress(ctx, old)
	if err == nil {
		inst, err = s.widenInstalled(ctx, next.ID, inst, s.installedOf(next), durable)
	}
	ran := false
	if err == nil {
		ran, err = s.applyPolicyTransition(ctx, old, inst, next)
	}
	if err == nil && ran {
		// Applied: what is installed is what the stored policy installs,
		// so the record goes, and its absence is what tells recovery
		// there is nothing left to finish. A stopped container ran no
		// transition, so its record stays until a started one does: the
		// start and recovery complete it.
		err = s.store.ClearInstalledEgress(ctx, next.ID, time.Now().UTC())
	}
	if err != nil {
		s.holdUnapplied(ctx, next, egressHoldApplyFailed)
		return err
	}
	return s.releaseHold(ctx, next, release...)
}

// maxInstalledCIDR bounds the CIDR rule sets one sandbox's record keeps: one
// per transition that failed to a new target since the last success.
const maxInstalledCIDR = 16

// markTransition records, before the stored policy changes, that the next
// policy's enforcement may be installed alongside what is there now. A
// crash between the stored write and the apply then leaves a record that
// still names the old enforcement.
func (s *Service) markTransition(ctx context.Context, old, next *models.Sandbox, st store.EgressState) error {
	inst, durable := s.installedOf(old), false
	if st.Installed != nil {
		inst, durable = *st.Installed, true
	}
	// Recovery has work until the record is cleared: a crash between here
	// and the apply leaves no hold to find.
	s.egressApplyIdle.Store(false)
	_, err := s.widenInstalled(ctx, old.ID, inst, s.installedOf(next), durable)
	return err
}

// widenInstalled records inst plus want and returns it. It writes whenever
// the record isn't durable yet, even if want adds nothing: a record
// derived from the stored policy (a sandbox never transitioned) names
// what that policy installed, and once the stored policy changes nothing
// else does (a hostname → block-all PUT whose detach fails must still
// find the gateway, review 4 finding 1). A durable record is rewritten
// only when want adds something.
func (s *Service) widenInstalled(ctx context.Context, id string, inst, want store.InstalledEgress, durable bool) (store.InstalledEgress, error) {
	wider := unionInstalled(inst, want)
	if len(wider.CIDR) > maxInstalledCIDR {
		return inst, fmt.Errorf("egress: %d unfinished policy transitions; apply one policy until it succeeds", len(wider.CIDR))
	}
	if durable && wider.Gateway == inst.Gateway && len(wider.CIDR) == len(inst.CIDR) {
		return inst, nil
	}
	return wider, s.store.SetInstalledEgress(ctx, id, wider, time.Now().UTC())
}

// installedEgress is the host enforcement that may be in place for sb: the
// record, or what its stored policy installs when there is none. durable
// reports which: a derived value holds only while the stored policy is the
// one that was applied.
func (s *Service) installedEgress(ctx context.Context, sb *models.Sandbox) (store.InstalledEgress, bool, error) {
	st, err := s.store.GetEgressState(ctx, sb.ID)
	if err != nil {
		return store.InstalledEgress{}, false, err
	}
	if st.Installed != nil {
		return *st.Installed, true, nil
	}
	return s.installedOf(sb), false, nil
}

// installedOf is the host enforcement sb's policy installs on a container:
// a gateway attachment, or one CIDR rule set, or only the block-all DROP
// (which is the policy swap's own block, and needs no record). A pod has
// no host rules: a gateway attachment with pod egress on, nothing without
// (egress_pod.go).
func (s *Service) installedOf(sb *models.Sandbox) store.InstalledEgress {
	switch {
	case s.gatewayRouted(sb):
		return store.InstalledEgress{Gateway: true}
	case isPodSandbox(sb):
		return store.InstalledEgress{}
	case !sb.NetworkBlockAll && (len(sb.NetworkAllowOut) > 0 || len(sb.NetworkDenyOut) > 0):
		return store.InstalledEgress{CIDR: []store.CIDRRules{{Allow: sb.NetworkAllowOut, Deny: sb.NetworkDenyOut}}}
	}
	return store.InstalledEgress{}
}

func unionInstalled(a, b store.InstalledEgress) store.InstalledEgress {
	out := store.InstalledEgress{Gateway: a.Gateway || b.Gateway, CIDR: slices.Clone(a.CIDR)}
	for _, r := range b.CIDR {
		if !slices.ContainsFunc(out.CIDR, func(o store.CIDRRules) bool {
			return slices.Equal(o.Allow, r.Allow) && slices.Equal(o.Deny, r.Deny)
		}) {
			out.CIDR = append(out.CIDR, r)
		}
	}
	return out
}

// reapplyStoredPolicy applies a sandbox's stored policy again if there is
// something to finish (rebuildEgress): the supervisor's retry of an
// apply_failed hold or an unfinished transition. Under the lock, a PUT that
// finished meanwhile leaves nothing to do.
func (s *Service) reapplyStoredPolicy(ctx context.Context, id string) error {
	return s.rebuildEgress(ctx, id, nil, false)
}

// refuseStuckInstance refuses a policy change for a sandbox whose runtime
// keeps an instance that would not stop (runtime.StuckReporter: a
// Firecracker VM whose delete answered 503). Its address stays shut until
// the VM is gone, so the swap's last step, the lift of its block, would be
// refused. The stored change would then wait as an apply_failed hold, and
// once the VM is freed and its address given to the next sandbox, a retry
// would put this sandbox's policy there. Refused before anything is
// written, with the runtime's error (a capacity error: 503, retry shortly).
func (s *Service) refuseStuckInstance(sb *models.Sandbox) error {
	rt, err := s.runtimeForSandbox(sb)
	if err != nil {
		return nil // the change fails on its own further on
	}
	if r, ok := rt.(runtime.StuckReporter); ok {
		return r.StuckInstance(sb.ID)
	}
	return nil
}

// transitionUnfinished reports whether sb has an installed record: its last
// policy transition didn't finish, and an additive re-apply of the stored
// policy would leave the old enforcement in place (review 5 finding 3).
func (s *Service) transitionUnfinished(ctx context.Context, sb *models.Sandbox) bool {
	st, err := s.store.GetEgressState(ctx, sb.ID)
	return err == nil && st.Installed != nil
}

// holdUnapplied shuts a sandbox whose stored policy isn't enforced and
// records why (unless a stronger hold is there). Containers get the
// host-firewall hold DROP and the gateway's block; the WASM and isolate
// mediators get block-all, composed from the recorded hold so a quota or
// policy sync can't undo it. Best effort after the record: each layer alone
// keeps the sandbox shut.
func (s *Service) holdUnapplied(ctx context.Context, sb *models.Sandbox, reason string) {
	unlock := s.egressHoldLocks.lock(sb.ID)
	defer unlock()
	if s.isWasmSandbox(sb) || s.isIsolateSandbox(sb) {
		if err := s.recordHold(ctx, sb.ID, reason); err != nil {
			s.logger.Warn("egress: persist hold failed", "sandbox_id", sb.ID, "reason", reason, "error", err)
			// The composed sync reads the hold back from the store, which
			// just failed: shut the mediator directly instead.
			s.shutMediator(sb)
		} else {
			s.syncMediatedBlocksLocked(ctx, sb)
		}
		s.refreshHeldGauge(ctx)
		return
	}
	cr, err := s.containerRuntimeForSandbox(sb)
	if err != nil {
		if err := s.recordHold(ctx, sb.ID, reason); err != nil {
			s.logger.Warn("egress: persist hold failed", "sandbox_id", sb.ID, "reason", reason, "error", err)
		}
		s.refreshHeldGauge(ctx)
		return
	}
	s.holdSandboxEgressLocked(ctx, sb, cr, reason)
}

// syncMediatedBlocksLocked pushes a WASM or isolate sandbox's block state,
// which composes block-all, quota and any recorded hold, to its mediator.
// Callers hold the sandbox's hold lock.
func (s *Service) syncMediatedBlocksLocked(ctx context.Context, sb *models.Sandbox) {
	switch {
	case s.isWasmSandbox(sb):
		overIn, overOut := quotaOver(sb)
		s.syncWasmBlocksLocked(ctx, sb, overIn, overOut)
	case s.isIsolateSandbox(sb):
		if err := s.applyIsolatePolicyLocked(ctx, sb); err != nil {
			s.logger.Warn("egress: isolate block state not applied", "sandbox_id", sb.ID, "error", err)
		}
	}
}

// shutMediator puts a WASM or isolate sandbox's egress on block-all
// without consulting the store.
func (s *Service) shutMediator(sb *models.Sandbox) {
	switch {
	case s.isWasmSandbox(sb):
		if sink, ok := s.wasm.(wasmNetworkPolicySink); ok && sink != nil {
			overIn, _ := quotaOver(sb)
			sink.SetNetworkBlocks(sb.ID, overIn || sb.NetworkBlockAll, true)
		}
	case s.isIsolateSandbox(sb):
		if updater, ok := s.isolate.(isolateEgressPolicyUpdater); ok {
			if err := updater.UpdateEgressPolicy(sb.ID, true, nil, nil, false, nil, nil); err != nil {
				s.logger.Warn("egress: isolate hold not applied", "sandbox_id", sb.ID, "error", err)
			}
		}
	}
}

// releaseHold lifts a sandbox's hold if its reason is in allowed, on any
// runtime: a container's hold DROP and gateway block, a mediator's
// block-all (re-synced without it), or just the record of a container with
// nothing running. It runs under the sandbox's hold lock, like every hold
// write.
func (s *Service) releaseHold(ctx context.Context, sb *models.Sandbox, allowed ...string) error {
	unlock := s.egressHoldLocks.lock(sb.ID)
	defer unlock()
	if s.isWasmSandbox(sb) || s.isIsolateSandbox(sb) {
		released, err := s.clearHoldRecord(ctx, sb.ID, allowed...)
		if err != nil || !released {
			return err
		}
		s.syncMediatedBlocksLocked(ctx, sb)
		return nil
	}
	if cr, err := s.containerRuntimeForSandbox(sb); err == nil {
		return s.releaseEgressHoldLocked(ctx, sb, cr, allowed...)
	}
	_, err := s.clearHoldRecord(ctx, sb.ID, allowed...)
	return err
}

// clearHoldRecord clears a hold record whose reason is in allowed, and only
// if it still holds the reason read. Callers hold the sandbox's hold lock.
func (s *Service) clearHoldRecord(ctx context.Context, id string, allowed ...string) (bool, error) {
	st, err := s.store.GetEgressState(ctx, id)
	if err != nil || st.HoldReason == "" || !slices.Contains(allowed, st.HoldReason) {
		return false, err
	}
	cleared, err := s.store.ClearEgressHoldIf(ctx, id, st.HoldReason, time.Now().UTC())
	if err != nil || !cleared {
		return false, err
	}
	s.refreshHeldGauge(ctx)
	return true, nil
}

// applyPolicyTransition makes a stored policy change live, from the
// enforcement that may be installed (inst), and reports whether it ran. The WASM and isolate drivers
// replace the whole policy and keep it for the next instantiation as well,
// so they hear about every change; a stopped container has nothing live
// and Start reads the stored row.
func (s *Service) applyPolicyTransition(ctx context.Context, old *models.Sandbox, inst store.InstalledEgress, next *models.Sandbox) (bool, error) {
	switch {
	case isPodSandbox(old):
		// A pod has only the gateway's enforcement (egress_pod.go); a
		// stopped one has none, and its start attaches the stored policy.
		// Without the gateway nothing enforces a pod's policy, and the
		// only change let through is one that clears it.
		if next.Status != models.SandboxStatusStarted {
			return false, nil
		}
		if !s.podGateway() {
			return true, nil
		}
		return true, s.applyPodPolicy(ctx, next)
	case s.isWasmSandbox(old):
		return true, s.applyWasmPolicy(ctx, next)
	case s.isIsolateSandbox(old):
		return true, s.applyIsolatePolicy(ctx, next)
	case next.Status == models.SandboxStatusStarted:
		return true, s.applyContainerPolicy(ctx, inst, next)
	}
	return false, nil
}

func samePolicy(a, b *models.Sandbox) bool {
	return a.NetworkBlockAll == b.NetworkBlockAll && slices.Equal(a.NetworkAllowOut, b.NetworkAllowOut) && slices.Equal(a.NetworkDenyOut, b.NetworkDenyOut) &&
		a.NetworkEgressMode == b.NetworkEgressMode && slices.EqualFunc(a.NetworkEgressRules, b.NetworkEgressRules, sameEgressRule)
}

func sameEgressRule(a, b models.EgressRule) bool {
	return a.Host == b.Host && a.Inspect == b.Inspect && slices.Equal(a.Ports, b.Ports) && slices.Equal(a.Methods, b.Methods) && slices.Equal(a.Paths, b.Paths) &&
		slices.Equal(a.Binaries, b.Binaries) &&
		(a.Inject == nil) == (b.Inject == nil) && (a.Inject == nil || *a.Inject == *b.Inject)
}

// sameProfiles reports whether the stored references, their applied
// generations and the inline list already match a resolution.
func sameProfiles(prior store.SandboxEgressProfiles, r resolvedEgress) bool {
	if len(r.Refs) == 0 {
		return len(prior.Refs) == 0
	}
	return slices.Equal(prior.Refs, r.Applied) && slices.Equal(prior.Inline, r.Inline)
}

func (s *Service) effectivePolicy(ctx context.Context, sb *models.Sandbox, r resolvedEgress) *models.NetworkPolicy {
	inline := sb.NetworkAllowOut
	if len(r.Refs) > 0 {
		inline = r.Inline
	}
	effective, _ := countHostnames(sb.NetworkAllowOut)
	return &models.NetworkPolicy{
		NetworkBlockAll:        sb.NetworkBlockAll,
		NetworkAllowOut:        append([]string{}, inline...),
		NetworkDenyOut:         append([]string{}, sb.NetworkDenyOut...),
		EgressProfiles:         append([]string{}, r.Refs...),
		NetworkEgressMode:      egressModeName(sb.NetworkEgressMode),
		NetworkEgressRules:     sb.NetworkEgressRules,
		EffectiveHostnameCount: effective,
		EgressStatus:           s.EgressStatus(ctx, sb),
	}
}

// commitPolicySpec writes the new policy into the cluster's replicated spec
// before anything local changes. Unlike replicateSpecPatch it is strict: a
// failure is returned, so a failover can never bring back the old policy
// after this call answered 2xx. A sandbox with no replicated spec (single
// node, pre-cluster) has nothing to commit.
func (s *Service) commitPolicySpec(ctx context.Context, id string, create *models.CreateSandboxRequest, withheld []string) error {
	c := s.Cluster()
	if c == nil {
		return nil
	}
	unlock, err := s.lockSpec(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEgressSpecCommitFailed, err)
	}
	defer unlock()
	commitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = s.writeReplicatedSpec(commitCtx, c, id, func(spec *models.CreateSandboxRequest) (bool, error) {
		if spec == nil {
			return false, nil
		}
		// Every egress field: a failover replays the spec, so one left
		// behind would bring back the old profiles, mode or rules.
		spec.NetworkBlockAll, spec.NetworkAllowOut, spec.NetworkDenyOut = create.NetworkBlockAll, create.NetworkAllowOut, create.NetworkDenyOut
		spec.EgressProfiles, spec.NetworkEgressMode, spec.NetworkEgressRules = create.EgressProfiles, create.NetworkEgressMode, create.NetworkEgressRules
		// Keys withheld at create stay withheld after their inject rule
		// goes (P3-2).
		for _, k := range withheld {
			if !slices.Contains(spec.EgressWithheldEnv, k) {
				spec.EgressWithheldEnv = append(spec.EgressWithheldEnv, k)
			}
		}
		return true, nil
	})
	if err != nil {
		if errors.Is(err, cluster.ErrRecoveryPayloadTooLarge) {
			return fmt.Errorf("%w: sandbox spec too large to replicate: %v", egresspolicy.ErrInvalid, err)
		}
		return fmt.Errorf("%w: %v", ErrEgressSpecCommitFailed, err)
	}
	return nil
}

// quotaOver reports which byte caps a sandbox has crossed.
func quotaOver(sb *models.Sandbox) (in, out bool) {
	in = sb.NetworkBytesInLimit > 0 && sb.NetworkBytesIn >= sb.NetworkBytesInLimit
	out = sb.NetworkBytesOutLimit > 0 && sb.NetworkBytesOut >= sb.NetworkBytesOutLimit
	return in, out
}

func (s *Service) applyWasmPolicy(ctx context.Context, sb *models.Sandbox) error {
	setter, ok := s.wasm.(wasmEgressPolicySetter)
	if !ok {
		return errors.New("wasm runtime cannot update egress policy")
	}
	if err := setter.SetEgressPolicy(sb.ID, sb.NetworkAllowOut, sb.NetworkDenyOut, sb.NetworkEgressMode == models.NetworkEgressModeLearn); err != nil {
		return err
	}
	overIn, overOut := quotaOver(sb)
	s.syncWasmNetworkPolicy(ctx, sb, overIn, overOut)
	return nil
}

// enforceMediatedEgressOnStart gives a WASM or isolate sandbox's egress
// proxy its stored policy as it starts, before it runs: the WASM worker
// carries it into the instance's first instruction, and the isolate's
// reload pushes it with the bundle. Under the policy lock, so a PUT cannot
// interleave, and from the stored row, so a PUT that finished since the
// caller read it is what goes in (as enforceEgressOnStart does for host
// rules). A WASM driver that a restart left without the sandbox otherwise
// started it with no policy and no blocks. Any other runtime is a no-op.
//
// Fail closed: a sandbox with a policy whose proxy does not take it does
// not start. One with no policy and no proxy to configure starts open, as
// before.
func (s *Service) enforceMediatedEgressOnStart(ctx context.Context, sb *models.Sandbox) error {
	if !models.RuntimeMediatesEgress(sb.Runtime) {
		return nil
	}
	unlock := s.egressPolicyLocks.lock(sb.ID)
	defer unlock()
	if cur, err := s.store.Get(ctx, sb.ID); err == nil {
		adoptStoredPolicy(sb, cur)
	} else if hasEgressConfig(sb) {
		return fmt.Errorf("apply egress policy on start: %w", err)
	}
	var err error
	switch {
	case s.isWasmSandbox(sb):
		if _, ok := s.wasm.(wasmEgressPolicySetter); ok || hasEgressConfig(sb) {
			err = s.applyWasmPolicy(ctx, sb)
		}
	case s.isIsolateSandbox(sb):
		if _, ok := s.isolate.(isolateEgressPolicyUpdater); ok || hasEgressConfig(sb) {
			err = s.applyIsolatePolicy(ctx, sb)
		}
	}
	if err != nil {
		return fmt.Errorf("apply egress policy on start: %w", err)
	}
	return nil
}

// applyIsolatePolicy sends an isolate sandbox its stored policy, shut
// (block-all) while any hold is recorded: a hold is lifted only by the
// release that resolves it, never by a policy push (review 2 finding 4).
func (s *Service) applyIsolatePolicy(ctx context.Context, sb *models.Sandbox) error {
	unlock := s.egressHoldLocks.lock(sb.ID)
	defer unlock()
	return s.applyIsolatePolicyLocked(ctx, sb)
}

// applyIsolatePolicyLocked runs under the sandbox's hold lock. A hold that
// can't be read counts as held: the isolate is pushed shut and the error
// returned, so the apply isn't reported as done (review 3 finding 7).
func (s *Service) applyIsolatePolicyLocked(ctx context.Context, sb *models.Sandbox) error {
	updater, ok := s.isolate.(isolateEgressPolicyUpdater)
	if !ok {
		return errors.New("isolate runtime cannot update egress policy")
	}
	held, herr := s.egressHeld(ctx, sb)
	blockAll := sb.NetworkBlockAll || held
	if err := updater.UpdateEgressPolicy(sb.ID, blockAll, sb.NetworkAllowOut, sb.NetworkDenyOut, sb.NetworkEgressMode == models.NetworkEgressModeLearn,
		egressRuleSpecs(sb.NetworkEgressRules), s.egressSecrets(ctx, sb)); err != nil {
		return err
	}
	if herr != nil {
		return fmt.Errorf("egress hold state unknown, isolate kept shut: %w", herr)
	}
	return nil
}

// applyContainerPolicy moves a running container sandbox to nu's policy from
// whatever enforcement may be installed (inst, §5.8 transitions). It always
// tightens first: a block-all DROP covers the whole swap, everything inst
// names is torn down under it, the new mode is put in place, and only then
// is the DROP lifted. Each step must succeed, a detach included (review 3
// finding 4): the caller holds the sandbox on any failure, and the DROP
// stays either way.
func (s *Service) applyContainerPolicy(ctx context.Context, inst store.InstalledEgress, nu *models.Sandbox) error {
	ip := nu.ContainerIP
	if ip == "" {
		return nil
	}
	cr, err := s.containerRuntimeForSandbox(nu)
	if err != nil {
		return err
	}
	newGW := isGatewayMode(nu)
	if err := cr.ApplyNetworkBlockAll(ip); err != nil {
		return fmt.Errorf("block egress for the policy swap: %w", err)
	}
	// Rules other enforcement left at this address go first, under the
	// swap block: nu's own rules go back in below, the specs both share
	// with them included (review 6 findings 1 and 2).
	if err := s.clearPendingFor(ctx, cr, nu); err != nil {
		return err
	}
	// Tear down every CIDR rule set that may be installed (removal is
	// idempotent), the target's own included: it goes back in below. Gateway
	// to gateway stays attached: Attach with the new spec swaps the rules and
	// flushes what the old policy learned.
	for _, r := range inst.CIDR {
		if err := cr.ClearEgressPolicy(ip, r.Allow, r.Deny); err != nil {
			return fmt.Errorf("clear the old egress rules: %w", err)
		}
	}
	if inst.Gateway && !newGW {
		// Held: the sandbox is running and keeps this address.
		if err := s.detachEgress(ctx, nu, ip, egress.AddressHeld); err != nil {
			return fmt.Errorf("leave the egress gateway: %w", err)
		}
	}
	// Holds are released by the caller once the new policy is in place
	// (applyStoredTransition), each by what resolves it; the hold DROP and
	// the gateway's hold block outlive the swap DROP lifted here.
	switch {
	case nu.NetworkBlockAll:
		return nil
	case newGW:
		if err := s.attachSandboxEgress(ctx, nu, cr); err != nil {
			return fmt.Errorf("%w: %w", errEgressAttach, err)
		}
		return nil
	case len(nu.NetworkAllowOut) > 0 || len(nu.NetworkDenyOut) > 0:
		if err := cr.ApplyEgressPolicy(ip, nu.NetworkAllowOut, nu.NetworkDenyOut); err != nil {
			return fmt.Errorf("apply the new egress rules: %w", err)
		}
	}
	if _, overOut := quotaOver(nu); overOut {
		return nil // the quota keeps the same DROP
	}
	if err := cr.ClearNetworkBlockEgress(ip); err != nil {
		return fmt.Errorf("lift the swap block: %w", err)
	}
	return nil
}

// egressModeName spells out the stored mode for responses.
func egressModeName(mode string) string {
	if mode == models.NetworkEgressModeLearn {
		return models.NetworkEgressModeLearn
	}
	return models.NetworkEgressModeEnforce
}

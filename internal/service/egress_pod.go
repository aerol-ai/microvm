package service

// Pod mode's egress (plans/security-gaps-m1-m4.md §6.3, M4 PR 8). A pod-mode
// sandbox is a Kubernetes pod with no firewall of its own. The sandbox
// namespace's NetworkPolicy lets its pod reach only the egress gateway, which
// runs beside this sandboxd in the worker pod with no rights at all (no
// kernel table: SB_EGRESS_GATEWAY_MODE=explicit), and the pod is pointed at
// it (internal/runtime/kubepod egress.go): toolboxd sets HTTP_PROXY, and the
// gateway is the pod's only DNS server. So the gateway decides every flow,
// and here every pod-mode sandbox goes through the same gateway paths as a
// hostname-filtered container (gatewayRouted):
//
//   - every pod is attached at its address before toolboxd starts its
//     command (create and start: the kubepod driver waits on the attach,
//     runtime.AddressGate), a block-all pod, a held one and one whose
//     stored policy does not compile included: those as a shut entry
//     (egress.BlockAll, podShut). The gateway knows a pod only by its
//     address, and the cluster hands a freed address to the next pod, so
//     the attach is what takes the address over from any earlier sandbox
//     the gateway still holds there. An attach that fails starts nothing:
//     the create or start fails;
//   - a hold is the gateway's in-memory block (there is no DROP to add);
//   - a stop, a destroy and a pod's end detach the address before it goes
//     back to the cluster; a stop whose pod delete fails attaches the
//     still-running pod again;
//   - a live policy change replaces the attachment (Gateway.Attach swaps the
//     spec in one step, and closes what the new policy no longer allows);
//     block-all shuts it, and leaving block-all opens it again. All
//     idempotent;
//   - every decision the gateway makes names the sandbox: it maps each pod
//     address to its sandbox ID.
//
// What the gateway cannot hold for a pod is refused (501), never dropped:
// byte limits (it cannot count a pod's bytes yet), per-binary rules (it
// cannot see a pod's processes), and TLS inspection and credential
// injection (the pod does not trust the gateway's CA).

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// podGateway reports whether this node's pod-mode sandboxes go out through
// the egress gateway (SB_KUBEPOD_EGRESS_SERVICE).
func (s *Service) podGateway() bool { return s != nil && s.cfg.PodEgress() }

// isPodSandbox reports whether sb runs as a Kubernetes pod.
func isPodSandbox(sb *models.Sandbox) bool {
	return sb != nil && models.SandboxEngine(sb) == models.ContainerEngineKubepod
}

// gatewayRouted reports whether the gateway holds sb: a container sandbox
// in gateway mode (hostname rules, profiles, learn mode), or every pod-mode
// sandbox whose egress goes through the gateway, shut ones included
// (podShut).
func (s *Service) gatewayRouted(sb *models.Sandbox) bool {
	return isGatewayMode(sb) || s.podGateway() && isPodSandbox(sb)
}

// podShut reports a pod the gateway holds as a shut entry: block-all, or a
// stored policy that does not compile.
func podShut(sb *models.Sandbox) bool {
	if sb.NetworkBlockAll {
		return true
	}
	_, err := sandboxPolicy(sb)
	return err != nil
}

// egressRuntimeFor is the host-rule runtime of sb's egress: nil for a pod,
// which has none (its enforcement is the gateway's alone), ok false when
// sb's runtime cannot be found.
func (s *Service) egressRuntimeFor(sb *models.Sandbox) (runtime.ContainerRuntime, bool) {
	if isPodSandbox(sb) {
		return nil, true
	}
	cr, err := s.containerRuntimeForSandbox(sb)
	return cr, err == nil
}

// ErrPodEgressUnsupported is a pod-mode create or update asking for what the
// gateway cannot hold for a pod.
var ErrPodEgressUnsupported = fmt.Errorf("not supported in pod mode: %w", models.ErrRuntimeNotImplemented)

// podEgressUnsupported refuses the parts of req the egress gateway cannot
// hold for a pod, naming each.
func podEgressUnsupported(req *models.CreateSandboxRequest) error {
	var out []string
	if req.NetworkBytesInLimit > 0 || req.NetworkBytesOutLimit > 0 {
		out = append(out, "network byte limits (the gateway does not count a pod's bytes)")
	}
	if hasBinariesRule(req.NetworkEgressRules) {
		out = append(out, "network_egress_rules binaries (the gateway cannot see a pod's processes)")
	}
	if hasInspectRule(req.NetworkEgressRules) {
		out = append(out, "network_egress_rules inspect (a pod does not trust the gateway's CA)")
	}
	if len(req.EgressWithheldEnv) > 0 || len(injectKeys(req.NetworkEgressRules)) > 0 {
		out = append(out, "credential injection (it needs inspection)")
	}
	if len(out) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrPodEgressUnsupported, strings.Join(out, "; "))
}

// podDriverRequest is a gateway-routed pod create's request as the driver
// gets it: no policy, since the pod has no firewall and the gateway holds it
// all, block-all included.
func podDriverRequest(req models.CreateSandboxRequest) models.CreateSandboxRequest {
	req.NetworkBlockAll = false
	req.NetworkAllowOut, req.NetworkDenyOut = nil, nil
	req.NetworkEgressMode = ""
	req.EgressProfiles = nil
	req.NetworkEgressRules = nil
	return req
}

// applyPodPolicy moves a running pod to nu's policy (a start, a live update,
// a profile re-apply, a retry). There is no swap block to put up: the
// gateway's Attach replaces the spec in one step and closes the connections
// the new policy no longer allows. A shut pod's spec carries the
// block-all block; an Attach only ever adds blocks, so a pod leaving
// block-all is opened by lifting it. Idempotent. A pod has no host rules,
// so nothing else is torn down.
func (s *Service) applyPodPolicy(ctx context.Context, nu *models.Sandbox) error {
	if nu.ContainerIP == "" || !s.gatewayRouted(nu) {
		return nil
	}
	if err := s.attachSandboxEgress(ctx, nu, nil); err != nil {
		return fmt.Errorf("%w: %w", errEgressAttach, err)
	}
	if !podShut(nu) {
		if err := s.setGatewayBlock(ctx, nu.ID, egress.BlockAll, false); err != nil {
			return fmt.Errorf("%w: open the pod: %w", errEgressAttach, err)
		}
	}
	return nil
}

// enforcePodEgressOnStart attaches a started pod at its new address before
// toolboxd starts its command, with the stored policy: a held pod shut, a
// transition a crash left finished first. A failure is returned, and the
// start fails: the pod's address is not this sandbox's at the gateway.
func (s *Service) enforcePodEgressOnStart(ctx context.Context, sb *models.Sandbox) error {
	unlock := s.egressPolicyLocks.lock(sb.ID)
	defer unlock()
	cur, err := s.store.Get(ctx, sb.ID)
	if err == nil {
		adoptStoredPolicy(sb, cur)
	} else if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	st, serr := s.store.GetEgressState(ctx, sb.ID)
	switch {
	case err != nil || serr != nil:
		s.holdUnapplied(ctx, sb, egressHoldApplyFailed)
		return fmt.Errorf("%w: the stored egress policy cannot be read: %w", ErrEgressGatewayUnavailable, errors.Join(err, serr))
	case st.Installed != nil:
		// An unfinished transition: its own path, which holds on failure.
		if err := s.applyStoredTransition(ctx, sb, sb, applyHolds); err != nil {
			return fmt.Errorf("%w: %w", ErrEgressGatewayUnavailable, err)
		}
		return nil
	}
	if err := s.applyPodPolicy(ctx, sb); err != nil {
		s.holdSandboxEgress(ctx, sb, nil, egressHoldUnavailable)
		return fmt.Errorf("%w: %w", ErrEgressGatewayUnavailable, err)
	}
	return nil
}

// reattachPod puts a pod whose stop failed back under the gateway: the
// stop detached its address first, and the pod may still run there. A
// failure holds it, and the hold's retry attaches it.
func (s *Service) reattachPod(ctx context.Context, sb *models.Sandbox) {
	if !s.gatewayRouted(sb) || sb.ContainerIP == "" {
		return
	}
	if err := s.applyPodPolicy(ctx, sb); err != nil {
		s.holdSandboxEgress(ctx, sb, nil, egressHoldUnavailable)
	}
}

// podStartGate is a pod start's runtime.AddressGate: the driver reports the
// new pod's address, then waits here while the address is attached.
type podStartGate struct {
	s   *Service
	ctx context.Context
	sb  models.Sandbox
	ip  string
	// ran is set once the attach ran, so the start does not run it again.
	ran bool
}

var _ runtime.AddressGate = (*podStartGate)(nil)

func (g *podStartGate) AddressKnown(ip string) { g.ip = ip }

// ReleasingAddress detaches the address: the start failed after it was
// attached, and the pod is going.
func (g *podStartGate) ReleasingAddress(ip string) {
	sb := g.sb
	g.s.detachSandboxEgress(context.WithoutCancel(g.ctx), &sb, ip, egress.AddressFreed)
}

func (g *podStartGate) AddressReady(ctx context.Context) error {
	if g.ip == "" || g.ran {
		return nil
	}
	g.ran = true
	// The new pod runs at ip, its command not yet started.
	sb := g.sb
	sb.ContainerIP, sb.Status = g.ip, models.SandboxStatusStarted
	return g.s.enforcePodEgressOnStart(context.WithoutCancel(ctx), &sb)
}

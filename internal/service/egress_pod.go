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
//   - a pod is attached at its address with its policy before toolboxd
//     starts its command (create and start: the kubepod driver waits on the
//     attach, runtime.AddressGate). The gateway refuses an address it does
//     not know, so a pod that is not attached has no egress at all;
//   - a block-all pod is never attached, which is block-all;
//   - a hold is the gateway's in-memory block (there is no DROP to add);
//   - a stop, a destroy and a pod's end detach the address before it goes
//     back to the cluster;
//   - a live policy change replaces the attachment (Gateway.Attach swaps the
//     spec in one step, and closes what the new policy no longer allows),
//     and block-all detaches. Both are idempotent;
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

// gatewayRouted reports whether the gateway holds sb's policy: a container
// sandbox in gateway mode (hostname rules, profiles, learn mode), or any
// pod-mode sandbox whose egress goes through the gateway, but a block-all
// one (never attached) or one whose stored policy does not compile (never
// attached either: shut).
func (s *Service) gatewayRouted(sb *models.Sandbox) bool {
	if isGatewayMode(sb) {
		return true
	}
	if !s.podGateway() || !isPodSandbox(sb) || sb.NetworkBlockAll {
		return false
	}
	_, err := sandboxPolicy(sb)
	return err == nil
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
// all. A block-all pod included: it is simply never attached.
func podDriverRequest(req models.CreateSandboxRequest) models.CreateSandboxRequest {
	req.NetworkBlockAll = false
	req.NetworkAllowOut, req.NetworkDenyOut = nil, nil
	req.NetworkEgressMode = ""
	req.EgressProfiles = nil
	req.NetworkEgressRules = nil
	return req
}

// applyPodPolicy moves a running pod to nu's policy (a live update, a
// profile re-apply, a retry). There is no swap block to put up: the
// gateway's Attach replaces the spec in one step and closes the connections
// the new policy no longer allows, and a block-all pod is detached, after
// which the gateway refuses everything from it. Both are idempotent. inst
// needs no teardown: a pod has no host rules.
func (s *Service) applyPodPolicy(ctx context.Context, nu *models.Sandbox) error {
	ip := nu.ContainerIP
	if ip == "" {
		return nil
	}
	if s.gatewayRouted(nu) {
		if err := s.attachSandboxEgress(ctx, nu, nil); err != nil {
			return fmt.Errorf("%w: %w", errEgressAttach, err)
		}
		return nil
	}
	if err := s.detachEgress(ctx, nu, ip); err != nil {
		return fmt.Errorf("leave the egress gateway: %w", err)
	}
	return nil
}

// enforcePodEgressOnStart attaches a started pod at its new address before
// toolboxd starts its command: the stored policy, finishing any transition
// a crash left, or a hold when the attach fails (the start goes on shut, as
// a container's does, CEO D16). A block-all pod is left unattached.
func (s *Service) enforcePodEgressOnStart(ctx context.Context, sb *models.Sandbox) {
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
		// The store cannot say what to enforce: shut, and the retry
		// applies the stored policy once it can.
		s.holdUnapplied(ctx, sb, egressHoldApplyFailed)
	case st.Installed != nil:
		// An unfinished transition: its own path, which holds on failure.
		_ = s.applyStoredTransition(ctx, sb, sb, applyHolds)
	case s.gatewayRouted(sb):
		if err := s.attachSandboxEgress(ctx, sb, nil); err != nil {
			s.holdSandboxEgress(ctx, sb, nil, egressHoldUnavailable)
		}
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
	g.s.detachSandboxEgress(context.WithoutCancel(g.ctx), &sb, ip)
}

func (g *podStartGate) AddressReady(ctx context.Context) {
	if g.ip == "" || g.ran {
		return
	}
	g.ran = true
	// The new pod runs at ip, its command not yet started.
	sb := g.sb
	sb.ContainerIP, sb.Status = g.ip, models.SandboxStatusStarted
	g.s.enforcePodEgressOnStart(context.WithoutCancel(ctx), &sb)
}

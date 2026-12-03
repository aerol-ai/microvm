package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A confidential sandbox (plans/security-gaps-m1-m4.md §5.1) is one the
// machine it runs on must not read: its memory, and its secrets. On a Nitro
// node in confidential mode the hardware hides the VM's memory, but four
// paths would still hand a secret to the guest through this machine in the
// clear, where its root can read it:
//
//   - env: the driver's set_env sends the values over the VM's vsock
//     socket, and the row keeps them sealed with the server key this
//     machine holds;
//   - a cloud identity token: identity_push.go writes it into the sandbox
//     through the toolbox;
//   - TLS inspection: the egress gateway ends the sandbox's TLS on this
//     machine (§5.2 point 6);
//   - credential injection: the gateway holds the secret and writes it into
//     the sandbox's requests, which needs inspection.
//
// Until secrets reach the guest only encrypted to its attested key (KMS
// release, §5.4), a confidential create refuses all four, before any work,
// with 409 and the reason. Registry credentials stay on the host in v1:
// the host pulls the image (§5.2 point 4). Mounts are refused on every
// Firecracker sandbox already.
//
// A confidential sandbox also cannot stop or start yet: the guest encrypts
// its disk with a key that lives only in the guest (§5.2 point 3), so a
// stopped disk could never be opened again, and a start would make a new,
// empty one. Until that key is wrapped by KMS (eng review D19), Stop,
// Pause, Start and Resume answer 409; a create or a lifecycle update
// (PUT /v1/sandboxes/{id}/lifecycle, the Daytona and E2B timers) that asks
// for a timer or option that stops or starts it is refused; the lifecycle
// sweep never stops one, so the server's idle stop (SB_IDLE_TIMEOUT_MIN)
// does not apply to it (its destroy timers do); a decommission does not
// move one (it would have to stop it), and a managed fleet suspend leaves
// it running. Delete is the only end. The Firecracker driver refuses a
// stop and a start itself too (errConfidentialStop).

// ErrConfidentialRefused is a create or a policy change that would hand a
// confidential sandbox a secret through the host in the clear (409,
// models.ErrorCodeConfidentialRefused). The wrapped message says which.
var ErrConfidentialRefused = errors.New("refused for a confidential sandbox")

// firecrackerConfidential reports whether this node's Firecracker sandboxes
// are confidential: one interface check on the registered driver.
func (s *Service) firecrackerConfidential() bool {
	return s.firecracker != nil && runtime.IsConfidential(s.firecracker)
}

// refuseConfidentialCreate is the create-time check for a confidential
// node: it names the first path that would carry a secret in the clear. It
// reads the request only. Identity and inject go before env: each adds or
// needs env keys of its own (prepareCreateIdentity, requireInjectKeys), and
// its reason is the useful one then.
func refuseConfidentialCreate(req *models.CreateSandboxRequest) error {
	if err := refuseConfidentialLifecycle(req.Lifecycle); err != nil {
		return err
	}
	if req.Identity != nil {
		return fmt.Errorf("%w: cloud identity is not supported yet: its token would reach the guest through the host in the clear", ErrConfidentialRefused)
	}
	if err := refuseConfidentialEgress(req.NetworkEgressRules); err != nil {
		return err
	}
	if len(req.Env) > 0 {
		return fmt.Errorf("%w: env is not supported yet: it would reach the guest through the host in the clear; create the sandbox without env", ErrConfidentialRefused)
	}
	return nil
}

// refuseConfidentialEgress refuses egress rules that decrypt the sandbox's
// traffic on the host: inspect, and inject (which inspects). Shared by the
// create and by a live policy change (checkFirecrackerEgress).
func refuseConfidentialEgress(rules []models.EgressRule) error {
	if slices.ContainsFunc(rules, func(r models.EgressRule) bool { return r.Inject != nil }) {
		return fmt.Errorf("%w: credential injection puts a secret into the sandbox's traffic on the host", ErrConfidentialRefused)
	}
	if hasInspectRule(rules) {
		return fmt.Errorf("%w: TLS inspection decrypts the sandbox's traffic on the host", ErrConfidentialRefused)
	}
	return nil
}

// refuseConfidentialLifecycle refuses the lifecycle options that stop or
// start a sandbox: stop timers, serverless (a stop, then a wake) and a
// restart on failure (a start).
func refuseConfidentialLifecycle(l *models.Lifecycle) error {
	if l == nil {
		return nil
	}
	var what string
	switch {
	case l.StopIfIdleFor > 0 || l.StopAtAge > 0:
		what = "stop timers (stop_if_idle_for, stop_at_age)"
	case l.Serverless:
		what = "serverless (a stop, then a wake)"
	case l.RestartOnFailure:
		what = "restart_on_failure (a start)"
	default:
		return nil
	}
	return fmt.Errorf("%w: %s: it cannot stop or start yet, since its disk's key lives only in the guest; destroy timers work", ErrConfidentialRefused, what)
}

// errConfidentialNotMovable answers a decommission's move of a confidential
// sandbox: a refusal for good (runtime.ErrNotMovable), so the leader stops
// asking at once instead of retrying it, with a target pre-pull, every pass.
var errConfidentialNotMovable = runtime.NotMovable("a confidential sandbox cannot move: a move stops it, and its disk's key lives only in the guest")

// errConfidentialStopStart is a stop, pause, start or resume of a
// confidential sandbox.
var errConfidentialStopStart = fmt.Errorf("%w: it cannot stop, pause or start yet: its disk's key lives only in the guest, so a stopped disk could never be opened again; delete it instead",
	ErrConfidentialRefused)

// isConfidentialSandbox reports whether sb runs on this node's
// confidential Firecracker.
func (s *Service) isConfidentialSandbox(sb *models.Sandbox) bool {
	return sb != nil && s.isFirecrackerSandbox(sb) && s.firecrackerConfidential()
}

// refuseConfidentialChange refuses a call that would take id from status
// from, a confidential sandbox, to another: a stop or pause of a started
// one, a start or resume of a stopped one. A call that changes nothing (a
// retried stop of a stopped one) is left to its own path. The caller holds
// the lifecycle lock. A row it cannot read is left to the call too, which
// answers for it.
func (s *Service) refuseConfidentialChange(ctx context.Context, id string, from func(models.SandboxStatus) bool) error {
	sb, err := s.scopedGet(ctx, id)
	if err != nil || !s.isConfidentialSandbox(sb) || !from(sb.Status) {
		return nil
	}
	return errConfidentialStopStart
}

// refuseConfidentialLifecycleUpdate refuses a lifecycle update that would
// stop or start sb, a confidential sandbox: the create-time rule
// (refuseConfidentialLifecycle) for a sandbox that already exists.
func (s *Service) refuseConfidentialLifecycleUpdate(sb *models.Sandbox, l models.Lifecycle) error {
	if !s.isConfidentialSandbox(sb) {
		return nil
	}
	return refuseConfidentialLifecycle(&l)
}

// sweepDecision is lifecycleDecision on this node: a stop due for a
// confidential sandbox, from the server's idle timeout or a row written
// before the refusals, is no action. Its destroy timers still act.
func (s *Service) sweepDecision(sb *models.Sandbox, now time.Time, globalIdle time.Duration, floor time.Time) (lifecycleAction, string) {
	action, reason := lifecycleDecision(sb, now, globalIdle, floor)
	if action == lifecycleStop && s.isConfidentialSandbox(sb) {
		return lifecycleNone, ""
	}
	return action, reason
}

func isStarted(status models.SandboxStatus) bool    { return status == models.SandboxStatusStarted }
func isNotStarted(status models.SandboxStatus) bool { return status != models.SandboxStatusStarted }

// RefuseConfidentialCreate is the create-time check for a cluster create on
// this node, before its secrets are sealed and sent to peers
// (pkg/api/clustercreate): the answer the local create gives, earlier. It
// reads the request and the node's mode only.
func (s *Service) RefuseConfidentialCreate(req models.CreateSandboxRequest) error {
	rt := strings.TrimSpace(req.Runtime)
	if strings.TrimSpace(req.TemplateID) != "" {
		rt = models.RuntimeFirecracker
	}
	if rt == "" {
		rt = s.cfg.Runtime
	}
	if !models.IsFirecracker(rt) || !s.firecrackerConfidential() {
		return nil
	}
	return refuseConfidentialCreate(&req)
}

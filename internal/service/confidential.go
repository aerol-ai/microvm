package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/confidential"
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
// A confidential create refuses all four, before any work, with 409 and
// the reason, with one exception: on a node with
// SB_CONFIDENTIAL_KMS_KEY_ARN a cloud identity is taken, and needed. There
// the token never passes through the host in the clear: a server seals it
// to the key of a guest whose attestation it checked
// (confidential_release.go), and the guest calls AWS itself. Registry
// credentials stay on the host in v1: the host pulls the image (§5.2
// point 4). Mounts are refused on every Firecracker sandbox already.
//
// Stopping and starting depend on where the disk's key lives (§5.2 point
// 3). Without KMS it lives only in the guest, so a stopped disk could
// never be opened again, and a start would make a new, empty one: Stop,
// Pause, Start and Resume answer 409; a create or a lifecycle update
// (PUT /v1/sandboxes/{id}/lifecycle, the Daytona and E2B timers) that asks
// for a timer or option that stops or starts it is refused; the lifecycle
// sweep never stops one, so the server's idle stop (SB_IDLE_TIMEOUT_MIN)
// does not apply to it (its destroy timers do); and a managed fleet
// suspend leaves it running. Delete is the only end. The Firecracker
// driver refuses a stop and a start itself too (errConfidentialStop).
//
// With KMS (eng review D19) the guest's first boot asks the customer's key
// for the disk key, and the host keeps only the key wrapped by it, next to
// the stopped disk; a start's guest asks KMS to unwrap it again. So Stop,
// Start, Resume, the stop timers, serverless, restart_on_failure, the idle
// stop and a fleet suspend all work as on any Nitro sandbox. Pause is
// still refused: its callers expect the memory kept, and a confidential
// VM's memory cannot be saved. On both kinds of node a decommission does
// not move one: no path moves a Firecracker disk to another node yet (when
// one does, the stopped folder's manifest, wrapped key included, goes with
// the disk).

// ErrConfidentialRefused is a create or a policy change that would hand a
// confidential sandbox a secret through the host in the clear (409,
// models.ErrorCodeConfidentialRefused). The wrapped message says which.
var ErrConfidentialRefused = errors.New("refused for a confidential sandbox")

// firecrackerConfidential reports whether this node's Firecracker sandboxes
// are confidential: one interface check on the registered driver.
func (s *Service) firecrackerConfidential() bool {
	return s.firecracker != nil && runtime.IsConfidential(s.firecracker)
}

// confidentialKMS reports whether this node's confidential sandboxes get
// their disk key from the customer's KMS key (SB_CONFIDENTIAL_KMS_KEY_ARN),
// so they take a cloud identity and can stop and start.
func (s *Service) confidentialKMS() bool {
	return s.firecrackerConfidential() && strings.TrimSpace(s.cfg.ConfidentialKMSKeyARN) != ""
}

// confidentialStopsOff reports whether sb is a confidential sandbox that
// cannot stop or start: one on a node without KMS.
func (s *Service) confidentialStopsOff(sb *models.Sandbox) bool {
	return s.isConfidentialSandbox(sb) && !s.confidentialKMS()
}

// refuseConfidentialCreate is the create-time check for a confidential
// node (kms: one with SB_CONFIDENTIAL_KMS_KEY_ARN): it names the first path
// that would carry a secret in the clear. It reads the request only.
// Identity and inject go before env: inject needs env keys of its own
// (requireInjectKeys), and its reason is the useful one then.
func refuseConfidentialCreate(req *models.CreateSandboxRequest, kms bool) error {
	if !kms {
		if err := refuseConfidentialLifecycle(req.Lifecycle); err != nil {
			return err
		}
	}
	if err := refuseConfidentialIdentity(req.Identity, kms); err != nil {
		return err
	}
	if err := refuseConfidentialEgress(req.NetworkEgressRules); err != nil {
		return err
	}
	if len(req.Env) > 0 {
		return fmt.Errorf("%w: env is not supported yet: it would reach the guest through the host in the clear; create the sandbox without env", ErrConfidentialRefused)
	}
	return nil
}

// refuseConfidentialIdentity is the identity part of the create check.
// Without KMS the token would reach the guest through the host in the
// clear. With KMS the guest assumes the AWS role itself, for its disk key,
// so the create needs one, and only AWS: nothing in the guest turns the
// token into Azure credentials.
func refuseConfidentialIdentity(idr *models.IdentityRequest, kms bool) error {
	switch {
	case !kms && idr != nil:
		return fmt.Errorf("%w: cloud identity needs a node that releases tokens only to attested guests (SB_CONFIDENTIAL_KMS_KEY_ARN); here its token would reach the guest through the host in the clear", ErrConfidentialRefused)
	case !kms:
		return nil
	case idr == nil || strings.TrimSpace(idr.AWSRoleARN) == "":
		return fmt.Errorf("%w: this node keeps a confidential sandbox's disk key with the customer's KMS key, which the guest reaches as the sandbox's own AWS role: the create needs identity with aws_role_arn", ErrConfidentialRefused)
	case strings.TrimSpace(idr.AzureClientID) != "" || strings.TrimSpace(idr.AzureTenantID) != "":
		return fmt.Errorf("%w: a confidential sandbox's identity is AWS only (aws_role_arn): its guest assumes that role itself", ErrConfidentialRefused)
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
var errConfidentialNotMovable = runtime.NotMovable("a confidential sandbox cannot move: its disk stays on this node, and nothing moves a Firecracker disk yet")

// errConfidentialStopStart is a stop, pause, start or resume of a
// confidential sandbox on a node without KMS.
var errConfidentialStopStart = fmt.Errorf("%w: it cannot stop, pause or start on this node: its disk's key lives only in the guest, so a stopped disk could never be opened again; delete it instead",
	ErrConfidentialRefused)

// errConfidentialPause is a pause of a confidential sandbox on a node with
// KMS: a pause promises the memory back, and a confidential VM's memory
// cannot be saved. A stop keeps its disk.
var errConfidentialPause = fmt.Errorf("%w: it cannot pause: its memory cannot be saved; stop it instead, which keeps its disk", ErrConfidentialRefused)

// isConfidentialSandbox reports whether sb runs on this node's
// confidential Firecracker.
func (s *Service) isConfidentialSandbox(sb *models.Sandbox) bool {
	return sb != nil && s.isFirecrackerSandbox(sb) && s.firecrackerConfidential()
}

// refuseConfidentialChange refuses a call that would take id from status
// from, a confidential sandbox on a node without KMS, to another: a stop
// of a started one, a start of a stopped one. A call that changes nothing
// (a retried stop of a stopped one) is left to its own path. The caller
// holds the lifecycle lock. A row it cannot read is left to the call too,
// which answers for it.
func (s *Service) refuseConfidentialChange(ctx context.Context, id string, from func(models.SandboxStatus) bool) error {
	if s.confidentialKMS() {
		return nil
	}
	sb, err := s.scopedGet(ctx, id)
	if err != nil || !s.isConfidentialSandbox(sb) || !from(sb.Status) {
		return nil
	}
	return errConfidentialStopStart
}

// refuseConfidentialPause is PauseSandbox's check for a started sandbox.
func (s *Service) refuseConfidentialPause(sb *models.Sandbox) error {
	switch {
	case !s.isConfidentialSandbox(sb):
		return nil
	case s.confidentialKMS():
		return errConfidentialPause
	}
	return errConfidentialStopStart
}

// refuseConfidentialLifecycleUpdate refuses a lifecycle update that would
// stop or start sb, a confidential sandbox on a node without KMS: the
// create-time rule (refuseConfidentialLifecycle) for a sandbox that
// already exists.
func (s *Service) refuseConfidentialLifecycleUpdate(sb *models.Sandbox, l models.Lifecycle) error {
	if !s.confidentialStopsOff(sb) {
		return nil
	}
	return refuseConfidentialLifecycle(&l)
}

// sweepDecision is lifecycleDecision on this node: a stop due for a
// confidential sandbox on a node without KMS, from the server's idle
// timeout or a row written before the refusals, is no action. Its destroy
// timers still act.
func (s *Service) sweepDecision(sb *models.Sandbox, now time.Time, globalIdle time.Duration, floor time.Time) (lifecycleAction, string) {
	action, reason := lifecycleDecision(sb, now, globalIdle, floor)
	if action == lifecycleStop && s.confidentialStopsOff(sb) {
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
	if !s.firecrackerCreate(&req) || !s.firecrackerConfidential() {
		return nil
	}
	return refuseConfidentialCreate(&req, s.confidentialKMS())
}

// firecrackerCreate reports whether req runs on Firecracker here, as
// CreateSandbox resolves its runtime: a template means Firecracker, none
// means the node's default.
func (s *Service) firecrackerCreate(req *models.CreateSandboxRequest) bool {
	rt := strings.TrimSpace(req.Runtime)
	if strings.TrimSpace(req.TemplateID) != "" {
		rt = models.RuntimeFirecracker
	}
	if rt == "" {
		rt = s.cfg.Runtime
	}
	return models.IsFirecracker(rt)
}

// withConfidentialKMSEgress keeps open, through a confidential sandbox's
// own egress policy, the two AWS endpoints its guest's init calls at every
// boot on a node with SB_CONFIDENTIAL_KMS_KEY_ARN: STS and KMS in the key's
// region (sts.<region>.amazonaws.com, kms.<region>.amazonaws.com;
// plans/security-gaps-m1-m4.md §5.2 point 4). Without them the guest gets
// no disk key and never boots. A policy that already lets them out is left
// as it is: none, learn mode, or a deny list alone (its default is to let
// out). An allow list, profiles, or a deny of every address gets the two
// hosts added (as bare names, which the grammar opens on TCP 80 and 443;
// it takes no 443-only form); block-all becomes an allow list of just
// those two, which still denies everything else. They go in the inline
// list before profiles expand, so the row and the API show them, a profile
// change keeps them, and a failover replay adds them again as a no-op.
// Whether the names resolve to the internet endpoints or to VPC endpoints
// with private DNS is the operator's choice. A key ARN the config would
// not take adds nothing: the boot then fails on its own.
func (s *Service) withConfidentialKMSEgress(req *models.CreateSandboxRequest) {
	region, err := confidential.KeyRegion(strings.TrimSpace(s.cfg.ConfidentialKMSKeyARN))
	if err != nil || req.NetworkEgressMode == models.NetworkEgressModeLearn {
		return
	}
	k := confidential.KMS{Region: region}
	hosts := []string{k.STSHost(), k.KMSHost()}
	switch {
	case req.NetworkBlockAll:
		req.NetworkBlockAll = false
		req.NetworkAllowOut, req.NetworkDenyOut = hosts, nil
		return
	case len(req.NetworkAllowOut) == 0 && len(req.EgressProfiles) == 0 && !deniesEveryAddress(req.NetworkDenyOut):
		return
	}
	for _, h := range hosts {
		if !slices.Contains(req.NetworkAllowOut, h) {
			req.NetworkAllowOut = append(req.NetworkAllowOut, h)
		}
	}
}

// deniesEveryAddress reports whether a deny list names the whole IPv4 or
// IPv6 space: alone, that is block-all (egress_policy.go compileEgress);
// with an allow list, it denies all but the list.
func deniesEveryAddress(deny []string) bool {
	return slices.ContainsFunc(deny, func(e string) bool {
		e = strings.TrimSpace(e)
		return e == "0.0.0.0/0" || e == "::/0"
	})
}

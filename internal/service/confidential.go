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
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/envbox"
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
// VM's memory cannot be saved.
//
// Moves follow the disk key too. Without KMS a decommission neither moves
// nor stops one: its disk could not be opened again anywhere. With KMS a
// decommission moves it by its disk (snapshot_move.go; the Firecracker
// driver's nitro_move.go): the source stops it, the target pulls the
// stopped folder (the manifest with the wrapped key, and the encrypted
// disk; never memory), and the start there goes through the same
// attestation, server release and KMS unwrap as any start. Only once
// servers sign and the leader confirms a server recorded the sandbox as
// confidential (confidentialMoveRefusal): the target's release must read
// the server's record, never a row the source sent. One the move cannot
// take is stopped at the decommission's deadline, as any sandbox that can
// stop.
// It is never rebuilt on another node from its image (a recreate move):
// that would give it a new, empty disk.

// ErrConfidentialRefused is a create or a policy change that would hand a
// confidential sandbox a secret through the host in the clear (409,
// models.ErrorCodeConfidentialRefused). The wrapped message says which.
// It is the models sentinel, so the create field's own checks
// (models.NormalizeConfidentialCreate) answer with the same 409.
var ErrConfidentialRefused = models.ErrConfidentialRefused

// firecrackerConfidential reports whether this node's Firecracker sandboxes
// are confidential: one interface check on the registered driver.
func (s *Service) firecrackerConfidential() bool {
	return s.firecracker != nil && runtime.IsConfidential(s.firecracker)
}

// confidentialProfile is the profile this node's confidential guests run
// (SB_FIRECRACKER_NITRO_PROFILE), with ok false (and no profile) on a node
// whose Firecracker sandboxes are not confidential. It is the one place the
// node's profile is read, so no caller can report a profile for an
// ordinary node.
func (s *Service) confidentialProfile() (profile string, ok bool) {
	if !s.firecrackerConfidential() {
		return "", false
	}
	return s.cfg.FirecrackerNitroProfile, true
}

// confidentialKMS reports whether this node's confidential sandboxes get
// their disk key from the customer's KMS key (SB_CONFIDENTIAL_KMS_KEY_ARN),
// so they take a cloud identity and can stop and start.
func (s *Service) confidentialKMS() bool {
	return s.firecrackerConfidential() && strings.TrimSpace(s.cfg.ConfidentialKMSKeyARN) != ""
}

// confidentialStopsOff reports whether sb is a confidential sandbox that
// cannot stop or start: one on a node without KMS, or one made before its
// node had KMS. That one has no AWS role (a create without KMS refuses
// identity), so its disk key lives only in its guest as well: a stop would
// lose it. The idle sweep and a fleet suspend leave it running instead of
// failing on it every pass. Every row read carries its identity.
func (s *Service) confidentialStopsOff(sb *models.Sandbox) bool {
	if !s.isConfidentialSandbox(sb) {
		return false
	}
	return !s.confidentialKMS() || sb.Identity == nil || strings.TrimSpace(sb.Identity.AWSRoleARN) == ""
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
		return models.ErrConfidentialPlainEnv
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

// errConfidentialNotMovable answers a decommission's move or stop of a
// confidential sandbox whose disk key lives only in its guest: a refusal
// for good (runtime.ErrNotMovable), so the leader stops asking at once
// instead of retrying it, with a target pre-pull, every pass.
var errConfidentialNotMovable = runtime.NotMovable("a confidential sandbox whose disk key lives only in its guest cannot move or stop: its disk could not be opened again anywhere")

// errConfidentialNotRebuilt answers a recreate move of a confidential
// sandbox (failover.policy=recreate): the target would build it again from
// its image, with a new, empty disk. Its disk moves only by a disk move.
var errConfidentialNotRebuilt = runtime.NotMovable("a confidential sandbox is not rebuilt on another node: that would give it a new, empty disk; without failover.policy=recreate it moves with its disk")

// errConfidentialMoveNoRecord answers a disk move of a confidential
// sandbox whose placement, as the leader answers it, has no server's
// confidential record, or with cluster mode off (a single node's Cluster
// is the Noop, which keeps no record; only the cluster's move route asks,
// so this is a guard, not a path in use). Its start on
// the target would then trust a row the source sent. A refusal for good
// (runtime.ErrNotMovable, which the leader remembers for the whole
// decommission): the record is set at create or never. Only an
// authoritative answer gives it; anything this node cannot confirm yet is
// errConfidentialMoveUnconfirmed.
var errConfidentialMoveNoRecord = runtime.NotMovable("a confidential sandbox moves only with a server's confidential record of it, which a server sets at create: the leader's placement has none, so the target's release would have to trust a row the source sends")

// errConfidentialMoveUnconfirmed wraps why this node cannot confirm yet
// that a confidential sandbox's disk may move: servers do not sign yet
// (the leader writes the record itself once its gate opens), the feed
// that says whether they do did not answer, or the leader's placement
// could not be read (an election, a lost link). A plain error, never
// runtime.ErrNotMovable: the leader asks again next pass, and the move
// goes ahead once it can be confirmed. Until then the sandbox is where it
// was, and a decommission stops it at its deadline as before.
var errConfidentialMoveUnconfirmed = errors.New("cannot confirm yet that this confidential sandbox's disk may move")

// confidentialMoveRefusal is why a confidential sandbox's disk may not
// move off or onto this node, or nil. The source asks before it stops the
// sandbox; the target before it keeps anything (ImportMove), since its
// release is the one that must read the server's record. Servers must sign
// (so that release goes to a server, confidential_release.go), read as
// confirmedSigningMode answers it: never from a worker's old copy of the
// feed. And the placement must carry a server's confidential record
// (cluster fsm_confidential.go), which no worker can write and every
// reassign keeps, read from the leader (AuthoritativePlacementsByIDs, the
// mTLS internal read): never this node's own view, which on a server can
// lag and on a worker is a server's answer that turns a failed read into
// "no placement". Only the leader's answer refuses for good.
func (s *Service) confidentialMoveRefusal(ctx context.Context, id string) error {
	c := s.Cluster()
	if c == nil || !s.ClusterEnabled() {
		return errConfidentialMoveNoRecord
	}
	mode, err := s.confirmedSigningMode()
	if err != nil {
		return fmt.Errorf("%w: whether servers sign tokens: %v", errConfidentialMoveUnconfirmed, err)
	}
	if !mode.on {
		return fmt.Errorf("%w: servers do not sign tokens yet, so the target's release could not read a server's record", errConfidentialMoveUnconfirmed)
	}
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return fmt.Errorf("%w: the leader's placement: %v", errConfidentialMoveUnconfirmed, err)
	}
	if p, ok := got[id]; !ok || !p.Confidential {
		return errConfidentialMoveNoRecord
	}
	return nil
}

// refuseConfidentialDecommission is stopOne's check for a confidential
// sandbox, before anything about it changes: one that cannot stop never
// stops or moves; one whose disk key KMS wraps stops at the deadline and
// moves by its disk, but is never rebuilt from its image.
func (s *Service) refuseConfidentialDecommission(sb *models.Sandbox, purpose stopPurpose) error {
	switch {
	case !s.isConfidentialSandbox(sb):
		return nil
	case s.confidentialStopsOff(sb):
		return errConfidentialNotMovable
	case purpose == releaseForRecreate:
		return errConfidentialNotRebuilt
	}
	return nil
}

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
// from, a confidential sandbox that cannot stop or start
// (confidentialStopsOff), to another: a stop of a started one, a start of
// a stopped one. A call that changes nothing (a retried stop of a stopped
// one) is left to its own path. The caller holds the lifecycle lock. A row
// it cannot read is left to the call too, which answers for it. A node
// that is not confidential reads nothing.
func (s *Service) refuseConfidentialChange(ctx context.Context, id string, from func(models.SandboxStatus) bool) error {
	if !s.firecrackerConfidential() {
		return nil
	}
	sb, err := s.scopedGet(ctx, id)
	if err != nil || !s.confidentialStopsOff(sb) || !from(sb.Status) {
		return nil
	}
	return errConfidentialStopStart
}

// refuseConfidentialPause is PauseSandbox's check for a started sandbox.
func (s *Service) refuseConfidentialPause(sb *models.Sandbox) error {
	switch {
	case !s.isConfidentialSandbox(sb):
		return nil
	case s.confidentialStopsOff(sb):
		return errConfidentialStopStart
	}
	return errConfidentialPause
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

// checkConfidentialCreate is the check of a create's confidential field on
// the node that would run the sandbox: the field's own rules
// (models.NormalizeConfidentialCreate, which settles the runtime to
// firecracker-nitro), then this node. Its Firecracker guests must be
// confidential and run the profile asked for, or the create is refused
// with ErrConfidentialUnavailable (409): a sandbox whose create asked to be
// confidential is never made as an ordinary one. On a single node this is
// the whole check; in a cluster placement already filtered on it, and this
// catches a node whose settings changed since its last heartbeat. A failover
// recreate is checked too, for the same reason. A create without the field
// reads one pointer. In memory only.
func (s *Service) checkConfidentialCreate(req *models.CreateSandboxRequest) error {
	if req.Confidential == nil {
		return nil
	}
	if err := models.NormalizeConfidentialCreate(req); err != nil {
		return err
	}
	profile := req.Confidential.Profile
	nodeProfile, _ := s.confidentialProfile()
	if !models.ConfidentialFits(profile, nodeProfile) {
		return models.ConfidentialUnavailableError(profile, nodeProfile != "")
	}
	if req.SealedEnvPlacement() {
		return s.checkSealedEnvKey(req.Confidential.SealedEnv)
	}
	return nil
}

// confidentialSealedEnv reports whether this node's guests open a create's
// sealed env: KMS, the customer's env key and the sealed profile (the
// daemon advertises the same as capacity.Snapshot.SealedEnv).
func (s *Service) confidentialSealedEnv() bool {
	profile, _ := s.confidentialProfile()
	return s.confidentialKMS() && strings.TrimSpace(s.cfg.ConfidentialEnvKeyARN) != "" && profile == confidential.ProfileSealed
}

// checkSealedEnvKey refuses a sealed env this node's guests cannot open:
// none of them opens one, or it is sealed to another env key than this
// node's (409, confidential_unavailable). Every node of a deployment uses
// one env key, the one GET /v1/confidential names.
func (s *Service) checkSealedEnvKey(box []byte) error {
	if !s.confidentialSealedEnv() {
		return models.SealedEnvUnavailableError()
	}
	h, err := envbox.ParseHeader(box)
	if err != nil {
		return fmt.Errorf("%w: confidential.sealed_env: %v", models.ErrInvalidConfidential, err)
	}
	if h.KeyARN != strings.TrimSpace(s.cfg.ConfidentialEnvKeyARN) {
		return fmt.Errorf("%w: confidential.sealed_env is sealed to env key %s, and this node opens env sealed to %s only: seal it to the key GET /v1/confidential names",
			models.ErrConfidentialUnavailable, h.KeyARN, strings.TrimSpace(s.cfg.ConfidentialEnvKeyARN))
	}
	return nil
}

// sandboxConfidential is what a Firecracker sandbox created now on this
// node records in Sandbox.Confidential: its guest's profile on a
// confidential node, nil on any other, and whether req gave it a sealed
// env, by the box's digest (never the box, nor the env). Every Firecracker
// create here is confidential, with the field or without it.
func (s *Service) sandboxConfidential(req *models.CreateSandboxRequest) *models.SandboxConfidential {
	profile, ok := s.confidentialProfile()
	if !ok {
		return nil
	}
	out := &models.SandboxConfidential{Profile: profile}
	if d := requestEnvDigest(req); d != "" {
		out.SealedEnv, out.EnvDigest = true, d
	}
	return out
}

// requestEnvDigest is the digest of req's sealed env, or "".
func requestEnvDigest(req *models.CreateSandboxRequest) string {
	if !req.SealedEnvPlacement() {
		return ""
	}
	return envbox.Digest(req.Confidential.SealedEnv)
}

// RefuseConfidentialCreate is the create-time check for a cluster create on
// this node, before its secrets are sealed and sent to peers
// (pkg/api/clustercreate): the answer the local create gives, earlier. It
// reads the request, the node's mode and its operator file only (the
// sandbox ID is checked at the create, which knows it).
func (s *Service) RefuseConfidentialCreate(req models.CreateSandboxRequest) error {
	if !s.firecrackerCreate(&req) || !s.firecrackerConfidential() {
		return nil
	}
	kms := s.confidentialKMS()
	if err := refuseConfidentialCreate(&req, kms); err != nil || !kms {
		return err
	}
	if err := s.refuseConfidentialKMSCeiling(); err != nil {
		return err
	}
	return s.refuseConfidentialKMSCreate(&req, "")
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
// no disk key and never boots.
//
// A policy with no restriction (none, or learn mode) is left as it is.
// Any other gets the two hosts in its allow list: an allow list, profiles,
// and a deny list, of every address or not. Block-all becomes an allow
// list of just those two, which still denies everything else. A deny list
// gets them too, though it lets them out by default: as names they go
// through the egress gateway, where a name the policy allows is reached
// even when its address is in a denied range. So a deny list, the
// private-range default (SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT) included,
// never cuts the guest off from its disk key. The cost: such a sandbox
// needs the gateway, as any sandbox with a name in its policy does.
//
// They are bare names, which the grammar opens on TCP 80 and 443. It has
// no 443-only form for a name: "host:443" is refused as the same thing as
// the bare name, and the Firecracker driver takes no per-port rules. Port
// 80 to these two names opens no other place: the gateway resolves the
// name and dials it itself, so it reaches only the same AWS endpoints. The
// guest itself uses only 443.
//
// They go in the inline list before profiles expand, so the row and the
// API show them, a profile change keeps them, and a failover replay adds
// them again as a no-op. Whether the names resolve to the internet
// endpoints or to VPC endpoints with private DNS is the operator's choice;
// VPC endpoints sit at private addresses, which the gateway reaches only
// for names in the operator file's internal_zone. A key ARN the config
// would not take adds nothing: the boot then fails on its own.
func (s *Service) withConfidentialKMSEgress(req *models.CreateSandboxRequest) {
	// models.KMSEgressAddsNames is the rule; cluster placement reads it
	// too, to send such a create only to a node with the gateway.
	hosts := s.confidentialKMSHosts()
	if hosts == nil || !models.KMSEgressAddsNames(req) {
		return
	}
	if req.NetworkBlockAll {
		req.NetworkBlockAll = false
		req.NetworkAllowOut, req.NetworkDenyOut = hosts, nil
		return
	}
	for _, h := range hosts {
		if !slices.Contains(req.NetworkAllowOut, h) {
			req.NetworkAllowOut = append(req.NetworkAllowOut, h)
		}
	}
}

// confidentialKMSHosts are the STS and KMS names a KMS guest calls, or nil
// for a key ARN the config would not take.
func (s *Service) confidentialKMSHosts() []string {
	region, err := confidential.KeyRegion(strings.TrimSpace(s.cfg.ConfidentialKMSKeyARN))
	if err != nil {
		return nil
	}
	k := confidential.KMS{Region: region}
	return []string{k.STSHost(), k.KMSHost()}
}

// refuseConfidentialKMSCeiling refuses, up front, a KMS create whose guest
// the operator's egress ceiling would keep from STS and KMS: every policy
// under a ceiling, learn mode included, reaches only what the ceiling
// covers, so the guest would wait for its disk key until the boot timed
// out. A failover replay is not checked: a ceiling tightened since must
// not strand a sandbox that already runs (applyEgressOperatorPolicy).
func (s *Service) refuseConfidentialKMSCeiling() error {
	op := s.egressOperator()
	hosts := s.confidentialKMSHosts()
	if op == nil || op.Ceiling() == nil || hosts == nil {
		return nil
	}
	pol, err := egresspolicy.Compile(egresspolicy.Spec{AllowOut: hosts, MaxHostnames: egresspolicy.MaxUnionHostnames})
	if err == nil {
		err = op.Ceiling().Fits(pol)
	}
	if err != nil {
		return fmt.Errorf("%w: its guest calls %s for its disk key at every boot, and this deployment's egress ceiling does not let them out (%v); the operator must add them to ceiling.allow_out",
			ErrConfidentialRefused, strings.Join(hosts, " and "), err)
	}
	return nil
}

// refuseConfidentialKMSCreate is the KMS part of a confidential create's
// check, before the driver: what the guest needs that would otherwise fail
// only inside its boot. The KMS settings it measures (PCR19) must be ones
// the driver takes, and its sandbox ID is its STS session name, which STS
// caps at 64 characters. id is "" when the caller does not know it yet.
func (s *Service) refuseConfidentialKMSCreate(req *models.CreateSandboxRequest, id string) error {
	if _, err := confidential.NewKMS(strings.TrimSpace(req.Identity.AWSRoleARN), s.cfg.ConfidentialKMSKeyARN, s.cfg.IdentityIssuerURL); err != nil {
		return fmt.Errorf("%w: its guest's KMS settings: %v", ErrConfidentialRefused, err)
	}
	if len(id) > maxSTSSessionName {
		return fmt.Errorf("%w: its sandbox ID names its guest's STS session, which takes at most %d characters; this one has %d",
			ErrConfidentialRefused, maxSTSSessionName, len(id))
	}
	return nil
}

// maxSTSSessionName is STS's limit on a RoleSessionName.
const maxSTSSessionName = 64

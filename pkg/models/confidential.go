package models

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
)

// A create can ask for a confidential sandbox (plans/security-gaps-m1-m4.md
// §5, M3): one that runs as a confidential Nitro guest, whose memory the
// machine it runs on cannot read. With the field the sandbox must be
// confidential, or the create is refused: it is never quietly made as an
// ordinary sandbox. Without it a firecracker-nitro create runs only on a
// node in direct mode, and is refused when there is none
// (NitroDirectUnavailableError): a confidential node takes only creates
// with the field (owner decision, 9 Dec 2026). Before, such a create could
// land on either kind of node, and the caller could not tell ahead of time
// whether it got a confidential guest or a direct-mode one, which runs no
// command.
//
// Old servers drop fields they do not know (the v1 create decoder allows
// unknown fields). So a client checks GET /v1/confidential first (404 on an
// old server), and placement sends such a create only to a node that
// advertises capacity.Snapshot.ConfidentialProfile: a node on an older
// build says nothing and gets none.

// ConfidentialRequest is the create's `confidential` field.
type ConfidentialRequest struct {
	// Profile is the guest profile the sandbox must run (PCR17): "sealed"
	// (the host gets no exec, files, sessions or process list) or "open".
	// Empty takes the profile of the node it lands on. In this version a
	// node runs one profile (SB_FIRECRACKER_NITRO_PROFILE), so the profile
	// only steers placement: the create goes to a node that runs it.
	Profile string `json:"profile,omitempty"`
	// SealedEnv is the create's env, sealed by the SDK to the customer's
	// env key (pkg/envbox; base64 on the wire). Only the sandbox's
	// measured guest opens it, with KMS: no AerolVM server or worker can.
	// It needs the sealed profile, an image named by its digest and a
	// node that opens sealed env (GET /v1/confidential names the key and
	// the owner to seal for). An SDK seals once per create and sends the
	// same bytes on every retry: sealing again makes other bytes, which
	// an Idempotency-Key would refuse.
	SealedEnv []byte `json:"sealed_env,omitempty"`
}

// SandboxConfidential is Sandbox.Confidential: what the create that made a
// confidential sandbox got. Stored with the row, since a node's settings
// can change after a create.
type SandboxConfidential struct {
	// Profile is the profile its guest runs: "sealed" or "open".
	Profile string `json:"profile"`
	// SealedEnv: the create gave the guest a sealed env. EnvDigest is that
	// box's digest (pkg/envbox Digest), which the guest measures into
	// PCR16 (env=) and a release checks; the server keeps the digest, never
	// the env.
	SealedEnv bool   `json:"sealed_env,omitempty"`
	EnvDigest string `json:"env_digest,omitempty"`
}

// ConfidentialInfo is the body of GET /v1/confidential: whether this
// deployment can make a confidential sandbox now, and with which profiles.
// It names no node. A client calls it before its first confidential
// create: a 404 means a server too old to know the create field, which it
// would drop.
type ConfidentialInfo struct {
	// Available: at least one node that takes sandboxes runs confidential
	// guests and takes the create field.
	Available bool `json:"available"`
	// Profiles is every profile such a node runs, sorted; empty, never
	// null, when none.
	Profiles []string `json:"profiles"`
	// EnvKey is the env key a create's sealed env is sealed to, when a node
	// that takes creates opens sealed env; absent otherwise.
	EnvKey *ConfidentialEnvKey `json:"env_key,omitempty"`
	// Owner is the caller's owner as a confidential guest measures it
	// (PCR18) and a sealed env's header must name it: "" for an operator.
	Owner string `json:"owner"`
}

// ConfidentialEnvKey is the customer's env key as a client seals to it.
type ConfidentialEnvKey struct {
	// KeyARN is the key's ARN: the box's header names it, and the guest
	// asks this key for the shared secret.
	KeyARN string `json:"key_arn"`
	// PublicKey is the key's public half, a P-256 SubjectPublicKeyInfo in
	// DER (base64 on the wire), as KMS GetPublicKey returns it.
	PublicKey []byte `json:"public_key"`
	// Alg is the box format (pkg/envbox Version).
	Alg string `json:"alg"`
}

// NewConfidentialInfo is the answer for the profiles the nodes run, one
// entry per node (repeats and blanks are dropped).
func NewConfidentialInfo(profiles []string) ConfidentialInfo {
	out := ConfidentialInfo{Profiles: []string{}}
	for _, p := range profiles {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(out.Profiles, p) {
			out.Profiles = append(out.Profiles, p)
		}
	}
	slices.Sort(out.Profiles)
	out.Available = len(out.Profiles) > 0
	return out
}

// ErrorCodeConfidentialUnavailable is the API code of a create that asked
// for a confidential sandbox no node can make now (HTTP 409): no node runs
// confidential guests on a build that takes the field, or none runs the
// profile asked for. The message says which.
const ErrorCodeConfidentialUnavailable = "confidential_unavailable"

var (
	// ErrConfidentialRefused is a create or a policy change that would hand
	// a confidential sandbox a secret through the host in the clear (409,
	// ErrorCodeConfidentialRefused). The wrapped message says which.
	ErrConfidentialRefused = errors.New("refused for a confidential sandbox")
	// ErrConfidentialUnavailable is a create with the confidential field
	// that no node can take (409, ErrorCodeConfidentialUnavailable). Like
	// ErrPlacementUnsatisfiable it is a refusal, never a fallback to an
	// ordinary sandbox.
	ErrConfidentialUnavailable = errors.New(ErrorCodeConfidentialUnavailable)
	// ErrInvalidConfidential is a confidential create that cannot be valid
	// on any node (400): a runtime other than firecracker-nitro, an image
	// not named by its digest, an unknown profile, a container_command the
	// guest cannot take.
	ErrInvalidConfidential = errors.New("invalid confidential create")
)

// SealedEnvUnavailableError is the refusal for a create with a sealed env
// that no node can open now.
func SealedEnvUnavailableError() error {
	return fmt.Errorf("%w: no node opens a sealed env: it needs a confidential node with the customer's KMS key and env key (SB_CONFIDENTIAL_KMS_KEY_ARN, SB_CONFIDENTIAL_ENV_KEY_ARN)",
		ErrConfidentialUnavailable)
}

// SealedEnvKeyUnavailableError is the refusal for a create with a sealed
// env when some node opens sealed env, but none with the env key the box
// was sealed to: while an env key changes, or with workers set apart.
func SealedEnvKeyUnavailableError() error {
	return fmt.Errorf("%w: no node opens env sealed to the env key this sealed env names: seal it to the key GET /v1/confidential names",
		ErrConfidentialUnavailable)
}

// ConfidentialUnavailableError is the refusal for a confidential create no
// node can take. profile is the one asked for ("" for any). anyNode says
// whether some node runs confidential guests at all, so the message names
// what is missing.
func ConfidentialUnavailableError(profile string, anyNode bool) error {
	if profile == "" || !anyNode {
		return fmt.Errorf("%w: no node runs confidential sandboxes", ErrConfidentialUnavailable)
	}
	return fmt.Errorf("%w: no node runs confidential sandboxes with the %q profile", ErrConfidentialUnavailable, profile)
}

// NitroConfidentialOnly is the reason in NitroDirectUnavailableError. A
// client looks for it to tell that refusal from a placement rule's, which
// has the same code (`aerolvm k8s verify` does).
const NitroConfidentialOnly = "a node that runs confidential guests takes only creates with confidential set"

// NitroDirectUnavailableError is the refusal of a firecracker-nitro create
// without the confidential field where no node may take it: no node in
// direct mode can take it (thisNode false, placement's answer: none runs
// the runtime in direct mode, or the create's placement rule or a node it
// is bound to leaves none), or the node it reached runs confidential
// guests (thisNode true: a single node, or one that a router or a leader
// on an older build of main chose). It is a 409 placement_unsatisfiable,
// as for a placement rule no node meets: waiting does not change a node's
// mode, and the create is never made as a confidential sandbox it did not
// ask for.
func NitroDirectUnavailableError(thisNode bool) error {
	where := "no node in direct mode can take this " + RuntimeFirecrackerNitro + " create"
	if thisNode {
		where = "the node it reached runs " + RuntimeFirecrackerNitro + " sandboxes only as confidential guests"
	}
	return fmt.Errorf("%w: %s, and %s. Use a confidential create, or run it on a node with SB_FIRECRACKER_NITRO_MODE=direct",
		ErrPlacementUnsatisfiable, where, NitroConfidentialOnly)
}

// ConfidentialFits reports whether a node that runs confidential guests
// with nodeProfile ("" for none, or a build older than the field) can take
// a confidential create asking for profile ("" for any).
func ConfidentialFits(profile, nodeProfile string) bool {
	return nodeProfile != "" && (profile == "" || profile == nodeProfile)
}

// imageDigestRE is a registry image named by its manifest digest.
var imageDigestRE = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)

// ImageNamedByDigest reports whether image is repo@sha256:<64 hex>: the
// form a confidential guest checks its image drive against and measures.
// image_digest pins a tagged image to this form at create
// (CreateSandboxRequest.ImageDigest).
func ImageNamedByDigest(image string) bool {
	return imageDigestRE.MatchString(strings.TrimSpace(image))
}

// NormalizeConfidentialCreate checks a create with the confidential field
// and settles its runtime: none becomes firecracker-nitro. It needs the
// image already pinned to its digest (the image normalization does that),
// so it runs after it. A create without the field is left alone. It reads
// and writes req only, so every node that runs it gets the same answer,
// and running it again changes nothing.
//
// It refuses, before any work:
//   - an unknown profile, another runtime, a template, an image not named
//     by its digest, a container_command the guest cannot take (400,
//     ErrInvalidConfidential);
//   - plain env (409, ErrConfidentialRefused): it would reach the guest
//     through the host in the clear.
func NormalizeConfidentialCreate(req *CreateSandboxRequest) error {
	if req == nil || req.Confidential == nil {
		return nil
	}
	// A copy: the caller's request may share the pointer.
	c := *req.Confidential
	c.Profile = strings.ToLower(strings.TrimSpace(c.Profile))
	req.Confidential = &c
	if c.Profile != "" && !confidential.KnownProfile(c.Profile) {
		return fmt.Errorf("%w: confidential.profile %q: must be %q or %q",
			ErrInvalidConfidential, c.Profile, confidential.ProfileSealed, confidential.ProfileOpen)
	}
	switch rt := strings.TrimSpace(req.Runtime); rt {
	case "", RuntimeFirecrackerNitro:
		req.Runtime = RuntimeFirecrackerNitro
	default:
		return fmt.Errorf("%w: a confidential sandbox runs on runtime %q, not %q", ErrInvalidConfidential, RuntimeFirecrackerNitro, rt)
	}
	if strings.TrimSpace(req.TemplateID) != "" {
		return fmt.Errorf("%w: a confidential sandbox takes no template_id: its guest builds its own disk from the image", ErrInvalidConfidential)
	}
	if !ImageNamedByDigest(req.Image) {
		return fmt.Errorf("%w: a confidential sandbox's image must be named by its digest (repo@sha256:...) or pinned with image_digest; %q is not",
			ErrInvalidConfidential, req.Image)
	}
	// The guest runs the command it measures, sent on its init's BOOT line,
	// so it takes the KVM backend's rules (FirecrackerCommandJSON). Here
	// the router refuses a command the guest cannot take before placement
	// and the reservation, not the node's driver after them. The driver
	// checks again before it boots.
	if _, err := FirecrackerCommandJSON(req.ContainerCommand); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfidential, err)
	}
	if len(req.Env) > 0 {
		return ErrConfidentialPlainEnv
	}
	return normalizeSealedEnv(req)
}

// ErrConfidentialPlainEnv is plain env on a confidential create (409): its
// values would reach the guest through the host in the clear. A sealed env
// reaches only the guest.
var ErrConfidentialPlainEnv = fmt.Errorf("%w: env would reach the guest through the host in the clear; pass it as a sealed env (confidential.sealed_env), which the SDK seals and only the guest opens",
	ErrConfidentialRefused)

// RefuseConfidentialCreate is the create-time check for a confidential
// node (kms: one with SB_CONFIDENTIAL_KMS_KEY_ARN): it names the first path
// that would carry a secret in the clear. It reads the request only.
// Identity and inject go before env: inject needs env keys of its own
// (the service's requireInjectKeys), and its reason is the useful one
// then.
//
// It lives here, not in the service, so a client and a test fake ask the
// same rule the node does: a confidential create that carries an AWS role
// can only land on a KMS node, and one without can only land on a node
// without KMS (refuseConfidentialIdentity).
func RefuseConfidentialCreate(req *CreateSandboxRequest, kms bool) error {
	if !kms {
		if err := RefuseConfidentialLifecycle(req.Lifecycle); err != nil {
			return err
		}
	}
	if err := refuseConfidentialIdentity(req.Identity, kms); err != nil {
		return err
	}
	if err := RefuseConfidentialEgress(req.NetworkEgressRules); err != nil {
		return err
	}
	if len(req.Env) > 0 {
		return ErrConfidentialPlainEnv
	}
	return nil
}

// ConfidentialNeedsAWSRole ends a KMS node's refusal of a confidential
// create with no AWS role (refuseConfidentialIdentity). A client looks
// for it to say where its own role setting is: the node cannot name the
// client's flags.
const ConfidentialNeedsAWSRole = "the create needs identity with aws_role_arn"

// refuseConfidentialIdentity is the identity part of the create check.
// Without KMS the token would reach the guest through the host in the
// clear. With KMS the guest assumes the AWS role itself, for its disk key,
// so the create needs one, and only AWS: nothing in the guest turns the
// token into Azure credentials.
func refuseConfidentialIdentity(idr *IdentityRequest, kms bool) error {
	switch {
	case !kms && idr != nil:
		return fmt.Errorf("%w: cloud identity needs a node that releases tokens only to attested guests (SB_CONFIDENTIAL_KMS_KEY_ARN); here its token would reach the guest through the host in the clear", ErrConfidentialRefused)
	case !kms:
		return nil
	case idr == nil || strings.TrimSpace(idr.AWSRoleARN) == "":
		return fmt.Errorf("%w: this node keeps a confidential sandbox's disk key with the customer's KMS key, which the guest reaches as the sandbox's own AWS role: %s", ErrConfidentialRefused, ConfidentialNeedsAWSRole)
	case strings.TrimSpace(idr.AzureClientID) != "" || strings.TrimSpace(idr.AzureTenantID) != "":
		return fmt.Errorf("%w: a confidential sandbox's identity is AWS only (aws_role_arn): its guest assumes that role itself", ErrConfidentialRefused)
	}
	return nil
}

// RefuseConfidentialEgress refuses egress rules that decrypt the sandbox's
// traffic on the host: inspect, and inject (which inspects). Shared by the
// create and by a live policy change (the service's checkFirecrackerEgress).
func RefuseConfidentialEgress(rules []EgressRule) error {
	if slices.ContainsFunc(rules, func(r EgressRule) bool { return r.Inject != nil }) {
		return fmt.Errorf("%w: credential injection puts a secret into the sandbox's traffic on the host", ErrConfidentialRefused)
	}
	if slices.ContainsFunc(rules, func(r EgressRule) bool { return r.Inspect }) {
		return fmt.Errorf("%w: TLS inspection decrypts the sandbox's traffic on the host", ErrConfidentialRefused)
	}
	return nil
}

// RefuseConfidentialLifecycle refuses the lifecycle options that stop or
// start a sandbox: stop timers, serverless (a stop, then a wake) and a
// restart on failure (a start). A node without KMS asks it of every
// confidential create and lifecycle update.
func RefuseConfidentialLifecycle(l *Lifecycle) error {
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

// errSealedEnvNeedsSealed is a sealed env for an open guest.
var errSealedEnvNeedsSealed = fmt.Errorf("%w: a sealed env needs the %q profile: with %q the host can run commands in the guest and read the program's env",
	ErrConfidentialRefused, confidential.ProfileSealed, confidential.ProfileOpen)

// normalizeSealedEnv checks a create's sealed env against the create
// itself: the sealed profile (an empty profile becomes sealed, so
// placement sends the create to a sealed node), and a box sealed for this
// create's image and command. The node checks its env key, and the owner
// is checked where the caller is known (CheckSealedEnvOwner). The guest
// checks all of them again before it opens the box.
func normalizeSealedEnv(req *CreateSandboxRequest) error {
	c := req.Confidential
	if len(c.SealedEnv) == 0 {
		c.SealedEnv = nil
		return nil
	}
	if c.Profile == "" {
		c.Profile = confidential.ProfileSealed
	}
	if c.Profile != confidential.ProfileSealed {
		return errSealedEnvNeedsSealed
	}
	h, err := envbox.ParseHeader(c.SealedEnv)
	if err != nil {
		return fmt.Errorf("%w: confidential.sealed_env: %v", ErrInvalidConfidential, err)
	}
	switch {
	case h.Profile != confidential.ProfileSealed:
		return errSealedEnvNeedsSealed
	case h.Image != confidential.PulledDigest(req.Image):
		return fmt.Errorf("%w: confidential.sealed_env was sealed for image %s, and this create runs %s: seal it again for this image",
			ErrInvalidConfidential, h.Image, confidential.PulledDigest(req.Image))
	case h.Command != confidential.CommandText(req.ContainerCommand):
		return fmt.Errorf("%w: confidential.sealed_env was sealed for another container_command than this create's: seal it again for this command",
			ErrInvalidConfidential)
	}
	return nil
}

// CheckSealedEnvOwner refuses a create whose sealed env was sealed for
// another owner than owner, the one its sandbox gets (and its guest
// measures): the guest would refuse the box at boot. Without a sealed env
// it does nothing.
func CheckSealedEnvOwner(req *CreateSandboxRequest, owner string) error {
	if req == nil || req.Confidential == nil || len(req.Confidential.SealedEnv) == 0 {
		return nil
	}
	h, err := envbox.ParseHeader(req.Confidential.SealedEnv)
	if err != nil {
		return fmt.Errorf("%w: confidential.sealed_env: %v", ErrInvalidConfidential, err)
	}
	if h.Owner != owner {
		return fmt.Errorf("%w: confidential.sealed_env was sealed for another owner than the caller's: seal it again for the owner GET /v1/confidential names",
			ErrInvalidConfidential)
	}
	return nil
}

// SealedEnvPlacement reports whether placement must send the create to a
// node that opens a sealed env.
func (r *CreateSandboxRequest) SealedEnvPlacement() bool {
	return r != nil && r.Confidential != nil && len(r.Confidential.SealedEnv) > 0
}

// SealedEnvKeyARN is the env key the create's sealed env was sealed to, as
// its header names it, or "" with no sealed env or one whose header does
// not parse (the create's own checks refuse that one).
func (r *CreateSandboxRequest) SealedEnvKeyARN() string {
	if !r.SealedEnvPlacement() {
		return ""
	}
	h, err := envbox.ParseHeader(r.Confidential.SealedEnv)
	if err != nil {
		return ""
	}
	return h.KeyARN
}

// ConfidentialPlacement is what placement needs from a create: whether it
// must go to a confidential node, and the profile that node must run (""
// for any).
func (r *CreateSandboxRequest) ConfidentialPlacement() (needs bool, profile string) {
	if r == nil || r.Confidential == nil {
		return false, ""
	}
	return true, strings.ToLower(strings.TrimSpace(r.Confidential.Profile))
}

// MarkConfidential sets features.confidential on the firecracker-nitro row
// when some node runs confidential guests. The table cannot say it: it is
// an operator's choice per node (SB_FIRECRACKER_NITRO_MODE), not something
// the runtime always does.
func (r *ListRuntimesResponse) MarkConfidential(confidentialNodes bool) {
	if r == nil || !confidentialNodes {
		return
	}
	for i := range r.Runtimes {
		if r.Runtimes[i].Name == RuntimeFirecrackerNitro {
			r.Runtimes[i].Features.Confidential = true
		}
	}
}

// Package confidential is what the measured guest of a confidential Nitro
// sandbox, the driver that boots it and the server that releases its
// secrets must agree on (plans/security-gaps-m1-m4.md §5.2): the texts the
// guest's init measures into PCR16-19, the hand-off it makes in PCR20, how
// a text becomes a PCR value, the PCRs a release publishes for its
// measured guest, and the KMS release settings PCR19 names.
//
// The init (cmd/aerolvm-guest-init) imports the standard library only and
// keeps its own copies of the texts; integration-tests/safety keeps the two
// equal. This package imports the standard library only too, so either
// side could read it.
package confidential

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// The texts measured into PCR16-19, one each. The init extends each PCR
// once with SHA-384(text) and locks it, so a PCR holds SHA-384(48 zero bytes
// || SHA-384(text)) (MeasuredPCR). The /N is the text's version.
const (
	// ImageMeasure (PCR16): the digest the create named, the SHA-256 of
	// the agent, and the program the agent starts (CommandText: the
	// create's container_command, or "image" for the image's own
	// Entrypoint and Cmd). "disk=guest-verified": the guest checked and
	// unpacked the image itself, onto a disk it encrypted. env= is the
	// create's sealed env (EnvText): "none", or the digest of the box the
	// guest opened (pkg/envbox Digest), which the server's record names.
	// A text with env=none is the same bytes as before sealed env, so a
	// sandbox without one keeps its PCR16. Version 2 had no cmd= or env=;
	// its guests ran no program.
	ImageMeasure = "aerolvm-image/3 disk=guest-verified digest=%s agent=%s cmd=%s env=%s"
	// EnvNone is env= for a sandbox with no sealed env.
	EnvNone = "none"
	// ProfileMeasure (PCR17): the host operations the agent allows.
	ProfileMeasure = "aerolvm-profile/1 name=%s"
	// SandboxMeasure (PCR18): the sandbox and its owner ("" for an
	// operator's).
	SandboxMeasure = "aerolvm-sandbox/1 id=%s owner=%s"
	// KMSMeasure (PCR19): where the guest gets its disk key and secrets:
	// the KMS key's region, the customer's role it assumes, the key, and
	// the issuer of the token it assumes the role with. A customer's key
	// policy pins PCR19, so a guest told to use another key, role or
	// issuer gets nothing of the customer's.
	KMSMeasure = "aerolvm-kms/1 region=%s role=%s key=%s issuer=%s"
	// KMSNone (PCR19) is a guest that uses no KMS: its disk key never
	// leaves it, and it cannot stop and start.
	KMSNone = "aerolvm-kms/1 none"
)

// The hand-off (PCR20). A document from the NSM lists only the PCRs that
// are locked when it is made: "map of all locked PCRs at the moment the
// attestation document was generated" (aws-nitro-enclaves-nsm-api,
// docs/attestation_process.md, the AttestationDocument's pcrs). The init
// leaves PCR20 open through BOOT and DISK, so every document it makes for
// KMS (the disk key, the sealed env) has no PCR20. As its last step
// before it runs the agent, the init extends PCR20 once with
// HandoffRunMeasure and locks it, so every document the agent or the
// sandbox's program makes shows PCR20 (HandoffAfterHex). A lock is never
// undone. A customer's key policy answers only a document with no PCR20
// (a Null condition in its Allow) and denies any document that shows one
// (a Null condition in a Deny): the key answers only before the hand-off,
// so only the init, before any sandbox code runs, gets an answer. A pinned
// value cannot work: the init's documents leave an open PCR out, whatever
// it holds. The server's release check does not compare PCR20
// (internal/service checkReleaseDocument).
const (
	HandoffPCR        = 20
	HandoffRunMeasure = "aerolvm-handoff/1 run"
)

// HandoffAfterHex is PCR20 after the hand-off, in lower-case hex: what the
// agent's and the program's documents show, and KMS refuses.
func HandoffAfterHex() string { return MeasuredPCRHex(HandoffRunMeasure) }

// The profiles (PCR17). ProfileOpen allows every host operation, as every
// sandbox does without this tier. ProfileSealed refuses the host's exec,
// file, session, process-list and code-interpreter calls: with it, root on
// the worker cannot read what the guest holds through the agent.
const (
	ProfileOpen   = "open"
	ProfileSealed = "sealed"
)

// KnownProfile reports whether p is a profile the agent keeps.
func KnownProfile(p string) bool { return p == ProfileOpen || p == ProfileSealed }

// The node settings that pick the profile its confidential guests run, by
// the names sandboxd reads them.
const (
	EnvKMSKeyARN    = "SB_CONFIDENTIAL_KMS_KEY_ARN"
	EnvNitroProfile = "SB_FIRECRACKER_NITRO_PROFILE"
)

// DefaultNodeProfile is the profile a node's confidential guests run when
// its SB_FIRECRACKER_NITRO_PROFILE names none: sealed on a node with the
// customer's KMS key (kmsKeyARN), open on any other. sandboxd's config
// and `aerolvm k8s verify`, which reads a worker pod's settings, both ask
// it, so verify's view of a worker cannot drift from the worker's own.
func DefaultNodeProfile(kmsKeyARN string) string {
	if strings.TrimSpace(kmsKeyARN) != "" {
		return ProfileSealed
	}
	return ProfileOpen
}

// OpensSealedEnv reports whether a node's confidential guests open a
// create's sealed env: they get their disk key from the customer's KMS key
// (kmsKeyARN), the node has the customer's env key (envKeyARN), and they
// run the sealed profile (an open guest lets the host's exec read the
// program's env). The one rule for the daemon's advertisement
// (capacity.Snapshot.SealedEnv), the service's checks and the driver's.
func OpensSealedEnv(kmsKeyARN, envKeyARN, profile string) bool {
	return strings.TrimSpace(kmsKeyARN) != "" && strings.TrimSpace(envKeyARN) != "" && profile == ProfileSealed
}

// MeasuredPCR is the value a PCR has after one extend with SHA-384(text)
// from zeros: SHA-384(48 zero bytes || SHA-384(text)). The recipe of PCR0-2
// and of AWS's own PCR4.
func MeasuredPCR(text string) []byte { return ExtendedPCR(text) }

// ExtendedPCR is the value a PCR has after one extend with SHA-384 of each
// text, in order, from zeros.
func ExtendedPCR(texts ...string) []byte {
	v := make([]byte, sha512.Size384)
	for _, text := range texts {
		inner := sha512.Sum384([]byte(text))
		outer := sha512.Sum384(append(v, inner[:]...))
		v = outer[:]
	}
	return v
}

// MeasuredPCRHex is MeasuredPCR in lower-case hex.
func MeasuredPCRHex(text string) string { return hex.EncodeToString(MeasuredPCR(text)) }

// The measured guest's published PCRs (packaging/guest-initrd/nitro.env,
// NITRO_GUEST_PCR{0,1,2,6}_X86_64): every confidential VM boots that EIF as
// it is, so its document must carry exactly these. Compiled in, not read
// from a file, so a node's files cannot change what a document is checked
// against. integration-tests/safety keeps them equal to the pins
// (TestDriverPinsTheGuestPCRs).
const (
	PCR0 = "a7ce22273fd75ba1c6947aeb25210f0da537bbd53cf094412e0e79c703ade985911c861873ad1ec567c9e4359ab42539"
	PCR1 = "880bcfc1b1d3e51f47553076d85029cbd99852793110a708ea242cdd314a199d8daf372b3d9b8516b6083ae3f0248aca"
	PCR2 = "21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c10edb30948c90ba67310f7b964fc500a"
	PCR6 = "b313b0504278689818d58ead12b7fb5627a4e9373c279ea4ceff35816beeb98f322c638fde9677a4e7315d2dfb0fa89e"
)

// PublishedPCRs are the pins by PCR index.
func PublishedPCRs() map[int]string {
	return map[int]string{0: PCR0, 1: PCR1, 2: PCR2, 6: PCR6}
}

// KMS is where a guest gets its disk key and secrets (PCR19). The zero
// value is no KMS.
type KMS struct {
	Region  string `json:"region"`
	RoleARN string `json:"role_arn"`
	KeyARN  string `json:"key_arn"`
	Issuer  string `json:"issuer"`
}

// IsZero reports a guest that uses no KMS.
func (k KMS) IsZero() bool { return k == KMS{} }

// Text is PCR19's text.
func (k KMS) Text() string {
	if k.IsZero() {
		return KMSNone
	}
	return fmt.Sprintf(KMSMeasure, k.Region, k.RoleARN, k.KeyARN, k.Issuer)
}

// Both ARNs must be in the `aws` partition. The guest calls
// sts.<region>.amazonaws.com and kms.<region>.amazonaws.com, which are the
// `aws` partition's names: China and GovCloud use other domains and
// partitions, so a key or role there would only fail later, inside the
// guest's boot.
var (
	// roleARNRE is an IAM role ARN, as cloudidentity takes it, in the aws
	// partition.
	roleARNRE = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	// keyARNRE is a KMS key ARN (single- or multi-Region key). An alias
	// is refused: it can be pointed at another key after the fact.
	keyARNRE = regexp.MustCompile(`^arn:aws:kms:([a-z]{2}(-[a-z]+)+-[0-9]):[0-9]{12}:key/(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
)

// ErrInvalidKMS is a KMS setting this tier does not take.
var ErrInvalidKMS = errors.New("confidential: KMS settings")

// KeyRegion is the region of a KMS key ARN, the region whose STS and KMS
// endpoints the guest calls.
func KeyRegion(keyARN string) (string, error) {
	m := keyARNRE.FindStringSubmatch(keyARN)
	if m == nil {
		return "", fmt.Errorf("%w: %q is not a KMS key ARN in the aws partition (arn:aws:kms:<region>:<account>:key/<id>; an alias is not taken)", ErrInvalidKMS, keyARN)
	}
	return m[1], nil
}

// NewKMS is the settings for a guest of role on key, with tokens from
// issuer: the region is the key's.
func NewKMS(roleARN, keyARN, issuer string) (KMS, error) {
	region, err := KeyRegion(keyARN)
	if err != nil {
		return KMS{}, err
	}
	k := KMS{Region: region, RoleARN: roleARN, KeyARN: keyARN, Issuer: issuer}
	return k, k.Validate()
}

// Validate checks every field: none may be empty or hold a space, since
// PCR19's text separates them with spaces.
func (k KMS) Validate() error {
	region, err := KeyRegion(k.KeyARN)
	if err != nil {
		return err
	}
	if k.Region != region {
		return fmt.Errorf("%w: region %q is not the key's (%s)", ErrInvalidKMS, k.Region, region)
	}
	if !roleARNRE.MatchString(k.RoleARN) {
		return fmt.Errorf("%w: %q is not an IAM role ARN in the aws partition", ErrInvalidKMS, k.RoleARN)
	}
	u, err := url.Parse(k.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(k.Issuer, " \t\r\n") {
		return fmt.Errorf("%w: issuer %q is not an https URL", ErrInvalidKMS, k.Issuer)
	}
	return nil
}

// STSHost and KMSHost are the regional endpoints the guest calls: the
// standard names, which reach AWS over the internet or, with private DNS,
// through the VPC's interface endpoints, as the operator sets up the VPC.
func (k KMS) STSHost() string { return "sts." + k.Region + ".amazonaws.com" }
func (k KMS) KMSHost() string { return "kms." + k.Region + ".amazonaws.com" }

// Measures are the four texts a sandbox's guest measures into PCR16-19.
type Measures struct {
	Image, Agent string // the create's digest; the agent's sha256:<hex>
	// Command is the create's container_command: nil runs the image's
	// own Entrypoint and Cmd.
	Command []string
	// Env is the digest of the create's sealed env (pkg/envbox Digest);
	// "" for none.
	Env              string
	Profile          string
	SandboxID, Owner string
	KMS              KMS
}

// Texts are PCR16-19's texts, in order.
func (m Measures) Texts() [4]string {
	return [4]string{
		ImageText(m.Image, m.Agent, CommandText(m.Command), EnvText(m.Env)),
		fmt.Sprintf(ProfileMeasure, m.Profile),
		fmt.Sprintf(SandboxMeasure, m.SandboxID, m.Owner),
		m.KMS.Text(),
	}
}

// PCRs are PCR16-19's values in hex, in order.
func (m Measures) PCRs() [4]string {
	var out [4]string
	for i, t := range m.Texts() {
		out[i] = MeasuredPCRHex(t)
	}
	return out
}

var sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// PulledDigest is the digest an image reference names after its '@' when
// that is sha256:<64 hex>, else "". A confidential create must name its
// image so; the guest checks the image drive against it and measures it.
// The driver also refuses a local image (a snapshot, an archive) before
// it gets here (internal/runtime/firecracker pulledDigest).
func PulledDigest(image string) string {
	if _, d, ok := strings.Cut(image, "@"); ok && sha256DigestRE.MatchString(d) {
		return d
	}
	return ""
}

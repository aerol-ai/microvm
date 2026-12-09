package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/attestbox"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Releasing a confidential guest's secrets (plans/security-gaps-m1-m4.md
// §5.2 point 4; eng review D7, D12, D13). The guest calls AWS itself, as the
// customer's own team role, with its sandbox's OIDC token; the token is
// released only to a guest that proves what it runs:
//
//	nonce    the sandbox's owner node asks a server for a nonce
//	         (GuestReleaseNonceFor): an expiry and an HMAC under a key
//	         derived from the identity signing key, so any server that
//	         signs tokens checks it and no node can make one
//	attest   the guest's init attests on the nonce with its own RSA public
//	         key in the document
//	release  the owner sends the document (ReleaseGuestTokenFor); the
//	         server checks it (D12): AWS's root and signature, the nonce,
//	         the time, the published PCR0-2 and PCR6, PCR16 (the image the
//	         create named, and an agent this server knows), PCR17 (a
//	         profile it releases to), PCR18 (the sandbox and its owner) and
//	         PCR19 (the KMS key, the role, the region and the issuer this
//	         server expects). Then it signs the sandbox's token with the
//	         sandbox as an AWS session tag (D13) and seals it to the
//	         document's key (pkg/attestbox).
//
// The worker carries the nonce, the document and the sealed token, and
// reads none of them usefully: it cannot make a nonce, a document, or open
// the box. PCR4 (the instance) is not checked: the owner changed D12 for
// that on 2026-12-03, as the server has no proof of a node's instance.
//
// On a single node (or a cluster before servers sign) the node is its own
// server: it checks against the create it is running or the sandbox's row.
// That check stops a wrong guest early but not root on the node, which
// holds the signing key there: KMS's own checks (PCR0, PCR17, PCR19 and the
// session tag in the customer's key policy) are what hold then.

var (
	// ErrConfidentialReleaseOff is a release this deployment does not do.
	ErrConfidentialReleaseOff = errors.New("confidential release needs SB_CONFIDENTIAL_KMS_KEY_ARN and SB_IDENTITY_ISSUER_URL")
	// ErrGuestReleaseRefused is an attestation that failed a check: the
	// wrapped error says which, never with a secret.
	ErrGuestReleaseRefused = errors.New("the confidential guest's attestation was refused")
	// errReleaseSeal is a server that checked the guest but could not seal
	// its token: the server's fault, answered 503 (signStatus).
	errReleaseSeal = errors.New("the server could not seal the guest's token")
	// errReleaseNonceMAC is a nonce no key of this server's made for the
	// sandbox and lifetime.
	errReleaseNonceMAC = fmt.Errorf("%w: the nonce is not one a server made for this sandbox", ErrGuestReleaseRefused)
)

const (
	// releaseNonceTTL is how long a nonce is good for: the guest attests
	// at once, so a minute or two covers a slow boot step.
	releaseNonceTTL = 2 * time.Minute
	// releaseNonceDomain separates these HMACs from any other use of the
	// key, and versions the nonce.
	releaseNonceDomain = "aerolvm-release-nonce/1"
	releaseNonceSize   = 1 + 8 + sha256.Size
)

// releaseExpect is what a guest of the sandbox must have measured.
type releaseExpect struct {
	sandboxID string
	ownerRef  string
	image     string // the create's image reference
	// command is PCR16's cmd= text: the program the guest may run
	// (confidential.CommandText of the create's container_command).
	command string
	// env is the digest of the create's sealed env (pkg/envbox Digest), or
	// "" for none: PCR16's env= (confidential.EnvText). From the server's
	// record, so a guest handed another box, or none, gets no token.
	env      string
	identity models.IdentityRequest
}

// guestReleaseState is the service's part of releases: the creates in
// flight on this node (a single node checks against them, before their row
// exists), and the test seams.
type guestReleaseState struct {
	pending pendingReleases

	agentMu sync.Mutex
	agent   string // sha256:<hex> of the local toolboxd, or ""

	// Tests: AWS's root (nitroattest Want.RootSHA256), the published PCRs,
	// the clock and the randomness.
	root string
	pcrs map[int]string
	now  func() time.Time
	rand io.Reader
}

// pendingReleases are the confidential creates in flight on this node, by
// sandbox ID. Each create adds its own entry and removes only that one: two
// creates of one ID (a retry racing the first) must not take each other's
// entry away, whichever ends first. A release reads the newest.
type pendingReleases struct {
	mu sync.Mutex
	m  map[string][]*releaseExpect
}

func (p *pendingReleases) add(exp releaseExpect) *releaseExpect {
	e := &exp
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string][]*releaseExpect{}
	}
	p.m[exp.sandboxID] = append(p.m[exp.sandboxID], e)
	return e
}

func (p *pendingReleases) remove(e *releaseExpect) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.m[e.sandboxID]
	if i := slices.Index(list, e); i >= 0 {
		list = slices.Delete(list, i, i+1)
	}
	if len(list) == 0 {
		delete(p.m, e.sandboxID)
		return
	}
	p.m[e.sandboxID] = list
}

// Load is the newest in-flight create's expectation for sandboxID.
func (p *pendingReleases) Load(sandboxID string) (releaseExpect, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.m[sandboxID]
	if len(list) == 0 {
		return releaseExpect{}, false
	}
	return *list[len(list)-1], true
}

// beginGuestRelease records the expectation of a confidential create this
// node is running, before its row exists; done forgets it, once.
func (s *Service) beginGuestRelease(exp releaseExpect) (done func()) {
	e := s.guestRelease.pending.add(exp)
	var once sync.Once
	return func() { once.Do(func() { s.guestRelease.pending.remove(e) }) }
}

func (s *Service) releaseNow() time.Time {
	if s.guestRelease.now != nil {
		return s.guestRelease.now()
	}
	return time.Now()
}

func (s *Service) releaseRand() io.Reader {
	if s.guestRelease.rand != nil {
		return s.guestRelease.rand
	}
	return rand.Reader
}

// guestReleaseOn checks this deployment releases at all.
func (s *Service) guestReleaseOn() error {
	if !s.IdentityEnabled() || strings.TrimSpace(s.cfg.ConfidentialKMSKeyARN) == "" {
		return ErrConfidentialReleaseOff
	}
	return nil
}

// --- the server's side ------------------------------------------------

// GuestReleaseNonceFor makes the nonce a sandbox's confidential guest
// attests on (POST /v1/cluster/internal/identity/release-nonce on a
// server; in process on a single node).
func (s *Service) GuestReleaseNonceFor(ctx context.Context, peerID string, peerIsServer bool, req cluster.GuestReleaseNonceRequest) (cluster.GuestReleaseNonceResponse, error) {
	if err := s.guestReleaseOn(); err != nil {
		return cluster.GuestReleaseNonceResponse{}, err
	}
	exp, err := s.releaseExpectation(ctx, peerID, peerIsServer, req.SandboxID, req.IncarnationID)
	if err != nil {
		return cluster.GuestReleaseNonceResponse{}, err
	}
	signer, err := s.currentIdentitySigner(ctx)
	if err != nil {
		return cluster.GuestReleaseNonceResponse{}, fmt.Errorf("%w: %v", errIdentitySign, err)
	}
	expiry := s.releaseNow().Add(releaseNonceTTL)
	return cluster.GuestReleaseNonceResponse{Nonce: releaseNonce(signer.signer, exp.sandboxID, strings.TrimSpace(req.IncarnationID), expiry)}, nil
}

// ReleaseGuestTokenFor checks a confidential guest's attestation and, if
// it passes, signs the sandbox's token and seals it to the guest's key
// (POST /v1/cluster/internal/identity/release on a server).
func (s *Service) ReleaseGuestTokenFor(ctx context.Context, peerID string, peerIsServer bool, req cluster.GuestReleaseRequest) (cluster.GuestReleaseResponse, error) {
	if err := s.guestReleaseOn(); err != nil {
		return cluster.GuestReleaseResponse{}, err
	}
	exp, err := s.releaseExpectation(ctx, peerID, peerIsServer, req.SandboxID, req.IncarnationID)
	if err != nil {
		return cluster.GuestReleaseResponse{}, err
	}
	signer, err := s.currentIdentitySigner(ctx)
	if err != nil {
		return cluster.GuestReleaseResponse{}, fmt.Errorf("%w: %v", errIdentitySign, err)
	}
	now := s.releaseNow()
	issued, err := s.checkReleaseNonceAnyKey(signer, req.Nonce, exp.sandboxID, strings.TrimSpace(req.IncarnationID), now)
	if err != nil {
		return cluster.GuestReleaseResponse{}, err
	}
	doc, err := s.checkReleaseDocument(req.Document, req.Nonce, issued, now, exp)
	if err != nil {
		return cluster.GuestReleaseResponse{}, err
	}
	idn := cloudidentity.Request(exp.identity).Normalize()
	if err := s.identityRoleStillAllowed(ctx, exp.ownerRef, idn.RoleTag); err != nil {
		return cluster.GuestReleaseResponse{}, err
	}
	tok, err := signer.signer.Issue(cloudidentity.IssueRequest{
		Issuer: s.cfg.IdentityIssuerURL, OwnerRef: exp.ownerRef, SandboxID: exp.sandboxID,
		RoleTag: idn.RoleTag, Audience: idn.Audience, Now: s.identityNow(), Rand: s.identity.rand,
		SandboxSessionTag: true,
	})
	if err != nil {
		return cluster.GuestReleaseResponse{}, fmt.Errorf("%w: %v", errIdentitySign, err)
	}
	// The document's key was checked above (checkReleaseDocument), so a
	// seal that fails here is this server's fault (its randomness): a 5xx
	// another server or a retry may fix, not the guest's refusal.
	sealed, err := attestbox.Seal(s.releaseRand(), doc.PublicKey, []byte(tok.Raw))
	if err != nil {
		return cluster.GuestReleaseResponse{}, fmt.Errorf("%w: seal the token: %v", errReleaseSeal, err)
	}
	return cluster.GuestReleaseResponse{Sealed: sealed, KeyID: tok.KeyID, Claims: tok.Claims}, nil
}

// releaseExpectation is what the sandbox's guest must have measured, from
// the control plane's record: the placement a server put there, or on a
// single node the create in flight or the sandbox's row. It also checks
// the caller may ask for this sandbox, as SignIdentityTokenFor does.
func (s *Service) releaseExpectation(ctx context.Context, peerID string, peerIsServer bool, sandboxID, incarnationID string) (releaseExpect, error) {
	sandboxID, incarnationID = strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return releaseExpect{}, fmt.Errorf("%w: no sandbox", store.ErrNotFound)
	}
	if c := s.Cluster(); c != nil && s.currentSigningMode().on {
		if err := s.signingViewFresh(); err != nil {
			return releaseExpect{}, err
		}
		p, ok := c.PlacementOf(sandboxID)
		if !ok || p.IsDeleting() {
			return releaseExpect{}, fmt.Errorf("%w: sandbox %s", store.ErrNotFound, sandboxID)
		}
		if !peerIsServer && (strings.TrimSpace(peerID) == "" || strings.TrimSpace(p.OwnerNodeID) != strings.TrimSpace(peerID)) {
			return releaseExpect{}, ErrSignNotOwner
		}
		// A release names the lifetime it is for, so a guest of an old
		// lifetime (a nonce or a document from before a delete and a
		// create of the same ID) never gets the new one's token.
		if incarnationID == "" || incarnationID != strings.TrimSpace(p.IncarnationID) {
			return releaseExpect{}, fmt.Errorf("%w: sandbox %s, lifetime %q", store.ErrNotFound, sandboxID, incarnationID)
		}
		if p.Spec == nil || p.Spec.Identity == nil {
			return releaseExpect{}, fmt.Errorf("%w: %s", ErrIdentityNotOnSandbox, sandboxID)
		}
		// The image comes from the server's record, not the spec: the
		// owner node rewrites its sandbox's spec (a place, a spec write),
		// and only a server sets the record (cluster
		// fsm_confidential.go).
		if !p.Confidential {
			return releaseExpect{}, fmt.Errorf("%w: sandbox %s has no confidential record: a server records one at create, on a confidential node, from cluster version %d",
				ErrGuestReleaseRefused, sandboxID, cluster.ConfidentialRecordFSMOpsVersion)
		}
		// So does the program (PCR16 cmd=), from the version that brought
		// it: a record made before says nothing of what the guest may run.
		if p.ConfidentialCommand == "" {
			return releaseExpect{}, fmt.Errorf("%w: sandbox %s's confidential record has no program: a server records it at create from cluster version %d; delete the sandbox and create it again",
				ErrGuestReleaseRefused, sandboxID, cluster.ConfidentialCommandFSMOpsVersion)
		}
		// And the sealed env (PCR16 env=), from the version that brought
		// it: a record made before it carries none, and its create could
		// not have had one (a server refuses a sealed env below that
		// version), so "" reads as env=none.
		return releaseExpect{sandboxID: sandboxID, ownerRef: p.OwnerRef, image: p.ConfidentialImage, command: p.ConfidentialCommand,
			env: p.ConfidentialEnv, identity: *p.Spec.Identity}, nil
	}
	// No server signs: this node is its own server, and only its own
	// driver asks (in process, with no peer).
	if strings.TrimSpace(peerID) != "" {
		return releaseExpect{}, ErrServerSigningOff
	}
	if exp, ok := s.guestRelease.pending.Load(sandboxID); ok {
		return exp, nil
	}
	sb, err := s.store.Get(ctx, sandboxID)
	if err != nil {
		return releaseExpect{}, err
	}
	// Every row has its lifetime (persistSandboxCreate sets it); a release
	// must name it, as on a server.
	if incarnationID == "" || incarnationID != strings.TrimSpace(sb.AuditIncarnationID) {
		return releaseExpect{}, fmt.Errorf("%w: sandbox %s, lifetime %q", store.ErrNotFound, sandboxID, incarnationID)
	}
	row, err := s.store.GetSandboxIdentity(ctx, sandboxID)
	if errors.Is(err, store.ErrNotFound) {
		return releaseExpect{}, fmt.Errorf("%w: %s", ErrIdentityNotOnSandbox, sandboxID)
	}
	if err != nil {
		return releaseExpect{}, err
	}
	return releaseExpect{sandboxID: sandboxID, ownerRef: sb.OwnerRef, image: sb.Image, command: confidential.CommandText(sb.ContainerCommand),
		env: sandboxEnvDigest(sb), identity: models.IdentityRequest{RoleTag: row.RoleTag, Audience: row.Audience, AWSRoleARN: row.AWSRoleARN}}, nil
}

// sandboxEnvDigest is the sealed env's digest the row records, or "".
func sandboxEnvDigest(sb *models.Sandbox) string {
	if sb == nil || sb.Confidential == nil {
		return ""
	}
	return sb.Confidential.EnvDigest
}

// releaseNonce is version | expiry (Unix seconds, big-endian) | HMAC over
// the sandbox, its lifetime and the expiry, under a key derived from the
// signing key: every server that signs tokens holds it.
func releaseNonce(signer cloudidentity.Signer, sandboxID, incarnationID string, expiry time.Time) []byte {
	out := make([]byte, 1, releaseNonceSize)
	out[0] = 1
	out = binary.BigEndian.AppendUint64(out, uint64(expiry.Unix()))
	return append(out, releaseNonceMAC(signer, sandboxID, incarnationID, out[1:9])...)
}

func releaseNonceMAC(signer cloudidentity.Signer, sandboxID, incarnationID string, expiry []byte) []byte {
	key := sha256.Sum256(append([]byte(releaseNonceDomain+"\x00"), signer.Key.D.Bytes()...))
	mac := hmac.New(sha256.New, key[:])
	clear(key[:])
	mac.Write([]byte(releaseNonceDomain + "\x00" + sandboxID + "\x00" + incarnationID + "\x00"))
	mac.Write(expiry)
	return mac.Sum(nil)
}

// checkReleaseNonce checks a nonce is this deployment's, for this sandbox
// and lifetime, and not expired; it returns when it was made.
func checkReleaseNonce(signer cloudidentity.Signer, nonce []byte, sandboxID, incarnationID string, now time.Time) (time.Time, error) {
	if len(nonce) != releaseNonceSize || nonce[0] != 1 {
		return time.Time{}, fmt.Errorf("%w: the nonce is not one a server made", ErrGuestReleaseRefused)
	}
	if !hmac.Equal(nonce[9:], releaseNonceMAC(signer, sandboxID, incarnationID, nonce[1:9])) {
		return time.Time{}, errReleaseNonceMAC
	}
	expiry := time.Unix(int64(binary.BigEndian.Uint64(nonce[1:9])), 0)
	if !now.Before(expiry) {
		return time.Time{}, fmt.Errorf("%w: the nonce expired at %s", ErrGuestReleaseRefused, expiry.UTC().Format(time.RFC3339))
	}
	return expiry.Add(-releaseNonceTTL), nil
}

// checkReleaseNonceAnyKey is checkReleaseNonce under the signing key, then
// under a key a rotation retired in the last releaseNonceTTL plus a signer
// view's age: a nonce made just before a rotation (or by a server that has
// not read the new key yet) is still good until its own expiry, which is
// under the MAC, so an older key never stretches it. The other way round,
// a server that has read a rotation signs with the old next key up to a
// signer view's age before this server reads it, so the next key counts
// too, but only one this node could make the signing key
// (identityNextKeyUsable): it is held exactly where the active key is, so
// it lets in no nonce the active key would not. Another key is opened only
// when the signing key does not match.
func (s *Service) checkReleaseNonceAnyKey(signer *identitySigner, nonce []byte, sandboxID, incarnationID string, now time.Time) (time.Time, error) {
	issued, err := checkReleaseNonce(signer.signer, nonce, sandboxID, incarnationID, now)
	if !errors.Is(err, errReleaseNonceMAC) {
		return issued, err
	}
	for _, k := range signer.set.Keys {
		var key *rsa.PrivateKey
		switch {
		case k.Active() || k.ID == signer.signer.KeyID:
			continue
		case k.Pending():
			// The check opens the key: use that one, not a second open.
			var ok bool
			if key, ok = s.openUsableIdentityNextKey(k); !ok {
				continue
			}
		case now.Sub(time.Unix(0, k.RetiredUnixNano)) > releaseNonceTTL+identitySignerTTL:
			continue
		default:
			var openErr error
			if key, openErr = s.openIdentityKey(k); openErr != nil {
				continue
			}
		}
		if issued, err = checkReleaseNonce(cloudidentity.Signer{KeyID: k.ID, Key: key}, nonce, sandboxID, incarnationID, now); !errors.Is(err, errReleaseNonceMAC) {
			return issued, err
		}
	}
	return time.Time{}, err
}

// releaseKMS is the PCR19 settings a guest of exp must have measured.
func (s *Service) releaseKMS(exp releaseExpect) (confidential.KMS, error) {
	role := strings.TrimSpace(exp.identity.AWSRoleARN)
	if role == "" {
		return confidential.KMS{}, fmt.Errorf("%w: a confidential sandbox's identity needs aws_role_arn: its guest assumes that role", ErrIdentityInvalid)
	}
	k, err := confidential.NewKMS(role, s.cfg.ConfidentialKMSKeyARN, s.cfg.IdentityIssuerURL)
	if err != nil {
		return confidential.KMS{}, fmt.Errorf("%w: %v", ErrIdentityInvalid, err)
	}
	return k, nil
}

// releaseAgents are the agents (sha256:<hex>) a server releases to:
// SB_CONFIDENTIAL_AGENT_SHA256, or the SHA-256 of this server's own
// toolboxd (SB_TOOLBOX_BINARY_PATH), the release's.
func (s *Service) releaseAgents() []string {
	if len(s.cfg.ConfidentialAgentSHA256) > 0 {
		return s.cfg.ConfidentialAgentSHA256
	}
	// Hashed once it reads; a failed read (the file not there yet during
	// an upgrade) is tried again on the next release, not remembered.
	s.guestRelease.agentMu.Lock()
	defer s.guestRelease.agentMu.Unlock()
	if s.guestRelease.agent == "" {
		if path := strings.TrimSpace(s.cfg.ToolboxBinaryPath); path != "" {
			if raw, err := os.ReadFile(path); err == nil {
				sum := sha256.Sum256(raw)
				s.guestRelease.agent = "sha256:" + hex.EncodeToString(sum[:])
			}
		}
	}
	if s.guestRelease.agent == "" {
		return nil
	}
	return []string{s.guestRelease.agent}
}

// checkReleaseDocument is D12: the guest's document, on the nonce, made
// after the nonce and before now (give or take the clock skew), showing
// the published PCR0-2 and PCR6, the sandbox's PCR16-19, and a public key
// the token can be sealed to.
//
// It must not look at PCR20, the hand-off (pkg/confidential HandoffPCR).
// A document lists only locked PCRs, and the guest locks PCR20 only at the
// hand-off. So the init's first release, before the hand-off, has no
// PCR20, the agent's token refreshes come after it and show PCR20, and an
// older guest never shows it. PCR20 matters where a key opens: the
// customer's key policies answer only a document with no PCR20, so a
// token, which opens no key by itself, gives the program nothing of the
// customer's keys.
func (s *Service) checkReleaseDocument(nsmAnswer, nonce []byte, issued, now time.Time, exp releaseExpect) (*nitroattest.Document, error) {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrGuestReleaseRefused, fmt.Sprintf(format, args...))
	}
	image := confidential.PulledDigest(exp.image)
	if image == "" {
		return nil, refuse("the sandbox's image %q is not named by its digest", exp.image)
	}
	kms, err := s.releaseKMS(exp)
	if err != nil {
		return nil, err
	}
	published := s.guestRelease.pcrs
	if published == nil {
		published = confidential.PublishedPCRs()
	}
	pcrs := make(map[int][]byte, len(published)+2)
	for i, h := range published {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("the published PCR%d is not hex: %w", i, err)
		}
		pcrs[i] = b
	}
	pcrs[18] = confidential.MeasuredPCR(fmt.Sprintf(confidential.SandboxMeasure, exp.sandboxID, exp.ownerRef))
	pcrs[19] = confidential.MeasuredPCR(kms.Text())
	cose, err := nitroattest.FromNSMAnswer(nsmAnswer)
	if err != nil {
		return nil, refuse("%v", err)
	}
	doc, err := nitroattest.Verify(cose, nitroattest.Want{
		Nonce: nonce, PCRs: pcrs,
		NotBefore:  issued.Add(-nitroattest.MaxClockSkew),
		NotAfter:   now.Add(nitroattest.MaxClockSkew),
		RootSHA256: s.guestRelease.root,
	})
	if err != nil {
		return nil, refuse("%v", err)
	}
	agents := s.releaseAgents()
	if len(agents) == 0 {
		return nil, refuse("this server knows no agent to release to (SB_CONFIDENTIAL_AGENT_SHA256, or SB_TOOLBOX_BINARY_PATH)")
	}
	env := confidential.EnvText(exp.env)
	if !measuredOneOf(doc.PCRs[16], agents, func(a string) string { return confidential.ImageText(image, a, exp.command, env) }) {
		return nil, refuse("PCR16 is not image %s running program %s with sealed env %s and an agent this server releases to", image, exp.command, env)
	}
	if !measuredOneOf(doc.PCRs[17], s.cfg.ConfidentialProfiles, func(p string) string { return fmt.Sprintf(confidential.ProfileMeasure, p) }) {
		return nil, refuse("PCR17 is not a profile this server releases to (%s)", strings.Join(s.cfg.ConfidentialProfiles, ", "))
	}
	if _, err := attestbox.ParsePublicKey(doc.PublicKey); err != nil {
		return nil, refuse("the document's public key: %v", err)
	}
	return doc, nil
}

// measuredOneOf reports whether got is the PCR of one of the texts.
func measuredOneOf(got []byte, values []string, text func(string) string) bool {
	for _, v := range values {
		if hmac.Equal(got, confidential.MeasuredPCR(text(v))) {
			return true
		}
	}
	return false
}

// --- the owner node's side (runtime.GuestReleaser) --------------------

var _ runtime.GuestReleaser = (*Service)(nil)

// guestReleaseCluster is the cluster agent's two release calls.
type guestReleaseCluster interface {
	GuestReleaseNonce(context.Context, cluster.GuestReleaseNonceRequest) (cluster.GuestReleaseNonceResponse, error)
	ReleaseGuestToken(context.Context, cluster.GuestReleaseRequest) (cluster.GuestReleaseResponse, error)
}

// releaseIncarnation is the lifetime a release is for: the create's (on
// its context), else the sandbox's.
func (s *Service) releaseIncarnation(ctx context.Context, sandboxID string) string {
	if id := secrets.IncarnationIDFromContext(ctx); id != "" {
		return id
	}
	id, _ := s.auditIdentityFor(sandboxID)
	return id
}

// releaseRoute is where this node's own guests' releases go. Once servers
// sign, a worker's go through its agent to a server (agent set), and a
// server's (a mixed node's) stay in this process with peer set to this
// node: releaseExpectation then checks that the placement names it as the
// owner, as it does for a worker that asks, so a server releases only for
// the sandboxes it runs. Before servers sign, every node is its own server
// and names no peer (the create in flight, or the row).
func (s *Service) releaseRoute() (agent guestReleaseCluster, peer string) {
	c := s.Cluster()
	if c == nil || !s.currentSigningMode().on {
		return nil, ""
	}
	if a, ok := c.(guestReleaseCluster); ok {
		return a, ""
	}
	return nil, c.SelfNodeID()
}

// GuestReleaseNonce gets a nonce for sandboxID's guest: from a server once
// servers sign (this one, on a server), else from this node.
func (s *Service) GuestReleaseNonce(ctx context.Context, sandboxID string) ([]byte, error) {
	req := cluster.GuestReleaseNonceRequest{SandboxID: sandboxID, IncarnationID: s.releaseIncarnation(ctx, sandboxID)}
	agent, peer := s.releaseRoute()
	if agent != nil {
		resp, err := agent.GuestReleaseNonce(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("a server made no nonce: %w", err)
		}
		return resp.Nonce, nil
	}
	resp, err := s.GuestReleaseNonceFor(ctx, peer, false, req)
	return resp.Nonce, err
}

// ReleaseGuestToken sends sandboxID's guest's attestation for its token,
// sealed to the guest's key, and records the release in the audit log.
func (s *Service) ReleaseGuestToken(ctx context.Context, sandboxID string, nonce, nsmAnswer []byte) (runtime.GuestRelease, error) {
	req := cluster.GuestReleaseRequest{SandboxID: sandboxID, IncarnationID: s.releaseIncarnation(ctx, sandboxID), Nonce: nonce, Document: nsmAnswer}
	var resp cluster.GuestReleaseResponse
	var err error
	if agent, peer := s.releaseRoute(); agent != nil {
		resp, err = agent.ReleaseGuestToken(ctx, req)
		if errors.Is(err, cluster.ErrIdentityRoleGone) {
			err = errIdentityRoleRemoved
		}
	} else {
		resp, err = s.ReleaseGuestTokenFor(ctx, peer, false, req)
	}
	if err != nil {
		return runtime.GuestRelease{}, err
	}
	s.recordGuestRelease(ctx, sandboxID, resp)
	return runtime.GuestRelease{Sealed: resp.Sealed, Expires: time.Unix(resp.Claims.Expiry, 0).UTC(), KeyID: resp.KeyID}, nil
}

// recordGuestRelease writes the release's identity.token_issued record:
// the token's id, key, expiry and audience, and that it went sealed to an
// attested guest. Never the token.
func (s *Service) recordGuestRelease(ctx context.Context, sandboxID string, resp cluster.GuestReleaseResponse) {
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	actor := s.auditActor()
	incarnationID, ownerRef := s.auditIdentityFor(sandboxID)
	if incarnationID == "" {
		incarnationID = secrets.IncarnationIDFromContext(ctx)
	}
	c := resp.Claims
	ev := SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         actor,
		NodeID:        actor,
		SandboxID:     sandboxID,
		Result:        secretAuditResultSuccess,
		Reason:        fmt.Sprintf("role_tag=%s kid=%s jti=%s exp=%d aud=%s release=attested", c.Role, resp.KeyID, c.ID, c.Expiry, c.Audience),
		Kind:          KindIdentityTokenIssued,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
		Caller:        s.auditCaller(controlplane.ContextWithSystemCaller(context.Background(), auditSubsystemIdentity)),
	}
	ensureSecretAuditEventID(&ev)
	sink.Emit(ev)
}

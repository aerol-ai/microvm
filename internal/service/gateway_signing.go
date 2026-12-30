package service

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Sandbox tokens in a remote cell (plans/managed-sandbox-plane.md Phase 4b,
// D7, O1). The customer's gateways hold the keys that sign them
// (internal/gatewaysigner), and every data node checks a token only with
// keys the gateways' root vouches for (#2004, gateway_roots.go):
//
//	signer gateway   reads its Secret every pass (Signer.Sync), publishes
//	                 its root to the root ConfigMap, signs for a sandbox's
//	                 owner (the sign route), and publishes its signed
//	                 entries to the cell whenever the cell's copy is
//	                 behind its Secret
//	every gateway    keeps a mirror of the entries: the highest generation
//	and worker       it has verified under the roots it pins, from the
//	                 cell, from a gateway, or from its own signer. It
//	                 checks every sandbox token with those keys and no
//	                 others (the hard cut)
//	remote server    refuses the sign route
//
// The hard cut. A remote data node takes no token signed with a data-ring
// key or a server key, whatever the server signing record says: the cell's
// servers are Aerol's, and a data-ring key is one every worker holds. So a
// key the cell adds is refused by every worker (it carries no root
// signature), and so is a server's token. Remote cells are new, so no
// older tokens need to keep working. The entries are signed by the
// gateways' root, not the data ring, for the same reason: a worker holds
// the data ring, and with it could sign an entry every other worker took.
//
// The server signing record (cluster fsm_server_signing.go) still exists
// in a remote cell: it gates the SSH bridge key check, confidential
// release and platform volumes (issue #2046). For sandbox tokens and cloud
// identity (identity_gateways.go) it no longer counts there.

var (
	// ErrGatewaySigningOff is a sign call to a remote cell's node that has
	// no signing state to use now (503: the owner tries the next gateway).
	ErrGatewaySigningOff = errors.New("this gateway does not sign sandbox tokens now")
	// ErrSignedAtGateways is a sign call to a remote cell's server (403):
	// there the customer's gateways sign sandbox tokens.
	ErrSignedAtGateways = errors.New("in a remote cell the customer's gateways sign sandbox tokens, not the servers")
)

// Mirror and pass timing.
const (
	// gatewaySignerPassEvery is a signer gateway's pass: read the Secret,
	// refresh its mirror, publish if the cell is behind. A few gateways per
	// cell, so the Secret and the cell see little load from it.
	gatewaySignerPassEvery = 30 * time.Second
	// gatewayKeysRefreshEvery is every other data node's read of the
	// entries. A token whose key the copy does not hold reads at once
	// (gatewayKeysRetryWait), so a rotation's new key never waits for it;
	// this read only picks up keys that ended. At 2,000 nodes it is about
	// 33 reads a second on the cell and 33 on the gateways.
	gatewayKeysRefreshEvery = 60 * time.Second
	// gatewayKeysRetryWait is the least time between two reads a token
	// check waits for: tokens naming a key no gateway made cost one read a
	// window, not one a request.
	gatewayKeysRetryWait    = 5 * time.Second
	gatewayKeysFetchTimeout = 3 * time.Second
	// gatewaySignerLogEvery is how often a failing publish is logged again.
	gatewaySignerLogEvery = 10 * time.Minute
)

var (
	// gatewaySignerGauge is aerolvm_gateway_signer{key=phase}: 1 for the
	// signer gateway's phase, 0 for the others. Empty on every other node,
	// so its alert sees only signer gateways.
	gatewaySignerGauge = expvar.NewMap("aerolvm_gateway_signer")
	// gatewaySignerResets is aerolvm_gateway_signer_resets_total{key=reset}:
	// a wiped or rolled-back Secret this gateway wrote over.
	gatewaySignerResets = expvar.NewMap("aerolvm_gateway_signer_resets_total")
	// gatewayKeysRefused is aerolvm_gateway_keys_refused_total{key=reason}:
	// entries a node did not take. "unverified" is an entry no root this
	// node pins signed, such as a key the cell or a worker added;
	// "conflict" is two keys under one key id in one generation. A
	// root-signed entry of another use is skipped, never counted here
	// (offerLocked), and so is every entry while the node pins no root
	// (rootKeysLocked).
	gatewayKeysRefused = expvar.NewMap("aerolvm_gateway_keys_refused_total")
	// gatewayKeysDropped is aerolvm_gateway_keys_dropped_total: the times a
	// node dropped every key it held because a root that signed one left
	// the roots it pins (dropUnpinnedLocked). Each root change does it once
	// on every node, as the node's mount catches up; it pages nothing on
	// its own (SandboxdGatewayRootChanged has).
	gatewayKeysDropped = expvar.NewInt("aerolvm_gateway_keys_dropped_total")
	// gatewaySignerResetPending is aerolvm_gateway_signer_reset_pending: the
	// generation of a rolled-back Secret's reset that waits for the
	// operator, 0 for none (alert: SandboxdGatewaySignerResetPending). Only
	// a signer gateway sets it.
	gatewaySignerResetPending = expvar.NewInt("aerolvm_gateway_signer_reset_pending")
	// tokenRecordGate is aerolvm_token_record_gate{key}: what a remote data
	// node's API token record gate (internal/identity record_gate.go) can
	// check now, with no caller needed (#2459). "approval_keys" is the live
	// approval keys it holds: at 0 every record is refused no_keys.
	// "revoked_list" is 1 once it has verified a revoked list the gateways'
	// root signed since it started, else 0: until then every record is
	// refused no_revoked_list. SandboxdTokenRecordsUnchecked counts those
	// refusals, so it needs callers, and a cell with one cron job's token
	// could stay down without a page; SandboxdTokenRecordGateNotReady pages
	// on this gauge instead. Set at the end of each pass, so only on remote
	// data nodes (gatewayKeysPass).
	tokenRecordGate = expvar.NewMap("aerolvm_token_record_gate")
	// identityPromoteHeld is aerolvm_identity_auto_promote_held: 1 while
	// this signer gateway holds its own promote of a next identity key
	// because the issuer bucket's JWKS lacks it (identityPromoteCheck),
	// else 0. Only a signer gateway sets it (alert:
	// SandboxdIdentityAutoPromoteHeld).
	identityPromoteHeld = expvar.NewInt("aerolvm_identity_auto_promote_held")
)

// gatewayKeysCluster is a remote data node's cluster (cluster.Agent).
type gatewayKeysCluster interface {
	FetchGatewayKeys(context.Context) (cluster.GatewayKeys, error)
	FetchGatewayKeysFromGateways(context.Context, cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error)
	PublishGatewayKeys(context.Context, cluster.GatewayKeys) (cluster.GatewayKeys, error)
	SignSandboxTokenAtGateway(context.Context, cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error)
}

// The service finds these methods by a type assertion, so a signature
// that drifts would turn gateway signing off with no build error: every
// test cluster is a fake.
var _ gatewayKeysCluster = (*cluster.Agent)(nil)

// gatewaySigningState is a remote data node's side of it.
type gatewaySigningState struct {
	// passMu runs one signing pass at a time, the keys and then the
	// identity file under one hold, and keeps an approval-key rotation
	// out of a pass (RotateGatewayApprovalKey).
	passMu sync.Mutex
	mu     sync.Mutex
	signer *gatewaysigner.Signer
	mirror *gatewayKeyMirror
	// phase and publishLogged throttle the log lines of the pass.
	phase         gatewaysigner.Phase
	resetAt       time.Time
	publishErr    string
	publishLogged time.Time
	// pendingReset, pendingPutBack and pendingLost are the pending reset
	// and its Status counts the last pass reported (#2425).
	pendingReset                uint64
	pendingPutBack, pendingLost int
	// promoteHeld is the next identity key whose promote was held for the
	// issuer bucket, as Status.IdentityPromoteHeld last said: the last
	// pass that reached the identity upkeep, which some passes end before.
	promoteHeld string
	// approved is the approved identity file's side, nil until
	// UseApprovedIdentityFiles (approved_identity.go).
	approved atomic.Pointer[approvedIdentity]
	// helm reads the customer's Helm identity file through the
	// Kubernetes API, on a signer gateway (UseIdentityConfigMap); nil
	// elsewhere.
	helm func(context.Context) ([]byte, bool, error)
	// bucket writes the issuer's documents to S3, on a signer gateway
	// whose issuer is a bucket (identity_issuer_bucket.go).
	bucket issuerBucketState
}

// remoteDataNode reports whether this node is a remote cell's gateway or
// worker: one whose orchestrator runs elsewhere.
func (s *Service) remoteDataNode() bool {
	return s != nil && s.cfg.EnableCluster && s.cfg.ClusterOrchestratorRemote
}

// UseGatewaySignerSecret makes this remote gateway a signer on the Secret
// name in namespace, read and written through api (pkg/daemon, before
// StartServerSigningUpkeep). The state is sealed with the data ring, and a
// key on its way out lasts the longest token lifetime this node issues.
// On an issuer (SB_IDENTITY_ISSUER_URL) it keeps the cloud-identity keys
// too, with the next key's lead SB_IDENTITY_KEY_LEAD
// (identity_gateways.go). Nothing is read here: the first pass reads the
// Secret, and a bad Secret shows in the phase, never as a failed boot.
func (s *Service) UseGatewaySignerSecret(api gatewaysigner.SecretAPI, namespace, name string) error {
	st, err := gatewaysigner.NewStore(api, namespace, name, s.dataRing())
	if err != nil {
		return err
	}
	g, err := gatewaysigner.NewSigner(st, s.sandboxTokenMaxTTL())
	if err != nil {
		return err
	}
	if s.IdentityEnabled() {
		if err := g.EnableIdentity(s.identityKeyLead()); err != nil {
			return err
		}
	}
	s.SetGatewaySigner(g)
	return nil
}

// SetGatewaySigner makes this gateway a signer (pkg/daemon, before Start).
// A mirror made before it reads the signer's own entries from now on.
func (s *Service) SetGatewaySigner(g *gatewaysigner.Signer) {
	if g != nil {
		// Every rotation and every own promote ask it, after their own
		// read of the Secret.
		g.CheckIdentityPromote(s.identityPromoteCheck)
	}
	st := &s.gatewaySigning
	st.mu.Lock()
	defer st.mu.Unlock()
	st.signer = g
	if m := st.mirror; m != nil {
		m.mu.Lock()
		m.own = nil
		if g != nil {
			m.own = g.Feed
		}
		m.mu.Unlock()
	}
}

func (s *Service) gatewaySigner() *gatewaysigner.Signer {
	st := &s.gatewaySigning
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.signer
}

// gatewayMirror is this node's mirror, made on first use.
func (s *Service) gatewayMirror() *gatewayKeyMirror {
	st := &s.gatewaySigning
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.mirror == nil {
		m := &gatewayKeyMirror{roots: s.gatewayRoots, now: s.serverSigning.now}
		if c, ok := s.Cluster().(gatewayKeysCluster); ok {
			m.cell, m.gateways = c.FetchGatewayKeys, c.FetchGatewayKeysFromGateways
		}
		if g := st.signer; g != nil {
			m.own = g.Feed
		}
		st.mirror = m
	}
	return st.mirror
}

// SignsSandboxTokensAtGateways reports whether this node takes part in
// gateway signing: the sign route here is the gateways', not the
// servers'.
func (s *Service) SignsSandboxTokensAtGateways() bool { return s.remoteDataNode() }

// GatewayKeysFromSigner is a signer gateway's own entries, for the feed
// route a worker reads during a link cut, with the revoked tokens a reader
// that holds the list's version after lacks (nil: it holds none;
// cluster.RevokedMarkParam): none for a reader at the head. A reader that
// names the approved identity file's version it uses (signInAbove;
// cluster.SignInVersionParam) gets the file this gateway uses when it is
// newer (approvedForFeed). ok is false on any other node.
func (s *Service) GatewayKeysFromSigner(after *gatewaysigner.RevokedMark, signInAbove *uint64) (cluster.GatewayKeysAnswer, bool, error) {
	g := s.gatewaySigner()
	if g == nil || !s.remoteDataNode() {
		return cluster.GatewayKeysAnswer{}, false, nil
	}
	// One call, so the keys and the list are of one state: an approval key
	// a rotation ended never goes out with a list that no longer names the
	// tokens it made (gatewaysigner Signer.Feed).
	gen, entries, l, err := g.Feed(after)
	if err != nil {
		return cluster.GatewayKeysAnswer{}, true, fmt.Errorf("%w: %v", ErrGatewaySigningOff, err)
	}
	out := cluster.GatewayKeysAnswer{GatewayKeys: cluster.GatewayKeys{Generation: gen, Entries: entries}}
	out.Revoked, out.RevokedSigned = l.Revoked, l.Signed
	if signInAbove != nil {
		out.SignIn = s.approvedForFeed(*signInAbove)
	}
	return out, true, nil
}

// GatewaySignerPhase is /health's gateway_signer: the signer gateway's
// phase, or empty on every other node.
func (s *Service) GatewaySignerPhase() string {
	if g := s.gatewaySigner(); g != nil && s.remoteDataNode() {
		return string(g.Status().Phase)
	}
	return ""
}

// gatewayTokenKeys is a remote data node's key source: gateway keys from
// verified entries, and nothing else. noKey, when set, is marked when a
// gateway key id is not found and the node holds no live sandbox-token
// key at all: it could not check the token (VerifySandboxToken answers
// sandboxtoken.ErrUnchecked), which is not the same as a key it does not
// take. A key id outside the gateways' range never marks it: no key this
// node could ever hold checks such a token, so it stays a bad signature.
type gatewayTokenKeys struct {
	m     *gatewayKeyMirror
	noKey *bool
}

func (k gatewayTokenKeys) SandboxTokenVerifyKey(kid uint32) (ed25519.PublicKey, bool) {
	if kid&signedkey.GatewayKeyIDBit == 0 || kid&secrets.ServerKeyIDBit != 0 {
		return nil, false
	}
	pub, ok, held := k.m.lookup(kid)
	if !ok && !held && k.noKey != nil {
		*k.noKey = true
	}
	return pub, ok
}

// signSandboxTokenAtGateway signs c on a remote data node: with this
// gateway's own signer, or by a gateway for this worker. What comes back
// must check here, for these claims.
func (s *Service) signSandboxTokenAtGateway(ctx context.Context, c sandboxtoken.Claims) (string, sandboxtoken.Claims, error) {
	if g := s.gatewaySigner(); g != nil {
		return g.Sign(c)
	}
	cl, ok := s.Cluster().(gatewayKeysCluster)
	if !ok {
		return "", c, ErrGatewaySigningOff
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", c, err
	}
	resp, err := cl.SignSandboxTokenAtGateway(ctx, cluster.SandboxTokenSignRequest{Claims: body})
	if err != nil {
		return "", c, fmt.Errorf("a gateway did not sign the token: %w", err)
	}
	got, err := s.VerifySandboxToken(resp.Token)
	if errors.Is(err, sandboxtoken.ErrInvalidSignature) || errors.Is(err, sandboxtoken.ErrUnchecked) {
		// A state with no previous key (the first, or one written over a
		// wiped Secret) signs with its new key at once (SignLead): read the
		// entries now rather than wait for the next read. A node that held
		// no key at all reads now too.
		s.gatewayMirror().refresh()
		got, err = s.VerifySandboxToken(resp.Token)
	}
	if err != nil || got.TokenID != c.TokenID || got.SandboxID != c.SandboxID {
		return "", c, fmt.Errorf("a gateway signed a token this node does not take: %v", err)
	}
	return resp.Token, got, nil
}

// SignSandboxTokenAtGatewayFor signs claims a worker sent for a sandbox it
// owns, on a signer gateway (POST /v1/cluster/internal/sandbox-tokens/sign
// in a remote cell). Only a worker asks (condition 1): a server's or a
// gateway's certificate is refused, so neither Aerol's orchestrator nor
// another gateway can have a token signed here. The owner is read from
// the leader, never from this gateway's own view.
func (s *Service) SignSandboxTokenAtGatewayFor(ctx context.Context, peerID, peerRole string, raw []byte) (cluster.SandboxTokenSignResponse, error) {
	g := s.gatewaySigner()
	if g == nil || !s.remoteDataNode() {
		return cluster.SandboxTokenSignResponse{}, ErrGatewaySigningOff
	}
	if peerRole != cluster.JoinRoleWorker {
		return cluster.SandboxTokenSignResponse{}, fmt.Errorf("%w: a gateway signs only for a worker, not a %q certificate", ErrSignNotOwner, peerRole)
	}
	c, err := decodeClaimsToSign(raw)
	if err != nil {
		return cluster.SandboxTokenSignResponse{}, err
	}
	cl := s.Cluster()
	if cl == nil {
		return cluster.SandboxTokenSignResponse{}, ErrGatewaySigningOff
	}
	id := strings.TrimSpace(c.SandboxID)
	got, err := cl.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return cluster.SandboxTokenSignResponse{}, fmt.Errorf("%w: the sandbox's owner could not be read: %v", ErrGatewaySigningOff, err)
	}
	p, ok := got[id]
	if err := s.checkClaimsToSign(c, p, ok, peerID, false); err != nil {
		return cluster.SandboxTokenSignResponse{}, err
	}
	token, signed, err := g.Sign(c)
	if errors.Is(err, gatewaysigner.ErrNotSigning) {
		return cluster.SandboxTokenSignResponse{}, fmt.Errorf("%w: %v", ErrGatewaySigningOff, err)
	}
	if err != nil {
		return cluster.SandboxTokenSignResponse{}, fmt.Errorf("%w: %v", ErrSandboxTokenInvalid, err)
	}
	if s.logger != nil {
		s.logger.Info("sandbox token signed at the gateway for its owner", "sandbox_id", signed.SandboxID, "token_id", signed.TokenID,
			"key_id", signed.KeyID, "owner_node", p.OwnerNodeID, "expires_at", signed.Expiry())
	}
	return cluster.SandboxTokenSignResponse{Token: token, KeyID: signed.KeyID}, nil
}

// resealGatewaySigner counts the signer Secret under the data ring key
// that sealed it, on a signer gateway, so a ring retire waits for it too
// (key_rotation.go). It never writes the Secret: after a promote the
// signer's next pass writes a new generation sealed by the new key and
// with entries its root signs (gatewaysigner Sync). Until the cell holds
// that generation the pass is unfinished, so the retire also waits for the
// entries a worker reads from the cell to be the ones the new root signed.
func (s *Service) resealGatewaySigner(count func(uint32, bool)) error {
	g := s.gatewaySigner()
	if g == nil || !s.remoteDataNode() {
		return nil
	}
	id, gen, sealed, err := g.SealedWith()
	if err != nil {
		return err
	}
	if !sealed {
		return nil
	}
	if s.gatewayMirror().cellBehind(gen) {
		return fmt.Errorf("gateway signer: the cell does not hold generation %d of the signed keys yet", gen)
	}
	count(id, false)
	return nil
}

// startGatewaySigning runs the pass while ctx lives, on a remote data
// node: from boot, then every gatewaySignerPassEvery on a signer gateway
// and every gatewayKeysRefreshEvery elsewhere. After each pass a signer
// gateway whose issuer is an S3 bucket writes the issuer's documents
// there, outside the pass's hold, so S3 never holds up a rotation.
func (s *Service) startGatewaySigning(ctx context.Context) {
	every := gatewayKeysRefreshEvery
	if s.gatewaySigner() != nil {
		every = gatewaySignerPassEvery
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			s.gatewaySigningPass(ctx)
			s.issuerBucketPass(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// gatewaySigningPass is one pass: the keys, then the approved identity
// file, which reads the keys and the floor this pass brought.
func (s *Service) gatewaySigningPass(ctx context.Context) {
	// One hold for both parts: the identity part lifts a floor the keys
	// part read (a Secret put back from a backup), and a rotation in
	// between would approve that floor's older file again.
	s.gatewaySigning.passMu.Lock()
	defer s.gatewaySigning.passMu.Unlock()
	s.gatewayKeysPass(ctx)
	s.passApprovedIdentity(ctx)
}

// gatewayKeysPass is the keys' part. Every node reads the entries. A
// signer gateway then syncs with its Secret above the highest generation
// it verified, and publishes when the cell's copy is behind its Secret:
// also after the cell's copy went back (a restore of an older snapshot),
// so the cell catches up without a rotation.
func (s *Service) gatewayKeysPass(ctx context.Context) {
	m := s.gatewayMirror()
	defer m.noteRecordGate()
	m.refresh()
	g := s.gatewaySigner()
	if g == nil {
		return
	}
	st := s.syncGatewaySigner(ctx, g, m)
	if !st.Signing || !m.cellBehind(st.Generation) {
		return
	}
	err := s.publishGatewayKeys(ctx, g, m)
	if errors.Is(err, cluster.ErrGatewayKeysStale) {
		// The cell holds a newer generation than this Secret: read it, and
		// the sync writes above it.
		m.refresh()
		if st = s.syncGatewaySigner(ctx, g, m); st.Signing {
			err = s.publishGatewayKeys(ctx, g, m)
		}
	}
	s.notePublish(err)
}

// syncGatewaySigner is the signer's part of the pass, reported.
func (s *Service) syncGatewaySigner(ctx context.Context, g *gatewaysigner.Signer, m *gatewayKeyMirror) gatewaysigner.Status {
	st, err := g.SyncPublished(ctx, m.publishedSet())
	s.noteGatewaySigner(st)
	// The root first: workers take this state's entries only once their
	// mount of the root ConfigMap holds its root (#2004). Only after a
	// Sync that read the Secret: one whose read failed signs on with the
	// state it read last, and that state's root may be one another
	// gateway has since replaced, after a wipe. Written back, the root
	// would flap between the two at every pass.
	if err == nil {
		s.publishGatewayRoot(ctx, g)
	}
	if st.Signing {
		m.offerOwn()
	}
	return st
}

// publishGatewayKeys sends the signer's entries to the cell.
func (s *Service) publishGatewayKeys(ctx context.Context, g *gatewaysigner.Signer, m *gatewayKeyMirror) error {
	cl, ok := s.Cluster().(gatewayKeysCluster)
	if !ok {
		return nil
	}
	gen, entries, err := g.Entries()
	if err != nil {
		return err
	}
	rec, err := cl.PublishGatewayKeys(ctx, cluster.GatewayKeys{Generation: gen, Entries: entries})
	if err != nil {
		return err
	}
	m.offerCell(rec.Entries)
	return nil
}

// noteGatewaySigner sets the gauge and logs a new phase or a reset. It
// logs the status only: never the state, which holds the seeds.
func (s *Service) noteGatewaySigner(st gatewaysigner.Status) {
	for _, p := range gatewaysigner.Phases {
		v := new(expvar.Int)
		if p == st.Phase {
			v.Set(1)
		}
		gatewaySignerGauge.Set(string(p), v)
	}
	gatewaySignerResetPending.Set(int64(st.ResetPending))
	held := int64(0)
	if st.IdentityPromoteHeld != "" {
		held = 1
	}
	identityPromoteHeld.Set(held)
	gs := &s.gatewaySigning
	gs.mu.Lock()
	changed := gs.phase != st.Phase
	gs.phase = st.Phase
	reset := st.Reset != "" && st.ResetAt.After(gs.resetAt)
	if reset {
		gs.resetAt = st.ResetAt
	}
	// A pass while a reset is pending may put back revokes that the
	// reset left out (#2425). The counts are that reset's: they start
	// again at 0 with each one.
	if st.ResetPending != gs.pendingReset {
		gs.pendingReset, gs.pendingPutBack, gs.pendingLost = st.ResetPending, 0, 0
	}
	putBack := st.PendingPutBack - gs.pendingPutBack
	lost := st.PendingLost > 0 && st.PendingLost != gs.pendingLost
	gs.pendingPutBack, gs.pendingLost = st.PendingPutBack, st.PendingLost
	heldWas := gs.promoteHeld
	gs.promoteHeld = st.IdentityPromoteHeld
	gs.mu.Unlock()
	if s.logger != nil && st.IdentityPromoteHeld != heldWas {
		if st.IdentityPromoteHeld != "" {
			s.logger.Warn("identity: the next key's promote waits until the issuer bucket's JWKS lists it; the active key signs on (runbook: identity auto-promote held)",
				"next_key_id", st.IdentityPromoteHeld)
		} else {
			s.logger.Info("identity: the next key's promote no longer waits for the issuer bucket", "key_id", heldWas)
		}
	}
	if s.logger != nil && putBack > 0 {
		s.logger.Info("gateway signer: put back API tokens revoked after the backup that the reset left out, from this gateway's revoked lists",
			"revoked_put_back", putBack, "reset_generation", st.ResetPending)
	}
	if s.logger != nil && lost {
		s.logger.Error("gateway signer: the revoked list is full, so some API tokens revoked after the backup are not in it again; nodes that were running still refuse them, a node that starts later does not (runbook: API tokens after a Secret restore)",
			"not_put_back", st.PendingLost, "reset_generation", st.ResetPending)
	}
	if reset {
		gatewaySignerResets.Add(string(st.Reset), 1)
		if s.logger != nil {
			s.logger.Warn("gateway signer: the signer Secret was "+string(st.Reset)+"; a new state was written above the generation the cell published, and tokens signed with the lost keys no longer work",
				"generation", st.Generation, "revoked_put_back", st.RevokedPutBack)
			if st.RevokedLost > 0 {
				s.logger.Error("gateway signer: the revoked list is full, so some API tokens revoked after the backup are not in it again; nodes that were running still refuse them, a node that starts later does not (runbook: API tokens after a Secret restore)",
					"not_put_back", st.RevokedLost)
			}
			if st.ResetPending != 0 {
				s.logger.Warn("gateway signer: API token creates stop until the operator rotates the approval key or acknowledges this reset (sandboxd gateway-signer)",
					"reset_generation", st.ResetPending)
			}
		}
	}
	if !changed || s.logger == nil {
		return
	}
	if st.Phase == gatewaysigner.PhaseReady {
		s.logger.Info("gateway signer: signing sandbox tokens", "generation", st.Generation)
		return
	}
	s.logger.Warn("gateway signer: not ready", "phase", st.Phase, "signing", st.Signing, "error", st.Err)
}

// notePublish logs a failing publish, on a new error and then every
// gatewaySignerLogEvery: during a link cut it fails every pass.
func (s *Service) notePublish(err error) {
	gs := &s.gatewaySigning
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if err == nil {
		gs.publishErr = ""
		return
	}
	now := s.signingNow()
	if err.Error() == gs.publishErr && now.Sub(gs.publishLogged) < gatewaySignerLogEvery {
		return
	}
	gs.publishErr, gs.publishLogged = err.Error(), now
	if s.logger != nil {
		s.logger.Warn("gateway signer: the cell did not take the signed key entries; workers read them from the gateways meanwhile", "error", err)
	}
}

// gatewayKeyMirror is a remote data node's copy of the gateways' entries:
// the highest generation it has verified, from any source, and never one
// below it. A worker does not keep it on disk: it reaches the cell only
// through gateways, which read the Secret, so its first read after a
// restart brings the newest generation. It also holds the revoked API
// tokens the gateways' lists name (Phase 4i), for the token record gate.
type gatewayKeyMirror struct {
	mu       sync.Mutex
	roots    func() []ed25519.PublicKey
	cell     func(context.Context) (cluster.GatewayKeys, error)
	gateways func(context.Context, cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error)
	// own is this gateway's signer's keys and revoked list, from one
	// state (gatewaysigner Signer.Feed); nil on every other node.
	own func(*gatewaysigner.RevokedMark) (uint64, [][]byte, gatewaysigner.RevokedList, error)
	now func() time.Time

	gen  uint64
	keys map[gatewayKeyRef]signedkey.Entry
	// heldRoots is the ids (signing.KeyID) of the roots that signed the
	// keys held: when one leaves the pinned roots, they all go
	// (dropUnpinnedLocked).
	heldRoots map[string]bool
	// cellGen is the generation the cell's last answer verified to, 0 for
	// none; cellAnswered is whether it has answered at all.
	cellGen      uint64
	cellAnswered bool
	triedAt      time.Time
	// inflight is closed when the read in flight ends; nil with none.
	inflight chan struct{}

	// approval is the live approval keys as one key set, built again only
	// when they change: a key added, or one that ended. approvalGen counts
	// those changes, so a record verdict the gate cached under one set is
	// checked again under the next. approvalSeen is the set it was built
	// from, as key ids and public keys.
	approval     signing.KeySet
	approvalSeen string
	approvalGen  uint64

	// revoked is every revoked API token this node has read in a list the
	// gateways' root signed, from a gateway or its own signer, kept until the
	// token's expiry. It is a union and never replaced by a later list: a
	// Secret restored from an older backup, or wiped, names fewer tokens
	// than the gateways served before, and a token revoked once stays
	// refused here.
	//
	// revokedHead is the list's version this node holds every revocation
	// of, sent as cluster.RevokedMarkParam so a gateway sends only what
	// came after; revokedHeld is whether it holds one, which it does
	// after the first list it verified since it started. Before that the
	// record gate cannot tell "nothing revoked" from "not read yet".
	revoked     map[string]int64
	revokedHead gatewaysigner.RevokedMark
	revokedHeld bool

	// signInMark is the approved identity file's version this node uses,
	// asked of the gateways (cluster.SignInVersionParam); nil on a node
	// that takes no approved files. signIn is the last answer, until the
	// approved-file pass takes it.
	signInMark func() uint64
	signIn     *cluster.SignInFile
}

// gatewayKeyRef names a key in the mirror. A sandbox-token key and an
// approval key are numbered apart, so one key id can name one of each.
type gatewayKeyRef struct {
	use signedkey.Use
	kid uint32
}

// gatewayKeyUses are the entries a gateway publishes.
var gatewayKeyUses = []signedkey.Use{signedkey.UseSandboxToken, signedkey.UseApproval}

// maxMirrorRevoked bounds the revoked union: twice what one state holds,
// room for a Secret's list and the one before a wipe or a restore. Only
// a run of wipes or restores within the tokens' lifetimes fills it.
const maxMirrorRevoked = 2 * gatewaysigner.MaxListed

func (m *gatewayKeyMirror) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// rootKeysLocked is the key set of the gateway roots this node pins
// (gateway_roots.go). false with none: the node then takes nothing, and
// counts nothing, since every entry would be refused for want of a root,
// not for a bad signature (SandboxdGatewayRootMissing pages that). It
// never falls back to the data ring, which every worker holds. It drops
// the held keys first when a root that signed them is no longer pinned
// (dropUnpinnedLocked).
func (m *gatewayKeyMirror) rootKeysLocked() (signing.KeySet, bool) {
	var roots []ed25519.PublicKey
	if m.roots != nil {
		roots = m.roots()
	}
	m.dropUnpinnedLocked(roots)
	if len(roots) == 0 {
		return signing.KeySet{}, false
	}
	ks, err := gatewaysigner.RootKeySet(roots...)
	return ks, err == nil
}

// dropUnpinnedLocked drops every held key, and the generation they came
// at, when a root that signed one of them is not among roots, the roots
// this node pins now (#2004 review). A root leaves the list when the
// gateways write theirs back over one someone else added, or over the
// root before a wipe: the keys it signed are not the gateways' now, and
// held at a high generation they would keep out every later one the
// gateways' root signs, until a restart. With them gone the node takes
// the highest generation that checks under the roots it pins, the next
// offer on, even one below what it held. It is the only way back to a
// lower generation, and it needs a root to leave the list: a replay under
// a root still pinned stays refused. The revoked-token union stays: a
// list only adds refusals, and a token revoked once stays refused.
func (m *gatewayKeyMirror) dropUnpinnedLocked(roots []ed25519.PublicKey) {
	if len(m.heldRoots) == 0 {
		return
	}
	pinned := make(map[string]bool, len(roots))
	for _, r := range roots {
		pinned[rootKeyID(r)] = true
	}
	for id := range m.heldRoots {
		if !pinned[id] {
			m.gen, m.keys, m.heldRoots = 0, nil, nil
			gatewayKeysDropped.Add(1)
			return
		}
	}
}

// offerLocked takes the entries of one answer and returns the highest
// generation in it that verified whole. Each entry must verify under the
// roots this node pins; one that does not is refused and counted. A
// root-signed entry of another use (a cloud-identity key, say), or of a
// use this build cannot read (a newer build's), is skipped and not
// counted: the record carries every use, so counting it would page
// SandboxdGatewayKeysRefused on every read of every node in the cell. A
// generation that names one key with two public keys is refused whole. A
// generation below the mirror's is ignored; the same one adds its keys; a
// higher one replaces them.
func (m *gatewayKeyMirror) offerLocked(entries [][]byte) uint64 {
	if len(entries) == 0 {
		return 0
	}
	ks, ok := m.rootKeysLocked()
	if !ok {
		return 0
	}
	byGen := map[uint64]map[gatewayKeyRef]signedkey.Entry{}
	rootsOf := map[uint64]map[string]bool{}
	bad := map[uint64]bool{}
	for _, raw := range entries {
		e, root, err := signedkey.VerifyFor(ks, gatewayKeyUses, raw)
		if errors.Is(err, signedkey.ErrWrongUse) || errors.Is(err, signedkey.ErrMalformed) {
			// VerifyFor checks the signature first and returns its
			// refusals as pkg/signing's errors, so these two are entries
			// a pinned root signed: another use (a cloud-identity key), or
			// a payload this build cannot read. Not a key anyone added.
			continue
		}
		kid, ok := e.GatewayKeyID()
		if err != nil || !ok {
			gatewayKeysRefused.Add("unverified", 1)
			continue
		}
		set := byGen[e.Generation]
		if set == nil {
			set = map[gatewayKeyRef]signedkey.Entry{}
			byGen[e.Generation] = set
			rootsOf[e.Generation] = map[string]bool{}
		}
		rootsOf[e.Generation][root] = true
		ref := gatewayKeyRef{use: e.Use, kid: kid}
		if prev, dup := set[ref]; dup && !samePublic(prev, e) {
			bad[e.Generation] = true
		}
		set[ref] = e
	}
	var top uint64
	for gen := range byGen {
		if bad[gen] {
			gatewayKeysRefused.Add("conflict", 1)
			continue
		}
		// The signer publishes every live key of one state together
		// (gatewaysigner Signer.Entries), and a state always holds a
		// current sandbox-token key. A newer generation with none is not
		// a state's: taking it would replace every token key with none,
		// and every sandbox token would fail.
		if gen > m.gen && !hasSandboxTokenKey(byGen[gen]) {
			continue
		}
		top = max(top, gen)
	}
	switch {
	case top == 0 || top < m.gen:
	case top > m.gen:
		m.gen, m.keys, m.heldRoots = top, byGen[top], rootsOf[top]
	default:
		for ref, e := range byGen[top] {
			if prev, ok := m.keys[ref]; ok && !samePublic(prev, e) {
				gatewayKeysRefused.Add("conflict", 1)
				continue
			}
			m.keys[ref] = e
		}
		// Every root of the generation, also one whose keys were all
		// refused above: one more root to leave the list drops sooner,
		// never later.
		if m.heldRoots == nil {
			m.heldRoots = map[string]bool{}
		}
		maps.Copy(m.heldRoots, rootsOf[top])
	}
	return top
}

func hasSandboxTokenKey(set map[gatewayKeyRef]signedkey.Entry) bool {
	for ref := range set {
		if ref.use == signedkey.UseSandboxToken {
			return true
		}
	}
	return false
}

// samePublic compares two entries' keys. Both uses carry Ed25519 keys
// (signedkey.Entry.Public), so this is the whole comparison.
func samePublic(a, b signedkey.Entry) bool {
	pa, ok1 := a.Public.(ed25519.PublicKey)
	pb, ok2 := b.Public.(ed25519.PublicKey)
	return ok1 && ok2 && pa.Equal(pb) && a.NotAfter.Equal(b.NotAfter)
}

// offerRevokedLocked adds a revoked list the gateways' root signed to the
// union: the full list, or the tokens added since asked, the version this
// node held when it asked. One no pinned root signed, or changes from
// another version than asked, is refused and counted as an unverified
// entry: taking it would move this node past revocations it never got.
// After it the node holds the list's version, and asks for what came
// after. A token past its expiry is left out: no record of it opens
// anything then.
func (m *gatewayKeyMirror) offerRevokedLocked(list map[string]int64, signed []byte, asked *gatewaysigner.RevokedMark) {
	if len(signed) == 0 {
		return
	}
	ks, ok := m.rootKeysLocked()
	if !ok {
		return
	}
	a, err := gatewaysigner.VerifyRevoked(ks, list, signed)
	if err != nil || !a.Full && (asked == nil || a.From != *asked) {
		gatewayKeysRefused.Add("unverified", 1)
		return
	}
	now := m.clock().Unix()
	if m.revoked == nil {
		m.revoked = map[string]int64{}
	}
	for id, exp := range list {
		if exp > now && exp > m.revoked[id] {
			m.revoked[id] = exp
		}
	}
	// The union holds every token up to the version asked (the claim
	// holding it made), and this list every one after it, up to a.To: a
	// full list holds them all. A replayed older list moves the version
	// back, so the next read asks for more.
	m.revokedHead, m.revokedHeld = a.To, true
	if len(m.revoked) <= maxMirrorRevoked {
		return
	}
	for id, exp := range m.revoked {
		if exp <= now {
			delete(m.revoked, id)
		}
	}
	if over := len(m.revoked) - maxMirrorRevoked; over > 0 {
		// Still over after the expired went: drop the ones that end
		// soonest, which keep a token out for the least time, and count
		// them, since a token among them works again here.
		ids := slices.SortedFunc(maps.Keys(m.revoked), func(a, b string) int {
			return cmp.Or(cmp.Compare(m.revoked[a], m.revoked[b]), strings.Compare(a, b))
		})
		for _, id := range ids[:over] {
			delete(m.revoked, id)
		}
		gatewayKeysRefused.Add("revoked_overflow", int64(over))
	}
}

// revokedAfterLocked is the revoked list's version this node holds, nil
// while it holds none.
func (m *gatewayKeyMirror) revokedAfterLocked() *gatewaysigner.RevokedMark {
	if !m.revokedHeld {
		return nil
	}
	head := m.revokedHead
	return &head
}

// revokedParam is after as cluster.RevokedMarkParam carries it: empty
// for none.
func revokedParam(after *gatewaysigner.RevokedMark) string {
	if after == nil {
		return ""
	}
	return after.String()
}

// readLocked reads every source, or waits for the read in flight, with mu
// held on entry and on return; mu is released while the read runs. The
// cell and a gateway are read at once, each bounded by
// gatewayKeysFetchTimeout. A gateway, and this node's own signer, send
// only the revoked tokens added since the version this node holds.
func (m *gatewayKeyMirror) readLocked() {
	if ch := m.inflight; ch != nil {
		m.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(gatewayKeysFetchTimeout + time.Second):
		}
		m.mu.Lock()
		return
	}
	ch := make(chan struct{})
	m.inflight, m.triedAt = ch, m.clock()
	ownFn, cellFn, gatewaysFn, after := m.own, m.cell, m.gateways, m.revokedAfterLocked()
	ask := cluster.GatewayKeysAsk{RevokedMark: revokedParam(after)}
	if mark := m.signInMark; mark != nil {
		ask.SignIn, ask.SignInVersion = true, mark()
	}
	m.mu.Unlock()
	var own [][]byte
	var ownList gatewaysigner.RevokedList
	ownErr := errors.New("no signer")
	if ownFn != nil {
		_, own, ownList, ownErr = ownFn(after)
	}
	var (
		cell           cluster.GatewayKeys
		gw             cluster.GatewayKeysAnswer
		cellErr, gwErr = errors.New("no source"), errors.New("no source")
		wg             sync.WaitGroup
	)
	read := func(f func(context.Context) error) {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), gatewayKeysFetchTimeout)
		defer cancel()
		_ = f(ctx)
	}
	if cellFn != nil {
		wg.Add(1)
		go read(func(ctx context.Context) error { cell, cellErr = cellFn(ctx); return nil })
	}
	if gatewaysFn != nil {
		wg.Add(1)
		go read(func(ctx context.Context) error { gw, gwErr = gatewaysFn(ctx, ask); return nil })
	}
	wg.Wait()
	m.mu.Lock()
	// Every read checks the held keys' roots, even one that brings no
	// entry: a root that left the list takes its keys with it now, not at
	// the next answer.
	m.rootKeysLocked()
	if ownErr == nil {
		m.offerLocked(own)
		m.offerRevokedLocked(ownList.Revoked, ownList.Signed, after)
	}
	if cellErr == nil {
		m.cellAnswered = true
		m.cellGen = m.offerLocked(cell.Entries)
	}
	if gwErr == nil {
		m.offerLocked(gw.Entries)
		m.offerRevokedLocked(gw.Revoked, gw.RevokedSigned, after)
		// Kept for the approved-file pass (approved_identity.go), which
		// checks it outside this lock. A later answer never replaces a
		// higher version the pass has not taken yet.
		if f := gw.SignIn; f != nil && (m.signIn == nil || f.Version >= m.signIn.Version) {
			m.signIn = f
		}
	}
	m.inflight = nil
	close(ch)
}

// setSignInMark makes every gateway read ask for the approved identity
// file above the version mark names (approved_identity.go).
func (m *gatewayKeyMirror) setSignInMark(mark func() uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.signInMark = mark
}

// takeSignIn is the approved-file answer the gateways' feed sent since
// the last take, nil for none.
func (m *gatewayKeyMirror) takeSignIn() *cluster.SignInFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.signIn
	m.signIn = nil
	return f
}

// readIfDueLocked reads every source when no read ran in the last
// gatewayKeysRetryWait, or waits for the one in flight: a key or a list
// asked for again and again costs one read a window.
func (m *gatewayKeyMirror) readIfDueLocked() {
	if m.inflight != nil || m.triedAt.IsZero() || m.clock().Sub(m.triedAt) >= gatewayKeysRetryWait {
		m.readLocked()
	}
}

// refresh reads every source now, or waits for the read in flight.
func (m *gatewayKeyMirror) refresh() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readLocked()
}

// refreshIfDue is readIfDueLocked, for a record that names an approval
// key the mirror does not hold.
func (m *gatewayKeyMirror) refreshIfDue() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readIfDueLocked()
}

// offerOwn takes the signer's own entries and revoked list, with no read.
func (m *gatewayKeyMirror) offerOwn() {
	m.mu.Lock()
	own, after := m.own, m.revokedAfterLocked()
	m.mu.Unlock()
	if own == nil {
		return
	}
	_, entries, l, err := own(after)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.offerLocked(entries)
	m.offerRevokedLocked(l.Revoked, l.Signed, after)
}

// offerCell takes the cell's answer to a publish.
func (m *gatewayKeyMirror) offerCell(entries [][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cellAnswered = true
	m.cellGen = m.offerLocked(entries)
}

// highest is the highest generation verified, and whether there is any
// word on it: the cell answered, or a generation verified.
func (m *gatewayKeyMirror) highest() (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen, m.cellAnswered || m.gen > 0
}

// publishedSet is highest with that generation's sandbox-token keys. A
// signer that finds its Secret rolled back ends each restored key by this
// set, which every worker holds (gatewaysigner boundRestored, #2033).
func (m *gatewayKeyMirror) publishedSet() gatewaysigner.Published {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := gatewaysigner.Published{Generation: m.gen, Known: m.cellAnswered || m.gen > 0}
	for ref, e := range m.keys {
		pub, ok := e.Public.(ed25519.PublicKey)
		if ref.use != signedkey.UseSandboxToken || !ok {
			continue
		}
		if p.TokenKeys == nil {
			p.TokenKeys = map[uint32]gatewaysigner.PublishedKey{}
		}
		p.TokenKeys[ref.kid] = gatewaysigner.PublishedKey{Public: pub, NotAfter: e.NotAfter}
	}
	// The union of the lists a pinned root signed, which a restored
	// Secret's own list may lack (#2033). A copy: the pass reads it with
	// no lock held.
	if len(m.revoked) > 0 {
		p.Revoked = maps.Clone(m.revoked)
	}
	return p
}

// cellBehind reports whether the cell's last answer is below gen, or there
// was none.
func (m *gatewayKeyMirror) cellBehind(gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cellGen < gen
}

// key is a live sandbox-token key's public half. A key id the copy does
// not hold reads every source first, at most once a gatewayKeysRetryWait
// unless a read is in flight.
func (m *gatewayKeyMirror) key(kid uint32) (ed25519.PublicKey, bool) {
	pub, ok, _ := m.lookup(kid)
	return pub, ok
}

// lookup is key, and also whether the copy holds any live sandbox-token
// key once the read is done. Both come from one hold of the lock, so a
// read that lands in between cannot make a token checked under no key
// look like one refused under a key.
func (m *gatewayKeyMirror) lookup(kid uint32) (pub ed25519.PublicKey, ok, held bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref := gatewayKeyRef{use: signedkey.UseSandboxToken, kid: kid}
	e, found := m.keys[ref]
	if !found {
		m.readIfDueLocked()
		e, found = m.keys[ref]
	}
	now := m.clock()
	if found && e.Live(now) {
		if pub, ok = e.Public.(ed25519.PublicKey); ok {
			return pub, true, true
		}
	}
	for r, e := range m.keys {
		if r.use == signedkey.UseSandboxToken && e.Live(now) {
			return nil, false, true
		}
	}
	return nil, false, false
}

// approvalKeys is the live approval keys as one key set, and the
// generation of that set; ok is false while none is live. It reads
// nothing: a record under a key it does not hold asks refreshIfDue.
func (m *gatewayKeyMirror) approvalKeys() (signing.KeySet, uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	var live []signedkey.Entry
	for ref, e := range m.keys {
		if ref.use == signedkey.UseApproval && e.Live(now) {
			live = append(live, e)
		}
	}
	slices.SortFunc(live, func(a, b signedkey.Entry) int { return strings.Compare(a.KeyID, b.KeyID) })
	var seen strings.Builder
	pubs := make([]crypto.PublicKey, 0, len(live))
	for _, e := range live {
		pub, _ := e.Public.(ed25519.PublicKey)
		fmt.Fprintf(&seen, "%s:%x;", e.KeyID, []byte(pub))
		pubs = append(pubs, e.Public)
	}
	if s := seen.String(); s != m.approvalSeen {
		m.approval = signing.KeySet{}
		if len(pubs) > 0 {
			// Every entry verified under a root, and its key was checked
			// when it was encoded, so this does not fail.
			m.approval, _ = signing.NewKeySet(pubs...)
		}
		m.approvalSeen = s
		m.approvalGen++
	}
	return m.approval, m.approvalGen, len(pubs) > 0
}

// isRevoked reports whether a list the gateways' root signed names id, and its
// token has not expired; and whether the node has taken such a list since
// it started (a gateway signs an empty list too). Before it has, the
// record gate refuses what it would take (no_revoked_list), since
// "nothing revoked" and "not read yet" look the same.
func (m *gatewayKeyMirror) isRevoked(id string) (revoked, listRead bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.revoked[id]
	return ok && exp > m.clock().Unix(), m.revokedHeld
}

// noteRecordGate sets aerolvm_token_record_gate from what the mirror holds
// now: the live approval keys, and whether a revoked list was read. A root
// change drops the keys (dropUnpinnedLocked), and the gauge with them,
// until the new root's first read; the revoked union stays, and so does
// its 1.
func (m *gatewayKeyMirror) noteRecordGate() {
	m.mu.Lock()
	now := m.clock()
	var keys int64
	for ref, e := range m.keys {
		if ref.use == signedkey.UseApproval && e.Live(now) {
			keys++
		}
	}
	held := m.revokedHeld
	m.mu.Unlock()
	listRead := new(expvar.Int)
	if held {
		listRead.Set(1)
	}
	approval := new(expvar.Int)
	approval.Set(keys)
	tokenRecordGate.Set("approval_keys", approval)
	tokenRecordGate.Set("revoked_list", listRead)
}

// gatewayRecordKeys is a remote data node's identity.RecordKeys: approval
// keys and revoked lists from the mirror, cell ids from this node's own CA
// pin (cluster ClusterTLS.CellIDs), never from the cell.
type gatewayRecordKeys struct {
	m     *gatewayKeyMirror
	cells func() []string
}

func (k gatewayRecordKeys) ApprovalKeys() (signing.KeySet, uint64, bool) { return k.m.approvalKeys() }
func (k gatewayRecordKeys) RefreshApprovalKeys()                         { k.m.refreshIfDue() }
func (k gatewayRecordKeys) Revoked(id string) (bool, bool)               { return k.m.isRevoked(id) }
func (k gatewayRecordKeys) Cells() []string {
	if k.cells == nil {
		return nil
	}
	return k.cells()
}

// cellIDsCluster is a cluster that knows its own cell ids (cluster.Agent).
type cellIDsCluster interface{ CellIDs() []string }

// tokenRecordKeys is the token mirror's record check on a remote data
// node, nil on every other node: with it off, the mirror takes the
// records it is served, as before.
func (s *Service) tokenRecordKeys() identity.RecordKeys {
	if !s.remoteDataNode() {
		return nil
	}
	k := gatewayRecordKeys{m: s.gatewayMirror()}
	if c, ok := s.Cluster().(cellIDsCluster); ok {
		k.cells = c.CellIDs
	}
	return k
}

package service

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Sandbox tokens in a remote cell (plans/managed-sandbox-plane.md Phase 4b,
// D7, O1). The customer's gateways hold the keys that sign them
// (internal/gatewaysigner), and every data node checks a token only with
// keys the data ring vouches for:
//
//	signer gateway   reads its Secret every pass (Signer.Sync), signs for
//	                 a sandbox's owner (the sign route), and publishes its
//	                 signed entries to the cell whenever the cell's copy
//	                 is behind its Secret
//	every gateway    keeps a mirror of the entries: the highest generation
//	and worker       it has verified, from the cell, from a gateway, or
//	                 from its own signer. It checks every sandbox token with
//	                 those keys and no others (the hard cut)
//	remote server    refuses the sign route
//
// The hard cut. A remote data node takes no token signed with a data-ring
// key or a server key, whatever the server signing record says: the cell's
// servers are Aerol's, and a data-ring key is one every worker holds. So a
// key the cell adds is refused by every worker (it carries no data-ring
// signature), and so is a server's token. Remote cells are new, so no
// older tokens need to keep working.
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
	// entries a node did not take. "unverified" is an entry the data ring
	// did not sign, such as a key the cell added; "conflict" is two keys
	// under one key id in one generation. A ring-signed entry of another
	// use is skipped, never counted here (offerLocked).
	gatewayKeysRefused = expvar.NewMap("aerolvm_gateway_keys_refused_total")
)

// gatewayKeysCluster is a remote data node's cluster (cluster.Agent).
type gatewayKeysCluster interface {
	FetchGatewayKeys(context.Context) (cluster.GatewayKeys, error)
	FetchGatewayKeysFromGateways(context.Context) (cluster.GatewayKeys, error)
	PublishGatewayKeys(context.Context, cluster.GatewayKeys) (cluster.GatewayKeys, error)
	SignSandboxTokenAtGateway(context.Context, cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error)
}

// gatewaySigningState is a remote data node's side of it.
type gatewaySigningState struct {
	mu     sync.Mutex
	signer *gatewaysigner.Signer
	mirror *gatewayKeyMirror
	// phase and publishLogged throttle the log lines of the pass.
	phase         gatewaysigner.Phase
	resetAt       time.Time
	publishErr    string
	publishLogged time.Time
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
	st := &s.gatewaySigning
	st.mu.Lock()
	defer st.mu.Unlock()
	st.signer = g
	if m := st.mirror; m != nil {
		m.mu.Lock()
		m.own = nil
		if g != nil {
			m.own = g.Entries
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
		m := &gatewayKeyMirror{ring: s.dataRing, now: s.serverSigning.now}
		if c, ok := s.Cluster().(gatewayKeysCluster); ok {
			m.cell, m.gateways = c.FetchGatewayKeys, c.FetchGatewayKeysFromGateways
		}
		if g := st.signer; g != nil {
			m.own = g.Entries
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
// route a worker reads during a link cut. ok is false on any other node.
func (s *Service) GatewayKeysFromSigner() (cluster.GatewayKeys, bool, error) {
	g := s.gatewaySigner()
	if g == nil || !s.remoteDataNode() {
		return cluster.GatewayKeys{}, false, nil
	}
	gen, entries, err := g.Entries()
	if err != nil {
		return cluster.GatewayKeys{}, true, fmt.Errorf("%w: %v", ErrGatewaySigningOff, err)
	}
	return cluster.GatewayKeys{Generation: gen, Entries: entries}, true, nil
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
// verified entries, and nothing else.
type gatewayTokenKeys struct{ m *gatewayKeyMirror }

func (k gatewayTokenKeys) SandboxTokenVerifyKey(kid uint32) (ed25519.PublicKey, bool) {
	if kid&signedkey.GatewayKeyIDBit == 0 || kid&secrets.ServerKeyIDBit != 0 {
		return nil, false
	}
	return k.m.key(kid)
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
	if errors.Is(err, sandboxtoken.ErrInvalidSignature) {
		// A state with no previous key (the first, or one written over a
		// wiped Secret) signs with its new key at once (SignLead): read the
		// entries now rather than wait for the next read.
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
// and every gatewayKeysRefreshEvery elsewhere.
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
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// gatewaySigningPass is one pass. Every node reads the entries. A signer
// gateway then syncs with its Secret above the highest generation it
// verified, and publishes when the cell's copy is behind its Secret: also
// after the cell's copy went back (a restore of an older snapshot), so
// the cell catches up without a rotation.
func (s *Service) gatewaySigningPass(ctx context.Context) {
	m := s.gatewayMirror()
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
	published, known := m.highest()
	st, _ := g.Sync(ctx, published, known)
	s.noteGatewaySigner(st)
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
	gs := &s.gatewaySigning
	gs.mu.Lock()
	changed := gs.phase != st.Phase
	gs.phase = st.Phase
	reset := st.Reset != "" && st.ResetAt.After(gs.resetAt)
	if reset {
		gs.resetAt = st.ResetAt
	}
	gs.mu.Unlock()
	if reset {
		gatewaySignerResets.Add(string(st.Reset), 1)
		if s.logger != nil {
			s.logger.Warn("gateway signer: the signer Secret was "+string(st.Reset)+"; a new state was written above the generation the cell published, and tokens signed with the lost keys no longer work",
				"generation", st.Generation)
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
// restart brings the newest generation.
type gatewayKeyMirror struct {
	mu       sync.Mutex
	ring     func() *secrets.Cipher
	cell     func(context.Context) (cluster.GatewayKeys, error)
	gateways func(context.Context) (cluster.GatewayKeys, error)
	own      func() (uint64, [][]byte, error)
	now      func() time.Time

	gen  uint64
	keys map[uint32]signedkey.Entry
	// cellGen is the generation the cell's last answer verified to, 0 for
	// none; cellAnswered is whether it has answered at all.
	cellGen      uint64
	cellAnswered bool
	triedAt      time.Time
	// inflight is closed when the read in flight ends; nil with none.
	inflight chan struct{}
}

func (m *gatewayKeyMirror) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// offerLocked takes the entries of one answer and returns the highest
// generation in it that verified whole. Each entry must verify under the
// data ring's keys; one that does not is refused and counted. A
// ring-signed entry of another use (a cloud-identity key, say), or of a
// use this build cannot read (a newer build's), is skipped and not
// counted: the record carries every use, so counting it would page
// SandboxdGatewayKeysRefused on every read of every node in the cell. A
// generation that names one key id with two keys is refused whole. A
// generation below the mirror's is ignored; the same one adds its keys; a
// higher one replaces them.
func (m *gatewayKeyMirror) offerLocked(entries [][]byte) uint64 {
	if len(entries) == 0 || m.ring == nil {
		return 0
	}
	ring := m.ring()
	if ring == nil {
		return 0
	}
	ks, err := signing.NewKeySet(ring.RingVerifyKeys()...)
	if err != nil {
		return 0
	}
	byGen := map[uint64]map[uint32]signedkey.Entry{}
	bad := map[uint64]bool{}
	for _, raw := range entries {
		e, _, err := signedkey.Verify(ks, signedkey.UseSandboxToken, raw)
		if errors.Is(err, signedkey.ErrWrongUse) || errors.Is(err, signedkey.ErrMalformed) {
			// Verify checks the signature first and returns its refusals
			// as pkg/signing's errors, so these two are entries the data
			// ring signed: another use, or a payload this build cannot
			// read. Not a key anyone added.
			continue
		}
		kid, ok := e.TokenKeyID()
		if err != nil || !ok {
			gatewayKeysRefused.Add("unverified", 1)
			continue
		}
		set := byGen[e.Generation]
		if set == nil {
			set = map[uint32]signedkey.Entry{}
			byGen[e.Generation] = set
		}
		if prev, dup := set[kid]; dup && !samePublic(prev, e) {
			bad[e.Generation] = true
		}
		set[kid] = e
	}
	var top uint64
	for gen := range byGen {
		if bad[gen] {
			gatewayKeysRefused.Add("conflict", 1)
			continue
		}
		top = max(top, gen)
	}
	switch {
	case top == 0 || top < m.gen:
	case top > m.gen:
		m.gen, m.keys = top, byGen[top]
	default:
		for kid, e := range byGen[top] {
			if prev, ok := m.keys[kid]; ok && !samePublic(prev, e) {
				gatewayKeysRefused.Add("conflict", 1)
				continue
			}
			m.keys[kid] = e
		}
	}
	return top
}

func samePublic(a, b signedkey.Entry) bool {
	pa, ok1 := a.Public.(ed25519.PublicKey)
	pb, ok2 := b.Public.(ed25519.PublicKey)
	return ok1 && ok2 && pa.Equal(pb) && a.NotAfter.Equal(b.NotAfter)
}

// readLocked reads every source, or waits for the read in flight, with mu
// held on entry and on return; mu is released while the read runs. The
// cell and a gateway are read at once, each bounded by
// gatewayKeysFetchTimeout.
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
	ownFn, cellFn, gatewaysFn := m.own, m.cell, m.gateways
	m.mu.Unlock()
	var own [][]byte
	if ownFn != nil {
		if _, entries, err := ownFn(); err == nil {
			own = entries
		}
	}
	type answer struct {
		rec cluster.GatewayKeys
		err error
	}
	fetch := func(f func(context.Context) (cluster.GatewayKeys, error), out *answer, wg *sync.WaitGroup) {
		defer wg.Done()
		if f == nil {
			out.err = errors.New("no source")
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), gatewayKeysFetchTimeout)
		defer cancel()
		out.rec, out.err = f(ctx)
	}
	var cell, gw answer
	var wg sync.WaitGroup
	wg.Add(2)
	go fetch(cellFn, &cell, &wg)
	go fetch(gatewaysFn, &gw, &wg)
	wg.Wait()
	m.mu.Lock()
	m.offerLocked(own)
	if cell.err == nil {
		m.cellAnswered = true
		m.cellGen = m.offerLocked(cell.rec.Entries)
	}
	if gw.err == nil {
		m.offerLocked(gw.rec.Entries)
	}
	m.inflight = nil
	close(ch)
}

// refresh reads every source now, or waits for the read in flight.
func (m *gatewayKeyMirror) refresh() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readLocked()
}

// offerOwn takes the signer's own entries, with no read.
func (m *gatewayKeyMirror) offerOwn() {
	m.mu.Lock()
	own := m.own
	m.mu.Unlock()
	if own == nil {
		return
	}
	_, entries, err := own()
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.offerLocked(entries)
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

// cellBehind reports whether the cell's last answer is below gen, or there
// was none.
func (m *gatewayKeyMirror) cellBehind(gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cellGen < gen
}

// key is a live gateway key's public half. A key id the copy does not
// hold reads every source first, at most once a gatewayKeysRetryWait
// unless a read is in flight.
func (m *gatewayKeyMirror) key(kid uint32) (ed25519.PublicKey, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.keys[kid]
	if !ok && (m.inflight != nil || m.triedAt.IsZero() || m.clock().Sub(m.triedAt) >= gatewayKeysRetryWait) {
		m.readLocked()
		e, ok = m.keys[kid]
	}
	if !ok || !e.Live(m.clock()) {
		return nil, false
	}
	pub, ok := e.Public.(ed25519.PublicKey)
	return pub, ok
}

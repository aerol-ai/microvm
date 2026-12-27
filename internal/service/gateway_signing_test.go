package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// signerSecret is the kube-apiserver for the one signer Secret: GET, and a
// PUT that checks the resourceVersion.
type signerSecret struct {
	mu      sync.Mutex
	data    map[string]any
	version int
	down    bool
	// putDown fails writes only: a read still answers.
	putDown bool
	// putLost takes a write, then answers 503: an answer lost on the way
	// back, the write landed.
	putLost bool
}

func (f *signerSecret) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj := func() map[string]any {
		o := map[string]any{"metadata": map[string]any{"name": "c-gateway-signer", "namespace": "aerolvm", "resourceVersion": strconv.Itoa(f.version)}}
		if f.data != nil {
			o["data"] = f.data
		}
		return o
	}
	switch {
	case f.down, f.putDown && r.Method != http.MethodGet:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(obj())
	case r.Method == http.MethodPut:
		var in map[string]any
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		if md, _ := in["metadata"].(map[string]any); md["resourceVersion"] != strconv.Itoa(f.version) {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		f.version++
		f.data, _ = in["data"].(map[string]any)
		if f.putLost {
			http.Error(w, "answer lost", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(obj())
	}
}

func (f *signerSecret) set(fn func(*signerSecret)) { f.mu.Lock(); defer f.mu.Unlock(); fn(f) }

// cellState is a remote cell as the tests see it: the cell's copy of the
// entries, the leader's placements, and the gateways a worker can reach.
type cellState struct {
	mu         sync.Mutex
	record     cluster.GatewayKeys
	placements map[string]cluster.Placement
	gateways   []*Service
	linkDown   bool
	// publishErr fails a publish while reads work: a leader that refuses.
	publishErr error
	// racer, when set, is another gateway's publish that lands just before
	// the next one: that one is then refused as stale.
	racer     *cluster.GatewayKeys
	publishes int
	cellReads int
	// gatewayReads is each gateway read's revoked_mark, and
	// gatewayRevoked the number of revoked tokens its answer sent.
	gatewayReads   []string
	gatewayRevoked []int
	// signIn is the cell's current approved identity file, nil for none
	// (approved_identity_test.go); signInAsks is each gateway read's
	// signin_version, and signInReads the cell reads of the file.
	signIn      *cluster.SignInFile
	signInAsks  []uint64
	signInReads int
	// The cell's side of the approvals (identity_approval_test.go): its
	// proposals, an error for every approval write (the cell does not
	// answer), the writes it took, and the apply's clock (zero: now).
	proposals        []cluster.SignInProposal
	signInPublishErr error
	signInWrites     []cluster.SignInApproveWrite
	signInStamp      time.Time
	// tamper, when set, changes the claims a worker sent before a gateway
	// signs them: a gateway that answers with a good token for other
	// claims.
	tamper func(*sandboxtoken.Claims)
}

func (st *cellState) setRecord(k cluster.GatewayKeys) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.record = k
}
func (st *cellState) setLinkDown(v bool) { st.mu.Lock(); defer st.mu.Unlock(); st.linkDown = v }
func (st *cellState) setPublishErr(err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.publishErr = err
}
func (st *cellState) setGateways(gs ...*Service) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.gateways = gs
}
func (st *cellState) reads() int { st.mu.Lock(); defer st.mu.Unlock(); return st.cellReads }
func (st *cellState) published() cluster.GatewayKeys {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.record
}

var errLinkDown = errors.New("the link is down")

// cellView is one node's cluster in that cell (cluster.Agent's calls).
type cellView struct {
	*cluster.Noop
	st *cellState
}

// The server signing feed: in a remote cell the record is on (it still
// gates identity) and old tokens have ended, so the legacy rule alone would
// refuse every token but a server's. The servers sign none here.
func (c *cellView) FetchSigningKeys(context.Context) (cluster.SigningKeys, error) {
	return cluster.SigningKeys{SinceUnixNano: 1, OldTokensEndUnixNano: 1}, nil
}

func (c *cellView) SignSandboxToken(context.Context, cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error) {
	return cluster.SandboxTokenSignResponse{}, errors.New("a remote cell's server signs no sandbox token")
}

func (c *cellView) SignIdentityToken(context.Context, cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	return cluster.IdentityTokenSignResponse{}, errors.New("not in this test")
}

func (c *cellView) FetchGatewayKeys(context.Context) (cluster.GatewayKeys, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	c.st.cellReads++
	if c.st.linkDown {
		return cluster.GatewayKeys{}, errLinkDown
	}
	return c.st.record, nil
}

func (c *cellView) FetchGatewayKeysFromGateways(_ context.Context, ask cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error) {
	revokedAfter := ask.RevokedMark
	c.st.mu.Lock()
	gs := c.st.gateways
	c.st.gatewayReads = append(c.st.gatewayReads, revokedAfter)
	if ask.SignIn {
		c.st.signInAsks = append(c.st.signInAsks, ask.SignInVersion)
	}
	c.st.mu.Unlock()
	var after *gatewaysigner.RevokedMark
	if revokedAfter != "" {
		m, err := gatewaysigner.ParseRevokedMark(revokedAfter)
		if err != nil {
			return cluster.GatewayKeysAnswer{}, err
		}
		after = &m
	}
	var signInAbove *uint64
	if ask.SignIn {
		v := ask.SignInVersion
		signInAbove = &v
	}
	for _, g := range gs {
		if rec, signer, err := g.GatewayKeysFromSigner(after, signInAbove); signer && err == nil {
			c.st.mu.Lock()
			c.st.gatewayRevoked = append(c.st.gatewayRevoked, len(rec.Revoked))
			c.st.mu.Unlock()
			return rec, nil
		}
	}
	return cluster.GatewayKeysAnswer{}, cluster.ErrNoGateway
}

func (c *cellView) FetchSignInCurrent(context.Context) (*cluster.SignInFile, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	c.st.signInReads++
	if c.st.linkDown {
		return nil, errLinkDown
	}
	if c.st.signIn == nil {
		return nil, nil
	}
	f := *c.st.signIn
	return &f, nil
}

func (c *cellView) PublishGatewayKeys(_ context.Context, k cluster.GatewayKeys) (cluster.GatewayKeys, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	switch {
	case c.st.linkDown:
		return cluster.GatewayKeys{}, errLinkDown
	case c.st.publishErr != nil:
		return cluster.GatewayKeys{}, c.st.publishErr
	case c.st.racer != nil:
		c.st.record, c.st.racer = *c.st.racer, nil
		return cluster.GatewayKeys{}, cluster.ErrGatewayKeysStale
	case k.Generation < c.st.record.Generation:
		return cluster.GatewayKeys{}, cluster.ErrGatewayKeysStale
	}
	c.st.record = k
	c.st.publishes++
	return k, nil
}

func (c *cellView) SignSandboxTokenAtGateway(ctx context.Context, req cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error) {
	c.st.mu.Lock()
	gs, tamper := c.st.gateways, c.st.tamper
	c.st.mu.Unlock()
	raw := req.Claims
	if tamper != nil {
		var claims sandboxtoken.Claims
		if err := json.Unmarshal(raw, &claims); err != nil {
			return cluster.SandboxTokenSignResponse{}, err
		}
		tamper(&claims)
		var err error
		if raw, err = json.Marshal(claims); err != nil {
			return cluster.SandboxTokenSignResponse{}, err
		}
	}
	err := error(cluster.ErrNoGateway)
	for _, g := range gs {
		var resp cluster.SandboxTokenSignResponse
		if resp, err = g.SignSandboxTokenAtGatewayFor(ctx, c.SelfNodeID(), cluster.JoinRoleWorker, raw); err == nil {
			return resp, nil
		}
	}
	return cluster.SandboxTokenSignResponse{}, err
}

func (c *cellView) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.st.linkDown {
		return nil, errLinkDown
	}
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if p, ok := c.st.placements[id]; ok {
			out[id] = p
		}
	}
	return out, nil
}

// remoteCell is a cell with one orchestrator-less data plane: gateways
// that sign, on one signer Secret, and a worker that owns sb-1.
type remoteCell struct {
	t      *testing.T
	st     *cellState
	secret *signerSecret
	ring   *secrets.Cipher
	worker *Service
	wstore *store.Store
	// kube reaches the Secret, as every gateway of the cell does.
	kube *kubeapi.KubeClient
	// roots and workerRoots are the root ConfigMaps every signer gateway
	// publishes to (#2004): roots in the gateways' namespace, which the
	// gateways mount, and workerRoots in the workers', which the workers
	// mount. rootKube reaches both.
	roots       *rootConfigMap
	workerRoots *rootConfigMap
	rootKube    *kubeapi.KubeClient
}

func newRemoteCell(t *testing.T) *remoteCell {
	t.Helper()
	worker, wst, _ := testTokenService(t, time.Hour)
	worker.cfg = dataRingCfg()
	worker.cfg.SandboxTokenMaxTTL = time.Hour
	st := &cellState{placements: map[string]cluster.Placement{
		"sb-1": {SandboxID: "sb-1", OwnerNodeID: "wkr-1", OwnerRef: "team:payments"},
	}}
	worker.AttachCluster(&cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: st})
	seedTokenSandbox(t, wst, "sb-1", "team:payments", models.SandboxStatusStarted)
	secret := &signerSecret{}
	srv := httptest.NewServer(secret)
	t.Cleanup(srv.Close)
	roots, workerRoots := newRootConfigMap(t, "aerolvm"), newRootConfigMap(t, "aerolvm-workers")
	rootSrv := httptest.NewServer(rootConfigMaps{roots, workerRoots})
	t.Cleanup(rootSrv.Close)
	worker.cfg.GatewayRootFile = workerRoots.mount
	return &remoteCell{t: t, st: st, secret: secret, ring: worker.cipher, worker: worker, wstore: wst,
		kube: &kubeapi.KubeClient{Host: srv.URL, Client: srv.Client()}, roots: roots, workerRoots: workerRoots,
		rootKube: &kubeapi.KubeClient{Host: rootSrv.URL, Client: rootSrv.Client()}}
}

// gateway starts a signer gateway on the cell's Secret, and lists it as
// one a worker reaches.
func (rc *remoteCell) gateway(id string) *Service {
	rc.t.Helper()
	g, _, _ := testTokenService(rc.t, time.Hour)
	g.cipher = rc.ring
	g.cfg = config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, SandboxTokenMaxTTL: time.Hour,
		GatewayRootFile: rc.roots.mount}
	g.AttachCluster(&cellView{Noop: cluster.NewNoop(id, "http://"+id, ""), st: rc.st})
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		rc.t.Fatal(err)
	}
	signer, err := gatewaysigner.NewSigner(store, time.Hour)
	if err != nil {
		rc.t.Fatal(err)
	}
	g.SetGatewaySigner(signer)
	if err := g.UseGatewayRootMap(rc.rootKube, "c-gateway-root", "aerolvm", "aerolvm-workers"); err != nil {
		rc.t.Fatal(err)
	}
	return g
}

// cellRoot is the root the cell's Secret holds, read as a gateway reads
// it: what every entry of the cell is signed with.
func (rc *remoteCell) cellRoot() ed25519.PrivateKey {
	rc.t.Helper()
	st, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		rc.t.Fatal(err)
	}
	l, err := st.Load(context.Background())
	if err != nil || l.State.Root == nil {
		rc.t.Fatalf("the Secret holds no root: %v", err)
	}
	return ed25519.NewKeyFromSeed(l.State.Root.Seed)
}

// secretKey is the token key id from the Secret, read as a gateway reads
// it: to sign a token with a key before the gateway does.
func (rc *remoteCell) secretKey(id uint32) otherKey {
	rc.t.Helper()
	for _, k := range rc.secretState().TokenKeys {
		if k.ID == id {
			return otherKey{kid: id, priv: ed25519.NewKeyFromSeed(k.Seed)}
		}
	}
	rc.t.Fatalf("the Secret holds no key %d", id)
	return otherKey{}
}

// issue has the worker issue a token for sb-1.
func (rc *remoteCell) issue() (models.SandboxToken, error) {
	return rc.worker.IssueSandboxToken(teamCtx("payments"), "sb-1", models.CreateSandboxTokenRequest{ExpiresIn: "30m"})
}

func (rc *remoteCell) mustIssue() models.SandboxToken {
	rc.t.Helper()
	tok, err := rc.issue()
	if err != nil {
		rc.t.Fatalf("issue: %v", err)
	}
	return tok
}

// claims are a token's claims for sb-1, as its owner makes them.
func tokenClaims() sandboxtoken.Claims {
	id, _ := sandboxtoken.NewTokenID()
	now := sandboxTokenNow()
	return sandboxtoken.Claims{TokenID: id, SandboxID: "sb-1", Owner: "team:payments", IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
}

// otherKey signs tokens with a gateway-range kid of its own: a key the
// cell might add.
type otherKey struct {
	kid  uint32
	priv ed25519.PrivateKey
}

func (k otherKey) SandboxTokenSigner() (uint32, ed25519.PrivateKey, error) { return k.kid, k.priv, nil }

func newOtherKey(kid uint32) otherKey {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return otherKey{kid: kid, priv: priv}
}

// entryFor is kid's entry at gen, signed by root.
func entryFor(t *testing.T, root ed25519.PrivateKey, k otherKey, gen uint64) []byte {
	t.Helper()
	raw, err := signedkey.Sign(root, signedkey.Entry{Use: signedkey.UseSandboxToken, KeyID: strconv.FormatUint(uint64(k.kid), 10), Generation: gen, Public: k.priv.Public()})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// entryUses is the use of each entry of rec, in order, checked under root.
func entryUses(t *testing.T, root crypto.PublicKey, rec cluster.GatewayKeys) []signedkey.Use {
	t.Helper()
	keys, err := signing.NewKeySet(root)
	if err != nil {
		t.Fatal(err)
	}
	uses := make([]signedkey.Use, 0, len(rec.Entries))
	for _, raw := range rec.Entries {
		e, _, err := signedkey.VerifyFor(keys, []signedkey.Use{signedkey.UseSandboxToken, signedkey.UseApproval}, raw)
		if err != nil {
			t.Fatal(err)
		}
		uses = append(uses, e.Use)
	}
	return uses
}

func refusedCount(reason string) int64 { return mapCount(gatewayKeysRefused, reason) }

// mapCount is the value under key in an expvar map of counters, 0 when
// the key is not there yet.
func mapCount(m interface{ Get(string) expvar.Var }, key string) int64 {
	if v, ok := m.Get(key).(interface{ Value() int64 }); ok {
		return v.Value()
	}
	return 0
}

// A remote cell end to end: the gateway writes its Secret, publishes, and
// signs for the worker; the worker and the gateway check the token; the
// orchestrator's server neither signs nor checks it.
func TestRemoteCellTokens(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	if rec := rc.st.published(); rec.Generation != 1 || !slices.Equal(entryUses(t, rc.cellRoot().Public(), rec), []signedkey.Use{signedkey.UseSandboxToken, signedkey.UseApproval}) {
		t.Fatalf("published %v at %d", entryUses(t, rc.cellRoot().Public(), rec), rec.Generation)
	}
	if gw.GatewaySignerPhase() != string(gatewaysigner.PhaseReady) || rc.worker.GatewaySignerPhase() != "" {
		t.Fatalf("phases %q %q", gw.GatewaySignerPhase(), rc.worker.GatewaySignerPhase())
	}
	tok := rc.mustIssue()
	for name, svc := range map[string]*Service{"worker": rc.worker, "gateway": gw} {
		c, err := svc.VerifySandboxToken(tok.Token)
		if err != nil || c.KeyID != signedkey.GatewayKeyIDBit|1 || c.TokenID != tok.TokenID {
			t.Fatalf("%s: %+v, %v", name, c, err)
		}
	}

	// The orchestrator: it refuses to sign, and holds no key to check with.
	server, _, _ := testTokenService(t, time.Hour)
	server.useConfig(controlRingCfg())
	if _, err := server.SignSandboxTokenFor(ctx, "wkr-1", false, []byte(`{}`)); !errors.Is(err, ErrSignedAtGateways) {
		t.Fatalf("a remote cell's server signed: %v", err)
	}
	if _, err := server.VerifySandboxToken(tok.Token); err == nil {
		t.Fatal("the orchestrator checked a gateway's token")
	}
}

// The hard cut: a remote worker takes no token signed with the data ring
// (which every worker holds) or with a server key, whatever the server
// record says; and it never signs one itself.
func TestRemoteCellHardCut(t *testing.T) {
	rc := newRemoteCell(t)
	ringToken, _, err := sandboxtoken.Sign(rc.ring, tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	server := newOtherKey(secrets.ServerKeyIDBit | 4)
	serverToken, _, err := sandboxtoken.Sign(server, tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	reads := rc.st.reads()
	for name, raw := range map[string]string{"data ring": ringToken, "server key": serverToken} {
		if _, err := rc.worker.VerifySandboxToken(raw); !errors.Is(err, sandboxtoken.ErrInvalidSignature) {
			t.Fatalf("a %s token: %v", name, err)
		}
	}
	if k, ok := (gatewayTokenKeys{m: rc.worker.gatewayMirror()}).SandboxTokenVerifyKey(secrets.ServerKeyIDBit | signedkey.GatewayKeyIDBit | 1); ok || k != nil {
		t.Fatal("a kid with both bits")
	}
	// Each is refused by its kid, before the mirror is asked: no entry can
	// hold such a kid, so a lookup would only read the cell for nothing.
	if got := rc.st.reads(); got != reads {
		t.Fatalf("a kid outside the gateways' range read the cell (%d reads)", got-reads)
	}
	// With no gateway, the worker signs nothing, not even with its ring.
	if _, err := rc.issue(); !errors.Is(err, ErrSandboxTokensUnavailable) || !errors.Is(err, cluster.ErrNoGateway) {
		t.Fatalf("issue with no gateway: %v", err)
	}
}

// Condition 1 (and the plan's test list): a key the cell adds is refused
// by every worker, and a token signed with it cannot be used.
func TestCellAddedKeyRefused(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	good := rc.mustIssue()

	added := newOtherKey(signedkey.GatewayKeyIDBit | 9)
	cellRoot, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: bytes.Repeat([]byte{9}, 32), Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	rec := rc.st.published()
	// The cell adds its key: signed by a root of its own, and as bare
	// bytes. Its generation is above the gateways', so it would win if
	// anything took it.
	rc.st.setRecord(cluster.GatewayKeys{Generation: 2, Entries: append(rec.Entries, entryFor(t, testRoot(cellRoot), added, 2), []byte("not an entry"))})
	before := refusedCount("unverified")
	addedToken, _, err := sandboxtoken.Sign(added, tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range []*Service{rc.worker, gw} {
		svc.gatewayMirror().refresh()
		if _, err := svc.VerifySandboxToken(addedToken); !errors.Is(err, sandboxtoken.ErrInvalidSignature) {
			t.Fatalf("a token signed with the cell's key: %v", err)
		}
		if _, err := svc.VerifySandboxToken(good.Token); err != nil {
			t.Fatalf("the gateway's token after the cell's add: %v", err)
		}
	}
	if refusedCount("unverified") < before+2 {
		t.Fatalf("refused %d, want at least %d", refusedCount("unverified"), before+2)
	}
	if gen, _ := rc.worker.gatewayMirror().highest(); gen != 1 {
		t.Fatalf("the worker moved to generation %d", gen)
	}
}

// The mirror keeps the highest generation it verified and never goes
// back; the same generation adds keys; a generation that names one key id
// with two keys is refused whole; a key past its end checks nothing.
func TestGatewayMirrorGenerations(t *testing.T) {
	ring := newTestCipher(t)
	now := time.Unix(1_900_000_000, 0)
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }, triedAt: now}
	a, b, c := newOtherKey(signedkey.GatewayKeyIDBit|1), newOtherKey(signedkey.GatewayKeyIDBit|2), newOtherKey(signedkey.GatewayKeyIDBit|3)
	offer := func(entries ...[]byte) uint64 { m.mu.Lock(); defer m.mu.Unlock(); return m.offerLocked(entries) }
	has := func(k otherKey) bool { _, ok := m.key(k.kid); return ok }

	if got := offer(entryFor(t, testRoot(ring), a, 2)); got != 2 || !has(a) {
		t.Fatalf("first offer: %d", got)
	}
	if got := offer(entryFor(t, testRoot(ring), b, 1)); got != 1 || has(b) || !has(a) {
		t.Fatal("an older generation was taken")
	}
	if offer(entryFor(t, testRoot(ring), b, 2)); !has(a) || !has(b) {
		t.Fatal("the same generation did not add its key")
	}
	before := refusedCount("conflict")
	other := newOtherKey(b.kid)
	if offer(entryFor(t, testRoot(ring), other, 2)); !has(b) {
		t.Fatal("a conflicting key replaced one")
	}
	if pub, _ := m.key(b.kid); !pub.Equal(b.priv.Public()) {
		t.Fatal("the key changed")
	}
	if got := offer(entryFor(t, testRoot(ring), c, 3), entryFor(t, testRoot(ring), newOtherKey(c.kid), 3)); got != 0 || has(c) {
		t.Fatal("a generation with two keys under one id was taken")
	}
	if refusedCount("conflict") < before+2 {
		t.Fatal("the conflicts were not counted")
	}
	if offer(entryFor(t, testRoot(ring), c, 3)); !has(c) || has(a) || has(b) {
		t.Fatal("a newer generation did not replace the keys")
	}
	// A retiring key ends.
	root := testRoot(ring)
	ending, _ := signedkey.Sign(root, signedkey.Entry{Use: signedkey.UseSandboxToken, KeyID: strconv.FormatUint(uint64(a.kid), 10), Generation: 3, NotAfter: now.Add(time.Minute), Public: a.priv.Public()})
	if offer(ending); !has(a) {
		t.Fatal("a retiring key before its end")
	}
	now = now.Add(time.Minute)
	if has(a) {
		t.Fatal("a key past its end")
	}
	// An identity entry is not a token key.
	if got := offer(nil); got != 0 {
		t.Fatal("nothing offered")
	}
	m.roots = func() []ed25519.PublicKey { return nil }
	if got := offer(entryFor(t, testRoot(ring), newOtherKey(signedkey.GatewayKeyIDBit|8), 9)); got != 0 {
		t.Fatal("an offer with no root")
	}
}

// The cell's record carries the entries of every use in one generation. A
// ring-signed entry of another use (cloud identity), or of a use this
// build cannot read, is skipped: the generation and its token keys are
// taken, and nothing is counted as refused, so SandboxdGatewayKeysRefused
// does not page on every read once another use is published (review F7).
// An entry of another use that the ring did not sign is still refused.
func TestGatewayMirrorSkipsOtherUses(t *testing.T) {
	ring := newTestCipher(t)
	now := time.Unix(1_900_000_000, 0)
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }, triedAt: now}
	offer := func(entries ...[]byte) uint64 { m.mu.Lock(); defer m.mu.Unlock(); return m.offerLocked(entries) }
	root := testRoot(ring)
	idKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(signer *secrets.Cipher, gen uint64) []byte {
		t.Helper()
		raw, err := signedkey.Sign(testRoot(signer), signedkey.Entry{Use: signedkey.UseCloudIdentity, KeyID: "id-key_1", Generation: gen, Public: &idKey.PublicKey})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// A use no build reads yet: a token entry's payload with its use byte
	// changed, signed by the ring.
	payload, err := signedkey.Encode(signedkey.Entry{Use: signedkey.UseSandboxToken, KeyID: strconv.FormatUint(uint64(signedkey.GatewayKeyIDBit|7), 10), Generation: 2, Public: newOtherKey(1).priv.Public()})
	if err != nil {
		t.Fatal(err)
	}
	payload[1] = 4
	future, err := signing.Sign(root, signing.KindSigningKey, payload)
	if err != nil {
		t.Fatal(err)
	}

	unverified, conflict := refusedCount("unverified"), refusedCount("conflict")
	a, b := newOtherKey(signedkey.GatewayKeyIDBit|1), newOtherKey(signedkey.GatewayKeyIDBit|2)
	if got := offer(entryFor(t, testRoot(ring), a, 2), identity(ring, 2), future); got != 2 {
		t.Fatalf("generation 2 with other uses: %d", got)
	}
	if _, ok := m.key(a.kid); !ok {
		t.Fatal("the token key of generation 2 was not taken")
	}
	if got := offer(entryFor(t, testRoot(ring), b, 3), identity(ring, 3)); got != 3 {
		t.Fatalf("generation 3 with an identity entry: %d", got)
	}
	if _, ok := m.key(b.kid); !ok {
		t.Fatal("the token key of generation 3 was not taken")
	}
	if u, c := refusedCount("unverified"), refusedCount("conflict"); u != unverified || c != conflict {
		t.Fatalf("refused moved: unverified %d to %d, conflict %d to %d", unverified, u, conflict, c)
	}
	// Another use is no way around the root check.
	if offer(identity(newTestCipher(t), 4)); refusedCount("unverified") != unverified+1 {
		t.Fatal("an identity entry the ring did not sign was not refused")
	}
}

// #2004 review: the held keys go with any root that signed one of them.
// Two roots sign one generation: the mirror keeps both roots' keys, and
// when either root leaves the pinned list, every held key goes, the other
// root's too, and the next offer starts from nothing, a lower generation
// included. A read that brings no entry drops them as well.
func TestMirrorDropsKeysWhenTheirRootLeaves(t *testing.T) {
	ringA, ringB := newTestCipher(t), newTestCipher(t)
	now := time.Unix(1_900_000_000, 0)
	pinned := []ed25519.PublicKey{testRoot(ringA).Public().(ed25519.PublicKey), testRoot(ringB).Public().(ed25519.PublicKey)}
	m := &gatewayKeyMirror{roots: func() []ed25519.PublicKey { return pinned }, now: func() time.Time { return now }, triedAt: now}
	offer := func(entries ...[]byte) uint64 { m.mu.Lock(); defer m.mu.Unlock(); return m.offerLocked(entries) }
	has := func(k otherKey) bool { _, ok := m.key(k.kid); return ok }
	a, b, c := newOtherKey(signedkey.GatewayKeyIDBit|1), newOtherKey(signedkey.GatewayKeyIDBit|2), newOtherKey(signedkey.GatewayKeyIDBit|3)

	// Generation 5 in two answers, one per root: the second adds its
	// key and its root to the held set.
	offer(entryFor(t, testRoot(ringA), a, 5))
	offer(entryFor(t, testRoot(ringB), b, 5))
	if !has(a) || !has(b) {
		t.Fatal("generation 5 of two roots was not held whole")
	}
	dropped := gatewayKeysDropped.Value()
	pinned = pinned[:1] // root B leaves
	if got := offer(entryFor(t, testRoot(ringA), c, 2)); got != 2 || !has(c) || has(a) || has(b) {
		t.Fatalf("after root B left: offer %d, a %v b %v c %v", got, has(a), has(b), has(c))
	}
	if gatewayKeysDropped.Value() != dropped+1 {
		t.Fatal("the drop was not counted")
	}
	// A read with no source answering: the check still runs.
	pinned = nil
	m.refresh()
	if gen, _ := m.highest(); gen != 0 || has(c) || gatewayKeysDropped.Value() != dropped+2 {
		t.Fatalf("a read with no entries kept generation %d", gen)
	}
	m.refresh()
	if gatewayKeysDropped.Value() != dropped+2 {
		t.Fatal("an empty mirror counted a drop")
	}
}

// A customer rotation: the data ring is promoted on the gateways and the
// workers; the next pass rotates the token key and publishes it. The old
// key signs for SignLead (gatewaysigner); a worker that read the entries
// once since takes a token signed with the new key with no further read.
// A token signed before still checks.
func TestCustomerRotation(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	old := rc.mustIssue()
	rc.worker.gatewayMirror().refresh()

	ids := rc.ring.KeyIDs()
	if err := rc.ring.SetRing([]secrets.RingKey{{ID: ids[0]}, {ID: ids[0] + 1, Key: bytes.Repeat([]byte{4}, 32), Current: true}}); err != nil {
		t.Fatal(err)
	}
	gw.gatewaySigningPass(ctx)
	// Both token keys, then the approval key: a ring promote leaves the
	// approval key as it is (gatewaysigner rotate).
	if rec := rc.st.published(); rec.Generation != 2 || !slices.Equal(entryUses(t, rc.cellRoot().Public(), rec), []signedkey.Use{signedkey.UseSandboxToken, signedkey.UseSandboxToken, signedkey.UseApproval}) {
		t.Fatalf("after the rotation the cell holds %v at %d", entryUses(t, rc.cellRoot().Public(), rec), rec.Generation)
	}
	fresh := rc.mustIssue()
	if c, err := rc.worker.VerifySandboxToken(fresh.Token); err != nil || c.KeyID != signedkey.GatewayKeyIDBit|1 {
		t.Fatalf("a token in the lead: %+v %v", c, err)
	}
	rc.worker.gatewayMirror().refresh() // the worker's next read
	next, _, err := sandboxtoken.Sign(rc.secretKey(signedkey.GatewayKeyIDBit|2), tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	reads := rc.st.reads()
	if c, err := rc.worker.VerifySandboxToken(next); err != nil || c.KeyID != signedkey.GatewayKeyIDBit|2 {
		t.Fatalf("a token signed with the new key: %+v %v", c, err)
	}
	if rc.st.reads() != reads {
		t.Fatal("the new key needed a read")
	}
	if _, err := rc.worker.VerifySandboxToken(old.Token); err != nil {
		t.Fatalf("the token from before the rotation: %v", err)
	}
	// The old ring key is retired: the entries the gateway signed again
	// still verify, and so both tokens.
	if err := rc.ring.SetRing([]secrets.RingKey{{ID: ids[0] + 1, Current: true}}); err != nil {
		t.Fatal(err)
	}
	fresh2 := &gatewayKeyMirror{roots: rc.worker.gatewayRoots, cell: (&cellView{st: rc.st}).FetchGatewayKeys}
	fresh2.refresh()
	if gen, _ := fresh2.highest(); gen != 2 {
		t.Fatalf("after the retire a fresh worker verified generation %d", gen)
	}
}

// Condition 8: every gateway is replaced at once, with the link and
// without it. The new gateways read the same Secret, so a token from
// before still checks on a worker that also restarted, and a new one
// mints. A wiped Secret during a link cut with no gateway left signs
// nothing (R1-P2-2).
func TestAllGatewaysReplaced(t *testing.T) {
	for _, link := range []bool{true, false} {
		t.Run("link "+strconv.FormatBool(link), func(t *testing.T) {
			rc := newRemoteCell(t)
			gw := rc.gateway("gw-1")
			rc.st.setGateways(gw)
			ctx := context.Background()
			gw.gatewaySigningPass(ctx)
			old := rc.mustIssue()

			rc.st.setLinkDown(!link)
			fresh := rc.gateway("gw-2")
			rc.st.setGateways(fresh)
			fresh.gatewaySigningPass(ctx)
			rc.worker.gatewaySigning.mirror = nil // the worker restarted too
			if _, err := rc.worker.VerifySandboxToken(old.Token); err != nil {
				t.Fatalf("the old token: %v", err)
			}
			if !link {
				// Without the link the owner check has no leader to ask.
				rc.st.setLinkDown(false)
			}
			if _, err := rc.issue(); err != nil {
				t.Fatalf("a new token: %v", err)
			}
		})
	}
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	gw.gatewaySigningPass(context.Background())
	rc.st.setLinkDown(true)
	rc.secret.set(func(f *signerSecret) { f.data = nil })
	fresh := rc.gateway("gw-2")
	rc.st.setGateways(fresh)
	fresh.gatewaySigningPass(context.Background())
	if fresh.GatewaySignerPhase() != string(gatewaysigner.PhaseWaitingForCell) {
		t.Fatalf("phase %q", fresh.GatewaySignerPhase())
	}
	if _, _, err := fresh.GatewayKeysFromSigner(nil, nil); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("entries from a gateway that does not sign: %v", err)
	}
}

// R1-P2-2 through the pass: a wiped Secret is written again above the
// generation the cell published, reported, and published; the cell's copy
// that went back (an older snapshot) is caught up without a rotation (N2);
// a cell ahead of the Secret makes the gateway rotate above it.
func TestGatewayPassResets(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx) // generation 1
	// The worker reads the entries now, so its next lookup falls inside
	// gatewayKeysRetryWait: the issue below reads again itself.
	rc.mustIssue()

	before := mapCount(gatewaySignerResets, string(gatewaysigner.ResetWiped))
	rc.secret.set(func(f *signerSecret) { f.data = nil })
	gw.gatewaySigningPass(ctx)
	if rec := rc.st.published(); rec.Generation != 2 {
		t.Fatalf("after the wipe the cell holds %d", rec.Generation)
	}
	if after := mapCount(gatewaySignerResets, string(gatewaysigner.ResetWiped)); after != before+1 {
		t.Fatalf("resets %d -> %d", before, after)
	}
	// A state written over a wiped Secret has no previous key, so its new
	// key signs at once.
	tok := rc.mustIssue()
	if c, _ := rc.worker.VerifySandboxToken(tok.Token); c.KeyID != signedkey.GatewayKeyIDBit|2 {
		t.Fatalf("after the wipe: key %d", c.KeyID)
	}

	// The cell went back to nothing: the next pass publishes again.
	rc.st.setRecord(cluster.GatewayKeys{})
	writes := rc.secret.version
	gw.gatewaySigningPass(ctx)
	if rec := rc.st.published(); rec.Generation != 2 || rc.secret.version != writes {
		t.Fatalf("the cell was not caught up as it was: %d (writes %d -> %d)", rec.Generation, writes, rc.secret.version)
	}

	// The cell is ahead of the Secret (a rolled-back Secret this gateway
	// has not seen yet): the publish is refused, and the gateway rotates
	// above the cell's generation.
	k := newOtherKey(signedkey.GatewayKeyIDBit | 5)
	rc.st.setRecord(cluster.GatewayKeys{Generation: 5, Entries: [][]byte{entryFor(t, rc.cellRoot(), k, 5)}})
	gw.gatewaySigning.mirror.mu.Lock()
	gw.gatewaySigning.mirror.cellGen = 0 // the gateway has not read the cell since
	gw.gatewaySigning.mirror.mu.Unlock()
	gw.gatewaySigningPass(ctx)
	if rec := rc.st.published(); rec.Generation != 6 {
		t.Fatalf("after the stale publish the cell holds %d", rec.Generation)
	}
}

// #2033 through the pass: a rolled-back Secret's restored key ends as the
// set the cell published says, which the pass reads from the mirror. Still
// current there, its tokens keep working, though it signs no more; absent
// there (the cell had rotated it away), its tokens stop. Either way the
// new key signs at once.
func TestGatewayPassRolledBackKeyEndsAsPublished(t *testing.T) {
	key1 := signedkey.GatewayKeyIDBit | 1
	// tailEnd is key 1's end in the published set of the tail case.
	var tailEnd time.Time
	cases := []struct {
		name string
		// rollBack moves the cell past the Secret and returns the
		// generation the reset writes.
		rollBack func(t *testing.T, rc *remoteCell, gw *Service) uint64
		oldWorks bool
		// check, when set, runs on the Secret the reset wrote.
		check func(t *testing.T, st gatewaysigner.State)
	}{
		// #2411 review R8: the published set holds key 1 in its tail,
		// with an end; the backup holds it current, with none. The
		// restored key 1 ends where the published set says, which the
		// pass reads from the mirror: not the end of a key that signed
		// until the reset.
		{"in its tail in the published set, current in the backup", func(t *testing.T, rc *remoteCell, gw *Service) uint64 {
			var backup map[string]any
			rc.secret.set(func(f *signerSecret) { backup = f.data })
			ids := rc.ring.KeyIDs()
			if err := rc.ring.SetRing([]secrets.RingKey{{ID: ids[0]}, {ID: ids[0] + 1, Key: bytes.Repeat([]byte{4}, 32), Current: true}}); err != nil {
				t.Fatal(err)
			}
			gw.gatewaySigningPass(context.Background()) // generation 2: key 2, key 1 in its tail
			if rec := rc.st.published(); rec.Generation != 2 {
				t.Fatalf("the cell holds %d", rec.Generation)
			}
			pk, ok := gw.gatewayMirror().publishedSet().TokenKeys[key1]
			if !ok || pk.NotAfter.IsZero() {
				t.Fatalf("key 1 in the published set: %+v, %v", pk, ok)
			}
			tailEnd = pk.NotAfter
			rc.secret.set(func(f *signerSecret) { f.data = backup })
			return 3
		}, true, func(t *testing.T, st gatewaysigner.State) {
			for _, k := range st.TokenKeys {
				if k.ID == key1 && k.NotAfter != tailEnd.Unix() {
					t.Fatalf("key 1 ends at %d, want the published end %d", k.NotAfter, tailEnd.Unix())
				}
				if k.ID == key1 {
					return
				}
			}
			t.Fatal("the reset dropped key 1, which the published set still holds")
		}},
		{"still current in the published set", func(t *testing.T, rc *remoteCell, gw *Service) uint64 {
			var backup map[string]any
			rc.secret.set(func(f *signerSecret) { backup = f.data })
			// Generation 2 changes no token key, and the cell gets it.
			if _, err := gw.gatewaySigner().Revoke(context.Background(), map[string]int64{"tok_000000000001": time.Now().Add(time.Hour).Unix()}); err != nil {
				t.Fatal(err)
			}
			gw.gatewaySigningPass(context.Background())
			if rec := rc.st.published(); rec.Generation != 2 {
				t.Fatalf("the cell holds %d", rec.Generation)
			}
			rc.secret.set(func(f *signerSecret) { f.data = backup })
			return 3
		}, true, nil},
		{"rotated away: not in the published set", func(t *testing.T, rc *remoteCell, gw *Service) uint64 {
			k := newOtherKey(signedkey.GatewayKeyIDBit | 5)
			rc.st.setRecord(cluster.GatewayKeys{Generation: 5, Entries: [][]byte{entryFor(t, rc.cellRoot(), k, 5)}})
			gw.gatewaySigning.mirror.mu.Lock()
			gw.gatewaySigning.mirror.cellGen = 0
			gw.gatewaySigning.mirror.mu.Unlock()
			return 6
		}, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc := newRemoteCell(t)
			gw := rc.gateway("gw-1")
			rc.st.setGateways(gw)
			ctx := context.Background()
			gw.gatewaySigningPass(ctx) // generation 1: key 1
			old := rc.mustIssue()
			if c, _ := rc.worker.VerifySandboxToken(old.Token); c.KeyID != key1 {
				t.Fatalf("the old token's key %d", c.KeyID)
			}

			gen := tc.rollBack(t, rc, gw)
			gw.gatewaySigningPass(ctx)
			if st := gw.gatewaySigner().Status(); st.Reset != gatewaysigner.ResetRolledBack || st.Generation != gen {
				t.Fatalf("after the rollback: %+v", st)
			}
			if tc.check != nil {
				tc.check(t, rc.secretState())
			}
			rc.worker.gatewaySigning.mirror = nil // the worker reads the new set
			_, err := rc.worker.VerifySandboxToken(old.Token)
			if works := err == nil; works != tc.oldWorks {
				t.Fatalf("the token key 1 signed before the rollback: works %v (%v), want %v", works, err, tc.oldWorks)
			}
			tok := rc.mustIssue()
			if c, _ := rc.worker.VerifySandboxToken(tok.Token); c.KeyID != signedkey.GatewayKeyIDBit|uint32(gen) {
				t.Fatalf("right after the rollback a new token has key %d, want the new key %d", c.KeyID, signedkey.GatewayKeyIDBit|uint32(gen))
			}
		})
	}
}

// The sign route on a gateway (condition 1): only the sandbox's owner, a
// worker, has a token signed; a server or another gateway is refused,
// and so is a worker that does not own it.
func TestGatewaySignRoute(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	body := func(c sandboxtoken.Claims) []byte { b, _ := json.Marshal(c); return b }

	if _, err := gw.SignSandboxTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, body(tokenClaims())); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("before the first pass: %v", err)
	}
	gw.gatewaySigningPass(ctx)
	cases := []struct {
		name, peer, role string
		raw              []byte
		want             error
	}{
		{"the orchestrator", "srv-1", cluster.JoinRoleServer, body(tokenClaims()), ErrSignNotOwner},
		{"another gateway", "gw-2", cluster.JoinRoleIngress, body(tokenClaims()), ErrSignNotOwner},
		{"no role", "wkr-1", "", body(tokenClaims()), ErrSignNotOwner},
		{"another worker", "wkr-2", cluster.JoinRoleWorker, body(tokenClaims()), ErrSignNotOwner},
		{"bad claims", "wkr-1", cluster.JoinRoleWorker, []byte(`{"nope":1}`), ErrSandboxTokenInvalid},
		{"another owner", "wkr-1", cluster.JoinRoleWorker, body(func() sandboxtoken.Claims { c := tokenClaims(); c.Owner = "team:other"; return c }()), ErrSignNotOwner},
		{"no sandbox", "wkr-1", cluster.JoinRoleWorker, body(func() sandboxtoken.Claims { c := tokenClaims(); c.SandboxID = "sb-9"; return c }()), store.ErrNotFound},
		{"no token id", "wkr-1", cluster.JoinRoleWorker, body(func() sandboxtoken.Claims { c := tokenClaims(); c.TokenID = ""; return c }()), ErrSandboxTokenInvalid},
	}
	for _, tc := range cases {
		if _, err := gw.SignSandboxTokenAtGatewayFor(ctx, tc.peer, tc.role, tc.raw); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	resp, err := gw.SignSandboxTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, body(tokenClaims()))
	if err != nil || resp.KeyID != signedkey.GatewayKeyIDBit|1 {
		t.Fatalf("the owner: %+v %v", resp, err)
	}
	rc.st.setLinkDown(true)
	if _, err := gw.SignSandboxTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, body(tokenClaims())); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("no leader to ask: %v", err)
	}
	// A worker is no signer; a remote gateway with no signer neither.
	if _, err := rc.worker.SignSandboxTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, body(tokenClaims())); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("a worker signed: %v", err)
	}
	if !rc.worker.SignsSandboxTokensAtGateways() || (&Service{}).SignsSandboxTokensAtGateways() {
		t.Fatal("SignsSandboxTokensAtGateways")
	}
}

// A gateway that signed a token this node does not take, or for other
// claims, is refused; a node with no gateway calls signs nothing.
func TestSignAtGatewayChecksTheAnswer(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	gw.gatewaySigningPass(context.Background())
	other, _, _ := testTokenService(t, time.Hour)
	other.cfg = dataRingCfg()
	other.cipher = rc.ring
	other.AttachCluster(cluster.NewNoop("wkr-9", "http://wkr-9", ""))
	if _, _, err := other.signSandboxTokenAtGateway(context.Background(), tokenClaims()); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("no gateway calls: %v", err)
	}
	// A gateway that answers with a good token, signed by a key this
	// worker holds, for other claims than the worker asked for: another
	// token id, or another sandbox this worker also owns. The worker
	// refuses it and hands out no token (review S08).
	rc.st.mu.Lock()
	rc.st.placements["sb-2"] = cluster.Placement{SandboxID: "sb-2", OwnerNodeID: "wkr-1", OwnerRef: "team:payments"}
	rc.st.mu.Unlock()
	seedTokenSandbox(t, rc.wstore, "sb-2", "team:payments", models.SandboxStatusStarted)
	for name, change := range map[string]func(*sandboxtoken.Claims){
		"another token id": func(c *sandboxtoken.Claims) { c.TokenID, _ = sandboxtoken.NewTokenID() },
		"another sandbox":  func(c *sandboxtoken.Claims) { c.SandboxID = "sb-2" },
	} {
		rc.st.mu.Lock()
		rc.st.tamper = change
		rc.st.mu.Unlock()
		if tok, err := rc.issue(); err == nil || !strings.Contains(err.Error(), "does not take") || tok.Token != "" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	rc.st.mu.Lock()
	rc.st.tamper = nil
	rc.st.mu.Unlock()
	if _, err := rc.issue(); err != nil {
		t.Fatalf("the same gateway, untampered: %v", err)
	}
	// A gateway whose Secret this worker's ring did not seal: its keys
	// carry no entry the worker verifies.
	stranger := newRemoteCell(t)
	sg := stranger.gateway("gw-x")
	sg.gatewaySigningPass(context.Background())
	rc.st.setGateways(sg)
	stranger.st.setGateways(sg)
	sg.AttachCluster(&cellView{Noop: cluster.NewNoop("gw-x", "http://gw-x", ""), st: rc.st})
	if _, err := rc.issue(); err == nil || !strings.Contains(err.Error(), "does not take") {
		t.Fatalf("a token from a stranger's gateway: %v", err)
	}
}

// The pass on a node with no signer only reads; the publish logs once per
// error, and again after gatewaySignerLogEvery.
func TestGatewayPassLogs(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	rc.worker.gatewaySigningPass(ctx) // nothing to sign
	gw.gatewaySigningPass(ctx)
	if !strings.Contains(logs.String(), "signing sandbox tokens") {
		t.Fatalf("no ready line:\n%s", logs.String())
	}
	// The cell's copy went back, and the leader refuses the publish.
	rc.st.setRecord(cluster.GatewayKeys{})
	rc.st.setPublishErr(errors.New("the leader refused"))
	gw.gatewaySigningPass(ctx)
	gw.gatewaySigningPass(ctx)
	if n := strings.Count(logs.String(), "the cell did not take"); n != 1 {
		t.Fatalf("logged the failing publish %d times:\n%s", n, logs.String())
	}
	now := time.Now().Add(gatewaySignerLogEvery + time.Second)
	gw.serverSigning.now = func() time.Time { return now }
	gw.gatewaySigningPass(ctx)
	if n := strings.Count(logs.String(), "the cell did not take"); n != 2 {
		t.Fatalf("logged the failing publish %d times after the wait", n)
	}
	rc.st.setPublishErr(nil)
	gw.gatewaySigningPass(ctx)
	if rec := rc.st.published(); rec.Generation != 1 || gw.gatewaySigning.publishErr != "" {
		t.Fatalf("after the leader took it: %d %q", rec.Generation, gw.gatewaySigning.publishErr)
	}
	rc.secret.set(func(f *signerSecret) { f.down = true })
	gw.gatewaySigningPass(ctx)
	if !strings.Contains(logs.String(), "not ready") {
		t.Fatalf("no not-ready line:\n%s", logs.String())
	}
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "seed") {
			t.Fatalf("a log line names a seed: %s", line)
		}
	}
}

// startGatewaySigning runs the pass from boot on a remote data node.
func TestStartGatewaySigning(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw.StartServerSigningUpkeep(ctx)
	rc.worker.StartServerSigningUpkeep(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for rc.st.published().Generation == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rc.st.published().Generation != 1 {
		t.Fatal("the gateway did not publish from boot")
	}
}

// A data ring retire waits for the signer Secret (N1): before the pass
// after a promote the Secret counts under the old ring key; after it, under
// the new one, once the cell holds the new generation; while the cell does
// not, or the gateway has no good read, the reseal pass is unfinished.
func TestRingRetireWaitsForTheSignerSecret(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	ids := rc.ring.KeyIDs()
	oldID, newID := strconv.FormatUint(uint64(ids[0]), 10), strconv.FormatUint(uint64(ids[0]+1), 10)
	if err := rc.ring.SetRing([]secrets.RingKey{{ID: ids[0]}, {ID: ids[0] + 1, Key: bytes.Repeat([]byte{4}, 32), Current: true}}); err != nil {
		t.Fatal(err)
	}
	counts, err := gw.ResealServerKeyRows(ctx)
	if err != nil || counts[oldID] != 1 {
		t.Fatalf("before the pass: %v %v", counts, err)
	}
	rc.st.setPublishErr(errors.New("the leader refused"))
	gw.gatewaySigningPass(ctx)
	if _, err := gw.ResealServerKeyRows(ctx); err == nil || !strings.Contains(err.Error(), "does not hold generation 2") {
		t.Fatalf("with the cell behind: %v", err)
	}
	rc.st.setPublishErr(nil)
	gw.gatewaySigningPass(ctx)
	counts, err = gw.ResealServerKeyRows(ctx)
	if err != nil || counts[oldID] != 0 || counts[newID] != 1 {
		t.Fatalf("after the pass: %v %v", counts, err)
	}
	// A worker, and a gateway that never read its Secret.
	if counts, err := rc.worker.ResealServerKeyRows(ctx); err != nil || counts[oldID] != 0 {
		t.Fatalf("a worker: %v %v", counts, err)
	}
	if _, err := rc.gateway("gw-2").ResealServerKeyRows(ctx); !errors.Is(err, gatewaysigner.ErrNotSigning) {
		t.Fatalf("a gateway with no read: %v", err)
	}
	// An empty Secret with no word from the cell holds nothing to count.
	empty := newRemoteCell(t)
	eg := empty.gateway("gw-3")
	empty.st.setLinkDown(true)
	eg.gatewaySigningPass(ctx)
	if err := empty.ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: bytes.Repeat([]byte{4}, 32), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if counts, err := eg.ResealServerKeyRows(ctx); err != nil || counts["0"] != 0 {
		t.Fatalf("an empty Secret: %v %v", counts, err)
	}
}

// A mirror made before the signer is set takes the signer's own entries
// once it is: here the only source, since the leader refuses the publish.
func TestMirrorMadeBeforeTheSigner(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	g := gw.gatewaySigner()
	gw.SetGatewaySigner(nil)
	m := gw.gatewayMirror()
	gw.SetGatewaySigner(nil) // a mirror with no signer stays without one
	gw.SetGatewaySigner(g)
	rc.st.setPublishErr(errors.New("the leader refused"))
	gw.gatewaySigningPass(context.Background())
	if gen, _ := m.highest(); gen != 1 || rc.st.published().Generation != 0 {
		t.Fatalf("the mirror holds %d, the cell %d", gen, rc.st.published().Generation)
	}
}

// Another gateway publishes a newer generation between this one's read and
// its publish: the publish is refused as stale, the pass reads the cell
// again, writes above it, and publishes that.
func TestGatewayPassAfterAStalePublish(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx) // generation 1
	k := newOtherKey(signedkey.GatewayKeyIDBit | 5)
	rc.st.mu.Lock()
	rc.st.record = cluster.GatewayKeys{}
	rc.st.racer = &cluster.GatewayKeys{Generation: 5, Entries: [][]byte{entryFor(t, rc.cellRoot(), k, 5)}}
	rc.st.mu.Unlock()
	gw.gatewaySigningPass(ctx)
	if rec := rc.st.published(); rec.Generation != 6 {
		t.Fatalf("after the stale publish the cell holds %d", rec.Generation)
	}
}

// Outside a remote cell a signer does nothing: no entries, no phase, no
// signing for a worker, nothing to count; with no cluster a gateway signs
// nothing for a worker; a gateway that also owns sandboxes signs its own.
func TestGatewaySigningOffAndLocal(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	gw.gatewaySigningPass(context.Background())
	g := gw.gatewaySigner()
	tok, c, err := gw.signSandboxTokenAtGateway(context.Background(), tokenClaims())
	if err != nil || c.KeyID != signedkey.GatewayKeyIDBit|1 || tok == "" {
		t.Fatalf("a gateway signing its own: %+v %v", c, err)
	}

	flat, _, _ := testTokenService(t, time.Hour)
	flat.cfg.EnableCluster = true
	flat.SetGatewaySigner(g)
	if _, signer, _ := flat.GatewayKeysFromSigner(nil, nil); signer || flat.GatewaySignerPhase() != "" {
		t.Fatal("a flat node answered as a signer")
	}
	body, _ := json.Marshal(tokenClaims())
	if _, err := flat.SignSandboxTokenAtGatewayFor(context.Background(), "wkr-1", cluster.JoinRoleWorker, body); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("a flat node signed: %v", err)
	}
	if err := flat.resealGatewaySigner(func(uint32, bool) { t.Fatal("a flat node counted the Secret") }); err != nil {
		t.Fatal(err)
	}
	alone, _, _ := testTokenService(t, time.Hour)
	alone.cfg = dataRingCfg()
	alone.SetGatewaySigner(g)
	if _, err := alone.SignSandboxTokenAtGatewayFor(context.Background(), "wkr-1", cluster.JoinRoleWorker, body); !errors.Is(err, ErrGatewaySigningOff) {
		t.Fatalf("a gateway with no cluster signed: %v", err)
	}
}

// UseGatewaySignerSecret builds the signer on the data ring; it reads
// nothing, so the phase is starting; a missing API is refused.
func TestUseGatewaySignerSecret(t *testing.T) {
	rc := newRemoteCell(t)
	if err := rc.worker.UseGatewaySignerSecret(rc.kube, "aerolvm", "c-gateway-signer"); err != nil {
		t.Fatal(err)
	}
	if rc.worker.GatewaySignerPhase() != string(gatewaysigner.PhaseStarting) || rc.secret.version != 0 {
		t.Fatalf("phase %q, writes %d", rc.worker.GatewaySignerPhase(), rc.secret.version)
	}
	if err := rc.worker.UseGatewaySignerSecret(nil, "aerolvm", "c-gateway-signer"); err == nil {
		t.Fatal("a signer with no API")
	}
}

// Two reads at once share one: the second waits for the first.
func TestGatewayMirrorSharesARead(t *testing.T) {
	ring := newTestCipher(t)
	started, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	reads := 0
	m := &gatewayKeyMirror{roots: rootsOf(ring), cell: func(context.Context) (cluster.GatewayKeys, error) {
		mu.Lock()
		reads++
		first := reads == 1
		mu.Unlock()
		if first {
			close(started)
			<-release
		}
		return cluster.GatewayKeys{}, nil
	}}
	done := make(chan struct{})
	go func() { m.refresh(); close(done) }()
	<-started
	second := make(chan struct{})
	go func() { m.refresh(); close(second) }()
	time.Sleep(50 * time.Millisecond) // the second is waiting on the first
	close(release)
	<-done
	<-second
	mu.Lock()
	defer mu.Unlock()
	if reads != 1 {
		t.Fatalf("%d reads", reads)
	}
}

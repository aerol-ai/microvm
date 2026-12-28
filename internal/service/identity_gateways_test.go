package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// identityView is a remote worker's cluster with cloud identity: a gateway
// signs identity tokens, and tamper, when set, changes a gateway's answer
// on its way back.
type identityView struct {
	*cellView
	mu     sync.Mutex
	tamper func(*cluster.IdentityTokenSignResponse)
}

func (v *identityView) setTamper(f func(*cluster.IdentityTokenSignResponse)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tamper = f
}

func (v *identityView) SignIdentityTokenAtGateway(ctx context.Context, req cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	v.st.mu.Lock()
	gs := v.st.gateways
	v.st.mu.Unlock()
	err := error(cluster.ErrNoGateway)
	for _, g := range gs {
		var resp cluster.IdentityTokenSignResponse
		resp, err = g.SignIdentityTokenAtGatewayFor(ctx, v.SelfNodeID(), cluster.JoinRoleWorker, req)
		switch {
		case err == nil:
			v.mu.Lock()
			tamper := v.tamper
			v.mu.Unlock()
			if tamper != nil {
				tamper(&resp)
			}
			return resp, nil
		case errors.Is(err, ErrIdentityRoleRemoved):
			// The route answers 410, which the agent reads as this.
			return resp, cluster.ErrIdentityRoleGone
		}
	}
	return cluster.IdentityTokenSignResponse{}, err
}

// useConfig replaces a test service's config after New, and what New
// took from it (remoteCell).
func (s *Service) useConfig(c config.Config) {
	s.cfg, s.remoteCell = c, c.RemoteCell()
}

// identityCell is a remote cell whose gateways keep the cloud-identity
// keys. The worker owns sb-1, which has the identity "deploy", a tag on
// its team's allow list.
type identityCell struct {
	*remoteCell
	view *identityView
}

func newIdentityCell(t *testing.T) *identityCell {
	t.Helper()
	rc := newRemoteCell(t)
	view := &identityView{cellView: &cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: rc.st}}
	rc.worker.AttachCluster(view)
	rc.worker.cfg.IdentityIssuerURL = testIssuer
	rc.st.placements["sb-1"] = identityPlacement("sb-1", "wkr-1")
	if _, _, err := rc.wstore.PutIdentityRole(context.Background(), "team:payments", "deploy", "runner", time.Now()); err != nil {
		t.Fatal(err)
	}
	return &identityCell{remoteCell: rc, view: view}
}

func identityPlacement(id, owner string) cluster.Placement {
	return cluster.Placement{SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-1", OwnerRef: "team:payments",
		Spec: &models.CreateSandboxRequest{Image: "alpine", Identity: &models.IdentityRequest{RoleTag: "deploy"}}}
}

// gateway is a signer gateway of the cell that keeps the identity keys,
// with the allow list the cell's servers keep.
func (c *identityCell) gateway(id string) *Service {
	c.t.Helper()
	g := c.remoteCell.gateway(id)
	g.cfg.IdentityIssuerURL = testIssuer
	g.identity.backend = c.wstore
	if err := g.gatewaySigner().EnableIdentity(cloudidentity.MinNextKeyLead); err != nil {
		c.t.Fatal(err)
	}
	return g
}

// sign has the worker sign sb-1's token, as its push does.
func (c *identityCell) sign() (cloudidentity.Token, error) {
	sb := &models.Sandbox{ID: "sb-1", OwnerRef: "team:payments", AuditIncarnationID: "inc-1"}
	return c.worker.signIdentityToken(context.Background(), sb, store.SandboxIdentity{SandboxID: "sb-1", OwnerRef: "team:payments", RoleTag: "deploy"})
}

// secretIdentity is the identity key set in the Secret, with its private
// keys, as a gateway reads it.
func (c *identityCell) secretIdentity() (gatewaysigner.Loaded, *gatewaysigner.Store) {
	c.t.Helper()
	st, err := gatewaysigner.NewStore(c.kube, "aerolvm", "c-gateway-signer", c.ring)
	if err != nil {
		c.t.Fatal(err)
	}
	l, err := st.Load(context.Background())
	if err != nil || l.State.IdentityKeys == nil {
		c.t.Fatalf("the Secret: %v, identity keys %v", err, l.State.IdentityKeys)
	}
	return l, st
}

// nextKeyReady writes the Secret again with the next key's lead passed,
// as if the lead had gone by.
func (c *identityCell) nextKeyReady() {
	c.t.Helper()
	l, st := c.secretIdentity()
	next := l.State
	set := l.State.IdentityKeys.Clone()
	for i := range set.Keys {
		if set.Keys[i].Pending() {
			set.Keys[i].NotBeforeUnixNano = time.Now().Add(-time.Second).UnixNano()
		}
	}
	next.IdentityKeys, next.Generation = &set, l.State.Generation+1
	if _, err := st.Save(context.Background(), l, next); err != nil {
		c.t.Fatal(err)
	}
}

func jwksOf(t *testing.T, svc *Service) []byte {
	t.Helper()
	doc, err := svc.IdentityJWKS(context.Background())
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	return doc
}

// A remote cell end to end: the gateway's pass makes the identity keys in
// its Secret, publishes their entries, serves the JWKS and signs sb-1's
// token for the worker, which checks it; the token verifies with the
// gateway's JWKS. No other node keeps, serves or signs with a key.
func TestRemoteCellIdentity(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)

	l, _ := c.secretIdentity()
	set := *l.State.IdentityKeys
	active, _ := set.Active()
	pending, ok := set.Pending()
	if !ok || len(set.Keys) != 2 || active.Seal != gatewaysigner.IdentitySeal {
		t.Fatalf("the Secret's identity keys: %+v", set)
	}
	rec := c.st.published()
	ids := 0
	ks, _ := gw.gatewayRootKeySet()
	for _, raw := range rec.Entries {
		if _, _, err := signedkey.Verify(ks, signedkey.UseCloudIdentity, raw); err == nil {
			ids++
		}
	}
	if ids != 2 {
		t.Fatalf("published %d identity entries", ids)
	}
	doc := jwksOf(t, gw)
	for _, kid := range []string{active.ID, pending.ID} {
		if !bytes.Contains(doc, []byte(kid)) {
			t.Fatalf("the JWKS has no key %s: %s", kid, doc)
		}
	}
	if d, err := gw.IdentityDiscovery(); err != nil || !bytes.Contains(d, []byte(testIssuer)) {
		t.Fatalf("discovery at the gateway: %s, %v", d, err)
	}

	tok, err := c.sign()
	if err != nil {
		t.Fatalf("sign at the gateway: %v", err)
	}
	claims, err := cloudidentity.Verify(tok.Raw, doc, time.Now())
	if err != nil || tok.KeyID != active.ID || claims != tok.Claims || claims.Sandbox != "sb-1" || claims.Role != "deploy" || claims.Team != "payments" {
		t.Fatalf("token %+v: %+v, %v", tok, claims, err)
	}

	// The worker keeps, serves and rotates nothing.
	if _, err := c.worker.IdentityJWKS(ctx); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("worker JWKS: %v", err)
	}
	if _, err := c.worker.IdentityDiscovery(); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("worker discovery: %v", err)
	}
	if _, err := c.worker.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("worker rotation: %v", err)
	}
	if err := c.worker.EnsureIdentityKeysReady(ctx); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("worker key bootstrap: %v", err)
	}
	if !c.worker.IdentityKeysAtGateways() || !gw.IdentityKeysAtGateways() || (*Service)(nil).IdentityKeysAtGateways() {
		t.Fatal("IdentityKeysAtGateways")
	}
}

// An identity push asks identityKeysAtGateways in the background, after a
// create or start returned. It must read no copy of the whole Config: a
// test that sets any other field meanwhile then races (review round 1,
// F1). Under -race this fails if the call copies the Config again.
func TestIdentityKeysAtGatewaysWhileTheConfigChanges(t *testing.T) {
	svc := New(controlRingCfg(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	done := make(chan bool)
	go func() {
		at := true
		for range 2000 {
			at = at && svc.identityKeysAtGateways()
		}
		done <- at
	}()
	for i := range 2000 {
		svc.cfg.IdleTimeoutMinutes = i
	}
	if !<-done {
		t.Fatal("a remote cell's server stopped keeping its keys at the gateways")
	}
}

// A remote cell's server (Aerol's) keeps no identity key: it signs none,
// rotates none, serves no JWKS, and its leader's upkeep makes none, though
// the server signing record is on.
func TestRemoteServerKeepsNoIdentityKey(t *testing.T) {
	h := newIdentityHarness(t)
	srv := newSigningServer("srv-1")
	h.svc.AttachCluster(srv)
	h.svc.useConfig(controlRingCfg())
	h.svc.cfg.IdentityIssuerURL = testIssuer
	h.svc.identity.backend = h.st
	turnOnServerSigning(t, h.svc, time.Now())
	srv.placements["sb-1"] = identityPlacement("sb-1", "wkr-1")
	ctx := context.Background()

	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if set, err := h.st.ReadIdentityKeys(ctx); err != nil || len(set.Keys) != 0 {
		t.Fatalf("the leader's upkeep made %d keys: %v", len(set.Keys), err)
	}
	if _, err := h.svc.SignIdentityTokenFor(ctx, "wkr-1", false, cluster.IdentityTokenSignRequest{SandboxID: "sb-1"}); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("sign: %v", err)
	}
	if _, err := h.svc.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("rotate: %v", err)
	}
	if err := h.svc.EnsureIdentityKeysReady(ctx); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("bootstrap: %v", err)
	}
	if _, err := h.svc.IdentityJWKS(ctx); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("JWKS: %v", err)
	}
	if _, err := h.svc.IdentityDiscovery(); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("discovery: %v", err)
	}
	if set, _ := h.st.ReadIdentityKeys(ctx); len(set.Keys) != 0 {
		t.Fatalf("a remote server made %d keys", len(set.Keys))
	}
	// A server handed a gateway's signer (it holds no data ring, so only
	// by a mistake) is still no issuer.
	gw := newIdentityCell(t).gateway("gw-1")
	gw.gatewaySigningPass(ctx)
	h.svc.SetGatewaySigner(gw.gatewaySigner())
	if _, err := h.svc.IdentityJWKS(ctx); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("JWKS with a signer: %v", err)
	}
	if _, err := h.svc.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityAtGateways) {
		t.Fatalf("rotate with a signer: %v", err)
	}
	if _, err := h.svc.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, cluster.IdentityTokenSignRequest{SandboxID: "sb-1"}); !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("gateway sign with a signer: %v", err)
	}
	h.svc.SetGatewaySigner(nil)
	// Off, it is off first.
	h.svc.cfg.IdentityIssuerURL = ""
	if _, err := h.svc.SignIdentityTokenFor(ctx, "wkr-1", false, cluster.IdentityTokenSignRequest{SandboxID: "sb-1"}); !errors.Is(err, ErrIdentityDisabled) {
		t.Fatalf("sign with identity off: %v", err)
	}
}

// The plan's tests (Phase 4b, O1): a key the cell adds, to its own key set
// or as an entry, never appears in the JWKS, and a token signed with it is
// refused by the worker; the gateway's token still goes through.
func TestCellAddedIdentityKeyRefused(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	before := jwksOf(t, gw)

	// The cell's key set: the servers' FSM, here the store a gateway
	// reads the allow list from.
	added, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := cloudidentity.NewKeyRecord(added, time.Now(), func(p, _ []byte) ([]byte, error) { return append([]byte(nil), p...), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.wstore.WriteIdentityKeys(ctx, 0, []cloudidentity.KeyRecord{rec}); err != nil {
		t.Fatal(err)
	}
	// The cell's entry: signed by a root of its own, above the gateways'
	// generation.
	cellRoot, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: bytes.Repeat([]byte{9}, 32), Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	root := testRoot(cellRoot)
	addedEntry, err := signedkey.Sign(root, signedkey.Entry{Use: signedkey.UseCloudIdentity, KeyID: rec.ID, Generation: 9, Public: &added.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	pub := c.st.published()
	c.st.setRecord(cluster.GatewayKeys{Generation: 9, Entries: append(pub.Entries, addedEntry)})
	gw.gatewaySigningPass(ctx)
	if after := jwksOf(t, gw); !bytes.Equal(after, before) || bytes.Contains(after, []byte(rec.ID)) {
		t.Fatalf("the JWKS changed with the cell's key:\n%s\n%s", before, after)
	}

	// A token the added key signs, with its entry: the worker refuses it.
	addedToken, err := cloudidentity.Signer{KeyID: rec.ID, Key: added}.Issue(cloudidentity.IssueRequest{
		Issuer: testIssuer, OwnerRef: "team:payments", SandboxID: "sb-1", RoleTag: "deploy", Audience: cloudidentity.DefaultAudience, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	c.view.setTamper(func(r *cluster.IdentityTokenSignResponse) {
		r.Token, r.KeyID, r.Claims, r.KeyEntry = addedToken.Raw, rec.ID, addedToken.Claims, addedEntry
	})
	if _, err := c.sign(); !errors.Is(err, errIdentitySign) || !strings.Contains(err.Error(), "key entry") {
		t.Fatalf("a token of the cell's key: %v", err)
	}
	c.view.setTamper(nil)
	if _, err := c.sign(); err != nil {
		t.Fatalf("the gateway's token after the cell's add: %v", err)
	}
}

// The worker pushes a gateway's token only once it checks with a key the
// data ring signed, live now, under the key's own id, and is sb-1's, for
// its owner, role and audience, from this issuer.
func TestSignIdentityAtGatewayChecksTheAnswer(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	good, err := c.sign()
	if err != nil {
		t.Fatal(err)
	}
	l, _ := c.secretIdentity()
	pending, _ := l.State.IdentityKeys.Pending()
	root := c.cellRoot()
	pendingPub, err := pending.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pendingEntry, err := signedkey.Sign(root, signedkey.Entry{Use: signedkey.UseCloudIdentity, KeyID: pending.ID, Generation: 1, Public: pendingPub})
	if err != nil {
		t.Fatal(err)
	}
	activeKID, activeKey, err := gw.gatewaySigner().IdentitySigner()
	if err != nil {
		t.Fatal(err)
	}
	endedEntry, err := signedkey.Sign(root, signedkey.Entry{Use: signedkey.UseCloudIdentity, KeyID: activeKID, Generation: 1,
		NotAfter: time.Now().Add(-time.Minute).Truncate(time.Second), Public: &activeKey.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(key *rsa.PrivateKey, owner, sandbox, tag, aud string) string {
		t.Helper()
		if aud == "" {
			aud = cloudidentity.DefaultAudience
		}
		tok, err := cloudidentity.Signer{KeyID: activeKID, Key: key}.Issue(cloudidentity.IssueRequest{
			Issuer: testIssuer, OwnerRef: owner, SandboxID: sandbox, RoleTag: tag, Audience: aud, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return tok.Raw
	}
	for name, tc := range map[string]struct {
		tamper func(*cluster.IdentityTokenSignResponse)
		issuer string
	}{
		"no key entry":            {tamper: func(r *cluster.IdentityTokenSignResponse) { r.KeyEntry = nil }},
		"another key's entry":     {tamper: func(r *cluster.IdentityTokenSignResponse) { r.KeyEntry = pendingEntry }},
		"an entry that has ended": {tamper: func(r *cluster.IdentityTokenSignResponse) { r.KeyEntry = endedEntry }},
		"another key under its id": {tamper: func(r *cluster.IdentityTokenSignResponse) {
			r.Token = issue(other, "team:payments", "sb-1", "deploy", "")
		}},
		"another sandbox's token": {tamper: func(r *cluster.IdentityTokenSignResponse) {
			r.Token = issue(activeKey, "team:payments", "sb-2", "deploy", "")
		}},
		"another role": {tamper: func(r *cluster.IdentityTokenSignResponse) {
			r.Token = issue(activeKey, "team:payments", "sb-1", "admin", "")
		}},
		"another audience": {tamper: func(r *cluster.IdentityTokenSignResponse) {
			r.Token = issue(activeKey, "team:payments", "sb-1", "deploy", "api://other")
		}},
		"not a token": {tamper: func(r *cluster.IdentityTokenSignResponse) { r.Token = "not.a.token" }},
		"another owner's token": {tamper: func(r *cluster.IdentityTokenSignResponse) {
			r.Token = issue(activeKey, "team:other", "sb-1", "deploy", "")
		}},
		"a wrong key id":         {tamper: func(r *cluster.IdentityTokenSignResponse) { r.KeyID = pending.ID }},
		"another issuer's token": {issuer: "https://other.example.com"},
	} {
		c.view.setTamper(tc.tamper)
		c.worker.cfg.IdentityIssuerURL = testIssuer
		if tc.issuer != "" {
			c.worker.cfg.IdentityIssuerURL = tc.issuer
		}
		if _, err := c.sign(); !errors.Is(err, errIdentitySign) || !strings.Contains(err.Error(), "does not push") {
			t.Errorf("%s: %v", name, err)
		}
	}
	c.view.setTamper(nil)
	c.worker.cfg.IdentityIssuerURL = testIssuer
	if again, err := c.sign(); err != nil || again.KeyID != good.KeyID {
		t.Fatalf("the gateway's own answer: %+v, %v", again, err)
	}

	// A worker that pins no root checks nothing, so pushes nothing
	// (#2004): its data ring is no way around that.
	file := c.worker.cfg.GatewayRootFile
	c.worker.cfg.GatewayRootFile = ""
	if _, err := c.sign(); !errors.Is(err, errIdentitySign) || !strings.Contains(err.Error(), errNoGatewayRoot.Error()) {
		t.Fatalf("no root pinned: %v", err)
	}
	// Nor does a root file that lists another root.
	if err := os.WriteFile(file+".other", []byte(gatewaysigner.FormatRoots([]ed25519.PublicKey{testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)})), 0o600); err != nil {
		t.Fatal(err)
	}
	c.worker.cfg.GatewayRootFile = file + ".other"
	if _, err := c.sign(); !errors.Is(err, errIdentitySign) || !strings.Contains(err.Error(), "key entry") {
		t.Fatalf("another root pinned: %v", err)
	}
	c.worker.cfg.GatewayRootFile = file
	// No way to a gateway at all.
	c.worker.AttachCluster(cluster.NewNoop("wkr-1", "http://wkr-1", ""))
	if _, err := c.sign(); !errors.Is(err, errIdentitySign) || !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("no gateway client: %v", err)
	}
}

// What a gateway refuses to sign, and what makes it pass the call to
// another gateway (errGatewayIdentityOff, 503).
func TestSignIdentityTokenAtGatewayRefusals(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	c.st.placements["sb-plain"] = cluster.Placement{SandboxID: "sb-plain", OwnerNodeID: "wkr-1", IncarnationID: "inc-1", OwnerRef: "team:payments", Spec: &models.CreateSandboxRequest{Image: "alpine"}}
	conf := identityPlacement("sb-conf", "wkr-1")
	conf.Confidential = true
	c.st.placements["sb-conf"] = conf
	other := identityPlacement("sb-other", "wkr-1")
	other.Spec.Identity.RoleTag = "gone"
	c.st.placements["sb-other"] = other
	// Being deleted, but still with its identity and its owner (#2101).
	deleting := identityPlacement("sb-deleting", "wkr-1")
	deleting.State = cluster.PlacementStateDeleting
	c.st.placements["sb-deleting"] = deleting
	req := func(id string) cluster.IdentityTokenSignRequest {
		return cluster.IdentityTokenSignRequest{SandboxID: id, IncarnationID: "inc-1"}
	}
	for name, tc := range map[string]struct {
		peer, role string
		req        cluster.IdentityTokenSignRequest
		want       error
	}{
		"a server's certificate":                    {"srv-1", cluster.JoinRoleServer, req("sb-1"), ErrSignNotOwner},
		"a gateway's certificate":                   {"gw-2", cluster.JoinRoleIngress, req("sb-1"), ErrSignNotOwner},
		"another worker":                            {"wkr-2", cluster.JoinRoleWorker, req("sb-1"), ErrSignNotOwner},
		"the owner's id on a server's certificate":  {"wkr-1", cluster.JoinRoleServer, req("sb-1"), ErrSignNotOwner},
		"the owner's id on a gateway's certificate": {"wkr-1", cluster.JoinRoleIngress, req("sb-1"), ErrSignNotOwner},
		"an old lifetime":                           {"wkr-1", cluster.JoinRoleWorker, cluster.IdentityTokenSignRequest{SandboxID: "sb-1", IncarnationID: "inc-0"}, store.ErrNotFound},
		"an unknown sandbox":                        {"wkr-1", cluster.JoinRoleWorker, req("sb-x"), store.ErrNotFound},
		"a sandbox being deleted":                   {"wkr-1", cluster.JoinRoleWorker, req("sb-deleting"), store.ErrNotFound},
		"no identity on it":                         {"wkr-1", cluster.JoinRoleWorker, req("sb-plain"), ErrIdentityNotOnSandbox},
		"a confidential sandbox":                    {"wkr-1", cluster.JoinRoleWorker, req("sb-conf"), ErrSignConfidential},
		"a tag off the list":                        {"wkr-1", cluster.JoinRoleWorker, req("sb-other"), ErrIdentityRoleRemoved},
		"its owner":                                 {"wkr-1", cluster.JoinRoleWorker, req(" sb-1 "), nil},
	} {
		resp, err := gw.SignIdentityTokenAtGatewayFor(ctx, tc.peer, tc.role, tc.req)
		if (tc.want == nil) != (err == nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s = %v, want %v", name, err, tc.want)
		}
		if err == nil && (resp.Token == "" || len(resp.KeyEntry) == 0) {
			t.Errorf("%s: answer %+v", name, resp)
		}
	}

	// Passed to the next gateway: the leader cannot be read, this node
	// is no signer, or the signer holds no key it may use now.
	c.st.setLinkDown(true)
	if _, err := gw.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req("sb-1")); !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("leader out of reach: %v", err)
	}
	c.st.setLinkDown(false)
	if _, err := c.worker.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req("sb-1")); !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("a worker signed: %v", err)
	}
	bare := c.remoteCell.gateway("gw-bare")
	bare.cfg.IdentityIssuerURL = testIssuer
	bare.identity.backend = c.wstore
	if _, err := bare.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req("sb-1")); !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("a signer that has read nothing: %v", err)
	}
	// The entry sent is the named key's, never the first one listed, and
	// a key with no entry has none.
	set, err := gw.gatewaySigner().IdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	next, _ := set.Pending()
	ks, err := gw.gatewayRootKeySet()
	if err != nil {
		t.Fatal(err)
	}
	// A node that pins no root names no entry (#2004): never one the data
	// ring would check.
	file := c.worker.cfg.GatewayRootFile
	c.worker.cfg.GatewayRootFile = ""
	if _, err := c.worker.identityKeyEntry(gw.gatewaySigner(), next.ID); !errors.Is(err, errNoGatewayRoot) {
		t.Fatalf("an entry with no root pinned: %v", err)
	}
	c.worker.cfg.GatewayRootFile = file
	raw, err := gw.identityKeyEntry(gw.gatewaySigner(), next.ID)
	if err != nil {
		t.Fatal(err)
	}
	if e, _, err := signedkey.Verify(ks, signedkey.UseCloudIdentity, raw); err != nil || e.KeyID != next.ID {
		t.Fatalf("the next key's entry is %s, %v", e.KeyID, err)
	}
	if _, err := gw.identityKeyEntry(gw.gatewaySigner(), "no-such-key"); err == nil {
		t.Fatal("an entry for a key the signer does not hold")
	}
	// A token that cannot be made (no bytes for its id) is no answer.
	gw.identity.rand = strings.NewReader("")
	if resp, err := gw.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req("sb-1")); !errors.Is(err, errIdentitySign) || len(resp.KeyEntry) != 0 {
		t.Fatalf("no token id: %+v, %v", resp, err)
	}
	gw.identity.rand = nil
	noCluster := c.gateway("gw-alone")
	noCluster.gatewaySigningPass(ctx)
	noCluster.ClearClusterForTest()
	if _, err := noCluster.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req("sb-1")); !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("no cluster: %v", err)
	}
	gw.cfg.IdentityIssuerURL = ""
	// 503, not 404: the worker tries the next gateway, which may sign.
	if _, err := gw.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req("sb-1")); !errors.Is(err, errGatewayIdentityOff) || errors.Is(err, ErrIdentityDisabled) {
		t.Fatalf("identity off: %v", err)
	}
	gw.cfg.IdentityIssuerURL = testIssuer
	// A tag off the list reaches the worker as a removed role.
	if _, err := c.worker.signIdentityToken(ctx, &models.Sandbox{ID: "sb-other", OwnerRef: "team:payments", AuditIncarnationID: "inc-1"}, store.SandboxIdentity{RoleTag: "gone"}); !errors.Is(err, errIdentityRoleRemoved) {
		t.Fatalf("a removed tag at the worker: %v", err)
	}
}

// The customer's rotation is a gateway action: before the next key's
// lead it answers 409 with the time; once the lead has passed it makes
// the next key active and puts a new one in, the old key stays in the
// JWKS, and the worker's next token carries the new key. A retry with the
// old key id rotates nothing. A Secret rolled back below what the cell
// holds is not rotated: the pass handles it first.
func TestIdentityRotationAtGateway(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	l, _ := c.secretIdentity()
	old := *l.State.IdentityKeys
	oldActive, _ := old.Active()
	oldNext, _ := old.Pending()
	var older map[string]any
	c.secret.set(func(f *signerSecret) { older = f.data })

	if _, err := gw.RotateIdentityKey(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) {
		t.Fatalf("a rotation inside the lead: %v", err)
	}
	c.nextKeyReady()
	gw.gatewaySigningPass(ctx)
	out, err := gw.RotateIdentityKey(ctx, oldActive.ID)
	if err != nil || out.ActiveKeyID != oldNext.ID || out.NextKeyID == "" || out.NextKeyID == oldNext.ID || len(out.PublishedKeyID) != 3 {
		t.Fatalf("rotation = %+v, %v", out, err)
	}
	again, err := gw.RotateIdentityKey(ctx, oldActive.ID)
	if err != nil || again.ActiveKeyID != out.ActiveKeyID || again.NextKeyID != out.NextKeyID {
		t.Fatalf("a retry rotated again: %+v, %v", again, err)
	}
	doc := jwksOf(t, gw)
	for _, kid := range []string{oldActive.ID, oldNext.ID, out.NextKeyID} {
		if !bytes.Contains(doc, []byte(kid)) {
			t.Fatalf("the JWKS after the rotation has no key %s", kid)
		}
	}
	gw.gatewaySigningPass(ctx)
	tok, err := c.sign()
	if err != nil || tok.KeyID != oldNext.ID {
		t.Fatalf("the token after the rotation: %+v, %v", tok, err)
	}
	// Past its two hours the old key leaves the JWKS; the others stay.
	gw.identity.now = func() time.Time { return time.Now().Add(cloudidentity.RetiredKeyPublishedFor + time.Minute) }
	if later := jwksOf(t, gw); bytes.Contains(later, []byte(oldActive.ID)) || !bytes.Contains(later, []byte(oldNext.ID)) {
		t.Fatalf("the JWKS two hours on: %s", later)
	}
	gw.identity.now = nil

	// The Secret goes back to the copy from before the rotation: the
	// rotation route waits for the pass, which moves past it.
	c.secret.set(func(f *signerSecret) { f.data = older })
	if _, err := gw.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("a rotation of a rolled-back Secret: %v", err)
	}
	if got := jwksOf(t, gw); !bytes.Equal(got, doc) {
		t.Fatalf("the JWKS went back with the Secret before a pass:\n%s\n%s", doc, got)
	}
}

// A gateway of this version with identity off (SB_IDENTITY_ISSUER_URL
// unset, so UseGatewaySignerSecret keeps no identity keys) takes a ring
// promote. The rekey is owed in the Secret; the worker's tokens keep
// coming from the active key; the customer's rotation waits; and the
// next pass of the gateway that keeps the keys puts a new next key in,
// so the next key the earlier ring key could open leaves the JWKS
// (#2051 review F1).
func TestIdentityRekeyOwedByAnIdentityOffGateway(t *testing.T) {
	c := newIdentityCell(t)
	on := c.gateway("gw-on")
	off := c.remoteCell.gateway("gw-off")
	if err := off.UseGatewaySignerSecret(c.kube, "aerolvm", "c-gateway-signer"); err != nil {
		t.Fatal(err)
	}
	c.st.setGateways(on, off)
	ctx := context.Background()
	on.gatewaySigningPass(ctx)
	first, _ := c.secretIdentity()
	oldNext, _ := first.State.IdentityKeys.Pending()

	ids := c.ring.KeyIDs()
	if err := c.ring.SetRing([]secrets.RingKey{{ID: ids[0]}, {ID: ids[0] + 1, Key: bytes.Repeat([]byte{5}, 32), Current: true}}); err != nil {
		t.Fatal(err)
	}
	off.gatewaySigningPass(ctx)
	owed, _ := c.secretIdentity()
	if next, _ := owed.State.IdentityKeys.Pending(); !owed.State.IdentityRekey || next.ID != oldNext.ID || owed.State.Generation <= first.State.Generation {
		t.Fatalf("after the promote: rekey %t, next %s (was %s), generation %d", owed.State.IdentityRekey, next.ID, oldNext.ID, owed.State.Generation)
	}
	if _, err := c.sign(); err != nil {
		t.Fatalf("a token while the rekey is owed: %v", err)
	}
	// The gateway with identity off now holds the identity keys too (its
	// signer read the Secret), yet it is no issuer: no JWKS, no rotation,
	// and a sign call sends the worker on to another gateway.
	if _, err := off.IdentityJWKS(ctx); !errors.Is(err, ErrIdentityDisabled) {
		t.Fatalf("the JWKS at a gateway with identity off: %v", err)
	}
	if _, err := off.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityDisabled) {
		t.Fatalf("a rotation at a gateway with identity off: %v", err)
	}
	if _, err := off.SignIdentityTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, cluster.IdentityTokenSignRequest{SandboxID: "sb-1"}); !errors.Is(err, errGatewayIdentityOff) {
		t.Fatalf("a sign call at a gateway with identity off: %v", err)
	}
	if _, err := on.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("a rotation while the rekey is owed: %v", err)
	}

	on.gatewaySigningPass(ctx)
	done, _ := c.secretIdentity()
	next, ok := done.State.IdentityKeys.Pending()
	if done.State.IdentityRekey || !ok || next.ID == oldNext.ID || done.State.IdentityAutoPromote != next.ID {
		t.Fatalf("after the rekey: rekey %t, next %s (was %s), promote %q", done.State.IdentityRekey, next.ID, oldNext.ID, done.State.IdentityAutoPromote)
	}
	if doc := jwksOf(t, on); bytes.Contains(doc, []byte(oldNext.ID)) || !bytes.Contains(doc, []byte(next.ID)) {
		t.Fatalf("the JWKS after the rekey: %s", doc)
	}
	if _, err := c.sign(); err != nil {
		t.Fatalf("a token after the rekey: %v", err)
	}
}

// Every gateway replaced, with the link up or cut: the new gateways read
// the same Secret and serve the same JWKS, byte for byte. With the link
// up they sign with the same key; with it cut they sign nothing.
func TestAllIdentityGatewaysReplaced(t *testing.T) {
	c := newIdentityCell(t)
	first := c.gateway("gw-1")
	c.st.setGateways(first)
	ctx := context.Background()
	first.gatewaySigningPass(ctx)
	want := jwksOf(t, first)
	tok, err := c.sign()
	if err != nil {
		t.Fatal(err)
	}
	for _, linkDown := range []bool{false, true} {
		c.st.setLinkDown(linkDown)
		a, b := c.gateway("gw-a"), c.gateway("gw-b")
		c.st.setGateways(a, b)
		a.gatewaySigningPass(ctx)
		b.gatewaySigningPass(ctx)
		for _, g := range []*Service{a, b} {
			if got := jwksOf(t, g); !bytes.Equal(got, want) {
				t.Fatalf("link down %t: the JWKS changed:\n%s\n%s", linkDown, want, got)
			}
		}
		// A gateway reads a sandbox's owner from the leader, so it signs
		// only with the link up; the JWKS does not need the link.
		again, err := c.sign()
		switch {
		case linkDown && (!errors.Is(err, errIdentitySign) || !strings.Contains(err.Error(), "owner could not be read")):
			t.Fatalf("signed with the link cut: %v", err)
		case !linkDown && (err != nil || again.KeyID != tok.KeyID):
			t.Fatalf("sign %+v, %v", again, err)
		}
	}
}

// The gateway JWKS needs a fresh read of the Secret, and a key set to
// serve; a gateway that does not keep the identity keys serves none.
func TestGatewayIdentityJWKSRefusals(t *testing.T) {
	c := newIdentityCell(t)
	ctx := context.Background()
	gw := c.gateway("gw-1")
	if _, err := gw.IdentityJWKS(ctx); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("before the first pass: %v", err)
	}
	if _, err := gw.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("a rotation before the first pass: %v", err)
	}
	// A signer without identity: a state with no identity keys.
	bare := c.remoteCell.gateway("gw-bare")
	bare.cfg.IdentityIssuerURL = testIssuer
	bare.gatewaySigningPass(ctx)
	if _, err := bare.IdentityJWKS(ctx); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("no identity keys: %v", err)
	}
	if _, err := bare.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("a rotation with identity off at the signer: %v", err)
	}
}

// UseGatewaySignerSecret turns identity on at the signer on an issuer,
// with the configured lead, and refuses a lead outside the bounds.
func TestUseGatewaySignerSecretIdentity(t *testing.T) {
	c := newIdentityCell(t)
	g, _, _ := testTokenService(t, time.Hour)
	g.cipher = c.ring
	g.cfg = config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true,
		SandboxTokenMaxTTL: time.Hour, IdentityIssuerURL: testIssuer, IdentityKeyLead: cloudidentity.MinNextKeyLead}
	g.AttachCluster(&cellView{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), st: c.st})
	if err := g.UseGatewaySignerSecret(c.kube, "aerolvm", "c-gateway-signer"); err != nil {
		t.Fatal(err)
	}
	g.gatewaySigningPass(context.Background())
	if _, err := g.IdentityJWKS(context.Background()); err != nil {
		t.Fatalf("the JWKS of a signer set up on an issuer: %v", err)
	}
	g.cfg.IdentityKeyLead = time.Minute
	if err := g.UseGatewaySignerSecret(c.kube, "aerolvm", "c-gateway-signer"); err == nil {
		t.Fatal("a lead under the bound")
	}
}

package service

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// tokenCell is a node's cluster that also writes API tokens to the cell,
// as cluster.Agent does: fail answers the writes in turn (nil stores the
// record), and every write is kept. onWrite, when set, runs in each write.
type tokenCell struct {
	*cellIDView
	mu      sync.Mutex
	writes  []cluster.APITokenWriteRequest
	fail    []error
	onWrite func()
	records map[string]identity.TokenRecord // what the node's gated lookup finds
	stale   bool                            // the mirror's copy is not current
}

// LookupToken plays the node's token mirror behind its record gate.
func (c *tokenCell) LookupToken(id string) (identity.TokenRecord, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[id]
	return rec, ok, !c.stale
}

func (c *tokenCell) WriteAPIToken(_ context.Context, req cluster.APITokenWriteRequest) (cluster.APITokenWriteResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, req)
	if c.onWrite != nil {
		c.onWrite()
	}
	if len(c.fail) > 0 {
		err := c.fail[0]
		c.fail = c.fail[1:]
		if err != nil {
			return cluster.APITokenWriteResponse{}, err
		}
	}
	rec := req.Token
	rec.Version = uint64(len(c.writes))
	return cluster.APITokenWriteResponse{Token: rec}, nil
}

func (c *tokenCell) ListAPITokens(context.Context) ([]identity.TokenRecord, error) { return nil, nil }

func (c *tokenCell) sent() []cluster.APITokenWriteRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]cluster.APITokenWriteRequest(nil), c.writes...)
}

func (c *tokenCell) failNext(errs ...error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fail = errs
}

func newTokenCell(id string, st *cellState, cells ...string) *tokenCell {
	return &tokenCell{cellIDView: &cellIDView{cellView: &cellView{Noop: cluster.NewNoop(id, "http://"+id, ""), st: st}, cells: cells}}
}

// tokenGateway is a signer gateway of rc that writes tokens to the cell,
// with the Secret's first state written.
func tokenGateway(t *testing.T, rc *remoteCell, id string, cells ...string) (*Service, *tokenCell) {
	t.Helper()
	gw := rc.gateway(id)
	tc := newTokenCell(id, rc.st, cells...)
	gw.AttachCluster(tc)
	rc.st.setGateways(gw)
	gw.gatewaySigningPass(context.Background())
	if _, _, err := gw.gatewaySigner().ApprovalSigner(); err != nil {
		t.Fatalf("the gateway does not sign: %v", err)
	}
	return gw, tc
}

// secretState is the signer Secret's state now.
func (rc *remoteCell) secretState() gatewaysigner.State {
	rc.t.Helper()
	st, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		rc.t.Fatal(err)
	}
	l, err := st.Load(context.Background())
	if err != nil {
		rc.t.Fatal(err)
	}
	return l.State
}

func (rc *remoteCell) secretWrites() int {
	rc.secret.mu.Lock()
	defer rc.secret.mu.Unlock()
	return rc.secret.version
}

// oidcCtx is a customer's admin, signed in.
func oidcCtx(id string) context.Context {
	return controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Role: controlplane.RoleAdmin, Principal: controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: id, Name: "alice"}})
}

func gatewayTokenRequest() models.CreateAPITokenRequest {
	return models.CreateAPITokenRequest{Name: "ci", Role: "runner", Team: "payments", ExpiresIn: "30d"}
}

// On a remote cell a gateway makes the token: the secret is minted here
// and answered once; the Secret counts the token before the record goes
// out; the record is signed for this node's first cell id, and a worker
// checks it under the approval keys it reads. A create moves no revoked
// version. A customer's API token may create one too.
func TestGatewayMakesAPITokens(t *testing.T) {
	rc := newRemoteCell(t)
	rc.worker.AttachCluster(newTokenCell("wkr-1", rc.st, "cell-a"))
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a", "cell-b")
	before := rc.secretState()
	created, err := gw.CreateAPIToken(oidcCtx("oidc:corp:alice"), gatewayTokenRequest())
	if err != nil {
		t.Fatal(err)
	}
	sent := cell.sent()
	if len(sent) != 1 || sent[0].Delete || sent[0].Token.ID != created.ID || len(sent[0].Token.Signed) == 0 {
		t.Fatalf("the cell got %+v", sent)
	}
	rec := sent[0].Token
	tok, err := identitywire.ParseAPIToken(created.Token)
	if hash := tok.SecretHash(); err != nil || tok.ID != created.ID || string(hash[:]) != string(rec.SecretHash) {
		t.Fatalf("the answered secret is not the record's: %v", err)
	}
	if created.CreatedBy != "oidc:corp:alice" || created.Role != "runner" || created.Team != "payments" ||
		rec.ExpiresAt.Sub(rec.CreatedAt) != 30*24*time.Hour {
		t.Fatalf("created = %+v, record %+v", created, rec)
	}
	k := rc.worker.tokenRecordKeys()
	k.RefreshApprovalKeys()
	ks, _, ok := k.ApprovalKeys()
	if !ok {
		t.Fatal("the worker holds no approval key")
	}
	if _, err := identity.VerifyTokenRecord(ks, "cell-a", rec, rec.Signed); err != nil {
		t.Fatalf("the worker refuses the gateway's record: %v", err)
	}
	if _, err := identity.VerifyTokenRecord(ks, "cell-b", rec, rec.Signed); !errors.Is(err, identity.ErrTokenRecordOtherCell) {
		t.Fatalf("signed for the second cell id too: %v", err)
	}
	after := rc.secretState()
	if after.Made[created.ID] != rec.ExpiresAt.Unix() || after.RevokedHead() != before.RevokedHead() || after.Generation != before.Generation+1 {
		t.Fatalf("the Secret after the create: made %v, head %+v, generation %d", after.Made, after.RevokedHead(), after.Generation)
	}
	byToken := controlplane.ContextWithAccess(context.Background(),
		controlplane.TokenAccess("tok_aaaaaaaaaaaa", "admin-ci", controlplane.RoleAdmin, controlplane.FleetTeam, time.Now().Add(time.Hour)))
	req := gatewayTokenRequest()
	req.Name = "ci-2"
	if created, err := gw.CreateAPIToken(byToken, req); err != nil || created.CreatedBy != "tok_aaaaaaaaaaaa" {
		t.Fatalf("a create by a customer's API token: %+v, %v", created, err)
	}
}

// What a gateway refuses, before it writes anything: a caller that is
// not the customer's own, the cell's own tokens, a life past a year, a
// creator id no signed record holds, and a node with no cell id. A
// remote worker answers create_at_gateway. Each refusal is counted.
func TestGatewayTokenRefusals(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	cfg := gw.cfg
	cfg.TokenMaxTTL = 2 * 365 * 24 * time.Hour
	gw.useConfig(cfg)
	noCell, _ := tokenGateway(t, rc, "gw-2")
	customer := oidcCtx("oidc:corp:alice")
	with := func(f func(*models.CreateAPITokenRequest)) models.CreateAPITokenRequest {
		r := gatewayTokenRequest()
		f(&r)
		return r
	}
	asAccess := func(a controlplane.Access) context.Context {
		return controlplane.ContextWithAccess(context.Background(), a)
	}
	later := time.Now().Add(time.Hour)
	for name, tc := range map[string]struct {
		node    *Service
		ctx     context.Context
		req     models.CreateAPITokenRequest
		want    error
		counted string
	}{
		"the admin token":           {gw, asAccess(controlplane.OperatorAccess()), gatewayTokenRequest(), ErrAPITokenGatewayCaller, "caller"},
		"a fleet ticket":            {gw, asAccess(controlplane.FleetTicketAccess(controlplane.FleetTicketCall{ID: "ab", Actor: "x"}, later)), gatewayTokenRequest(), ErrAPITokenGatewayCaller, "caller"},
		"a node":                    {gw, asAccess(controlplane.NodeAccess("gw-9", "ingress")), gatewayTokenRequest(), ErrAPITokenGatewayCaller, "caller"},
		"the operator's own token":  {gw, asAccess(controlplane.TokenAccess("tok_aaaaaaaaaaaa", identitywire.OperatorTokenPrefix+"a", controlplane.RoleAdmin, controlplane.FleetTeam, later)), gatewayTokenRequest(), ErrAPITokenGatewayCaller, "caller"},
		"a Kubernetes user":         {gw, asAccess(controlplane.Access{Role: controlplane.RoleAdmin, Principal: controlplane.Principal{Kind: controlplane.PrincipalKubernetes, ID: "kubernetes:bob"}}), gatewayTokenRequest(), ErrAPITokenGatewayCaller, "caller"},
		"no caller":                 {gw, context.Background(), gatewayTokenRequest(), ErrAPITokenGatewayCaller, "caller"},
		"an enrollment token":       {gw, customer, with(func(r *models.CreateAPITokenRequest) { r.Role, r.Team = "enrollment", "*" }), ErrAPITokenCellOnly, "cell_only"},
		"an operator token's name":  {gw, customer, with(func(r *models.CreateAPITokenRequest) { r.Name = identitywire.OperatorTokenPrefix + "next" }), ErrAPITokenCellOnly, "cell_only"},
		"a life past a year":        {gw, customer, with(func(r *models.CreateAPITokenRequest) { r.ExpiresIn = "400d" }), ErrAPITokenInvalid, ""},
		"a bad name":                {gw, customer, with(func(r *models.CreateAPITokenRequest) { r.Name = "a b" }), ErrAPITokenInvalid, ""},
		"a creator id with a bidi":  {gw, oidcCtx("oidc:corp:\u202eecila"), gatewayTokenRequest(), ErrAPITokenInvalid, ""},
		"a creator id over the cap": {gw, oidcCtx("oidc:corp:" + strings.Repeat("a", identity.MaxCreatedByLen)), gatewayTokenRequest(), ErrAPITokenInvalid, ""},
		"no cell id":                {noCell, customer, gatewayTokenRequest(), ErrAPITokenSigningUnavailable, "signer"},
		"a remote worker":           {rc.worker, customer, gatewayTokenRequest(), ErrAPITokenCreateAtGateway, ""},
	} {
		writes, count := rc.secretWrites(), mapCount(gatewayTokenCreatesRefused, tc.counted)
		if _, err := tc.node.CreateAPIToken(tc.ctx, tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if rc.secretWrites() != writes || len(cell.sent()) != 0 {
			t.Errorf("%s: %d Secret writes, %d sent to the cell", name, rc.secretWrites()-writes, len(cell.sent()))
		}
		if tc.counted != "" && mapCount(gatewayTokenCreatesRefused, tc.counted) != count+1 {
			t.Errorf("%s: not counted as %s", name, tc.counted)
		}
	}
	// A year is the most.
	if _, err := gw.CreateAPIToken(customer, with(func(r *models.CreateAPITokenRequest) { r.ExpiresIn = "365d" })); err != nil {
		t.Fatalf("a year: %v", err)
	}
}

// The Secret first, then the record. A create the cell refused for
// certain comes off the count; one whose outcome is unknown stays, since
// the token may exist. An id that collides is minted again, and the first
// comes off.
func TestGatewayTokenFailureRule(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	customer := oidcCtx("oidc:corp:alice")
	last := func() string {
		sent := cell.sent()
		return sent[len(sent)-1].Token.ID
	}
	cellLimit := mapCount(gatewayTokenCreatesRefused, "cell_limit")
	for name, tc := range map[string]struct {
		fail    []error
		want    error
		counted bool
	}{
		"a name taken":       {[]error{cluster.ErrAPITokenNameTaken}, ErrAPITokenNameTaken, false},
		"a record refused":   {[]error{cluster.ErrAPITokenWriterRefused}, ErrAPITokenInvalid, false},
		"an older cell":      {[]error{cluster.ErrClusterVersion}, ErrAPITokenClusterVersion, false},
		"an unknown outcome": {[]error{errors.New("the link broke mid-write")}, ErrAPITokensUnavailable, true},
		"ids that collide":   {[]error{cluster.ErrAPITokenIDTaken, cluster.ErrAPITokenIDTaken, cluster.ErrAPITokenIDTaken}, ErrAPITokenSigningUnavailable, false},
		// #2099 review P3-19: the cell's own cap, counted as cell_limit.
		"the cell's cap": {[]error{cluster.ErrAPITokenSignedLimit}, ErrAPITokenCreateLimit, false},
	} {
		cell.failNext(tc.fail...)
		_, err := gw.CreateAPIToken(customer, gatewayTokenRequest())
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		if _, held := rc.secretState().Made[last()]; held != tc.counted {
			t.Errorf("%s: still counted %v", name, held)
		}
	}
	if got := mapCount(gatewayTokenCreatesRefused, "cell_limit"); got != cellLimit+1 {
		t.Errorf("the cell's cap counted %d times", got-cellLimit)
	}
	cell.failNext(cluster.ErrAPITokenIDTaken)
	n := len(cell.sent())
	created, err := gw.CreateAPIToken(customer, models.CreateAPITokenRequest{Name: "ci-2", Role: "runner", Team: "payments", ExpiresIn: "30d"})
	sent := cell.sent()
	if err != nil || len(sent) != n+2 || created.ID != sent[n+1].Token.ID {
		t.Fatalf("after one collision: %+v, %v, %d writes", created, err, len(sent)-n)
	}
	made := rc.secretState().Made
	if _, first := made[sent[n].Token.ID]; first || made[created.ID] == 0 {
		t.Fatalf("made after a collision: %v", made)
	}
	// An id the Secret already counts is minted again before anything goes
	// to the cell: the cell may hold that token.
	same, other := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{9}, 64)
	gw.apiTokenEntropy = bytes.NewReader(slices.Concat(same, same, other))
	first, err := gw.CreateAPIToken(customer, models.CreateAPITokenRequest{Name: "ci-3", Role: "runner", Team: "payments", ExpiresIn: "30d"})
	if err != nil {
		t.Fatal(err)
	}
	n = len(cell.sent())
	second, err := gw.CreateAPIToken(customer, models.CreateAPITokenRequest{Name: "ci-4", Role: "runner", Team: "payments", ExpiresIn: "30d"})
	if err != nil || second.ID == first.ID || len(cell.sent()) != n+1 {
		t.Fatalf("an id the Secret counts: %+v, %v, %d writes", second, err, len(cell.sent())-n)
	}
	// Taking a token off is best effort: with the Secret down by then, the
	// cell's refusal still answers, and the token stays counted until it
	// expires.
	gw.apiTokenEntropy = nil
	cell.onWrite = func() { rc.secret.set(func(f *signerSecret) { f.down = true }) }
	cell.failNext(cluster.ErrAPITokenNameTaken)
	if _, err := gw.CreateAPIToken(customer, models.CreateAPITokenRequest{Name: "ci-5", Role: "runner", Team: "payments", ExpiresIn: "30d"}); !errors.Is(err, ErrAPITokenNameTaken) {
		t.Fatalf("a refusal the Secret cannot take off: %v", err)
	}
	cell.onWrite = nil
	rc.secret.set(func(f *signerSecret) { f.down = false })
	if _, held := rc.secretState().Made[last()]; !held {
		t.Fatal("a token taken off a Secret that was down")
	}
	// No entropy: nothing is minted, counted or sent.
	gw.apiTokenEntropy = bytes.NewReader(nil)
	writes, n := rc.secretWrites(), len(cell.sent())
	if _, err := gw.CreateAPIToken(customer, models.CreateAPITokenRequest{Name: "ci-6", Role: "runner", Team: "payments", ExpiresIn: "30d"}); err == nil ||
		!strings.Contains(err.Error(), "mint") || rc.secretWrites() != writes || len(cell.sent()) != n {
		t.Fatalf("no entropy: %v", err)
	}
}

// At the create cap a gateway refuses (503 token_create_limit, counted
// and paged) and sends nothing. A Secret it cannot use refuses the same
// way under its own reason.
func TestGatewayTokenCreateLimit(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	ctx := context.Background()
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		t.Fatal(err)
	}
	l, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := l.State
	next.Generation++
	next.Revoked = map[string]int64{}
	exp := time.Now().Add(time.Hour).Unix()
	for i := range gatewaysigner.RevokedCreateLimit {
		next.Revoked[testTokenID(i)] = exp
	}
	if _, err := store.Save(ctx, l, next); err != nil {
		t.Fatal(err)
	}
	gw.gatewaySigningPass(ctx)
	limit := mapCount(gatewayTokenCreatesRefused, "create_limit")
	if _, err := gw.CreateAPIToken(oidcCtx("oidc:corp:alice"), gatewayTokenRequest()); !errors.Is(err, ErrAPITokenCreateLimit) ||
		mapCount(gatewayTokenCreatesRefused, "create_limit") != limit+1 || len(cell.sent()) != 0 {
		t.Fatalf("at the cap: %v, sent %d", err, len(cell.sent()))
	}
	rc.secret.set(func(f *signerSecret) { f.down = true })
	signer := mapCount(gatewayTokenCreatesRefused, "signer")
	if _, err := gw.CreateAPIToken(oidcCtx("oidc:corp:alice"), gatewayTokenRequest()); !errors.Is(err, ErrAPITokenSigningUnavailable) ||
		mapCount(gatewayTokenCreatesRefused, "signer") != signer+1 || len(cell.sent()) != 0 {
		t.Fatalf("a Secret it cannot read: %v, sent %d", err, len(cell.sent()))
	}
}

// A remote cell's servers make only the cell's own tokens: enrollment
// tokens and the operator's. Any other create is create_at_gateway, and
// nothing is written. A flat cluster's server makes every token, as
// before.
func TestRemoteCellServerTokenCreates(t *testing.T) {
	newServer := func(link string) (*Service, *tokenCell) {
		s, _, _ := testTokenService(t, time.Hour)
		s.useConfig(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: link})
		c := newTokenCell("srv-1", &cellState{})
		s.AttachCluster(c)
		return s, c
	}
	admin := controlplane.ContextWithAccess(context.Background(), controlplane.OperatorAccess())
	remote, cell := newServer("127.0.0.1:7443")
	for name, tc := range map[string]struct {
		ctx  context.Context
		req  models.CreateAPITokenRequest
		want error
	}{
		"a customer token":      {admin, gatewayTokenRequest(), ErrAPITokenCreateAtGateway},
		"by a customer sign-in": {oidcCtx("oidc:corp:alice"), gatewayTokenRequest(), ErrAPITokenCreateAtGateway},
		"an enrollment token":   {admin, models.CreateAPITokenRequest{Name: "join", Role: "enrollment", Team: "*", ExpiresIn: "1d"}, nil},
		"the operator's token":  {admin, models.CreateAPITokenRequest{Name: identitywire.OperatorTokenPrefix + "a", Role: "admin", Team: "*", ExpiresIn: "1d"}, nil},
	} {
		n := len(cell.sent())
		_, err := remote.CreateAPIToken(tc.ctx, tc.req)
		if !errors.Is(err, tc.want) || (len(cell.sent()) == n+1) != (tc.want == nil) {
			t.Errorf("%s: %v, %d writes", name, err, len(cell.sent())-n)
		}
	}
	flat, flatCell := newServer("")
	if _, err := flat.CreateAPIToken(admin, gatewayTokenRequest()); err != nil || len(flatCell.sent()) != 1 {
		t.Fatalf("a flat cluster's server: %v", err)
	}
}

// Who sends a token create or revoke on to a server: a worker or gateway
// of a flat cluster. A remote cell's gateway and worker answer it
// themselves, and a server or a single node writes it.
func TestSendsAPITokenWritesToServers(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  config.Config
		want bool
	}{
		"a single node":       {config.Config{}, false},
		"a flat worker":       {config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker}, true},
		"a flat gateway":      {config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress}, true},
		"a server":            {config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, false},
		"a remote gateway":    {config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true}, false},
		"a remote worker":     {config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true}, false},
		"a remote cell's one": {config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "127.0.0.1:7443"}, false},
	} {
		s := &Service{}
		s.useConfig(tc.cfg)
		if got := s.SendsAPITokenWritesToServers(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A revoke at a gateway lists the token in the Secret first, at its own
// expiry, then sends the delete to the cell as itself. The same revoke
// again writes nothing to the Secret and sends the delete again; so does
// one of an id no gateway made, which only the cell can answer. A
// customer's API token may revoke too.
func TestGatewayRevokesAPITokens(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	customer := oidcCtx("oidc:corp:alice")
	created, err := gw.CreateAPIToken(customer, gatewayTokenRequest())
	if err != nil {
		t.Fatal(err)
	}
	exp := rc.secretState().Made[created.ID]
	head := rc.secretState().RevokedHead()
	var listedFirst bool
	cell.onWrite = func() { listedFirst = rc.secretState().Revoked[created.ID] == exp }
	if err := gw.RevokeAPIToken(customer, created.ID); err != nil {
		t.Fatal(err)
	}
	cell.onWrite = nil
	sent := cell.sent()
	if last := sent[len(sent)-1]; !last.Delete || last.ID != created.ID || !listedFirst {
		t.Fatalf("the cell got %+v; listed before the delete: %v", last, listedFirst)
	}
	after := rc.secretState()
	if _, made := after.Made[created.ID]; made || after.Revoked[created.ID] != exp || after.RevokedHead().Version != head.Version+1 {
		t.Fatalf("the Secret after the revoke: made %v, revoked %v, head %+v", after.Made, after.Revoked, after.RevokedHead())
	}
	byToken := controlplane.ContextWithAccess(context.Background(),
		controlplane.TokenAccess("tok_aaaaaaaaaaaa", "admin-ci", controlplane.RoleAdmin, controlplane.FleetTeam, time.Now().Add(time.Hour)))
	for name, id := range map[string]string{"the same revoke again": created.ID, "an id no gateway made": "tok_0123456789ab"} {
		writes, n := rc.secretWrites(), len(cell.sent())
		if err := gw.RevokeAPIToken(byToken, id); err != nil || rc.secretWrites() != writes || len(cell.sent()) != n+1 {
			t.Errorf("%s: %v, %d Secret writes, %d sent", name, err, rc.secretWrites()-writes, len(cell.sent())-n)
		}
	}
}

// What a gateway refuses before it writes anything: a caller that is not
// the customer's own, each counted, and a malformed id. A remote worker
// answers revoke_at_gateway.
func TestGatewayTokenRevokeRefusals(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	created, err := gw.CreateAPIToken(oidcCtx("oidc:corp:alice"), gatewayTokenRequest())
	if err != nil {
		t.Fatal(err)
	}
	asAccess := func(a controlplane.Access) context.Context {
		return controlplane.ContextWithAccess(context.Background(), a)
	}
	later := time.Now().Add(time.Hour)
	for name, tc := range map[string]struct {
		node    *Service
		ctx     context.Context
		id      string
		want    error
		counted string
	}{
		"the admin token":          {gw, asAccess(controlplane.OperatorAccess()), created.ID, ErrAPITokenGatewayCaller, "caller"},
		"a fleet ticket":           {gw, asAccess(controlplane.FleetTicketAccess(controlplane.FleetTicketCall{ID: "ab", Actor: "x"}, later)), created.ID, ErrAPITokenGatewayCaller, "caller"},
		"a node":                   {gw, asAccess(controlplane.NodeAccess("gw-9", "ingress")), created.ID, ErrAPITokenGatewayCaller, "caller"},
		"the operator's own token": {gw, asAccess(controlplane.TokenAccess("tok_aaaaaaaaaaaa", identitywire.OperatorTokenPrefix+"a", controlplane.RoleAdmin, controlplane.FleetTeam, later)), created.ID, ErrAPITokenGatewayCaller, "caller"},
		"a Kubernetes user":        {gw, asAccess(controlplane.Access{Role: controlplane.RoleAdmin, Principal: controlplane.Principal{Kind: controlplane.PrincipalKubernetes, ID: "kubernetes:bob"}}), created.ID, ErrAPITokenGatewayCaller, "caller"},
		"no caller":                {gw, context.Background(), created.ID, ErrAPITokenGatewayCaller, "caller"},
		"a malformed id":           {gw, oidcCtx("oidc:corp:alice"), "tok_", ErrAPITokenInvalid, ""},
		"a remote worker":          {rc.worker, oidcCtx("oidc:corp:alice"), created.ID, ErrAPITokenRevokeAtGateway, ""},
	} {
		writes, n, count := rc.secretWrites(), len(cell.sent()), mapCount(gatewayTokenRevokesRefused, tc.counted)
		if err := tc.node.RevokeAPIToken(tc.ctx, tc.id); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if rc.secretWrites() != writes || len(cell.sent()) != n {
			t.Errorf("%s: %d Secret writes, %d sent to the cell", name, rc.secretWrites()-writes, len(cell.sent())-n)
		}
		if tc.counted != "" && mapCount(gatewayTokenRevokesRefused, tc.counted) != count+1 {
			t.Errorf("%s: not counted as %s", name, tc.counted)
		}
	}
	if _, made := rc.secretState().Made[created.ID]; !made {
		t.Fatal("a refused revoke listed the token")
	}
}

// When a revoke fails: a Secret the gateway cannot write revokes nothing
// and sends nothing. A record the cell holds unsigned is the cell's own
// (403). Once listed, the token stays listed when the cell is down, a
// server refuses the gateway (an older build), or a server will not send
// the revoke to a leader on an older build (503): a retry sends only the
// delete.
func TestGatewayTokenRevokeFailures(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	customer := oidcCtx("oidc:corp:alice")
	made := func(name string) string {
		t.Helper()
		req := gatewayTokenRequest()
		req.Name = name
		created, err := gw.CreateAPIToken(customer, req)
		if err != nil {
			t.Fatal(err)
		}
		return created.ID
	}
	first := made("ci-1")
	rc.secret.set(func(f *signerSecret) { f.down = true })
	n, signer := len(cell.sent()), mapCount(gatewayTokenRevokesRefused, "signer")
	if err := gw.RevokeAPIToken(customer, first); !errors.Is(err, ErrAPITokenRevokeUnavailable) ||
		len(cell.sent()) != n || mapCount(gatewayTokenRevokesRefused, "signer") != signer+1 {
		t.Fatalf("a Secret it cannot write: %v, %d sent", err, len(cell.sent())-n)
	}
	rc.secret.set(func(f *signerSecret) { f.down = false })
	if _, made := rc.secretState().Made[first]; !made {
		t.Fatal("a failed revoke took the token off the made list")
	}
	cellOnly := mapCount(gatewayTokenRevokesRefused, "cell_only")
	writes := rc.secretWrites()
	cell.failNext(cluster.ErrAPITokenCellOwn)
	if err := gw.RevokeAPIToken(customer, "tok_0123456789ab"); !errors.Is(err, ErrAPITokenRevokeCellOnly) ||
		rc.secretWrites() != writes || mapCount(gatewayTokenRevokesRefused, "cell_only") != cellOnly+1 {
		t.Fatalf("the cell's own token: %v, %d Secret writes", err, rc.secretWrites()-writes)
	}
	for name, tc := range map[string]struct {
		fail error
		want string
	}{
		"the cell is down":           {errors.New("the link broke mid-write"), "listed as revoked"},
		"an older server":            {cluster.ErrAPITokenWriterRefused, "upgraded"},
		"a leader on an older build": {cluster.ErrClusterVersion, "upgraded"},
		"an unsigned record it made": {cluster.ErrAPITokenCellOwn, ""},
	} {
		id := made("ci-" + strings.ReplaceAll(name, " ", "-"))
		cell.failNext(tc.fail)
		err := gw.RevokeAPIToken(customer, id)
		if tc.want == "" {
			if !errors.Is(err, ErrAPITokenRevokeCellOnly) {
				t.Errorf("%s: %v", name, err)
			}
		} else if !errors.Is(err, ErrAPITokensUnavailable) || errors.Is(err, ErrAPITokenInvalid) || errors.Is(err, ErrAPITokenClusterVersion) ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, listed := rc.secretState().Revoked[id]; !listed {
			t.Errorf("%s: not listed", name)
		}
		writes, n := rc.secretWrites(), len(cell.sent())
		if err := gw.RevokeAPIToken(customer, id); err != nil || rc.secretWrites() != writes || len(cell.sent()) != n+1 {
			t.Errorf("%s, the retry: %v, %d Secret writes, %d sent", name, err, rc.secretWrites()-writes, len(cell.sent())-n)
		}
	}
}

// A remote cell's servers revoke as before, any token, with no mark: the
// signed-only rule is for a gateway's revoke, which the server that takes
// it marks.
func TestRemoteCellServerTokenRevokes(t *testing.T) {
	s, _, _ := testTokenService(t, time.Hour)
	s.useConfig(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "127.0.0.1:7443"})
	cell := newTokenCell("srv-1", &cellState{})
	s.AttachCluster(cell)
	admin := controlplane.ContextWithAccess(context.Background(), controlplane.OperatorAccess())
	if err := s.RevokeAPIToken(admin, "tok_0123456789ab"); err != nil {
		t.Fatal(err)
	}
	if sent := cell.sent(); len(sent) != 1 || !sent[0].Delete || sent[0].SignedOnly || sent[0].ID != "tok_0123456789ab" {
		t.Fatalf("the cell got %+v", sent)
	}
}

// #2099 P3-42: a token the made list lost (a Secret restore) is listed at
// its record's expiry, as this gateway's record gate reads it, before the
// delete. A record the gate does not take (none, unsigned, or expired)
// lists nothing. Past MaxListed the record is still removed, and the
// caller gets revoked_list_full, counted.
func TestGatewayRevokesALostToken(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	customer := oidcCtx("oidc:corp:alice")
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	signed := func(id string, expires time.Time) identity.TokenRecord {
		return identity.TokenRecord{ID: id, Signed: []byte("sig"), ExpiresAt: expires}
	}
	lost, unsigned, expired := testTokenID(1), testTokenID(2), testTokenID(3)
	cell.records = map[string]identity.TokenRecord{
		lost:     signed(lost, exp),
		unsigned: {ID: unsigned, ExpiresAt: exp},
		expired:  signed(expired, time.Now().Add(-time.Minute)),
	}
	if err := gw.RevokeAPIToken(customer, lost); err != nil {
		t.Fatal(err)
	}
	if got := rc.secretState().Revoked[lost]; got != exp.Unix() {
		t.Fatalf("the lost token is listed at %d, want %d", got, exp.Unix())
	}
	for _, id := range []string{unsigned, expired} {
		writes, n := rc.secretWrites(), len(cell.sent())
		if err := gw.RevokeAPIToken(customer, id); err != nil || rc.secretWrites() != writes || len(cell.sent()) != n+1 {
			t.Errorf("%s: %v, %d Secret writes, %d sent", id, err, rc.secretWrites()-writes, len(cell.sent())-n)
		}
	}
	// The lists at MaxListed: a lost token cannot be listed, but its record
	// still goes.
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		t.Fatal(err)
	}
	l, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next := l.State
	next.Generation++
	next.Revoked = map[string]int64{}
	for i := range gatewaysigner.MaxListed {
		next.Revoked[testTokenID(100+i)] = exp.Unix()
	}
	if _, err := store.Save(context.Background(), l, next); err != nil {
		t.Fatal(err)
	}
	gw.gatewaySigningPass(context.Background())
	another := testTokenID(99)
	cell.records[another] = signed(another, exp)
	n, full := len(cell.sent()), mapCount(gatewayTokenRevokesRefused, "list_full")
	if err := gw.RevokeAPIToken(customer, another); !errors.Is(err, ErrAPITokenRevokedListFull) ||
		mapCount(gatewayTokenRevokesRefused, "list_full") != full+1 {
		t.Fatalf("past the full list: %v", err)
	}
	if sent := cell.sent(); len(sent) != n+1 || !sent[n].Delete || sent[n].ID != another {
		t.Fatalf("the record was not removed: %+v", sent[n:])
	}
	if _, listed := rc.secretState().Revoked[another]; listed {
		t.Fatal("listed past MaxListed")
	}
}

// A gateway that cannot tell "no record" from "not read yet" refuses a
// revoke of a token the gateways never listed (503, counted unchecked):
// it writes nothing and sends no delete, so a lost token's record is not
// removed unlisted (#2110 review P3-48). It cannot tell while its token
// list is stale, or before its signer's first read, when the record gate
// has no keys. A made token, or a record it did read, needs no check.
func TestGatewayRevokeBeforeItCanCheck(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	customer := oidcCtx("oidc:corp:alice")
	req := gatewayTokenRequest()
	made, err := gw.CreateAPIToken(customer, req)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	lost := testTokenID(1)
	cell.records = map[string]identity.TokenRecord{lost: {ID: lost, Signed: []byte("sig"), ExpiresAt: exp}}
	// A gateway whose signer has not read the Secret yet.
	cold := rc.gateway("gw-2")
	coldCell := newTokenCell("gw-2", rc.st, "cell-a")
	cold.AttachCluster(coldCell)
	refused := func(name string, g *Service, c *tokenCell, id string) {
		t.Helper()
		writes, n, count := rc.secretWrites(), len(c.sent()), mapCount(gatewayTokenRevokesRefused, "unchecked")
		if err := g.RevokeAPIToken(customer, id); !errors.Is(err, ErrAPITokenRevokeUnchecked) ||
			rc.secretWrites() != writes || len(c.sent()) != n || mapCount(gatewayTokenRevokesRefused, "unchecked") != count+1 {
			t.Errorf("%s: %v, %d Secret writes, %d sent", name, err, rc.secretWrites()-writes, len(c.sent())-n)
		}
	}
	cell.stale = true
	refused("a stale token list", gw, cell, testTokenID(2))
	// A gateway whose signer has not read the Secret: its gate has no keys,
	// so its read is not checked, though its token list is current. Its
	// signer writes nothing before a pass that knows the cell either, so
	// the revoke stops there, also with nothing written or sent.
	if _, checked := cold.liveSignedTokenExpiry(cold.gatewaySigner(), testTokenID(2)); checked {
		t.Error("a read before the signer's first read counts as checked")
	}
	writes, n := rc.secretWrites(), len(coldCell.sent())
	if err := cold.RevokeAPIToken(customer, testTokenID(2)); !errors.Is(err, ErrAPITokenRevokeUnavailable) || rc.secretWrites() != writes || len(coldCell.sent()) != n {
		t.Errorf("before the signer's first read: %v, %d Secret writes, %d sent", err, rc.secretWrites()-writes, len(coldCell.sent())-n)
	}
	// A record it read stale is still listed at its expiry.
	if err := gw.RevokeAPIToken(customer, lost); err != nil || rc.secretState().Revoked[lost] != exp.Unix() {
		t.Fatalf("a record read from a stale list: %v", err)
	}
	// A made token needs no record.
	n = len(cell.sent())
	if err := gw.RevokeAPIToken(customer, made.ID); err != nil || len(cell.sent()) != n+1 {
		t.Fatalf("a made token: %v", err)
	}
	if _, listed := rc.secretState().Revoked[made.ID]; !listed {
		t.Fatal("the made token is not listed")
	}
	// Current again: an id with no record is sent on, as before.
	cell.stale = false
	n = len(cell.sent())
	if err := gw.RevokeAPIToken(customer, testTokenID(2)); err != nil || len(cell.sent()) != n+1 {
		t.Fatalf("a current list: %v", err)
	}
}

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The cell's sign-in routes as the tests see them: the same rules as the
// FSM's apply (cluster fsm_signin.go applyApproveSignInLocked), on
// cellState.

func (c *cellView) FetchSignIn(context.Context) (cluster.SignInState, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.st.linkDown {
		return cluster.SignInState{}, errLinkDown
	}
	out := cluster.SignInState{Proposals: append([]cluster.SignInProposal(nil), c.st.proposals...)}
	if c.st.signIn != nil {
		f := *c.st.signIn
		out.Current = &f
	}
	return out, nil
}

func (c *cellView) PublishSignInApproval(_ context.Context, w cluster.SignInApproveWrite) (*cluster.SignInFile, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.st.linkDown {
		return nil, errLinkDown
	}
	if c.st.signInPublishErr != nil {
		return nil, c.st.signInPublishErr
	}
	cur := c.st.signIn
	if cur != nil && cur.Version == w.Version && cur.ProposalID == w.ProposalID && bytes.Equal(cur.ContentSHA256, w.ContentSHA256) && bytes.Equal(cur.Approval, w.Approval) {
		f := *cur
		return &f, nil
	}
	stamp := c.st.signInStamp
	if stamp.IsZero() {
		stamp = time.Now()
	}
	content, base := w.Content, w.Version-1
	idx := -1
	if w.ProposalID != "" {
		for i, p := range c.st.proposals {
			if p.ID == w.ProposalID {
				idx = i
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("%w: %s", cluster.ErrSignInUnknown, w.ProposalID)
		}
		p := c.st.proposals[idx]
		if p.ExpiresUnixNano <= stamp.UnixNano() {
			return nil, fmt.Errorf("%w: %s", cluster.ErrSignInExpired, p.ID)
		}
		content, base = p.Content, p.BaseVersion
	}
	var curVersion uint64
	if cur != nil {
		curVersion = cur.Version
	}
	switch {
	case base != curVersion:
		return nil, fmt.Errorf("%w: made against version %d, the current version is %d", cluster.ErrSignInStale, base, curVersion)
	case w.Version != base+1:
		return nil, fmt.Errorf("%w: version %d after base %d", cluster.ErrSignInMismatch, w.Version, base)
	case base == 0 && len(w.BaseSHA256) != 0, base > 0 && len(w.BaseSHA256) == 0:
		return nil, fmt.Errorf("%w: base hash", cluster.ErrSignInMismatch)
	case base > 0 && !bytes.Equal(w.BaseSHA256, cur.ContentSHA256):
		return nil, fmt.Errorf("%w: made against another file at version %d", cluster.ErrSignInStale, base)
	}
	if sum := sha256.Sum256(content); !bytes.Equal(sum[:], w.ContentSHA256) {
		return nil, fmt.Errorf("%w: the content hash differs", cluster.ErrSignInMismatch)
	}
	c.st.signIn = &cluster.SignInFile{Version: w.Version, Content: bytes.Clone(content), ContentSHA256: bytes.Clone(w.ContentSHA256),
		Approval: bytes.Clone(w.Approval), ProposalID: w.ProposalID, AppliedUnixNano: stamp.UnixNano()}
	if idx >= 0 {
		c.st.proposals = append(c.st.proposals[:idx], c.st.proposals[idx+1:]...)
	}
	c.st.signInWrites = append(c.st.signInWrites, w)
	f := *c.st.signIn
	return &f, nil
}

// propose puts a console proposal on the cell, made at created, waiting
// ttl.
func (st *cellState) propose(id string, base uint64, content []byte, created time.Time, ttl time.Duration) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.proposals = append(st.proposals, cluster.SignInProposal{
		ID: id, BaseVersion: base, Content: content, ContentSHA256: sum256(content), Proposer: "aerol:console:ops",
		CreatedUnixNano: created.UnixNano(), ExpiresUnixNano: created.Add(ttl).UnixNano(),
	})
}

func (st *cellState) withdraw(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for i, p := range st.proposals {
		if p.ID == id {
			st.proposals = append(st.proposals[:i], st.proposals[i+1:]...)
			return
		}
	}
}

func (st *cellState) current() *cluster.SignInFile {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.signIn == nil {
		return nil
	}
	f := *st.signIn
	return &f
}

func (st *cellState) setSignInPublishErr(err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.signInPublishErr = err
}

func sum256(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func sumHex(b []byte) string { return hex.EncodeToString(sum256(b)) }

// approvalSink keeps the audit records a gateway writes.
type approvalSink struct {
	mu  sync.Mutex
	evs []SecretAuditEvent
}

func (s *approvalSink) Emit(ev SecretAuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evs = append(s.evs, ev)
}

func (s *approvalSink) approvals() []SecretAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SecretAuditEvent
	for _, ev := range s.evs {
		if ev.Kind == auditlog.KindIdentityApproval {
			out = append(out, ev)
		}
	}
	return out
}

// helmFile is the customer's Helm ConfigMap as a gateway reads it through
// the API.
type helmFile struct {
	mu    sync.Mutex
	raw   []byte
	err   error
	reads int
}

func (h *helmFile) read(context.Context) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reads++
	if h.err != nil {
		return nil, false, h.err
	}
	if h.raw == nil {
		return nil, false, nil
	}
	return bytes.Clone(h.raw), true, nil
}

func (h *helmFile) set(raw []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.raw = raw
}

// approver is a signer gateway that takes approved files, with an audit
// sink, the Helm file and a clock.
type approver struct {
	*approvedNode
	sink *approvalSink
	helm *helmFile
	now  time.Time
}

func (rc *remoteCell) approver(id string, helm *helmFile) *approver {
	rc.t.Helper()
	n := rc.approvedGateway(id)
	ap := &approver{approvedNode: n, sink: &approvalSink{}, helm: helm, now: time.Now()}
	n.svc.secretAudit = ap.sink
	clock := func() time.Time { return ap.now }
	n.svc.serverSigning.now = clock
	m := n.svc.gatewayMirror()
	m.mu.Lock()
	m.now = clock
	m.mu.Unlock()
	if helm != nil {
		n.svc.UseIdentityConfigMap(helm.read)
	}
	return ap
}

// signingPass is the gateway's whole signing pass: keys, sources, then its
// approvals.
func (ap *approver) signingPass() {
	ap.svc.gatewaySigningPass(context.Background())
}

func (ap *approver) floor(t *testing.T) gatewaysigner.IdentityFloor {
	t.Helper()
	f, ok := ap.svc.gatewaySigner().IdentityFloor()
	if !ok {
		t.Fatal("the gateway has not read its Secret")
	}
	return f
}

// approveReq is what the admin read.
func approveReq(base uint64, content []byte) models.SignInApproveRequest {
	return models.SignInApproveRequest{BaseVersion: base, ContentSHA256: sumHex(content)}
}

// started is a gateway on a fresh cell that answered "none": the Helm file
// in force, version 0.
func started(t *testing.T, rc *remoteCell, id string, helm *helmFile) *approver {
	t.Helper()
	ap := rc.approver(id, helm)
	ap.pass(context.Background())
	if ap.w.Waiting() {
		t.Fatalf("%s waits on a fresh cell", id)
	}
	return ap
}

// Only the customer's own admin reaches the approval routes: every caller
// of the cell's or Aerol's is refused, and every node but a split cell's
// signer gateway answers that it serves none.
func TestSignInApprovalCallers(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	rc.st.propose("sip_1", 0, identityDoc("One"), time.Now(), time.Hour)
	with := func(a controlplane.Access) context.Context {
		return controlplane.ContextWithAccess(context.Background(), a)
	}
	admin := controlplane.RoleAdmin
	refused := map[string]context.Context{
		"no caller":               context.Background(),
		"the operator token":      with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator"}}),
		"an operator-named token": with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_op", Name: identitywire.OperatorTokenPrefix + "cell-a"}}),
		"a node":                  with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalNode, ID: "node:srv-1"}}),
		"a fleet ticket":          with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "ticket:1"}}),
		"the control plane":       with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalControlPlane, ID: "controlplane:aerol"}}),
		"a Kubernetes user":       with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalKubernetes, ID: "k8s:admin"}}),
		"a background loop":       controlplane.ContextWithSystemCaller(context.Background(), "reconcile"),
	}
	allowed := map[string]context.Context{
		"an admin signed in": oidcCtx("oidc:corp:alice"),
		"an API token":       with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "ci"}}),
	}
	calls := func(svc *Service, ctx context.Context) map[string]error {
		_, e1 := svc.ListSignInProposals(ctx)
		_, e2 := svc.SignInProposal(ctx, "sip_1")
		_, e3 := svc.SignInFile(ctx)
		_, e4 := svc.SignInHelm(ctx)
		_, e5 := svc.ApproveSignInProposal(ctx, "sip_1", models.SignInApproveRequest{BaseVersion: 0, ContentSHA256: "00"})
		_, e6 := svc.ApproveSignInHelm(ctx, models.SignInApproveRequest{ContentSHA256: "00"})
		return map[string]error{"list": e1, "show": e2, "file": e3, "helm": e4, "approve": e5, "approve helm": e6}
	}
	for who, ctx := range refused {
		for call, err := range calls(gw.svc, ctx) {
			if !errors.Is(err, ErrSignInApproverCaller) {
				t.Errorf("%s, %s: %v, want refused", who, call, err)
			}
		}
	}
	for who, ctx := range allowed {
		for call, err := range calls(gw.svc, ctx) {
			if errors.Is(err, ErrSignInApproverCaller) || errors.Is(err, ErrSignInApprovalsOff) {
				t.Errorf("%s, %s: %v, want let through", who, call, err)
			}
		}
	}
	if rc.st.current() != nil || len(gw.sink.approvals()) != 0 {
		t.Fatal("a refused or bad call approved something")
	}
	// A worker, a gateway that takes no approved files, and a node that
	// is no split cell's serve none.
	worker := rc.approvedWorker()
	plain := rc.gateway("gw-plain")
	single, _, _ := testTokenService(t, time.Hour)
	for name, svc := range map[string]*Service{"a worker": worker.svc, "a gateway with identity off": plain, "a single node": single} {
		for call, err := range calls(svc, oidcCtx("oidc:corp:alice")) {
			if !errors.Is(err, ErrSignInApprovalsOff) {
				t.Errorf("%s, %s: %v, want none served", name, call, err)
			}
		}
	}
}

// The approve flow: the admin names the base and the bytes they read; the
// gateway checks, signs, writes its Secret, then the cell, and uses the
// version at once. The record names who approved which version and what
// changed.
func TestApproveSignInProposal(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	// A display name is a label, so the change shown is the audience.
	one := []byte(strings.Replace(string(identityDoc("One")), "audiences: [cli]", "audiences: [cli, web]", 1))
	rc.st.propose("sip_1", 0, one, gw.now.Add(-time.Hour), cluster.SignInProposalTTL)

	list, err := gw.svc.ListSignInProposals(ctx)
	if err != nil || len(list.Proposals) != 1 || list.Proposals[0].Status != models.SignInProposalPending || list.File.Version != 0 || list.File.Source != "install" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	show, err := gw.svc.SignInProposal(ctx, "sip_1")
	if err != nil || show.Content != string(one) || failed(show.Checks) || len(show.Changes) == 0 {
		t.Fatalf("show = %+v, %v", show, err)
	}
	if c := strings.Join(show.Changes, "\n"); !strings.Contains(c, "- issuer corp url=\"https://idp.example.com\" audiences=[\"cli\"]") || !strings.Contains(c, "+ issuer corp url=\"https://idp.example.com\" audiences=[\"cli\" \"web\"]") {
		t.Fatalf("changes %q", show.Changes)
	}

	// Every member can check a record's caller: it is written.
	gw.svc.AttachCluster(&callerGateOpen{gw.svc.Cluster().(*cellIDView)})
	out, err := gw.svc.ApproveSignInProposal(ctx, "sip_1", approveReq(0, one))
	if err != nil || !out.Taken || out.Version != 1 || out.ApprovedAt == nil {
		t.Fatalf("approve = %+v, %v", out, err)
	}
	if f := gw.floor(t); f.Version != 1 || !bytes.Equal(f.ContentSHA256, sum256(one)) {
		t.Fatalf("Secret floor = %d", f.Version)
	}
	if cur := rc.st.current(); cur == nil || cur.Version != 1 || cur.ProposalID != "sip_1" {
		t.Fatalf("the cell holds %+v", cur)
	}
	if inForce(gw.approvedNode) != "One" {
		t.Fatalf("the gateway uses %q, want the approved version at once", inForce(gw.approvedNode))
	}
	recs := gw.sink.approvals()
	if len(recs) != 1 {
		t.Fatalf("%d approval records", len(recs))
	}
	r := recs[0]
	if r.Result != secretAuditResultSuccess || r.Reason != "approved:console" || r.Caller == nil || r.Caller.Kind != "oidc" || r.Caller.ID != "oidc:corp:alice" ||
		!strings.Contains(r.Ref, `identity-file/v1 base=v0 source=console by=oidc:corp:alice by_kind=oidc by_name="alice" proposal=sip_1`) ||
		r.IdentityConfig == nil || r.IdentityConfig.NewHash != sumHex(one) || r.IdentityConfig.OldHash != "" || len(r.IdentityConfig.IssuersAdded) == 0 {
		t.Fatalf("record %+v %+v", r, r.IdentityConfig)
	}
	file, err := gw.svc.SignInFile(ctx)
	if err != nil || file.Version != 1 || file.Source != "console" || file.Approver != "oidc:corp:alice" || file.ApprovedAt == nil || file.Pending != nil {
		t.Fatalf("file = %+v, %v", file, err)
	}

	// Approved already: the cell no longer holds it.
	if _, err := gw.svc.ApproveSignInProposal(ctx, "sip_1", approveReq(0, one)); !errors.Is(err, ErrSignInProposalNotFound) {
		t.Fatalf("approve again: %v", err)
	}
	if _, err := gw.svc.SignInProposal(ctx, "sip_x"); !errors.Is(err, ErrSignInProposalNotFound) {
		t.Fatalf("show unknown: %v", err)
	}
	// The next one is made against version 1, with its base hash.
	two := identityDoc("Two")
	rc.st.propose("sip_2", 1, two, gw.now, time.Hour)
	if out, err := gw.svc.ApproveSignInProposal(ctx, "sip_2", approveReq(1, two)); err != nil || !out.Taken || out.Version != 2 {
		t.Fatalf("approve on version 1 = %+v, %v", out, err)
	}
	if w := rc.st.signInWrites[1]; !bytes.Equal(w.BaseSHA256, sum256(one)) {
		t.Fatal("the second approval names no base hash")
	}
	if r := gw.sink.approvals()[1]; r.IdentityConfig.OldHash != sumHex(one) || !strings.Contains(r.Ref, "base=v1") {
		t.Fatalf("second record %+v", r)
	}
}

// Every check, as words: the base, what the admin read, the expiry, the
// parse and the jwks_file rule. Any FAIL approves nothing.
func TestSignInApprovalChecks(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	jwks := []byte(strings.Replace(string(one), "audiences: [cli]\n", "audiences: [cli]\n    jwks_file: keys.json\n", 1))
	if _, err := identity.Parse(jwks); err != nil {
		t.Fatalf("the jwks_file file does not parse: %v", err)
	}
	now := gw.now
	rc.st.propose("p_base", 3, one, now, time.Hour)
	rc.st.propose("p_old", 0, one, now.Add(-cluster.SignInProposalTTL-time.Minute), cluster.SignInProposalTTL)
	rc.st.propose("p_long", 0, one, now, cluster.SignInProposalTTL+time.Hour)
	rc.st.propose("p_parse", 0, []byte("version: 1\nissuers: [\n"), now, time.Hour)
	rc.st.propose("p_jwks", 0, jwks, now, time.Hour)
	rc.st.propose("p_ok", 0, one, now, time.Hour)
	for _, tc := range []struct {
		id   string
		req  models.SignInApproveRequest
		fail string
	}{
		{"p_base", approveReq(3, one), "made against version 3; this gateway uses version 0"},
		{"p_ok", approveReq(2, one), "you read it against version 2"},
		{"p_ok", approveReq(0, two()), "the file changed since you read it"},
		{"p_old", approveReq(0, one), "it expired at"},
		{"p_long", approveReq(0, one), "after it was made; the most is 72h0m0s"},
		{"p_parse", approveReq(0, []byte("version: 1\nissuers: [\n")), "the file does not parse"},
		{"p_jwks", approveReq(0, jwks), "issuer corp adds or changes a jwks_file"},
	} {
		out, err := gw.svc.ApproveSignInProposal(ctx, tc.id, tc.req)
		if !errors.Is(err, ErrSignInApprovalChecks) || !strings.Contains(firstFail(out.Checks), tc.fail) {
			t.Errorf("%s: %v, first FAIL %q, want %q", tc.id, err, firstFail(out.Checks), tc.fail)
		}
	}
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p_ok", models.SignInApproveRequest{ContentSHA256: "not hex"}); !errors.Is(err, ErrSignInApprovalInvalid) {
		t.Fatalf("a bad hash: %v", err)
	}
	if rc.st.current() != nil || gw.floor(t).Version != 0 || len(gw.sink.approvals()) != 0 {
		t.Fatal("a failed check approved something")
	}
	// The list says which can be approved.
	list, _ := gw.svc.ListSignInProposals(ctx)
	status := map[string]string{}
	for _, p := range list.Proposals {
		status[p.ID] = p.Status
	}
	want := map[string]string{"p_base": "stale", "p_old": "expired", "p_long": "expired", "p_parse": "pending", "p_jwks": "pending", "p_ok": "pending"}
	for id, s := range want {
		if status[id] != s {
			t.Errorf("%s status %q, want %q", id, status[id], s)
		}
	}
	// The passing one has every check PASS.
	show, _ := gw.svc.SignInProposal(ctx, "p_ok")
	for _, c := range show.Checks {
		if !c.Pass {
			t.Fatalf("p_ok check %q", c.Text)
		}
	}
}

func two() []byte { return identityDoc("Two") }

// An approval of an older proposal after a newer one is refused, and two
// gateways approving at once meet at the Secret: one wins, the other is
// stale and writes nothing.
func TestSignInApprovalRace(t *testing.T) {
	rc := newRemoteCell(t)
	g1 := started(t, rc, "gw-1", nil)
	g2 := started(t, rc, "gw-2", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one, two := identityDoc("One"), identityDoc("Two")
	rc.st.propose("p1", 0, one, g1.now, time.Hour)
	rc.st.propose("p2", 0, two, g1.now, time.Hour)
	if out, err := g1.svc.ApproveSignInProposal(ctx, "p2", approveReq(0, two)); err != nil || !out.Taken {
		t.Fatalf("approve p2: %+v, %v", out, err)
	}
	// g1 uses version 1 now, so p1 (base 0) fails its base check there.
	if _, err := g1.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); !errors.Is(err, ErrSignInApprovalChecks) {
		t.Fatalf("p1 after p2 at the same gateway: %v", err)
	}
	// g2 has not read the cell since: its base is still 0, so only the
	// Secret's write stops it.
	writes := rc.secretWrites()
	if _, err := g2.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); !errors.Is(err, ErrSignInApprovalStale) {
		t.Fatalf("p1 at a gateway behind: %v", err)
	}
	if rc.secretWrites() != writes || rc.st.current().ProposalID != "p2" || len(g2.sink.approvals()) != 0 {
		t.Fatal("the stale approval wrote something")
	}
}

// The cell does not answer: the gateways hold the approval (202), say so,
// and every pass sends it again until the cell takes it. The admin's retry
// meanwhile is answered as done, not stale.
func TestSignInApprovalNotTaken(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	other := started(t, rc, "gw-2", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	rc.st.setSignInPublishErr(errLinkDown)
	out, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one))
	if err != nil || out.Taken || out.Version != 1 || !strings.Contains(out.Message, "has not taken version 1 yet") {
		t.Fatalf("approve with the cell away = %+v, %v", out, err)
	}
	if rc.st.current() != nil || gw.floor(t).Version != 1 {
		t.Fatal("want the Secret to hold it and the cell not")
	}
	file, _ := gw.svc.SignInFile(ctx)
	if file.Pending == nil || file.Pending.Version != 1 || file.Pending.ProposalID != "p1" || file.Pending.ApprovedAt == nil || file.Version != 0 {
		t.Fatalf("file view %+v", file)
	}
	list, _ := gw.svc.ListSignInProposals(ctx)
	if list.Proposals[0].Status != models.SignInProposalApprovedNotTaken || list.Proposals[0].ApprovedAt == nil {
		t.Fatalf("status %q", list.Proposals[0].Status)
	}
	// The retry: the same approval, answered as done, nothing new signed.
	writes := rc.secretWrites()
	if out, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil || out.Taken {
		t.Fatalf("retry = %+v, %v", out, err)
	}
	if rc.secretWrites() != writes {
		t.Fatal("the retry signed again")
	}
	// Another gateway's pass sends it once the cell answers; the gauge
	// counts the time it waited, then clears.
	gw.now = gw.now.Add(20 * time.Minute)
	other.now = gw.now
	other.signingPass()
	if identityApprovalUnpublished.Value() < int64(19*time.Minute/time.Second) {
		t.Fatalf("unpublished gauge %d; logs %s", identityApprovalUnpublished.Value(), other.logs.String())
	}
	rc.st.setSignInPublishErr(nil)
	other.signingPass()
	if cur := rc.st.current(); cur == nil || cur.Version != 1 || cur.ProposalID != "p1" {
		t.Fatalf("the cell holds %+v after the pass", cur)
	}
	if identityApprovalUnpublished.Value() != 0 || inForce(other.approvedNode) != "One" {
		t.Fatalf("gauge %d, other uses %q", identityApprovalUnpublished.Value(), inForce(other.approvedNode))
	}
	gw.signingPass()
	if inForce(gw.approvedNode) != "One" {
		t.Fatal("the approving gateway did not take it")
	}
}

// A refusal for good while the cell still serves the base (the proposal
// expired, or was withdrawn, between the gateway's check and the cell's
// apply): the gateways take the approval back, so no restarted gateway
// waits on a version the cell can never serve. The refusal is recorded.
// A refusal while the cell serves another version keeps the floor.
func TestSignInApprovalTakenBack(t *testing.T) {
	for _, tc := range []struct {
		name   string
		atCell func(rc *remoteCell, gw *approver)
		want   error
		back   bool
	}{
		{"expired at the cell", func(rc *remoteCell, gw *approver) {
			rc.st.mu.Lock()
			rc.st.signInStamp = gw.now.Add(2 * time.Hour)
			rc.st.mu.Unlock()
		}, ErrSignInApprovalExpired, true},
		{"withdrawn at the cell", func(rc *remoteCell, gw *approver) {
			cv := gw.svc.Cluster().(*cellIDView)
			gw.svc.AttachCluster(&dropOnWrite{cellIDView: cv, drop: "p2"})
		}, ErrSignInApprovalRefused, true},
		{"the cell moved on", func(rc *remoteCell, gw *approver) {
			cv := gw.svc.Cluster().(*cellIDView)
			gw.svc.AttachCluster(&dropOnWrite{cellIDView: cv, drop: "p2", moveTo: approvedFile(rc.t, approvalKeyOf(rc.t, gw.svc), approvedTestCell, 1, identityDoc("One"), 2, identityDoc("Other"))})
		}, ErrSignInApprovalRefused, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newRemoteCell(t)
			gw := started(t, rc, "gw-1", nil)
			ctx := oidcCtx("oidc:corp:alice")
			one, two := identityDoc("One"), identityDoc("Two")
			// Version 1 first, so the floor goes back to it, not to none.
			rc.st.propose("p1", 0, one, gw.now, time.Hour)
			if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
				t.Fatal(err)
			}
			rc.st.propose("p2", 1, two, gw.now, time.Hour)
			tc.atCell(rc, gw)
			_, err := gw.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, two))
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "took the approval back") != tc.back {
				t.Fatalf("approve: %v, want %v (taken back: %v)", err, tc.want, tc.back)
			}
			want := uint64(2)
			if tc.back {
				want = 1
			}
			if f := gw.floor(t); f.Version != want {
				t.Fatalf("floor %d after the refusal, want %d", f.Version, want)
			}
			if tc.back && !bytes.Equal(gw.floor(t).ContentSHA256, sum256(one)) {
				t.Fatal("the floor went back to another file")
			}
			// A cell on another version is not asked to take anything back:
			// the floor stays on its own, not because a take-back failed.
			if !tc.back && strings.Contains(gw.logs.String(), "could not take it back") {
				t.Fatalf("the gateway tried to take back an approval the cell moved past:\n%s", gw.logs.String())
			}
			recs := gw.sink.approvals()
			if last := recs[len(recs)-1]; last.Result != secretAuditResultFailure || !strings.HasPrefix(last.Reason, "refused:") || !strings.Contains(last.Ref, "identity-file/v2") {
				t.Fatalf("last record %+v", last)
			}
		})
	}
}

// dropOnWrite withdraws a proposal just before the cell takes a write,
// and with moveTo set, moves the cell to another version first.
type dropOnWrite struct {
	*cellIDView
	drop   string
	moveTo *cluster.SignInFile
}

func (d *dropOnWrite) PublishSignInApproval(ctx context.Context, w cluster.SignInApproveWrite) (*cluster.SignInFile, error) {
	d.st.withdraw(d.drop)
	if d.moveTo != nil {
		d.st.setSignIn(d.moveTo)
	}
	return d.cellIDView.PublishSignInApproval(ctx, w)
}

// callerGateOpen is a cluster whose every member writes the audit caller.
type callerGateOpen struct{ *cellIDView }

func (callerGateOpen) AuditCallerWritesAllowed() bool { return true }

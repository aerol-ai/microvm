package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A gateway that signed a Helm change and could not reach the cell (it
// died, or the link was down): any gateway's pass sends it, with the bytes
// from the Helm file, and the unpublished gauge counts the wait meanwhile.
// A gateway that holds no copy of those bytes sends nothing and says so.
func TestApprovalSentByAnotherGateway(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := rc.approver("gw-1", helm)
	gw.pass(context.Background())
	rc.st.setSignInPublishErr(errLinkDown)
	gw.signingPass()
	if gw.floor(t).Version != 1 || rc.st.current() != nil {
		t.Fatalf("floor %d, cell %+v", gw.floor(t).Version, rc.st.current())
	}
	other := rc.approver("gw-2", helm)
	other.pass(context.Background())
	other.now = time.Now().Add(10 * time.Minute)
	other.signingPass()
	if got := identityApprovalUnpublished.Value(); got < 590 || got > 660 {
		t.Fatalf("unpublished gauge %d, want about 600", got)
	}
	// Another Helm file: no copy of the approved bytes.
	third := rc.approver("gw-3", &helmFile{raw: identityDoc("Other")})
	third.pass(context.Background())
	third.signingPass()
	if !strings.Contains(third.logs.String(), "holds no copy") {
		t.Fatalf("logs %s", third.logs.String())
	}
	rc.st.setSignInPublishErr(nil)
	third.signingPass()
	if rc.st.current() != nil {
		t.Fatal("a gateway with no copy sent something")
	}
	other.signingPass()
	cur := rc.st.current()
	if cur == nil || cur.Version != 1 || string(cur.Content) != helmIdentityFile || identityApprovalUnpublished.Value() != 0 {
		t.Fatalf("cell %+v, gauge %d", cur, identityApprovalUnpublished.Value())
	}
	if inForce(other.approvedNode) != "Helm" {
		t.Fatal("the gateway that sent it does not use it")
	}
}

// A rotation whose rekey did not reach the cell: another gateway sends
// it, with the bytes of the version it uses (a rekey's bytes are its
// base's).
func TestRekeySentByAnotherGateway(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	other := rc.approver("gw-2", nil)
	other.pass(context.Background())
	if inForce(other.approvedNode) != "One" {
		t.Fatalf("gw-2 uses %q", inForce(other.approvedNode))
	}
	rc.st.setSignInPublishErr(errLinkDown)
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	if view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id)); err != nil || view.IdentityVersion != 2 {
		t.Fatalf("rotate = %+v, %v", view, err)
	}
	if rc.st.current().Version != 1 {
		t.Fatal("the cell took the rekey with the link down")
	}
	rc.st.setSignInPublishErr(nil)
	other.signingPass()
	cur := rc.st.current()
	if cur.Version != 2 || !bytes.Equal(cur.ContentSHA256, sum256(one)) {
		t.Fatalf("cell at %d", cur.Version)
	}
}

// (b) through the console: after a wipe no gateway could rekey, the admin
// may approve a proposal made on the cell's version, as its next version.
// A proposal on another version is refused by its checks, and the
// recovery is refused once the cell moved on.
func TestWipeRecoveryThroughAProposal(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one, two := identityDoc("One"), identityDoc("Two")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	rc.secret.set(func(s *signerSecret) { s.data = nil })
	g2 := rc.approver("gw-2", nil)
	rc.st.setGateways(g2.svc)
	g2.pass(context.Background())
	g2.signingPass()
	if !g2.w.Waiting() {
		t.Fatal("gw-2 does not wait")
	}
	rc.st.propose("p0", 0, two, g2.now, time.Hour)
	if _, err := g2.svc.ApproveSignInProposal(ctx, "p0", approveReq(0, two)); !errors.Is(err, ErrSignInApprovalChecks) {
		t.Fatalf("a proposal on version 0: %v", err)
	}
	rc.st.propose("p2", 1, two, g2.now, time.Hour)
	show, err := g2.svc.SignInProposal(ctx, "p2")
	if err != nil || failed(show.Checks) || !strings.Contains(show.Checks[0].Text, "no gateway can check") {
		t.Fatalf("show = %+v, %v", show.Checks, err)
	}
	out, err := g2.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, two))
	if err != nil || !out.Taken || out.Version != 2 {
		t.Fatalf("approve = %+v, %v", out, err)
	}
	if g2.w.Waiting() || inForce(g2.approvedNode) != "Two" {
		t.Fatal("gw-2 does not use version 2")
	}
	recs := g2.sink.approvals()
	if len(recs) != 1 || recs[0].Reason != "approved:recovery" || !strings.Contains(recs[0].Ref, "source=console") {
		t.Fatalf("records %+v", recs)
	}
}

// A recovery approval is made on the cell's version as this gateway last
// read it; a cell that moved on since is stale, with nothing signed.
func TestWipeRecoveryAfterTheCellMoved(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one, two := identityDoc("One"), identityDoc("Two")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	rc.secret.set(func(s *signerSecret) { s.data = nil })
	g2 := rc.approver("gw-2", nil)
	rc.st.setGateways(g2.svc)
	g2.pass(context.Background())
	g2.signingPass()
	rc.st.propose("p2", 1, two, g2.now, time.Hour)
	// The cell moves to another version 1 behind this gateway's read.
	key := approvalKeyOf(t, gw.svc)
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, identityDoc("Elsewhere")))
	if _, err := g2.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, two)); !errors.Is(err, ErrSignInApprovalStale) {
		t.Fatalf("a recovery over a cell that moved: %v", err)
	}
	if g2.floor(t).Version != 0 {
		t.Fatal("something was signed")
	}
}

// The cell's refusals, as words and as the route's errors.
func TestSignInRefusalMapping(t *testing.T) {
	for _, tc := range []struct {
		err     error
		forGood bool
		word    string
	}{
		{cluster.ErrSignInExpired, true, "expired"},
		{fmt.Errorf("x: %w", cluster.ErrSignInUnknown), true, "unknown_proposal"},
		{cluster.ErrSignInStale, true, "stale"},
		{cluster.ErrSignInMismatch, true, "mismatch"},
		{cluster.ErrSignInInvalid, true, "invalid"},
		{errLinkDown, false, "invalid"},
	} {
		if refusedForGood(tc.err) != tc.forGood || signInRefusalWord(tc.err) != tc.word {
			t.Errorf("%v: for good %v, word %q", tc.err, refusedForGood(tc.err), signInRefusalWord(tc.err))
		}
	}
	for _, tc := range []struct {
		err, want error
	}{
		{gatewaysigner.ErrIdentityStale, ErrSignInApprovalStale},
		{gatewaysigner.ErrIdentityFloorHeld, ErrSignInApprovalStale},
		{fmt.Errorf("%w: bad", gatewaysigner.ErrInvalid), ErrSignInApprovalInvalid},
		{gatewaysigner.ErrNotSigning, ErrSignInApprovalUnavailable},
	} {
		if got := signInApproveError(tc.err); !errors.Is(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.err, got, tc.want)
		}
	}
	one := []byte("one")
	b := signInBase{version: 1, sha: sha256.Sum256(one)}
	for name, tc := range map[string]struct {
		cur  *cluster.SignInFile
		b    signInBase
		want bool
	}{
		"none, base 0":      {nil, signInBase{}, true},
		"a version, base 0": {&cluster.SignInFile{Version: 1, Content: one}, signInBase{}, false},
		"the base":          {&cluster.SignInFile{Version: 1, Content: one}, b, true},
		"another file at 1": {&cluster.SignInFile{Version: 1, Content: []byte("uno")}, b, false},
		"none, base 1":      {nil, b, false},
		"a later version":   {&cluster.SignInFile{Version: 2, Content: one}, b, false},
	} {
		if servesBase(tc.cur, tc.b) != tc.want {
			t.Errorf("servesBase, %s: want %v", name, tc.want)
		}
	}
	if shortHex(nil) != "" || shortHex([]byte{1, 2}) != "0102" {
		t.Fatalf("shortHex %q %q", shortHex(nil), shortHex([]byte{1, 2}))
	}
	if _, ok := parseSHA256Hex(strings.Repeat("zz", 32)); ok {
		t.Fatal("a hash of non-hex")
	}
}

// durableApprovalSink is the gateway's durable audit chain: a record it
// cannot write is logged, and the approval still stands (the Secret holds
// it).
type durableApprovalSink struct {
	*approvalSink
	err error
}

func (d *durableApprovalSink) EmitDurable(ev SecretAuditEvent) error {
	if d.err != nil {
		return d.err
	}
	d.Emit(ev)
	return nil
}

// What a gateway answers when it cannot approve now: the cell does not
// answer, the node has no cell id, it waits for its file (and no recovery
// applies), or the admin named a proposal the cell does not hold, or no
// hash. Nothing is signed for any of them.
func TestSignInApprovalUnavailable(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.SignInProposal(ctx, "nope"); !errors.Is(err, ErrSignInProposalNotFound) {
		t.Fatalf("show of no proposal: %v", err)
	}
	if _, err := gw.svc.ApproveSignInProposal(ctx, "nope", approveReq(0, one)); !errors.Is(err, ErrSignInProposalNotFound) {
		t.Fatalf("approve of no proposal: %v", err)
	}
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", models.SignInApproveRequest{ContentSHA256: "abc"}); !errors.Is(err, ErrSignInApprovalInvalid) {
		t.Fatalf("approve naming no hash: %v", err)
	}
	if _, err := gw.svc.ApproveSignInHelm(ctx, models.SignInApproveRequest{ContentSHA256: sumHex(one)}); !errors.Is(err, ErrSignInApprovalInvalid) {
		t.Fatalf("helm approve naming no base hash: %v", err)
	}
	if _, err := gw.svc.ApproveSignInHelm(ctx, models.SignInApproveRequest{ContentSHA256: sumHex(one), BaseSHA256: sumHex(one)}); !errors.Is(err, ErrSignInRecoveryOnly) {
		t.Fatalf("helm approve with nothing to recover: %v", err)
	}
	rc.st.setLinkDown(true)
	for name, call := range map[string]func() error{
		"list":    func() error { _, err := gw.svc.ListSignInProposals(ctx); return err },
		"show":    func() error { _, err := gw.svc.SignInProposal(ctx, "p1"); return err },
		"approve": func() error { _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); return err },
	} {
		if err := call(); !errors.Is(err, ErrSignInApprovalUnavailable) {
			t.Errorf("%s with the cell down: %v", name, err)
		}
	}
	rc.st.setLinkDown(false)
	cv := gw.svc.Cluster().(*cellIDView)
	gw.svc.AttachCluster(&cellIDView{cellView: cv.cellView})
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); !errors.Is(err, ErrSignInApprovalUnavailable) || !strings.Contains(err.Error(), "no cell id") {
		t.Fatalf("approve with no cell id: %v", err)
	}
	if _, err := gw.svc.ApproveSignInHelm(ctx, models.SignInApproveRequest{ContentSHA256: sumHex(one), BaseSHA256: sumHex(one)}); !errors.Is(err, ErrSignInApprovalUnavailable) || !strings.Contains(err.Error(), "no cell id") {
		t.Fatalf("helm approve with no cell id: %v", err)
	}
	gw.svc.AttachCluster(cv)
	// A gateway that waits, with a version made for another cell: no
	// recovery, so no approval, and show says why.
	g2 := rc.approver("gw-2", nil)
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, g2.svc), "cell-other", 0, nil, 1, one))
	rc.st.setGateways(g2.svc)
	g2.pass(context.Background())
	if !g2.w.Waiting() {
		t.Fatal("gw-2 does not wait")
	}
	rc.st.propose("p2", 1, identityDoc("Two"), g2.now, time.Hour)
	show, err := g2.svc.SignInProposal(ctx, "p2")
	if err != nil || len(show.Checks) != 1 || !strings.Contains(show.Checks[0].Text, "SandboxdIdentityWaiting") {
		t.Fatalf("show at a waiting gateway: %+v, %v", show.Checks, err)
	}
	if _, err := g2.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, identityDoc("Two"))); !errors.Is(err, ErrSignInApprovalUnavailable) {
		t.Fatalf("approve at a waiting gateway: %v", err)
	}
	if g2.floor(t).Version != 0 || gw.floor(t).Version != 0 {
		t.Fatal("something was signed")
	}
}

// The gateway's audit chain is durable: the record is written there, and
// one it cannot write is logged while the approval stands.
func TestSignInApprovalDurableRecord(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	sink := &durableApprovalSink{approvalSink: &approvalSink{}, err: errors.New("disk full")}
	gw.svc.secretAudit = sink
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if out, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil || !out.Taken {
		t.Fatalf("approve = %+v, %v", out, err)
	}
	if !strings.Contains(gw.logs.String(), "identity_approval: record not written") || len(sink.approvals()) != 0 {
		t.Fatalf("logs %s", gw.logs.String())
	}
	sink.err = nil
	two := identityDoc("Two")
	rc.st.propose("p2", 1, two, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, two)); err != nil {
		t.Fatal(err)
	}
	if recs := sink.approvals(); len(recs) != 1 || !strings.Contains(recs[0].Ref, "identity-file/v2 base=v1") {
		t.Fatalf("records %+v", recs)
	}
}

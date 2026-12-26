package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The floor's catch-up when a write fails: each failure is logged, and
// the floor and the cell stay as they were until the next pass.
func TestCatchUpFloorFailures(t *testing.T) {
	t.Run("the raise cannot be written", func(t *testing.T) {
		rc := newRemoteCell(t)
		gw := restoredFloor(t, rc, &helmFile{raw: []byte(helmIdentityFile)})
		rc.secret.set(func(s *signerSecret) { s.putDown = true })
		gw.signingPass()
		if f := gw.floor(t); f.Version != 1 || !strings.Contains(gw.logs.String(), "could not be raised") {
			t.Fatalf("floor %d; log:\n%s", f.Version, gw.logs.String())
		}
	})

	// wiped is a gateway that uses version 1 and has read its wiped
	// Secret (a new approval key, no floor), before the identity part of
	// a pass approves version 1 again.
	wiped := func(t *testing.T) (*remoteCell, *approver) {
		rc := newRemoteCell(t)
		gw := started(t, rc, "gw-1", nil)
		one := identityDoc("One")
		rc.st.propose("p1", 0, one, gw.now, time.Hour)
		if _, err := gw.svc.ApproveSignInProposal(oidcCtx("oidc:corp:alice"), "p1", approveReq(0, one)); err != nil {
			t.Fatal(err)
		}
		rc.secret.set(func(s *signerSecret) { s.data = nil })
		gw.svc.gatewayKeysPass(context.Background())
		if f := gw.floor(t); f.Version != 0 {
			t.Fatalf("floor %d after the wipe", f.Version)
		}
		return rc, gw
	}
	t.Run("the rekey cannot be written", func(t *testing.T) {
		rc, gw := wiped(t)
		rc.secret.set(func(s *signerSecret) { s.putDown = true })
		writes, records := len(rc.st.signInWrites), len(gw.sink.approvals())
		gw.signingPass()
		if gw.floor(t).Version != 0 || len(rc.st.signInWrites) != writes || len(gw.sink.approvals()) != records {
			t.Fatalf("floor %d, %d writes, %d records after a failed rekey", gw.floor(t).Version, len(rc.st.signInWrites)-writes, len(gw.sink.approvals())-records)
		}
		if !strings.Contains(gw.logs.String(), "could not be approved again") {
			t.Fatalf("log:\n%s", gw.logs.String())
		}
	})
	t.Run("the cell does not take the rekey", func(t *testing.T) {
		rc, gw := wiped(t)
		rc.st.setLinkDown(true) // the pass works from the cell's last answer
		gw.signingPass()
		if gw.floor(t).Version != 2 || rc.st.current().Version != 1 {
			t.Fatalf("floor %d, cell %d: want the rekey in the Secret only", gw.floor(t).Version, rc.st.current().Version)
		}
		if !strings.Contains(gw.logs.String(), "has not taken the gateways' approved identity file yet") {
			t.Fatalf("log:\n%s", gw.logs.String())
		}
		rc.st.setLinkDown(false)
		gw.signingPass()
		if rc.st.current().Version != 2 {
			t.Fatalf("the next pass did not send it: cell %d", rc.st.current().Version)
		}
	})
}

// downOnPublish stops the Secret's writes as the cell refuses an
// approval, so the take-back after the refusal cannot be written.
type downOnPublish struct {
	*cellIDView
	secret *signerSecret
}

func (d *downOnPublish) PublishSignInApproval(ctx context.Context, w cluster.SignInApproveWrite) (*cluster.SignInFile, error) {
	d.secret.set(func(s *signerSecret) { s.putDown = true })
	return d.cellIDView.PublishSignInApproval(ctx, w)
}

// A take-back that cannot be written is logged, and the approval keeps
// its floor: the admin is not told it was taken back.
func TestSignInApprovalTakeBackFails(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one, two := identityDoc("One"), identityDoc("Two")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	rc.st.propose("p2", 1, two, gw.now, time.Hour)
	rc.st.mu.Lock()
	rc.st.signInStamp = gw.now.Add(2 * time.Hour) // expired at the cell
	rc.st.mu.Unlock()
	gw.svc.AttachCluster(&downOnPublish{cellIDView: gw.svc.Cluster().(*cellIDView), secret: rc.secret})
	_, err := gw.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, two))
	if !errors.Is(err, ErrSignInApprovalExpired) || strings.Contains(err.Error(), "took the approval back") {
		t.Fatalf("approve: %v", err)
	}
	if gw.floor(t).Version != 2 || !strings.Contains(gw.logs.String(), "could not take it back") {
		t.Fatalf("floor %d; log:\n%s", gw.floor(t).Version, gw.logs.String())
	}
}

// floorContent finds the floor's bytes in a copy of that version only:
// what this gateway signed, then what the cell serves; never bytes that
// do not hash to the floor.
func TestFloorContentFromEachCopy(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	a := gw.svc.gatewaySigning.approved.Load()
	ctx := context.Background()
	x := identityDoc("X")
	sum := sha256.Sum256(x)
	fl := gatewaysigner.IdentityFloor{Version: 5, ContentSHA256: sum[:]}

	a.signed.Store(&cluster.SignInApproveWrite{Version: 5, Content: x})
	if got := gw.svc.floorContent(ctx, a, fl); !bytes.Equal(got, x) {
		t.Fatalf("the signed copy: %q", got)
	}
	a.signed.Store(&cluster.SignInApproveWrite{Version: 4, Content: x})
	if got := gw.svc.floorContent(ctx, a, fl); got != nil {
		t.Fatalf("a signed copy of version 4 used for version 5: %q", got)
	}
	a.cell.Store(&cellSeen{file: &cluster.SignInFile{Version: 5, Content: x}})
	if got := gw.svc.floorContent(ctx, a, fl); !bytes.Equal(got, x) {
		t.Fatalf("the cell's copy: %q", got)
	}
	a.cell.Store(&cellSeen{file: &cluster.SignInFile{Version: 5, Content: identityDoc("Y")}})
	if got := gw.svc.floorContent(ctx, a, fl); got != nil {
		t.Fatalf("bytes that do not hash to the floor: %q", got)
	}
}

// The Helm approval's checks fail on a file changed since the admin read
// it, and on a file over the size limit (which is not parsed). The reason
// is the first FAIL's, even when a later check fails too.
func TestHelmChecksRefusals(t *testing.T) {
	b := signInBase{version: 1}
	cfg, checks, reason := helmChecks([]byte(helmIdentityFile), b, &models.SignInApproveRequest{ContentSHA256: sumHex(identityDoc("Other"))})
	if cfg == nil || len(checks) == 0 || checks[0].Pass || !strings.Contains(checks[0].Text, "changed since you read it") || reason != helmRefusedChanged {
		t.Fatalf("a changed file: %q, %+v", reason, checks)
	}
	cfg, checks, reason = helmChecks(bytes.Repeat([]byte("#"), identity.MaxFileBytes+1), b, nil)
	if cfg != nil || len(checks) != 1 || checks[0].Pass || !strings.Contains(checks[0].Text, "the most is") || reason != helmRefusedSize {
		t.Fatalf("a file over the limit: %v, %q, %+v", cfg != nil, reason, checks)
	}
	// Hidden and not parsing: the first is the reason.
	_, checks, reason = helmChecks([]byte("version: 1\nissuers: [\u202e\n"), b, nil)
	if reason != helmRefusedHidden || len(checks) != 2 || checks[1].Pass {
		t.Fatalf("hidden and not parsing: %q, %+v", reason, checks)
	}
	if _, checks, reason = helmChecks([]byte(helmIdentityFile), b, nil); reason != "" || failed(checks) {
		t.Fatalf("a good file: %q, %+v", reason, checks)
	}
}

// The cell's answer without an approval is not offered: nothing is
// checked, refused or used.
func TestOfferSignedFileWithoutAnApproval(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	a := gw.svc.gatewaySigning.approved.Load()
	gw.svc.offerSignedFile(a, nil)
	gw.svc.offerSignedFile(a, &cluster.SignInFile{Version: 1, Content: identityDoc("One")})
	if a.files.HeldVersion() != 0 || inForce(gw.approvedNode) != "Helm" || strings.Contains(gw.logs.String(), "refused") {
		t.Fatalf("held %d, in force %q; log:\n%s", a.files.HeldVersion(), inForce(gw.approvedNode), gw.logs.String())
	}
}

// A rotation's rekey for a cell the floor was not approved for is neither
// recorded nor sent.
func TestRekeyedIdentityForAnotherCell(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(oidcCtx("oidc:corp:alice"), "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	f := gw.floor(t)
	writes, records := len(rc.st.signInWrites), len(gw.sink.approvals())
	gw.svc.rekeyedIdentity(context.Background(), gw.svc.gatewaySigner(), gatewaysigner.IdentityRekey{Cell: "cell-other"}, gatewaysigner.ApprovalRotation{Identity: &f, IdentityWas: 0})
	if len(rc.st.signInWrites) != writes || len(gw.sink.approvals()) != records {
		t.Fatalf("%d writes, %d records for another cell", len(rc.st.signInWrites)-writes, len(gw.sink.approvals())-records)
	}
}

package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/gatewaysigner"
)

// restoredFloor is a gateway on version 2 ("Two") over a signer Secret put
// back from a backup taken at version 1: the Secret's floor is 1, below
// the version the gateway checked and uses. Only the keys part of a pass
// has run since, so the floor is still 1.
func restoredFloor(t *testing.T, rc *remoteCell, helm *helmFile) *approver {
	t.Helper()
	gw := started(t, rc, "gw-1", helm)
	gw.signingPass() // version 1, the install file
	var backup map[string]any
	rc.secret.set(func(s *signerSecret) { backup = maps.Clone(s.data) })
	rc.st.propose("p2", 1, identityDoc("Two"), gw.now, time.Hour)
	if out, err := gw.svc.ApproveSignInProposal(oidcCtx("oidc:corp:alice"), "p2", approveReq(1, identityDoc("Two"))); err != nil || !out.Taken {
		t.Fatalf("approve: %+v, %v", out, err)
	}
	rc.secret.set(func(s *signerSecret) { s.data = backup })
	gw.svc.gatewayKeysPass(context.Background())
	if f := gw.floor(t); f.Version != 1 {
		t.Fatalf("the restored floor is %d, want 1", f.Version)
	}
	return gw
}

func helmFails(h *helmFile, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.err = err
}

// PR B review P2 (#2168 decision 1): after a Secret restore (floor 1, the
// gateway on 2) the operator rotates the approval key, as the runbook
// says, while the Helm ConfigMap cannot be read. The rotation approves
// version 2's own file again as version 3, never version 1's file as
// version 2. The Helm file read later counts as signed, nothing more is
// signed, and a restarted worker takes version 3.
func TestRotationOverARestoredFloor(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := restoredFloor(t, rc, helm)
	helmFails(helm, errors.New(`configmaps "aerolvm-identity" is forbidden`))
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id))
	if err != nil || !view.Rotated || view.IdentityVersion != 3 {
		t.Fatalf("rotate = %+v, %v", view, err)
	}
	two := sum256(identityDoc("Two"))
	f := gw.floor(t)
	if f.Version != 3 || !bytes.Equal(f.ContentSHA256, two) || !gatewaysigner.IsHelmUnread(f.HelmSHA256) {
		t.Fatalf("floor after the rotation: version %d, Two %v, helm %x", f.Version, bytes.Equal(f.ContentSHA256, two), f.HelmSHA256)
	}
	if cur := rc.st.current(); cur == nil || cur.Version != 3 || !bytes.Equal(cur.ContentSHA256, two) {
		t.Fatalf("the cell holds %+v, want version 2's file as version 3", cur)
	}
	recs := gw.sink.approvals()
	if last := recs[len(recs)-1]; last.Reason != "approved:rekey" || !strings.Contains(last.Ref, "identity-file/v3 base=v2 source=rekey") ||
		!strings.Contains(last.Ref, "rekeys=v2 old_key="+keyIDText(id)+" new_key="+view.KeyID+" floor_was=v1") {
		t.Fatalf("rekey record %+v", last)
	}
	// The Helm file reads again: it counts as signed, and nothing is signed.
	helmFails(helm, nil)
	rc.st.setGateways(gw.svc)
	writes := len(rc.st.signInWrites)
	for range 3 {
		gw.signingPass()
	}
	f = gw.floor(t)
	if f.Version != 3 || !bytes.Equal(f.HelmSHA256, sum256([]byte(helmIdentityFile))) || len(rc.st.signInWrites) != writes {
		t.Fatalf("after the Helm file read: floor %d, helm %x, %d writes", f.Version, f.HelmSHA256, len(rc.st.signInWrites)-writes)
	}
	if !strings.Contains(gw.logs.String(), "it counts as signed and was not signed") {
		t.Fatalf("no line for the Helm file counted as signed:\n%s", gw.logs.String())
	}
	worker := rc.approvedWorker()
	worker.pass(context.Background())
	if worker.w.Waiting() || worker.a.files.HeldVersion() != 3 || inForce(worker) != "Two" {
		t.Fatalf("a restarted worker: waiting %v, version %d, %q", worker.w.Waiting(), worker.a.files.HeldVersion(), inForce(worker))
	}
	// A Helm change after that is signed as usual, on version 3.
	helm.set(identityDoc("Four"))
	gw.signingPass()
	if cur := rc.st.current(); cur.Version != 4 || !bytes.Equal(rc.st.signInWrites[len(rc.st.signInWrites)-1].BaseSHA256, two) {
		t.Fatalf("cell at %d; the Helm change must be made on version 3", cur.Version)
	}
}

// The same rotation with the Helm file readable: the new floor counts the
// Helm file of now as signed, as a catch-up that reads it does, and the
// Helm file is not signed later.
func TestRotationOverARestoredFloorReadsTheHelmFile(t *testing.T) {
	rc := newRemoteCell(t)
	gw := restoredFloor(t, rc, &helmFile{raw: []byte(helmIdentityFile)})
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	if view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id)); err != nil || view.IdentityVersion != 3 {
		t.Fatalf("rotate = %+v, %v", view, err)
	}
	f := gw.floor(t)
	if f.Version != 3 || !bytes.Equal(f.ContentSHA256, sum256(identityDoc("Two"))) || !bytes.Equal(f.HelmSHA256, sum256([]byte(helmIdentityFile))) {
		t.Fatalf("floor %d, helm %x; want version 2's file as 3, with the Helm file of now", f.Version, f.HelmSHA256)
	}
	writes := len(rc.st.signInWrites)
	gw.signingPass()
	gw.signingPass()
	if len(rc.st.signInWrites) != writes || gw.floor(t).Version != 3 {
		t.Fatalf("%d writes after the rotation; floor %d", len(rc.st.signInWrites)-writes, gw.floor(t).Version)
	}
}

// The console path on the same restored floor (the review's second probe,
// reached here without the catch-up): an approval made now is version 3
// on base 2, the version this gateway checked, never 2 on the floor 1.
func TestConsoleApprovalOverARestoredFloor(t *testing.T) {
	rc := newRemoteCell(t)
	gw := restoredFloor(t, rc, &helmFile{raw: []byte(helmIdentityFile)})
	rc.st.propose("p3", 2, identityDoc("Three"), gw.now, time.Hour)
	out, err := gw.svc.ApproveSignInProposal(oidcCtx("oidc:corp:alice"), "p3", approveReq(2, identityDoc("Three")))
	if err != nil || !out.Taken || out.Version != 3 {
		t.Fatalf("a console approval over the restored floor: %+v, %v", out, err)
	}
	w := rc.st.signInWrites[len(rc.st.signInWrites)-1]
	if w.Version != 3 || !bytes.Equal(w.BaseSHA256, sum256(identityDoc("Two"))) {
		t.Fatalf("the approval is version %d on base %x, want 3 on version 2's file", w.Version, w.BaseSHA256)
	}
	if f := gw.floor(t); f.Version != 3 {
		t.Fatalf("floor %d after the approval, want 3", f.Version)
	}
}

// The floor catch-up does not wait on the Helm ConfigMap: what it lifts is
// the checked version's own file. With the Helm file unreadable the floor
// takes HelmUnread; the first file read later counts as signed, even one
// changed meanwhile (the customer edits it again to sign a change), and
// the next change is signed as usual.
func TestCatchUpWithTheHelmFileUnread(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := restoredFloor(t, rc, helm)
	helmFails(helm, errors.New("connection refused"))
	writes := len(rc.st.signInWrites)
	gw.signingPass()
	two := sum256(identityDoc("Two"))
	if f := gw.floor(t); f.Version != 2 || !bytes.Equal(f.ContentSHA256, two) || !gatewaysigner.IsHelmUnread(f.HelmSHA256) {
		t.Fatalf("floor %d, helm %x; want raised to 2 with the Helm file unread", f.Version, f.HelmSHA256)
	}
	if !strings.Contains(gw.logs.String(), "raised it") || len(rc.st.signInWrites) != writes {
		t.Fatalf("the catch-up signed something or did not raise: %d writes\n%s", len(rc.st.signInWrites)-writes, gw.logs.String())
	}
	helm.set(identityDoc("Changed"))
	helmFails(helm, nil)
	gw.signingPass()
	if f := gw.floor(t); f.Version != 2 || !bytes.Equal(f.HelmSHA256, sum256(identityDoc("Changed"))) || len(rc.st.signInWrites) != writes {
		t.Fatalf("the first Helm file read: floor %d, %d writes; want it counted as signed", f.Version, len(rc.st.signInWrites)-writes)
	}
	helm.set(identityDoc("Three"))
	gw.signingPass()
	if cur := rc.st.current(); cur.Version != 3 || !bytes.Equal(cur.ContentSHA256, sum256(identityDoc("Three"))) {
		t.Fatalf("the cell holds %+v, want the next Helm change as version 3", cur)
	}
}

// blockingHelm is a Helm reader whose first read waits for release, so a
// test can hold a pass inside its identity part.
type blockingHelm struct {
	raw     []byte
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockingHelm) read(context.Context) ([]byte, bool, error) {
	first := false
	b.once.Do(func() { first = true })
	if first {
		close(b.entered)
		<-b.release
	}
	return bytes.Clone(b.raw), true, nil
}

// One pass reads the Secret (the keys part) and then lifts the identity
// floor (the identity part) under one hold, and a rotation waits for the
// whole pass: a rotation between the two parts would see the restored
// floor 1. The pass is held inside its identity part, on its Helm read.
func TestRotationWaitsForThePass(t *testing.T) {
	rc := newRemoteCell(t)
	gw := restoredFloor(t, rc, &helmFile{raw: []byte(helmIdentityFile)})
	logs := &lockedLog{}
	gw.svc.logger = slog.New(slog.NewTextHandler(logs, nil))
	b := &blockingHelm{raw: []byte(helmIdentityFile), entered: make(chan struct{}), release: make(chan struct{})}
	gw.svc.UseIdentityConfigMap(b.read)
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	passDone := make(chan struct{})
	go func() {
		defer close(passDone)
		gw.signingPass()
	}()
	select {
	case <-b.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never read the Helm file")
	}
	type rotated struct {
		version uint64
		err     error
	}
	rotDone := make(chan rotated, 1)
	go func() {
		view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id))
		rotDone <- rotated{view.IdentityVersion, err}
	}()
	select {
	case r := <-rotDone:
		close(b.release)
		<-passDone
		t.Fatalf("the rotation ran inside a pass: version %d, %v", r.version, r.err)
	case <-time.After(200 * time.Millisecond):
	}
	close(b.release)
	<-passDone
	var r rotated
	select {
	case r = <-rotDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the rotation never ran after the pass")
	}
	if r.err != nil || r.version != 3 {
		t.Fatalf("rotate after the pass: version %d, %v", r.version, r.err)
	}
	f := gw.floor(t)
	if f.Version != 3 || !bytes.Equal(f.ContentSHA256, sum256(identityDoc("Two"))) || !bytes.Equal(f.HelmSHA256, sum256([]byte(helmIdentityFile))) {
		t.Fatalf("floor %d, helm %x; want version 2's file as 3, with the Helm file the pass read", f.Version, f.HelmSHA256)
	}
}

// #2168 rule 4 of the review fix: a gateway that has not checked the
// Secret's approved version does not rotate, and says why: one that
// waits for its first answer, and one a version behind. Each refusal is
// written to the audit chain; nothing is rotated. A gateway that uses the
// Secret's version then rotates.
func TestRotationRefusedWithNothingChecked(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(oidcCtx("oidc:corp:alice"), "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	gw2 := rc.approver("gw-2", nil)
	gw2.svc.gatewayKeysPass(context.Background())
	if !gw2.w.Waiting() {
		t.Fatal("precondition: gw-2 has an answer")
	}
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	refused := func(who *approver, floor, checked uint64) {
		t.Helper()
		var before, after int
		rc.secret.set(func(s *signerSecret) { before = s.version })
		_, err := who.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id))
		if !errors.Is(err, ErrApprovalKeyIdentityUnchecked) {
			t.Fatalf("rotate on a gateway that checked version %d under floor %d: %v", checked, floor, err)
		}
		if rc.secret.set(func(s *signerSecret) { after = s.version }); after != before {
			t.Fatal("a refused rotation wrote the Secret")
		}
		recs := who.sink.approvals()
		last := recs[len(recs)-1]
		want := "floor=v" + keyIDText(uint32(floor)) + " checked=v" + keyIDText(uint32(checked))
		if last.Result != secretAuditResultFailure || last.Reason != "refused:rotation not checked" || !strings.Contains(last.Ref, want) {
			t.Fatalf("refusal record %+v, want %q", last, want)
		}
		if !strings.Contains(who.logs.String(), "gateway approval key not rotated") {
			t.Fatalf("no log line:\n%s", who.logs.String())
		}
	}
	refused(gw2, 1, 0)
	// gw-2 takes version 1; gw-1 then approves version 2, which gw-2 has
	// not taken when the rotation comes.
	gw2.pass(context.Background())
	if gw2.a.files.HeldVersion() != 1 {
		t.Fatalf("gw-2 holds %d", gw2.a.files.HeldVersion())
	}
	two := identityDoc("Two")
	rc.st.propose("p2", 1, two, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(oidcCtx("oidc:corp:alice"), "p2", approveReq(1, two)); err != nil {
		t.Fatal(err)
	}
	gw2.svc.gatewayKeysPass(context.Background())
	refused(gw2, 2, 1)
	if _, _, ok := gw.svc.gatewaySigning.approved.Load().files.Held(); !ok {
		t.Fatal("gw-1 holds nothing")
	}
	gw.signingPass()
	view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id))
	if err != nil || !view.Rotated || view.IdentityVersion != 3 {
		t.Fatalf("rotate on the gateway that uses version 2: %+v, %v", view, err)
	}
}

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The Helm path: the customer's change to their own ConfigMap is their
// approval. The first pass signs the install-time file as version 1; a
// restart signs nothing; a change signs the next version on the version
// in force; a file that does not parse is not signed; a Helm change and a
// console approval at once meet at the Secret.
func TestHelmPathSigns(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)

	gw.signingPass()
	cur := rc.st.current()
	if cur == nil || cur.Version != 1 || string(cur.Content) != helmIdentityFile || cur.ProposalID != "" {
		t.Fatalf("after the first pass the cell holds %+v, want the install file as version 1", cur)
	}
	f := gw.floor(t)
	if f.Version != 1 || !bytes.Equal(f.HelmSHA256, sum256([]byte(helmIdentityFile))) {
		t.Fatalf("floor %d, helm %x", f.Version, f.HelmSHA256)
	}
	if gw.svc.gatewaySigning.approved.Load().files.HeldVersion() != 1 || inForce(gw.approvedNode) != "Helm" {
		t.Fatal("the gateway does not use version 1")
	}
	recs := gw.sink.approvals()
	if len(recs) != 1 || recs[0].Reason != "approved:helm" || !strings.Contains(recs[0].Ref, "identity-file/v1 base=v0 source=helm by=node:gw-1 by_kind=system") {
		t.Fatalf("records %+v", recs)
	}

	// A restart, and more passes: nothing new.
	g2 := rc.approver("gw-2", helm)
	for range 3 {
		g2.signingPass()
		gw.signingPass()
	}
	if n := len(rc.st.signInWrites); n != 1 || inForce(g2.approvedNode) != "Helm" {
		t.Fatalf("%d writes after restarts; gw-2 uses %q", n, inForce(g2.approvedNode))
	}

	// A change: the next version, made on version 1.
	helm.set(identityDoc("Two"))
	gw.signingPass()
	cur = rc.st.current()
	if cur.Version != 2 || inForce(gw.approvedNode) != "Two" {
		t.Fatalf("after a change: version %d, gw-1 uses %q", cur.Version, inForce(gw.approvedNode))
	}
	if w := rc.st.signInWrites[1]; !bytes.Equal(w.BaseSHA256, sum256([]byte(helmIdentityFile))) {
		t.Fatal("version 2 does not name version 1 as its base")
	}
	g2.signingPass()
	if inForce(g2.approvedNode) != "Two" || len(rc.st.signInWrites) != 2 {
		t.Fatalf("gw-2 uses %q after %d writes", inForce(g2.approvedNode), len(rc.st.signInWrites))
	}

	// A file that does not parse, or a read that fails: nothing signed.
	helm.set([]byte("version: 1\nissuers: [\n"))
	gw.signingPass()
	helm.mu.Lock()
	helm.err = errors.New("forbidden")
	helm.mu.Unlock()
	gw.signingPass()
	helm.mu.Lock()
	helm.err = nil
	helm.mu.Unlock()
	if rc.st.current().Version != 2 || !strings.Contains(gw.logs.String(), "is not signed") || !strings.Contains(gw.logs.String(), "could not be read") {
		t.Fatalf("a bad Helm file: version %d; logs %s", rc.st.current().Version, gw.logs.String())
	}

	// A Helm change signed first: an approval at a gateway still on
	// version 2 is stale at the Secret.
	ctx := oidcCtx("oidc:corp:alice")
	rc.st.propose("p3", 2, identityDoc("Console"), gw.now, time.Hour)
	helm.set(identityDoc("Three"))
	gw.signingPass()
	if rc.st.current().Version != 3 {
		t.Fatal("the Helm change was not signed")
	}
	if _, err := g2.svc.ApproveSignInProposal(ctx, "p3", approveReq(2, identityDoc("Console"))); !errors.Is(err, ErrSignInApprovalStale) {
		t.Fatalf("a console approval behind the Helm change: %v", err)
	}
	// And the other way: the console approval first, then the Helm
	// change goes on top of it.
	g2.signingPass()
	rc.st.propose("p4", 3, identityDoc("Console"), gw.now, time.Hour)
	if out, err := g2.svc.ApproveSignInProposal(ctx, "p4", approveReq(3, identityDoc("Console"))); err != nil || !out.Taken {
		t.Fatalf("console approval: %+v, %v", out, err)
	}
	helm.set(identityDoc("Four"))
	gw.signingPass() // takes the console's version 4, then signs the Helm change
	if cur := rc.st.current(); cur.Version != 5 || string(cur.Content) != string(identityDoc("Four")) {
		t.Fatalf("cell at version %d", cur.Version)
	}
	if w := rc.st.signInWrites[len(rc.st.signInWrites)-1]; !bytes.Equal(w.BaseSHA256, sum256(identityDoc("Console"))) {
		t.Fatal("the Helm change is not made on the console's version")
	}
}

// The base rule: a Secret put back from a backup with an older floor (M)
// never gets M+1 signed. The gateway raises the floor to the version it
// checked (a key the Secret holds signed it), and the next Helm change is
// made on that version.
func TestApprovalBaseAfterRolledBackSecret(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)
	gw.signingPass() // version 1, the install file
	var backup map[string]any
	rc.secret.set(func(s *signerSecret) { backup = maps.Clone(s.data) })
	ctx := oidcCtx("oidc:corp:alice")
	rc.st.propose("p2", 1, identityDoc("Two"), gw.now, time.Hour)
	if out, err := gw.svc.ApproveSignInProposal(ctx, "p2", approveReq(1, identityDoc("Two"))); err != nil || !out.Taken {
		t.Fatalf("approve: %+v, %v", out, err)
	}
	rc.secret.set(func(s *signerSecret) { s.data = backup })
	writes := len(rc.st.signInWrites)
	for range 2 {
		gw.signingPass()
	}
	if f := gw.floor(t); f.Version != 2 || !bytes.Equal(f.ContentSHA256, sum256(identityDoc("Two"))) {
		t.Fatalf("floor %d after the rollback, want raised to 2", f.Version)
	}
	if len(rc.st.signInWrites) != writes || !strings.Contains(gw.logs.String(), "raised it") {
		t.Fatalf("the raise signed something: %d writes; logs %s", len(rc.st.signInWrites), gw.logs.String())
	}
	if f := gw.floor(t); !bytes.Equal(f.HelmSHA256, sum256([]byte(helmIdentityFile))) {
		t.Fatal("the raise did not count the Helm file of now as signed")
	}
	helm.set(identityDoc("Three"))
	gw.signingPass()
	cur := rc.st.current()
	if cur.Version != 3 || !bytes.Equal(rc.st.signInWrites[len(rc.st.signInWrites)-1].BaseSHA256, sum256(identityDoc("Two"))) {
		t.Fatalf("cell at %d; the Helm change must be made on version 2", cur.Version)
	}
}

// gatewayOperatorCtx is the gateway's own operator (sandboxd gateway-signer).
func gatewayOperatorCtx() context.Context {
	return controlplane.ContextWithAccess(context.Background(), controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator"}})
}

// A rotation of the approval key approves the file again under the new
// key, as the next version with the same bytes, in the same write, and
// sends it: no node stops using its file, and every node takes the new
// version.
func TestRekeyOnRotation(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	rc.st.setGateways(gw.svc)
	worker := rc.approvedWorker()
	worker.pass(context.Background())
	if inForce(worker) != "One" {
		t.Fatalf("worker uses %q", inForce(worker))
	}
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id))
	if err != nil || !view.Rotated || view.IdentityVersion != 2 {
		t.Fatalf("rotate = %+v, %v", view, err)
	}
	cur := rc.st.current()
	if cur == nil || cur.Version != 2 || !bytes.Equal(cur.ContentSHA256, sum256(one)) || cur.ProposalID != "" {
		t.Fatalf("the cell holds %+v, want the same file as version 2", cur)
	}
	if inForce(gw.approvedNode) != "One" || inForce(worker) != "One" {
		t.Fatal("a node stopped using its file")
	}
	gw.signingPass()
	worker.pass(context.Background())
	if gw.svc.gatewaySigning.approved.Load().files.HeldVersion() != 2 || worker.a.files.HeldVersion() != 2 {
		t.Fatalf("held %d and %d, want both on version 2", gw.svc.gatewaySigning.approved.Load().files.HeldVersion(), worker.a.files.HeldVersion())
	}
	recs := gw.sink.approvals()
	last := recs[len(recs)-1]
	if last.Reason != "approved:rekey" || !strings.Contains(last.Ref, "identity-file/v2 base=v1 source=rekey") ||
		!strings.Contains(last.Ref, "rekeys=v1 old_key="+keyIDText(id)+" new_key="+view.KeyID) || last.IdentityConfig.OldHash != last.IdentityConfig.NewHash {
		t.Fatalf("rekey record %+v", last)
	}
	// With no cell id, the rotation refuses rather than strand the file.
	gw.svc.AttachCluster(&cellIDView{cellView: gw.svc.Cluster().(*cellIDView).cellView})
	cur2, _, _ := gw.svc.gatewaySigner().ApprovalKey()
	if _, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(cur2)); !errors.Is(err, ErrApprovalKeyIdentityApproved) {
		t.Fatalf("a rotation with no cell id: %v", err)
	}
}

// (a) A wiped Secret, with a gateway still up that checked the version in
// force under the lost key: it approves that version again under the new
// key (N+1, the same hash), records "rekey after wipe" with both key ids,
// and sends it. A Secret that still holds the key is raised, not rekeyed.
func TestRekeyAfterWipe(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	oldKey := gw.svc.gatewaySigning.approved.Load().files.HeldKeyID()
	rc.secret.set(func(s *signerSecret) { s.data = nil })
	gw.signingPass()
	cur := rc.st.current()
	if cur == nil || cur.Version != 2 || !bytes.Equal(cur.ContentSHA256, sum256(one)) {
		t.Fatalf("after the wipe the cell holds %+v, want version 1 approved again", cur)
	}
	if f := gw.floor(t); f.Version != 2 {
		t.Fatalf("floor %d", f.Version)
	}
	recs := gw.sink.approvals()
	last := recs[len(recs)-1]
	if last.Reason != "approved:rekey after wipe" || !strings.Contains(last.Ref, "rekeys=v1 old_key="+oldKey+" new_key=") || !strings.Contains(last.Ref, "source=rekey") {
		t.Fatalf("record %+v", last)
	}
	gw.signingPass()
	if gw.svc.gatewaySigning.approved.Load().files.HeldVersion() != 2 {
		t.Fatal("the gateway does not use the rekeyed version")
	}
	// Once only: more passes sign nothing.
	n := len(rc.st.signInWrites)
	gw.signingPass()
	if len(rc.st.signInWrites) != n {
		t.Fatal("a second rekey")
	}
}

// (b) A wiped Secret after every gateway restarted: no gateway checked the
// cell's version under the lost key, so none signs anything by itself, and
// the nodes wait. The customer's admin approves the Helm file explicitly
// on the cell's version, and it is signed as the next one. The approval is
// refused when the Secret holds a floor, or when the cell's version fails
// for another reason than an unknown key.
func TestWipeRecoveryNeedsTheAdmin(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	rc.secret.set(func(s *signerSecret) { s.data = nil })
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	g2 := rc.approver("gw-2", helm) // every gateway restarted
	rc.st.setGateways(g2.svc)
	for range 3 {
		g2.pass(context.Background())
		g2.signingPass()
	}
	if !g2.w.Waiting() || rc.st.current().Version != 1 || len(g2.sink.approvals()) != 0 {
		t.Fatalf("waiting %v, cell at %d, %d records: want nothing signed by itself", g2.w.Waiting(), rc.st.current().Version, len(g2.sink.approvals()))
	}
	if f := g2.floor(t); f.Version != 0 {
		t.Fatalf("floor %d", f.Version)
	}
	file, err := g2.svc.SignInFile(ctx)
	if err != nil || file.Recovery == nil || file.Recovery.CellVersion != 1 || file.Recovery.CellSHA256 != sumHex(one) || !file.Waiting {
		t.Fatalf("file view %+v, %v", file, err)
	}
	view, err := g2.svc.SignInHelm(ctx)
	if err != nil || view.BaseVersion != 1 || view.BaseSHA256 != sumHex(one) || view.ContentSHA256 != sumHex([]byte(helmIdentityFile)) || failed(view.Checks) {
		t.Fatalf("helm view %+v, %v", view, err)
	}
	req := models.SignInApproveRequest{BaseVersion: 1, BaseSHA256: sumHex(one), ContentSHA256: sumHex([]byte(helmIdentityFile))}
	// Read against another version of the cell: refused.
	stale := req
	stale.BaseSHA256 = sumHex(identityDoc("Other"))
	if out, err := g2.svc.ApproveSignInHelm(ctx, stale); !errors.Is(err, ErrSignInApprovalChecks) || !strings.Contains(firstFail(out.Checks), "read it again") {
		t.Fatalf("a stale read: %v %q", err, firstFail(out.Checks))
	}
	out, err := g2.svc.ApproveSignInHelm(ctx, req)
	if err != nil || !out.Taken || out.Version != 2 {
		t.Fatalf("approve helm = %+v, %v", out, err)
	}
	if cur := rc.st.current(); string(cur.Content) != helmIdentityFile || g2.w.Waiting() || inForce(g2.approvedNode) != "Helm" {
		t.Fatalf("cell %d; gw-2 waiting %v", cur.Version, g2.w.Waiting())
	}
	recs := g2.sink.approvals()
	if len(recs) != 1 || recs[0].Reason != "approved:recovery" || !strings.Contains(recs[0].Ref, "identity-file/v2 base=v1 source=helm by=oidc:corp:alice") {
		t.Fatalf("records %+v", recs)
	}
	// Now the Secret holds a floor: no second recovery.
	if _, err := g2.svc.ApproveSignInHelm(ctx, req); !errors.Is(err, ErrSignInRecoveryOnly) {
		t.Fatalf("recovery over a floor: %v", err)
	}
}

// The recovery is only for a version the gateways cannot check because
// they lost its key: a version made for another cell is refused, and the
// admin cannot approve over it.
func TestWipeRecoveryOnlyForAnUnknownKey(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	g := rc.approver("gw-1", helm)
	key := approvalKeyOf(t, g.svc)
	rc.st.setSignIn(approvedFile(t, key, "cell-other", 0, nil, 1, identityDoc("One")))
	rc.st.setGateways(g.svc)
	g.pass(context.Background())
	if !g.w.Waiting() {
		t.Fatal("a gateway took a version made for another cell")
	}
	sum := sha256.Sum256(identityDoc("One"))
	req := models.SignInApproveRequest{BaseVersion: 1, BaseSHA256: hex.EncodeToString(sum[:]), ContentSHA256: sumHex([]byte(helmIdentityFile))}
	if _, err := g.svc.ApproveSignInHelm(oidcCtx("oidc:corp:alice"), req); !errors.Is(err, ErrSignInRecoveryOnly) {
		t.Fatalf("recovery over another cell's version: %v", err)
	}
	if file, _ := g.svc.SignInFile(oidcCtx("oidc:corp:alice")); file.Recovery != nil {
		t.Fatal("the file view offers a recovery")
	}
	if rc.st.current().Version != 1 || g.floor(t).Version != 0 {
		t.Fatal("something was signed")
	}
	_ = identity.ApprovalRefusedOtherCell
}

// The known gap, pinned (plant P5): a Secret put back from a backup taken
// before the last rotation holds an older floor, and the cell's version
// is signed by a key that Secret no longer holds. With every gateway
// restarted, each waits on unknown_key. The admin's recovery is refused
// while the Secret holds a floor (decision b allows it only with none),
// and the file view offers none: nothing is signed over the floor.
func TestWipeRecoveryRefusedOverAFloor(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	g := rc.approver("gw-1", helm)
	one := identityDoc("One")
	rc.setSecretFloor(g.approvedNode, approvedFile(t, approvalKeyOf(t, g.svc), approvedTestCell, 0, nil, 1, one))
	_, lost, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	two := identityDoc("Two")
	rc.st.setSignIn(approvedFile(t, lost, approvedTestCell, 1, one, 2, two))
	rc.st.setGateways(g.svc)
	g.pass(context.Background())
	if !g.w.Waiting() {
		t.Fatal("a gateway took a version no key it knows signed")
	}
	ctx := oidcCtx("oidc:corp:alice")
	if file, _ := g.svc.SignInFile(ctx); file.Recovery != nil {
		t.Fatalf("the file view offers a recovery over the floor: %+v", file.Recovery)
	}
	req := models.SignInApproveRequest{BaseVersion: 2, BaseSHA256: sumHex(two), ContentSHA256: sumHex([]byte(helmIdentityFile))}
	if _, err := g.svc.ApproveSignInHelm(ctx, req); !errors.Is(err, ErrSignInRecoveryOnly) {
		t.Fatalf("recovery over a floor: %v", err)
	}
	if rc.st.current().Version != 2 || g.floor(t).Version != 1 || len(g.sink.approvals()) != 0 {
		t.Fatalf("something was signed: cell %d, floor %d, %d records", rc.st.current().Version, g.floor(t).Version, len(g.sink.approvals()))
	}
}

// A wiped Secret read while the gateway still holds version N, before the
// identity part of the pass approves N again: the admin's Helm recovery
// is refused, even on a cell at N+1 that no key the gateway knows signed.
// The rekey after the wipe is the way out, not the recovery (review R3).
func TestWipeRecoveryRefusedWhileAVersionIsHeld(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)
	ctx := oidcCtx("oidc:corp:alice")
	one := identityDoc("One")
	rc.st.propose("p1", 0, one, gw.now, time.Hour)
	if _, err := gw.svc.ApproveSignInProposal(ctx, "p1", approveReq(0, one)); err != nil {
		t.Fatal(err)
	}
	rc.secret.set(func(s *signerSecret) { s.data = nil })
	gw.svc.gatewayKeysPass(context.Background()) // reads the wiped Secret; the identity part has not run
	if f := gw.floor(t); f.Version != 0 {
		t.Fatalf("floor %d after the wipe", f.Version)
	}
	_, lost, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	two := identityDoc("Two")
	rc.st.setSignIn(approvedFile(t, lost, approvedTestCell, 1, one, 2, two))
	gw.pass(context.Background()) // reads the cell's version 2 and refuses it
	if gw.w.Waiting() || gw.svc.gatewaySigning.approved.Load().files.HeldVersion() != 1 {
		t.Fatal("the gateway does not hold version 1")
	}
	records := len(gw.sink.approvals())
	if file, err := gw.svc.SignInFile(ctx); err != nil || file.Recovery != nil {
		t.Fatalf("the file view offers a recovery while version 1 is held: %+v, %v", file.Recovery, err)
	}
	req := models.SignInApproveRequest{BaseVersion: 2, BaseSHA256: sumHex(two), ContentSHA256: sumHex([]byte(helmIdentityFile))}
	if _, err := gw.svc.ApproveSignInHelm(ctx, req); !errors.Is(err, ErrSignInRecoveryOnly) {
		t.Fatalf("a recovery while version 1 is held: %v", err)
	}
	if rc.st.current().Version != 2 || gw.floor(t).Version != 0 || len(gw.sink.approvals()) != records {
		t.Fatalf("something was signed: cell %d, floor %d", rc.st.current().Version, gw.floor(t).Version)
	}
}

// The Helm path runs only while the cell serves the floor's version. A
// cell at N+1 under a key no gateway knows (refused, so not held) gets no
// Helm change signed over it, with the floor and the held version both at
// N (review B7).
func TestHelmPathWaitsForTheCell(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)
	gw.signingPass() // the install file as version 1
	if cur := rc.st.current(); cur == nil || cur.Version != 1 || gw.floor(t).Version != 1 {
		t.Fatal("the install file was not signed as version 1")
	}
	_, lost, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rc.st.setSignIn(approvedFile(t, lost, approvedTestCell, 1, []byte(helmIdentityFile), 2, identityDoc("Two")))
	helm.set(identityDoc("Changed"))
	writes, records := len(rc.st.signInWrites), len(gw.sink.approvals())
	gw.signingPass()
	if gw.floor(t).Version != 1 || len(rc.st.signInWrites) != writes || len(gw.sink.approvals()) != records {
		t.Fatalf("a Helm change was signed over the cell's version 2: floor %d, %d writes, %d records",
			gw.floor(t).Version, len(rc.st.signInWrites)-writes, len(gw.sink.approvals())-records)
	}
	if gw.svc.gatewaySigning.approved.Load().files.HeldVersion() != 1 {
		t.Fatal("the gateway does not hold version 1")
	}
}

// #2819: a cell installed with no identity file, given one later in its
// Helm values. A gateway reads the Helm file only when it was made with
// one: the chart gives SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP, and
// pkg/daemon wires the reader (UseIdentityConfigMap), only to a pod made
// with identity.file on, and the operator does not make a running pod
// again for a values change. So the running gateways never sign the new
// file, and nobody can sign in, until a gateway is made again. The first
// gateway made again signs it as version 1, as on a fresh cell; the old
// gateway and the worker, which have no file of their own, then take that
// version without being made again.
func TestHelmFileAddedAfterAnInstallWithNone(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	// The install with no file: a gateway and a worker with no file of
	// their own, and no Helm reader.
	g := rc.gateway("gw-1")
	g.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), st: rc.st}, cells: []string{approvedTestCell}})
	g.gatewaySigningPass(ctx)
	old := rc.approvedNode(g, "")
	rc.worker.gatewaySigning = gatewaySigningState{}
	rc.worker.AttachCluster(&workerView{cellIDView: &cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: rc.st}, cells: []string{approvedTestCell}}, t: t})
	wk := rc.approvedNode(rc.worker, "")
	rc.st.setGateways(old.svc)
	passes := func() {
		for range 3 {
			old.svc.gatewaySigningPass(ctx)
			wk.pass(ctx)
		}
	}
	passes()
	if cur := rc.st.current(); cur != nil {
		t.Fatalf("the cell holds version %d with no identity file installed", cur.Version)
	}
	if inForce(old) != "" || inForce(wk) != "" {
		t.Fatal("a file is in force with no identity file installed")
	}

	// The Helm values now hold a file (the install run again with one),
	// but the running gateway has no reader: nothing is signed.
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	passes()
	if cur := rc.st.current(); cur != nil || inForce(old) != "" || inForce(wk) != "" {
		t.Fatal("the running gateway took the new Helm file without being made again")
	}

	// A gateway made again, with the file: its first pass signs it as
	// version 1.
	re := rc.approver("gw-2", helm)
	rc.st.setGateways(old.svc, re.svc)
	re.signingPass()
	cur := rc.st.current()
	if cur == nil || cur.Version != 1 || string(cur.Content) != helmIdentityFile {
		t.Fatalf("after a gateway was made again the cell holds %+v, want the Helm file as version 1", cur)
	}
	if helm.reads == 0 {
		t.Fatal("the gateway made again never read the Helm file")
	}
	// The old gateway and the worker take it, made again or not.
	passes()
	if inForce(re.approvedNode) != "Helm" || inForce(old) != "Helm" || inForce(wk) != "Helm" {
		t.Fatalf("in force: made again %q, old gateway %q, worker %q; want Helm on each", inForce(re.approvedNode), inForce(old), inForce(wk))
	}
}

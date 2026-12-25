package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signing"
)

const approvalCell = "cell-a"

// fileApproval is the approval of version over base, with bytes named by
// their text; base 0 has no hash.
func fileApproval(src identity.SignInSource, base uint64, baseText string, version uint64, text string) identity.SignInApproval {
	a := identity.SignInApproval{
		Source: src, Cell: approvalCell, BaseVersion: base, Version: version,
		ContentSHA256: sha256.Sum256([]byte(text)), Approver: "oidc:corp:alice",
	}
	if src == identity.SignInFromConsole {
		a.ProposalID = "sip_" + text
	}
	if base > 0 {
		a.BaseSHA256 = sha256.Sum256([]byte(baseText))
	}
	return a
}

// floorOf is the Secret's floor, checked under its approval keys.
func floorOf(t *testing.T, f *fakeAPI, ring *secrets.Cipher) (IdentityFloor, identity.SignInApproval) {
	t.Helper()
	st := stored(t, f, ring)
	if st.Identity == nil {
		t.Fatal("the Secret holds no floor")
	}
	a, ok := floorApproval(st, *st.Identity, approvalCell)
	if !ok {
		t.Fatal("the floor's approval does not check under the Secret's keys")
	}
	return cloneFloor(*st.Identity), a
}

// An approval is signed with the current approval key and written as the
// floor. The floor is where two approvals race: the same approval again
// is answered as done with nothing written, another one at a version the
// floor holds is stale, and so is one whose base is another file.
func TestApproveIdentity(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	v1 := fileApproval(identity.SignInFromConsole, 0, "", 1, "one")
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: v1}); !errors.Is(err, ErrNotSigning) || f.writes() != 0 {
		t.Fatalf("before a read: %v, %d writes", err, f.writes())
	}
	mustSync(t, g, 0, true)
	w := f.writes()
	out, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: v1})
	if err != nil || out.Again || out.Was != nil || out.KeyID != TokenKeyIDBit|1 || !out.ApprovedAt.Equal(clock.now()) || f.writes() != w+1 {
		t.Fatalf("the first approval: %+v, %v, %d writes", out, err, f.writes()-w)
	}
	fl, a := floorOf(t, f, ring)
	if fl.Version != 1 || !bytes.Equal(fl.ContentSHA256, v1.ContentSHA256[:]) || fl.HelmSHA256 != nil || a.ProposalID != "sip_one" || !a.ApprovedAt.Equal(clock.now()) {
		t.Fatalf("the floor: %+v, %+v", fl, a)
	}
	if !bytes.Equal(out.Floor.Approval, fl.Approval) {
		t.Fatal("the answer's floor is not the Secret's")
	}
	// The same approval from another admin: done, nothing written.
	again := v1
	again.Approver = "oidc:corp:bob"
	w = f.writes()
	if out, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: again}); err != nil || !out.Again || out.KeyID != 0 || f.writes() != w {
		t.Fatalf("the same approval: %+v, %v, %d writes", out, err, f.writes()-w)
	}
	sameBytes := v1
	sameBytes.ProposalID = "sip_other"
	for name, a := range map[string]identity.SignInApproval{
		"another proposal at version 1":      fileApproval(identity.SignInFromConsole, 0, "", 1, "uno"),
		"another proposal of the same bytes": sameBytes,
		"the Helm file at version 1":         fileApproval(identity.SignInFromHelm, 0, "", 1, "one"),
		"a base of another file":             fileApproval(identity.SignInFromConsole, 1, "uno", 2, "two"),
	} {
		if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: a}); !errors.Is(err, ErrIdentityStale) || f.writes() != w {
			t.Errorf("%s: %v, %d writes", name, err, f.writes()-w)
		}
	}
	// A Helm change sets the floor's Helm hash; a later approval with none
	// keeps it.
	helm := sha256.Sum256([]byte("two"))
	out, err = g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromHelm, 1, "one", 2, "two"), HelmSHA256: helm[:]})
	if err != nil || out.Was == nil || out.Was.Version != 1 || !bytes.Equal(out.Floor.HelmSHA256, helm[:]) {
		t.Fatalf("a Helm change: %+v, %v", out, err)
	}
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 2, "two", 3, "three")}); err != nil {
		t.Fatal(err)
	}
	if fl, _ := floorOf(t, f, ring); fl.Version != 3 || !bytes.Equal(fl.HelmSHA256, helm[:]) {
		t.Fatalf("a console approval after it: %+v", fl)
	}
	// FloorBelow: only while the floor is below it.
	v4 := fileApproval(identity.SignInFromConsole, 3, "three", 4, "four")
	w = f.writes()
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: v4, FloorBelow: 3}); !errors.Is(err, ErrIdentityFloorHeld) || f.writes() != w {
		t.Fatalf("a floor at FloorBelow: %v", err)
	}
	// NotSignedBy: refused while the Secret holds that key.
	ids := g.ApprovalKeyIDs()
	if len(ids) != 1 {
		t.Fatalf("approval key ids %v", ids)
	}
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: v4, FloorBelow: 4, NotSignedBy: ids[0]}); !errors.Is(err, ErrIdentityKeyHeld) || f.writes() != w {
		t.Fatalf("a rekey of a key the Secret holds: %v", err)
	}
	if out, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: v4, FloorBelow: 4, NotSignedBy: "k-lost"}); err != nil || out.Floor.Version != 4 {
		t.Fatalf("a rekey of a lost key: %+v, %v", out, err)
	}
	// An approval the format refuses is never signed.
	bad := fileApproval(identity.SignInFromConsole, 4, "four", 5, "five")
	bad.Approver = strings.Repeat("a", identity.MaxApproverLen+1)
	w = f.writes()
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: bad}); !errors.Is(err, ErrInvalid) || f.writes() != w {
		t.Fatalf("a malformed approval: %v", err)
	}
	// A state with no approval key (so no floor) waits for the pass.
	st := stored(t, f, ring)
	st.Generation++
	st.ApprovalKeys, st.Identity = nil, nil
	put(t, f, ring, st)
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 0, "", 1, "one")}); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("no approval key: %v", err)
	}
}

// A Secret put back from a backup holds an older floor than the version
// a gateway checked: RaiseIdentityFloor writes that version's own
// approval as the floor, signing nothing, only when a key the Secret
// holds signed it for this cell.
func TestRaiseIdentityFloor(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	if _, err := g.RaiseIdentityFloor(ctx, IdentityFloor{Version: 1}, approvalCell, nil); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("before a read: %v", err)
	}
	mustSync(t, g, 0, true)
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 0, "", 1, "one")}); err != nil {
		t.Fatal(err)
	}
	backup := stored(t, f, ring)
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 1, "one", 2, "two")}); err != nil {
		t.Fatal(err)
	}
	f2, _ := floorOf(t, f, ring)
	restore := func() {
		st := backup.clone()
		st.Generation = stored(t, f, ring).Generation + 1
		put(t, f, ring, st)
	}
	restore()
	otherCell := cloneFloor(f2)
	otherCell.Approval = nil
	if a, ok := floorApproval(stored(t, f, ring), f2, approvalCell); ok {
		a.Cell = "cell-b"
		otherCell.Approval, _ = identity.SignSignInApproval(ed25519.NewKeyFromSeed(stored(t, f, ring).ApprovalKeys[0].Seed), a)
	}
	otherBytes := cloneFloor(f2)
	otherBytes.ContentSHA256 = key(9)
	w := f.writes()
	for name, fl := range map[string]IdentityFloor{"another cell's": otherCell, "other bytes'": otherBytes} {
		if raised, err := g.RaiseIdentityFloor(ctx, fl, approvalCell, nil); !errors.Is(err, ErrInvalid) || raised || f.writes() != w {
			t.Errorf("%s approval: %v %v", name, raised, err)
		}
	}
	helm := key(7)
	if raised, err := g.RaiseIdentityFloor(ctx, f2, approvalCell, helm); err != nil || !raised || f.writes() != w+1 {
		t.Fatalf("raise: %v %v", raised, err)
	}
	if fl, _ := floorOf(t, f, ring); fl.Version != 2 || !bytes.Equal(fl.Approval, f2.Approval) || !bytes.Equal(fl.HelmSHA256, helm) {
		t.Fatalf("the raised floor: %+v", fl)
	}
	if raised, err := g.RaiseIdentityFloor(ctx, f2, approvalCell, helm); err != nil || raised || f.writes() != w+1 {
		t.Fatalf("a raise to the floor: %v %v", raised, err)
	}
}

// RevertIdentity puts the floor back only while it is still the one the
// refused approval wrote, and only to the version below, approved under a
// key the Secret holds; nil puts back none.
func TestRevertIdentity(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	one, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 0, "", 1, "one")})
	if err != nil {
		t.Fatal(err)
	}
	two, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 1, "one", 2, "two")})
	if err != nil {
		t.Fatal(err)
	}
	three, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromConsole, 2, "two", 3, "three")})
	if err != nil {
		t.Fatal(err)
	}
	w := f.writes()
	skip := cloneFloor(one.Floor)
	skip.Version = 0
	for name, was := range map[string]*IdentityFloor{"a floor that is not its approval's": &skip, "a floor two below": &one.Floor} {
		if _, err := g.RevertIdentity(ctx, three.Floor, was, approvalCell); !errors.Is(err, ErrInvalid) || f.writes() != w {
			t.Fatalf("a revert to %s: %v", name, err)
		}
	}
	if reverted, err := g.RevertIdentity(ctx, three.Floor, &two.Floor, approvalCell); err != nil || !reverted || f.writes() != w+1 {
		t.Fatalf("revert of version 3: %v %v", reverted, err)
	}
	w = f.writes()
	if reverted, err := g.RevertIdentity(ctx, two.Floor, &one.Floor, approvalCell); err != nil || !reverted || f.writes() != w+1 {
		t.Fatalf("revert: %v %v", reverted, err)
	}
	if fl, _ := floorOf(t, f, ring); fl.Version != 1 || !bytes.Equal(fl.Approval, one.Floor.Approval) {
		t.Fatalf("the floor after: %+v", fl)
	}
	// Again, or over another floor: nothing written.
	if reverted, err := g.RevertIdentity(ctx, two.Floor, &one.Floor, approvalCell); err != nil || reverted || f.writes() != w+1 {
		t.Fatalf("a second revert: %v %v", reverted, err)
	}
	if reverted, err := g.RevertIdentity(ctx, one.Floor, nil, approvalCell); err != nil || !reverted {
		t.Fatalf("a revert to none: %v %v", reverted, err)
	}
	if stored(t, f, ring).Identity != nil {
		t.Fatal("a floor after a revert to none")
	}
	if reverted, err := g.RevertIdentity(ctx, one.Floor, nil, approvalCell); err != nil || reverted {
		t.Fatalf("a revert of no floor: %v %v", reverted, err)
	}
}

// The ids and the floor's approval as the gateway read them last.
func TestSignerApprovalKeyIDsAndFloor(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	if g.ApprovalKeyIDs() != nil {
		t.Fatal("ids before a read")
	}
	if _, ok := g.FloorApproval(approvalCell); ok {
		t.Fatal("a floor before a read")
	}
	mustSync(t, g, 0, true)
	st := stored(t, f, ring)
	want, err := signing.KeyID(ed25519.NewKeyFromSeed(st.ApprovalKeys[0].Seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	if ids := g.ApprovalKeyIDs(); len(ids) != 1 || ids[0] != want {
		t.Fatalf("ids %v, want %s", ids, want)
	}
	if _, ok := g.FloorApproval(approvalCell); ok {
		t.Fatal("a floor with none in the Secret")
	}
	if _, err := g.ApproveIdentity(context.Background(), IdentityApproval{Approval: fileApproval(identity.SignInFromHelm, 0, "", 1, "one")}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, g, 0, true)
	if a, ok := g.FloorApproval(approvalCell); !ok || a.Version != 1 || a.Source != identity.SignInFromHelm {
		t.Fatalf("FloorApproval = %+v, %v", a, ok)
	}
	if _, ok := g.FloorApproval("cell-b"); ok {
		t.Fatal("the floor checks for another cell")
	}
	if _, ok := approvalKeySet(State{}); ok {
		t.Fatal("a key set of no keys")
	}
}

// A rotation approves the floor again under the new key, as the next
// version with the same bytes, in the same write; the old key is gone. A
// floor whose approval does not check under the key going out is dropped,
// never signed, so the rotation still runs. A rekey the format refuses
// stops the rotation with nothing written.
func TestRotateRekeysTheFloor(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	helm := key(5)
	if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromHelm, 0, "", 1, "one"), HelmSHA256: helm}); err != nil {
		t.Fatal(err)
	}
	old, _, err := g.ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	rekey := IdentityRekey{Cell: approvalCell, Approver: "node:gw-1"}
	long := IdentityRekey{Cell: approvalCell, Approver: strings.Repeat("a", identity.MaxApproverLen+1)}
	w := f.writes()
	if _, err := g.RotateApprovalKey(ctx, old, long); !errors.Is(err, ErrInvalid) || f.writes() != w {
		t.Fatalf("a rekey the format refuses: %v", err)
	}
	out, err := g.RotateApprovalKey(ctx, old, rekey)
	if err != nil || !out.Rotated || out.Identity == nil || out.Identity.Version != 2 || out.IdentityWas != 1 || out.IdentityDropped {
		t.Fatalf("rotate: %+v, %v", out, err)
	}
	fl, a := floorOf(t, f, ring)
	sum := sha256.Sum256([]byte("one"))
	if fl.Version != 2 || !bytes.Equal(fl.ContentSHA256, sum[:]) || !bytes.Equal(fl.HelmSHA256, helm) || !bytes.Equal(fl.Approval, out.Identity.Approval) {
		t.Fatalf("the rekeyed floor: %+v", fl)
	}
	if a.Source != identity.SignInFromRekey || a.BaseVersion != 1 || a.BaseSHA256 != sum || a.Approver != "node:gw-1" || !a.ApprovedAt.Equal(clock.now()) {
		t.Fatalf("the rekey: %+v", a)
	}
	// A floor no key the Secret holds approved: dropped.
	st := stored(t, f, ring)
	st.Generation++
	st.Identity = &IdentityFloor{Version: 3, ContentSHA256: key(3), Approval: []byte("not an approval")}
	put(t, f, ring, st)
	mustSync(t, g, 0, true)
	cur, _, _ := g.ApprovalKey()
	out, err = g.RotateApprovalKey(ctx, cur, rekey)
	if err != nil || !out.Rotated || out.Identity != nil || !out.IdentityDropped || out.IdentityWas != 3 {
		t.Fatalf("rotate over a floor that does not check: %+v, %v", out, err)
	}
	if stored(t, f, ring).Identity != nil {
		t.Fatal("the rotation kept a floor no key approved")
	}
}

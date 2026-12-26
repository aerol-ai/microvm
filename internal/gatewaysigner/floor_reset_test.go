package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
)

// lostApproval is an approval signed by a key no Secret of these tests
// holds: the key a restore lost.
func lostApproval(t *testing.T, a identity.SignInApproval) []byte {
	t.Helper()
	a.ApprovedAt = time.Unix(1_800_000_000, 0)
	signed, err := identity.SignSignInApproval(ed25519.NewKeyFromSeed(key(9)), a)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// resetFloorOf is version's floor with the bytes text and the approval signed.
func resetFloorOf(version uint64, text string, signed []byte) IdentityFloor {
	sum := sha256.Sum256([]byte(text))
	return IdentityFloor{Version: version, ContentSHA256: sum[:], Approval: signed}
}

// #2228: a Secret put back from before the last rotation holds floor 1,
// which its key signed; the cell serves version 2, which the lost key
// signed. The reset rotates the key and moves the floor to 2 in one
// write, and nothing else: a floor that moved, a floor no key approved, a
// target a held key approved, or a malformed reset writes nothing. A retry
// answers Again; another key current writes nothing, as for a rotation.
func TestResetIdentityFloor(t *testing.T) {
	one := fileApproval(identity.SignInFromHelm, 0, "", 1, "one")
	two := fileApproval(identity.SignInFromConsole, 1, "one", 2, "two")
	for _, tc := range []struct {
		name string
		// floor: "one" (approved), "junk" (no key approved it), "" none.
		floor string
		// held: the target's approval is signed by the Secret's key.
		held    bool
		from    CheckedIdentity
		to      func(t *testing.T) IdentityFloor
		ifOther bool
		noCell  bool
		// ifZero names no key; stale lets the read go stale; noRandom
		// fails the new key.
		ifZero, stale, noRandom bool
		err                     error
		// rotated: the reset wrote.
		rotated bool
	}{
		{name: "the stuck Secret", floor: "one", from: *checkedOf(1, "one"), rotated: true},
		{name: "another key is current", floor: "one", from: *checkedOf(1, "one"), ifOther: true},
		{name: "the floor names another file", floor: "one", from: *checkedOf(1, "other"), err: ErrFloorResetMoved},
		{name: "the floor is another version", floor: "one", from: *checkedOf(2, "one"), err: ErrFloorResetMoved,
			to: func(t *testing.T) IdentityFloor { return resetFloorOf(3, "three", lostApproval(t, two)) }},
		{name: "no floor", from: *checkedOf(1, "one"), err: ErrFloorResetMoved},
		{name: "a floor no key approved", floor: "junk", from: *checkedOf(1, "one"), err: ErrFloorResetRefused},
		{name: "a key the Secret holds approved the target", floor: "one", held: true, from: *checkedOf(1, "one"), err: ErrFloorResetRefused},
		{name: "no cell", floor: "one", noCell: true, from: *checkedOf(1, "one"), err: ErrInvalid},
		{name: "no key named", floor: "one", ifZero: true, from: *checkedOf(1, "one"), err: ErrInvalid},
		{name: "a read gone stale", floor: "one", stale: true, from: *checkedOf(1, "one"), err: ErrNotSigning},
		{name: "no randomness for the new key", floor: "one", noRandom: true, from: *checkedOf(1, "one")},
		{name: "no floor named", floor: "one", from: CheckedIdentity{}, err: ErrInvalid},
		{name: "a target not above the floor", floor: "one", from: *checkedOf(1, "one"),
			to: func(t *testing.T) IdentityFloor { return resetFloorOf(1, "two", lostApproval(t, two)) }, err: ErrInvalid},
		{name: "a target with no approval", floor: "one", from: *checkedOf(1, "one"),
			to: func(*testing.T) IdentityFloor { return resetFloorOf(2, "two", nil) }, err: ErrInvalid},
		{name: "a target with no hash", floor: "one", from: *checkedOf(1, "one"),
			to: func(t *testing.T) IdentityFloor { return IdentityFloor{Version: 2, Approval: lostApproval(t, two)} }, err: ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			ctx := context.Background()
			mustSync(t, g, 0, true)
			switch tc.floor {
			case "one":
				if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: one, HelmSHA256: key(5)}); err != nil {
					t.Fatal(err)
				}
			case "junk":
				st := stored(t, f, ring)
				st.Generation++
				st.Identity = &IdentityFloor{Version: 1, ContentSHA256: checkedOf(1, "one").ContentSHA256, Approval: []byte("not an approval")}
				put(t, f, ring, st)
				mustSync(t, g, 0, true)
			}
			to := resetFloorOf(2, "two", lostApproval(t, two))
			if tc.held {
				_, priv, err := g.ApprovalSigner()
				if err != nil {
					t.Fatal(err)
				}
				two := two
				two.ApprovedAt = time.Unix(1_800_000_000, 0)
				signed, err := identity.SignSignInApproval(priv, two)
				if err != nil {
					t.Fatal(err)
				}
				to.Approval = signed
			}
			if tc.to != nil {
				to = tc.to(t)
			}
			old, _, err := g.ApprovalKey()
			if err != nil {
				t.Fatal(err)
			}
			ifCurrent := old
			if tc.ifOther {
				ifCurrent = old + 77
			}
			if tc.ifZero {
				ifCurrent = 0
			}
			if tc.stale {
				clock.add(FreshFor + time.Second)
			}
			if tc.noRandom {
				g.rand = bytes.NewReader(nil)
				defer func() { g.rand = nil }()
			}
			r := FloorReset{Cell: approvalCell, From: tc.from, To: to}
			if tc.noCell {
				r.Cell = ""
			}
			before := stored(t, f, ring)
			w := f.writes()
			out, err := g.ResetIdentityFloor(ctx, ifCurrent, r)
			if tc.noRandom {
				tc.err = err // any error: no key is made without randomness
				if err == nil {
					t.Fatal("a new key was made with no randomness")
				}
			}
			if !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
				t.Fatalf("reset = %+v, %v; want %v", out, err, tc.err)
			}
			if !tc.rotated {
				after := stored(t, f, ring)
				if f.writes() != w || out.Rotation.Rotated || after.Generation != before.Generation {
					t.Fatalf("reset = %+v, %d writes; want nothing written", out, f.writes()-w)
				}
				return
			}
			st := stored(t, f, ring)
			if !out.Rotation.Rotated || out.Again || out.Rotation.Previous != old || out.Rotation.FloorWas != 1 || out.Rotation.IdentityWas != 1 ||
				len(st.ApprovalKeys) != 1 || st.ApprovalKeys[0].ID == old || st.ApprovalKeys[0].ID != out.Rotation.KeyID {
				t.Fatalf("reset = %+v; keys after: %+v", out, st.ApprovalKeys)
			}
			fl := st.Identity
			if fl == nil || fl.Version != 2 || !bytes.Equal(fl.ContentSHA256, to.ContentSHA256) || !bytes.Equal(fl.Approval, to.Approval) || !IsHelmUnread(fl.HelmSHA256) {
				t.Fatalf("the floor after the reset is %+v, want version 2 with the cell's approval and HelmUnread", fl)
			}
			if st.ResetPending != 0 || st.ApprovalRotated == nil || st.ApprovalRotated.Generation != st.Generation {
				t.Fatalf("the reset is not a rotation: %+v", st.ApprovalRotated)
			}
			// The operator's retry (the CLI's, after a lost answer) names
			// the old key: Again, and nothing written.
			mustSync(t, g, 0, true)
			w = f.writes()
			again, err := g.ResetIdentityFloor(ctx, old, r)
			if err != nil || !again.Again || again.Rotation.Rotated || f.writes() != w || again.Rotation.Identity == nil || again.Rotation.Identity.Version != 2 {
				t.Fatalf("the retry = %+v, %v, %d writes; want Again and nothing written", again, err, f.writes()-w)
			}
		})
	}
}

// The admin's recovery over a reset floor (#2228) writes only while the
// Secret's floor is exactly that floor and no key it holds approved it; a
// retry answers Again. RevertIdentity puts the reset floor back when the
// cell refuses the recovery for good, since the recovery's own approval
// names it; any other floor that does not check is still refused.
func TestApproveOverAResetFloor(t *testing.T) {
	one := fileApproval(identity.SignInFromHelm, 0, "", 1, "one")
	two := fileApproval(identity.SignInFromConsole, 1, "one", 2, "two")
	three := fileApproval(identity.SignInFromHelm, 2, "two", 3, "three")
	setup := func(t *testing.T) (*Signer, *fakeAPI, IdentityFloor) {
		ring, f, clock := dataRing(t), emptySecret(), newClock()
		g := signerOn(t, f, ring, clock)
		mustSync(t, g, 0, true)
		if _, err := g.ApproveIdentity(context.Background(), IdentityApproval{Approval: one, HelmSHA256: key(5)}); err != nil {
			t.Fatal(err)
		}
		old, _, _ := g.ApprovalKey()
		to := resetFloorOf(2, "two", lostApproval(t, two))
		if _, err := g.ResetIdentityFloor(context.Background(), old, FloorReset{Cell: approvalCell, From: *checkedOf(1, "one"), To: to}); err != nil {
			t.Fatal(err)
		}
		return g, f, to
	}
	for _, tc := range []struct {
		name    string
		floorIs *CheckedIdentity
		err     error
	}{
		{name: "the reset floor", floorIs: checkedOf(2, "two")},
		{name: "another file at that version", floorIs: checkedOf(2, "other"), err: ErrIdentityStale},
		{name: "another version", floorIs: checkedOf(1, "one"), err: ErrIdentityStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, f, _ := setup(t)
			w := f.writes()
			made, err := g.ApproveIdentity(context.Background(), IdentityApproval{Approval: three, HelmSHA256: key(6), FloorIs: tc.floorIs})
			if !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
				t.Fatalf("approve = %+v, %v; want %v", made, err, tc.err)
			}
			if tc.err != nil {
				if f.writes() != w {
					t.Fatal("a refused recovery wrote")
				}
				return
			}
			if made.Floor.Version != 3 || made.Again {
				t.Fatalf("approve = %+v", made)
			}
			again, err := g.ApproveIdentity(context.Background(), IdentityApproval{Approval: three, HelmSHA256: key(6), FloorIs: tc.floorIs})
			if err != nil || !again.Again {
				t.Fatalf("the retry = %+v, %v; want Again", again, err)
			}
		})
	}
	t.Run("a floor a held key approved", func(t *testing.T) {
		ring, f, clock := dataRing(t), emptySecret(), newClock()
		g := signerOn(t, f, ring, clock)
		mustSync(t, g, 0, true)
		ctx := context.Background()
		for _, a := range []identity.SignInApproval{one, two} {
			if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: a}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: three, FloorIs: checkedOf(2, "two")}); !errors.Is(err, ErrIdentityStale) {
			t.Fatalf("a recovery over an approved floor = %v, want ErrIdentityStale", err)
		}
	})
	t.Run("the refused recovery goes back to the reset floor", func(t *testing.T) {
		g, f, reset := setup(t)
		ctx := context.Background()
		made, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: three, FloorIs: checkedOf(2, "two")})
		if err != nil {
			t.Fatal(err)
		}
		other := resetFloorOf(2, "other", reset.Approval)
		if _, err := g.RevertIdentity(ctx, made.Floor, &other, approvalCell); !errors.Is(err, ErrInvalid) {
			t.Fatalf("a revert to a floor the recovery does not name = %v, want ErrInvalid", err)
		}
		reverted, err := g.RevertIdentity(ctx, made.Floor, &reset, approvalCell)
		if err != nil || !reverted {
			t.Fatalf("revert = %v, %v", reverted, err)
		}
		st := stored(t, f, dataRing(t))
		if fl := st.Identity; fl == nil || fl.Version != 2 || !bytes.Equal(fl.Approval, reset.Approval) {
			t.Fatalf("the floor after the revert is %+v, want the reset floor", fl)
		}
	})
}

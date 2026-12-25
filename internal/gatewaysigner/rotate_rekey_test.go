package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/identity"
)

// checkedOf is the checked identity-file version with the bytes text.
func checkedOf(version uint64, text string) *CheckedIdentity {
	sum := sha256.Sum256([]byte(text))
	return &CheckedIdentity{Version: version, ContentSHA256: sum[:]}
}

// A rotation approves again, under the new key and in the same write, the
// version the gateway checked, never a floor below it (#2168 decision 1;
// PR B review P2): a Secret put back from a backup holds floor 1 while the
// gateways use 2, and approving version 1's file as version 2 would give
// version 2 two files. The Secret's floor gives only its Helm hash, when
// it is the checked file. A gateway that has not checked the Secret's
// floor does not rotate. A floor no key approved is dropped, never signed,
// so it never blocks a rotation. A rekey the format refuses stops the
// rotation with nothing written.
func TestRotateRekeysTheCheckedVersion(t *testing.T) {
	helm := key(5)
	one := []identity.SignInApproval{fileApproval(identity.SignInFromHelm, 0, "", 1, "one")}
	two := append(one[:1:1], fileApproval(identity.SignInFromConsole, 1, "one", 2, "two"))
	for _, tc := range []struct {
		name     string
		floor    []identity.SignInApproval
		junk     bool
		cell     string
		approver string
		checked  *CheckedIdentity
		helm     []byte
		err      error
		// want is the floor's version after, 0 for none; text its bytes.
		want          uint64
		text          string
		helmAfter     []byte
		was, floorWas uint64
		dropped       bool
	}{
		{name: "the floor is the checked version", floor: one, checked: checkedOf(1, "one"), helm: key(7),
			want: 2, text: "one", helmAfter: helm, was: 1, floorWas: 1},
		{name: "a floor put back below the checked version", floor: one, checked: checkedOf(2, "two"), helm: key(7),
			want: 3, text: "two", helmAfter: key(7), was: 2, floorWas: 1},
		{name: "the same, the Helm file not read", floor: one, checked: checkedOf(2, "two"), helm: HelmUnread(),
			want: 3, text: "two", helmAfter: HelmUnread(), was: 2, floorWas: 1},
		{name: "the same, a gateway with no Helm file", floor: one, checked: checkedOf(2, "two"),
			want: 3, text: "two", helmAfter: helm, was: 2, floorWas: 1},
		{name: "a wiped Secret", checked: checkedOf(2, "two"), helm: key(7),
			want: 3, text: "two", helmAfter: key(7), was: 2},
		{name: "the floor's version with another file", floor: one, checked: checkedOf(1, "other"), helm: key(7),
			want: 2, text: "other", helmAfter: key(7), was: 1, floorWas: 1},
		{name: "a floor no key approved, above the checked version", floor: one, junk: true, checked: checkedOf(1, "one"), helm: key(7),
			want: 2, text: "one", helmAfter: key(7), was: 1, floorWas: 3},
		{name: "a floor no key approved, nothing checked", floor: one, junk: true, was: 3, floorWas: 3, dropped: true},
		{name: "nothing checked and no floor"},
		{name: "a version 0 checked counts as none", checked: &CheckedIdentity{}},
		{name: "nothing checked under a floor", floor: one, err: ErrIdentityUnchecked},
		{name: "a version 0 checked under a floor", floor: one, checked: &CheckedIdentity{}, err: ErrIdentityUnchecked},
		{name: "a version below the floor checked", floor: two, checked: checkedOf(1, "one"), err: ErrIdentityUnchecked},
		{name: "no cell to approve it for", floor: one, cell: "-", checked: checkedOf(1, "one"), err: ErrIdentityApproved},
		{name: "a rekey the format refuses", floor: one, approver: strings.Repeat("a", identity.MaxApproverLen+1), checked: checkedOf(1, "one"), err: ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			ctx := context.Background()
			mustSync(t, g, 0, true)
			for _, a := range tc.floor {
				if _, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: a, HelmSHA256: helm}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.junk {
				st := stored(t, f, ring)
				st.Generation++
				st.Identity = &IdentityFloor{Version: 3, ContentSHA256: key(3), Approval: []byte("not an approval")}
				put(t, f, ring, st)
				mustSync(t, g, 0, true)
			}
			old, _, err := g.ApprovalKey()
			if err != nil {
				t.Fatal(err)
			}
			r := IdentityRekey{Cell: approvalCell, Approver: "node:gw-1", Checked: tc.checked, Helm: tc.helm}
			if tc.cell == "-" {
				r.Cell = ""
			}
			if tc.approver != "" {
				r.Approver = tc.approver
			}
			w := f.writes()
			out, err := g.RotateApprovalKey(ctx, old, r)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || f.writes() != w || out.Rotated {
					t.Fatalf("rotate = %+v, %v, %d writes; want %v and nothing written", out, err, f.writes()-w, tc.err)
				}
				if cur, _, _ := g.ApprovalKey(); cur != old {
					t.Fatalf("the approval key is %d, want %d still", cur, old)
				}
				return
			}
			if err != nil || !out.Rotated || out.IdentityWas != tc.was || out.FloorWas != tc.floorWas || out.IdentityDropped != tc.dropped {
				t.Fatalf("rotate = %+v, %v", out, err)
			}
			st := stored(t, f, ring)
			if len(st.ApprovalKeys) != 1 || st.ApprovalKeys[0].ID == old {
				t.Fatalf("approval keys after the rotation: %+v", st.ApprovalKeys)
			}
			if tc.want == 0 {
				if st.Identity != nil || out.Identity != nil {
					t.Fatalf("a floor after a rotation that approves nothing again: %+v", st.Identity)
				}
				return
			}
			fl, a := floorOf(t, f, ring)
			sum := sha256.Sum256([]byte(tc.text))
			if fl.Version != tc.want || !bytes.Equal(fl.ContentSHA256, sum[:]) || !bytes.Equal(fl.HelmSHA256, tc.helmAfter) || !bytes.Equal(fl.Approval, out.Identity.Approval) {
				t.Fatalf("the floor: version %d, helm %x, same approval %v; want %d of %q, helm %x",
					fl.Version, fl.HelmSHA256, bytes.Equal(fl.Approval, out.Identity.Approval), tc.want, tc.text, tc.helmAfter)
			}
			if a.Source != identity.SignInFromRekey || a.BaseVersion != tc.want-1 || a.BaseSHA256 != sum || a.ContentSHA256 != sum ||
				a.Approver != "node:gw-1" || !a.ApprovedAt.Equal(clock.now()) {
				t.Fatalf("the rekey: %+v", a)
			}
		})
	}
}

// A floor caught up or rekeyed while the Helm file could not be read
// holds HelmUnread; the next read is written as its Helm hash, signing
// nothing, and only while the floor is still that one.
func TestAdoptHelmFile(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	v1 := fileApproval(identity.SignInFromHelm, 0, "", 1, "one")
	if _, err := g.AdoptHelmFile(ctx, IdentityFloor{Version: 1}, key(9)); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("before a read: %v", err)
	}
	mustSync(t, g, 0, true)
	for _, bad := range [][]byte{nil, key(9)[:3], HelmUnread()} {
		if _, err := g.AdoptHelmFile(ctx, IdentityFloor{Version: 1}, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("a Helm hash %x: %v", bad, err)
		}
	}
	w := f.writes()
	if adopted, err := g.AdoptHelmFile(ctx, IdentityFloor{Version: 1}, key(9)); err != nil || adopted || f.writes() != w {
		t.Fatalf("no floor: %v, %v", adopted, err)
	}
	made, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: v1, HelmSHA256: HelmUnread()})
	if err != nil || !IsHelmUnread(made.Floor.HelmSHA256) {
		t.Fatalf("approve: %+v, %v", made, err)
	}
	stale := made.Floor
	stale.Version = 2
	w = f.writes()
	if adopted, err := g.AdoptHelmFile(ctx, stale, key(9)); err != nil || adopted || f.writes() != w {
		t.Fatalf("another floor: %v, %v", adopted, err)
	}
	if adopted, err := g.AdoptHelmFile(ctx, made.Floor, key(9)); err != nil || !adopted {
		t.Fatalf("adopt: %v, %v", adopted, err)
	}
	fl, _ := floorOf(t, f, ring)
	if fl.Version != 1 || !bytes.Equal(fl.Approval, made.Floor.Approval) || !bytes.Equal(fl.HelmSHA256, key(9)) {
		t.Fatalf("the floor after: %+v", fl)
	}
	// Once read, the floor is no longer HelmUnread: nothing more is written.
	w = f.writes()
	if adopted, err := g.AdoptHelmFile(ctx, made.Floor, key(8)); err != nil || adopted || f.writes() != w {
		t.Fatalf("adopt again: %v, %v", adopted, err)
	}
	if IsHelmUnread(key(9)) || IsHelmUnread(nil) || !IsHelmUnread(HelmUnread()) {
		t.Fatal("IsHelmUnread")
	}
}

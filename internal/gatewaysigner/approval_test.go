package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// withNewApproval puts one new approval key, made by the write of gen, in
// place of every approval key, current or on its way out, and empties the
// made list. The token keys, the revoked list and its log stay as they
// were. A state with an approved identity file is refused: the old key
// signed it.
func TestWithNewApproval(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	exp := now.Unix() + 3600
	twoKeys := madeState(2, 3, exp)
	twoKeys.ApprovalKeys = []ApprovalKey{
		{ID: TokenKeyIDBit | 2, Seed: key(11), Created: 1_800_000_000, NotAfter: now.Unix() + 60},
		{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000},
	}
	approved := madeState(0, 1, exp)
	approved.Identity = &IdentityFloor{Version: 1, ContentSHA256: key(3), Approval: []byte("signed approval")}
	clash := madeState(0, 0, exp)
	clash.ApprovalKeys[0].ID = TokenKeyIDBit | 5
	for name, tc := range map[string]struct {
		st   State
		want error
	}{
		"one current key":               {madeState(1, 2, exp), nil},
		"a key on its way out too":      {twoKeys, nil},
		"no made list":                  {madeState(1, 0, exp), nil},
		"an approved identity file":     {approved, ErrIdentityApproved},
		"the new id already in it":      {clash, ErrInvalid},
		"an empty state's first key":    {goodState(), nil},
		"made tokens at the list's cap": {madeState(MaxRevoked-1, 1, exp), nil},
	} {
		before := tc.st.clone()
		next, err := tc.st.withNewApproval(5, now, bytes.NewReader(key(42)))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		if len(tc.st.Made) != len(before.Made) || len(tc.st.ApprovalKeys) != len(before.ApprovalKeys) {
			t.Errorf("%s: the state it came from changed", name)
		}
		if tc.want != nil {
			continue
		}
		next.Generation = 5
		want := ApprovalKey{ID: TokenKeyIDBit | 5, Seed: key(42), Created: now.Unix()}
		if len(next.ApprovalKeys) != 1 || next.ApprovalKeys[0].String() != want.String() || !bytes.Equal(next.ApprovalKeys[0].Seed, want.Seed) {
			t.Errorf("%s: approval keys %v", name, next.ApprovalKeys)
		}
		if next.Made != nil || !maps.Equal(next.Revoked, tc.st.Revoked) || next.RevokedHead() != tc.st.RevokedHead() || len(next.TokenKeys) != len(tc.st.TokenKeys) {
			t.Errorf("%s: made %d, revoked %d of %d, %d token keys", name, len(next.Made), len(next.Revoked), len(tc.st.Revoked), len(next.TokenKeys))
		}
		if err := next.Validate(); err != nil {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
	if _, err := madeState(0, 0, exp).withNewApproval(5, now, bytes.NewReader(nil)); err == nil {
		t.Fatal("a key from no randomness")
	}
}

// The operator's rotation through one gateway: the Secret first, then the
// gateway signs and publishes with the new key at once, and the old one is
// gone from its entries. Only the key named rotates, so a retry, or a
// second gateway asked the same, writes nothing. A Secret the next pass
// must change first, and a state with an approved identity file, write
// nothing either.
func TestSignerRotateApprovalKey(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	if _, _, err := g.ApprovalKey(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("ApprovalKey before a read: %v", err)
	}
	if _, err := g.RotateApprovalKey(ctx, TokenKeyIDBit|1); !errors.Is(err, ErrNotSigning) || f.writes() != 0 {
		t.Fatalf("an empty Secret: %v, %d writes", err, f.writes())
	}
	mustSync(t, g, 0, true)
	old, gen, err := g.ApprovalKey()
	if err != nil || old != TokenKeyIDBit|1 || gen != 1 {
		t.Fatalf("ApprovalKey = %d, %d, %v", old, gen, err)
	}
	// A read gone stale names no key: the Secret may have moved since.
	clock.add(FreshFor + time.Second)
	if _, _, err := g.ApprovalKey(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("ApprovalKey after a stale read: %v", err)
	}
	mustSync(t, g, 0, true)
	exp := clock.now().Unix() + 3600
	for i := range 3 {
		if err := g.AddMade(ctx, testID(i), exp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.RevokeToken(ctx, testID(0), 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RotateApprovalKey(ctx, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no key named: %v", err)
	}
	before := stored(t, f, ring)
	w := f.writes()
	out, err := g.RotateApprovalKey(ctx, old)
	if err != nil || !out.Rotated || out.Previous != old || out.KeyID == old || out.Generation != before.Generation+1 || f.writes() != w+1 {
		t.Fatalf("a rotation: %+v, %v, %d writes", out, err, f.writes()-w)
	}
	after := stored(t, f, ring)
	if a, ok := after.CurrentApproval(); !ok || a.ID != out.KeyID || len(after.ApprovalKeys) != 1 || after.Generation != out.Generation {
		t.Fatalf("the Secret after: %+v", after)
	}
	if after.Made != nil || !maps.Equal(after.Revoked, before.Revoked) || after.RevokedHead() != before.RevokedHead() {
		t.Fatalf("the lists after: made %v, revoked %v", after.Made, after.Revoked)
	}
	// The new key signs at once: no key on its way out to sign meanwhile.
	kid, signer, err := g.ApprovalSigner()
	if err != nil || kid != out.KeyID || !signer.Public().(ed25519.PublicKey).Equal(ed25519.NewKeyFromSeed(after.ApprovalKeys[0].Seed).Public()) {
		t.Fatalf("ApprovalSigner = %d, %v", kid, err)
	}
	_, entries, err := g.Entries()
	if err != nil {
		t.Fatal(err)
	}
	if got := entriesOf(t, ring, entries, signedkey.UseApproval); len(got) != 1 || got[out.KeyID].Generation != out.Generation {
		t.Fatalf("approval entries %v", got)
	}
	// A retry, and a second gateway, name the old key: nothing to do.
	w = f.writes()
	if again, err := g.RotateApprovalKey(ctx, old); err != nil || again.Rotated || again.KeyID != out.KeyID || again.Previous != 0 || f.writes() != w {
		t.Fatalf("a retry: %+v, %v, %d writes", again, err, f.writes()-w)
	}
	other := signerOn(t, f, ring, clock)
	mustSync(t, other, 0, true)
	if again, err := other.RotateApprovalKey(ctx, old); err != nil || again.Rotated || again.KeyID != out.KeyID || f.writes() != w {
		t.Fatalf("a second gateway: %+v, %v, %d writes", again, err, f.writes()-w)
	}
	// Below the published generation the pass must rotate first.
	if _, err := g.Sync(ctx, after.Generation+5, true); err != nil {
		t.Fatal(err)
	}
	put(t, f, ring, after)
	w = f.writes()
	if _, err := g.RotateApprovalKey(ctx, out.KeyID); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("a rolled-back Secret: %v, %d writes", err, f.writes()-w)
	}
	// An approved identity file stops it.
	approved := after.clone()
	approved.Generation = after.Generation + 10
	approved.Identity = &IdentityFloor{Version: 1, ContentSHA256: key(3), Approval: []byte("signed approval")}
	put(t, f, ring, approved)
	w = f.writes()
	if _, err := g.RotateApprovalKey(ctx, out.KeyID); !errors.Is(err, ErrIdentityApproved) || f.writes() != w {
		t.Fatalf("an approved identity file: %v, %d writes", err, f.writes()-w)
	}
	// A state with no approval key yet waits for the pass.
	none := after.clone()
	none.Generation, none.ApprovalKeys = after.Generation+11, nil
	put(t, f, ring, none)
	if _, err := g.RotateApprovalKey(ctx, out.KeyID); !errors.Is(err, ErrNotSigning) || f.writes() != w+1 {
		t.Fatalf("no approval key: %v, %d writes", err, f.writes()-w)
	}
}

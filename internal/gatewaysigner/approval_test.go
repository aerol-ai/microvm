package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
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
		next, err := tc.st.withNewApproval(5, now, bytes.NewReader(key(42)), IdentityRekey{})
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
	if _, err := madeState(0, 0, exp).withNewApproval(5, now, bytes.NewReader(nil), IdentityRekey{}); err == nil {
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
	if _, err := g.RotateApprovalKey(ctx, TokenKeyIDBit|1, IdentityRekey{}); !errors.Is(err, ErrNotSigning) || f.writes() != 0 {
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
	if _, err := g.RotateApprovalKey(ctx, 0, IdentityRekey{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no key named: %v", err)
	}
	before := stored(t, f, ring)
	w := f.writes()
	out, err := g.RotateApprovalKey(ctx, old, IdentityRekey{})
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
	if again, err := g.RotateApprovalKey(ctx, old, IdentityRekey{}); err != nil || again.Rotated || again.KeyID != out.KeyID || again.Previous != 0 || f.writes() != w {
		t.Fatalf("a retry: %+v, %v, %d writes", again, err, f.writes()-w)
	}
	other := signerOn(t, f, ring, clock)
	mustSync(t, other, 0, true)
	if again, err := other.RotateApprovalKey(ctx, old, IdentityRekey{}); err != nil || again.Rotated || again.KeyID != out.KeyID || f.writes() != w {
		t.Fatalf("a second gateway: %+v, %v, %d writes", again, err, f.writes()-w)
	}
	// Below the published generation the pass must rotate first.
	if _, err := g.Sync(ctx, after.Generation+5, true); err != nil {
		t.Fatal(err)
	}
	put(t, f, ring, after)
	w = f.writes()
	if _, err := g.RotateApprovalKey(ctx, out.KeyID, IdentityRekey{}); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("a rolled-back Secret: %v, %d writes", err, f.writes()-w)
	}
	// An approved identity file stops it.
	approved := after.clone()
	approved.Generation = after.Generation + 10
	approved.Identity = &IdentityFloor{Version: 1, ContentSHA256: key(3), Approval: []byte("signed approval")}
	put(t, f, ring, approved)
	w = f.writes()
	if _, err := g.RotateApprovalKey(ctx, out.KeyID, IdentityRekey{}); !errors.Is(err, ErrIdentityApproved) || f.writes() != w {
		t.Fatalf("an approved identity file: %v, %d writes", err, f.writes()-w)
	}
	// A state with no approval key yet waits for the pass.
	none := after.clone()
	none.Generation, none.ApprovalKeys = after.Generation+11, nil
	put(t, f, ring, none)
	if _, err := g.RotateApprovalKey(ctx, out.KeyID, IdentityRekey{}); !errors.Is(err, ErrNotSigning) || f.writes() != w+1 {
		t.Fatalf("no approval key: %v, %d writes", err, f.writes()-w)
	}
}

// #2119 review P2-1 (the reviewer's probe). A Secret restored one
// generation behind the cell, and a gateway that has not had word of the
// cell's generation yet: just started, or its pass ran with the cell
// unknown. A write then would land at the cell's own generation, with a
// rotated approval key, and the pass would see no rollback. So every
// write between passes waits for one that knows the cell: nothing is
// written, and the pass after it resets above the cell, after which the
// rotation works.
func TestChangeWaitsForAPassThatKnowsTheCell(t *testing.T) {
	writes := map[string]func(context.Context, *Signer, uint32, int64) error{
		"a rotation": func(ctx context.Context, g *Signer, key uint32, _ int64) error {
			_, err := g.RotateApprovalKey(ctx, key, IdentityRekey{})
			return err
		},
		"a create": func(ctx context.Context, g *Signer, _ uint32, exp int64) error {
			return g.AddMade(ctx, testID(5), exp)
		},
		"a revoke": func(ctx context.Context, g *Signer, _ uint32, exp int64) error {
			_, err := g.RevokeToken(ctx, testID(1), exp, true)
			return err
		},
		"an identity rotation": func(ctx context.Context, g *Signer, _ uint32, _ int64) error {
			_, _, err := g.RotateIdentity(ctx, "")
			return err
		},
	}
	for _, mode := range []string{"no pass yet", "a pass with the cell unknown"} {
		for name, write := range writes {
			t.Run(mode+", "+name, func(t *testing.T) {
				ring, f, clock := dataRing(t), emptySecret(), newClock()
				ctx := context.Background()
				g := identityOn(t, signerOn(t, f, ring, clock))
				mustSync(t, g, 0, true)
				backup := stored(t, f, ring)
				old, _ := backup.CurrentApproval()
				exp := clock.now().Unix() + 3600
				// A token made after the backup: the cell holds this
				// generation.
				if err := g.AddMade(ctx, testID(1), exp); err != nil {
					t.Fatal(err)
				}
				cellGen := stored(t, f, ring).Generation
				put(t, f, ring, backup)
				// Past the identity lead, so an identity rotation would
				// land if nothing stopped it.
				clock.add(testLead + time.Minute)
				h := identityOn(t, signerOn(t, f, ring, clock))
				if mode != "no pass yet" {
					mustSync(t, h, 0, false)
				}
				w := f.writes()
				if err := write(ctx, h, old.ID, exp); !errors.Is(err, ErrNotSigning) || f.writes() != w {
					t.Fatalf("before a pass knows the cell: %v, %d writes", err, f.writes()-w)
				}
				st := mustSync(t, h, cellGen, true)
				if st.Reset != ResetRolledBack || stored(t, f, ring).Generation <= cellGen {
					t.Fatalf("the pass: %+v, Secret at %d, the cell at %d", st, stored(t, f, ring).Generation, cellGen)
				}
				// A rotation on a gateway whose read went stale waits for
				// its next pass.
				clock.add(FreshFor + time.Second)
				w = f.writes()
				if _, err := h.RotateApprovalKey(ctx, old.ID, IdentityRekey{}); !errors.Is(err, ErrNotSigning) || f.writes() != w {
					t.Fatalf("a stale read: %v, %d writes", err, f.writes()-w)
				}
				mustSync(t, h, cellGen, true)
				out, err := h.RotateApprovalKey(ctx, old.ID, IdentityRekey{})
				if err != nil || !out.Rotated || out.Generation <= cellGen+1 {
					t.Fatalf("the rotation after it: %+v, %v", out, err)
				}
			})
		}
	}
}

// A pass that found the Secret empty, with the cell known, and could not
// write the first state, holds no state. Another gateway's first state
// then sits in the Secret, but this gateway writes nothing until its own
// next pass has read it.
func TestChangeWaitsWhileThePassHoldsNoState(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	f.set(func(f *fakeAPI) { f.putCode = http.StatusInternalServerError })
	if _, err := g.Sync(ctx, 0, true); err == nil {
		t.Fatal("a pass whose write failed")
	}
	f.set(func(f *fakeAPI) { f.putCode = 0 })
	mustSync(t, signerOn(t, f, ring, clock), 0, true)
	exp := clock.now().Unix() + 3600
	w := f.writes()
	if err := g.AddMade(ctx, testID(1), exp); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("before its next pass: %v, %d writes", err, f.writes()-w)
	}
	mustSync(t, g, 0, true)
	if err := g.AddMade(ctx, testID(1), exp); err != nil {
		t.Fatalf("after it: %v", err)
	}
	// A Secret wiped after the pass waits for the next pass too: it
	// writes the first state and its reset.
	f.set(func(f *fakeAPI) { f.data = nil })
	w = f.writes()
	if err := g.AddMade(ctx, testID(2), exp); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("a wiped Secret: %v, %d writes", err, f.writes()-w)
	}
}

// #2119 review P3-50: a rotation whose write loses the Secret's
// compare-and-swap to another gateway's rotation reads again, finds the
// winner's key current, and answers it with Rotated false: never the
// first try's answer, a key that was not written. Nothing more is
// written.
func TestSignerRotateLosesTheRace(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	st := stored(t, f, ring)
	old, _ := st.CurrentApproval()
	winner, err := st.withNewApproval(st.Generation+1, clock.now(), rand.Reader, IdentityRekey{})
	if err != nil {
		t.Fatal(err)
	}
	winner.Generation = st.Generation + 1
	if err := winner.Validate(); err != nil {
		t.Fatal(err)
	}
	won, _ := winner.CurrentApproval()
	plain, err := json.Marshal(winner)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ring.EncryptWithAAD(plain, stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	raced := false
	f.set(func(f *fakeAPI) {
		f.onPut = func() {
			if !raced {
				raced = true
				f.version++
				f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)}
			}
		}
	})
	w := f.writes()
	out, err := g.RotateApprovalKey(ctx, old.ID, IdentityRekey{})
	f.set(func(f *fakeAPI) { f.onPut = nil })
	if err != nil || !raced || out.Rotated || out.KeyID != won.ID || out.Previous != 0 || out.Generation != winner.Generation || f.writes() != w+1 {
		t.Fatalf("after a lost race: %+v, %v, raced %v, %d writes", out, err, raced, f.writes()-w)
	}
	if a, _ := stored(t, f, ring).CurrentApproval(); a.ID != won.ID {
		t.Fatalf("the Secret holds key %d, not the winner's %d", a.ID, won.ID)
	}
}

// IdentityFloor is what a gateway's check of an approved identity file
// bounds from below with (#2168): nothing before the gateway's first pass
// has read its Secret, a zero floor for a state with no approval yet,
// then the state's floor, as a copy the caller may change.
func TestIdentityFloor(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	if fl, ok := g.IdentityFloor(); ok || fl.Version != 0 {
		t.Fatalf("before a pass: %+v %v", fl, ok)
	}
	mustSync(t, g, 0, true)
	if fl, ok := g.IdentityFloor(); !ok || fl.Version != 0 || fl.ContentSHA256 != nil {
		t.Fatalf("a state with no approval: %+v %v", fl, ok)
	}
	st := stored(t, f, ring)
	st.Generation++
	st.Identity = &IdentityFloor{Version: 2, ContentSHA256: key(3), Approval: []byte("signed approval"), HelmSHA256: key(4)}
	put(t, f, ring, st)
	mustSync(t, g, 0, true)
	fl, ok := g.IdentityFloor()
	if !ok || fl.Version != 2 || !bytes.Equal(fl.ContentSHA256, key(3)) || string(fl.Approval) != "signed approval" || !bytes.Equal(fl.HelmSHA256, key(4)) {
		t.Fatalf("an approved state: %+v %v", fl, ok)
	}
	fl.ContentSHA256[0] ^= 1
	fl.Approval[0] ^= 1
	fl.HelmSHA256[0] ^= 1
	if again, _ := g.IdentityFloor(); !bytes.Equal(again.ContentSHA256, key(3)) || string(again.Approval) != "signed approval" || !bytes.Equal(again.HelmSHA256, key(4)) {
		t.Fatalf("the caller's change reached the signer: %+v", again)
	}
}

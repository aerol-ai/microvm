package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"testing"
)

// TestFeedHoldsNoSeed: what a gateway hands the cell (Feed: the signed key
// entries, the revoked list and its signature), which the cell keeps and
// passes on to workers, holds no private key in any form. Not a
// sandbox-token seed, not the approval seed or the one a rotation
// replaced, not an identity key, and not the root seed that signs them
// (plan 5.4: signing seeds never go on the link). The gateway's whole state is in view here, so every seed it holds
// is checked, the root's too (#2668 review, P3-3).
func TestFeedHoldsNoSeed(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	ctx := context.Background()
	mustSync(t, g, 0, true)
	old, oldKey, err := g.ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	exp := clock.now().Unix() + 24*3600
	for i := 1; i <= 2; i++ {
		if err := g.AddMade(ctx, testID(i), exp); err != nil {
			t.Fatal(err)
		}
	}
	if listed, err := g.RevokeToken(ctx, testID(1), 0, true); err != nil || !listed {
		t.Fatalf("the revoke: %v, %v", listed, err)
	}
	// A rotation replaces the approval key: the feed holds neither seed.
	if out, err := g.RotateApprovalKey(ctx, old, IdentityRekey{}); err != nil || !out.Rotated {
		t.Fatalf("the rotation: %+v, %v", out, err)
	}
	mustSync(t, g, 0, true)

	_, entries, l, err := g.Feed(nil)
	if err != nil || len(entries) == 0 || len(l.Signed) == 0 {
		t.Fatalf("feed: %d entries, %d list bytes, %v", len(entries), len(l.Signed), err)
	}
	// The cell gets the signed list and the list itself: each revoked token
	// and its expiry.
	parts := append(entries, l.Signed)
	for id, exp := range l.Revoked {
		parts = append(parts, []byte(id+" "+strconv.FormatInt(exp, 10)))
	}
	published := bytes.Join(parts, []byte{0})

	g.mu.Lock()
	st := g.loaded.State
	g.mu.Unlock()
	if st.Root == nil {
		t.Fatal("the state has no root")
	}
	if len(st.ApprovalKeys) == 0 || st.ApprovalKeys[0].ID == old {
		t.Fatalf("the approval key was not replaced: %v", st.ApprovalKeys)
	}
	secretsOf := map[string][]byte{"the root seed": st.Root.Seed, "the replaced approval key's seed": oldKey.Seed()}
	for _, k := range st.TokenKeys {
		secretsOf[fmt.Sprintf("sandbox-token key %d's seed", k.ID)] = k.Seed
	}
	for _, k := range st.ApprovalKeys {
		secretsOf[fmt.Sprintf("approval key %d's seed", k.ID)] = k.Seed
	}
	// Every identity key the signer could have made comes from this pool.
	for i, k := range rsaKeys(t) {
		secretsOf[fmt.Sprintf("identity key %d's D", i)] = k.D.Bytes()
		secretsOf[fmt.Sprintf("identity key %d's first prime", i)] = k.Primes[0].Bytes()
	}
	for name, secret := range secretsOf {
		for _, form := range [][]byte{
			secret,
			[]byte(base64.StdEncoding.EncodeToString(secret)),
			[]byte(base64.RawStdEncoding.EncodeToString(secret)),
			[]byte(base64.URLEncoding.EncodeToString(secret)),
			[]byte(base64.RawURLEncoding.EncodeToString(secret)),
			[]byte(hex.EncodeToString(secret)),
		} {
			if bytes.Contains(published, form) {
				t.Fatalf("%s is in the feed the cell gets", name)
			}
		}
		// Inside a longer blob (a JSON ed25519.PrivateKey is the seed and
		// the public key, 64 bytes) the seed's base64 depends on where it
		// starts, mod 3, and the forms above match only a start at 0. The
		// blob's base64 always holds the base64 of secret[s:s+27] for the s
		// in 0, 1, 2 that lines up: 27 bytes are whole 3-byte groups, so
		// they encode the same wherever they sit, with no padding.
		for s := 0; s < 3 && s+27 <= len(secret); s++ {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
				if bytes.Contains(published, []byte(enc.EncodeToString(secret[s:s+27]))) {
					t.Fatalf("%s is in the feed the cell gets, inside a longer base64 blob", name)
				}
			}
		}
	}

	// The check reads the right bytes: a public key, the revoked token and
	// the signed list's payload are there.
	pub := ed25519.NewKeyFromSeed(st.TokenKeys[0].Seed).Public().(ed25519.PublicKey)
	found := false
	for _, form := range [][]byte{pub, []byte(base64.StdEncoding.EncodeToString(pub)), []byte(base64.RawURLEncoding.EncodeToString(pub))} {
		found = found || bytes.Contains(published, form)
	}
	payload, err := revokedPayload(l.RevokedAnswer, l.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	if _, listed := l.Revoked[testID(1)]; !found || !listed || !bytes.Contains(l.Signed, payload) {
		t.Fatalf("public key %v, revoked token %v, signed list %v: the check reads the wrong bytes", found, listed, bytes.Contains(l.Signed, payload))
	}
}

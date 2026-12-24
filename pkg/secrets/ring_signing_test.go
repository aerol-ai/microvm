package secrets

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// ringSigned signs payload with c's ring signing key, through the one
// signing helper its users call.
func ringSigned(t *testing.T, c *Cipher, payload string) []byte {
	t.Helper()
	key, err := c.RingSigningKey()
	if err != nil {
		t.Fatalf("RingSigningKey: %v", err)
	}
	signed, err := signing.Sign(key, "test-kind", []byte(payload))
	if err != nil {
		t.Fatalf("signing.Sign: %v", err)
	}
	return signed
}

// ringChecks reports whether c's ring verify keys accept signed.
func ringChecks(c *Cipher, signed []byte) bool {
	pubs := c.RingVerifyKeys()
	if len(pubs) == 0 {
		return false
	}
	keys, err := signing.NewKeySet(pubs...)
	if err != nil {
		return false
	}
	_, _, err = signing.Verify(keys, "test-kind", signed)
	return err == nil
}

// Two nodes that hold the same ring key derive the same signing key, so one
// checks what the other signs. Another ring key does not check it, and the
// signing key is neither the ring key nor the sandbox-token key derived
// from it: each derived key has its own HKDF label.
func TestRingSigningKeyAgreesAcrossNodes(t *testing.T) {
	a := mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true})
	b := mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true})
	other := mustRing(t, RingKey{ID: 0, Key: digestKey(2), Current: true})

	signed := ringSigned(t, a, "set")
	if !ringChecks(b, signed) {
		t.Fatal("a node holding the same ring key does not check what the other signed")
	}
	if ringChecks(other, signed) {
		t.Fatal("another ring key checked it")
	}

	key, err := a.RingSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(key.Seed(), digestKey(1)) {
		t.Fatal("the signing key is the ring key itself, not derived from it")
	}
	if _, token, err := a.SandboxTokenSigner(); err != nil || token.Equal(key) {
		t.Fatalf("the signing key is the sandbox-token key (err %v)", err)
	}
}

// The ring signing key is pinned, label and all: once entries are stored
// (Phase 4b), every node of every build must derive this same key from the
// same ring key, or the cell's signed key sets stop checking. A changed
// label or HKDF call fails here, and the key is none of the ring key's
// other derived keys.
func TestRingSigningKeyKnownAnswer(t *testing.T) {
	ring := make([]byte, 32)
	for i := range ring {
		ring[i] = byte(i)
	}
	c := mustRing(t, RingKey{ID: 0, Key: ring, Current: true})
	key, err := c.RingSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	const (
		wantSeed = "07d57fb13fed852f26ed364ff96c5ae8381fb560bd3a5ae1a380d79872b064d0"
		wantPub  = "7e41eb42422bbb3cfacd50d3ea1d31a2c534a8efdc1b6a5e40356af2651a76f0"
	)
	if got := hex.EncodeToString(key.Seed()); got != wantSeed {
		t.Fatalf("seed %s, want %s: the ring signing key's derivation changed", got, wantSeed)
	}
	if got := hex.EncodeToString(key.Public().(ed25519.PublicKey)); got != wantPub {
		t.Fatalf("public key %s, want %s", got, wantPub)
	}
	pubs := c.RingVerifyKeys()
	if len(pubs) != 1 || hex.EncodeToString(pubs[0].(ed25519.PublicKey)) != wantPub {
		t.Fatalf("RingVerifyKeys = %x", pubs)
	}
	digest, err := deriveDigestKey(ring)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := c.SandboxTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string][]byte{"ring key": ring, "digest key": digest, "sandbox-token key": token.Seed()} {
		if bytes.Equal(key.Seed(), other) {
			t.Fatalf("the ring signing key is the %s", name)
		}
	}
}

// A rotation: a staged key's signing key verifies but does not sign; once
// promoted it signs, and the old one still verifies until the old ring key
// is retired, after which nothing it signed checks.
func TestRingSigningKeyFollowsTheRotation(t *testing.T) {
	c := mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true})
	oldKey, _ := c.RingSigningKey()
	old := ringSigned(t, c, "old")

	steps := []struct {
		name      string
		ring      []RingKey
		signsWith *ed25519.PrivateKey // nil: not the old key
		verifiers int
		oldChecks bool
	}{
		{"stage key 1", []RingKey{{ID: 0, Current: true}, {ID: 1, Key: digestKey(2)}}, &oldKey, 2, true},
		{"promote key 1", []RingKey{{ID: 0}, {ID: 1, Current: true}}, nil, 2, true},
		{"retire key 0", []RingKey{{ID: 1, Current: true}}, nil, 1, false},
	}
	for _, s := range steps {
		if err := c.SetRing(s.ring); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		key, err := c.RingSigningKey()
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if signsOld := key.Equal(oldKey); signsOld != (s.signsWith != nil) {
			t.Fatalf("%s: signs with the old key = %v", s.name, signsOld)
		}
		if n := len(c.RingVerifyKeys()); n != s.verifiers {
			t.Fatalf("%s: %d verify keys, want %d", s.name, n, s.verifiers)
		}
		if got := ringChecks(c, old); got != s.oldChecks {
			t.Fatalf("%s: what the old key signed checks = %v, want %v", s.name, got, s.oldChecks)
		}
		if !ringChecks(c, ringSigned(t, c, s.name)) {
			t.Fatalf("%s: the ring does not check what it just signed", s.name)
		}
	}
}

// RingVerifyKeys lists keys in key id order, whatever order the ring file
// gave, so two nodes build the same key set.
func TestRingVerifyKeysInKeyIDOrder(t *testing.T) {
	c := mustRing(t,
		RingKey{ID: 9, Key: digestKey(9)},
		RingKey{ID: 2, Key: digestKey(2), Current: true},
		RingKey{ID: 5, Key: digestKey(5)},
	)
	var want []crypto.PublicKey
	for _, b := range []byte{2, 5, 9} {
		one := mustRing(t, RingKey{ID: 0, Key: digestKey(b), Current: true})
		want = append(want, one.RingVerifyKeys()[0])
	}
	got := c.RingVerifyKeys()
	if len(got) != len(want) {
		t.Fatalf("%d keys, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].(ed25519.PublicKey).Equal(want[i]) {
			t.Fatalf("key %d is out of order", i)
		}
	}
}

// A revoke drops the signing keys with every other key: nothing signs and
// nothing checks until the ring is restored. A nil Cipher does neither.
func TestRingSigningKeyDropsOnRevoke(t *testing.T) {
	c := mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true})
	signed := ringSigned(t, c, "before")
	c.Revoke()
	if _, err := c.RingSigningKey(); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("RingSigningKey after revoke = %v, want ErrKeyRevoked", err)
	}
	if keys := c.RingVerifyKeys(); keys != nil {
		t.Fatalf("a revoked cipher has %d verify keys", len(keys))
	}
	if err := c.RestoreRing([]RingKey{{ID: 0, Key: digestKey(1), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if !ringChecks(c, signed) {
		t.Fatal("a restored cipher does not check what it signed before")
	}

	var nilCipher *Cipher
	if _, err := nilCipher.RingSigningKey(); err == nil {
		t.Fatal("a nil cipher signs")
	}
	if keys := nilCipher.RingVerifyKeys(); keys != nil {
		t.Fatal("a nil cipher has verify keys")
	}
}

// A ring whose current entry somehow has no signing key (a hand-built ring
// in a test, never buildRing) fails closed rather than signing with nil.
func TestRingSigningKeyMissingFailsClosed(t *testing.T) {
	c := mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true})
	r := c.ring.Load()
	c.ring.Store(&keyRing{current: r.current, keys: r.keys, digestKeys: r.digestKeys, tokenKeys: r.tokenKeys})
	if _, err := c.RingSigningKey(); err == nil {
		t.Fatal("signed without a signing key")
	}
	if keys := c.RingVerifyKeys(); len(keys) != 0 {
		t.Fatalf("%d verify keys with none derived", len(keys))
	}
}

package secrets

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"sort"
)

// The ring signing key (plans/managed-sandbox-plane.md Phase 4b, O1 /
// CEO-D14; the 4i token records reuse it). In a cell split between Aerol's
// orchestrator and a customer's data plane, the orchestrator stores the key
// sets that check the data plane's tokens, so it could add a key of its own.
// The data plane therefore signs those sets with a key only it holds, and
// checks them with that key's public half, which it derives itself: no
// root of trust comes from the orchestrator.
//
// The key is derived from each server key of the ring, like the
// sandbox-token key (token_keys.go): one Ed25519 key per ring key id, made
// again from the ring on every node that holds it, with nothing stored. On
// a data-plane node the ring is the data ring, which the customer's key
// store wraps and the orchestrator never holds (internal/config
// key_rings.go). HKDF is one-way and the label is the key's own, so this
// key says nothing about the ring key, the token key or the digest key,
// and none of them says anything about it.
//
// Rotation follows the ring, as the token keys do: the current key signs,
// every key the ring holds verifies, so a set signed before a promote still
// checks until the old ring key is retired, and nothing it signed checks
// after that.
//
// Nothing signs or checks with it any more (#2004). Every worker holds the
// data ring, so every worker could sign a key set every other node took.
// The gateway key sets are signed by the gateways' root instead
// (internal/gatewaysigner RootKey), which only the gateways hold. The key
// stays derived until its code is removed; internal/gatewaysigner
// TestNoKeySetSignedByTheRing fails on any new use outside this package.
const ringSigningKeyInfo = "aerolvm-ring-signing/v1"

func deriveRingSigningKey(key []byte) (ed25519.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, key, nil, ringSigningKeyInfo, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("derive ring signing key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// RingSigningKey returns the key that signs now: the one derived from the
// current server key. A staged key never signs, because a node that has not
// yet read the staged ring could not check what it signed.
func (c *Cipher) RingSigningKey() (ed25519.PrivateKey, error) {
	r, err := c.activeRing()
	if err != nil {
		return nil, err
	}
	key := r.signingKeys[r.current]
	if key == nil {
		return nil, fmt.Errorf("server key %d has no ring signing key", r.current)
	}
	return key, nil
}

// RingVerifyKeys returns the public half of the signing key of every key
// the ring holds (current, staged, and a previous current key not yet
// retired), in key id order: what a check of a ring-signed object accepts.
// A revoked Cipher holds none.
func (c *Cipher) RingVerifyKeys() []crypto.PublicKey {
	r := c.loadRing()
	if r == nil {
		return nil
	}
	ids := make([]uint32, 0, len(r.signingKeys))
	for id := range r.signingKeys {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]crypto.PublicKey, 0, len(ids))
	for _, id := range ids {
		if key := r.signingKeys[id]; key != nil {
			out = append(out, key.Public())
		}
	}
	return out
}

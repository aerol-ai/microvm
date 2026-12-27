package secrets

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"
)

func mustRenewalMACs(t *testing.T, c *Cipher, msg []byte) []KeyedDigest {
	t.Helper()
	d, err := c.CredentialRenewalMACs(msg)
	if err != nil {
		t.Fatalf("CredentialRenewalMACs: %v", err)
	}
	return d
}

// TestCredentialRenewalMACsAreKeyedAndStable: the same key and message give
// the same MAC on every node that holds the key, another key or message
// another MAC, and the MAC is under a key of its own: neither the digest
// key's (Digests) nor the server key's.
func TestCredentialRenewalMACsAreKeyedAndStable(t *testing.T) {
	msg := []byte("old secret, new id, time")
	a := mustRenewalMACs(t, mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true}), msg)
	b := mustRenewalMACs(t, mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true}), msg)
	if len(a) != 1 || a[0].KeyID != 0 || len(a[0].Sum) != sha256.Size || !bytes.Equal(a[0].Sum, b[0].Sum) {
		t.Fatalf("MACs = %+v and %+v, want one stable 32-byte MAC under key 0", a, b)
	}
	for name, other := range map[string][]KeyedDigest{
		"another key":     mustRenewalMACs(t, mustRing(t, RingKey{ID: 0, Key: digestKey(2), Current: true}), msg),
		"another message": mustRenewalMACs(t, mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true}), append(msg, ' ')),
	} {
		if bytes.Equal(other[0].Sum, a[0].Sum) {
			t.Fatalf("%s gave the same MAC", name)
		}
	}
	raw := hmac.New(sha256.New, digestKey(1))
	raw.Write(msg)
	digests := mustDigests(t, mustRing(t, RingKey{ID: 0, Key: digestKey(1), Current: true}), "renewal", msg)
	if bytes.Equal(a[0].Sum, raw.Sum(nil)) || bytes.Equal(a[0].Sum, digests[0].Sum) {
		t.Fatal("the renewal MAC must be under its own derived key")
	}
}

// TestCredentialRenewalMACsFollowTheRing: the current key's MAC comes
// first and every held key gives one; a ring change that keeps a key
// (nil Key) keeps its MAC; a retired key gives none; a revoked Cipher
// gives an error.
func TestCredentialRenewalMACsFollowTheRing(t *testing.T) {
	msg := []byte("m")
	c := mustRing(t, RingKey{ID: 1, Key: digestKey(1)}, RingKey{ID: 2, Key: digestKey(2), Current: true})
	both := mustRenewalMACs(t, c, msg)
	if len(both) != 2 || both[0].KeyID != 2 || both[1].KeyID != 1 {
		t.Fatalf("MACs = %+v, want key 2 then key 1", both)
	}
	if err := c.SetRing([]RingKey{{ID: 1}, {ID: 2, Current: true}, {ID: 3, Key: digestKey(3)}}); err != nil {
		t.Fatal(err)
	}
	kept := mustRenewalMACs(t, c, msg)
	if len(kept) != 3 || !bytes.Equal(kept[0].Sum, both[0].Sum) || !bytes.Equal(kept[2].Sum, mustRenewalMACs(t, mustRing(t, RingKey{ID: 3, Key: digestKey(3), Current: true}), msg)[0].Sum) {
		t.Fatalf("after a ring change: %+v", kept)
	}
	if err := c.SetRing([]RingKey{{ID: 2, Current: true}}); err != nil {
		t.Fatal(err)
	}
	if got := mustRenewalMACs(t, c, msg); len(got) != 1 || got[0].KeyID != 2 {
		t.Fatalf("after retiring keys 1 and 3: %+v", got)
	}
	c.Revoke()
	if _, err := c.CredentialRenewalMACs(msg); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("revoked: err = %v, want ErrKeyRevoked", err)
	}
	var none *Cipher
	if _, err := none.CredentialRenewalMACs(msg); err == nil {
		t.Fatal("a nil Cipher must refuse")
	}
}

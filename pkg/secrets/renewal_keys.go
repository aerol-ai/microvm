package secrets

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"sort"
)

// The credential renewal key (#2300). The cell's servers make an API
// token's successor without storing its plaintext: its secret is a MAC of
// the old secret and the successor's id and time under this key
// (pkg/identitywire renewal.go). A retry, on any server that holds the
// ring, makes the MAC again and gets the same secret.
//
// It is one key per ring key, derived like the digest and signing keys,
// under a label of its own. HKDF is one-way and the label is the key's own,
// so the renewal key says nothing about the server key or any other key
// derived from it, and none of them says anything about it. A digest
// stored or logged for another purpose (Digests) is no help in working out
// a renewed secret.
//
// Rotation follows the ring: the current key makes new secrets, and every
// key the ring holds can make again a secret one of them made. A successor
// made under a key the ring no longer holds cannot be made again; its
// renewal replaces it while it is unused (internal/service renew).
const credentialRenewalKeyInfo = "aerolvm-credential-renewal/v1"

func deriveCredentialRenewalKey(key []byte) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, key, nil, credentialRenewalKeyInfo, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive credential renewal key: %w", err)
	}
	return k, nil
}

// CredentialRenewalMACs returns HMAC-SHA256 of msg under the renewal key of
// each server key the Cipher holds, the current key's first: the first
// makes a new secret, and the rest find a secret an earlier key made.
func (c *Cipher) CredentialRenewalMACs(msg []byte) ([]KeyedDigest, error) {
	r, err := c.activeRing()
	if err != nil {
		return nil, err
	}
	ids := make([]uint32, 0, len(r.renewalKeys))
	for id := range r.renewalKeys {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if (ids[i] == r.current) != (ids[j] == r.current) {
			return ids[i] == r.current
		}
		return ids[i] < ids[j]
	})
	out := make([]KeyedDigest, 0, len(ids))
	for _, id := range ids {
		mac := hmac.New(sha256.New, r.renewalKeys[id])
		mac.Write(msg)
		out = append(out, KeyedDigest{KeyID: id, Sum: mac.Sum(nil)})
	}
	return out, nil
}

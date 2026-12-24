package gatewaysigner

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// The revoked-token list a signer gateway serves to the data plane
// (plans/managed-sandbox-plane.md Phase 4i). The list lives in the Secret,
// and every data node keeps the union of the lists it has read, so a token
// the customer revoked stays refused even while the cell, which Aerol
// runs, still serves its record.
//
// The list is signed by the data ring, as the key entries are. A data node
// reads it from whichever gateway answers, and a node that only claims to
// be a gateway must not be able to answer "nothing new since generation
// N" for a generation it made up: the reader asks only for lists above the
// highest generation it holds, so one such answer would hide every later
// revocation. The signature covers the generation and a hash of the list:
//
//	format      1 byte: 1
//	generation  8 bytes, big-endian: the Secret's generation
//	list hash   32 bytes: SHA-256 over the ids in byte order, each as a
//	            1-byte length, the id, and its expiry as 8 bytes
//	            big-endian

// revokedFormat is the signed payload's first byte.
const revokedFormat byte = 1

// revokedPayloadLen is the payload's length.
const revokedPayloadLen = 1 + 8 + sha256.Size

// ErrRevokedListMismatch is a good signature over another list or
// generation than the one sent with it.
var ErrRevokedListMismatch = errors.New("gateway signer: revoked list differs from what was signed")

// RevokedList is a signer gateway's revoked tokens at one Secret
// generation, with the data ring's signature over both.
type RevokedList struct {
	Generation uint64
	Revoked    map[string]int64
	Signed     []byte
}

// SignRevoked signs list at generation gen with root, the data ring's
// signing key. It refuses a list no state holds.
func SignRevoked(root crypto.Signer, gen uint64, list map[string]int64) ([]byte, error) {
	p, err := revokedPayload(gen, list)
	if err != nil {
		return nil, err
	}
	return signing.Sign(root, signing.KindRevokedTokens, p)
}

// VerifyRevoked checks that signed is the data ring's signature over list
// and returns the generation it was signed at. ring holds the ring's
// verify keys.
func VerifyRevoked(ring signing.KeySet, list map[string]int64, signed []byte) (uint64, error) {
	got, _, err := signing.Verify(ring, signing.KindRevokedTokens, signed)
	if err != nil {
		return 0, fmt.Errorf("gateway signer: revoked list: %w", err)
	}
	if len(got) != revokedPayloadLen || got[0] != revokedFormat {
		return 0, ErrRevokedListMismatch
	}
	gen := binary.BigEndian.Uint64(got[1:9])
	want, err := revokedPayload(gen, list)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrRevokedListMismatch, err)
	}
	if !bytes.Equal(got, want) {
		return 0, ErrRevokedListMismatch
	}
	return gen, nil
}

// revokedPayload is list's signed bytes at gen.
func revokedPayload(gen uint64, list map[string]int64) ([]byte, error) {
	if gen == 0 {
		return nil, fmt.Errorf("%w: generation 0", ErrInvalid)
	}
	if len(list) > MaxRevoked {
		return nil, fmt.Errorf("%w: %d revoked tokens, want at most %d", ErrInvalid, len(list), MaxRevoked)
	}
	h := sha256.New()
	var b []byte
	for _, id := range slices.Sorted(maps.Keys(list)) {
		exp := list[id]
		if !identitywire.ValidAPITokenID(id) || exp <= 0 || exp >= MaxRevokedExpiry {
			return nil, fmt.Errorf("%w: revoked token %q expiring %d", ErrInvalid, id, exp)
		}
		b = append(b[:0], byte(len(id)))
		b = append(b, id...)
		b = binary.BigEndian.AppendUint64(b, uint64(exp))
		h.Write(b)
	}
	p := make([]byte, 0, revokedPayloadLen)
	p = append(p, revokedFormat)
	p = binary.BigEndian.AppendUint64(p, gen)
	return h.Sum(p), nil
}

// RevokedList is the revoked list of the state this gateway last read, as
// a copy, signed by the data ring's current key; one signature per
// generation and ring key. Unlike signing it outlives FreshFor: a list read
// before an outage still names tokens the customer revoked. ErrNotSigning
// while the gateway holds no state.
func (g *Signer) RevokedList() (RevokedList, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.have {
		return RevokedList{}, ErrNotSigning
	}
	st := g.loaded.State
	out := RevokedList{Generation: st.Generation, Revoked: maps.Clone(st.Revoked)}
	ringKey := g.store.ring.CurrentKeyID()
	if c := g.revoked; c.signed != nil && c.gen == st.Generation && c.ringKey == ringKey {
		out.Signed = bytes.Clone(c.signed)
		return out, nil
	}
	root, err := g.store.ring.RingSigningKey()
	if err != nil {
		return RevokedList{}, err
	}
	signed, err := SignRevoked(root, st.Generation, st.Revoked)
	if err != nil {
		return RevokedList{}, err
	}
	g.revoked = revokedCache{gen: st.Generation, ringKey: ringKey, signed: signed}
	out.Signed = bytes.Clone(signed)
	return out, nil
}

// revokedCache is the last RevokedList signature.
type revokedCache struct {
	gen     uint64
	ringKey uint32
	signed  []byte
}

package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
)

// KeySet is the public keys Verify accepts, by key id. A rotation holds
// the old key and the new one side by side; removing the old key refuses,
// with ErrUnknownKey, everything it signed. The zero KeySet holds no key
// and refuses every message.
//
// Hold only the keys that may sign the one kind you check. A key that
// signs placement records has no place in the set that checks key-set
// entries: the kind check stops a record from passing as an entry, but
// not a key from signing an entry it should never sign.
//
// A KeySet keeps its own copy of each key, made from the bytes its id is
// the hash of, so a caller that reuses a key's buffer cannot change what
// an id checks. It has no method that changes it, so one can be shared
// between goroutines.
type KeySet struct {
	keys map[[keyIDSize]byte]key
}

// NewKeySet makes a key set from public keys of the types in "Keys". The
// same key twice is kept once. It refuses an empty list, since a set that
// refuses everything is never what a caller who passed keys meant.
func NewKeySet(pubs ...crypto.PublicKey) (KeySet, error) {
	if len(pubs) == 0 {
		return KeySet{}, errors.New("signing: a key set needs at least one key")
	}
	s := KeySet{keys: make(map[[keyIDSize]byte]key, len(pubs))}
	for _, pub := range pubs {
		k, err := newKey(pub)
		if err != nil {
			return KeySet{}, err
		}
		s.keys[k.id] = k
	}
	return s, nil
}

// KeyID returns pub's key id as Verify reports it: the lowercase hex of
// the SHA-256 of its PKIX DER. A caller tracking a rotation compares it
// with what Verify returns.
func KeyID(pub crypto.PublicKey) (string, error) {
	k, err := newKey(pub)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k.id[:]), nil
}

// key is one accepted public key: its id, the hash its algorithm signs
// (0: Ed25519 signs the message itself) and its check.
type key struct {
	id     [keyIDSize]byte
	hash   crypto.Hash
	verify func(message, signature []byte) bool
}

// newKey is the one place that knows the key types. Sign and NewKeySet
// both use it, so a signer can only make what a key set can check. It
// returns an error, never panics, for any value a caller can pass.
func newKey(pub crypto.PublicKey) (key, error) {
	var k key
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if err := checkEd25519(p); err != nil {
			return key{}, err
		}
	case *ecdsa.PublicKey:
		// The coordinates are read only to refuse nil ones: Bytes and
		// MarshalPKIXPublicKey dereference them and panic.
		if p == nil || p.X == nil || p.Y == nil {
			return key{}, fmt.Errorf("%w: ECDSA public key with no point", ErrUnsupportedKey)
		}
		switch p.Curve {
		case elliptic.P256():
			k.hash = crypto.SHA256
		case elliptic.P384():
			k.hash = crypto.SHA384
		default:
			return key{}, fmt.Errorf("%w: ECDSA needs P-256 or P-384", ErrUnsupportedKey)
		}
	default:
		return key{}, fmt.Errorf("%w: %T", ErrUnsupportedKey, pub)
	}
	// The key that is checked is parsed back from the DER its id hashes:
	// a copy no caller holds, so id and check cannot drift apart.
	// MarshalPKIXPublicKey also refuses an ECDSA point off its curve.
	der, err := x509.MarshalPKIXPublicKey(pub)
	var own crypto.PublicKey
	if err == nil {
		own, err = x509.ParsePKIXPublicKey(der)
	}
	if err != nil {
		return key{}, fmt.Errorf("%w: %v", ErrUnsupportedKey, err)
	}
	k.id = sha256.Sum256(der)
	h := k.hash
	switch o := own.(type) {
	case ed25519.PublicKey:
		k.verify = func(msg, sig []byte) bool { return ed25519.Verify(o, msg, sig) }
	case *ecdsa.PublicKey:
		k.verify = func(msg, sig []byte) bool { return ecdsa.VerifyASN1(o, digest(h, msg), sig) }
	}
	return k, nil
}

// ed25519SmallOrder is the y coordinate, little-endian with the sign bit
// clear, of every Ed25519 point of small order (8 times the point is the
// identity). Go's ed25519.Verify takes such a key, and with one a
// signature verifies without any private key: with the identity as the
// key, R = identity and S = 0 verifies for every message; with the zero
// key (what ed25519.PrivateKey(seed).Public() returns when a 32-byte seed
// is passed as the 64-byte private key), for one message in four.
//
// There are eight such points and five y values: 1 (the identity), p-1
// (order 2), 0 (the two points of order 4) and the last two rows, y and
// p-y (the four points of order 8). The sign bit picks x; both signs are
// refused, -0 included. The non-canonical copies of 0 and 1 (p and p+1)
// are refused as y >= p before this list is read. This is libsodium's
// list (ge25519_has_small_order) without those two rows; filippo.io/
// edwards25519 could compute it, but it is not a dependency of this repo.
var ed25519SmallOrder = [...][ed25519.PublicKeySize]byte{
	{}, // 0
	{0x01},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
}

// checkEd25519 refuses an Ed25519 public key that is the wrong size, not a
// canonical encoding, or a point of small order. It does not check that y
// names a point on the curve: ed25519.Verify refuses every signature under
// such a key, so it can do no harm.
func checkEd25519(p ed25519.PublicKey) error {
	if len(p) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: Ed25519 public key of %d bytes", ErrUnsupportedKey, len(p))
	}
	y := [ed25519.PublicKeySize]byte(p)
	y[31] &= 0x7f
	// y >= p = 2^255-19 only when y is 0x7fff...ffed or more: byte 31 is
	// 0x7f, bytes 30 to 1 are 0xff and byte 0 is at least 0xed. One point
	// must have one encoding, so its key id is one id.
	canonical := y[31] != 0x7f || y[0] < 0xed
	for _, b := range y[1:31] {
		canonical = canonical || b != 0xff
	}
	if !canonical {
		return fmt.Errorf("%w: Ed25519 public key is not a canonical encoding", ErrUnsupportedKey)
	}
	for _, s := range ed25519SmallOrder {
		if y == s {
			return fmt.Errorf("%w: Ed25519 public key is a point of small order", ErrUnsupportedKey)
		}
	}
	return nil
}

// digest is what the key's algorithm signs: the message itself for
// Ed25519 (h is 0), its hash for ECDSA.
func digest(h crypto.Hash, msg []byte) []byte {
	if h == 0 {
		return msg
	}
	d := h.New()
	d.Write(msg)
	return d.Sum(nil)
}

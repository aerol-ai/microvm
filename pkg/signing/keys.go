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
// and refuses every message. A KeySet has no method that changes it, so
// one can be shared between goroutines. It keeps the key values it was
// given: like every Go crypto API, it expects a key not to change after.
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
// both use it, so a signer can only make what a key set can check.
func newKey(pub crypto.PublicKey) (key, error) {
	var k key
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if len(p) != ed25519.PublicKeySize {
			return key{}, fmt.Errorf("%w: Ed25519 public key of %d bytes", ErrUnsupportedKey, len(p))
		}
		k.verify = func(msg, sig []byte) bool { return ed25519.Verify(p, msg, sig) }
	case *ecdsa.PublicKey:
		if p == nil {
			return key{}, fmt.Errorf("%w: nil ECDSA public key", ErrUnsupportedKey)
		}
		switch p.Curve {
		case elliptic.P256():
			k.hash = crypto.SHA256
		case elliptic.P384():
			k.hash = crypto.SHA384
		default:
			return key{}, fmt.Errorf("%w: ECDSA needs P-256 or P-384", ErrUnsupportedKey)
		}
		h := k.hash
		k.verify = func(msg, sig []byte) bool { return ecdsa.VerifyASN1(p, digest(h, msg), sig) }
	default:
		return key{}, fmt.Errorf("%w: %T", ErrUnsupportedKey, pub)
	}
	// MarshalPKIXPublicKey also refuses an ECDSA point that is not on its
	// curve, so a key set never holds one.
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return key{}, fmt.Errorf("%w: %v", ErrUnsupportedKey, err)
	}
	k.id = sha256.Sum256(der)
	return k, nil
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

// Package attestbox seals a secret to the public key a confidential guest
// put in its attestation document (plans/security-gaps-m1-m4.md §5.2 point
// 4): the server seals a sandbox's cloud-identity token to it, and only the
// guest that made the key, inside the measured VM, opens the box. The
// worker carries the box and cannot read it.
//
// A box is RSA-OAEP (SHA-256) around a fresh AES-256 key, then AES-256-GCM
// around the secret:
//
//	"AB01" | uint16 big-endian length of W | W | 12-byte nonce | GCM(secret)
//
// where W is the AES key encrypted to the guest's key, and the GCM's
// additional data is everything before the nonce. The guest's init opens
// boxes with the standard library only (cmd/aerolvm-guest-init keeps its
// own copy of Open); testdata/vector.json is the box both sides read, so
// the two copies cannot drift apart.
package attestbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	magic = "AB01"
	// MinBits and MaxBits bound the guest's RSA key: AWS KMS's own range
	// for a Recipient key, and an NSM public_key holds at most 1024 bytes.
	MinBits = 2048
	MaxBits = 4096
	// MaxSecret bounds what a box carries: a token is a few KiB.
	MaxSecret = 64 << 10
	keyBytes  = 32
	nonceSize = 12
)

// ErrBox is a box this package cannot open, or a key it does not take.
var ErrBox = errors.New("attestbox")

// ParsePublicKey reads a guest's key from its document: an RSA
// SubjectPublicKeyInfo in DER, of MinBits to MaxBits.
func ParsePublicKey(spki []byte) (*rsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, fmt.Errorf("%w: the public key is not a SubjectPublicKeyInfo: %v", ErrBox, err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: the public key is %T, not RSA", ErrBox, pub)
	}
	if bits := rsaPub.N.BitLen(); bits < MinBits || bits > MaxBits {
		return nil, fmt.Errorf("%w: an RSA key of %d bits, not %d to %d", ErrBox, bits, MinBits, MaxBits)
	}
	return rsaPub, nil
}

// Seal puts secret in a box only the holder of spki's private key opens.
// rand is crypto/rand.Reader outside tests.
func Seal(rand io.Reader, spki, secret []byte) ([]byte, error) {
	pub, err := ParsePublicKey(spki)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 || len(secret) > MaxSecret {
		return nil, fmt.Errorf("%w: a secret of %d bytes, not 1 to %d", ErrBox, len(secret), MaxSecret)
	}
	key := make([]byte, keyBytes)
	defer clear(key)
	if _, err := io.ReadFull(rand, key); err != nil {
		return nil, err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand, pub, key, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBox, err)
	}
	head := make([]byte, 0, len(magic)+2+len(wrapped))
	head = append(head, magic...)
	head = binary.BigEndian.AppendUint16(head, uint16(len(wrapped)))
	head = append(head, wrapped...)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand, nonce); err != nil {
		return nil, err
	}
	// The nonce is read from rand just above, fresh for this one key.
	out := append(append(head, nonce...), gcm.Seal(nil, nonce, secret, head)...) // #nosec G407 -- a random nonce, and a key used once
	return out, nil
}

// Open takes the secret out of a box sealed to priv's public key.
func Open(priv *rsa.PrivateKey, box []byte) ([]byte, error) {
	if len(box) < len(magic)+2 || string(box[:len(magic)]) != magic {
		return nil, fmt.Errorf("%w: not a box", ErrBox)
	}
	n := int(binary.BigEndian.Uint16(box[len(magic):]))
	headLen := len(magic) + 2 + n
	if len(box) < headLen+nonceSize+16 {
		return nil, fmt.Errorf("%w: cut short", ErrBox)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), nil, priv, box[len(magic)+2:headLen], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: the key is not this guest's", ErrBox)
	}
	defer clear(key)
	if len(key) != keyBytes {
		return nil, fmt.Errorf("%w: a %d-byte key", ErrBox, len(key))
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	secret, err := gcm.Open(nil, box[headLen:headLen+nonceSize], box[headLen+nonceSize:], box[:headLen])
	if err != nil {
		return nil, fmt.Errorf("%w: the box was changed", ErrBox)
	}
	return secret, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

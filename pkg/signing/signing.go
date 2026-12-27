// Package signing is the one way AerolVM signs a small object that another
// node, or another party, checks later (plans/managed-sandbox-plane.md,
// Phase 4b "One signing helper", ER9 / D29). Every signature names the
// kind of object it covers, and Verify refuses a signature made for any
// other kind, so a key that signs two kinds of object can never have one
// passed off as the other (a token record taken as a key-set entry, say).
//
// The two signers that predate this package keep their own wire formats,
// which are fixed contracts: internal/rootswap (a release manifest and a
// detached signature) and pkg/sandboxtoken (avmst_<kid>.<payload>.<sig>).
//
// # Format
//
//	signed    = message || signature
//	message   = Version             "aerolvm-signed/v1\x00", fixed
//	            kind length         1 byte, 1 to MaxKindLen
//	            kind                lowercase letters, digits and '-'
//	            key id              32 bytes: SHA-256 of the signing key's
//	                                public key (PKIX DER)
//	            payload length      2 bytes, big-endian, 1 to MaxPayloadSize
//	            payload
//	signature = the key's signature over message (see "Keys")
//
// The kind and the payload each carry their length, so no two (kind,
// payload) pairs encode to the same message: kind "ab" with payload "c"
// and kind "a" with payload "bc" differ in the kind length byte. The
// signature is everything after the payload. Every byte is either signed
// or the signature itself, so a changed byte anywhere is refused.
//
// Version ends in a NUL and differs from the sandbox token's signing
// context ("aerolvm-sandbox-token/v1\x00"), so one Ed25519 key can sign
// both sandbox tokens and placement records (the gateway signer, 4b):
// neither signature verifies as the other.
//
// # Keys
//
// The key decides the algorithm; nothing in the signed bytes does, so a
// sender cannot pick a weaker one:
//
//	Ed25519      pure Ed25519 over message. AWS KMS: an
//	             ECC_NIST_EDWARDS25519 key with ED25519_SHA_512 and
//	             MessageType RAW (ED25519_PH_SHA_512 makes a different
//	             signature, which Sign's own check refuses). Vault transit:
//	             an ed25519 key, prehashed=false.
//	ECDSA P-256  SHA-256 of message, ASN.1 DER signature: cluster node keys
//	             (internal/cluster NewNodeKey, the chart's cert-manager
//	             issuer). AWS KMS: ECDSA_SHA_256 with MessageType DIGEST.
//	ECDSA P-384  SHA-384 of message, ASN.1 DER: ECDSA_SHA_384, DIGEST.
//
// Any other key is refused, and so is an Ed25519 key that is not a
// canonical encoding or is a point of small order (with one, a signature
// verifies without the private key). A new key type is one case in newKey
// and a row in the contract test; it changes no byte of the format,
// because the key id already names the key. A crypto.Signer that is a KMS
// or Vault adapter should cache its Public(): Sign calls it every time.
//
// A KeySet maps key id to public key, so a rotation holds the old key and
// the new one side by side, and Verify reports which one signed. A KeySet
// should hold only the keys allowed to sign the one kind it checks.
//
// # What Verify does not check
//
// Verify says who signed what, and nothing about when or for whom: it
// checks no expiry, audience or replay. A kind that needs them puts them
// in its payload (an expiry time, the node it is for, a nonce or a
// counter) and checks them after Verify.
//
// # Limits
//
// The longest message (MaxKindLen and MaxPayloadSize) is under 4096 bytes,
// the most AWS KMS signs in one RAW call, so an Ed25519 KMS key signs any
// message in one call. A bigger object signs its own SHA-256 instead.
//
// ECDSA signatures are not unique: (r, s) and (r, n-s) both verify. Never
// use the signed bytes, or a hash of them, as an object's id; use a field
// of the payload.
//
// # Kinds
//
// A kind is a name such as "placement-record". Give each kind a constant
// in this package, so one file lists every kind and two features never
// pick the same name, and add the kind's row to TestContract.
package signing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Version starts every signed message. A new format gets a new Version;
// Verify refuses every version but this one.
const Version = "aerolvm-signed/v1\x00"

// The kinds. One constant per kind, so two features never share a name.
const (
	// KindFleetTicket is Aerol's fleet manager's five-minute ticket for one
	// call on one cell (pkg/fleetticket; plans/managed-sandbox-plane.md
	// Phase 5 item 6).
	KindFleetTicket = "fleet-ticket"
	// KindSigningKey is one entry of a split cell's key sets: a public key
	// the data plane allows to sign sandbox tokens or cloud-identity
	// tokens, signed by the gateways' root (pkg/signedkey, #2004;
	// plans/managed-sandbox-plane.md Phase 4b).
	KindSigningKey = "signing-key"
	// KindTokenRecord is an API token record a split cell's gateway made:
	// the data plane honours a token only with this signature, so the
	// orchestrator cannot add one (internal/identity SignTokenRecord;
	// plans/managed-sandbox-plane.md Phase 4i).
	KindTokenRecord = "token-record"
	// KindSignInApproval is the customer's approval of one identity-file
	// version on a split cell (internal/identity SignInApproval; Phase 4i).
	KindSignInApproval = "signin-approval"
	// KindRevokedTokens is a split cell's list of API tokens the customer's
	// gateways revoked, whole or as the changes between two of its
	// versions, signed by the gateways' root so a worker takes it from no
	// one else (internal/gatewaysigner SignRevoked; Phase 4i).
	KindRevokedTokens = "revoked-tokens"
)

// Size limits.
const (
	// MaxKindLen bounds a kind name.
	MaxKindLen = 32
	// MaxPayloadSize bounds a payload. With the longest kind, the message
	// is 4085 bytes: one AWS KMS RAW sign call takes at most 4096.
	MaxPayloadSize = 4000
	// MaxSignedSize bounds what Sign returns and what Verify reads. A
	// transport can use it as its read limit.
	MaxSignedSize = maxMessageSize + maxSignatureSize
)

const (
	keyIDSize      = 32 // SHA-256
	payloadLenSize = 2
	maxMessageSize = len(Version) + 1 + MaxKindLen + keyIDSize + payloadLenSize + MaxPayloadSize
	// maxSignatureSize is the longest signature any accepted key makes: a
	// P-384 ECDSA signature in DER, where r and s are each at most 48
	// bytes plus a leading zero, and each INTEGER and the SEQUENCE has a
	// 2-byte header: 2 + 2*(2+49) = 104. Ed25519 makes 64.
	maxSignatureSize = 104
)

// Verify's refusals. None of them holds a byte of the refused input, so a
// caller can log or count them as they are.
var (
	// ErrMalformed: not a signed message of this version, or one that
	// breaks a size limit (empty and truncated input land here).
	ErrMalformed = errors.New("signing: malformed signed message")
	// ErrUnknownKey: the message names a key the key set does not hold. It
	// is not verified, so it may be noise as well as a key a rotation has
	// removed.
	ErrUnknownKey = errors.New("signing: names a key not in the key set")
	// ErrBadSignature: the signature does not verify under the key the
	// message names.
	ErrBadSignature = errors.New("signing: bad signature")
	// ErrWrongKind: a valid signature by a trusted key, but on another
	// kind of object. The signature is checked first, so this is never
	// noise: a real object was offered in the wrong place (an attack or a
	// bug), and is worth an alert.
	ErrWrongKind = errors.New("signing: signed for another kind")
)

// Errors from a caller's own mistake or a signer's configuration.
var (
	// ErrBadKind: a kind name that breaks the rules in "Kinds".
	ErrBadKind = errors.New("signing: bad kind name")
	// ErrPayloadSize: an empty payload, or one over MaxPayloadSize.
	ErrPayloadSize = errors.New("signing: payload size")
	// ErrUnsupportedKey: a key type this package does not sign with.
	ErrUnsupportedKey = errors.New("signing: unsupported key")
	// ErrSignerMismatch: the signer made a signature its own public key
	// does not verify, so every verifier would refuse it. The usual cause
	// is a KMS or Vault adapter set to the wrong algorithm.
	ErrSignerMismatch = errors.New("signing: signer's signature does not verify under its own public key")
)

// Sign signs payload as kind with s and returns the signed bytes. s may be
// an in-memory key (ed25519.PrivateKey, *ecdsa.PrivateKey) or an adapter
// for AWS KMS, Vault or an HSM; see "Keys" for what each must do.
//
// Sign checks its own signature before it returns it. A remote signer set
// to the wrong algorithm then fails here, once, with ErrSignerMismatch,
// rather than on every node that checks its output.
func Sign(s crypto.Signer, kind string, payload []byte) ([]byte, error) {
	if err := checkKind(kind); err != nil {
		return nil, err
	}
	if len(payload) == 0 || len(payload) > MaxPayloadSize {
		return nil, fmt.Errorf("%w: %d bytes, want 1 to %d", ErrPayloadSize, len(payload), MaxPayloadSize)
	}
	if err := checkSigner(s); err != nil {
		return nil, err
	}
	k, err := newKey(s.Public())
	if err != nil {
		return nil, err
	}
	msg := message(kind, k.id, payload)
	sig, err := s.Sign(rand.Reader, digest(k.hash, msg), k.hash)
	if err != nil {
		return nil, fmt.Errorf("signing: sign %s: %w", kind, err)
	}
	if !k.verify(msg, sig) {
		return nil, ErrSignerMismatch
	}
	return append(msg, sig...), nil
}

// Verify checks that signed is a message of kind, signed by a key in keys,
// and returns its payload and the id of the key that signed it (KeyID's
// form). The payload is a copy: changing signed later does not change it.
//
// The checks run in this order: format, key, signature, kind. So
// ErrWrongKind is only ever a genuine signature on another kind, while
// ErrMalformed and ErrUnknownKey come before any signature is checked and
// may be noise. Expiry, audience and replay are the caller's to check, in
// the payload (see "What Verify does not check").
func Verify(keys KeySet, kind string, signed []byte) (payload []byte, keyID string, err error) {
	if err := checkKind(kind); err != nil {
		return nil, "", err
	}
	p, ok := parse(signed)
	if !ok {
		return nil, "", ErrMalformed
	}
	k, ok := keys.keys[p.id]
	if !ok {
		return nil, "", ErrUnknownKey
	}
	if !k.verify(p.message, p.signature) {
		return nil, "", ErrBadSignature
	}
	if string(p.kind) != kind {
		return nil, "", ErrWrongKind
	}
	return bytes.Clone(p.payload), hex.EncodeToString(p.id[:]), nil
}

// checkSigner refuses the signer values whose Public would panic: none at
// all, a nil ECDSA key, and an Ed25519 private key of the wrong size (a
// 32-byte seed passed as the 64-byte key is the usual one). Any other
// signer answers for its own Public.
func checkSigner(s crypto.Signer) error {
	switch k := s.(type) {
	case nil:
		return fmt.Errorf("%w: no signer", ErrUnsupportedKey)
	case *ecdsa.PrivateKey:
		if k == nil {
			return fmt.Errorf("%w: nil ECDSA private key", ErrUnsupportedKey)
		}
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return fmt.Errorf("%w: Ed25519 private key of %d bytes, want %d", ErrUnsupportedKey, len(k), ed25519.PrivateKeySize)
		}
	}
	return nil
}

// checkKind enforces the kind rules: 1 to MaxKindLen bytes, a lowercase
// letter first, then lowercase letters, digits and '-'. Plain ASCII keeps
// a kind readable in a hex dump and safe in a log line or metric label.
func checkKind(kind string) error {
	if len(kind) == 0 || len(kind) > MaxKindLen || kind[0] < 'a' || kind[0] > 'z' {
		return fmt.Errorf("%w: %q", ErrBadKind, kind)
	}
	for i := 1; i < len(kind); i++ {
		c := kind[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("%w: %q", ErrBadKind, kind)
		}
	}
	return nil
}

// message builds the signed part. The caller has checked kind and payload.
func message(kind string, id [keyIDSize]byte, payload []byte) []byte {
	m := make([]byte, 0, len(Version)+1+len(kind)+keyIDSize+payloadLenSize+len(payload)+maxSignatureSize)
	m = append(m, Version...)
	m = append(m, byte(len(kind)))
	m = append(m, kind...)
	m = append(m, id[:]...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(payload)))
	return append(m, payload...)
}

// parsed is a signed message split into its fields. Nothing in it is
// trusted until the signature is checked.
type parsed struct {
	kind      []byte
	id        [keyIDSize]byte
	payload   []byte
	message   []byte
	signature []byte
}

// parse splits signed by the format, refusing anything Sign never makes:
// another version, a size outside the limits, or no signature.
func parse(signed []byte) (parsed, bool) {
	if len(signed) > MaxSignedSize || !bytes.HasPrefix(signed, []byte(Version)) {
		return parsed{}, false
	}
	rest := signed[len(Version):]
	if len(rest) == 0 {
		return parsed{}, false
	}
	n := int(rest[0])
	rest = rest[1:]
	if n == 0 || n > MaxKindLen || len(rest) < n+keyIDSize+payloadLenSize {
		return parsed{}, false
	}
	var p parsed
	p.kind, rest = rest[:n], rest[n:]
	p.id, rest = [keyIDSize]byte(rest[:keyIDSize]), rest[keyIDSize:]
	size := int(binary.BigEndian.Uint16(rest))
	rest = rest[payloadLenSize:]
	// len(rest) must exceed size: a message with no signature is refused
	// here, not handed to a verifier.
	if size == 0 || size > MaxPayloadSize || len(rest) <= size {
		return parsed{}, false
	}
	p.payload, p.signature = rest[:size], rest[size:]
	p.message = signed[:len(signed)-len(p.signature)]
	return p, true
}

// Package signedkey is one entry of a split cell's key sets: a public key
// the data plane allows to sign sandbox tokens, cloud-identity tokens, or
// the customer's approvals (API token records and identity-file versions),
// signed by the gateways' root (plans/managed-sandbox-plane.md Phases 4b
// and 4i, O1; #2004).
//
// In a cell split between Aerol's orchestrator and a customer's data plane,
// the keys that sign tokens are made and held by the customer's gateways.
// Their public halves travel through the orchestrator to the workers. The
// orchestrator could add a key of its own on the way, so each public key
// travels as an entry signed by the gateways' root
// (internal/gatewaysigner RootKey), an Ed25519 key only the gateways hold.
// A worker takes only entries that check under the root it pins: the
// root's public half, which the gateways publish to a ConfigMap in the
// customer's cluster and every pod mounts read-only. No root of trust
// comes from the orchestrator, and none from another worker: before
// #2004 the data ring signed entries, and every worker holds the data
// ring.
//
// # Generations
//
// Every entry carries the generation of the key set it belongs to. The
// gateways raise the generation on every change to the set, and sign every
// key in the new set again with it. A reader uses only the entries of the
// highest generation it has checked. So the orchestrator cannot bring back
// a key that a newer set dropped, and cannot mix two sets. A key on its way
// out carries a NotAfter, which ends it even if no newer set arrives. A
// live key has none: an end on a live key would only add a way to fail.
//
// An entry is bound to its cell by the root. Each cell's gateways keep
// their own root, so an entry from one cell does not check in another.
//
// # Wire form
//
// The signed bytes are pkg/signing's format with kind "signing-key"
// (signing.KindSigningKey). The payload is a fixed byte layout, not JSON,
// so the bytes a reader checks are the bytes that were signed, with no
// second way to write the same entry:
//
//	version     1 byte: 1
//	use         1 byte: 1 sandbox token, 2 cloud identity, 3 approval
//	generation  8 bytes: big-endian, 1 or more
//	not after   8 bytes: Unix seconds, big-endian, signed; 0 for none
//	key id      1-byte length, 1 to MaxKeyIDLen bytes
//	public key  2-byte length, 1 to MaxPublicLen bytes: PKIX DER
//
// The use decides the key's type and the key id's form, so the payload
// names no algorithm and a writer cannot pick another one:
//
//	sandbox token   Ed25519 (EdDSA); the key id is the token's kid, a
//	                canonical decimal uint32 (pkg/sandboxtoken) in the
//	                gateways' range (GatewayKeyIDBit)
//	cloud identity  RSA, 2048 to 4096 bits, exponent 65537 (RS256); the
//	                key id is the JWKS kid, base64url characters
//	approval        Ed25519 (EdDSA); the key id is a canonical decimal
//	                uint32 in the gateways' range, like a sandbox token's
//
// An approval key signs what only the customer may decide on a split cell:
// API token records and identity-file versions (Phase 4i). Its own use
// keeps it out of the sandbox-token key set, so it can never sign a
// sandbox token, and a sandbox-token key can never sign an approval.
//
// Decode refuses anything Encode would not make: another version or use, a
// field out of its range, DER that is not the key's one encoding, and bytes
// left over. The longest payload Encode makes is 635 bytes (a 64-byte key
// id and a 4096-bit RSA key); Decode reads at most 1,109, the fields'
// limits added up, both well under signing.MaxPayloadSize.
package signedkey

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// Version is the payload's first byte.
const Version byte = 1

// Use is what a key may sign.
type Use byte

// The uses.
const (
	// UseSandboxToken: the key signs sandbox tokens (avmst_).
	UseSandboxToken Use = 1
	// UseCloudIdentity: the key signs cloud-identity tokens, and the JWKS
	// lists it.
	UseCloudIdentity Use = 2
	// UseApproval: the key signs API token records and identity-file
	// approvals (signing.KindTokenRecord, signing.KindSignInApproval).
	UseApproval Use = 3
)

func (u Use) String() string {
	switch u {
	case UseSandboxToken:
		return "sandbox-token"
	case UseCloudIdentity:
		return "cloud-identity"
	case UseApproval:
		return "approval"
	}
	return "use-" + strconv.Itoa(int(u))
}

// Field limits.
const (
	MaxKeyIDLen = 64
	// MaxPublicLen bounds the DER of a public key: a 4096-bit RSA key's is
	// 550 bytes.
	MaxPublicLen = 1024
	// MinRSABits and MaxRSABits bound a cloud-identity key. 2048 is what
	// AWS, GCP and Azure all take (internal/cloudidentity); the top bound
	// keeps a check cheap.
	MinRSABits = 2048
	MaxRSABits = 4096
)

// GatewayKeyIDBit marks a sandbox-token kid as a gateway's: bit 30 set,
// bit 31 clear, and the low 30 bits the gateways' key counter, 1 or more.
// A verifier holds three kinds of token key, and each has its own range:
// ring-derived kids are the ring's key ids, which stay far below bit 30 by
// construction (secrets.NextRingID adds one per rotation, from 0), and
// server kids carry bit 31 (secrets.ServerKeyIDBit). So an entry can never
// shadow a key of another kind, and the codec, not each reader, holds that
// rule.
const GatewayKeyIDBit uint32 = 1 << 30

const (
	headerLen      = 1 + 1 + 8 + 8
	maxPayloadSize = headerLen + 1 + MaxKeyIDLen + 2 + MaxPublicLen
	rsaExponent    = 65537
)

// The refusals. None holds a byte of the entry, so a caller can log or
// count them as they are. Verify also returns pkg/signing's refusals
// (signing.ErrUnknownKey, signing.ErrBadSignature, ...), wrapped.
var (
	// ErrMalformed: a payload this version does not make.
	ErrMalformed = errors.New("signed key: malformed entry")
	// ErrWrongUse: a valid entry, signed by a root, for another use. Its
	// signature is checked first, so this is never noise: a real entry was
	// offered in the wrong place (an attack or a bug).
	ErrWrongUse = errors.New("signed key: entry is for another use")
)

// Entry is one key of a key set.
type Entry struct {
	Use Use
	// KeyID is the id the key's tokens name: a sandbox token's kid in
	// decimal, or the JWKS kid. An approval key's is a decimal kid in the
	// same range as a sandbox token's.
	KeyID string
	// Generation is the key set's generation, 1 or more.
	Generation uint64
	// NotAfter ends a key on its way out: from then on nothing it signed
	// checks. Zero for a live key. Whole seconds.
	NotAfter time.Time
	// Public is an ed25519.PublicKey for a sandbox-token or an approval
	// key and an *rsa.PublicKey for a cloud-identity key.
	Public crypto.PublicKey
}

// Alg is the JOSE name of the algorithm the key signs with.
func (e Entry) Alg() string {
	if e.Use == UseCloudIdentity {
		return "RS256"
	}
	return "EdDSA"
}

// Live reports whether the key still checks tokens at now.
func (e Entry) Live(now time.Time) bool {
	return e.NotAfter.IsZero() || now.Before(e.NotAfter)
}

// TokenKeyID is a sandbox-token entry's kid as pkg/sandboxtoken reads it.
// ok is false for an entry of another use.
func (e Entry) TokenKeyID() (kid uint32, ok bool) {
	if e.Use != UseSandboxToken {
		return 0, false
	}
	n, err := parseGatewayKeyID(e.Use, e.KeyID)
	return n, err == nil
}

// GatewayKeyID is the kid of a key a gateway makes: a sandbox-token or an
// approval entry's. ok is false for a cloud-identity entry.
func (e Entry) GatewayKeyID() (kid uint32, ok bool) {
	if e.Use != UseSandboxToken && e.Use != UseApproval {
		return 0, false
	}
	n, err := parseGatewayKeyID(e.Use, e.KeyID)
	return n, err == nil
}

// Encode returns e's payload, or an error naming the field that breaks the
// layout's rules.
func Encode(e Entry) ([]byte, error) {
	der, err := e.check()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, headerLen+1+len(e.KeyID)+2+len(der))
	b = append(b, Version, byte(e.Use))
	b = binary.BigEndian.AppendUint64(b, e.Generation)
	var notAfter int64
	if !e.NotAfter.IsZero() {
		notAfter = e.NotAfter.Unix()
	}
	b = binary.BigEndian.AppendUint64(b, uint64(notAfter))
	b = append(b, byte(len(e.KeyID)))
	b = append(b, e.KeyID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(der)))
	return append(b, der...), nil
}

// Decode reads a payload Encode made.
func Decode(p []byte) (Entry, error) {
	if len(p) < headerLen+1 || len(p) > maxPayloadSize || p[0] != Version {
		return Entry{}, ErrMalformed
	}
	e := Entry{Use: Use(p[1]), Generation: binary.BigEndian.Uint64(p[2:10])}
	if notAfter := int64(binary.BigEndian.Uint64(p[10:18])); notAfter != 0 {
		e.NotAfter = time.Unix(notAfter, 0)
	}
	rest := p[headerLen:]
	n := int(rest[0])
	if len(rest) < 1+n+2 {
		return Entry{}, ErrMalformed
	}
	e.KeyID = string(rest[1 : 1+n])
	rest = rest[1+n:]
	m := int(binary.BigEndian.Uint16(rest))
	der := rest[2:]
	if len(der) != m {
		return Entry{}, ErrMalformed
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return Entry{}, ErrMalformed
	}
	e.Public = pub
	// check marshals the key again: DER that is not the key's one
	// encoding (a longer length form, say) differs and is refused. Go's
	// parser takes only DER today, so this holds the rule if that changes.
	own, err := e.check()
	if err != nil || !bytes.Equal(own, der) {
		return Entry{}, ErrMalformed
	}
	return e, nil
}

// Sign returns e signed by root, the gateways' root (#2004).
func Sign(root crypto.Signer, e Entry) ([]byte, error) {
	p, err := Encode(e)
	if err != nil {
		return nil, err
	}
	return signing.Sign(root, signing.KindSigningKey, p)
}

// Verify checks signed under roots, the roots a node pins, and returns the entry
// and the id of the root that signed it (signing.KeyID's form). It
// refuses an entry for any use but use. It checks no generation and no
// NotAfter: those are the reader's, which holds the set.
func Verify(roots signing.KeySet, use Use, signed []byte) (Entry, string, error) {
	return VerifyFor(roots, []Use{use}, signed)
}

// VerifyFor is Verify for a reader that files entries of more than one use
// apart (a data node holds sandbox-token and approval keys from one
// answer): one signature check, and an entry whose use is not in uses is
// refused, as Verify refuses one.
func VerifyFor(roots signing.KeySet, uses []Use, signed []byte) (Entry, string, error) {
	p, root, err := signing.Verify(roots, signing.KindSigningKey, signed)
	if err != nil {
		return Entry{}, "", fmt.Errorf("signed key: %w", err)
	}
	e, err := Decode(p)
	if err != nil {
		return Entry{}, "", err
	}
	if !slices.Contains(uses, e.Use) {
		return Entry{}, "", fmt.Errorf("%w: %s, want %v", ErrWrongUse, e.Use, uses)
	}
	return e, root, nil
}

// check returns the public key's DER, or an error naming the field that
// breaks the rules.
func (e Entry) check() ([]byte, error) {
	if e.Generation == 0 {
		return nil, fmt.Errorf("%w: generation 0", ErrMalformed)
	}
	if !e.NotAfter.IsZero() && e.NotAfter.Unix() <= 0 {
		return nil, fmt.Errorf("%w: not after is not after 1970", ErrMalformed)
	}
	switch e.Use {
	case UseSandboxToken, UseApproval:
		if _, err := parseGatewayKeyID(e.Use, e.KeyID); err != nil {
			return nil, err
		}
		pub, ok := e.Public.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: a %s key is Ed25519, not %T", ErrMalformed, e.Use, e.Public)
		}
		// signing's own check: a canonical point of large order. With a
		// small-order key a token checks without any private key.
		if _, err := signing.KeyID(pub); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
	case UseCloudIdentity:
		if err := checkJWKSKeyID(e.KeyID); err != nil {
			return nil, err
		}
		pub, ok := e.Public.(*rsa.PublicKey)
		if !ok || pub == nil || pub.N == nil {
			return nil, fmt.Errorf("%w: a cloud-identity key is RSA, not %T", ErrMalformed, e.Public)
		}
		if bits := pub.N.BitLen(); bits < MinRSABits || bits > MaxRSABits || pub.E != rsaExponent {
			return nil, fmt.Errorf("%w: RSA key of %d bits, exponent %d", ErrMalformed, bits, pub.E)
		}
	default:
		return nil, fmt.Errorf("%w: unknown %s", ErrMalformed, e.Use)
	}
	// The type checks above bound the DER: at most 550 bytes, under
	// MaxPublicLen.
	der, err := x509.MarshalPKIXPublicKey(e.Public)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return der, nil
}

// parseGatewayKeyID reads the kid of a key a gateway makes (a sandbox
// token's or an approval key's): a canonical decimal uint32, the form
// pkg/sandboxtoken writes and reads, in the gateways' range. An approval
// kid keeps the same range although no token names it, so a gateway's
// key counter is one rule for both, and no approval kid can ever pass as a
// ring-derived or a server key's.
func parseGatewayKeyID(use Use, s string) (uint32, error) {
	n, err := parseUint32(use, s)
	if err != nil {
		return 0, err
	}
	if n>>30 != GatewayKeyIDBit>>30 || n&(GatewayKeyIDBit-1) == 0 {
		return 0, fmt.Errorf("%w: %s key id %d is outside the gateways' range", ErrMalformed, use, n)
	}
	return n, nil
}

// parseUint32 reads a canonical decimal uint32.
func parseUint32(use Use, s string) (uint32, error) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("%w: %s key id %q", ErrMalformed, use, s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: %s key id %q", ErrMalformed, use, s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %s key id %q", ErrMalformed, use, s)
	}
	return uint32(n), nil
}

// checkJWKSKeyID accepts a JWKS kid of base64url characters, which is
// what internal/cloudidentity makes (an RFC 7638 thumbprint).
func checkJWKSKeyID(s string) error {
	if s == "" || len(s) > MaxKeyIDLen {
		return fmt.Errorf("%w: cloud-identity key id of %d bytes", ErrMalformed, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("%w: cloud-identity key id has %q", ErrMalformed, c)
		}
	}
	return nil
}

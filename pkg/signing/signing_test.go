package signing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
)

// kmsRawLimit is the most bytes AWS KMS Sign takes as a message
// (API_Sign: "Messages can be 0-4096 bytes. To sign a larger message,
// provide a message digest.").
const kmsRawLimit = 4096

// kmsEd25519 acts, offline, like an AWS KMS ECC_NIST_EDWARDS25519 key.
// With ED25519_SHA_512 it needs MessageType RAW: the message itself, 1 to
// 4096 bytes. With prehash set it acts like ED25519_PH_SHA_512, which
// makes a HashEdDSA signature that pure Ed25519 does not verify.
type kmsEd25519 struct {
	priv    ed25519.PrivateKey
	prehash bool
}

func (k kmsEd25519) Public() crypto.PublicKey { return k.priv.Public() }

func (k kmsEd25519) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, errors.New("kms: ED25519_SHA_512 needs MessageType RAW, not a digest")
	}
	if len(msg) < 1 || len(msg) > kmsRawLimit {
		return nil, fmt.Errorf("kms: RAW message of %d bytes, want 1 to %d", len(msg), kmsRawLimit)
	}
	if k.prehash {
		h := sha512.Sum512(msg)
		return k.priv.Sign(nil, h[:], &ed25519.Options{Hash: crypto.SHA512})
	}
	return ed25519.Sign(k.priv, msg), nil
}

// kmsECDSA acts, offline, like an AWS KMS ECC_NIST_P256 key signing with
// ECDSA_SHA_256 and MessageType DIGEST: a 32-byte digest in, DER out.
type kmsECDSA struct{ priv *ecdsa.PrivateKey }

func (k kmsECDSA) Public() crypto.PublicKey { return k.priv.Public() }

func (k kmsECDSA) Sign(_ io.Reader, d []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(d) != sha256.Size {
		return nil, errors.New("kms: ECDSA_SHA_256 with MessageType DIGEST needs a SHA-256 digest")
	}
	return ecdsa.SignASN1(rand.Reader, k.priv, d)
}

// fakeSigner returns a fixed public key, signature and error.
type fakeSigner struct {
	pub crypto.PublicKey
	sig []byte
	err error
}

func (f fakeSigner) Public() crypto.PublicKey { return f.pub }

func (f fakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return f.sig, f.err }

func seed(b byte) []byte { return bytes.Repeat([]byte{b}, ed25519.SeedSize) }

func newECDSA(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type namedSigner struct {
	name string
	crypto.Signer
}

// testSigners is one signer per supported way to hold a key: in memory,
// and the two AWS KMS shapes. A Vault transit key takes the same inputs
// as the KMS ones (prehashed=false for Ed25519, a digest for ECDSA).
func testSigners(t *testing.T) []namedSigner {
	return []namedSigner{
		{"ed25519", ed25519.NewKeyFromSeed(seed(1))},
		{"ecdsa-p256-node-key", newECDSA(t, elliptic.P256())},
		{"ecdsa-p384", newECDSA(t, elliptic.P384())},
		{"kms-ed25519-raw", kmsEd25519{priv: ed25519.NewKeyFromSeed(seed(2))}},
		{"kms-ecdsa-p256-digest", kmsECDSA{priv: newECDSA(t, elliptic.P256())}},
	}
}

func mustKeySet(t *testing.T, pubs ...crypto.PublicKey) KeySet {
	t.Helper()
	s, err := NewKeySet(pubs...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustSign(t *testing.T, s crypto.Signer, kind string, payload []byte) []byte {
	t.Helper()
	signed, err := Sign(s, kind, payload)
	if err != nil {
		t.Fatalf("Sign(%q): %v", kind, err)
	}
	return signed
}

func mustKeyID(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	id, err := KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustRawID(t *testing.T, pub crypto.PublicKey) [keyIDSize]byte {
	t.Helper()
	b, err := hex.DecodeString(mustKeyID(t, pub))
	if err != nil {
		t.Fatal(err)
	}
	return [keyIDSize]byte(b)
}

func isAny(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// contractKinds is one row per kind: three test kinds at the edges of the
// name rules, then each real kind. Each real kind adds its row here.
var contractKinds = []string{
	"a",                                // the shortest name
	"test-kind",                        // a usual name
	"k0123456789-abcdefghijklmnopqrst", // the longest name (MaxKindLen)
	KindFleetTicket,
	KindSigningKey,
	KindTokenRecord,
	KindSignInApproval,
	KindRevokedTokens,
}

// TestContract is the one contract every kind and every key type keeps
// (ER9): its own message is accepted, and wrong kind, wrong key, a changed
// byte, empty and truncated input are refused.
func TestContract(t *testing.T) {
	if n := len(contractKinds[2]); n != MaxKindLen {
		t.Fatalf("longest contract kind is %d bytes, want MaxKindLen %d", n, MaxKindLen)
	}
	signers := testSigners(t)
	stranger := ed25519.NewKeyFromSeed(seed(9))
	for _, kind := range contractKinds {
		t.Run(kind, func(t *testing.T) {
			for _, s := range signers {
				t.Run(s.name, func(t *testing.T) {
					payload := []byte(`{"sandbox":"sbx-0123","worker":"node-7"}`)
					signed := mustSign(t, s, kind, payload)
					keys := mustKeySet(t, s.Public(), stranger.Public())

					got, id, err := Verify(keys, kind, signed)
					if err != nil {
						t.Fatalf("own message refused: %v", err)
					}
					if !bytes.Equal(got, payload) || id != mustKeyID(t, s.Public()) {
						t.Fatalf("Verify = %q, %s; want %q, %s", got, id, payload, mustKeyID(t, s.Public()))
					}

					if _, _, err := Verify(keys, "other-kind", signed); !errors.Is(err, ErrWrongKind) {
						t.Errorf("wrong kind: err = %v, want ErrWrongKind", err)
					}
					if _, _, err := Verify(mustKeySet(t, stranger.Public()), kind, signed); !errors.Is(err, ErrUnknownKey) {
						t.Errorf("wrong key: err = %v, want ErrUnknownKey", err)
					}
					for _, empty := range [][]byte{nil, {}} {
						if _, _, err := Verify(keys, kind, empty); !errors.Is(err, ErrMalformed) {
							t.Errorf("empty input %#v: err = %v, want ErrMalformed", empty, err)
						}
					}
					for n := range len(signed) {
						if _, _, err := Verify(keys, kind, signed[:n]); !isAny(err, ErrMalformed, ErrBadSignature) {
							t.Fatalf("truncated to %d of %d bytes: err = %v", n, len(signed), err)
						}
					}
					if _, _, err := Verify(keys, kind, append(bytes.Clone(signed), 0)); !isAny(err, ErrMalformed, ErrBadSignature) {
						t.Errorf("one byte added: err = %v", err)
					}
					// A change to any byte, the kind's included, fails before
					// the kind check: it never reads as ErrWrongKind.
					for i := range signed {
						for _, bit := range []byte{0x01, 0x80} {
							changed := bytes.Clone(signed)
							changed[i] ^= bit
							if _, _, err := Verify(keys, kind, changed); !isAny(err, ErrMalformed, ErrUnknownKey, ErrBadSignature) {
								t.Fatalf("byte %d ^ %#x: err = %v", i, bit, err)
							}
						}
					}
				})
			}
		})
	}
}

// TestKindAndPayloadAreFramed: moving a byte between the kind and the
// payload changes the signed message, so a signature on one pair never
// covers the other.
func TestKindAndPayloadAreFramed(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(seed(1))
	keys := mustKeySet(t, priv.Public())
	ab := mustSign(t, priv, "ab", []byte("cd"))
	a := mustSign(t, priv, "a", []byte("bcd"))
	if bytes.Equal(ab[:len(ab)-ed25519.SignatureSize], a[:len(a)-ed25519.SignatureSize]) {
		t.Fatal(`kind "ab" + "cd" and kind "a" + "bcd" sign the same message`)
	}
	if _, _, err := Verify(keys, "a", ab); !errors.Is(err, ErrWrongKind) {
		t.Fatalf(`"ab" checked as "a": err = %v, want ErrWrongKind`, err)
	}
	// The kind must match whole: neither a longer nor a shorter name that
	// shares its start passes.
	record := mustSign(t, priv, "token-record", []byte("p"))
	for _, asked := range []string{"token-record-delete", "token"} {
		if _, _, err := Verify(keys, asked, record); !errors.Is(err, ErrWrongKind) {
			t.Errorf(`"token-record" checked as %q: err = %v, want ErrWrongKind`, asked, err)
		}
	}
}

// TestKeyIDSwapIsRefused: pointing a message at another key in the set,
// of the same type or another, does not make its signature verify.
func TestKeyIDSwapIsRefused(t *testing.T) {
	edA := ed25519.NewKeyFromSeed(seed(1))
	edB := ed25519.NewKeyFromSeed(seed(2))
	p256 := newECDSA(t, elliptic.P256())
	keys := mustKeySet(t, edA.Public(), edB.Public(), p256.Public())
	idOffset := len(Version) + 1 + len("swap")
	for _, tc := range []struct {
		name     string
		from, to crypto.Signer
	}{
		{"ed25519 to ed25519", edA, edB},
		{"ed25519 to ecdsa", edA, p256},
		{"ecdsa to ed25519", p256, edA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed := mustSign(t, tc.from, "swap", []byte("payload"))
			to, err := hex.DecodeString(mustKeyID(t, tc.to.Public()))
			if err != nil {
				t.Fatal(err)
			}
			copy(signed[idOffset:], to)
			if _, _, err := Verify(keys, "swap", signed); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("err = %v, want ErrBadSignature", err)
			}
		})
	}
}

// TestRotation: while a rotation holds both keys, either key's message is
// accepted and Verify says which key signed; once the old key is removed,
// its messages are refused as unknown.
func TestRotation(t *testing.T) {
	oldKey := ed25519.NewKeyFromSeed(seed(1))
	newKey := ed25519.NewKeyFromSeed(seed(2))
	fromOld := mustSign(t, oldKey, "rotate", []byte("signed before"))
	fromNew := mustSign(t, newKey, "rotate", []byte("signed after"))

	both := mustKeySet(t, oldKey.Public(), newKey.Public())
	for _, tc := range []struct {
		signed []byte
		signer crypto.Signer
	}{{fromOld, oldKey}, {fromNew, newKey}} {
		_, id, err := Verify(both, "rotate", tc.signed)
		if err != nil || id != mustKeyID(t, tc.signer.Public()) {
			t.Fatalf("during rotation: id %s, err %v; want id %s", id, err, mustKeyID(t, tc.signer.Public()))
		}
	}

	after := mustKeySet(t, newKey.Public())
	if _, _, err := Verify(after, "rotate", fromOld); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("old key removed: err = %v, want ErrUnknownKey", err)
	}
	if _, _, err := Verify(after, "rotate", fromNew); err != nil {
		t.Fatalf("new key: %v", err)
	}
}

func TestSignRefuses(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(seed(1))
	p224 := newECDSA(t, elliptic.P224())
	offCurve := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	signerDown := errors.New("vault: sealed")
	for _, tc := range []struct {
		name    string
		signer  crypto.Signer
		kind    string
		payload []byte
		want    error
	}{
		{"empty kind", ed, "", []byte("p"), ErrBadKind},
		{"kind too long", ed, strings.Repeat("k", MaxKindLen+1), []byte("p"), ErrBadKind},
		{"upper case", ed, "Hold", []byte("p"), ErrBadKind},
		{"upper case inside", ed, "hOld", []byte("p"), ErrBadKind},
		{"digit first", ed, "9hold", []byte("p"), ErrBadKind},
		{"dash first", ed, "-hold", []byte("p"), ErrBadKind},
		{"space", ed, "fleet ticket", []byte("p"), ErrBadKind},
		{"dot", ed, "fleet.ticket", []byte("p"), ErrBadKind},
		{"slash", ed, "fleet/ticket", []byte("p"), ErrBadKind},
		{"nul", ed, "hold\x00", []byte("p"), ErrBadKind},
		{"non-ascii", ed, "holdé", []byte("p"), ErrBadKind},
		{"nil payload", ed, "hold", nil, ErrPayloadSize},
		{"empty payload", ed, "hold", []byte{}, ErrPayloadSize},
		{"payload too big", ed, "hold", make([]byte, MaxPayloadSize+1), ErrPayloadSize},
		{"nil signer", nil, "hold", []byte("p"), ErrUnsupportedKey},
		{"nil public key", fakeSigner{}, "hold", []byte("p"), ErrUnsupportedKey},
		{"rsa", fakeSigner{pub: &rsa.PublicKey{N: big.NewInt(3233), E: 17}}, "hold", []byte("p"), ErrUnsupportedKey},
		{"ecdsa p-224", p224, "hold", []byte("p"), ErrUnsupportedKey},
		{"nil ecdsa key", fakeSigner{pub: (*ecdsa.PublicKey)(nil)}, "hold", []byte("p"), ErrUnsupportedKey},
		{"ecdsa point off its curve", fakeSigner{pub: offCurve}, "hold", []byte("p"), ErrUnsupportedKey},
		{"short ed25519 key", fakeSigner{pub: ed25519.PublicKey(make([]byte, 31))}, "hold", []byte("p"), ErrUnsupportedKey},
		{"small-order ed25519 key", fakeSigner{pub: ed25519.PublicKey(identityKey[:])}, "hold", []byte("p"), ErrUnsupportedKey},
		{"32-byte seed as ed25519 private key", ed25519.PrivateKey(seed(3)), "hold", []byte("p"), ErrUnsupportedKey},
		{"16-byte ed25519 private key", ed25519.PrivateKey(make([]byte, 16)), "hold", []byte("p"), ErrUnsupportedKey},
		{"nil ecdsa private key", (*ecdsa.PrivateKey)(nil), "hold", []byte("p"), ErrUnsupportedKey},
		{"ecdsa private key with no point", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}, "hold", []byte("p"), ErrUnsupportedKey},
		{"ecdsa public key with nil y", fakeSigner{pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1)}}, "hold", []byte("p"), ErrUnsupportedKey},
		{"signer fails", fakeSigner{pub: ed.Public(), err: signerDown}, "hold", []byte("p"), signerDown},
		{"signer returns junk", fakeSigner{pub: ed.Public(), sig: make([]byte, ed25519.SignatureSize)}, "hold", []byte("p"), ErrSignerMismatch},
		{"kms ED25519_PH_SHA_512", kmsEd25519{priv: ed, prehash: true}, "hold", []byte("p"), ErrSignerMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := Sign(tc.signer, tc.kind, tc.payload)
			if !errors.Is(err, tc.want) || signed != nil {
				t.Fatalf("Sign = %d bytes, %v; want nil, %v", len(signed), err, tc.want)
			}
		})
	}
}

// build hand-writes a message, so a test can make what Sign never does.
func build(kindLen byte, kind string, id []byte, payloadLen uint16, payload, sig []byte) []byte {
	b := append([]byte(Version), kindLen)
	b = append(b, kind...)
	b = append(b, id...)
	b = binary.BigEndian.AppendUint16(b, payloadLen)
	b = append(b, payload...)
	return append(b, sig...)
}

func TestVerifyRefusesMalformed(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(seed(1))
	keys := mustKeySet(t, priv.Public())
	id := make([]byte, keyIDSize)
	sig := make([]byte, ed25519.SignatureSize)
	v2 := mustSign(t, priv, "hold", []byte("p"))
	copy(v2, "aerolvm-signed/v2")
	for _, tc := range []struct {
		name   string
		signed []byte
	}{
		{"another version", v2},
		{"version only", []byte(Version)},
		{"kind length 0", build(0, "", id, 1, []byte("p"), sig)},
		{"kind length over MaxKindLen", build(MaxKindLen+1, strings.Repeat("k", MaxKindLen+1), id, 1, []byte("p"), sig)},
		{"cut inside the key id", build(4, "hold", id[:10], 0, nil, nil)[:len(Version)+1+4+10]},
		{"payload length 0", build(4, "hold", id, 0, nil, sig)},
		{"payload length over MaxPayloadSize", build(4, "hold", id, MaxPayloadSize+1, make([]byte, MaxPayloadSize+1), sig)},
		{"payload shorter than its length", build(4, "hold", id, 9, []byte("p"), nil)},
		{"no signature", build(4, "hold", id, 1, []byte("p"), nil)},
		{"over MaxSignedSize", build(4, "hold", id, 1, []byte("p"), make([]byte, MaxSignedSize))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Verify(keys, "hold", tc.signed); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
	if _, _, err := Verify(keys, "Not A Kind", v2); !errors.Is(err, ErrBadKind) {
		t.Fatalf("bad kind argument: err = %v, want ErrBadKind", err)
	}
}

func TestNewKeySet(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(seed(1))
	signed := mustSign(t, priv, "hold", []byte("p"))
	if _, err := NewKeySet(); err == nil {
		t.Error("NewKeySet() with no key: want an error")
	}
	for _, tc := range []struct {
		name string
		pub  crypto.PublicKey
	}{
		{"a string", "not a key"},
		{"small-order ed25519 key (the identity)", ed25519.PublicKey(identityKey[:])},
		{"the key of a seed passed as a private key", ed25519.PrivateKey(seed(3)).Public()},
		{"ecdsa key with nil x and y", &ecdsa.PublicKey{Curve: elliptic.P256()}},
		{"ecdsa key with nil y", &ecdsa.PublicKey{Curve: elliptic.P384(), X: big.NewInt(1)}},
		{"ecdsa key with nil x", &ecdsa.PublicKey{Curve: elliptic.P256(), Y: big.NewInt(1)}},
	} {
		if _, err := NewKeySet(priv.Public(), tc.pub); !errors.Is(err, ErrUnsupportedKey) {
			t.Errorf("NewKeySet with %s: err = %v, want ErrUnsupportedKey", tc.name, err)
		}
	}
	twice := mustKeySet(t, priv.Public(), priv.Public())
	if n := len(twice.keys); n != 1 {
		t.Errorf("the same key twice: %d entries, want 1", n)
	}
	if _, _, err := Verify(twice, "hold", signed); err != nil {
		t.Errorf("the same key twice: %v", err)
	}
	if _, _, err := Verify(KeySet{}, "hold", signed); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("zero KeySet: err = %v, want ErrUnknownKey", err)
	}
}

// identityKey is the Ed25519 encoding of the identity point (x 0, y 1).
var identityKey = [ed25519.PublicKeySize]byte{1}

// fieldP is p = 2^255 - 19, the Ed25519 field prime.
var fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// leKey is the Ed25519 public key encoding of y (little-endian, below
// 2^255) with the given sign bit.
func leKey(y *big.Int, sign bool) ed25519.PublicKey {
	k := make(ed25519.PublicKey, ed25519.PublicKeySize)
	y.FillBytes(k)
	slices.Reverse(k)
	if sign {
		k[31] |= 0x80
	}
	return k
}

func fromLE(b [ed25519.PublicKeySize]byte) *big.Int {
	be := bytes.Clone(b[:])
	slices.Reverse(be)
	return new(big.Int).SetBytes(be)
}

// forges reports whether Go's ed25519.Verify, for some message among 256,
// accepts the signature R = identity, S = 0 under pub, with no private
// key. That happens only when 8·pub is the identity: a small-order key.
func forges(pub ed25519.PublicKey) bool {
	sig := make([]byte, ed25519.SignatureSize)
	sig[0] = 1
	for i := range 256 {
		if ed25519.Verify(pub, fmt.Appendf(nil, "message %d", i), sig) {
			return true
		}
	}
	return false
}

// TestEd25519WeakKeysAreRefused: every small-order Ed25519 key, in every
// encoding, and every non-canonical one is refused by NewKeySet, KeyID and
// Sign. forges shows, with Go's own ed25519.Verify, that each small-order
// key would let anyone sign; so each row of ed25519SmallOrder is a real
// threat, and the eight points they name are all there are.
func TestEd25519WeakKeysAreRefused(t *testing.T) {
	if new(big.Int).Add(fromLE(ed25519SmallOrder[3]), fromLE(ed25519SmallOrder[4])).Cmp(fieldP) != 0 {
		t.Fatal("the two order-8 rows are not y and p-y")
	}

	var weak []ed25519.PublicKey
	for _, y := range ed25519SmallOrder {
		for _, sign := range []bool{false, true} {
			k := ed25519.PublicKey(bytes.Clone(y[:]))
			if sign {
				k[31] |= 0x80
			}
			weak = append(weak, k)
		}
	}
	// p and p+1 encode 0 and 1 again, non-canonically.
	for i := range int64(2) {
		for _, sign := range []bool{false, true} {
			weak = append(weak, leKey(new(big.Int).Add(fieldP, big.NewInt(i)), sign))
		}
	}
	if len(weak) != 14 {
		t.Fatalf("%d small-order encodings, want 14 (libsodium's 7 rows, both signs)", len(weak))
	}
	for _, pub := range weak {
		t.Run("small order "+hex.EncodeToString(pub), func(t *testing.T) {
			if !forges(pub) {
				t.Fatal("ed25519.Verify took no forged signature: not a small-order key")
			}
			refusedEverywhere(t, pub)
		})
	}

	// Every other y >= p, either sign, is a second encoding of a point.
	for i := int64(2); new(big.Int).Add(fieldP, big.NewInt(i)).BitLen() <= 255; i++ {
		for _, sign := range []bool{false, true} {
			pub := leKey(new(big.Int).Add(fieldP, big.NewInt(i)), sign)
			t.Run("non-canonical "+hex.EncodeToString(pub), func(t *testing.T) { refusedEverywhere(t, pub) })
		}
	}

	// The largest canonical y that is not small order passes these checks.
	if _, err := KeyID(leKey(new(big.Int).Sub(fieldP, big.NewInt(2)), false)); err != nil {
		t.Fatalf("y = p-2: %v", err)
	}
}

func refusedEverywhere(t *testing.T, pub ed25519.PublicKey) {
	t.Helper()
	if _, err := NewKeySet(pub); !errors.Is(err, ErrUnsupportedKey) {
		t.Errorf("NewKeySet: err = %v, want ErrUnsupportedKey", err)
	}
	if _, err := KeyID(pub); !errors.Is(err, ErrUnsupportedKey) {
		t.Errorf("KeyID: err = %v, want ErrUnsupportedKey", err)
	}
	if _, err := Sign(fakeSigner{pub: pub, sig: make([]byte, ed25519.SignatureSize)}, "hold", []byte("p")); !errors.Is(err, ErrUnsupportedKey) {
		t.Errorf("Sign: err = %v, want ErrUnsupportedKey", err)
	}
}

// TestKeySetCopiesKeys: a caller that reuses a key's memory after
// NewKeySet cannot change what the set checks. If the set kept the
// caller's key, a message signed by whatever key now sits in that memory,
// naming the trusted key's id, would pass as signed by the trusted key.
func TestKeySetCopiesKeys(t *testing.T) {
	t.Run("ed25519 buffer reused", func(t *testing.T) {
		trusted := ed25519.NewKeyFromSeed(seed(1))
		attacker := ed25519.NewKeyFromSeed(seed(7))
		buf := bytes.Clone(trusted.Public().(ed25519.PublicKey))
		keys := mustKeySet(t, ed25519.PublicKey(buf))
		copy(buf, attacker.Public().(ed25519.PublicKey))

		msg := message("key-set-entry", mustRawID(t, trusted.Public()), []byte("attacker payload"))
		if _, _, err := Verify(keys, "key-set-entry", append(msg, ed25519.Sign(attacker, msg)...)); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("attacker's message: err = %v, want ErrBadSignature", err)
		}
		if _, _, err := Verify(keys, "key-set-entry", mustSign(t, trusted, "key-set-entry", []byte("p"))); err != nil {
			t.Fatalf("trusted key's message: %v", err)
		}
	})
	t.Run("ecdsa point changed", func(t *testing.T) {
		trusted := newECDSA(t, elliptic.P256())
		attacker := newECDSA(t, elliptic.P256())
		// A caller's own copy of the trusted key, changed in place after.
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(trusted.X), Y: new(big.Int).Set(trusted.Y)}
		keys := mustKeySet(t, pub)
		pub.X.Set(attacker.X)
		pub.Y.Set(attacker.Y)

		msg := message("key-set-entry", mustRawID(t, trusted.Public()), []byte("attacker payload"))
		sum := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, attacker, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Verify(keys, "key-set-entry", append(msg, sig...)); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("attacker's message: err = %v, want ErrBadSignature", err)
		}
		if _, _, err := Verify(keys, "key-set-entry", mustSign(t, trusted, "key-set-entry", []byte("p"))); err != nil {
			t.Fatalf("trusted key's message: %v", err)
		}
	})
}

// TestSignaturesAreStandard: a signature made outside this package with
// the algorithm "Keys" names verifies, and Sign's signature verifies
// outside it. So each key type's hash is pinned, not only the same at both
// ends (a P-384 key that hashed with SHA-256 on both sides would pass
// every other test).
func TestSignaturesAreStandard(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		sum   func([]byte) []byte
	}{
		{elliptic.P256(), func(m []byte) []byte { s := sha256.Sum256(m); return s[:] }},
		{elliptic.P384(), func(m []byte) []byte { s := sha512.Sum384(m); return s[:] }},
	} {
		t.Run(tc.curve.Params().Name, func(t *testing.T) {
			priv := newECDSA(t, tc.curve)
			msg := message("hold", mustRawID(t, priv.Public()), []byte("p"))
			sig, err := ecdsa.SignASN1(rand.Reader, priv, tc.sum(msg))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := Verify(mustKeySet(t, priv.Public()), "hold", append(msg, sig...)); err != nil {
				t.Errorf("signature made outside refused: %v", err)
			}
			signed := mustSign(t, priv, "hold", []byte("p"))
			if !ecdsa.VerifyASN1(&priv.PublicKey, tc.sum(signed[:len(msg)]), signed[len(msg):]) {
				t.Error("Sign's signature does not verify outside this package")
			}
		})
	}
	ed := ed25519.NewKeyFromSeed(seed(1))
	msg := message("hold", mustRawID(t, ed.Public()), []byte("p"))
	signed := mustSign(t, ed, "hold", []byte("p"))
	if !ed25519.Verify(ed.Public().(ed25519.PublicKey), signed[:len(msg)], signed[len(msg):]) {
		t.Error("Ed25519: Sign's signature does not verify outside this package")
	}
}

// TestKeyID: the id is the SHA-256 of the key's PKIX DER, so anyone with
// the public key can work it out without this package.
func TestKeyID(t *testing.T) {
	for _, s := range testSigners(t) {
		der, err := x509.MarshalPKIXPublicKey(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		if got, want := mustKeyID(t, s.Public()), hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: KeyID = %s, want %s", s.name, got, want)
		}
	}
	if _, err := KeyID(&rsa.PublicKey{N: big.NewInt(3233), E: 17}); !errors.Is(err, ErrUnsupportedKey) {
		t.Errorf("KeyID(rsa): err = %v, want ErrUnsupportedKey", err)
	}
}

// TestLimits: the longest message fits one AWS KMS RAW call, and no
// accepted key makes a signed message longer than MaxSignedSize.
func TestLimits(t *testing.T) {
	if maxMessageSize > kmsRawLimit {
		t.Fatalf("longest message is %d bytes; AWS KMS RAW takes %d", maxMessageSize, kmsRawLimit)
	}
	// The longest P-384 DER signature: r and s both n-1, whose top bit is
	// set, so each takes a leading zero byte.
	n1 := new(big.Int).Sub(elliptic.P384().Params().N, big.NewInt(1))
	der, err := asn1.Marshal(struct{ R, S *big.Int }{n1, n1})
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != maxSignatureSize {
		t.Fatalf("longest P-384 signature is %d bytes, maxSignatureSize is %d", len(der), maxSignatureSize)
	}

	longest := contractKinds[2]
	payload := bytes.Repeat([]byte{'x'}, MaxPayloadSize)
	for _, s := range testSigners(t) {
		signed := mustSign(t, s, longest, payload)
		if len(signed) > MaxSignedSize {
			t.Errorf("%s: %d bytes, over MaxSignedSize %d", s.name, len(signed), MaxSignedSize)
		}
		if _, _, err := Verify(mustKeySet(t, s.Public()), longest, signed); err != nil {
			t.Errorf("%s: largest message refused: %v", s.name, err)
		}
	}
}

// TestNoSharedBytes: Sign keeps no hold on the payload, and Verify's
// payload is its own copy.
func TestNoSharedBytes(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(seed(1))
	keys := mustKeySet(t, priv.Public())
	payload := []byte("before")
	signed := mustSign(t, priv, "hold", payload)
	copy(payload, "AFTER!")
	got, _, err := Verify(keys, "hold", signed)
	if err != nil || string(got) != "before" {
		t.Fatalf("Verify = %q, %v; want \"before\"", got, err)
	}
	clear(signed)
	if string(got) != "before" {
		t.Fatalf("payload changed with the signed bytes: %q", got)
	}
}

// TestFormatIsStable pins the v1 bytes. Ed25519 signatures are
// deterministic, so a fixed seed gives fixed output. If this fails, the
// format changed: a new format needs a new Version, never new bytes under
// the old one.
func TestFormatIsStable(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(seed(1))
	signed := mustSign(t, priv, "golden", []byte("hello"))
	const want = "" +
		"6165726f6c766d2d7369676e65642f763100" + // "aerolvm-signed/v1\x00"
		"06" + "676f6c64656e" + // kind: 6 bytes, "golden"
		"fd110d301d2f077de1414b8f99f441b1403fab207b2052fbd2c065e4ee8e7dc2" + // key id: SHA-256 of the PKIX DER
		"0005" + "68656c6c6f" + // payload: 5 bytes, "hello"
		"e49af0cf444bdeb9a00b6d7809d0a491f0fe2a5eadf7c9b9178f1ebd1cc9e31b" + // Ed25519 signature,
		"8ce28ab1003623ba5cedf733e9004e2643d876b2b4345732b45b283516582f05" // 64 bytes
	if got := hex.EncodeToString(signed); got != want {
		t.Fatalf("v1 bytes changed:\n got %s\nwant %s", got, want)
	}
}

// TestKeySetIsSafeToShare: many goroutines verify against one KeySet (run
// with -race).
func TestKeySetIsSafeToShare(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(seed(1))
	keys := mustKeySet(t, priv.Public())
	signed := mustSign(t, priv, "hold", []byte("p"))
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, _, err := Verify(keys, "hold", signed)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

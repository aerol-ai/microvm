// Package envbox seals a confidential sandbox's env so that only the
// measured guest it is for opens it (M3, option A in its ECDH form;
// plans/security-gaps-m1-m4.md §5.2 point 4).
//
// The customer keeps a second KMS key, the env key: ECC_NIST_P256 with key
// usage KEY_AGREEMENT. Servers publish its public key (GET
// /v1/confidential). The SDK seals with that public key and needs no AWS
// credentials: it makes a one-time P-256 key pair, runs ECDH with the env
// key's public key, which gives the shared secret Z, derives an AES-256
// key from Z and the box's header, and seals the env with AES-256-GCM.
// The guest gets the same Z from KMS (DeriveSharedSecret with the SDK's
// one-time public key and its attestation document as the Recipient), so
// only a guest the key's policy names can open the box. No AerolVM server
// or worker holds a key that opens it.
//
// A box is:
//
//	header | 12-byte nonce | AES-256-GCM(env)
//	header = "aerolvm-envbox/1" | field(key ARN) | field(one-time key) |
//	         field(image) | field(profile) | field(owner) | field(command)
//	field(x) = 4-byte big-endian length of x | x
//
// The one-time key is the SDK's public key as a P-256 SubjectPublicKeyInfo
// in DER, the form KMS takes. The AES key is HKDF-SHA256 with Z as the
// secret, no salt, and "aerolvm-envbox/1" | header as the info. The GCM's
// additional data is the header. The env is a JSON object of names to
// string values; EncodeEnv writes it with sorted names and no spaces.
//
// The header binds the box to what runs: the image's digest, the profile,
// the owner and the command (pkg/confidential CommandText). The guest
// checks each against what it measured before it asks KMS, and the server
// records the box's digest (Digest), which the guest measures into PCR16
// env=. So a box sealed for another owner, image or command opens nowhere
// else, and a box swapped or dropped on the way gets the guest no token.
//
// Opening is strict: one header form, bounded sizes, a whole and valid
// env or nothing. The guest's init opens boxes with the standard library
// only and keeps its own copy of this format (cmd/aerolvm-guest-init
// envbox.go); testdata/vectors.json holds the boxes every copy, the five
// SDKs' included, must make and open byte for byte. The SDKs seal with
// their own code: testdata/go_vectors.json is this package's output for
// the cases a second copy gets wrong first, and testdata/sdk/ holds what
// each SDK's create sent, which this package and the init open.
package envbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// Version starts every header, and the HKDF info.
	Version = "aerolvm-envbox/1"
	// MaxBox bounds a whole box: env is names and short secrets, and the
	// box rides the create's body, the replicated spec and BOOT.
	MaxBox = 64 << 10
	// MaxVars bounds the names in one env.
	MaxVars = 1024
	// NonceSize is the GCM nonce's size; the nonce follows the header.
	NonceSize = 12
	// SecretSize is Z's size for P-256: what KMS DeriveSharedSecret
	// returns and what HKDF takes.
	SecretSize = 32
	// CommandImage is the header's command for a create with no
	// container_command (pkg/confidential CommandImage).
	CommandImage = "image"

	keySize      = 32
	tagSize      = 16
	maxKeyARN    = 2048
	maxProfile   = 32
	maxOwner     = 256
	headerFields = 6
)

// ErrBox is a box this package does not make or open, or an env it does
// not take. Its texts never quote a name or a value of the env.
var ErrBox = errors.New("sealed env")

var (
	digestRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	profileRE = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// Header is what a box is for: the env key it is sealed to, the SDK's
// one-time public key, and the sandbox it may open in.
type Header struct {
	// KeyARN is the env key's ARN: the guest asks this key for Z.
	KeyARN string
	// EphemeralKey is the SDK's one-time P-256 public key
	// (SubjectPublicKeyInfo, DER). Seal makes it.
	EphemeralKey []byte
	// Image is the digest the create names, "sha256:<hex>".
	Image string
	// Profile is the confidential profile ("sealed").
	Profile string
	// Owner is the sandbox's owner as GET /v1/confidential names it; ""
	// for an operator's sandbox. At most 256 printable ASCII characters,
	// no space, as the guest's PCR18 takes it.
	Owner string
	// Command is PCR16's cmd=: CommandImage, or the "sha256:<hex>" of the
	// create's container_command (pkg/confidential CommandText).
	Command string
}

// check reports a header this package does not seal or open. withKey
// is false for a header Seal has not given its one-time key yet.
func (h Header) check(withKey bool) error {
	switch {
	case h.KeyARN == "" || len(h.KeyARN) > maxKeyARN || !word(h.KeyARN):
		return fmt.Errorf("%w: the env key's ARN is empty, too long or not plain text", ErrBox)
	case !digestRE.MatchString(h.Image):
		return fmt.Errorf("%w: the image is not named by its digest (sha256:<64 hex>)", ErrBox)
	case len(h.Profile) > maxProfile || !profileRE.MatchString(h.Profile):
		return fmt.Errorf("%w: the profile is not a profile name", ErrBox)
	case len(h.Owner) > maxOwner || !word(h.Owner):
		return fmt.Errorf("%w: the owner is longer than %d characters, or not printable ASCII without spaces", ErrBox, maxOwner)
	case h.Command != CommandImage && !digestRE.MatchString(h.Command):
		return fmt.Errorf("%w: the command is neither %q nor a sha256 digest", ErrBox, CommandImage)
	}
	if withKey {
		if _, err := ParsePublicKey(h.EphemeralKey); err != nil {
			return fmt.Errorf("%w: the one-time key: %s", ErrBox, reason(err))
		}
	}
	return nil
}

// reason is an ErrBox error's text after "sealed env: ".
func reason(err error) string {
	return strings.TrimPrefix(err.Error(), ErrBox.Error()+": ")
}

// word reports printable ASCII with no space: what PCR16-18's texts and
// the guest's BOOT take for an owner, and what a KMS key ARN holds.
func word(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Encode is the header's bytes.
func (h Header) Encode() []byte {
	out := []byte(Version)
	for _, f := range [headerFields][]byte{[]byte(h.KeyARN), h.EphemeralKey, []byte(h.Image), []byte(h.Profile), []byte(h.Owner), []byte(h.Command)} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// parseHeader reads the header at the start of box and returns it and its
// length. Every field must be in bounds and well formed.
func parseHeader(box []byte) (Header, int, error) {
	if len(box) > MaxBox {
		return Header{}, 0, fmt.Errorf("%w: a box of %d bytes, more than %d", ErrBox, len(box), MaxBox)
	}
	if !bytes.HasPrefix(box, []byte(Version)) {
		return Header{}, 0, fmt.Errorf("%w: not a %s box", ErrBox, Version)
	}
	at := len(Version)
	var f [headerFields][]byte
	for i := range f {
		if len(box)-at < 4 {
			return Header{}, 0, fmt.Errorf("%w: the header is cut short", ErrBox)
		}
		n := binary.BigEndian.Uint32(box[at:])
		at += 4
		if uint64(n) > uint64(len(box)-at) {
			return Header{}, 0, fmt.Errorf("%w: the header is cut short", ErrBox)
		}
		f[i] = box[at : at+int(n)]
		at += int(n)
	}
	h := Header{KeyARN: string(f[0]), EphemeralKey: bytes.Clone(f[1]), Image: string(f[2]),
		Profile: string(f[3]), Owner: string(f[4]), Command: string(f[5])}
	if err := h.check(true); err != nil {
		return Header{}, 0, err
	}
	if len(box)-at < NonceSize+tagSize+len("{}") {
		return Header{}, 0, fmt.Errorf("%w: the box is cut short", ErrBox)
	}
	return h, at, nil
}

// ParseHeader reads box's header and checks the box's shape, without
// opening it: what a server checks against a create (the key it is
// sealed to, the image, the profile, the owner and the command).
func ParseHeader(box []byte) (Header, error) {
	h, _, err := parseHeader(box)
	return h, err
}

// ParsePublicKey reads a P-256 public key in the form KMS GetPublicKey
// returns and the header carries: a SubjectPublicKeyInfo in DER, with an
// uncompressed point, in its one canonical encoding.
func ParsePublicKey(spki []byte) (*ecdh.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, fmt.Errorf("%w: not a SubjectPublicKeyInfo", ErrBox)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: not a P-256 key (ECC_NIST_P256)", ErrBox)
	}
	key, err := ec.ECDH()
	if err != nil {
		return nil, fmt.Errorf("%w: not a P-256 key (ECC_NIST_P256)", ErrBox)
	}
	if der, err := x509.MarshalPKIXPublicKey(key); err != nil || !bytes.Equal(der, spki) {
		return nil, fmt.Errorf("%w: the key is not in its canonical encoding", ErrBox)
	}
	return key, nil
}

// Seal puts env in a box for h, sealed to envKey (the env key's public
// key, a P-256 SubjectPublicKeyInfo in DER). It makes the one-time key
// pair itself and sets h.EphemeralKey; rand gives the nonce
// (crypto/rand.Reader outside tests).
func Seal(rand io.Reader, envKey []byte, h Header, env map[string]string) ([]byte, error) {
	pub, err := ParsePublicKey(envKey)
	if err != nil {
		return nil, fmt.Errorf("%w: the env key: %s", ErrBox, reason(err))
	}
	if len(h.EphemeralKey) != 0 {
		return nil, fmt.Errorf("%w: Seal makes the one-time key; the header must not name one", ErrBox)
	}
	plain, err := EncodeEnv(env)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	eph, err := ecdh.P256().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand, nonce); err != nil {
		return nil, err
	}
	// The AES key encrypts this one box only, as in HPKE's single-shot
	// base mode (RFC 9180 §6.1) or age's X25519 stanza: eph is made just
	// above, on every call (a header that names a one-time key is refused),
	// the key is HKDF over ECDH(eph, envKey) with the header (eph's public
	// key in it) as info, and seal calls gcm.Seal once. A retried create
	// sends the same box; it does not seal again. The nonce is random too.
	// TestSealKeyIsNewEachTime checks it.
	return seal(eph, nonce, pub, h, plain) // #nosec G407 -- a random nonce, under a key made for this one box
}

// seal is Seal with the one-time key and the nonce given: the vectors'
// path, so every SDK can make the same bytes.
func seal(eph *ecdh.PrivateKey, nonce []byte, envKey *ecdh.PublicKey, h Header, plain []byte) ([]byte, error) {
	epk, err := x509.MarshalPKIXPublicKey(eph.PublicKey())
	if err != nil {
		return nil, err
	}
	h.EphemeralKey = epk
	if err := h.check(true); err != nil {
		return nil, err
	}
	z, err := eph.ECDH(envKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBox, err)
	}
	defer clear(z)
	header := h.Encode()
	gcm, err := newGCM(z, header)
	if err != nil {
		return nil, err
	}
	box := append(append(header, nonce...), gcm.Seal(nil, nonce, plain, header)...)
	if len(box) > MaxBox {
		return nil, fmt.Errorf("%w: the sealed env is %d bytes, more than %d", ErrBox, len(box), MaxBox)
	}
	return box, nil
}

// Key is the AES-256 key a box with header is sealed with, from Z.
func Key(z, header []byte) ([]byte, error) {
	if len(z) != SecretSize {
		return nil, fmt.Errorf("%w: a shared secret of %d bytes, not %d", ErrBox, len(z), SecretSize)
	}
	return hkdf.Key(sha256.New, z, nil, Version+string(header), keySize)
}

// newGCM is the AES-256-GCM a box with header is sealed with.
func newGCM(z, header []byte) (cipher.AEAD, error) {
	key, err := Key(z, header)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Open opens box with Z, the shared secret KMS DeriveSharedSecret gives
// for the header's key and one-time key, and returns the header and the
// env. It returns the whole env or an error, never part of one.
func Open(box, z []byte) (Header, map[string]string, error) {
	h, n, err := parseHeader(box)
	if err != nil {
		return Header{}, nil, err
	}
	gcm, err := newGCM(z, box[:n])
	if err != nil {
		return Header{}, nil, err
	}
	nonce, sealed := box[n:n+NonceSize], box[n+NonceSize:]
	plain, err := gcm.Open(nil, nonce, sealed, box[:n])
	if err != nil {
		return Header{}, nil, fmt.Errorf("%w: the box does not open with this key, or it was changed", ErrBox)
	}
	defer clear(plain)
	env, err := ParseEnv(plain)
	if err != nil {
		return Header{}, nil, err
	}
	return h, env, nil
}

// Digest is the box's digest, "sha256:<hex>": what the server records and
// the guest measures into PCR16 env=.
func Digest(box []byte) string {
	sum := sha256.Sum256(box)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkVar reports a name or value no process environment carries, or a
// name AerolVM keeps for itself: SB_ and AEROLVM_ names, in any case, are
// the agent's settings (cmd/aerolvm-guest-init reservedEnv).
func checkVar(name, value string) error {
	switch {
	case name == "" || strings.ContainsAny(name, "=\x00") || strings.IndexByte(value, 0) >= 0:
		return fmt.Errorf("%w: a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte", ErrBox)
	case reserved(name):
		return fmt.Errorf("%w: names that start with SB_ or AEROLVM_ are AerolVM's own", ErrBox)
	}
	return nil
}

func reserved(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasPrefix(u, "SB_") || strings.HasPrefix(u, "AEROLVM_")
}

// EncodeEnv is env's sealed form: a JSON object, names sorted, no spaces,
// with no HTML escaping. It takes 1 to MaxVars names that a process
// environment can carry.
func EncodeEnv(env map[string]string) ([]byte, error) {
	if len(env) == 0 || len(env) > MaxVars {
		return nil, fmt.Errorf("%w: an env of %d names, not 1 to %d", ErrBox, len(env), MaxVars)
	}
	for k, v := range env {
		if err := checkVar(k, v); err != nil {
			return nil, err
		}
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return nil, fmt.Errorf("%w: a name or a value is not valid UTF-8", ErrBox)
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBox, err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// ParseEnv reads an opened env: one JSON object of 1 to MaxVars names,
// each once, each with a string value, in valid UTF-8, and nothing after
// it.
func ParseEnv(plain []byte) (map[string]string, error) {
	bad := fmt.Errorf("%w: the env is not one JSON object of names to strings", ErrBox)
	if !utf8.Valid(plain) {
		return nil, fmt.Errorf("%w: the env is not valid UTF-8", ErrBox)
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, bad
	}
	env := map[string]string{}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return nil, bad
		}
		val, err := dec.Token()
		if err != nil {
			return nil, bad
		}
		k, _ := name.(string)
		v, ok := val.(string)
		if !ok {
			return nil, bad
		}
		if _, dup := env[k]; dup {
			return nil, fmt.Errorf("%w: the env names one name twice", ErrBox)
		}
		if err := checkVar(k, v); err != nil {
			return nil, err
		}
		if len(env) == MaxVars {
			return nil, fmt.Errorf("%w: an env of more than %d names", ErrBox, MaxVars)
		}
		env[k] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	if len(env) == 0 {
		return nil, fmt.Errorf("%w: an empty env", ErrBox)
	}
	return env, nil
}

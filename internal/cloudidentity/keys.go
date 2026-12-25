package cloudidentity

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	// Algorithm is the only signing algorithm (D1.2).
	Algorithm = "RS256"
	// KeyBits is the RSA modulus size of a generated key, and the floor a
	// parsed key must meet.
	KeyBits = 2048
	// RetiredKeyPublishedFor is how long a rotated-out key stays in the
	// JWKS: twice the token lifetime, so every token it signed expires
	// first, with an hour to spare for clouds that cache the JWKS.
	RetiredKeyPublishedFor = 2 * time.Hour
	// MaxKeys bounds the key set, active and next keys included. Each
	// rotation adds one key and the retired ones drop out after
	// RetiredKeyPublishedFor, so only a rotation loop reaches it; past it a
	// rotation is refused rather than growing the replicated state.
	MaxKeys = 8

	// DefaultNextKeyLead is how long the next key is in the JWKS before a
	// rotation may make it sign. A node re-reads the key set every 30 s
	// and the documents are served with max-age=300, so a cloud can hold a
	// JWKS that is about 330 s old. Fifteen minutes covers that with room
	// for clock skew between nodes, and for an operator who copies the JWKS
	// every five minutes to a host that caches it for five more.
	DefaultNextKeyLead = 15 * time.Minute
	// MinNextKeyLead is the shortest lead a node accepts: the 330 s above
	// plus half a minute of skew. Shorter brings back the gap the next key
	// closes.
	MinNextKeyLead = 6 * time.Minute
	// MaxNextKeyLead is the longest: past a day it reads as a typo (15h for
	// 15m), and every rotation that finds the next key too new waits it out.
	MaxNextKeyLead = 24 * time.Hour
)

var (
	// ErrKeySetInvalid is a key set that breaks an invariant: more than one
	// active key, a repeated key id, too many keys, or a public key that does
	// not match its id.
	ErrKeySetInvalid = errors.New("cloudidentity: invalid signing key set")
	// ErrTooManyKeys is a rotation that would hold more than MaxKeys keys.
	ErrTooManyKeys = fmt.Errorf("%w: too many keys; wait for rotated keys to expire (2 hours) before rotating again", ErrKeySetInvalid)
	// ErrWeakKey is a private key under KeyBits.
	ErrWeakKey = errors.New("cloudidentity: signing key is weaker than RSA-2048")
	// ErrNextKeyNotReady is a rotation that would make the next key sign
	// before it has been in the JWKS for the lead time. The active key did
	// not change. A rotation that found no next key it could use has written
	// one, and the error names that key's time. Rotate again then.
	ErrNextKeyNotReady = errors.New("cloudidentity: the next signing key has not been published long enough to sign")
)

// KeyRecord is one signing key at rest: the private half sealed by the
// caller (never in the clear here), the public half as a JWK, and its life.
// It is what the store and the Raft FSM hold.
type KeyRecord struct {
	ID              string          `json:"kid"`
	SealedPrivate   []byte          `json:"sealed_private"`
	PublicJWK       json.RawMessage `json:"public_jwk"`
	CreatedUnixNano int64           `json:"created_unix_nano"`
	// RetiredUnixNano is when a rotation replaced this key; 0 while it is
	// the active key or the next key.
	RetiredUnixNano int64 `json:"retired_unix_nano,omitempty"`
	// NotBeforeUnixNano marks the next key: in the JWKS from the write that
	// adds it, but it does not sign. It is the earliest time a rotation may
	// make it the active key: when it was added plus the lead time, so every
	// cache and copy of the JWKS holds it before any token names it. 0 on
	// every other key, and on old records, which were never the next key.
	// A rotation that makes it active sets it back to 0.
	NotBeforeUnixNano int64 `json:"not_before_unix_nano,omitempty"`
	// Seal names what sealed the private key: SealServer for the key only
	// servers hold (secrets.ServerSealer), empty for the server key ring
	// every node holds.
	Seal string `json:"seal,omitempty"`
}

// SealServer marks a key sealed with the servers' own key.
const SealServer = "server"

// Active reports whether r is the key that signs: not retired, and not the
// next key.
func (r KeyRecord) Active() bool { return r.RetiredUnixNano == 0 && r.NotBeforeUnixNano == 0 }

// Pending reports whether r is the next key: published, never signing.
func (r KeyRecord) Pending() bool { return r.RetiredUnixNano == 0 && r.NotBeforeUnixNano != 0 }

// PublishedAt reports whether r belongs in the JWKS at now: the active key,
// the next key, and a retired key inside its window.
func (r KeyRecord) PublishedAt(now time.Time) bool {
	return r.RetiredUnixNano == 0 || now.UnixNano() < r.RetiredUnixNano+int64(RetiredKeyPublishedFor)
}

// NotReady is a rotation's answer while r, the next key, may not sign yet:
// ErrNextKeyNotReady with the time to rotate again.
func (r KeyRecord) NotReady(now time.Time) error {
	from := time.Unix(0, r.NotBeforeUnixNano).UTC()
	return fmt.Errorf("%w: key %s is in the JWKS and may sign from %s (in %s); rotate again then",
		ErrNextKeyNotReady, r.ID, from.Format(time.RFC3339), from.Sub(now).Round(time.Second))
}

// PublicKey is r's public key, from its JWK.
func (r KeyRecord) PublicKey() (*rsa.PublicKey, error) {
	return parsePublicJWK(r.PublicJWK)
}

// Clone copies r's byte slices.
func (r KeyRecord) Clone() KeyRecord {
	r.SealedPrivate = append([]byte(nil), r.SealedPrivate...)
	r.PublicJWK = append(json.RawMessage(nil), r.PublicJWK...)
	return r
}

// KeySet is the deployment's signing keys. Generation counts writes: a
// writer names the generation it read and the write applies only if it is
// still current, so two nodes that both find no key, or both rotate, cannot
// both win.
type KeySet struct {
	Generation int64       `json:"generation"`
	Keys       []KeyRecord `json:"keys"`
}

// Clone copies s deeply.
func (s KeySet) Clone() KeySet {
	out := KeySet{Generation: s.Generation}
	if s.Keys != nil {
		out.Keys = make([]KeyRecord, len(s.Keys))
		for i, k := range s.Keys {
			out.Keys[i] = k.Clone()
		}
	}
	return out
}

// Active returns the key that signs.
func (s KeySet) Active() (KeyRecord, bool) {
	for _, k := range s.Keys {
		if k.Active() {
			return k, true
		}
	}
	return KeyRecord{}, false
}

// Pending returns the next key: published, not signing yet.
func (s KeySet) Pending() (KeyRecord, bool) {
	for _, k := range s.Keys {
		if k.Pending() {
			return k, true
		}
	}
	return KeyRecord{}, false
}

// Published returns the keys the JWKS lists at now: the active key, then
// the next key, then retired keys, newest first.
func (s KeySet) Published(now time.Time) []KeyRecord {
	var out []KeyRecord
	for _, k := range s.Keys {
		if k.PublishedAt(now) {
			out = append(out, k)
		}
	}
	rank := func(k KeyRecord) int {
		switch {
		case k.Active():
			return 0
		case k.Pending():
			return 1
		}
		return 2
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return out[i].RetiredUnixNano > out[j].RetiredUnixNano
	})
	return out
}

// Validate checks the invariants every writer and the FSM apply rely on:
// exactly one active key, at most one next key, listed after the active
// key, and a next key is never also retired (one that is not wanted is
// dropped: it never signed). An empty set is valid: it is the state before
// the first key. A set written before next keys existed has none, so it
// gets the same answer as it did; and no writer has ever put a next key
// before the active key, so refusing that order changes no old entry.
func (s KeySet) Validate() error {
	if len(s.Keys) > MaxKeys {
		return ErrTooManyKeys
	}
	seen := make(map[string]bool, len(s.Keys))
	active, pending := 0, 0
	for _, k := range s.Keys {
		if k.ID == "" || seen[k.ID] {
			return fmt.Errorf("%w: missing or repeated key id", ErrKeySetInvalid)
		}
		seen[k.ID] = true
		if len(k.SealedPrivate) == 0 {
			return fmt.Errorf("%w: key %s has no sealed private key", ErrKeySetInvalid, k.ID)
		}
		pub, err := parsePublicJWK(k.PublicJWK)
		if err != nil {
			return fmt.Errorf("%w: key %s: %v", ErrKeySetInvalid, k.ID, err)
		}
		if id, err := KeyID(pub); err != nil || id != k.ID {
			return fmt.Errorf("%w: key %s: public key does not match its id", ErrKeySetInvalid, k.ID)
		}
		switch {
		case k.NotBeforeUnixNano < 0:
			return fmt.Errorf("%w: key %s has a negative not-before time", ErrKeySetInvalid, k.ID)
		case k.NotBeforeUnixNano != 0 && k.RetiredUnixNano != 0:
			return fmt.Errorf("%w: key %s is both the next key and retired", ErrKeySetInvalid, k.ID)
		case k.Active():
			active++
		case k.Pending():
			// A build from before next keys signs with the first key not
			// retired, so the next key must come after the active key.
			if active == 0 {
				return fmt.Errorf("%w: next key %s is listed before the active key", ErrKeySetInvalid, k.ID)
			}
			pending++
		}
	}
	if len(s.Keys) > 0 && active != 1 {
		return fmt.Errorf("%w: %d active keys, want exactly 1", ErrKeySetInvalid, active)
	}
	if pending > 1 {
		return fmt.Errorf("%w: %d next keys, want at most 1", ErrKeySetInvalid, pending)
	}
	return nil
}

// HasPending reports whether s holds a next key.
func (s KeySet) HasPending() bool {
	_, ok := s.Pending()
	return ok
}

// Rotate returns s with next as the active key at once: the current active
// key is retired at now, and retired keys whose JWKS window has passed are
// dropped. A next key s holds is kept, and stays last, after next, so even a
// reader that predates next keys and takes the first unretired key takes
// next. Generation is left to the writer. next must be active.
//
// Rotate is for when nothing else can sign (the first key, a key no server
// can open) and for a cluster whose members do not all know next keys yet;
// otherwise a rotation is Promote.
func (s KeySet) Rotate(next KeyRecord, now time.Time) (KeySet, error) {
	if !next.Active() {
		return KeySet{}, fmt.Errorf("%w: the new key must be active", ErrKeySetInvalid)
	}
	out := KeySet{Generation: s.Generation}
	var pending []KeyRecord
	for _, k := range s.Keys {
		k = k.Clone()
		switch {
		case k.Pending():
			pending = append(pending, k)
			continue
		case k.Active():
			k.RetiredUnixNano = now.UnixNano()
		}
		if k.PublishedAt(now) {
			out.Keys = append(out.Keys, k)
		}
	}
	out.Keys = append(append(out.Keys, next.Clone()), pending...)
	if err := out.Validate(); err != nil {
		return KeySet{}, err
	}
	return out, nil
}

// WithPending returns s with next as the next key, in place of any next key
// s holds: that one never signed, so it simply leaves the JWKS. Retired
// keys whose window has passed are dropped. The active key does not change.
func (s KeySet) WithPending(next KeyRecord, now time.Time) (KeySet, error) {
	if !next.Pending() {
		return KeySet{}, fmt.Errorf("%w: the next key must be marked with the time it may sign from", ErrKeySetInvalid)
	}
	out := KeySet{Generation: s.Generation}
	for _, k := range s.Keys {
		if k.Pending() || !k.PublishedAt(now) {
			continue
		}
		out.Keys = append(out.Keys, k.Clone())
	}
	out.Keys = append(out.Keys, next.Clone())
	if err := out.Validate(); err != nil {
		return KeySet{}, err
	}
	return out, nil
}

// Promote is a rotation: the next key becomes the active key, the active
// key is retired at now, and after becomes the next key. It refuses
// (ErrNextKeyNotReady, s unchanged) while now is before the next key's
// NotBeforeUnixNano, so no token names a key before it has been in the
// JWKS for the lead time. Retired keys whose window has passed are dropped.
// Generation is left to the writer.
func (s KeySet) Promote(after KeyRecord, now time.Time) (KeySet, error) {
	pending, ok := s.Pending()
	if !ok {
		return KeySet{}, fmt.Errorf("%w: there is no next key to make active", ErrKeySetInvalid)
	}
	if from := time.Unix(0, pending.NotBeforeUnixNano); now.Before(from) {
		return KeySet{}, fmt.Errorf("%w: key %s may sign from %s", ErrNextKeyNotReady, pending.ID, from.UTC().Format(time.RFC3339))
	}
	if !after.Pending() || after.ID == pending.ID {
		return KeySet{}, fmt.Errorf("%w: the key after the next one must be a new next key", ErrKeySetInvalid)
	}
	out := KeySet{Generation: s.Generation}
	for _, k := range s.Keys {
		k = k.Clone()
		switch {
		case k.Pending():
			k.NotBeforeUnixNano = 0
		case k.Active():
			k.RetiredUnixNano = now.UnixNano()
		}
		if k.PublishedAt(now) {
			out.Keys = append(out.Keys, k)
		}
	}
	out.Keys = append(out.Keys, after.Clone())
	if err := out.Validate(); err != nil {
		return KeySet{}, err
	}
	return out, nil
}

// GenerateKey makes a new RSA-2048 signing key.
func GenerateKey(rand io.Reader) (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand, KeyBits)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: generate signing key: %w", err)
	}
	return key, nil
}

// KeyID is the key's RFC 7638 thumbprint, base64url: stable for a key, so
// every node derives the same id, and the JWKS never names one key twice.
func KeyID(pub *rsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("cloudidentity: no public key")
	}
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("cloudidentity: key thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// PublicJWK is the JWKS entry of pub under kid.
func PublicJWK(pub *rsa.PublicKey, kid string) (json.RawMessage, error) {
	if pub == nil || pub.N.BitLen() < KeyBits {
		return nil, ErrWeakKey
	}
	raw, err := (&jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: Algorithm, Use: "sig"}).MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: encode public key: %w", err)
	}
	return raw, nil
}

func parsePublicJWK(raw json.RawMessage) (*rsa.PublicKey, error) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(raw); err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	if !jwk.IsPublic() {
		// The JWKS is served unauthenticated (D1.1): a record whose public
		// half carries private material must never be published.
		return nil, errors.New("public key record holds private material")
	}
	pub, ok := jwk.Key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA")
	}
	if pub.N.BitLen() < KeyBits {
		return nil, ErrWeakKey
	}
	return pub, nil
}

// ErrKeyMismatch is a key record whose private key is not the one its id
// and public key name.
var ErrKeyMismatch = errors.New("cloudidentity: the private key does not match the record's id and public key")

// CheckPrivate reports whether key is the private half of r: its public key
// is r's public JWK and its thumbprint is r's id. A record whose sealed key
// is another key would sign with a key the JWKS does not publish, or
// publish one nobody signs with.
func (r KeyRecord) CheckPrivate(key *rsa.PrivateKey) error {
	if key == nil {
		return ErrKeyMismatch
	}
	pub, err := parsePublicJWK(r.PublicJWK)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKeyMismatch, err)
	}
	if !pub.Equal(&key.PublicKey) {
		return ErrKeyMismatch
	}
	kid, err := KeyID(&key.PublicKey)
	if err != nil || kid != r.ID {
		return ErrKeyMismatch
	}
	return nil
}

// MarshalPrivateKey is the private key as PKCS#8 DER, for the caller to seal
// at once. It is the only place the private key leaves memory.
func MarshalPrivateKey(key *rsa.PrivateKey) ([]byte, error) {
	if key == nil || key.N.BitLen() < KeyBits {
		return nil, ErrWeakKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: encode signing key: %w", err)
	}
	return der, nil
}

// ParsePrivateKey reads what MarshalPrivateKey wrote, after the caller
// opened the seal.
func ParsePrivateKey(der []byte) (*rsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: decode signing key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("cloudidentity: signing key is not RSA")
	}
	if key.N.BitLen() < KeyBits {
		return nil, ErrWeakKey
	}
	return key, nil
}

// SealAAD binds a sealed private key to its key id, so one key's sealed
// bytes cannot be swapped in under another key's id.
func SealAAD(kid string) []byte {
	aad, _ := json.Marshal([2]string{"identity-signing-key/v1", kid})
	return aad
}

// NewKeyRecord builds the record of a freshly generated key: its id, its
// public JWK and the private key sealed by seal (which is given the AAD to
// bind). The plaintext DER is wiped once sealed.
func NewKeyRecord(key *rsa.PrivateKey, now time.Time, seal func(plain, aad []byte) ([]byte, error)) (KeyRecord, error) {
	kid, err := KeyID(&key.PublicKey)
	if err != nil {
		return KeyRecord{}, err
	}
	jwk, err := PublicJWK(&key.PublicKey, kid)
	if err != nil {
		return KeyRecord{}, err
	}
	der, err := MarshalPrivateKey(key)
	if err != nil {
		return KeyRecord{}, err
	}
	sealed, err := seal(der, SealAAD(kid))
	clear(der)
	if err != nil {
		return KeyRecord{}, fmt.Errorf("cloudidentity: seal signing key: %w", err)
	}
	return KeyRecord{ID: kid, SealedPrivate: sealed, PublicJWK: jwk, CreatedUnixNano: now.UnixNano()}, nil
}

// JWKS is the public key set document of keys.
func JWKS(keys []KeyRecord) ([]byte, error) {
	doc := struct {
		Keys []json.RawMessage `json:"keys"`
	}{Keys: make([]json.RawMessage, 0, len(keys))}
	for _, k := range keys {
		if _, err := parsePublicJWK(k.PublicJWK); err != nil {
			return nil, fmt.Errorf("cloudidentity: key %s: %w", k.ID, err)
		}
		doc.Keys = append(doc.Keys, k.PublicJWK)
	}
	return json.Marshal(doc)
}

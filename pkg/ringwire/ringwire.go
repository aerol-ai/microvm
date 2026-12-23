// Package ringwire reads what a server-key ring says about itself without a
// key store: which ring it is, and what a wrapped one is wrapped under.
//
// The operator records both for a remote cell's data ring (Phase 4a), and
// refuses a Secret that later holds another ring. The ring's name has to
// stay the same through a rewrap (new wrapped bytes, same keys) and a key
// rotation (a new key added), and change for a ring made again, so it is
// not a hash of the file: it is the check value of the ring's first key.
// A retired key keeps its check (secrets.RetireRingKey), so the first key
// names the ring for as long as the ring exists. The check is
// HMAC-SHA256(key, CheckLabel)[:16], already stored next to the wrapped
// bytes, and says nothing about the key.
//
// No dependencies beyond the standard library: the operator is its own Go
// module and does not take pkg/secrets' key-store clients.
package ringwire

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// CheckLabel keys a ring key's check value (pkg/secrets serverKeyCheck).
const CheckLabel = "aerolvm-server-key-check/v1"

// fingerprintLabel keeps a fingerprint from being the check value itself,
// so the two are never confused in a status or a log line.
const fingerprintLabel = "aerolvm-ring-fingerprint/v1\x00"

// wrappingLabel starts Identity.Wrapping's digest.
const wrappingLabel = "aerolvm-ring-wrapping/v1\x00"

// shapeLabel starts Identity.Shape's digest.
const shapeLabel = "aerolvm-ring-shape/v1\x00"

// Wrapped-key tags the key stores put in front of what they wrap
// (pkg/secrets route.go): Vault Transit's "vault:v3:..." and PKCS#11's
// "p11:" with a length-prefixed key label.
const (
	TagVault  = "vault:"
	TagPKCS11 = "p11:"
)

// Formats of the wrapped server-key file (pkg/secrets WrappedKeyFormat and
// WrappedKeyRingFormat).
const (
	formatKey  = 1
	formatRing = 2
)

// retired is a ring key whose bytes are gone (pkg/secrets RingStateRetired).
const retired = "retired"

// KeyCheck is a 32-byte key's check value, as a ring stores it.
func KeyCheck(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(CheckLabel))
	return m.Sum(nil)[:16]
}

// Fingerprint names the ring whose first key has this check value.
func Fingerprint(check []byte) string {
	h := sha256.New()
	h.Write([]byte(fingerprintLabel))
	h.Write(check)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// PlainFingerprint names a ring of one plain key: the lab's data ring.
func PlainFingerprint(key []byte) string { return Fingerprint(KeyCheck(key)) }

// KeyVersion names the key a wrapped key is under: "vault:v3" for Vault
// Transit, "p11:<label>" for PKCS#11, "" for an untagged key (local or AWS
// KMS, which rotates in place and has no version to retire).
func KeyVersion(w []byte) string {
	s := string(w)
	switch {
	case strings.HasPrefix(s, TagVault):
		if i := strings.Index(s[len(TagVault):], ":"); i > 0 {
			return s[:len(TagVault)+i]
		}
	case strings.HasPrefix(s, TagPKCS11+"1:") && len(s) > len(TagPKCS11)+3:
		n := int(s[len(TagPKCS11)+2])
		if start := len(TagPKCS11) + 3; n > 0 && len(s) >= start+n {
			return TagPKCS11 + s[start:start+n]
		}
	}
	return ""
}

// Identity is what a wrapped ring file says about itself.
type Identity struct {
	// Fingerprint names the ring (see the package comment).
	Fingerprint string
	// Provider and KeyRef are the key store and key the file was wrapped
	// with (SB_SECRET_PROVIDER and its key id).
	Provider string
	KeyRef   string
	// Versions are the key-store versions the live keys are wrapped
	// under, sorted, each once; empty for AWS KMS.
	Versions []string
	// Wrapping is a short digest of the live keys' wrapped bytes: the same
	// for two copies of one wrapping, different after any rewrap, even one
	// under the same AWS KMS key, whose name does not change. It names no
	// key. A node shows it on GET /health, so the operator can count the
	// nodes on a rewrap's new wrapping (Phase 4a.1).
	Wrapping string
	// Shape is a short digest of every key's id, state and check, retired
	// ones too: a rewrap keeps it, and a rotation step changes it. The
	// operator refuses a rewrap whose file has another shape.
	Shape string
}

// WrappingKey is Provider, KeyRef and Versions as one string, for a status
// field: "vault transit-key [vault:v3]".
func (i Identity) WrappingKey() string {
	s := i.Provider + " " + i.KeyRef
	if len(i.Versions) > 0 {
		s += " [" + strings.Join(i.Versions, " ") + "]"
	}
	return strings.TrimSpace(s)
}

type entry struct {
	ID      uint32 `json:"id"`
	State   string `json:"state"`
	Wrapped []byte `json:"wrapped,omitempty"`
	Check   []byte `json:"check"`
}

type file struct {
	Format   int     `json:"format"`
	Provider string  `json:"provider"`
	KeyRef   string  `json:"key_ref,omitempty"`
	Wrapped  []byte  `json:"wrapped"`
	Check    []byte  `json:"check"`
	Ring     []entry `json:"ring,omitempty"`
}

// ErrNotARing is a file that is not a wrapped server-key ring.
var ErrNotARing = errors.New("not a wrapped server-key ring")

// Parse reads a wrapped server-key file (`sandboxd key wrap`). It checks
// the shape only; sandboxd checks the rest when it unwraps.
func Parse(raw []byte) (Identity, error) {
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrNotARing, err)
	}
	entries := []entry{{ID: 0, Wrapped: f.Wrapped, Check: f.Check}}
	switch f.Format {
	case formatKey:
		if len(f.Ring) != 0 {
			return Identity{}, fmt.Errorf("%w: format %d has no ring", ErrNotARing, formatKey)
		}
	case formatRing:
		if len(f.Ring) == 0 {
			return Identity{}, fmt.Errorf("%w: format %d with an empty ring", ErrNotARing, formatRing)
		}
		entries = append([]entry(nil), f.Ring...)
	default:
		return Identity{}, fmt.Errorf("%w: format %d (this build reads %d and %d)", ErrNotARing, f.Format, formatKey, formatRing)
	}
	if len(f.Wrapped) == 0 || len(f.Check) != 16 {
		return Identity{}, fmt.Errorf("%w: no wrapped key or check", ErrNotARing)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	seen := map[string]bool{}
	var versions []string
	wrapping, shape := sha256.New(), sha256.New()
	wrapping.Write([]byte(wrappingLabel))
	shape.Write([]byte(shapeLabel))
	for i, e := range entries {
		if len(e.Check) != 16 || (i > 0 && e.ID == entries[i-1].ID) {
			return Identity{}, fmt.Errorf("%w: ring key %d has no check, or its id twice", ErrNotARing, e.ID)
		}
		var n [8]byte
		binary.BigEndian.PutUint32(n[:4], e.ID)
		binary.BigEndian.PutUint32(n[4:], uint32(len(e.State)))
		shape.Write(n[:])
		shape.Write([]byte(e.State))
		shape.Write(e.Check)
		if e.State == retired {
			continue
		}
		binary.BigEndian.PutUint32(n[4:], uint32(len(e.Wrapped)))
		wrapping.Write(n[:])
		wrapping.Write(e.Wrapped)
		if v := KeyVersion(e.Wrapped); v != "" && !seen[v] {
			seen[v] = true
			versions = append(versions, v)
		}
	}
	sort.Strings(versions)
	return Identity{
		Fingerprint: Fingerprint(entries[0].Check), Provider: f.Provider, KeyRef: f.KeyRef, Versions: versions,
		Wrapping: hex.EncodeToString(wrapping.Sum(nil)[:8]), Shape: hex.EncodeToString(shape.Sum(nil)[:8]),
	}, nil
}

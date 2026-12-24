// Package ringwire reads what a server-key ring says about itself without a
// key store: which ring it is, which keys it holds, and what a wrapped one
// is wrapped under. sandboxd reads its wrapped file through Parse, and the
// operator records a remote cell's data ring with it (Phase 4a), so the two
// take and refuse the same files (#1955 review R2-P3-2).
//
// A ring has two names. Its fingerprint names the ring itself: it has to
// stay the same through a rewrap (new wrapped bytes, same keys) and a key
// rotation (a new key added), and change for a ring made again, so it is
// not a hash of the file: it is the check value of the ring's first key. A
// retired key keeps its check (secrets.RetireRingKey), so the first key
// names the ring for as long as the ring exists. The check is
// HMAC-SHA256(key, CheckLabel)[:16], already stored next to the wrapped
// bytes, and says nothing about the key.
//
// Its keys (id, state, check) say which state of the ring a file holds.
// A copy from before a rotation has the same fingerprint and fewer keys,
// so a cell records the keys too, and Follow says which later state may
// replace the recorded one (#1955 review R2-P2-1).
//
// No dependencies beyond the standard library: the operator is its own Go
// module and does not take pkg/secrets' key-store clients.
package ringwire

import (
	"bytes"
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

// keySetLabel keys KeySetName.
const keySetLabel = "aerolvm-ring-key-set/v1\x00"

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

// A ring key's states (pkg/secrets RingState*): the one key that seals, a
// key that only opens, and a key whose bytes are gone.
const (
	StateCurrent = "current"
	StateDecrypt = "decrypt"
	StateRetired = "retired"
)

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

// PlainKeys are the keys of a ring of one plain key.
func PlainKeys(key []byte) []Key {
	return []Key{{ID: 0, State: StateCurrent, Check: KeyCheck(key)}}
}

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

// Key is one key of a ring as its file names it: no key bytes.
type Key struct {
	ID    uint32
	State string
	Check []byte
	// Version is the key-store version this key's wrapped bytes are under
	// (KeyVersion): "" for a retired key and for an untagged one. Which
	// key is under which version is what tells a Vault rotation step
	// (only new keys under a newer version) from an older file put back
	// (a key the record has under another version) (#1993). KeySetName
	// leaves it out: a rewrap keeps the keys and changes their versions.
	Version string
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
	// Shape is KeySetName(Keys): every key's id, state and check, retired
	// ones too. A rewrap keeps it, and a rotation step changes it. The
	// operator refuses a rewrap whose file has another shape.
	Shape string
	// Keys are the ring's keys, by id; Current is the id of the one that
	// seals.
	Keys    []Key
	Current uint32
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
	Key     []byte `json:"key,omitempty"`
	Check   []byte `json:"check"`
}

// file has every field pkg/secrets' WrappedKeyFile has, with the same
// types, so a file one of them reads the other reads too, except
// wrapped_under (the AWS KMS key a key is under, #1994): only sandboxd's
// sweep reads it, and JSON leaves it out here as it does in older builds.
type file struct {
	Format                int     `json:"format"`
	Provider              string  `json:"provider"`
	KeyRef                string  `json:"key_ref,omitempty"`
	Wrapped               []byte  `json:"wrapped"`
	Check                 []byte  `json:"check"`
	MigratedFromPlaintext bool    `json:"migrated_from_plaintext,omitempty"`
	Ring                  []entry `json:"ring,omitempty"`
}

// ErrNotARing is a file that is not a wrapped server-key ring.
var ErrNotARing = errors.New("not a wrapped server-key ring")

// Parse reads a wrapped server-key file (`sandboxd key wrap`) and checks it
// as sandboxd does before it unwraps (pkg/secrets ReadWrappedKeyFile calls
// it): a known format, unique key ids with a check each, known states,
// exactly one current key, key bytes on every key that is not retired and
// on none that is, and a top level that is the current key.
func Parse(raw []byte) (Identity, error) {
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return Identity{}, fmt.Errorf("%w: not valid JSON: %v", ErrNotARing, err)
	}
	if f.Format != formatKey && f.Format != formatRing {
		return Identity{}, fmt.Errorf("%w: format %d (this build reads formats %d and %d)", ErrNotARing, f.Format, formatKey, formatRing)
	}
	if len(f.Wrapped) == 0 || len(f.Check) != 16 {
		return Identity{}, fmt.Errorf("%w: missing its wrapped key or check", ErrNotARing)
	}
	entries := []entry{{ID: 0, State: StateCurrent, Wrapped: f.Wrapped, Check: f.Check}}
	if f.Format == formatKey {
		if len(f.Ring) != 0 {
			return Identity{}, fmt.Errorf("%w: format %d has no ring", ErrNotARing, formatKey)
		}
	} else {
		if len(f.Ring) == 0 {
			return Identity{}, fmt.Errorf("%w: format %d with an empty ring", ErrNotARing, formatRing)
		}
		if err := checkRing(f.Ring); err != nil {
			return Identity{}, fmt.Errorf("%w: %v", ErrNotARing, err)
		}
		entries = append([]entry(nil), f.Ring...)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	id := Identity{Fingerprint: Fingerprint(entries[0].Check), Provider: f.Provider, KeyRef: f.KeyRef}
	seen := map[string]bool{}
	wrapping := sha256.New()
	wrapping.Write([]byte(wrappingLabel))
	for _, e := range entries {
		k := Key{ID: e.ID, State: e.State, Check: append([]byte(nil), e.Check...)}
		if e.State != StateRetired {
			k.Version = KeyVersion(e.Wrapped)
		}
		id.Keys = append(id.Keys, k)
		if e.State == StateRetired {
			continue
		}
		var n [8]byte
		binary.BigEndian.PutUint32(n[:4], e.ID)
		binary.BigEndian.PutUint32(n[4:], uint32(len(e.Wrapped)))
		wrapping.Write(n[:])
		wrapping.Write(e.Wrapped)
		if e.State == StateCurrent {
			if !bytes.Equal(e.Wrapped, f.Wrapped) || !bytes.Equal(e.Check, f.Check) {
				return Identity{}, fmt.Errorf("%w: the top-level key is not the ring's current key (edited by hand?)", ErrNotARing)
			}
			id.Current = e.ID
		}
		if v := KeyVersion(e.Wrapped); v != "" && !seen[v] {
			seen[v] = true
			id.Versions = append(id.Versions, v)
		}
	}
	sort.Strings(id.Versions)
	id.Wrapping = hex.EncodeToString(wrapping.Sum(nil)[:8])
	id.Shape = KeySetName(id.Keys)
	return id, nil
}

// checkRing is pkg/secrets validateRing for a wrapped ring.
func checkRing(entries []entry) error {
	seen := map[uint32]bool{}
	currents := 0
	for _, e := range entries {
		if seen[e.ID] {
			return fmt.Errorf("server-key ring: key id %d appears twice", e.ID)
		}
		seen[e.ID] = true
		if len(e.Check) != 16 {
			return fmt.Errorf("server-key ring: key id %d has no check", e.ID)
		}
		switch e.State {
		case StateCurrent:
			currents++
		case StateDecrypt:
		case StateRetired:
			if len(e.Wrapped) != 0 || len(e.Key) != 0 {
				return fmt.Errorf("server-key ring: retired key id %d still holds key bytes", e.ID)
			}
			continue
		default:
			return fmt.Errorf("server-key ring: key id %d has unknown state %q", e.ID, e.State)
		}
		if len(e.Wrapped) == 0 || len(e.Key) != 0 {
			return fmt.Errorf("server-key ring: key id %d must hold only its wrapped key", e.ID)
		}
	}
	if currents != 1 {
		return fmt.Errorf("server-key ring must have exactly one current key (has %d)", currents)
	}
	return nil
}

// KeySetName names a state of a ring: its keys' ids, states and checks.
// Two files with the same keys have the same name, however each is
// wrapped; a copy from before a rotation has another.
func KeySetName(keys []Key) string {
	h := sha256.New()
	h.Write([]byte(keySetLabel))
	for _, k := range sortedKeys(keys) {
		var id [4]byte
		binary.BigEndian.PutUint32(id[:], k.ID)
		h.Write(id[:])
		h.Write([]byte(k.State))
		h.Write([]byte{0})
		h.Write(k.Check)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// Step is what a move from a recorded state of a ring to a new one does.
type Step struct {
	// Staged are the keys the new state adds.
	Staged []uint32
	// Promoted: a newer key seals now.
	Promoted bool
	// Retired are the keys that were live and are retired, or gone, now.
	Retired []uint32
}

// ErrNotAStep is a ring that is not a later state of the recorded one.
var ErrNotAStep = errors.New("not a later state of the recorded ring")

// Follow says whether a ring holding the keys `to` may replace the
// recorded keys `from`, and returns the record that follows: to's keys,
// with from's keys that to lacks kept as retired, so a key that left
// never comes back unseen.
//
// A rotation only moves forward (pkg/secrets ring.go): a new key is
// staged above every key the ring had, the current key's id only goes up,
// and a retired key stays retired. So a later state keeps each recorded
// id on the same key, keeps every retired key retired, never makes an
// older key current again, and, when a newer key becomes current, still
// holds the old current key or had the new one staged: otherwise a node
// on the old copy and a node on the new one share no key. A live key the
// new state lacks is a retire (Step.Retired). Anything else, a copy from
// before a rotation first of all, is ErrNotAStep.
func Follow(from, to []Key) (Step, []Key, error) {
	var step Step
	if len(from) == 0 {
		return step, sortedKeys(to), nil
	}
	old, next := byID(from), byID(to)
	fromCur, ok := currentKey(from)
	if !ok {
		return step, nil, fmt.Errorf("%w: the record has no current key", ErrNotAStep)
	}
	toCur, ok := currentKey(to)
	if !ok {
		return step, nil, fmt.Errorf("%w: the ring has no current key", ErrNotAStep)
	}
	var top uint32
	for _, k := range from {
		top = max(top, k.ID)
	}
	for _, k := range sortedKeys(to) {
		o, seen := old[k.ID]
		switch {
		case !seen && k.ID < top:
			return step, nil, fmt.Errorf("%w: key %d is new and below key %d, and a rotation adds keys above the ring's last", ErrNotAStep, k.ID, top)
		case !seen:
			if k.State != StateRetired {
				step.Staged = append(step.Staged, k.ID)
			}
		case !bytes.Equal(o.Check, k.Check):
			return step, nil, fmt.Errorf("%w: key %d is not the key recorded under that id: another ring, or a copy of it that went another way", ErrNotAStep, k.ID)
		case o.State == StateRetired && k.State != StateRetired:
			return step, nil, fmt.Errorf("%w: key %d was retired and is back: a copy from before the retire", ErrNotAStep, k.ID)
		}
	}
	switch {
	case toCur.ID < fromCur.ID:
		return step, nil, fmt.Errorf("%w: the current key goes back from key %d to key %d: a copy from before the rotation, without what key %d sealed", ErrNotAStep, fromCur.ID, toCur.ID, fromCur.ID)
	case toCur.ID > fromCur.ID:
		held, keeps := next[fromCur.ID]
		was, staged := old[toCur.ID]
		if !(keeps && held.State != StateRetired) && !(staged && was.State == StateDecrypt) {
			return step, nil, fmt.Errorf("%w: key %d becomes current, and the ring neither keeps key %d nor had key %d staged: a node on the old copy and a node on the new one would share no key", ErrNotAStep, toCur.ID, fromCur.ID, toCur.ID)
		}
		step.Promoted = true
	}
	rec := sortedKeys(to)
	for _, o := range sortedKeys(from) {
		n, ok := next[o.ID]
		if o.State != StateRetired && (!ok || n.State == StateRetired) {
			step.Retired = append(step.Retired, o.ID)
		}
		if !ok {
			rec = append(rec, Key{ID: o.ID, State: StateRetired, Check: append([]byte(nil), o.Check...)})
		}
	}
	return step, sortedKeys(rec), nil
}

func byID(keys []Key) map[uint32]Key {
	m := make(map[uint32]Key, len(keys))
	for _, k := range keys {
		m[k.ID] = k
	}
	return m
}

func currentKey(keys []Key) (Key, bool) {
	for _, k := range keys {
		if k.State == StateCurrent {
			return k, true
		}
	}
	return Key{}, false
}

func sortedKeys(keys []Key) []Key {
	out := append([]Key(nil), keys...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

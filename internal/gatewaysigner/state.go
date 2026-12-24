// Package gatewaysigner keeps a remote cell's token signing state where
// only the customer's gateways reach it (plans/managed-sandbox-plane.md
// Phase 4b, O1): one Kubernetes Secret in the customer's own cluster,
// which the chart makes empty and only the gateways may read and update.
//
// In a BYOC cell the orchestrator runs on Aerol's side. The keys that sign
// sandbox tokens must not: whoever holds them can call exec in any
// sandbox. So the gateways make the keys and keep them here. Nothing in
// this state ever crosses the link, not even sealed; only the public
// halves do, each signed by the data ring (pkg/signedkey).
//
// The Secret alone would put the keys in reach of anyone who can read
// Secrets in that namespace, so the state is also sealed by the data ring:
// reading it takes the customer's key store too. The ring key that sealed
// it is reported on every read, so a gateway seals it again after a ring
// rotation, before the old ring key is retired.
//
// The Secret's resourceVersion orders every write (store.go): two gateways
// that race on the first state or on a rotation get one winner, and the
// loser reads the winner's state. That needs no lock and no orchestrator,
// so it works during a link cut, and the state outlives every gateway pod.
package gatewaysigner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// StateVersion is the state layout this build writes. A newer build may
// add fields under a higher version; this build still reads that state and
// signs with it, but never writes over it (Store.Save), so it cannot drop
// what it does not know.
const StateVersion = 1

// TokenKeyIDBit marks a gateway's sandbox-token key id. It is the entry
// codec's rule (pkg/signedkey GatewayKeyIDBit), so a state never holds a
// key its own entries could not carry.
const TokenKeyIDBit = signedkey.GatewayKeyIDBit

// MaxTokenKeys bounds the token keys a state holds: the current one and
// the ones on their way out, which live until the tokens they signed
// expire.
const MaxTokenKeys = 4

// SeedSize is a token key's seed: an Ed25519 seed.
const SeedSize = 32

// stateAADLabel names the sealed state's job in its AAD.
const stateAADLabel = "aerolvm-gateway-signer-state/v1"

// stateAAD binds a sealed state to its job and to the Secret it lives in,
// where ("namespace/name"; the name carries the cluster's): no other blob
// the data ring seals opens as a state, a state opens as nothing else,
// and a state copied into another Secret does not open there.
func stateAAD(where string) []byte {
	return []byte(stateAADLabel + "\x00" + where)
}

// The refusals.
var (
	// ErrInvalid: a state that breaks the layout's rules.
	ErrInvalid = errors.New("gateway signer: invalid state")
	// ErrUnreadable: the Secret holds a state this node cannot open: sealed
	// under a ring key it does not hold, changed, or not a state at all.
	// Never read as "no state": a gateway that made a new one would throw
	// away the keys every worker trusts.
	ErrUnreadable = errors.New("gateway signer: the stored state cannot be read")
	// ErrNewerState: a state a newer build wrote. This build signs with it
	// but does not write over it.
	ErrNewerState = errors.New("gateway signer: the stored state is from a newer build")
)

// TokenKey is one sandbox-token signing key.
type TokenKey struct {
	ID uint32 `json:"id"`
	// Seed is the Ed25519 seed: the private key.
	Seed []byte `json:"seed"`
	// Created is when it was made, Unix seconds.
	Created int64 `json:"created"`
	// NotAfter ends a key on its way out, Unix seconds: tokens it signed
	// stop checking then. 0 for the current key.
	NotAfter int64 `json:"not_after,omitempty"`
}

// State is a cell's gateway signing state.
type State struct {
	Version int `json:"version"`
	// Generation goes up by one or more on every write, and every
	// published entry carries it (pkg/signedkey), so a reader can refuse an
	// older set.
	Generation uint64 `json:"generation"`
	// TokenKeys holds exactly one current key (NotAfter 0) and the keys on
	// their way out.
	TokenKeys []TokenKey `json:"token_keys"`
}

// A token key's Seed is its private key. fmt and log/slog print these
// types without it, so no log line or error can carry one: fmt calls
// String or GoString on a TokenKey even inside a State or a slice, and
// slog calls LogValue.

// String is the key without its seed.
func (k TokenKey) String() string {
	return fmt.Sprintf("{id:%d created:%d not_after:%d}", k.ID, k.Created, k.NotAfter)
}

// GoString is String, for %#v.
func (k TokenKey) GoString() string { return k.String() }

// LogValue is the key without its seed.
func (k TokenKey) LogValue() slog.Value {
	return slog.GroupValue(slog.Any("id", k.ID), slog.Int64("created", k.Created), slog.Int64("not_after", k.NotAfter))
}

// LogValue is the state without its seeds.
func (s State) LogValue() slog.Value {
	ids := make([]uint32, len(s.TokenKeys))
	for i, k := range s.TokenKeys {
		ids[i] = k.ID
	}
	return slog.GroupValue(slog.Int("version", s.Version), slog.Any("generation", s.Generation), slog.Any("token_key_ids", ids))
}

// Current is the key that signs now.
func (s State) Current() (TokenKey, bool) {
	for _, k := range s.TokenKeys {
		if k.NotAfter == 0 {
			return k, true
		}
	}
	return TokenKey{}, false
}

// Validate checks the rules every state keeps, whatever its version.
func (s State) Validate() error {
	if s.Version < 1 {
		return fmt.Errorf("%w: version %d", ErrInvalid, s.Version)
	}
	if s.Generation == 0 {
		return fmt.Errorf("%w: generation 0", ErrInvalid)
	}
	if n := len(s.TokenKeys); n == 0 || n > MaxTokenKeys {
		return fmt.Errorf("%w: %d token keys, want 1 to %d", ErrInvalid, n, MaxTokenKeys)
	}
	seen := map[uint32]bool{}
	current := 0
	for _, k := range s.TokenKeys {
		switch {
		case k.ID&TokenKeyIDBit == 0 || k.ID&(1<<31) != 0 || k.ID == TokenKeyIDBit:
			return fmt.Errorf("%w: token key id %d is not a gateway key id", ErrInvalid, k.ID)
		case seen[k.ID]:
			return fmt.Errorf("%w: token key id %d twice", ErrInvalid, k.ID)
		case len(k.Seed) != SeedSize:
			return fmt.Errorf("%w: token key %d has a seed of %d bytes", ErrInvalid, k.ID, len(k.Seed))
		case k.Created <= 0 || k.NotAfter < 0:
			return fmt.Errorf("%w: token key %d has bad times", ErrInvalid, k.ID)
		}
		seen[k.ID] = true
		if k.NotAfter == 0 {
			current++
		}
	}
	if current != 1 {
		return fmt.Errorf("%w: %d current token keys, want 1", ErrInvalid, current)
	}
	return nil
}

// Seal returns s sealed by the ring's current key for the Secret where
// ("namespace/name"), and the id of the key that sealed it. It seals only
// a state of this build's version, so nothing a newer build added is lost.
func Seal(ring *secrets.Cipher, where string, s State) ([]byte, uint32, error) {
	if s.Version > StateVersion {
		return nil, 0, ErrNewerState
	}
	if s.Version != StateVersion {
		return nil, 0, fmt.Errorf("%w: version %d, this build writes %d", ErrInvalid, s.Version, StateVersion)
	}
	if err := s.Validate(); err != nil {
		return nil, 0, err
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, 0, fmt.Errorf("gateway signer: encode state: %w", err)
	}
	// The key id is the one that sealed the blob, not the ring's current
	// key read after: a promote between the two would name another key.
	return ring.SealWithKeyID(plain, stateAAD(where))
}

// Open reads a state sealed for the Secret where and returns it with the
// id of the ring key that sealed it. A state of this build's version is
// read strictly: a field it does not know is refused. A newer one is read
// for the fields this build knows (its Version tells the caller not to
// write over it).
func Open(ring *secrets.Cipher, where string, sealed []byte) (State, uint32, error) {
	plain, keyID, err := ring.OpenWithKeyID(sealed, stateAAD(where))
	if err != nil {
		// The cipher's error says nothing of the plaintext; wrapping it
		// keeps a revoked ring (secrets.ErrKeyRevoked) visible.
		return State{}, 0, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	var head struct {
		Version int `json:"version"`
	}
	// Unmarshal also refuses bytes after the object.
	if err := json.Unmarshal(plain, &head); err != nil {
		return State{}, 0, fmt.Errorf("%w: not a state", ErrUnreadable)
	}
	var s State
	dec := json.NewDecoder(bytes.NewReader(plain))
	if head.Version <= StateVersion {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(&s); err != nil {
		return State{}, 0, fmt.Errorf("%w: not a state", ErrUnreadable)
	}
	if err := s.Validate(); err != nil {
		return State{}, 0, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	return s, keyID, nil
}

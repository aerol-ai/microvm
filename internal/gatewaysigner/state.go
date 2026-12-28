// Package gatewaysigner keeps a remote cell's token signing state where
// only the customer's gateways reach it (plans/managed-sandbox-plane.md
// Phase 4b, O1): one Kubernetes Secret in the customer's own cluster,
// which the chart makes empty and lets the gateways read and update. The
// operator's Role covers every Secret in that namespace too; workers have
// no right to it.
//
// In a BYOC cell the orchestrator runs on Aerol's side. The keys that sign
// sandbox tokens must not: whoever holds them can call exec in any
// sandbox. So the gateways make the keys and keep them here. Nothing in
// this state ever crosses the link, not even sealed; only the public
// halves do, each signed by the gateways' root (RootKey, pkg/signedkey).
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
//
// Version 2 adds what Phase 4i keeps here, for the same reasons:
//   - the approval key, which signs API token records and identity-file
//     approvals, so the orchestrator cannot add a token or a sign-in issuer;
//   - the newest identity-file version the gateways approved, so the
//     orchestrator cannot serve an older one;
//   - the API tokens a gateway revoked, so the orchestrator cannot bring
//     one back.
//
// Version 3 adds the cloud-identity keys (Phase 4b part 5): the RSA keys
// that sign each sandbox's cloud-identity token, which a customer's cloud
// account trusts through the JWKS. Whoever holds them can act as any
// sandbox in that account, so they move off the orchestrator too.
//
// Version 5 adds the root (#2004): the key that signs the key sets'
// entries and the revoked-token lists. Before it the data ring signed
// them, and every worker holds the data ring.
//
// Version 4 adds the revoked list's change log (Phase 4i part 3b). Each
// write that adds to the list gives it a new version, so a data node
// asks only for the tokens added since the version it holds, and a
// Secret write that revokes nothing sends nothing (revoked.go). It also
// adds the API tokens the gateways made, so the gateways count them
// themselves and stop creates while the list could not take a revoke of
// each (made.go). And two marks no release has written yet (part 3b-4b):
// a rolled-back Secret's reset, which stops creates until the operator
// rotates the approval key or acknowledges it (reset.go), and the last
// approval key rotation, so the old key's tokens leave the revoked list
// once no gateway serves that key (approval.go droppedRetired).
package gatewaysigner

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// StateVersion is the state layout this build writes. A newer build may
// add fields under a higher version; this build still reads that state and
// signs with it, but never writes over it (Store.Save), so it cannot drop
// what it does not know. A version 1 to 4 state is read as it is and
// written back as version 5, with a root.
//
// That holds only while a later version never loosens a rule Validate runs
// here (more approval keys, a longer list): this build checks a newer
// state by its own rules, and one that breaks them reads as ErrUnreadable,
// which also stops this gateway signing sandbox tokens until it is
// upgraded. So a later version adds fields and tightens rules, never
// loosens one.
const StateVersion = 5

// IdentitySeal is the Seal of every identity key record in a state. The
// record's SealedPrivate is the key's PKCS#8 DER with no seal of its own:
// the data ring seals it with the whole state, as it does the token
// keys' seeds. A server never opens one (cloudidentity.SealServer and
// the shared ring are the servers' seals), so it cannot be mistaken for
// either.
const IdentitySeal = "gateway-state"

// MaxApprovalKeys bounds the approval keys a state holds: the current one
// and one on its way out.
const MaxApprovalKeys = 2

// The revoked-token list's bounds. Every entry leaves PruneGrace after its
// token expires, at the next list write (a revoke or a token create drops
// them first: pruned), and a gateway-made token on a split cell always
// expires within a year (the signed record's own rule, internal/identity
// MaxSignedTokenLifetime), so the list drains by itself.
//
// RevokedCreateLimit is where token creates stop (503 and an alert) until
// entries expire. A revoke still writes past it: refusing a revoke would
// keep a token the customer wants gone.
//
// The gateway's token create (Signer.AddMade) also stops, with the same
// 503 and alert, while len(Revoked) plus len(Made), the live tokens the
// gateways made, is MaxRevoked or more. A revoke of a made token moves it
// from Made to Revoked, so it always writes: "revoke all" after a leak
// always writes, however many tokens there are.
//
// The made list can miss a live token: a Secret restored from a backup
// keeps the approval key but forgets the tokens made after the backup. A
// revoke of such a token (Signer.RevokeToken) adds to the two lists, so
// it may take them past MaxRevoked, up to MaxListed. MaxListed is the hard
// bound, in Validate and in every signed list, that keeps the sealed state
// inside a Secret's 1 MiB with room to spare (see
// TestLargestStateFitsTheSecret); 3,000 above MaxRevoked is room for the
// tokens of a restore that went unnoticed.
const (
	RevokedCreateLimit = 10_000
	MaxRevoked         = 20_000
	MaxListed          = MaxRevoked + 3_000
)

// The revoked list's change log bounds (revoked.go): the changes a reader
// may be behind and still get only what was added since, and the ids
// those changes may hold in all. One poll a minute keeps a node within a
// change or two, so these cover a node that missed a few polls. A reader
// further behind gets the full list, which is then about the size of what
// it missed anyway.
const (
	MaxRevokedLog    = 64
	MaxRevokedLogIDs = 1_024
)

// MaxRevokedExpiry bounds a revoked token's expiry, Unix seconds: the
// start of 2262. A signed token record holds its expiry in Unix
// nanoseconds, which end in April 2262, so no token expires later; the
// bound also keeps each list entry to 10 digits.
const MaxRevokedExpiry int64 = 9_214_646_400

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

// RootKey is the key that signs the cell's key sets: every published
// entry (pkg/signedkey) and every revoked-token list (#2004). Only the
// gateways hold it: it lives in this Secret, which only their account may
// read. Workers check entries with its public half, which the gateways
// publish to the root ConfigMap (RootMap) and the workers mount. Before
// #2004 the data ring signed them, and every node that holds the ring
// (every worker) could make a key-set entry of its own.
type RootKey struct {
	// Seed is the Ed25519 seed: the private key.
	Seed []byte `json:"seed"`
	// Created is when it was made, Unix seconds.
	Created int64 `json:"created"`
}

// String is the root without its seed.
func (k RootKey) String() string { return fmt.Sprintf("{created:%d}", k.Created) }

// GoString is String, for %#v.
func (k RootKey) GoString() string { return k.String() }

// LogValue is the root without its seed.
func (k RootKey) LogValue() slog.Value {
	return slog.GroupValue(slog.Int64("created", k.Created))
}

// signer is the root's private key.
func (k RootKey) signer() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k.Seed) }

// Public is the root's public half: what the root ConfigMap lists.
func (k RootKey) Public() ed25519.PublicKey {
	return k.signer().Public().(ed25519.PublicKey)
}

// newRoot is a new root, made at now.
func newRoot(now time.Time, r io.Reader) (*RootKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, fmt.Errorf("gateway signer: new root: %w", err)
	}
	return &RootKey{Seed: seed, Created: now.Unix()}, nil
}

// withRoot is s with a root: s itself when it has one, else a new one
// (a state a build before #2004 wrote). added says which.
func (s State) withRoot(now time.Time, r io.Reader) (State, bool, error) {
	if s.Root != nil {
		return s, false, nil
	}
	root, err := newRoot(now, r)
	if err != nil {
		return State{}, false, err
	}
	s.Root = root
	return s, true, nil
}

// ApprovalKey is the key that signs API token records and identity-file
// approvals (pkg/signedkey UseApproval). It has a token key's fields and
// rules, its id in the same gateways' range, but it is never derived from
// the data ring: a ring rotation reseals it and leaves it as it is, so the
// records it signed keep checking.
type ApprovalKey = TokenKey

// IdentityFloor is the newest identity-file version the gateways approved.
// A gateway writes it here before it sends the approval to the
// orchestrator, so this write is where two approvals race: the Secret's
// resourceVersion lets one win, and the other is stale. Every data node
// then refuses an identity file older than it, whatever the orchestrator
// serves.
type IdentityFloor struct {
	// Version is the approved version, 1 or more.
	Version uint64 `json:"version"`
	// ContentSHA256 is the SHA-256 of that version's file.
	ContentSHA256 []byte `json:"content_sha256"`
	// Approval is the signed approval (internal/identity SignInApproval in
	// pkg/signing's form). It is kept so any gateway can send it again if
	// the orchestrator did not get it, such as during a link cut.
	Approval []byte `json:"approval"`
	// HelmSHA256 is the SHA-256 of the last Helm ConfigMap file a gateway
	// signed as a version. A gateway signs the ConfigMap again only when
	// its hash differs from this, so a pod restart makes no new version.
	// Empty until the first one. HelmUnread (32 zero bytes): written
	// while the Helm file could not be read; the next read counts as
	// signed (AdoptHelmFile).
	HelmSHA256 []byte `json:"helm_sha256,omitempty"`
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
	// ApprovalKeys holds no key yet, or exactly one current key and at
	// most one on its way out. Version 2.
	ApprovalKeys []ApprovalKey `json:"approval_keys,omitempty"`
	// Identity is the identity-file floor; nil until the first approval.
	// Version 2.
	Identity *IdentityFloor `json:"identity,omitempty"`
	// Revoked maps each API token a gateway revoked to the token's expiry,
	// Unix seconds. A map, so a token is listed once and the JSON is the
	// same bytes for the same list (encoding/json sorts map keys).
	// Version 2.
	Revoked map[string]int64 `json:"revoked,omitempty"`
	// IdentityKeys is the cell's cloud-identity key set, in
	// internal/cloudidentity's form, so the JWKS, the next key's lead and
	// the rotation rules are the ones the servers apply: one active key,
	// at most one next key, and retired keys for their JWKS window. Each
	// record's Seal is IdentitySeal. nil until a gateway that signs
	// identity tokens makes the first key. Version 3.
	IdentityKeys *cloudidentity.KeySet `json:"identity_keys,omitempty"`
	// IdentityAutoPromote is the id of a next identity key that a ring
	// promote or a rolled-back Secret put in: the gateways make it the
	// active key on their own once its lead has passed, so a key the
	// earlier ring key could open stops signing without anyone asking.
	// Version 3.
	IdentityAutoPromote string `json:"identity_auto_promote,omitempty"`
	// IdentityRekey marks identity keys a ring promote or a rolled-back
	// Secret left in place: the earlier ring key could open them, and the
	// gateway that wrote it could not put a new next key in (it does not
	// keep the keys, or the set was at cloudidentity.MaxKeys). The next
	// gateway that keeps the keys does it before any other identity step,
	// and clears this in the same write; until then no rotation runs, so a
	// next key the earlier ring key could open never becomes active.
	// Version 3.
	IdentityRekey bool `json:"identity_rekey,omitempty"`
	// RevokedLog is the revoked list's recent changes, oldest first; the
	// last one is the list's version now (RevokedHead). Each write that
	// adds to Revoked appends one. Versions follow on by one. The first
	// change holds no ids: a reader at it needs only the ones after, and
	// one before it gets the full list. Empty until the first revoke a
	// version 4 build writes. Version 4.
	RevokedLog []RevokedChange `json:"revoked_log,omitempty"`
	// Made maps each API token a gateway made, and has not revoked, to its
	// expiry, Unix seconds (made.go). The gateways count their own tokens
	// here, never in the cell's list: the cell could hide records while
	// creates go on, then bring them back past the revoked list's bound.
	// No token is in both Made and Revoked. Version 4.
	Made map[string]int64 `json:"made,omitempty"`
	// ResetPending is the generation of the write that replaced a Secret
	// rolled back below the generation the cell published (signer.go), 0
	// for none. The rolled-back state keeps its approval key, so the API
	// tokens made after the backup still work, yet neither list holds
	// them: the count creates stop at is short. So creates stop
	// (ErrResetPending) until an operator rotates the approval key, which
	// ends those tokens, or acknowledges this reset (AckReset). A wiped
	// Secret sets none: its first state has a new approval key, so every
	// earlier token ended and the lists start right. Version 4.
	ResetPending uint64 `json:"reset_pending,omitempty"`
	// ApprovalRotated is the last approval-key rotation, until the revoked
	// tokens listed before it leave the list (droppedRetired). Version 4.
	ApprovalRotated *ApprovalRotated `json:"approval_rotated,omitempty"`
	// Root signs the key sets (RootKey). Every version 5 state has one; an
	// older state gets one at its next write. Version 5.
	Root *RootKey `json:"root,omitempty"`
}

// ApprovalRotated marks an approval-key rotation (approval.go). Every
// token the revoked list held then was made under a key the rotation
// ended, so no node takes its record once it holds the new key. Its
// entries leave the list PruneGrace after the rotation, and only from a
// state that holds no approval key made before it.
type ApprovalRotated struct {
	// Generation is the rotation's write.
	Generation uint64 `json:"generation"`
	// At is when, Unix seconds.
	At int64 `json:"at"`
	// Revoked is the revoked list's version just before the rotation:
	// the tokens the changes after it added are the ones that stay.
	Revoked RevokedMark `json:"revoked"`
}

// RevokedMark names one version of the revoked list: its number, and the
// random tag of the write that made it. A Secret restored from a backup
// goes back to a lower number and climbs again, so two writes can give
// the same number to different lists; the tag tells them apart, and a
// reader that holds a mark the gateway does not gets the full list.
type RevokedMark struct {
	Version uint64 `json:"version"`
	Tag     uint64 `json:"tag"`
}

// RevokedChange is one write that added to the revoked list: the version
// it made, and the tokens it added (or gave a later expiry).
type RevokedChange struct {
	RevokedMark
	IDs []string `json:"ids,omitempty"`
}

// RevokedHead is the revoked list's version now: the last change, or zero
// before the first.
func (s State) RevokedHead() RevokedMark {
	if n := len(s.RevokedLog); n > 0 {
		return s.RevokedLog[n-1].RevokedMark
	}
	return RevokedMark{}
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

// LogValue is the state without its seeds and private keys: the key ids,
// and the size of the revoked list. fmt prints IdentityKeys inside a State
// as a pointer, never its records; printing the key set on its own would
// print the private keys, so nothing does.
func (s State) LogValue() slog.Value {
	ids := func(keys []TokenKey) []uint32 {
		out := make([]uint32, len(keys))
		for i, k := range keys {
			out[i] = k.ID
		}
		return out
	}
	var identity []string
	if s.IdentityKeys != nil {
		for _, k := range s.IdentityKeys.Keys {
			identity = append(identity, k.ID)
		}
	}
	return slog.GroupValue(slog.Int("version", s.Version), slog.Any("generation", s.Generation),
		slog.Any("token_key_ids", ids(s.TokenKeys)), slog.Any("approval_key_ids", ids(s.ApprovalKeys)), slog.Int("revoked", len(s.Revoked)),
		slog.Any("revoked_version", s.RevokedHead().Version), slog.Int("made", len(s.Made)),
		slog.Any("identity_key_ids", identity), slog.Bool("identity_rekey", s.IdentityRekey), slog.Bool("root", s.Root != nil))
}

// clone is a copy of s that shares nothing a caller may change: the key
// lists, the floor, the revoked list, its log and the made list are their
// own. A key's Seed, the floor's hashes and a logged change's ids are
// shared: nothing writes into them.
func (s State) clone() State {
	out := s
	out.TokenKeys = slices.Clone(s.TokenKeys)
	out.ApprovalKeys = slices.Clone(s.ApprovalKeys)
	out.Revoked = maps.Clone(s.Revoked)
	out.RevokedLog = slices.Clone(s.RevokedLog)
	out.Made = maps.Clone(s.Made)
	if s.ApprovalRotated != nil {
		r := *s.ApprovalRotated
		out.ApprovalRotated = &r
	}
	if s.Identity != nil {
		f := *s.Identity
		out.Identity = &f
	}
	if s.IdentityKeys != nil {
		k := s.IdentityKeys.Clone()
		out.IdentityKeys = &k
	}
	if s.Root != nil {
		r := *s.Root
		out.Root = &r
	}
	return out
}

// Current is the key that signs now.
func (s State) Current() (TokenKey, bool) {
	return currentKey(s.TokenKeys)
}

// CurrentApproval is the approval key that signs now.
func (s State) CurrentApproval() (ApprovalKey, bool) {
	return currentKey(s.ApprovalKeys)
}

func currentKey(keys []TokenKey) (TokenKey, bool) {
	for _, k := range keys {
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
	if err := validateKeys("token", s.TokenKeys); err != nil {
		return err
	}
	if s.Version < 3 && (s.IdentityKeys != nil || s.IdentityAutoPromote != "") {
		return fmt.Errorf("%w: a version %d state holds version 3 fields", ErrInvalid, s.Version)
	}
	if s.Version < 4 && (len(s.RevokedLog) > 0 || len(s.Made) > 0 || s.ResetPending != 0 || s.ApprovalRotated != nil) {
		return fmt.Errorf("%w: a version %d state holds version 4 fields", ErrInvalid, s.Version)
	}
	if err := s.validateRoot(); err != nil {
		return err
	}
	if err := s.validateIdentity(); err != nil {
		return err
	}
	if s.Version < 2 {
		// A version 1 build never writes these, so a version 1 state that
		// holds one was not made by the rules it claims.
		if len(s.ApprovalKeys) > 0 || s.Identity != nil || len(s.Revoked) > 0 {
			return fmt.Errorf("%w: a version %d state holds version 2 fields", ErrInvalid, s.Version)
		}
		return nil
	}
	if n := len(s.ApprovalKeys); n > MaxApprovalKeys {
		return fmt.Errorf("%w: %d approval keys, want at most %d", ErrInvalid, n, MaxApprovalKeys)
	}
	if len(s.ApprovalKeys) > 0 {
		if err := validateKeys("approval", s.ApprovalKeys); err != nil {
			return err
		}
		// An approval key is a key of its own, never a token key under
		// another name: one that repeats a token key's seed would sign
		// records and approvals with a key that also signs sandbox tokens.
		for _, a := range s.ApprovalKeys {
			for _, k := range s.TokenKeys {
				if bytes.Equal(a.Seed, k.Seed) {
					return fmt.Errorf("%w: approval key %d repeats token key %d's seed", ErrInvalid, a.ID, k.ID)
				}
			}
		}
	}
	if s.Identity != nil {
		if len(s.ApprovalKeys) == 0 {
			// Only an approval key makes an approval.
			return fmt.Errorf("%w: an identity floor with no approval key", ErrInvalid)
		}
		if err := s.Identity.validate(); err != nil {
			return err
		}
	}
	if n := len(s.Revoked); n > MaxListed {
		return fmt.Errorf("%w: %d revoked tokens, want at most %d", ErrInvalid, n, MaxListed)
	}
	for id, expires := range s.Revoked {
		if !identitywire.ValidAPITokenID(id) || expires <= 0 || expires >= MaxRevokedExpiry {
			return fmt.Errorf("%w: revoked token %q expiring at %d", ErrInvalid, id, expires)
		}
	}
	if s.Version < 4 {
		return nil
	}
	if err := s.validateMade(); err != nil {
		return err
	}
	if s.ResetPending > s.Generation {
		return fmt.Errorf("%w: a reset pending at generation %d, above the state's %d", ErrInvalid, s.ResetPending, s.Generation)
	}
	if r := s.ApprovalRotated; r != nil && (r.Generation == 0 || r.Generation > s.Generation || r.At <= 0) {
		return fmt.Errorf("%w: an approval-key rotation at generation %d, time %d, in a state at %d", ErrInvalid, r.Generation, r.At, s.Generation)
	}
	return validateRevokedLog(s.RevokedLog)
}

// validateRoot checks the root: none before version 5, one from it on, a
// seed of the right size that no other key of the state repeats (a root
// that is also a token key would let a token key's holder sign key-set
// entries).
func (s State) validateRoot() error {
	switch {
	case s.Version < 5 && s.Root != nil:
		return fmt.Errorf("%w: a version %d state holds a root", ErrInvalid, s.Version)
	case s.Version >= 5 && s.Root == nil:
		return fmt.Errorf("%w: a version %d state with no root", ErrInvalid, s.Version)
	case s.Root == nil:
		return nil
	case len(s.Root.Seed) != ed25519.SeedSize || s.Root.Created <= 0:
		return fmt.Errorf("%w: a root of %d bytes made at %d", ErrInvalid, len(s.Root.Seed), s.Root.Created)
	}
	for _, k := range append(slices.Clone(s.TokenKeys), s.ApprovalKeys...) {
		if bytes.Equal(k.Seed, s.Root.Seed) {
			return fmt.Errorf("%w: the root repeats key %d's seed", ErrInvalid, k.ID)
		}
	}
	return nil
}

// validateMade checks the made list: good ids and expiries, none of them
// revoked, and the two lists together within MaxListed. Creates stop at
// MaxRevoked (Signer.AddMade), so a revoke of every made token always
// fits, and so does one of a token the made list lost, up to MaxListed.
func (s State) validateMade() error {
	if n := len(s.Revoked) + len(s.Made); n > MaxListed {
		return fmt.Errorf("%w: %d revoked and made tokens, want at most %d", ErrInvalid, n, MaxListed)
	}
	for id, expires := range s.Made {
		if !identitywire.ValidAPITokenID(id) || expires <= 0 || expires >= MaxRevokedExpiry {
			return fmt.Errorf("%w: made token %q expiring at %d", ErrInvalid, id, expires)
		}
		if _, ok := s.Revoked[id]; ok {
			return fmt.Errorf("%w: token %q is both made and revoked", ErrInvalid, id)
		}
	}
	return nil
}

// validateRevokedLog checks the change log's bounds and form: versions
// that follow on by one, each with a tag, a first change with no ids,
// and every later one with at least one good id (a write that adds
// nothing makes no change). A log that broke these could serve a reader
// changes that skip a version.
func validateRevokedLog(log []RevokedChange) error {
	if len(log) > MaxRevokedLog {
		return fmt.Errorf("%w: %d revoked list changes, want at most %d", ErrInvalid, len(log), MaxRevokedLog)
	}
	ids := 0
	for i, c := range log {
		switch {
		case c.Version == 0 || c.Tag == 0:
			return fmt.Errorf("%w: revoked list change at version %d with tag %d", ErrInvalid, c.Version, c.Tag)
		case i > 0 && c.Version != log[i-1].Version+1:
			return fmt.Errorf("%w: revoked list change at version %d after %d", ErrInvalid, c.Version, log[i-1].Version)
		case i == 0 && len(c.IDs) > 0:
			return fmt.Errorf("%w: the first revoked list change holds ids", ErrInvalid)
		case i > 0 && len(c.IDs) == 0:
			return fmt.Errorf("%w: revoked list change at version %d holds no ids", ErrInvalid, c.Version)
		}
		for _, id := range c.IDs {
			if !identitywire.ValidAPITokenID(id) {
				return fmt.Errorf("%w: revoked list change names token %q", ErrInvalid, id)
			}
		}
		ids += len(c.IDs)
	}
	if ids > MaxRevokedLogIDs {
		return fmt.Errorf("%w: revoked list changes name %d tokens, want at most %d", ErrInvalid, ids, MaxRevokedLogIDs)
	}
	return nil
}

// validateIdentity checks the identity keys by the servers' key-set rules,
// plus the state's own: a set that exists has an active key, the set's
// Generation is 0 (the state's generation orders writes, so one state has
// one form), every private key is its record's key, and every key fits
// an entry (pkg/signedkey), so a state never holds a key its entries could
// not publish. The checks parse each private key: at most
// cloudidentity.MaxKeys of them, on a read and a write.
func (s State) validateIdentity() error {
	if s.IdentityKeys == nil {
		if s.IdentityAutoPromote != "" || s.IdentityRekey {
			return fmt.Errorf("%w: an identity key to promote or rekey, with no identity keys", ErrInvalid)
		}
		return nil
	}
	set := *s.IdentityKeys
	if err := set.Validate(); err != nil {
		return fmt.Errorf("%w: identity keys: %w", ErrInvalid, err)
	}
	if _, ok := set.Active(); !ok || set.Generation != 0 {
		return fmt.Errorf("%w: identity keys with no active key, or generation %d", ErrInvalid, set.Generation)
	}
	for _, k := range set.Keys {
		if k.Seal != IdentitySeal {
			return fmt.Errorf("%w: identity key %s has seal %q", ErrInvalid, k.ID, k.Seal)
		}
		key, err := cloudidentity.ParsePrivateKey(k.SealedPrivate)
		if err == nil {
			err = k.CheckPrivate(key)
		}
		if err == nil {
			_, err = signedkey.Encode(signedkey.Entry{Use: signedkey.UseCloudIdentity, KeyID: k.ID, Generation: 1, Public: &key.PublicKey})
		}
		if err != nil {
			// The parse and check errors name no key material.
			return fmt.Errorf("%w: identity key %s: %w", ErrInvalid, k.ID, err)
		}
	}
	if id := s.IdentityAutoPromote; id != "" {
		if next, ok := set.Pending(); !ok || next.ID != id {
			return fmt.Errorf("%w: identity key %s to promote is not the next key", ErrInvalid, id)
		}
	}
	return nil
}

// validateKeys checks one list of keys: gateway key ids, each once, a full
// seed, good times, and exactly one current key.
func validateKeys(kind string, keys []TokenKey) error {
	seen := map[uint32]bool{}
	current := 0
	for _, k := range keys {
		switch {
		case k.ID&TokenKeyIDBit == 0 || k.ID&(1<<31) != 0 || k.ID == TokenKeyIDBit:
			return fmt.Errorf("%w: %s key id %d is not a gateway key id", ErrInvalid, kind, k.ID)
		case seen[k.ID]:
			return fmt.Errorf("%w: %s key id %d twice", ErrInvalid, kind, k.ID)
		case len(k.Seed) != SeedSize:
			return fmt.Errorf("%w: %s key %d has a seed of %d bytes", ErrInvalid, kind, k.ID, len(k.Seed))
		case k.Created <= 0 || k.NotAfter < 0:
			return fmt.Errorf("%w: %s key %d has bad times", ErrInvalid, kind, k.ID)
		}
		seen[k.ID] = true
		if k.NotAfter == 0 {
			current++
		}
	}
	if current != 1 {
		return fmt.Errorf("%w: %d current %s keys, want 1", ErrInvalid, current, kind)
	}
	return nil
}

func (f *IdentityFloor) validate() error {
	switch {
	case f.Version == 0:
		return fmt.Errorf("%w: identity floor at version 0", ErrInvalid)
	case len(f.ContentSHA256) != 32:
		return fmt.Errorf("%w: identity floor hash of %d bytes", ErrInvalid, len(f.ContentSHA256))
	case len(f.Approval) == 0 || len(f.Approval) > signing.MaxSignedSize:
		return fmt.Errorf("%w: identity floor approval of %d bytes, want 1 to %d", ErrInvalid, len(f.Approval), signing.MaxSignedSize)
	case len(f.HelmSHA256) != 0 && len(f.HelmSHA256) != 32:
		return fmt.Errorf("%w: helm file hash of %d bytes", ErrInvalid, len(f.HelmSHA256))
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

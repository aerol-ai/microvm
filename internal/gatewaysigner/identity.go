package gatewaysigner

import (
	"context"
	"crypto/rsa"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// The cloud-identity keys (plans/managed-sandbox-plane.md Phase 4b part 5,
// D7). In a remote cell the gateways keep them in the state, where only
// the customer's gateways reach them, by the servers' rules
// (internal/service identity.go): one active key signs; a next key sits in
// the JWKS for the lead before a rotation may make it sign, so every copy
// of the JWKS holds it before any token names it; a retired key stays in
// the JWKS until every token it signed has expired.
//
// A gateway that keeps them (EnableIdentity) does, on every pass that
// writes or could write:
//
//	no identity key       the first key, active at once: nothing has a
//	                      copy of an empty JWKS to miss it
//	no next key           a next key
//	ring promote, or a    a new next key in place of the one the earlier
//	rolled-back Secret    ring key could open, made active on its own once
//	                      its lead has passed (IdentityAutoPromote)
//	IdentityRekey         the same, for a promote or a roll-back that a
//	                      gateway without the keys, or a set at the key
//	                      bound, could not rekey; first of all steps
//
// The customer's rotation (RotateIdentity) is the servers' rotate route:
// it makes the next key active once its lead has passed.

// IdentitySigner is the active cloud-identity key and its JWKS kid, while
// the gateway signs. The key is shared: a caller signs with it and changes
// nothing in it.
func (g *Signer) IdentitySigner() (string, *rsa.PrivateKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.signingLocked() {
		return "", nil, ErrNotSigning
	}
	set := g.loaded.State.IdentityKeys
	if set == nil {
		return "", nil, ErrNoIdentityKey
	}
	// Validate holds that a set has an active key.
	active, _ := set.Active()
	if c := g.identityKey; c.key != nil && c.kid == active.ID {
		return c.kid, c.key, nil
	}
	key, err := cloudidentity.ParsePrivateKey(active.SealedPrivate)
	if err != nil {
		return "", nil, err
	}
	g.identityKey.kid, g.identityKey.key = active.ID, key
	return active.ID, key, nil
}

// IdentityKeys is the identity key set of the state the gateway signs
// with, without its private keys: what the JWKS and a rotation's answer
// show. Like signing, it needs a read of the Secret within FreshFor: the
// next key's lead counts on every copy of the JWKS being about that fresh
// (cloudidentity.DefaultNextKeyLead), so a gateway that cannot read the
// Secret serves none rather than an old one.
func (g *Signer) IdentityKeys() (cloudidentity.KeySet, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.signingLocked() {
		return cloudidentity.KeySet{}, ErrNotSigning
	}
	if g.loaded.State.IdentityKeys == nil {
		return cloudidentity.KeySet{}, ErrNoIdentityKey
	}
	return publicIdentity(*g.loaded.State.IdentityKeys), nil
}

// publicIdentity is set without its private keys. Validate refuses it, so
// it cannot be written back by mistake.
func publicIdentity(set cloudidentity.KeySet) cloudidentity.KeySet {
	out := set.Clone()
	for i := range out.Keys {
		out.Keys[i].SealedPrivate = nil
	}
	return out
}

// RotateIdentity is the customer's identity key rotation: the gateways'
// side of the rotate route, by the servers' rules. It makes the next key
// active once its lead has passed and puts a new next key in. Before that
// it answers cloudidentity.ErrNextKeyNotReady with the time to try again;
// with no next key it puts one in first and answers the same. ifActive,
// when set, makes it safe to retry: it rotates only while that key is the
// active one, and otherwise answers with the set as it is. rotated reports
// a new active key. The set is the answer's, without private keys.
//
// It reads the Secret and writes it as a pass does, so two gateways that
// rotate at once rotate once: the loser reads the winner's state, finds
// the key it meant to replace already gone, and answers with that state.
// A Secret the pass must handle first (empty, rolled back, a newer
// build's, a ring promote, or keys owed a rekey) answers ErrNotSigning,
// and the pass handles it within a pass interval. Keys owed a rekey wait
// for a gateway that keeps them, or for room under the key bound.
func (g *Signer) RotateIdentity(ctx context.Context, ifActive string) (set cloudidentity.KeySet, rotated bool, err error) {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.identityLead == 0 {
		return set, false, ErrIdentityOff
	}
	want := strings.TrimSpace(ifActive)
	for range syncTries {
		var retry bool
		if set, rotated, retry, err = g.rotateIdentityLocked(ctx, &want); !retry {
			break
		}
	}
	return set, rotated, err
}

// rotateIdentityLocked reads once and writes at most once. want is the
// key to replace; an empty want becomes the active key of the first read,
// so a retry after a lost race does not rotate twice.
//
// It holds to the rule every other write keeps (changeLocked): nothing is
// written before a pass has read the Secret and had word of the cell's
// generation, and nothing is read below the floor, the higher of that
// generation and the highest this gateway read or wrote. Either way it
// returns before it takes what it read, so a Secret restored behind this
// gateway's own write is neither written over at a generation the
// cell's nodes may already hold nor served (#2140 review).
func (g *Signer) rotateIdentityLocked(ctx context.Context, want *string) (cloudidentity.KeySet, bool, bool, error) {
	if !g.have || !g.cellKnown {
		return cloudidentity.KeySet{}, false, false, fmt.Errorf("%w: no pass has read the signer Secret and had word of the generation the cell holds yet", ErrNotSigning)
	}
	l, err := g.store.Load(ctx)
	if err != nil {
		g.status.Phase, g.status.Err = phaseOf(err), err.Error()
		return cloudidentity.KeySet{}, false, false, err
	}
	if l.Empty || l.State.Generation < g.floorLocked() || l.State.Version > StateVersion || l.RingKeyID != g.store.ring.CurrentKeyID() {
		return cloudidentity.KeySet{}, false, false, fmt.Errorf("%w: the signer Secret waits for this gateway's next pass", ErrNotSigning)
	}
	now := g.clock()
	g.take(l, now)
	if l.State.IdentityKeys == nil {
		return cloudidentity.KeySet{}, false, false, ErrNoIdentityKey
	}
	if l.State.IdentityRekey {
		// Its next key could be one the earlier ring key opens: a
		// rotation now would make that key active.
		return cloudidentity.KeySet{}, false, false, fmt.Errorf("%w: the identity keys wait for a rekey after a ring promote or a rolled-back Secret", ErrNotSigning)
	}
	st := l.State.clone()
	set := *st.IdentityKeys
	active, _ := set.Active()
	if *want == "" {
		*want = active.ID
	}
	if active.ID != *want {
		return publicIdentity(set), false, false, nil
	}
	next, hasNext := set.Pending()
	if hasNext && now.Before(time.Unix(0, next.NotBeforeUnixNano)) {
		return publicIdentity(set), false, false, next.NotReady(now)
	}
	if hasNext && g.identityPromoteCheck != nil {
		// After this read, on the very key about to sign: a check the
		// caller made first saw an older view, perhaps none at all (a
		// view past FreshFor answers no keys).
		if err := g.identityPromoteCheck(next.ID); err != nil {
			return publicIdentity(set), false, false, err
		}
	}
	rec, err := g.newIdentityKey(now, g.identityLead)
	if err != nil {
		return cloudidentity.KeySet{}, false, false, err
	}
	if hasNext {
		set, err = set.Promote(rec, now)
		st.IdentityAutoPromote = ""
	} else {
		set, err = set.WithPending(rec, now)
	}
	if err != nil {
		// cloudidentity.ErrTooManyKeys: rotations faster than retired
		// keys leave the JWKS.
		return cloudidentity.KeySet{}, false, false, fmt.Errorf("gateway signer: identity rotation: %w", err)
	}
	st.IdentityKeys = &set
	// Every version 5 state has a root (made.go change).
	if st, _, err = st.withRoot(now, g.random()); err != nil {
		return cloudidentity.KeySet{}, false, false, err
	}
	st.Version, st.Generation = StateVersion, l.State.Generation+1
	if retry, err := g.write(ctx, l, st, ""); err != nil {
		return cloudidentity.KeySet{}, false, retry, err
	}
	if !hasNext {
		return publicIdentity(set), false, false, rec.NotReady(now)
	}
	return publicIdentity(set), true, false, nil
}

// upkeepIdentity is the identity keys' step on st, which this gateway is
// about to write or would write for this step alone: the first key, the
// rekey IdentityRekey asks for, a next key, or the next key made active
// when IdentityAutoPromote asks and its lead has passed. changed reports
// a step. Nothing changes while the gateway does not keep the keys. A
// step that would hold more than cloudidentity.MaxKeys keys waits until
// retired keys leave the JWKS, as a rotation on a server does: sandbox
// tokens must not stop for it. A held promote is named in Status
// (IdentityPromoteHeld), which planLocked clears at the start of each
// pass, the only way here.
func (g *Signer) upkeepIdentity(st State, now time.Time) (State, bool, error) {
	if g.identityLead == 0 {
		return st, false, nil
	}
	if st.IdentityRekey && st.IdentityKeys != nil {
		// Before the promote below: the next key it would make active
		// may be one the earlier ring key opens.
		out, err := g.rekeyIdentity(st, now)
		if err != nil {
			return st, false, err
		}
		return out, !out.IdentityRekey, nil
	}
	var set cloudidentity.KeySet
	if st.IdentityKeys != nil {
		set = st.IdentityKeys.Clone()
	}
	if _, ok := set.Active(); !ok {
		first, err := g.newIdentityKey(now, 0)
		if err != nil {
			return st, false, err
		}
		// An empty set takes it as its only key.
		if set, err = set.Rotate(first, now); err != nil {
			return st, false, err
		}
	} else if next, ok := set.Pending(); ok && (st.IdentityAutoPromote != next.ID || now.Before(time.Unix(0, next.NotBeforeUnixNano))) {
		return st, false, nil
	} else if ok && g.identityPromoteCheck != nil && g.identityPromoteCheck(next.ID) != nil {
		// Its lead has passed, but the check the customer's rotation
		// asks too (CheckIdentityPromote) refuses it, after this pass's
		// read: the active key signs on, and every pass asks again.
		g.status.IdentityPromoteHeld = next.ID
		return st, false, nil
	}
	// Both steps below add one key and drop the retired keys the JWKS no
	// longer lists.
	if len(set.Published(now)) >= cloudidentity.MaxKeys {
		return st, false, nil
	}
	rec, err := g.newIdentityKey(now, g.identityLead)
	if err != nil {
		return st, false, err
	}
	if _, ok := set.Pending(); ok {
		set, err = set.Promote(rec, now)
		st.IdentityAutoPromote = ""
	} else {
		set, err = set.WithPending(rec, now)
	}
	if err != nil {
		return st, false, err
	}
	st.IdentityKeys = &set
	return st, true, nil
}

// rekeyIdentity is the identity keys' part of a ring promote or a
// rolled-back Secret, on st, the rotation about to be written. The earlier
// ring key could open every key in st, so a new next key replaces the one
// st holds (it never signed, so it simply leaves the JWKS), and
// IdentityAutoPromote has the gateways make it active once its lead has
// passed. The active key signs until then: a key that signs before the
// copies of the JWKS hold it would fail every token. A state with no
// identity key gets its first keys instead.
//
// A gateway that cannot do it now (it does not keep the keys, or the set
// is at cloudidentity.MaxKeys with no next key to replace) sets
// IdentityRekey instead, so the rekey is owed in the Secret, not by this
// gateway: the next gateway that keeps the keys and has room does it
// (upkeepIdentity), and clears it in that same write. Two gateways that
// race on it write once; the loser reads the rekeyed state.
func (g *Signer) rekeyIdentity(st State, now time.Time) (State, error) {
	if st.IdentityKeys == nil {
		if g.identityLead == 0 {
			// No key the earlier ring key could open.
			return st, nil
		}
		st, _, err := g.upkeepIdentity(st, now)
		return st, err
	}
	set := st.IdentityKeys.Clone()
	if _, ok := set.Pending(); g.identityLead == 0 || (!ok && len(set.Published(now)) >= cloudidentity.MaxKeys) {
		st.IdentityRekey = true
		return st, nil
	}
	rec, err := g.newIdentityKey(now, g.identityLead)
	if err != nil {
		return State{}, err
	}
	if set, err = set.WithPending(rec, now); err != nil {
		return State{}, err
	}
	st.IdentityKeys, st.IdentityAutoPromote, st.IdentityRekey = &set, rec.ID, false
	return st, nil
}

// newIdentityKey is a new identity key record, made at now: active, or the
// next key from now plus lead when lead is set.
func (g *Signer) newIdentityKey(now time.Time, lead time.Duration) (cloudidentity.KeyRecord, error) {
	gen := g.newRSA
	if gen == nil {
		gen = func() (*rsa.PrivateKey, error) { return cloudidentity.GenerateKey(g.random()) }
	}
	key, err := gen()
	if err != nil {
		return cloudidentity.KeyRecord{}, fmt.Errorf("gateway signer: a new identity key: %w", err)
	}
	// The record holds the DER as it is: the data ring seals it with the
	// whole state (IdentitySeal).
	rec, err := cloudidentity.NewKeyRecord(key, now, func(plain, _ []byte) ([]byte, error) { return slices.Clone(plain), nil })
	if err != nil {
		return cloudidentity.KeyRecord{}, fmt.Errorf("gateway signer: a new identity key: %w", err)
	}
	rec.Seal = IdentitySeal
	if lead > 0 {
		rec.NotBeforeUnixNano = now.Add(lead).UnixNano()
	}
	return rec, nil
}

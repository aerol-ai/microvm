package gatewaysigner

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// The API tokens the gateways made (plans/managed-sandbox-plane.md Phase
// 4i part 3b). On a remote cell a gateway makes each API token: it mints
// the secret, signs the record with the approval key, and writes the
// record to the cell as itself. Before it signs, it adds the token to the
// Secret's made list (AddMade), the Secret first, as for a revoke: every
// token the cell may hold is one the gateways counted.
//
// The count keeps "revoke all" working. A revoke of a made token moves it
// from Made to Revoked, so a revoke never makes the two lists longer
// together. A create adds one, and is refused (ErrCreateLimit) while
//
//	len(Revoked) >= RevokedCreateLimit, or
//	len(Revoked) + len(Made) >= MaxRevoked
//
// so every live token the gateways made can still be revoked. The count is
// the Secret's, never the cell's token list: the cell could hide records
// while creates go on, then serve them again past the bound.
//
// Both lists drop a token PruneGrace after it expires, at the next write
// that changes either one, so they drain by themselves: a made token lives
// at most a year (internal/identity MaxSignedTokenLifetime).

var (
	// ErrCreateLimit: a create while the lists could not take a revoke of
	// every live token the gateways made. Creates start again as listed
	// tokens expire.
	ErrCreateLimit = errors.New("gateway signer: too many revoked and live gateway-made API tokens: token creates stop until some expire")
	// ErrTokenIDTaken: a made token id either list already holds. Mint
	// another.
	ErrTokenIDTaken = errors.New("gateway signer: the API token id is already listed")
	// ErrListFull: a revoke that would take the two lists past MaxListed.
	// Only tokens the made list lost add to them (RevokeToken), so only a
	// run of Secret restores gets here.
	ErrListFull = errors.New("gateway signer: the revoked list is full")
	// ErrTokenUnchecked: a revoke of an id neither list holds, while the
	// gateway could not read the cell's record of it (RevokeToken). Try
	// again once it can.
	ErrTokenUnchecked = errors.New("gateway signer: the API token is in neither list, and this gateway has not read the cell's token list to check it")
	// ErrResetPending: a create while a rolled-back Secret's reset waits
	// for the operator (State.ResetPending). Revokes still work.
	ErrResetPending = errors.New("gateway signer: the signer Secret was put back from an older backup, so the gateways cannot count the API tokens made since: token creates stop until an operator rotates the approval key or acknowledges the reset")
)

// AddMade adds the API token id, which expires at expires (Unix seconds),
// to the Secret's made list as the next generation, and signs with the
// state it wrote. Call it before the token's record is signed. Refused
// with ErrCreateLimit at the bound; ErrResetPending while a rolled-back
// Secret's reset waits for the operator; ErrTokenIDTaken for an id either list
// holds; ErrInvalid for a bad id or an expiry that is past or out of
// range; and, as Revoke refuses them, a Secret the next pass must change
// first.
func (g *Signer) AddMade(ctx context.Context, id string, expires int64) error {
	_, err := g.change(ctx, func(st State, now time.Time) (State, bool, error) {
		return st.addMade(id, expires, now)
	})
	return err
}

// ForgetMade takes id off the made list, for a create the cell refused for
// certain (a name taken, a record it would not store): no record of it
// exists to revoke. Never for a write whose outcome is unknown, since that
// token may exist. An id the list does not hold writes nothing.
func (g *Signer) ForgetMade(ctx context.Context, id string) error {
	_, err := g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		if _, ok := st.Made[id]; !ok {
			return st, false, nil
		}
		next := st.clone()
		delete(next.Made, id)
		return next, true, nil
	})
	return err
}

// RevokeToken is a revoke at a gateway: it lists the API token id as
// revoked, as one change (Revoke). A made token moves from the made list
// at its own expiry, so the two lists stay as long together. A token the
// made list does not hold is listed at known, the expiry of its live,
// signed record that the gateway read (0: none): one made after the
// backup a restored Secret came from. That adds to the two lists, up to
// MaxListed (ErrListFull past it). Anything else writes nothing (listed
// false): a token listed already, or an id with no such record, so no
// caller can fill the list with ids that were never tokens.
//
// checked says the gateway's read could see such a record: its token list
// was current and it could check the record's signature. A gateway that
// just started may not have read either yet, and then known 0 says
// nothing: a lost token would not be listed, while the delete removes its
// record and the caller hears it is gone. So an id in neither list with
// known 0 and no check is ErrTokenUnchecked, and nothing is written.
func (g *Signer) RevokeToken(ctx context.Context, id string, known int64, checked bool) (listed bool, err error) {
	return g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		exp, ok := st.Made[id]
		_, revoked := st.Revoked[id]
		if !ok && !revoked && known <= 0 && !checked {
			return st, false, ErrTokenUnchecked
		}
		if !ok && (revoked || known <= 0) {
			return st, false, nil
		}
		if !ok {
			exp = known
		}
		tag, err := g.revokedTag()
		if err != nil {
			return st, false, err
		}
		return st.addRevoked(map[string]int64{id: exp}, tag)
	})
}

// addMade is s with id in the made list, expiring at expires.
func (s State) addMade(id string, expires int64, now time.Time) (State, bool, error) {
	_, made := s.Made[id]
	_, revoked := s.Revoked[id]
	switch {
	case !identitywire.ValidAPITokenID(id) || expires <= now.Unix() || expires >= MaxRevokedExpiry:
		return s, false, fmt.Errorf("%w: made token %q expiring at %d", ErrInvalid, id, expires)
	case s.ResetPending != 0:
		return s, false, fmt.Errorf("%w (reset at generation %d)", ErrResetPending, s.ResetPending)
	case made || revoked:
		// A revoked id too: a new token under it would be refused at once.
		return s, false, fmt.Errorf("%w: %s", ErrTokenIDTaken, id)
	case len(s.Revoked) >= RevokedCreateLimit || len(s.Revoked)+len(s.Made) >= MaxRevoked:
		return s, false, fmt.Errorf("%w: %d revoked, %d made and live", ErrCreateLimit, len(s.Revoked), len(s.Made))
	}
	next := s.clone()
	if next.Made == nil {
		next.Made = map[string]int64{}
	}
	next.Made[id] = expires
	return next, true, nil
}

// change is one write of the lists (Revoke, AddMade, ForgetMade, AckReset).
// It reads the Secret, drops the tokens PruneGrace past their expiry and,
// PruneGrace after an approval key rotation, the old key's revoked tokens
// (droppedRetired), applies f,
// and writes what f returns as the next generation, then signs with it:
// the Secret first. A lost race reads again, up to syncTries times.
// changed is false when f changed nothing; then nothing is written, and a
// prune alone waits for the next change.
func (g *Signer) change(ctx context.Context, f func(st State, now time.Time) (State, bool, error)) (changed bool, err error) {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	for range syncTries {
		var retry bool
		if changed, retry, err = g.changeLocked(ctx, f); !retry {
			break
		}
	}
	return changed, err
}

// changeLocked reads once and writes at most once. retry is a lost race.
//
// A Secret the next pass must change first is refused with ErrNotSigning,
// to be tried after it: an empty one (the pass writes the first state and
// its reset); one below the generation the cell published, or this
// gateway read or wrote (rolled back: the pass must write a rotation above
// it, and a write here raises the generation: once that reaches the
// floor, the pass no longer sees the rollback and skips the rotation);
// and one sealed
// under another ring key than this gateway's current one. Writing that one
// would seal it under this key with no rotation, and the pass, finding it
// sealed under the current key, would then skip the token keys' rotation
// a ring promote needs.
//
// The rollback check needs the cell's generation, so nothing is written
// until a pass has read the Secret and had word of it (#2119 review
// P2-1). Before that, published is 0: a Secret restored one generation
// behind the cell would take a write at the cell's own generation, the
// pass would then see no rollback, and nodes would merge the two states
// of that one generation (a rotated approval key next to the old one).
// It also waits while this gateway holds no state of its own (have): a
// pass that found the Secret empty or rolled back and could not write the
// replacement dropped what it held, and its next pass, not a write here,
// decides what follows.
func (g *Signer) changeLocked(ctx context.Context, f func(State, time.Time) (State, bool, error)) (changed, retry bool, err error) {
	if !g.have || !g.cellKnown {
		return false, false, fmt.Errorf("%w: no pass has read the signer Secret and had word of the generation the cell holds yet", ErrNotSigning)
	}
	l, err := g.store.Load(ctx)
	if err != nil {
		return false, false, err
	}
	switch {
	case l.Empty:
		return false, false, fmt.Errorf("%w: the signer Secret is empty until the next pass", ErrNotSigning)
	case l.State.Version > StateVersion:
		return false, false, ErrNewerState
	case l.State.Generation < g.floorLocked():
		return false, false, fmt.Errorf("%w: the signer Secret is at generation %d, below %d, which the cell published or this gateway read or wrote, until the next pass", ErrNotSigning, l.State.Generation, g.floorLocked())
	case l.RingKeyID != g.store.ring.CurrentKeyID():
		return false, false, fmt.Errorf("%w: the signer Secret is sealed under ring key %d, not %d, until the next pass", ErrNotSigning, l.RingKeyID, g.store.ring.CurrentKeyID())
	}
	now := g.clock()
	st, _ := l.State.pruned(now).droppedRetired(now)
	next, changed, err := f(st, now)
	if err != nil || !changed {
		return false, false, err
	}
	// Every version 5 state has a root: a change to a state an older build
	// wrote gives it one, so a revoke never waits for a pass.
	if next, _, err = next.withRoot(now, g.random()); err != nil {
		return false, false, err
	}
	next.Version, next.Generation = StateVersion, l.State.Generation+1
	if err := next.Validate(); err != nil {
		return false, false, err
	}
	retry, err = g.write(ctx, l, next, "")
	return err == nil, retry, err
}

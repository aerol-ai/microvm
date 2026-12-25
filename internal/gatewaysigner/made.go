package gatewaysigner

import (
	"context"
	"errors"
	"fmt"
	"maps"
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

// PruneGrace is how long after its expiry a token stays in the made and
// revoked lists. A data node drops a revoked token at its expiry by its
// own clock, so a node whose clock is behind the gateway's still refuses
// the token until it has expired there too.
const PruneGrace = 10 * time.Minute

var (
	// ErrCreateLimit: a create while the lists could not take a revoke of
	// every live token the gateways made. Creates start again as listed
	// tokens expire.
	ErrCreateLimit = errors.New("gateway signer: too many revoked and live gateway-made API tokens: token creates stop until some expire")
	// ErrTokenIDTaken: a made token id either list already holds. Mint
	// another.
	ErrTokenIDTaken = errors.New("gateway signer: the API token id is already listed")
)

// AddMade adds the API token id, which expires at expires (Unix seconds),
// to the Secret's made list as the next generation, and signs with the
// state it wrote. Call it before the token's record is signed. Refused
// with ErrCreateLimit at the bound; ErrTokenIDTaken for an id either list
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

// addMade is s with id in the made list, expiring at expires.
func (s State) addMade(id string, expires int64, now time.Time) (State, bool, error) {
	_, made := s.Made[id]
	_, revoked := s.Revoked[id]
	switch {
	case !identitywire.ValidAPITokenID(id) || expires <= now.Unix() || expires >= MaxRevokedExpiry:
		return s, false, fmt.Errorf("%w: made token %q expiring at %d", ErrInvalid, id, expires)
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

// pruned is s without the tokens that expired PruneGrace or more before
// now. A list with none to drop is shared, not copied.
func (s State) pruned(now time.Time) State {
	cut := now.Add(-PruneGrace).Unix()
	s.Revoked = withoutExpired(s.Revoked, cut)
	s.Made = withoutExpired(s.Made, cut)
	return s
}

// withoutExpired is m without the tokens that expired at cut or before:
// m itself when there are none, else a copy.
func withoutExpired(m map[string]int64, cut int64) map[string]int64 {
	for _, exp := range m {
		if exp <= cut {
			out := maps.Clone(m)
			maps.DeleteFunc(out, func(_ string, exp int64) bool { return exp <= cut })
			return out
		}
	}
	return m
}

// change is one write of the lists (Revoke, AddMade, ForgetMade). It reads
// the Secret, drops the tokens PruneGrace past their expiry, applies f,
// and writes what f returns as the next generation, then signs with it:
// the Secret first. A lost race reads again, up to syncTries times.
// changed is false when f changed nothing; then nothing is written, and a
// prune alone waits for the next change.
func (g *Signer) change(ctx context.Context, f func(st State, now time.Time) (State, bool, error)) (changed bool, err error) {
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
// its reset); one below the generation the cell published (rolled back:
// the pass writes a rotation above it, and a write here would have this
// gateway sign with keys no worker takes until then); and one sealed
// under another ring key than this gateway's current one. Writing that one
// would seal it under this key with no rotation, and the pass, finding it
// sealed under the current key, would then skip the token keys' rotation
// a ring promote needs.
func (g *Signer) changeLocked(ctx context.Context, f func(State, time.Time) (State, bool, error)) (changed, retry bool, err error) {
	l, err := g.store.Load(ctx)
	if err != nil {
		return false, false, err
	}
	switch {
	case l.Empty:
		return false, false, fmt.Errorf("%w: the signer Secret is empty until the next pass", ErrNotSigning)
	case l.State.Version > StateVersion:
		return false, false, ErrNewerState
	case l.State.Generation < g.published:
		return false, false, fmt.Errorf("%w: the signer Secret is at generation %d, below the published %d, until the next pass", ErrNotSigning, l.State.Generation, g.published)
	case l.RingKeyID != g.store.ring.CurrentKeyID():
		return false, false, fmt.Errorf("%w: the signer Secret is sealed under ring key %d, not %d, until the next pass", ErrNotSigning, l.RingKeyID, g.store.ring.CurrentKeyID())
	}
	now := g.clock()
	next, changed, err := f(l.State.pruned(now), now)
	if err != nil || !changed {
		return false, false, err
	}
	next.Version, next.Generation = StateVersion, l.State.Generation+1
	if err := next.Validate(); err != nil {
		return false, false, err
	}
	retry, err = g.write(ctx, l, next, "")
	return err == nil, retry, err
}

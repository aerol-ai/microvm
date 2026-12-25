package gatewaysigner

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// madeState is goodState with an approval key, revoked tokens 0 to
// revoked-1 and made tokens after them, each expiring at exp.
func madeState(revoked, made int, exp int64) State {
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.Revoked, st.Made = map[string]int64{}, map[string]int64{}
	for i := range revoked + made {
		list := st.Revoked
		if i >= revoked {
			list = st.Made
		}
		list[testID(i)] = exp
	}
	return st
}

// A create adds one made token. It is refused for a bad id or expiry, for
// an id either list holds, and at the create cap: the revoked list at
// RevokedCreateLimit, or the two lists together at MaxRevoked. One below
// each edge still takes it.
func TestAddMade(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	exp := now.Unix() + 3600
	base := madeState(1, 1, exp)
	fresh := testID(99_999)
	for name, tc := range map[string]struct {
		st   State
		id   string
		exp  int64
		want error
	}{
		"a new token":                     {base, fresh, exp, nil},
		"not a token id":                  {base, "tok_x", exp, ErrInvalid},
		"expired at once":                 {base, fresh, now.Unix(), ErrInvalid},
		"expiring in 2262":                {base, fresh, MaxRevokedExpiry, ErrInvalid},
		"made already":                    {base, testID(1), exp, ErrTokenIDTaken},
		"revoked already":                 {base, testID(0), exp, ErrTokenIDTaken},
		"revoked at the create limit":     {madeState(RevokedCreateLimit, 0, exp), fresh, exp, ErrCreateLimit},
		"revoked one below the limit":     {madeState(RevokedCreateLimit-1, 0, exp), fresh, exp, nil},
		"the two lists at the bound":      {madeState(1, MaxRevoked-1, exp), fresh, exp, ErrCreateLimit},
		"the two lists one below the cap": {madeState(RevokedCreateLimit-1, MaxRevoked-RevokedCreateLimit, exp), fresh, exp, nil},
	} {
		before := len(tc.st.Made)
		next, changed, err := tc.st.addMade(tc.id, tc.exp, now)
		if !errors.Is(err, tc.want) || changed != (tc.want == nil) {
			t.Errorf("%s: %v, %v", name, changed, err)
			continue
		}
		if len(tc.st.Made) != before {
			t.Errorf("%s: the state it came from changed", name)
		}
		if tc.want != nil {
			continue
		}
		if next.Made[tc.id] != tc.exp || len(next.Made) != before+1 || next.RevokedHead() != tc.st.RevokedHead() {
			t.Errorf("%s: made %d, %d tokens, head %+v", name, next.Made[tc.id], len(next.Made), next.RevokedHead())
		}
		if err := next.Validate(); err != nil {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
	// A state with no made list yet gets one.
	if next, changed, err := goodState().addMade(fresh, exp, now); err != nil || !changed || next.Made[fresh] != exp {
		t.Fatalf("no made list yet: %+v, %v, %v", next.Made, changed, err)
	}
}

// AddMade writes the made token to the Secret as the next generation, and
// the gateway signs with what it wrote. It moves no revoked version, so a
// create sends no list. The refusals write nothing. ForgetMade takes a
// token off, and writes nothing for one the list does not hold. A revoke
// of a made token moves it to the revoked list at its made expiry, so the
// two lists together stay as long. A token past its expiry leaves at the
// next change.
func TestSignerAddMade(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	exp := clock.now().Unix() + 3600
	if err := g.AddMade(ctx, testID(1), exp); !errors.Is(err, ErrNotSigning) || f.writes() != 0 {
		t.Fatalf("an empty Secret: %v, %d writes", err, f.writes())
	}
	mustSync(t, g, 0, true)
	load := func() State {
		t.Helper()
		l, err := gateway(t, f, ring).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return l.State
	}
	w := f.writes()
	if err := g.AddMade(ctx, testID(1), exp); err != nil || f.writes() != w+1 {
		t.Fatalf("AddMade = %v, %d writes", err, f.writes()-w)
	}
	got := load()
	if got.Version != StateVersion || got.Generation != 2 || got.Made[testID(1)] != exp || got.RevokedHead() != (RevokedMark{}) {
		t.Fatalf("the Secret after a create: %+v", got)
	}
	if st := g.Status(); st.Generation != 2 || !st.Signing {
		t.Fatalf("the gateway does not sign with what it wrote: %+v", st)
	}
	if l, err := g.RevokedSince(&RevokedMark{}); err != nil || l.Signed != nil {
		t.Fatalf("a create sent a revoked list: %+v, %v", l, err)
	}
	for name, tc := range map[string]struct {
		id   string
		exp  int64
		code int
		want error
	}{
		"made already":  {testID(1), exp, 0, ErrTokenIDTaken},
		"expired":       {testID(2), clock.now().Unix(), 0, ErrInvalid},
		"a failed read": {testID(2), exp, http.StatusForbidden, ErrDenied},
	} {
		w := f.writes()
		f.set(func(f *fakeAPI) { f.code = tc.code })
		if err := g.AddMade(ctx, tc.id, tc.exp); !errors.Is(err, tc.want) || f.writes() != w {
			t.Errorf("%s: %v, %d writes", name, err, f.writes()-w)
		}
	}
	f.set(func(f *fakeAPI) { f.code = 0 })
	// Another gateway writes between this one's read and its write.
	raced := false
	f.set(func(f *fakeAPI) {
		f.onPut = func() {
			if !raced {
				raced = true
				f.version++
			}
		}
	})
	if err := g.AddMade(ctx, testID(2), exp); err != nil || !raced || load().Made[testID(2)] != exp {
		t.Fatalf("after a lost race: %v, raced %v", err, raced)
	}
	f.set(func(f *fakeAPI) { f.onPut = nil })
	w = f.writes()
	if err := g.ForgetMade(ctx, testID(9)); err != nil || f.writes() != w {
		t.Fatalf("ForgetMade of a token not made: %v, %d writes", err, f.writes()-w)
	}
	if err := g.ForgetMade(ctx, testID(2)); err != nil || f.writes() != w+1 {
		t.Fatalf("ForgetMade = %v, %d writes", err, f.writes()-w)
	}
	if got := load(); !reflect.DeepEqual(got.Made, map[string]int64{testID(1): exp}) {
		t.Fatalf("made after ForgetMade = %v", got.Made)
	}
	// A revoke asked with an earlier expiry lists the made one.
	if changed, err := g.Revoke(ctx, map[string]int64{testID(1): exp - 100}); err != nil || !changed {
		t.Fatalf("a revoke of a made token: %v, %v", changed, err)
	}
	if got := load(); len(got.Made) != 0 || got.Revoked[testID(1)] != exp {
		t.Fatalf("after the revoke: made %v, revoked %v", got.Made, got.Revoked)
	}
	// A short-lived token, then a later create past its expiry and the
	// grace: it is gone from both lists' count.
	if err := g.AddMade(ctx, testID(3), clock.now().Unix()+60); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute + PruneGrace - time.Second)
	if err := g.AddMade(ctx, testID(4), exp); err != nil || load().Made[testID(3)] == 0 {
		t.Fatalf("pruned within the grace: %v, %v", err, load().Made)
	}
	clock.add(time.Hour)
	if err := g.AddMade(ctx, testID(5), clock.now().Unix()+3600); err != nil {
		t.Fatal(err)
	}
	if got := load(); got.Made[testID(3)] != 0 || got.Made[testID(4)] != 0 || got.Revoked[testID(1)] != 0 || got.Made[testID(5)] == 0 {
		t.Fatalf("expired tokens kept: made %v, revoked %v", got.Made, got.Revoked)
	}
}

// A revoke at a gateway (RevokeToken) lists a made token at its own
// expiry, whatever expiry the caller read, as one change. A token the made
// list lost is listed at the expiry of its record (known). Nothing is
// written for a token listed already, past its expiry, or with no made
// entry and no record. With no entropy for the change's tag it writes
// nothing either.
func TestSignerRevokeToken(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	exp := clock.now().Unix() + 3600
	for _, id := range []string{testID(1), testID(2)} {
		if err := g.AddMade(ctx, id, exp); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.AddMade(ctx, testID(3), clock.now().Unix()+60); err != nil {
		t.Fatal(err)
	}
	load := func() State {
		t.Helper()
		l, err := gateway(t, f, ring).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return l.State
	}
	w, head := f.writes(), load().RevokedHead()
	if listed, err := g.RevokeToken(ctx, testID(1), exp+999, true); err != nil || !listed || f.writes() != w+1 {
		t.Fatalf("a made token: %v, %v, %d writes", listed, err, f.writes()-w)
	}
	got := load()
	if got.Revoked[testID(1)] != exp || got.Made[testID(1)] != 0 || got.RevokedHead().Version != head.Version+1 {
		t.Fatalf("after the revoke: revoked %v, made %v, head %+v", got.Revoked, got.Made, got.RevokedHead())
	}
	if l, err := g.RevokedSince(&head); err != nil || len(l.Revoked) != 1 || l.Revoked[testID(1)] != exp || l.Signed == nil {
		t.Fatalf("the change readers get: %+v, %v", l, err)
	}
	// A token the made list lost (a Secret restore) is listed at its
	// record's expiry.
	lost := testID(7)
	if listed, err := g.RevokeToken(ctx, lost, exp+60, true); err != nil || !listed || load().Revoked[lost] != exp+60 {
		t.Fatalf("a lost token: %v, %v, revoked %v", listed, err, load().Revoked)
	}
	clock.add(time.Minute + PruneGrace)
	// A gateway that could not check (its token list not read yet) has
	// no word on an id in neither list: that one is refused, never taken
	// as "no record". A listed one needs no check.
	for name, tc := range map[string]struct {
		id      string
		known   int64
		checked bool
		want    error
	}{
		"listed already":                      {testID(1), exp + 500, true, nil},
		"a lost token again":                  {lost, exp + 60, true, nil},
		"no made entry, no record":            {testID(9), 0, true, nil},
		"past its expiry":                     {testID(3), 0, true, nil},
		"a malformed id, no record":           {"tok_", 0, true, nil},
		"listed already, not checked":         {testID(1), 0, false, nil},
		"no made entry, not checked":          {testID(9), 0, false, ErrTokenUnchecked},
		"past its expiry, not checked":        {testID(3), 0, false, ErrTokenUnchecked},
		"a record read, the list stale since": {lost, exp + 60, false, nil},
	} {
		w := f.writes()
		if listed, err := g.RevokeToken(ctx, tc.id, tc.known, tc.checked); !errors.Is(err, tc.want) || listed || f.writes() != w {
			t.Errorf("%s: %v, %v, %d writes", name, listed, err, f.writes()-w)
		}
	}
	// A record read while the list was stale is still a record: a lost
	// token is listed at its expiry, checked or not.
	if listed, err := g.RevokeToken(ctx, testID(8), exp+60, false); err != nil || !listed || load().Revoked[testID(8)] != exp+60 {
		t.Fatalf("a lost token, not checked: %v, %v", listed, err)
	}
	g.rand = bytes.NewReader(nil)
	w = f.writes()
	if listed, err := g.RevokeToken(ctx, testID(2), 0, true); err == nil || listed || f.writes() != w || load().Made[testID(2)] != exp {
		t.Fatalf("no entropy: %v, %v, %d writes", listed, err, f.writes()-w)
	}
	g.rand = nil
	f.set(func(f *fakeAPI) { f.code = http.StatusForbidden })
	if _, err := g.RevokeToken(ctx, testID(2), 0, true); !errors.Is(err, ErrDenied) {
		t.Fatalf("a failed read: %v", err)
	}
	f.set(func(f *fakeAPI) { f.code = 0 })
	// A made token is listed with no check: the made list holds it.
	if listed, err := g.RevokeToken(ctx, testID(2), 0, false); err != nil || !listed || load().Revoked[testID(2)] != exp {
		t.Fatalf("after the read works again: %v, %v", listed, err)
	}
}

// #2099 P3-42 (the reviewer's probe): a Secret restored from a backup
// keeps the approval key but forgets the tokens made after the backup.
// Creates then refill the lists to MaxRevoked. A revoke of a lost token,
// listed at its record's expiry, still fits, and so does one revoke of
// every made token with it.
func TestSignerRevokeAfterARestore(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	exp := clock.now().Unix() + 3600
	revoked := RevokedCreateLimit - 1
	backup, _, err := Seal(ring, "aerolvm/t-gateway-signer", madeState(revoked, MaxRevoked-revoked-3, exp))
	if err != nil {
		t.Fatal(err)
	}
	set := func(b []byte) {
		f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(b)} })
	}
	set(backup)
	mustSync(t, g, 4, true)
	lost := []string{testID(30_000), testID(30_001), testID(30_002)}
	for _, id := range lost {
		if err := g.AddMade(ctx, id, exp); err != nil {
			t.Fatal(err)
		}
	}
	mustSync(t, g, 7, true)
	set(backup)
	mustSync(t, g, 7, true)
	// The lost tokens still work and no list holds them: creates wait for
	// the operator, who here acknowledges the reset (reset.go).
	pending, err := g.ResetPending()
	if err != nil || pending != 8 {
		t.Fatalf("the reset pending: %d, %v", pending, err)
	}
	w := f.writes()
	if err := g.AddMade(ctx, testID(30_100), exp); !errors.Is(err, ErrResetPending) || f.writes() != w {
		t.Fatalf("a create while the reset waits: %v, %d writes", err, f.writes()-w)
	}
	if a, err := g.AckReset(ctx, pending); err != nil || !a.Acked || a.Pending != 0 || f.writes() != w+1 {
		t.Fatalf("the acknowledgement: %+v, %v, %d writes", a, err, f.writes()-w)
	}
	for _, id := range []string{testID(30_100), testID(30_101), testID(30_102)} {
		if err := g.AddMade(ctx, id, exp); err != nil {
			t.Fatalf("a create after the restore: %v", err)
		}
	}
	if err := g.AddMade(ctx, testID(30_103), exp); !errors.Is(err, ErrCreateLimit) {
		t.Fatalf("creates past the bound after the restore: %v", err)
	}
	if listed, err := g.RevokeToken(ctx, lost[0], exp, true); err != nil || !listed {
		t.Fatalf("a revoke of a lost token at the bound: %v, %v", listed, err)
	}
	g.mu.Lock()
	all := maps.Clone(g.loaded.State.Made)
	g.mu.Unlock()
	all[lost[1]] = exp
	if changed, err := g.Revoke(ctx, all); err != nil || !changed {
		t.Fatalf("one revoke of every made token and a lost one: %v, %v", changed, err)
	}
	l, err := gateway(t, f, ring).Load(ctx)
	if err != nil || len(l.State.Made) != 0 || len(l.State.Revoked) != MaxRevoked+2 {
		t.Fatalf("after the revokes: %d made, %d revoked, %v", len(l.State.Made), len(l.State.Revoked), err)
	}
	// Readers get the whole list, signed, past MaxRevoked too.
	if got, err := g.RevokedSince(nil); err != nil || len(got.Revoked) != MaxRevoked+2 || got.Signed == nil {
		t.Fatalf("the full list readers get: %d tokens, %v", len(got.Revoked), err)
	}
}

// P2-2: at the create cap every live made token can still be revoked,
// one by one or all at once, and each revoke writes. Creates stay
// refused, and write nothing.
func TestSignerRevokeAllAtTheBound(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	exp := clock.now().Unix() + 3600
	revoked := RevokedCreateLimit - 1
	st := madeState(revoked, MaxRevoked-revoked, exp)
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	w := f.writes()
	if err := g.AddMade(ctx, testID(MaxRevoked), exp); !errors.Is(err, ErrCreateLimit) || f.writes() != w {
		t.Fatalf("a create at the bound: %v, %d writes", err, f.writes()-w)
	}
	if changed, err := g.Revoke(ctx, map[string]int64{testID(revoked): exp}); err != nil || !changed || f.writes() != w+1 {
		t.Fatalf("one made token at the bound: %v, %v", changed, err)
	}
	all := maps.Clone(st.Made)
	delete(all, testID(revoked))
	if changed, err := g.Revoke(ctx, all); err != nil || !changed || f.writes() != w+2 {
		t.Fatalf("every made token at the bound: %v, %v", changed, err)
	}
	l, err := gateway(t, f, ring).Load(ctx)
	if err != nil || len(l.State.Made) != 0 || len(l.State.Revoked) != MaxRevoked {
		t.Fatalf("after revoke all: %d made, %d revoked, %v", len(l.State.Made), len(l.State.Revoked), err)
	}
	if err := g.AddMade(ctx, testID(MaxRevoked), exp); !errors.Is(err, ErrCreateLimit) {
		t.Fatalf("a create after revoke all: %v", err)
	}
	// With no revoke since, a create drops the dead entries before it
	// checks the limit (#2088 review): once they are PruneGrace past their
	// expiry, creates start again.
	clock.add(time.Hour + PruneGrace)
	if err := g.AddMade(ctx, testID(MaxRevoked), clock.now().Unix()+3600); err != nil {
		t.Fatalf("a create once the listed tokens expired: %v", err)
	}
	if l, err := gateway(t, f, ring).Load(ctx); err != nil || len(l.State.Revoked) != 0 || len(l.State.Made) != 1 {
		t.Fatalf("after the create: %d revoked, %d made, %v", len(l.State.Revoked), len(l.State.Made), err)
	}
}

// The cell's cap on live signed records (internal/cluster
// MaxLiveSignedTokens, #2099 review P3-19) is the gateways' own bound on
// made and revoked tokens. Below it, the cell would refuse creates the
// gateways count as room; above it, a Secret restore's lost count could
// grow the cell past what the gateways can list.
func TestCellCapMatchesTheGatewaysBound(t *testing.T) {
	if cluster.MaxLiveSignedTokens != MaxRevoked {
		t.Fatalf("the cell caps live signed tokens at %d, the gateways at %d", cluster.MaxLiveSignedTokens, MaxRevoked)
	}
}

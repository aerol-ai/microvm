package gatewaysigner

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"testing"
	"time"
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

// A token leaves both lists PruneGrace after its expiry, not before. A
// list with nothing to drop is the same map, not a copy.
func TestPruned(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	cut := now.Add(-PruneGrace).Unix()
	st := goodState()
	st.Revoked = map[string]int64{testID(0): cut, testID(1): cut + 1}
	st.Made = map[string]int64{testID(2): cut, testID(3): cut + 1}
	got := st.pruned(now)
	if !reflect.DeepEqual(got.Revoked, map[string]int64{testID(1): cut + 1}) || !reflect.DeepEqual(got.Made, map[string]int64{testID(3): cut + 1}) {
		t.Fatalf("pruned = %v, %v", got.Revoked, got.Made)
	}
	if len(st.Revoked) != 2 || len(st.Made) != 2 {
		t.Fatalf("the state it came from changed: %v, %v", st.Revoked, st.Made)
	}
	kept := got.pruned(now)
	if reflect.ValueOf(kept.Revoked).UnsafePointer() != reflect.ValueOf(got.Revoked).UnsafePointer() ||
		reflect.ValueOf(kept.Made).UnsafePointer() != reflect.ValueOf(got.Made).UnsafePointer() {
		t.Fatal("a list with nothing to drop was copied")
	}
	if empty := goodState().pruned(now); empty.Revoked != nil || empty.Made != nil {
		t.Fatalf("no lists = %v, %v", empty.Revoked, empty.Made)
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
}

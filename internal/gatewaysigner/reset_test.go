package gatewaysigner

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// secretCopy and restore stand for a backup of the fake Secret and a
// restore of it.
func secretCopy(f *fakeAPI) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.data)
}

func restore(f *fakeAPI, b map[string]any) {
	f.set(func(f *fakeAPI) { f.data = maps.Clone(b) })
}

// Design 21c and #2099 review P3-42: a rolled-back Secret keeps the
// approval key, so creates wait until the operator rotates it or
// acknowledges that one reset. A wipe makes a new key and waits for
// nothing. Revokes never wait.
func TestSignerResetPending(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	exp := clock.now().Unix() + 3600
	if _, err := g.ResetPending(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("ResetPending before a read: %v", err)
	}
	// A wiped Secret under a cell at generation 5.
	if st := mustSync(t, g, 5, true); st.Reset != ResetWiped || st.ResetPending != 0 {
		t.Fatalf("a wipe: %+v", st)
	}
	if err := g.AddMade(ctx, testID(1), exp); err != nil {
		t.Fatalf("a create after a wipe: %v", err)
	}
	backup := secretCopy(f)
	if err := g.AddMade(ctx, testID(2), exp); err != nil {
		t.Fatal(err)
	}
	// The Secret put back from the backup, one write behind the cell.
	restore(f, backup)
	st := mustSync(t, g, stored(t, f, ring).Generation+1, true)
	reset := stored(t, f, ring).Generation
	if st.Reset != ResetRolledBack || st.ResetPending != reset {
		t.Fatalf("a rollback: %+v, want pending %d", st, reset)
	}
	if p, err := g.ResetPending(); err != nil || p != reset {
		t.Fatalf("ResetPending = %d, %v", p, err)
	}
	w := f.writes()
	if err := g.AddMade(ctx, testID(3), exp); !errors.Is(err, ErrResetPending) || f.writes() != w {
		t.Fatalf("a create while the reset waits: %v, %d writes", err, f.writes()-w)
	}
	// testID(2), made after the backup, is in neither list: its revoke
	// still writes.
	if listed, err := g.RevokeToken(ctx, testID(2), exp, true); err != nil || !listed || f.writes() != w+1 {
		t.Fatalf("a revoke while the reset waits: %v, %v", listed, err)
	}
	w = f.writes()
	for name, tc := range map[string]struct {
		gen  uint64
		err  error
		want ResetAck
	}{
		"no reset named":      {gen: 0, err: ErrInvalid},
		"an earlier one":      {gen: reset - 1, want: ResetAck{Pending: reset, Generation: reset + 1}},
		"one not written yet": {gen: reset + 9, want: ResetAck{Pending: reset, Generation: reset + 1}},
	} {
		if got, err := g.AckReset(ctx, tc.gen); !errors.Is(err, tc.err) || got != tc.want || f.writes() != w {
			t.Errorf("%s: %+v, %v, %d writes", name, got, err, f.writes()-w)
		}
	}
	// A read gone stale acknowledges nothing: the Secret may have moved.
	clock.add(FreshFor + time.Second)
	if _, err := g.AckReset(ctx, reset); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("an acknowledgement on a stale read: %v, %d writes", err, f.writes()-w)
	}
	mustSync(t, g, reset, true)
	if got, err := g.AckReset(ctx, reset); err != nil || got != (ResetAck{Acked: true, Generation: reset + 2}) || f.writes() != w+1 {
		t.Fatalf("the acknowledgement: %+v, %v, %d writes", got, err, f.writes()-w)
	}
	if stored(t, f, ring).ResetPending != 0 || g.Status().ResetPending != 0 {
		t.Fatal("the reset is still pending")
	}
	// Sent again: nothing pending, nothing written.
	if got, err := g.AckReset(ctx, reset); err != nil || got != (ResetAck{Generation: reset + 2}) || f.writes() != w+1 {
		t.Fatalf("the acknowledgement again: %+v, %v, %d writes", got, err, f.writes()-w)
	}
	if err := g.AddMade(ctx, testID(3), exp); err != nil {
		t.Fatalf("a create after the acknowledgement: %v", err)
	}

	// A second rollback: an acknowledgement of the first clears nothing,
	// and a rotation clears it.
	backup = secretCopy(f)
	if err := g.AddMade(ctx, testID(4), exp); err != nil {
		t.Fatal(err)
	}
	restore(f, backup)
	mustSync(t, g, stored(t, f, ring).Generation+1, true)
	second := stored(t, f, ring).Generation
	w = f.writes()
	if got, err := g.AckReset(ctx, reset); err != nil || got.Acked || got.Pending != second || f.writes() != w {
		t.Fatalf("the first reset's acknowledgement after a second: %+v, %v", got, err)
	}
	old, _, err := g.ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := g.RotateApprovalKey(ctx, old, IdentityRekey{}); err != nil || !out.Rotated {
		t.Fatalf("a rotation: %+v, %v", out, err)
	}
	if after := stored(t, f, ring); after.ResetPending != 0 || after.Made != nil {
		t.Fatalf("after the rotation: pending %d, made %v", after.ResetPending, after.Made)
	}
	if err := g.AddMade(ctx, testID(5), exp); err != nil {
		t.Fatalf("a create after the rotation: %v", err)
	}
}

// droppedRetired drops the tokens listed before an approval-key rotation
// only PruneGrace after it, only from a state that serves no approval key
// made before it, and keeps every token a change after it added.
func TestDroppedRetired(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	exp := now.Unix() + 3600
	// Two tokens listed before the rotation, at version 2 (tag 2).
	before := mustAdd(t, mustAdd(t, revokedState(nil), map[string]int64{testID(1): exp}, 1), map[string]int64{testID(2): exp}, 2)
	rotated := func(st State, at time.Time) State {
		st = st.clone()
		st.Generation = 10
		st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 10, Seed: key(20), Created: at.Unix()}}
		st.ApprovalRotated = &ApprovalRotated{Generation: 10, At: at.Unix(), Revoked: st.RevokedHead()}
		return st
	}
	at := now.Add(-PruneGrace)
	base := rotated(before, at)
	// One more after the rotation.
	after := mustAdd(t, base, map[string]int64{testID(3): exp}, 3)
	only3 := map[string]int64{testID(3): exp}
	for name, tc := range map[string]struct {
		st      State
		dropped bool
		want    map[string]int64
	}{
		"no rotation": {st: before, want: before.Revoked},
		"a rotation not PruneGrace old": {st: rotated(before, now.Add(-PruneGrace+time.Second)),
			want: before.Revoked},
		"PruneGrace old, nothing revoked since": {st: base, dropped: true},
		"a revoke since stays":                  {st: after, dropped: true, want: only3},
		"an approval key from before the rotation still in the state": {st: func() State {
			st := after.clone()
			st.ApprovalKeys = append([]ApprovalKey{{ID: TokenKeyIDBit | 9, Seed: key(21), Created: 1, NotAfter: now.Unix() + 60}}, st.ApprovalKeys...)
			return st
		}(), want: after.Revoked},
		"a log that no longer reaches the rotation": {st: func() State {
			st := after.clone()
			st.RevokedLog = st.RevokedLog[len(st.RevokedLog)-1:]
			st.RevokedLog[0].IDs = nil
			return st
		}(), want: after.Revoked},
		"a rotation before any change, none since": {st: func() State {
			st := rotated(revokedState(map[string]int64{testID(1): exp}), at)
			return st
		}(), dropped: true},
		"a rotation before any change, one since": {st: func() State {
			st := rotated(revokedState(map[string]int64{testID(1): exp}), at)
			return mustAdd(t, st, map[string]int64{testID(3): exp}, 3)
		}(), want: map[string]int64{testID(1): exp, testID(3): exp}},
	} {
		if err := tc.st.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, dropped := tc.st.droppedRetired(now)
		if dropped != tc.dropped || !maps.Equal(got.Revoked, tc.want) {
			t.Errorf("%s: dropped %v, revoked %v; want %v, %v", name, dropped, got.Revoked, tc.dropped, tc.want)
		}
		if dropped && (got.ApprovalRotated != nil || got.RevokedHead() != tc.st.RevokedHead() || got.Validate() != nil) {
			t.Errorf("%s: after the drop: rotation %+v, head %v", name, got.ApprovalRotated, got.RevokedHead())
		}
		if !dropped && got.ApprovalRotated != tc.st.ApprovalRotated {
			t.Errorf("%s: the rotation mark changed with no drop", name)
		}
	}
}

// #2119 review P3-52: the Secret must stay above what this gateway read or
// wrote, not only above what its last pass saw published. A Secret put
// back, between passes, to the generation that pass read takes no write
// (a second rotation there would make the first one's generation again,
// with another key under the same id), and the next pass resets it above
// the gateway's own write even while the cell is still a generation
// behind.
func TestSignerFloorHoldsItsOwnWrites(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	ctx := context.Background()
	exp := clock.now().Unix() + 3600
	mustSync(t, g, 0, true)
	mustSync(t, g, 1, true)
	backup := stored(t, f, ring)
	k1, _ := backup.CurrentApproval()
	first, err := g.RotateApprovalKey(ctx, k1.ID, IdentityRekey{})
	if err != nil || !first.Rotated || first.Generation != 2 {
		t.Fatalf("the first rotation: %+v, %v", first, err)
	}
	put(t, f, ring, backup)
	// Past the identity lead, so an identity rotation would land if
	// nothing stopped it.
	clock.add(testLead + time.Minute)
	w := f.writes()
	for name, write := range map[string]func() error{
		"a rotation naming the restored key": func() error { _, err := g.RotateApprovalKey(ctx, k1.ID, IdentityRekey{}); return err },
		"an identity rotation":               func() error { _, _, err := g.RotateIdentity(ctx, ""); return err },
		"an identity call naming another key": func() error {
			_, _, err := g.RotateIdentity(ctx, "not-the-active-key")
			return err
		},
		"a create":           func() error { return g.AddMade(ctx, testID(1), exp) },
		"a revoke":           func() error { _, err := g.Revoke(ctx, map[string]int64{testID(2): exp}); return err },
		"an acknowledgement": func() error { _, err := g.AckReset(ctx, 1); return err },
	} {
		if err := write(); !errors.Is(err, ErrNotSigning) || f.writes() != w {
			t.Errorf("%s over the restored Secret: %v, %d writes", name, err, f.writes()-w)
		}
	}
	// None of them took the restored state: the gateway still serves its
	// own write.
	if gen, _, err := g.Entries(); err != nil || gen != first.Generation {
		t.Fatalf("the gateway serves generation %d (%v), want its own %d", gen, err, first.Generation)
	}
	// The cell has not heard of generation 2 yet: the pass still resets.
	st := mustSync(t, g, 1, true)
	after := stored(t, f, ring)
	if st.Reset != ResetRolledBack || after.Generation != first.Generation+1 || after.ResetPending != after.Generation {
		t.Fatalf("the next pass: %+v; the Secret at %d, pending %d", st, after.Generation, after.ResetPending)
	}
	if k, _ := after.Current(); k.ID != TokenKeyIDBit|uint32(after.Generation) {
		t.Fatalf("the reset's token key %d", k.ID)
	}
}

// The answers a gateway serves across a rotation (the coordinator's rule
// for 3b-4b): the old approval key goes at the rotation, and its revoked
// tokens leave the list only PruneGrace after it, at a pass or a change.
// In every answer, the old key served means its revoked tokens are listed
// with it; one Feed call reads both from one state. A token revoked after
// the rotation stays.
func TestFeedNeverServesTheOldKeyWithoutItsList(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	old, _, err := g.ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	exp := clock.now().Unix() + 24*3600
	for i := 1; i <= 2; i++ {
		if err := g.AddMade(ctx, testID(i), exp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.RevokeToken(ctx, testID(1), 0, true); err != nil {
		t.Fatal(err)
	}
	var rotatedAt time.Time
	pass := func() { mustSync(t, g, 0, true) }
	for _, step := range []struct {
		name string
		do   func()
		// oldKey: the old approval key is served; oldListed: its revoked
		// token is listed; newListed: the token revoked after the
		// rotation is listed.
		oldKey, oldListed, newListed bool
	}{
		{"before the rotation", func() {}, true, true, false},
		{"the rotation", func() {
			rotatedAt = clock.now()
			if out, err := g.RotateApprovalKey(ctx, old, IdentityRekey{}); err != nil || !out.Rotated {
				t.Fatalf("the rotation: %+v, %v", out, err)
			}
		}, false, true, false},
		{"a token of the new key revoked", func() {
			if err := g.AddMade(ctx, testID(4), exp); err != nil {
				t.Fatal(err)
			}
			if listed, err := g.RevokeToken(ctx, testID(4), 0, true); err != nil || !listed {
				t.Fatalf("the revoke: %v, %v", listed, err)
			}
		}, false, true, true},
		{"a pass a minute on", func() { clock.add(time.Minute); pass() }, false, true, true},
		{"a pass just inside the grace", func() { clock.add(rotatedAt.Add(PruneGrace - time.Second).Sub(clock.now())); pass() }, false, true, true},
		{"a pass at its end", func() { clock.add(time.Second); pass() }, false, false, true},
		{"a later pass", func() { clock.add(time.Minute); pass() }, false, false, true},
	} {
		step.do()
		_, entries, l, err := g.Feed(nil)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		_, oldKey := entriesOf(t, ring, entries, signedkey.UseApproval)[old]
		_, oldListed := l.Revoked[testID(1)]
		_, newListed := l.Revoked[testID(4)]
		if oldKey && !oldListed {
			t.Fatalf("%s: the old key is served without its revoked token", step.name)
		}
		if oldKey != step.oldKey || oldListed != step.oldListed || newListed != step.newListed {
			t.Errorf("%s: old key %v, its token listed %v, the new token listed %v; want %v, %v, %v",
				step.name, oldKey, oldListed, newListed, step.oldKey, step.oldListed, step.newListed)
		}
	}
	if st := stored(t, f, ring); st.ApprovalRotated != nil {
		t.Fatalf("the rotation mark stays after the drop: %+v", st.ApprovalRotated)
	}
}

// A write past the grace drops the old key's tokens too, as it drops
// expired ones (changeLocked), so a create never writes back a list the
// pass would shrink. A write inside the grace keeps them.
func TestChangeDropsTheOldKeysList(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	old, _, err := g.ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	exp := clock.now().Unix() + 24*3600
	if err := g.AddMade(ctx, testID(1), exp); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RevokeToken(ctx, testID(1), 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RotateApprovalKey(ctx, old, IdentityRekey{}); err != nil {
		t.Fatal(err)
	}
	// The last pass inside the grace, then a create just past it.
	clock.add(PruneGrace - time.Second)
	mustSync(t, g, 0, true)
	if err := g.AddMade(ctx, testID(2), exp); err != nil {
		t.Fatal(err)
	}
	if _, listed := stored(t, f, ring).Revoked[testID(1)]; !listed {
		t.Fatal("a create inside the grace dropped the old key's token")
	}
	clock.add(time.Second)
	if err := g.AddMade(ctx, testID(3), exp); err != nil {
		t.Fatal(err)
	}
	st := stored(t, f, ring)
	if _, listed := st.Revoked[testID(1)]; listed || st.ApprovalRotated != nil {
		t.Fatalf("a create past the grace kept the old key's token: %v, %+v", st.Revoked, st.ApprovalRotated)
	}
	if len(st.Made) != 2 {
		t.Fatalf("the create was lost: made %v", st.Made)
	}
}

package identity

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// The tombstone tests (#2044): a copy that applied a token's delete
// answers a peer's forward of that token with 401, even when it cannot
// reach a server. Before, a catch-up poll that failed made it a 503. The
// poll still runs, so an id that comes back (a renewal successor made
// again) is found.

// TestTokenAuthenticatorTombstone is the window from #2044. The token is
// revoked. The first node, still behind the revoke, takes it and forwards
// the call here. This copy already applied the delete, and the server tier
// cannot be reached for the catch-up. The answer is 401, not 503. A
// delete of a row this copy never held may be a renewal successor's, whose
// id can come back, so that one stays 503. Every other answer is the one
// it was before.
func TestTokenAuthenticatorTombstone(t *testing.T) {
	cases := []struct {
		name string
		// seen: this copy applied the delete. never: the token was never
		// made at all. between: made and revoked between two polls, so
		// this copy applied a delete of a row it never held.
		seen, never, between bool
		forwarded            bool
		down                 bool
		// skipped: a page walk is due, so the catch-up poll is skipped.
		skipped bool
		// expired: MaxStale passed since this copy applied the delete,
		// and later polls kept the copy fresh.
		expired   bool
		wantStale bool
		polls     int64
		want      catchUpCounts
	}{
		{name: "the #2044 window: revoked, applied here, the server tier down: 401, not 503", seen: true, forwarded: true, down: true, polls: 1, want: catchUpCounts{errs: 1, tombstoned: 1}},
		{name: "revoked, applied here, the server tier up: the poll, then the same 401", seen: true, forwarded: true, polls: 1, want: catchUpCounts{ok: 1, unknown: 1}},
		{name: "revoked, applied here, a direct call: the same 401 as before", seen: true},
		{name: "revoked, applied here, the poll skipped for a page walk: the same 401", seen: true, forwarded: true, skipped: true, want: catchUpCounts{skipped: 1, tombstoned: 1}},
		{name: "never made, the server tier down: still 503 to retry", never: true, forwarded: true, down: true, wantStale: true, polls: 1, want: catchUpCounts{errs: 1, unchecked: 1}},
		{name: "never held here (made and revoked between two polls), the server tier down: 503, as it may be a renewal successor", between: true, forwarded: true, down: true, wantStale: true, polls: 1, want: catchUpCounts{errs: 1, unchecked: 1}},
		{name: "a tombstone past MaxStale is gone: the catch-up as before", seen: true, forwarded: true, down: true, expired: true, wantStale: true, polls: 1, want: catchUpCounts{errs: 1, unchecked: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := newFakeFeed()
			_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
			feed.put(seed)
			m, clock := newCatchUpMirror(t, feed, time.Second)
			tok, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
			switch {
			case tc.between:
				feed.put(rec)
				feed.del(rec.ID)
				mustSync(t, m)
				if !m.tombstoned(rec.ID) {
					t.Fatal("setup: no tombstone for the delete of a row never held")
				}
			case !tc.never:
				feed.put(rec)
				mustSync(t, m)
				feed.del(rec.ID)
				mustSync(t, m)
			}
			if tc.expired {
				clock.advance(DefaultMaxStale + time.Second)
				mustSync(t, m)
			}
			if tc.down {
				feed.changesErr = errors.New("down")
			}
			if tc.skipped {
				m.needResync.Store(true)
			}
			a := NewTokenAuthenticator(m, nil)
			a.now = clock.Now
			a.CatchUpOnForward(testForwarded)
			before, calls := readCatchUpCounts(), feed.calls.Load()
			_, matched, err := a.Authenticate(tokenRequest(tc.forwarded), tok.Plaintext())
			if !matched {
				t.Fatal("an avm_ bearer is always matched")
			}
			if tc.wantStale {
				if !errors.Is(err, controlplane.ErrIdentityStale) {
					t.Fatalf("err = %v, want ErrIdentityStale", err)
				}
			} else {
				wantReason(t, err, controlplane.RejectUnknownOrRevoked)
			}
			if got := feed.calls.Load() - calls; got != tc.polls {
				t.Fatalf("server-tier calls = %d, want %d", got, tc.polls)
			}
			if got := readCatchUpCounts().minus(before); got != tc.want {
				t.Fatalf("catch-up metrics moved by %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestTokenMirrorTombstones pins where tombstones come from, how long they
// last, and the cap.
func TestTokenMirrorTombstones(t *testing.T) {
	newMirror := func(t *testing.T, feed *fakeFeed, maxTombs int) (*TokenMirror, *mirrorClock) {
		t.Helper()
		clock := &mirrorClock{now: testNow}
		m := NewTokenMirror(feed, MirrorConfig{Now: clock.Now, MaxTombstones: maxTombs})
		mustSync(t, m)
		return m, clock
	}
	put := func(t *testing.T, feed *fakeFeed, names ...string) []string {
		t.Helper()
		var ids []string
		for _, n := range names {
			_, rec := mint(t, n, "payments", controlplane.RoleRunner)
			ids = append(ids, feed.put(rec).ID)
		}
		return ids
	}

	t.Run("a polled delete leaves one, and a delete of a token this copy never held too", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a")
		m, _ := newMirror(t, feed, 0)
		late := put(t, feed, "late")[0]
		feed.del(late) // made and revoked between two polls
		feed.del(ids[0])
		mustSync(t, m)
		if !m.tombstoned(ids[0]) || !m.tombstoned(late) || m.TombstoneLen() != 2 {
			t.Fatalf("tombstones %d, a %v, late %v; want both", m.TombstoneLen(), m.tombstoned(ids[0]), m.tombstoned(late))
		}
	})

	t.Run("they last MaxStale from the delete, and a quiet poll prunes them", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a")
		m, clock := newMirror(t, feed, 0)
		feed.del(ids[0])
		mustSync(t, m)
		clock.advance(DefaultMaxStale)
		if !m.tombstoned(ids[0]) {
			t.Fatal("gone at exactly MaxStale")
		}
		clock.advance(time.Second)
		if m.tombstoned(ids[0]) {
			t.Fatal("still answering past MaxStale")
		}
		mustSync(t, m) // a 304
		if n := m.TombstoneLen(); n != 0 {
			t.Fatalf("a quiet poll kept %d expired tombstones", n)
		}
	})

	t.Run("a delete replayed again keeps its first time", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a")
		m, clock := newMirror(t, feed, 0)
		feed.del(ids[0])
		mustSync(t, m)
		clock.advance(DefaultMaxStale - time.Second)
		m.mu.Lock()
		m.tombstoneLocked(ids[0], clock.Now().UnixNano(), false)
		m.mu.Unlock()
		clock.advance(2 * time.Second)
		if m.tombstoned(ids[0]) {
			t.Fatal("a second delete of the same id stretched its tombstone")
		}
	})

	t.Run("at the cap the oldest go first", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a", "b", "c", "d", "e")
		m, clock := newMirror(t, feed, 3)
		evicted := mirrorTombstoneEvictions.Value()
		for _, id := range ids {
			feed.del(id)
			mustSync(t, m)
			clock.advance(time.Second)
		}
		if n := m.TombstoneLen(); n != 3 {
			t.Fatalf("tombstones = %d, want the cap of 3", n)
		}
		if got := mirrorTombstoneEvictions.Value() - evicted; got != 2 {
			t.Fatalf("evicted = %d, want 2", got)
		}
		for i, id := range ids {
			if want := i >= 2; m.tombstoned(id) != want {
				t.Fatalf("token %d tombstoned = %v, want %v", i, !want, want)
			}
		}
	})

	// A spent entry at the queue's front (its id was cleared) must not
	// take a young tombstone with it when it expires (review of #2404,
	// probe B).
	t.Run("a prune past a spent entry keeps the young ones", func(t *testing.T) {
		feed := newFakeFeed()
		_, a := mint(t, "a", "payments", controlplane.RoleRunner)
		a = feed.put(a)
		ids := put(t, feed, "b")
		m, clock := newMirror(t, feed, 0)
		feed.del(a.ID)
		mustSync(t, m)
		feed.put(a) // a comes back: its entry is spent
		mustSync(t, m)
		clock.advance(DefaultMaxStale - 10*time.Second)
		feed.del(ids[0])
		mustSync(t, m)
		clock.advance(11 * time.Second) // a's entry expired; b is 11 s old
		mustSync(t, m)                  // a 304: prunes
		if !m.tombstoned(ids[0]) || m.TombstoneLen() != 1 {
			t.Fatalf("after the prune: b %v, %d tombstones; want b kept", m.tombstoned(ids[0]), m.TombstoneLen())
		}
	})

	// Tombstoned, cleared, tombstoned again: the first queue entry is
	// spent, and its expiry must not end the second, nor b's (review of
	// #2404, M08).
	t.Run("deleted, back, deleted again: the first entry's expiry leaves the second", func(t *testing.T) {
		feed := newFakeFeed()
		_, a := mint(t, "a", "payments", controlplane.RoleRunner)
		a = feed.put(a)
		others := put(t, feed, "b")
		m, clock := newMirror(t, feed, 0)
		feed.del(a.ID)
		mustSync(t, m)
		feed.put(a)
		mustSync(t, m)
		clock.advance(DefaultMaxStale / 2)
		feed.del(others[0])
		mustSync(t, m)
		feed.del(a.ID)
		mustSync(t, m)
		// Past a's first delete's max-stale, short of its second and of b's.
		clock.advance(DefaultMaxStale/2 + time.Second)
		mustSync(t, m)
		if !m.tombstoned(a.ID) || !m.tombstoned(others[0]) {
			t.Fatalf("after the prune: a %v, b %v; want both kept", m.tombstoned(a.ID), m.tombstoned(others[0]))
		}
	})

	// The same at the cap (M08): a's spent entry sits behind b's live one,
	// so no prune drops it first, and the evictions reach it. The clock
	// stands still, so the spent entry and a's second one carry the same
	// time: only its seq tells them apart.
	t.Run("deleted, back, deleted again: an eviction past the spent entry leaves the second", func(t *testing.T) {
		feed := newFakeFeed()
		_, a := mint(t, "a", "payments", controlplane.RoleRunner)
		a = feed.put(a)
		o := put(t, feed, "b", "c", "d", "e")
		m, _ := newMirror(t, feed, 3)
		del := func(id string) {
			t.Helper()
			feed.del(id)
			mustSync(t, m)
		}
		del(o[0])   // b
		del(a.ID)   // a's first entry
		feed.put(a) // a comes back: that entry is spent, behind b's
		mustSync(t, m)
		del(o[1]) // c
		del(a.ID) // a's second entry; the cap of 3 is full (b, c, a)
		del(o[2]) // d evicts b
		del(o[3]) // e evicts the oldest live one past a's spent entry: c
		want := map[string]bool{a.ID: true, o[0]: false, o[1]: false, o[2]: true, o[3]: true}
		for i, id := range []string{a.ID, o[0], o[1], o[2], o[3]} {
			if got := m.tombstoned(id); got != want[id] {
				t.Fatalf("token %d (of a, b, c, d, e) tombstoned = %v, want %v", i, got, want[id])
			}
		}
	})

	t.Run("a row that comes back clears it", func(t *testing.T) {
		feed := newFakeFeed()
		_, rec := mint(t, "a", "payments", controlplane.RoleRunner)
		rec = feed.put(rec)
		m, _ := newMirror(t, feed, 0)
		feed.del(rec.ID)
		mustSync(t, m)
		// A restore to before the delete serves the row again.
		feed.put(rec)
		mustSync(t, m)
		if m.tombstoned(rec.ID) || m.TombstoneLen() != 0 {
			t.Fatalf("a token the server tier holds again is still tombstoned (%d)", m.TombstoneLen())
		}
		if found, _ := lookupState(m, rec.ID); !found {
			t.Fatal("the row did not come back")
		}
	})

	t.Run("a page walk that finds the row again clears it", func(t *testing.T) {
		feed := newFakeFeed()
		_, rec := mint(t, "a", "payments", controlplane.RoleRunner)
		rec = feed.put(rec)
		m, _ := newMirror(t, feed, 0)
		feed.del(rec.ID)
		mustSync(t, m)
		feed.put(rec)
		feed.overflow()
		if err := m.Sync(t.Context()); !errors.Is(err, errResnapshot) {
			t.Fatalf("Sync = %v, want a resnapshot", err)
		}
		mustSync(t, m)
		if m.tombstoned(rec.ID) || m.TombstoneLen() != 0 {
			t.Fatalf("the walk brought the row back but kept its tombstone (%d)", m.TombstoneLen())
		}
	})

	t.Run("a page walk leaves one for each id the old copy held and the walk did not", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a", "b")
		m, _ := newMirror(t, feed, 0)
		feed.del(ids[0])
		feed.overflow() // the ring lost the delete: only a walk sees it
		if err := m.Sync(t.Context()); !errors.Is(err, errResnapshot) {
			t.Fatalf("Sync = %v, want a resnapshot", err)
		}
		mustSync(t, m)
		if !m.tombstoned(ids[0]) || m.tombstoned(ids[1]) {
			t.Fatalf("after the walk: a %v, b %v; want a only", m.tombstoned(ids[0]), m.tombstoned(ids[1]))
		}
	})

	t.Run("a page walk leaves one for a delete its catch-up replayed", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a", "b")
		// The page is read at a version before the delete, as a lagging
		// server would serve it; the catch-up from there replays it.
		feed.pageVersionLag = map[int]uint64{0: 1}
		feed.beforePage = func(n int) {
			if n == 0 {
				feed.del(ids[0])
			}
		}
		m := NewTokenMirror(feed, MirrorConfig{Now: (&mirrorClock{now: testNow}).Now})
		mustSync(t, m)
		if found, _ := lookupState(m, ids[0]); found {
			t.Fatal("the walk kept a revoked token")
		}
		if !m.tombstoned(ids[0]) {
			t.Fatal("no tombstone for the delete the catch-up replayed")
		}
	})

	// A walk must not clear the tombstones made before it (review of
	// #2427, P3-1).
	t.Run("a page walk keeps the tombstones made before it of ids it did not find", func(t *testing.T) {
		feed := newFakeFeed()
		ids := put(t, feed, "a", "b")
		m, _ := newMirror(t, feed, 0)
		feed.del(ids[0])
		mustSync(t, m)
		put(t, feed, "c") // a change this copy has not seen...
		feed.overflow()   // ...that the ring lost: only a walk sees it
		if err := m.Sync(t.Context()); !errors.Is(err, errResnapshot) {
			t.Fatalf("Sync = %v, want a resnapshot", err)
		}
		mustSync(t, m)
		if !m.tombstoned(ids[0]) {
			t.Fatal("a page walk dropped the tombstone of an id it did not find")
		}
	})

	// The evictions counter counts live tombstones only, never the spent
	// entries the cap walks past (review of #2427, P3-2).
	t.Run("the evictions counter skips the spent entries", func(t *testing.T) {
		feed := newFakeFeed()
		_, a := mint(t, "a", "payments", controlplane.RoleRunner)
		a = feed.put(a)
		o := put(t, feed, "b", "c", "d", "e")
		m, clock := newMirror(t, feed, 3)
		del := func(id string) {
			t.Helper()
			feed.del(id)
			mustSync(t, m)
			clock.advance(time.Millisecond)
		}
		evicted := mirrorTombstoneEvictions.Value()
		del(o[0])   // b
		del(a.ID)   // a's first entry
		feed.put(a) // a comes back: that entry is spent, behind b's
		mustSync(t, m)
		del(o[1]) // c
		del(a.ID) // a's second entry; the cap of 3 is full (b, c, a)
		// One poll brings both deletes, so no prune runs between them: d
		// evicts b, and a's spent entry is then the front when e evicts c.
		feed.del(o[2])
		feed.del(o[3])
		mustSync(t, m)
		if m.tombstoned(o[0]) || m.tombstoned(o[1]) || !m.tombstoned(a.ID) || m.TombstoneLen() != 3 {
			t.Fatalf("setup: b %v, c %v, a %v, %d tombstones", m.tombstoned(o[0]), m.tombstoned(o[1]), m.tombstoned(a.ID), m.TombstoneLen())
		}
		if got := mirrorTombstoneEvictions.Value() - evicted; got != 2 {
			t.Fatalf("evicted = %d, want 2: a spent entry is not an eviction", got)
		}
	})
}

// The tombstones gauge is the node's own copy: 0 with no mirror. The
// evictions counter keeps the *_evictions_total name the other caches use.
func TestMirrorTombstonesMetric(t *testing.T) {
	if expvar.Get("aerolvm_identity_mirror_tombstone_evictions_total") != mirrorTombstoneEvictions {
		t.Fatal("the tombstone evictions counter is not published under aerolvm_identity_mirror_tombstone_evictions_total")
	}
	v := expvar.Get("aerolvm_identity_mirror_tombstones")
	if v == nil {
		t.Fatal("tombstones metric not published")
	}
	activeMirror.Store(nil)
	defer activeMirror.Store(nil)
	if v.String() != "0" {
		t.Fatalf("no mirror: %s", v.String())
	}
	feed := newFakeFeed()
	_, rec := mint(t, "a", "payments", controlplane.RoleRunner)
	rec = feed.put(rec)
	m, _ := newTestMirror(feed)
	mustSync(t, m)
	feed.del(rec.ID)
	mustSync(t, m)
	activeMirror.Store(m)
	if v.String() != "1" {
		t.Fatalf("tombstones = %s, want 1", v.String())
	}
}

// TestTombstoneLetsARenewedSuccessorBack: an enrollment credential's
// renewal successor takes its id from its parent's
// (identitywire.RenewalTokenID). Revoked unused and renewed again, it is
// made again under the same id with a new secret. A peer that already
// has the new row forwards a call with it. This copy applied the revoke
// but not the new put: the catch-up poll must bring the row, not the
// tombstone answer 401 (review of #2404, probe A).
func TestTombstoneLetsARenewedSuccessorBack(t *testing.T) {
	feed := newFakeFeed()
	_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
	feed.put(seed)
	m, clock := newCatchUpMirror(t, feed, time.Second)
	_, parent := mint(t, "operator", controlplane.FleetTeam, controlplane.RoleEnrollment)
	feed.put(parent)
	_, first := renewalSuccessor(t, parent, 1, testNow)
	succID := first.ID
	feed.put(first)
	mustSync(t, m)
	feed.del(succID) // an admin revokes the unused successor
	mustSync(t, m)   // this copy applies the revoke
	if !m.tombstoned(succID) {
		t.Fatal("setup: the revoked successor has no tombstone")
	}
	second, rec := renewalSuccessor(t, parent, 2, testNow.Add(time.Second))
	feed.put(rec) // the operator renews again: the same id, a new secret
	a := NewTokenAuthenticator(m, nil)
	a.now = clock.Now
	a.CatchUpOnForward(testForwarded)
	before := readCatchUpCounts()
	access, _, err := a.Authenticate(tokenRequest(true), second.Plaintext())
	if err != nil || access.Principal.ID != succID {
		t.Fatalf("forwarded call with the renewed successor: access=%+v err=%v; want it taken after the catch-up", access, err)
	}
	if got := readCatchUpCounts().minus(before); got != (catchUpCounts{ok: 1, found: 1}) {
		t.Fatalf("catch-up metrics moved by %+v, want one poll that found it", got)
	}
	if m.tombstoned(succID) {
		t.Fatal("the row came back but its tombstone stayed")
	}
}

// renewalSuccessor is parent's renewal successor. Its id comes from
// parent's (identitywire.RenewalTokenID) and fill makes its secret, so the
// same id can be made again with a new secret.
func renewalSuccessor(t *testing.T, parent TokenRecord, fill byte, at time.Time) (identitywire.APIToken, TokenRecord) {
	t.Helper()
	id, ok := identitywire.RenewalTokenID(parent.ID)
	if !ok {
		t.Fatal("no successor id")
	}
	tok, err := identitywire.RenewedAPIToken(id, bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h := tok.SecretHash()
	return tok, TokenRecord{
		ID: id, Name: identitywire.RenewalTokenName(parent.Name, id), Role: parent.Role, OwnerRef: parent.OwnerRef,
		CreatedBy: parent.ID, CreatedAt: at, ExpiresAt: at.Add(12 * time.Hour), SecretHash: h[:], RenewedFrom: parent.ID,
	}
}

// TestTombstoneOfARenewalSuccessorAsksForARetry: a tombstone answers 401
// only for an id that cannot come back (review of #2427, P2-1). A renewal
// successor's id can: revoked unused, it is made again with a new secret.
// A peer that has the new row forwards a call, and the catch-up gives no
// word: the poll fails, is skipped for a page walk, or runs out of time.
// This copy cannot check the token, so the answer is 503 to retry, never
// 401, for the new secret and the revoked one alike. A plain token's id is
// random and never made again, so its tombstone still answers 401.
func TestTombstoneOfARenewalSuccessorAsksForARetry(t *testing.T) {
	cases := []struct {
		name string
		// token: "plain" (revoked), "successor" (revoked unused) or "made
		// again" (a successor revoked unused, then renewed again: the new
		// secret is forwarded).
		token string
		// noWord is how the catch-up gives no word: "error", "skipped"
		// (a page walk is due) or "timeout".
		noWord    string
		wantStale bool
		want      catchUpCounts
	}{
		{name: "plain, the poll failed: 401", token: "plain", noWord: "error", want: catchUpCounts{errs: 1, tombstoned: 1}},
		{name: "plain, the poll skipped: 401", token: "plain", noWord: "skipped", want: catchUpCounts{skipped: 1, tombstoned: 1}},
		{name: "plain, out of time: 401", token: "plain", noWord: "timeout", want: catchUpCounts{tombstoned: 1}},
		{name: "successor, the poll failed: 503", token: "successor", noWord: "error", wantStale: true, want: catchUpCounts{errs: 1, unchecked: 1}},
		{name: "successor, the poll skipped: 503", token: "successor", noWord: "skipped", wantStale: true, want: catchUpCounts{skipped: 1, unchecked: 1}},
		{name: "successor, out of time: 503", token: "successor", noWord: "timeout", wantStale: true, want: catchUpCounts{timeout: 1}},
		{name: "made again, the poll failed: 503", token: "made again", noWord: "error", wantStale: true, want: catchUpCounts{errs: 1, unchecked: 1}},
		{name: "made again, the poll skipped: 503", token: "made again", noWord: "skipped", wantStale: true, want: catchUpCounts{skipped: 1, unchecked: 1}},
		{name: "made again, out of time: 503", token: "made again", noWord: "timeout", wantStale: true, want: catchUpCounts{timeout: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gf := newGatedFeed()
			feed := gf.fakeFeed
			var tf TokenFeed = feed
			wait := time.Second
			if tc.noWord == "timeout" {
				tf, wait = gf, 50*time.Millisecond
			}
			_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
			feed.put(seed)
			m, clock := newCatchUpMirror(t, tf, wait)
			tok, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
			_, parent := mint(t, "operator", controlplane.FleetTeam, controlplane.RoleEnrollment)
			if tc.token != "plain" {
				feed.put(parent)
				tok, rec = renewalSuccessor(t, parent, 1, testNow)
			}
			feed.put(rec)
			mustSync(t, m)
			feed.del(rec.ID) // an admin revokes it
			mustSync(t, m)   // this copy applies the revoke
			if !m.tombstoned(rec.ID) {
				t.Fatal("setup: no tombstone")
			}
			if tc.token == "made again" {
				var again TokenRecord
				tok, again = renewalSuccessor(t, parent, 2, testNow.Add(time.Second))
				feed.put(again) // the operator renews again: the same id, a new secret
			}
			switch tc.noWord {
			case "error":
				feed.changesErr = errors.New("down")
			case "skipped":
				m.needResync.Store(true)
			case "timeout":
				gf.hold.Store(true) // held past the wait; opened at the end
			}
			a := NewTokenAuthenticator(m, nil)
			a.now = clock.Now
			a.CatchUpOnForward(testForwarded)
			before := readCatchUpCounts()
			_, _, err := a.Authenticate(tokenRequest(true), tok.Plaintext())
			got := readCatchUpCounts().minus(before)
			if tc.noWord == "timeout" {
				// Let the held poll end before the next test reads the counts.
				close(gf.gate)
				waitCount(t, before, func(c catchUpCounts) bool { return c.ok == 1 })
			}
			if tc.wantStale {
				if !errors.Is(err, controlplane.ErrIdentityStale) {
					t.Fatalf("err = %v, want ErrIdentityStale (503, retry)", err)
				}
			} else {
				wantReason(t, err, controlplane.RejectUnknownOrRevoked)
			}
			if got != tc.want {
				t.Fatalf("catch-up metrics moved by %+v, want %+v", got, tc.want)
			}
		})
	}
}

// afterPageFeed runs after once a page is read: a revoke that lands while
// a page walk runs, after the walk read the row.
type afterPageFeed struct {
	*fakeFeed
	after func()
}

func (f *afterPageFeed) FetchTokenPage(ctx context.Context, after string, limit int) ([]byte, error) {
	body, err := f.fakeFeed.FetchTokenPage(ctx, after, limit)
	if f.after != nil {
		f.after()
		f.after = nil
	}
	return body, err
}

// TestTombstoneKnowsWhetherItsIDCanComeBack: each path that leaves a
// tombstone reads RenewedFrom from the row the delete dropped, before the
// merge drops it. A delete of a row this copy never held cannot tell, so
// its id may come back (review of #2427, P2-1).
func TestTombstoneKnowsWhetherItsIDCanComeBack(t *testing.T) {
	cases := []struct {
		name      string
		successor bool
		// via is how this copy learns of the delete:
		//   poll: a poll, of a row this copy held;
		//   poll, never held: a poll, of a row made and revoked between two;
		//   walk, old copy held: a page walk that does not find a row the
		//     old copy held;
		//   replay, walk held: a delete the walk's catch-up replays, of a
		//     row the walk read;
		//   replay, never held: the same, of a row neither the walk nor
		//     the old copy held.
		via         string
		wantRenewed bool
	}{
		{name: "polled, held: a plain token cannot come back", via: "poll"},
		{name: "polled, held: a successor can", via: "poll", successor: true, wantRenewed: true},
		{name: "polled, never held: it may", via: "poll, never held", wantRenewed: true},
		{name: "walked past, the old copy held it: a plain token cannot", via: "walk, old copy held"},
		{name: "walked past, the old copy held it: a successor can", via: "walk, old copy held", successor: true, wantRenewed: true},
		{name: "replayed, the walk held it: a plain token cannot", via: "replay, walk held"},
		{name: "replayed, the walk held it: a successor can", via: "replay, walk held", successor: true, wantRenewed: true},
		{name: "replayed, never held: it may", via: "replay, never held", wantRenewed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := &afterPageFeed{fakeFeed: newFakeFeed()}
			_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
			feed.put(seed)
			_, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
			if tc.successor {
				_, parent := mint(t, "operator", controlplane.FleetTeam, controlplane.RoleEnrollment)
				feed.put(parent)
				_, rec = renewalSuccessor(t, parent, 1, testNow)
			}
			// The first sync of a new copy is a page walk.
			m := NewTokenMirror(feed, MirrorConfig{Now: (&mirrorClock{now: testNow}).Now})
			switch tc.via {
			case "poll":
				feed.put(rec)
				mustSync(t, m)
				feed.del(rec.ID)
				mustSync(t, m)
			case "poll, never held":
				mustSync(t, m)
				feed.put(rec)
				feed.del(rec.ID)
				mustSync(t, m)
			case "walk, old copy held":
				feed.put(rec)
				mustSync(t, m)
				feed.del(rec.ID)
				feed.overflow() // the ring lost the delete: only a walk sees it
				if err := m.Sync(t.Context()); !errors.Is(err, errResnapshot) {
					t.Fatalf("Sync = %v, want a resnapshot", err)
				}
				mustSync(t, m)
			case "replay, walk held":
				feed.put(rec)
				feed.after = func() { feed.del(rec.ID) }
				mustSync(t, m)
			case "replay, never held":
				feed.put(rec)
				// The page is read at a version before the delete, as a
				// lagging server would serve it; the catch-up replays it.
				feed.pageVersionLag = map[int]uint64{0: 1}
				feed.beforePage = func(n int) {
					if n == 0 {
						feed.del(rec.ID)
					}
				}
				mustSync(t, m)
			}
			if found, _ := lookupState(m, rec.ID); found {
				t.Fatal("setup: the copy kept the revoked row")
			}
			live, renewed := m.tombstoneOf(rec.ID)
			if !live || renewed != tc.wantRenewed {
				t.Fatalf("tombstone live=%v renewed=%v, want live with renewed=%v", live, renewed, tc.wantRenewed)
			}
		})
	}
}

// TestTombstoneAnswersATimedOutCatchUp: a server tier that does not answer
// within CatchUpWait gives a forwarded revoked token 401 from the
// tombstone, and an id never seen the same 503 as before.
func TestTombstoneAnswersATimedOutCatchUp(t *testing.T) {
	cases := []struct {
		name      string
		revoked   bool
		wantFresh bool
		want      catchUpCounts
	}{
		{name: "revoked, applied here: 401", revoked: true, wantFresh: true, want: catchUpCounts{tombstoned: 1}},
		{name: "never seen: 503 to retry", want: catchUpCounts{timeout: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := newGatedFeed()
			_, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
			rec = feed.put(rec)
			m, _ := newCatchUpMirror(t, feed, 50*time.Millisecond)
			id := "tok_unknown0000"
			if tc.revoked {
				feed.del(rec.ID)
				mustSync(t, m)
				id = rec.ID
			}
			feed.hold.Store(true) // held past the wait; opened at the end
			before := readCatchUpCounts()
			_, found, fresh := m.LookupAfterCatchUp(context.Background(), id)
			got := readCatchUpCounts().minus(before)
			// Let the held poll end before the next test reads the counts.
			close(feed.gate)
			waitCount(t, before, func(c catchUpCounts) bool { return c.ok == 1 })
			if found || fresh != tc.wantFresh {
				t.Fatalf("found=%v fresh=%v, want a miss with fresh=%v", found, fresh, tc.wantFresh)
			}
			if got != tc.want {
				t.Fatalf("catch-up metrics moved by %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestTombstoneEvictedRevokeNeverTaken: at a cap of 3, seven of ten
// revokes lose their tombstone. Each is still refused: 401 after the
// catch-up with the server tier up; with it down, 401 from a tombstone
// and 503 for an evicted one. Never taken (review of #2404, probe B).
func TestTombstoneEvictedRevokeNeverTaken(t *testing.T) {
	for _, down := range []bool{false, true} {
		t.Run(fmt.Sprint("down=", down), func(t *testing.T) {
			feed := newFakeFeed()
			_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
			feed.put(seed)
			clock := &sleepClock{mirrorClock: mirrorClock{now: testNow}}
			m := NewTokenMirror(feed, MirrorConfig{Now: clock.Now, Sleep: clock.Sleep, CatchUpWait: time.Second, MaxTombstones: 3})
			mustSync(t, m)
			var toks []identitywire.APIToken
			for i := range 10 {
				tok, rec := mint(t, fmt.Sprintf("t%d", i), "payments", controlplane.RoleRunner)
				feed.put(rec)
				toks = append(toks, tok)
			}
			mustSync(t, m)
			for _, tok := range toks {
				feed.del(tok.ID)
			}
			mustSync(t, m)
			if m.TombstoneLen() != 3 || m.tombstoned(toks[0].ID) || !m.tombstoned(toks[9].ID) {
				t.Fatalf("setup: %d tombstones, first %v, last %v", m.TombstoneLen(), m.tombstoned(toks[0].ID), m.tombstoned(toks[9].ID))
			}
			if down {
				feed.changesErr = errors.New("down")
			}
			a := NewTokenAuthenticator(m, nil)
			a.now = clock.Now
			a.CatchUpOnForward(testForwarded)
			for i, tok := range toks {
				_, _, err := a.Authenticate(tokenRequest(true), tok.Plaintext())
				if err == nil {
					t.Fatalf("revoked token %d was taken", i)
				}
				if evicted := i < 7; down && evicted {
					if !errors.Is(err, controlplane.ErrIdentityStale) {
						t.Fatalf("token %d (evicted, tier down): err %v, want 503", i, err)
					}
				} else {
					wantReason(t, err, controlplane.RejectUnknownOrRevoked)
				}
			}
		})
	}
}

// TestTombstonesUnderLoad runs lookups, catch-ups and tombstone reads
// against polls and page walks that delete, so -race sees every path that
// reads or writes the tombstones at once; the cap holds throughout
// (review of #2404, M15).
func TestTombstonesUnderLoad(t *testing.T) {
	feed := newFakeFeed()
	var ids []string
	var recs []TokenRecord
	for i := range 300 {
		_, rec := mint(t, fmt.Sprintf("t%d", i), "payments", controlplane.RoleRunner)
		recs = append(recs, rec)
		ids = append(ids, feed.put(rec).ID)
	}
	m := NewTokenMirror(feed, MirrorConfig{MaxTombstones: 64, CatchUpWait: 20 * time.Millisecond, CatchUpGap: time.Millisecond})
	mustSync(t, m)
	ctx := t.Context()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				id := ids[(i*7+g)%len(ids)]
				m.LookupToken(id)
				m.LookupAfterCatchUp(ctx, id)
				_ = m.tombstoned(id)
				_ = m.TombstoneLen()
			}
		}()
	}
	sync1 := func() {
		if err := m.Sync(ctx); err != nil && !errors.Is(err, errResnapshot) {
			t.Error(err)
		}
	}
	for i, id := range ids {
		feed.del(id)
		if i%50 == 49 {
			feed.overflow() // a page walk now and then
		}
		if i%30 == 29 {
			feed.put(recs[i-10]) // a row comes back: its entry is spent
		}
		sync1()
	}
	for range 3 {
		sync1()
	}
	close(stop)
	wg.Wait()
	if n := m.TombstoneLen(); n > 64 {
		t.Fatalf("%d tombstones, past the cap of 64", n)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	live := 0
	for _, e := range m.tombQueue[m.tombHead:] {
		if mark, ok := m.tombs[e.id]; ok && mark.seq == e.seq {
			live++
		}
	}
	for id := range m.tombs {
		if _, ok := m.rows[id]; ok {
			t.Fatalf("%s is both a row and a tombstone", id)
		}
	}
	if live != len(m.tombs) {
		t.Fatalf("%d live queue entries for %d tombstones; want one each", live, len(m.tombs))
	}
}

// TestTokenMirrorTombstoneQueueCompacts: the queue's spent front is given
// back, so a long run of deletes does not grow it without end.
func TestTokenMirrorTombstoneQueueCompacts(t *testing.T) {
	m := NewTokenMirror(newFakeFeed(), MirrorConfig{MaxTombstones: 10})
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.popTombstoneLocked() {
		t.Fatal("an empty queue gave up a tombstone")
	}
	for i := range 5000 {
		m.tombstoneLocked(fmt.Sprintf("tok_%012d", i), int64(i), false)
	}
	if len(m.tombs) != 10 {
		t.Fatalf("tombstones = %d, want 10", len(m.tombs))
	}
	if live := len(m.tombQueue) - m.tombHead; live != 10 || len(m.tombQueue) > 2100 {
		t.Fatalf("queue %d long with %d live from %d; want its front given back", len(m.tombQueue), live, m.tombHead)
	}
}

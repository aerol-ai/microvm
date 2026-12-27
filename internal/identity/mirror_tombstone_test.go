package identity

import (
	"errors"
	"expvar"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// The tombstone tests (#2044): a copy that applied a token's delete
// answers a peer's forward of that token with 401 at once, even when it
// cannot reach a server. Before, the miss took the catch-up poll, and a
// poll that failed made it a 503.

// TestTokenAuthenticatorTombstone is the window from #2044. The token is
// revoked. The first node, still behind the revoke, takes it and forwards
// the call here. This copy already applied the delete, and the server tier
// cannot be reached for the catch-up. The answer is 401, with no poll.
// Every other answer is the one it was before.
func TestTokenAuthenticatorTombstone(t *testing.T) {
	cases := []struct {
		name string
		// seen: this copy applied the delete. never: the token was never
		// made at all.
		seen, never bool
		forwarded   bool
		down        bool
		// expired: MaxStale passed since this copy applied the delete,
		// and later polls kept the copy fresh.
		expired   bool
		wantStale bool
		polls     int64
		want      catchUpCounts
	}{
		{name: "the #2044 window: revoked, applied here, the server tier down: 401 at once", seen: true, forwarded: true, down: true, want: catchUpCounts{tombstoned: 1}},
		{name: "revoked, applied here, the server tier up: 401 with no poll", seen: true, forwarded: true, want: catchUpCounts{tombstoned: 1}},
		{name: "revoked, applied here, a direct call: the same 401 as before", seen: true},
		{name: "never made, the server tier down: still 503 to retry", never: true, forwarded: true, down: true, wantStale: true, polls: 1, want: catchUpCounts{errs: 1, unchecked: 1}},
		{name: "a tombstone past MaxStale is gone: the catch-up as before", seen: true, forwarded: true, down: true, expired: true, wantStale: true, polls: 1, want: catchUpCounts{errs: 1, unchecked: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := newFakeFeed()
			_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
			feed.put(seed)
			m, clock := newCatchUpMirror(t, feed, time.Second)
			tok, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
			if !tc.never {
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
		m.tombstoneLocked(ids[0], clock.Now().UnixNano())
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
		evicted := mirrorTombstonesEvicted.Value()
		for _, id := range ids {
			feed.del(id)
			mustSync(t, m)
			clock.advance(time.Second)
		}
		if n := m.TombstoneLen(); n != 3 {
			t.Fatalf("tombstones = %d, want the cap of 3", n)
		}
		if got := mirrorTombstonesEvicted.Value() - evicted; got != 2 {
			t.Fatalf("evicted = %d, want 2", got)
		}
		for i, id := range ids {
			if want := i >= 2; m.tombstoned(id) != want {
				t.Fatalf("token %d tombstoned = %v, want %v", i, !want, want)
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
}

// The tombstones gauge is the node's own copy: 0 with no mirror.
func TestMirrorTombstonesMetric(t *testing.T) {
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

// TestTokenMirrorTombstoneQueueCompacts: the queue's spent front is given
// back, so a long run of deletes does not grow it without end.
func TestTokenMirrorTombstoneQueueCompacts(t *testing.T) {
	m := NewTokenMirror(newFakeFeed(), MirrorConfig{MaxTombstones: 10})
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range 5000 {
		m.tombstoneLocked(fmt.Sprintf("tok_%012d", i), int64(i))
	}
	if len(m.tombs) != 10 {
		t.Fatalf("tombstones = %d, want 10", len(m.tombs))
	}
	if live := len(m.tombQueue) - m.tombHead; live != 10 || len(m.tombQueue) > 2100 {
		t.Fatalf("queue %d long with %d live from %d; want its front given back", len(m.tombQueue), live, m.tombHead)
	}
}

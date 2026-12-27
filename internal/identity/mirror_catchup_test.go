package identity

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// The catch-up on a forwarded miss (#2025): a worker's copy can run one
// poll behind the gateway that took a token and forwarded the call. These
// tests pin who may start a catch-up, that misses share it, how far apart
// catch-ups are, how long a request waits, and that a revoked token never
// comes back.

// gatedFeed is a fakeFeed whose FetchTokenChanges, while hold is set,
// answers from the server first and then waits at gate: a poll that has
// read the server but not yet returned. With honorCtx the wait also ends
// with the call's context, as a real transport's would.
type gatedFeed struct {
	*fakeFeed
	hold     atomic.Bool
	honorCtx atomic.Bool
	gate     chan struct{}
	entered  chan struct{}
}

func newGatedFeed() *gatedFeed {
	return &gatedFeed{fakeFeed: newFakeFeed(), gate: make(chan struct{}), entered: make(chan struct{}, 64)}
}

func (g *gatedFeed) FetchTokenChanges(ctx context.Context, since uint64) ([]byte, error) {
	body, err := g.fakeFeed.FetchTokenChanges(ctx, since)
	if g.hold.Load() {
		g.entered <- struct{}{}
		var done <-chan struct{}
		if g.honorCtx.Load() {
			done = ctx.Done()
		}
		select {
		case <-g.gate:
		case <-done:
			return nil, ctx.Err()
		}
	}
	return body, err
}

// sleepClock is a mirror clock whose Sleep moves time on at once and keeps
// every wait it was asked for.
type sleepClock struct {
	mirrorClock
	mu     sync.Mutex
	sleeps []time.Duration
}

func (c *sleepClock) Sleep(ctx context.Context, d time.Duration) bool {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.mu.Unlock()
	c.advance(d)
	return ctx.Err() == nil
}

func (c *sleepClock) waits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

// newCatchUpMirror is a synced mirror over feed on a test clock.
func newCatchUpMirror(t *testing.T, feed TokenFeed, wait time.Duration) (*TokenMirror, *sleepClock) {
	t.Helper()
	clock := &sleepClock{mirrorClock: mirrorClock{now: testNow}}
	m := NewTokenMirror(feed, MirrorConfig{Now: clock.Now, Sleep: clock.Sleep, CatchUpWait: wait})
	mustSync(t, m)
	return m, clock
}

func mapCount(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// catchUpCounts reads both catch-up metrics, so a test can check deltas.
type catchUpCounts struct{ ok, errs, skipped, found, unknown, unchecked, timeout, tombstoned int64 }

func readCatchUpCounts() catchUpCounts {
	return catchUpCounts{
		ok: mapCount(catchUpPolls, "ok"), errs: mapCount(catchUpPolls, "error"), skipped: mapCount(catchUpPolls, "skipped"),
		found: mapCount(catchUpLookups, "found"), unknown: mapCount(catchUpLookups, "unknown"), unchecked: mapCount(catchUpLookups, "unchecked"), timeout: mapCount(catchUpLookups, "timeout"),
		tombstoned: mapCount(catchUpLookups, "tombstoned"),
	}
}

func (c catchUpCounts) minus(b catchUpCounts) catchUpCounts {
	return catchUpCounts{c.ok - b.ok, c.errs - b.errs, c.skipped - b.skipped, c.found - b.found, c.unknown - b.unknown, c.unchecked - b.unchecked, c.timeout - b.timeout, c.tombstoned - b.tombstoned}
}

const testForwardHeader = "X-Test-Peer-Forward"

func testForwarded(r *http.Request) bool { return r.Header.Get(testForwardHeader) == "1" }

func tokenRequest(forwarded bool) *http.Request {
	r := httptest.NewRequest("POST", "/v1/sandboxes", nil)
	r = r.WithContext(controlplane.ContextWithRoutePermission(r.Context(), controlplane.PermSandboxWrite))
	if forwarded {
		r.Header.Set(testForwardHeader, "1")
	}
	return r
}

// TestTokenAuthenticatorCatchUp is one table over who gets a catch-up poll:
// only a fresh miss on a peer's forward, against a mirror. It shows the
// token made after the copy's last poll is taken, and every other answer
// is the one the authenticator gave before (#2025).
func TestTokenAuthenticatorCatchUp(t *testing.T) {
	cases := []struct {
		name      string
		forwarded bool
		// onServer: the token is made on the server tier after the copy's
		// last poll. inCopy: the copy already holds it.
		onServer, inCopy, revoked bool
		stale                     bool
		// down: the server tier fails the poll. walkDue: the copy waits
		// for a page walk, so the catch-up is skipped.
		down, walkDue bool
		notMirror     bool
		noPredicate   bool
		ok            bool
		wantStale     bool
		polls         int64
		want          catchUpCounts
	}{
		{name: "forwarded miss, the token is new on the server: taken after one poll", forwarded: true, onServer: true, ok: true, polls: 1, want: catchUpCounts{ok: 1, found: 1}},
		{name: "forwarded miss, unknown everywhere: the same 401", forwarded: true, polls: 1, want: catchUpCounts{ok: 1, unknown: 1}},
		{name: "forwarded miss, revoked on the server: stays revoked", forwarded: true, onServer: true, revoked: true, polls: 1, want: catchUpCounts{ok: 1, unknown: 1}},
		{name: "a direct call never polls, even for a token on the server", onServer: true},
		{name: "forwarded hit: no poll", forwarded: true, onServer: true, inCopy: true, ok: true},
		{name: "forwarded, stale copy: the 503 stands and nothing polls", forwarded: true, onServer: true, stale: true, wantStale: true},
		{name: "forwarded miss, the server tier is down: 503 to retry, not 401", forwarded: true, onServer: true, down: true, wantStale: true, polls: 1, want: catchUpCounts{errs: 1, unchecked: 1}},
		{name: "forwarded miss, a page walk is due: 503 to retry, not 401", forwarded: true, onServer: true, walkDue: true, wantStale: true, want: catchUpCounts{skipped: 1, unchecked: 1}},
		{name: "no forward check wired: no poll", forwarded: true, onServer: true, noPredicate: true},
		{name: "a lookup that is not a mirror: no poll", forwarded: true, onServer: true, notMirror: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := newFakeFeed()
			_, seed := mint(t, "seed", "payments", controlplane.RoleRunner)
			feed.put(seed)
			m, clock := newCatchUpMirror(t, feed, time.Second)
			tok, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
			if tc.onServer {
				feed.put(rec)
			}
			if tc.inCopy {
				mustSync(t, m)
			}
			if tc.revoked {
				feed.del(rec.ID)
			}
			if tc.stale {
				clock.advance(DefaultMaxStale + time.Second)
			}
			if tc.down {
				feed.changesErr = errors.New("down")
			}
			if tc.walkDue {
				m.needResync.Store(true)
			}
			var lookup TokenLookup = m
			if tc.notMirror {
				lookup = &countingLookup{inner: m}
			}
			a := NewTokenAuthenticator(lookup, nil)
			a.now = clock.Now
			if !tc.noPredicate {
				a.CatchUpOnForward(testForwarded)
			}
			before, calls := readCatchUpCounts(), feed.calls.Load()
			access, matched, err := a.Authenticate(tokenRequest(tc.forwarded), tok.Plaintext())
			switch {
			case !matched:
				t.Fatal("an avm_ bearer is always matched")
			case tc.ok:
				if err != nil || access.Principal.ID != rec.ID {
					t.Fatalf("access=%+v err=%v, want the token taken", access, err)
				}
			case tc.wantStale:
				if !errors.Is(err, controlplane.ErrIdentityStale) {
					t.Fatalf("err = %v, want ErrIdentityStale", err)
				}
			default:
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

// TestCatchUpFiftyMissesOnePoll: 50 forwarded misses at once share one
// poll, and all 50 are taken. The poll is held after it read the server
// until every request has joined it, so the count does not hang on timing.
func TestCatchUpFiftyMissesOnePoll(t *testing.T) {
	feed := newGatedFeed()
	m, clock := newCatchUpMirror(t, feed, 10*time.Second)
	tok, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
	feed.put(rec)
	a := NewTokenAuthenticator(m, nil).CatchUpOnForward(testForwarded)
	a.now = clock.Now
	before, calls := readCatchUpCounts(), feed.calls.Load()
	feed.hold.Store(true)

	const n = 50
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, _, err := a.Authenticate(tokenRequest(true), tok.Plaintext())
			errs <- err
		}()
	}
	waitEntered(t, feed.entered)
	waitJoined(t, m, n)
	close(feed.gate)
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if got := feed.calls.Load() - calls; got != 1 {
		t.Fatalf("server-tier calls = %d, want 1", got)
	}
	if got := readCatchUpCounts().minus(before); got != (catchUpCounts{ok: 1, found: n}) {
		t.Fatalf("catch-up metrics moved by %+v, want one ok poll and %d found", got, n)
	}
}

// TestCatchUpWaitsForAPollThatReadTheServerAfterTheMiss: a miss that joins
// a poll already past its server read waits for the next poll if the
// token is still unknown. The first poll may have read the server before
// the token was made; only a later one can bring it.
func TestCatchUpWaitsForAPollThatReadTheServerAfterTheMiss(t *testing.T) {
	feed := newGatedFeed()
	m, clock := newCatchUpMirror(t, feed, 10*time.Second)
	_, early := mint(t, "early", "payments", controlplane.RoleRunner)
	feed.put(early) // something for the first poll to read
	feed.hold.Store(true)

	first := make(chan bool, 1)
	go func() {
		_, found, _ := m.LookupAfterCatchUp(context.Background(), "tok_notmadeyet0")
		first <- found
	}()
	waitEntered(t, feed.entered) // the first poll has read the server
	clock.advance(10 * time.Millisecond)
	_, rec := mint(t, "late", "payments", controlplane.RoleRunner)
	feed.put(rec) // made after the first poll's read
	second := make(chan bool, 1)
	go func() {
		_, found, _ := m.LookupAfterCatchUp(context.Background(), rec.ID)
		second <- found
	}()
	waitJoined(t, m, 2)
	feed.hold.Store(false)
	close(feed.gate)
	if <-first {
		t.Fatal("an id nobody made was found")
	}
	if !<-second {
		t.Fatal("a miss that joined a poll begun before it must wait for the next poll, which brings the token")
	}
	// The second poll waited out the gap after the first one.
	if w := clock.waits(); len(w) != 1 || w[0] != DefaultCatchUpGap-10*time.Millisecond {
		t.Fatalf("waits = %v, want one wait of the gap less the 10 ms since the first poll", w)
	}
}

// waitEntered waits for a held poll to reach the feed, or fails: a break
// that never polls must fail the test, not hang it.
func waitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no poll reached the server tier")
	}
}

func waitJoined(t *testing.T, m *TokenMirror, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		m.catchUpMu.Lock()
		joined := 0
		if m.catchUpCur != nil {
			joined = m.catchUpCur.waiters
		}
		m.catchUpMu.Unlock()
		if joined >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d lookups joined the poll, want %d", joined, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestCatchUpGapSpacesPolls: catch-ups on one node start at least
// CatchUpGap apart, so a steady stream of misses costs one poll a second.
func TestCatchUpGapSpacesPolls(t *testing.T) {
	feed := newFakeFeed()
	m, clock := newCatchUpMirror(t, feed, time.Second)
	calls := feed.calls.Load()
	for i := 0; i < 3; i++ {
		if _, found, _ := m.LookupAfterCatchUp(context.Background(), "tok_unknown0000"); found {
			t.Fatal("found an unknown id")
		}
		clock.advance(300 * time.Millisecond)
	}
	if got := feed.calls.Load() - calls; got != 3 {
		t.Fatalf("server-tier calls = %d, want 3 (one per lookup, spaced)", got)
	}
	// Poll 1 at once; poll 2 is due 1 s after poll 1 and asked at 0.3 s;
	// poll 3 is due at 2 s and asked at 1.3 s.
	want := []time.Duration{700 * time.Millisecond, 700 * time.Millisecond}
	if w := clock.waits(); len(w) != 2 || w[0] != want[0] || w[1] != want[1] {
		t.Fatalf("waits = %v, want %v", w, want)
	}
}

// TestCatchUpWaitIsBounded: a server tier that does not answer holds a
// forwarded request for CatchUpWait, no more, and the answer is the
// copy's own.
func TestCatchUpWaitIsBounded(t *testing.T) {
	feed := newGatedFeed()
	m, _ := newCatchUpMirror(t, feed, 50*time.Millisecond)
	feed.hold.Store(true) // held past the wait; opened at the end
	before := readCatchUpCounts()
	type answer struct{ found, fresh bool }
	res := make(chan answer, 1)
	go func() {
		_, found, fresh := m.LookupAfterCatchUp(context.Background(), "tok_unknown0000")
		res <- answer{found, fresh}
	}()
	select {
	case got := <-res:
		if got.found || got.fresh {
			t.Fatalf("found=%v fresh=%v, want a miss that is not fresh (503)", got.found, got.fresh)
		}
	case <-time.After(5 * time.Second):
		close(feed.gate)
		t.Fatal("the wait did not end at CatchUpWait (50 ms)")
	}
	if got := readCatchUpCounts().minus(before); got != (catchUpCounts{timeout: 1}) {
		t.Fatalf("catch-up metrics moved by %+v, want one timeout", got)
	}
	close(feed.gate)
	waitCount(t, before, func(c catchUpCounts) bool { return c.ok == 1 })
}

// TestCatchUpTimeoutKeepsAHit: when the wait runs out, a token the copy
// holds by then (the run loop brought it meanwhile) is answered as it
// stands. Only a miss becomes the 503.
func TestCatchUpTimeoutKeepsAHit(t *testing.T) {
	feed := newFakeFeed()
	_, rec := mint(t, "ci", "payments", controlplane.RoleRunner)
	feed.put(rec)
	m, _ := newCatchUpMirror(t, feed, time.Second)
	if got, found, fresh := m.lookupUnchecked(rec.ID, "timeout"); !found || !fresh || got.ID != rec.ID {
		t.Fatalf("held token: found=%v fresh=%v, want it as it stands", found, fresh)
	}
	if _, found, fresh := m.lookupUnchecked("tok_unknown0000", "timeout"); found || fresh {
		t.Fatalf("unknown id: found=%v fresh=%v, want a miss that is not fresh", found, fresh)
	}
}

// TestCatchUpPollIsBounded: the poll has the same bound, under the
// daemon's context, so one that hangs frees the slot for the next.
func TestCatchUpPollIsBounded(t *testing.T) {
	feed := newGatedFeed()
	m, _ := newCatchUpMirror(t, feed, 50*time.Millisecond)
	feed.hold.Store(true)
	feed.honorCtx.Store(true) // never opened: the poll ends on its own bound
	p := m.catchUp()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the held poll never ended")
	}
	if !errors.Is(p.err, context.DeadlineExceeded) {
		t.Fatalf("poll err = %v, want its deadline", p.err)
	}
	m.catchUpMu.Lock()
	cur := m.catchUpCur
	m.catchUpMu.Unlock()
	if cur != nil {
		t.Fatal("a finished poll must free the slot")
	}
}

// waitCount waits for the catch-up metrics, as deltas from before, to
// meet ok: a poll that outlives its waiters is counted when it ends.
func waitCount(t *testing.T, before catchUpCounts, ok func(catchUpCounts) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok(readCatchUpCounts().minus(before)) {
		if time.Now().After(deadline) {
			t.Fatalf("catch-up metrics moved by %+v", readCatchUpCounts().minus(before))
		}
		time.Sleep(time.Millisecond)
	}
}

// TestCatchUpRequestGivesUp: a caller that goes away stops waiting, and
// the poll it started still runs for anyone else.
func TestCatchUpRequestGivesUp(t *testing.T) {
	feed := newGatedFeed()
	m, _ := newCatchUpMirror(t, feed, 10*time.Second)
	feed.hold.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.LookupAfterCatchUp(ctx, "tok_unknown0000")
		close(done)
	}()
	waitEntered(t, feed.entered)
	before := readCatchUpCounts()
	cancel()
	<-done
	close(feed.gate)
	waitCount(t, before, func(c catchUpCounts) bool { return c == catchUpCounts{ok: 1, timeout: 1} })
}

// TestCatchUpOutcomes: a copy waiting for a page walk skips the catch-up
// (a walk is the run loop's, never a request's), and a failed poll is an
// error; both answer from the copy as it is.
func TestCatchUpOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(m *TokenMirror, f *fakeFeed)
		want  catchUpCounts
	}{
		{"a walk is due: skipped", func(m *TokenMirror, _ *fakeFeed) { m.needResync.Store(true) }, catchUpCounts{skipped: 1, unchecked: 1}},
		{"the server tier fails: error", func(_ *TokenMirror, f *fakeFeed) { f.changesErr = errors.New("down") }, catchUpCounts{errs: 1, unchecked: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feed := newFakeFeed()
			m, _ := newCatchUpMirror(t, feed, time.Second)
			tc.setup(m, feed)
			before := readCatchUpCounts()
			if _, found, fresh := m.LookupAfterCatchUp(context.Background(), "tok_unknown0000"); found || fresh {
				t.Fatalf("found=%v fresh=%v, want a miss that is not fresh (503)", found, fresh)
			}
			if got := readCatchUpCounts().minus(before); got != tc.want {
				t.Fatalf("catch-up metrics moved by %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestCatchUpEndsWithTheDaemon: a catch-up waiting out the gap belongs to
// Run's context, so a daemon that stops ends it (as an error), and the
// request answers from the copy.
func TestCatchUpEndsWithTheDaemon(t *testing.T) {
	feed := newFakeFeed()
	clock := &mirrorClock{now: testNow}
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	m := NewTokenMirror(feed, MirrorConfig{Now: clock.Now, Sleep: func(c context.Context, d time.Duration) bool {
		if c == ctx {
			// The run loop's own wait after its first sync: stop here
			// until the test is done.
			select {
			case ran <- struct{}{}:
			default:
			}
			<-c.Done()
			return false
		}
		return c.Err() == nil
	}})
	stopped := make(chan struct{})
	go func() { m.Run(ctx); close(stopped) }()
	<-ran
	m.LookupAfterCatchUp(context.Background(), "tok_unknown0000") // poll 1, at once
	cancel()
	<-stopped
	before := readCatchUpCounts()
	// Poll 2 is due a gap later; its wait sees Run's context ended.
	if _, found, fresh := m.LookupAfterCatchUp(context.Background(), "tok_unknown0000"); found || fresh {
		t.Fatalf("found=%v fresh=%v, want a miss that is not fresh (503)", found, fresh)
	}
	if got := readCatchUpCounts().minus(before); got.errs != 1 || got.unchecked != 1 {
		t.Fatalf("catch-up metrics moved by %+v, want one error poll and one unchecked lookup", got)
	}
}

// twoServerFeed answers from two servers at different points, the way a
// mirror's polls can reach a lagging follower and a current leader. The
// token was made at version 1 and revoked at version 2. Call 1 reaches the
// lagging server (it has only the create) and is held at gate; call 2
// reaches the current one. Pages are empty at version 0.
type twoServerFeed struct {
	rec         TokenRecord
	armed       atomic.Bool
	n           atomic.Int64
	gate        chan struct{}
	entered     chan struct{}
	inflight    atomic.Int64
	maxInflight atomic.Int64
}

func (f *twoServerFeed) FetchTokenChanges(ctx context.Context, since uint64) ([]byte, error) {
	if !f.armed.Load() {
		return nil, ErrTokensUnchanged
	}
	cur := f.inflight.Add(1)
	defer f.inflight.Add(-1)
	for m := f.maxInflight.Load(); cur > m && !f.maxInflight.CompareAndSwap(m, cur); m = f.maxInflight.Load() {
	}
	var resp TokenChanges
	if f.n.Add(1) == 1 {
		// The lagging server, at version 1.
		if since >= 1 {
			return nil, ErrTokensUnchanged
		}
		rec := f.rec
		rec.Version = 1
		resp = TokenChanges{Changes: []TokenChange{{Index: 1, ID: rec.ID, Token: &rec}}, Next: 1}
		body, _ := json.Marshal(resp)
		f.entered <- struct{}{}
		select {
		case <-f.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return body, nil
	}
	// The current server, at version 2: the token is sent once, as deleted.
	if since >= 2 {
		return nil, ErrTokensUnchanged
	}
	resp = TokenChanges{Changes: []TokenChange{{Index: 2, ID: f.rec.ID, Deleted: true}}, Next: 2}
	return json.Marshal(resp)
}

func (f *twoServerFeed) FetchTokenPage(context.Context, string, int) ([]byte, error) {
	return json.Marshal(TokenPage{Tokens: []TokenRecord{}})
}

// TestCatchUpNeverBringsBackARevokedToken: the run loop's poll and a
// catch-up never run at once. If they did, both would read cursor 0; the
// current server's delete (version 2) would merge first and the lagging
// server's create (version 1) after it, and the revoked token would be
// back in the copy for good (the cursor is already past both). Polls run
// one at a time from the cursor, so the second one reads from version 1
// and gets the delete.
func TestCatchUpNeverBringsBackARevokedToken(t *testing.T) {
	tok, rec := mint(t, "gone", "payments", controlplane.RoleRunner)
	feed := &twoServerFeed{rec: rec, gate: make(chan struct{}), entered: make(chan struct{}, 2)}
	m, clock := newCatchUpMirror(t, feed, 10*time.Second)
	feed.armed.Store(true)

	loop := make(chan error, 1)
	go func() { loop <- m.Sync(context.Background()) }()
	waitEntered(t, feed.entered) // the loop's poll read the lagging server and is held

	a := NewTokenAuthenticator(m, nil).CatchUpOnForward(testForwarded)
	a.now = clock.Now
	res := make(chan error, 1)
	go func() {
		_, _, err := a.Authenticate(tokenRequest(true), tok.Plaintext())
		res <- err
	}()
	waitJoined(t, m, 1)
	time.Sleep(20 * time.Millisecond) // room for a second poll to reach the feed, if it could
	close(feed.gate)
	if err := <-loop; err != nil {
		t.Fatal(err)
	}
	wantReason(t, <-res, controlplane.RejectUnknownOrRevoked)
	if found, _ := lookupState(m, rec.ID); found {
		t.Fatal("the revoked token is back in the copy")
	}
	if got := feed.maxInflight.Load(); got != 1 {
		t.Fatalf("%d polls ran at once, want 1", got)
	}
	if m.Cursor() != 2 {
		t.Fatalf("cursor = %d, want 2", m.Cursor())
	}
}

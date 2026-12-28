package identity

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// The token mirror (plans/identity-and-access.md §5.4): every cluster node
// that holds no Raft state keeps a full in-memory copy of the token list, so
// checking a token is a local map read and a spray of unknown ids never
// reaches the server tier. It is the placement feed's cursor idea
// (internal/cluster/agent_placement_feed.go), simplified to a 5 s poll:
//
//	not synced ─► page walk (every page carries its server's version V)
//	            ─► catch up: changes since min(V) until 304 ─► synced, cursor
//	synced ────► changes?since=cursor every SB_IDENTITY_SYNC_INTERVAL (+jitter)
//	            ├─ 304 (cursor current) ─────────► fresh
//	            ├─ delta (from the change ring) ─► merge, cursor = Next, fresh
//	            └─ resnapshot (cursor older than the ring)
//	                 ─► wait a random 0–30 s ─► page walk again
//
// Merging keeps the higher version: a row is replaced only by one at least
// as new, and a delete at index I removes a row only if the row's version is
// not above I. Deletes travel as versioned tombstones, so a page walk that
// read a token before it was revoked cannot bring it back: the catch-up
// replays the revoke (CEO review finding 4.4).
//
// The resnapshot wait spreads a ring overflow over 30 s, so 2,000 mirrors do
// not page-walk the server tier at once (finding 7.3). Network errors keep
// the current copy and retry with backoff (5 s doubling to 30 s). Once the
// copy is older than SB_IDENTITY_MAX_STALE the mirror answers "not fresh"
// and TokenAuthenticator refuses tokens with 503, except on metrics.read
// routes (D16).
//
// A request a caller sends straight to this node never triggers a sync: its
// lookup is a map read. The first sync starts with the daemon and retries
// in the same loop, so that path never calls the server tier, even before
// the first sync (L2, D21).
//
// The one exception is a request a live cluster peer forwarded here (#2025).
// The peer took the token from its own copy, so a miss here is this copy
// running up to one poll behind the peer's, and the caller would get a 401
// for a token that works. LookupAfterCatchUp polls once and looks again:
//
//	forwarded miss ─► join the catch-up poll in flight, or start one
//	                  (at most one per CatchUpGap, single-flight per node)
//	              ─► the same poll the loop runs (pollMu: one at a time,
//	                 from the cursor, merged by the version rule)
//	              ─► look again; still unknown ─► the same 401 as before
//	              ─► no word from the server tier (the poll failed or was
//	                 skipped, or the wait ran out): this copy saw the id
//	                 deleted within its max-stale (a tombstone) ─► 401
//	                 (#2044); otherwise ─► 503, retry
//
// A caller outside the cluster cannot start one: only the internal
// listener's live, admitted peers forward, and they check the token first.
// Whatever the peers send, at most one catch-up poll a second leaves this
// node. The wait is bounded by CatchUpWait, after which the request is
// answered from the copy as it is.

// TokenChange is one token's latest state since a cursor.
type TokenChange struct {
	// Index is the Raft index of the newest change to this id in the
	// served range. A delete removes a mirror's row only if the row's
	// Version is not above Index.
	Index   uint64       `json:"index"`
	ID      string       `json:"id"`
	Deleted bool         `json:"deleted,omitempty"`
	Token   *TokenRecord `json:"token,omitempty"`
	// Proposer and CallID, on a delete, say who proposed it ("node:<id>"
	// or "server:<id>") and the call whose action-log event logs it. Empty
	// is unknown: from before the cluster's gate, or from a server on an
	// older build.
	Proposer string `json:"proposer,omitempty"`
	CallID   string `json:"call_id,omitempty"`
}

// TokenChanges answers GET /v1/cluster/internal/tokens?since=N.
type TokenChanges struct {
	Changes []TokenChange `json:"changes"`
	// Next is the cursor to send as since on the next poll.
	Next uint64 `json:"next"`
	// More means the byte budget cut the response short: poll again now.
	More bool `json:"more,omitempty"`
	// Resnapshot means the server's change ring no longer covers since.
	Resnapshot bool   `json:"resnapshot,omitempty"`
	Floor      uint64 `json:"floor"`
	// Uncarry is the cell's uncarry record when it was written past
	// since (token_uncarry.go).
	Uncarry *TokenUncarry `json:"uncarry,omitempty"`
}

// TokenPage is one page of the full token list, in id order.
type TokenPage struct {
	Tokens []TokenRecord `json:"tokens"`
	// Next is the id to send as after for the following page; "" at the end.
	Next string `json:"next,omitempty"`
	// Version is the serving server's token version when it read the page.
	Version uint64 `json:"version"`
	// Uncarry is the cell's uncarry record, on the first page only.
	Uncarry *TokenUncarry `json:"uncarry,omitempty"`
}

// TokenFeed fetches the server tier's token feed (cluster.Agent implements
// it with its control-plane client). It returns raw JSON so the mirror can
// refuse an oversized page before decoding it.
type TokenFeed interface {
	// FetchTokenChanges returns a TokenChanges body, or ErrTokensUnchanged
	// when nothing changed since the cursor (a 304).
	FetchTokenChanges(ctx context.Context, since uint64) ([]byte, error)
	// FetchTokenPage returns a TokenPage body.
	FetchTokenPage(ctx context.Context, after string, limit int) ([]byte, error)
}

var (
	// ErrTokensUnchanged is a 304 from the feed: the cursor is current.
	ErrTokensUnchanged = errors.New("identity: no token changes since the cursor")
	// ErrMirrorPageTooLarge refuses a feed response over MaxMirrorPageBytes
	// (CEO review finding 5.5).
	ErrMirrorPageTooLarge = errors.New("identity: token mirror page exceeds the size cap")
	// errResnapshot asks the run loop for a jittered page walk.
	errResnapshot = errors.New("identity: token feed asked for a resnapshot")
)

// MaxMirrorPageBytes caps one feed response: the FSM read budget
// (internal/cluster placementPageByteBudget). The server pages well under
// it; anything larger is a misbehaving server and is refused undecoded.
const MaxMirrorPageBytes = 12 << 20

// Mirror defaults (setup/config-defaults.md).
const (
	DefaultSyncInterval     = 5 * time.Second
	DefaultMaxStale         = 60 * time.Second
	DefaultResnapshotSpread = 30 * time.Second
	defaultPageLimit        = 2000
	maxSyncBackoff          = 30 * time.Second
	// DefaultCatchUpGap is the least time between two catch-up polls on one
	// node. It caps the extra load at one poll a second per node, whatever
	// the request rate: every forwarded miss on a node in the same second
	// shares one poll, so the cap does not grow with sandboxes or traffic.
	// At 2,000 nodes the worst case, every node missing every second, is
	// 2,000 delta polls a second on the server tier (each a 304 or a small
	// delta, the request the loop already sends), next to the loop's steady
	// ~360 a second. In practice a miss needs a token made in the last poll
	// interval, and one catch-up brings it, so a token costs each node that
	// serves it at most one or two polls.
	DefaultCatchUpGap = time.Second
	// DefaultCatchUpWait bounds how long a forwarded request waits for the
	// catch-up: one gap and one delta poll (a round trip to a server, a few
	// milliseconds on a healthy tier). The forward itself sets no response
	// deadline (it streams), so the bound is set against the caller: under
	// the mirror's own request timeout (5 s), and small next to a create.
	// After it the request is answered from the copy as it is, as before.
	DefaultCatchUpWait = 2 * time.Second
	// DefaultMaxTombstones caps the deleted ids a copy remembers (#2044,
	// tombstoneLocked). One costs about 120 bytes (the map entry, the id,
	// and its place in the expiry queue), so the cap is about 12 MB, and
	// it holds 100,000 deletes within the max-stale. Past it the oldest
	// goes first, and a forwarded miss on that id whose catch-up poll
	// cannot reach a server gets the 503 again, as before tombstones.
	DefaultMaxTombstones = 100_000
	// maxPollsPerSync bounds one Sync's "More" loop, so a server that keeps
	// saying More cannot pin the loop; the next tick carries on.
	maxPollsPerSync = 64
)

// MirrorConfig tunes a TokenMirror. Zero values take the defaults; tests
// inject the clock, the random source and the sleep.
type MirrorConfig struct {
	SyncInterval time.Duration
	MaxStale     time.Duration
	// StaleFloor, when set, returns a floor for MaxStale, read on every
	// lookup: the life of a cut-off grant (plans/managed-sandbox-plane.md
	// Phase 3 item 6), so a token keeps working as long as the grant that
	// lets the data plane create during a cut. Grants are not built yet, so
	// nothing sets it; zero leaves MaxStale as it is.
	StaleFloor       func() time.Duration
	ResnapshotSpread time.Duration
	PageLimit        int
	CatchUpGap       time.Duration
	CatchUpWait      time.Duration
	MaxTombstones    int
	Logger           *slog.Logger
	Now              func() time.Time
	// Rand returns a uniform float in [0, 1).
	Rand func() float64
	// Sleep waits d or until ctx ends; false means ctx ended.
	Sleep func(ctx context.Context, d time.Duration) bool
	// RecordKeys turns on the check of a split cell's signed records
	// (record_gate.go): set on a remote cell's gateways and workers only.
	// nil everywhere else, and a lookup is the map read it always was.
	RecordKeys RecordKeys
	// Carry keeps the token carry of a cell generation reset in the
	// node's database (mirror_reset.go); nil carries nothing.
	Carry CarryStore
	// OnResetting is told when a reset starts waiting for its walk (true)
	// and when the walk lands (false): the resetting{key=tokens} gauge.
	OnResetting func(bool)
	// CellGeneration is the cell generation id this node confirmed: an
	// uncarry of that generation only is applied (token_uncarry.go). nil
	// applies none.
	CellGeneration func() string
}

func (c MirrorConfig) withDefaults() MirrorConfig {
	if c.SyncInterval <= 0 {
		c.SyncInterval = DefaultSyncInterval
	}
	if c.MaxStale <= 0 {
		c.MaxStale = DefaultMaxStale
	}
	if c.ResnapshotSpread <= 0 {
		c.ResnapshotSpread = DefaultResnapshotSpread
	}
	if c.PageLimit <= 0 {
		c.PageLimit = defaultPageLimit
	}
	if c.CatchUpGap <= 0 {
		c.CatchUpGap = DefaultCatchUpGap
	}
	if c.CatchUpWait <= 0 {
		c.CatchUpWait = DefaultCatchUpWait
	}
	if c.MaxTombstones <= 0 {
		c.MaxTombstones = DefaultMaxTombstones
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Rand == nil {
		c.Rand = rand.Float64
	}
	if c.Sleep == nil {
		c.Sleep = sleepCtx
	}
	return c
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// TokenMirror is a non-Raft node's copy of the token list.
type TokenMirror struct {
	feed    TokenFeed
	cfg     MirrorConfig
	started time.Time

	mu     sync.RWMutex
	rows   map[string]TokenRecord
	cursor uint64
	synced bool
	// tombs are the ids this copy saw deleted, each with when it saw the
	// delete (unix nano), for the max-stale (#2044). tombQueue holds them
	// in that order from tombHead on, for expiry and the cap; an entry
	// whose seq no longer matches tombs is spent (the id was cleared, and
	// maybe deleted again since). tombSeq numbers the entries. All under
	// mu.
	tombs     map[string]tombMark
	tombQueue []tombstone
	tombHead  int
	tombSeq   uint64
	// The cell generation reset (mirror_reset.go), under mu: carried are
	// the tokens refused after a restore whatever the list says;
	// resetEpoch counts resets, so a walk begun before one is dropped;
	// everSynced and copyCursor are the copy a reset's confirm stores as
	// the carry base (cursor drops to 0 at a reset; copyCursor does not);
	// copyGeneration is the cell generation the walk that made the copy
	// started under, which tells the store that a base of that id is one
	// whose walk landed (review P2-C on #2117).
	carried        map[string]struct{}
	resetEpoch     uint64
	everSynced     bool
	copyCursor     uint64
	copyGeneration string
	// uncarryIndex is the highest uncarry record applied (applyUncarry),
	// for uncarryGeneration: an index of one generation says nothing of
	// another's.
	uncarryIndex      uint64
	uncarryGeneration string
	// uncarryRetry is an uncarry record the store could not release, kept
	// to try again at uncarryRetryAt, on the sync backoff (releaseUncarry,
	// #2122). Under pollMu.
	uncarryRetry   *TokenUncarry
	uncarryRetryAt time.Time
	uncarryBackoff time.Duration
	// resetWindow is the next walk's wait after a reset (nanos; -1 for
	// none); resetting is true from a reset until its walk lands.
	resetWindow atomic.Int64
	resetting   atomic.Bool
	// resettingMu orders the gauge's updates (publishResetting).
	resettingMu sync.Mutex

	// gate checks each record a lookup returns; nil off a split cell.
	gate *recordGate

	// needResync: the next Sync page-walks. forced: the server asked for it
	// (a resnapshot), so the run loop waits the spread first. Only the
	// first sync at boot walks at once.
	needResync atomic.Bool
	forced     atomic.Bool
	// lastSync is the unix-nano time of the last sync that reached the
	// server tier and left the copy current.
	lastSync atomic.Int64

	// pollMu runs one poll or page walk at a time, the loop's or a
	// catch-up's. Each reads the cursor under it, so polls stay in cursor
	// order: two polls from the same cursor, answered by servers at
	// different points, could otherwise merge an older answer after a newer
	// one and bring back a token the newer one deleted.
	pollMu sync.Mutex
	// catchUpMu guards catchUpCur (the catch-up poll pending or in flight)
	// and catchUpLast (when the last one was due to start).
	catchUpMu   sync.Mutex
	catchUpCur  *catchUpPoll
	catchUpLast time.Time
	// runCtx is Run's context: a catch-up poll belongs to the node, not to
	// the request that started it, so it ends with the daemon, not the call.
	runCtx atomic.Pointer[context.Context]

	staleLogged bool // run loop only
}

// catchUpPoll is one catch-up poll that every forwarded miss in its window
// shares. done closes when it has run; skipped and err say how. waiters
// counts the lookups that joined it (under catchUpMu).
type catchUpPoll struct {
	start   time.Time
	done    chan struct{}
	waiters int
	skipped bool
	err     error
}

// NewTokenMirror builds a mirror over feed. It holds nothing until Run (or
// Sync) completes its first page walk, and is never fresh before that.
func NewTokenMirror(feed TokenFeed, cfg MirrorConfig) *TokenMirror {
	cfg = cfg.withDefaults()
	m := &TokenMirror{feed: feed, cfg: cfg, started: cfg.Now(), rows: map[string]TokenRecord{}, tombs: map[string]tombMark{}, carried: map[string]struct{}{}, gate: newRecordGate(cfg.RecordKeys, cfg.Logger)}
	m.needResync.Store(true)
	m.resetWindow.Store(-1)
	return m
}

// LookupToken answers from the copy. fresh is false before the first sync
// and once the copy is older than MaxStale (or StaleFloor, if longer). On
// a split cell a record the customer's gateways did not sign as it stands,
// one they revoked, or one this node cannot check yet is not found
// (record_gate.go), on a stale copy too; one it cannot check yet is also
// not fresh, so the caller answers 503 and the client retries.
//
// A carried token (refused after a restore, mirror_reset.go) is not found,
// whatever the restored list says.
func (m *TokenMirror) LookupToken(id string) (TokenRecord, bool, bool) {
	m.mu.RLock()
	rec, ok := m.rows[id]
	if ok && m.isCarriedLocked(id) {
		rec, ok = TokenRecord{}, false
	}
	synced := m.synced
	m.mu.RUnlock()
	fresh := synced && m.age() <= m.maxStale()
	if ok && m.gate != nil {
		if pass, unchecked := m.gate.allow(rec); !pass {
			// A record the gate could not check is not fresh: 503, never
			// the 401 of a bad token (a remote worker before its mount
			// holds the gateways' root, #2004).
			return TokenRecord{}, false, fresh && !unchecked
		}
	}
	return rec, ok, fresh
}

// maxStale is MaxStale, raised to StaleFloor's answer when that is longer.
func (m *TokenMirror) maxStale() time.Duration {
	if m.cfg.StaleFloor != nil {
		if floor := m.cfg.StaleFloor(); floor > m.cfg.MaxStale {
			return floor
		}
	}
	return m.cfg.MaxStale
}

// Age is how long since the copy was last known current. Before the first
// sync it is the time since the mirror started.
func (m *TokenMirror) Age() time.Duration { return m.age() }

func (m *TokenMirror) age() time.Duration {
	last := m.lastSync.Load()
	if last == 0 {
		return m.cfg.Now().Sub(m.started)
	}
	return m.cfg.Now().Sub(time.Unix(0, last))
}

// Len is the number of tokens in the copy.
func (m *TokenMirror) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.rows)
}

// Cursor is the feed position the copy is current to.
func (m *TokenMirror) Cursor() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cursor
}

// Run keeps the copy current until ctx ends.
func (m *TokenMirror) Run(ctx context.Context) {
	activeMirror.Store(m)
	defer activeMirror.CompareAndSwap(m, nil)
	m.runCtx.Store(&ctx)
	backoff := m.cfg.SyncInterval
	// The carried tokens load before the first sync: until they do, the
	// copy is never fresh, so no carried token is taken in the meantime.
	for {
		err := m.loadCarry(ctx)
		if err == nil {
			break
		}
		m.logWarn("identity: could not read the token carry; API tokens are refused until it loads", "err", err, "retry_in", backoff)
		if !m.cfg.Sleep(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, maxSyncBackoff)
	}
	backoff = m.cfg.SyncInterval
	for ctx.Err() == nil {
		if m.forced.Load() {
			if !m.cfg.Sleep(ctx, m.walkDelay()) {
				return
			}
		}
		err := m.Sync(ctx)
		wait := m.pollDelay()
		switch {
		case err == nil:
			backoff = m.cfg.SyncInterval
			m.noteFresh()
		case errors.Is(err, errResnapshot), errors.Is(err, errResetDuringWalk):
			wait = 0 // the jittered wait happens at the top of the loop
		default:
			if ctx.Err() != nil {
				return
			}
			m.logWarn("identity: token mirror sync failed; keeping the current copy", "err", err, "retry_in", backoff)
			wait = backoff
			backoff = min(backoff*2, maxSyncBackoff)
			m.noteStale()
		}
		if !m.cfg.Sleep(ctx, wait) {
			return
		}
	}
}

// ResnapshotDelay is how long a mirror the server told to resnapshot waits
// before its page walk: uniform over ResnapshotSpread, so a ring overflow
// that hits every mirror at once spreads their walks over 30 s (7.3).
func (m *TokenMirror) ResnapshotDelay() time.Duration {
	return time.Duration(m.cfg.Rand() * float64(m.cfg.ResnapshotSpread))
}

// pollDelay is the sync interval plus up to a fifth of it, so polls from
// many nodes drift apart instead of arriving in lockstep.
func (m *TokenMirror) pollDelay() time.Duration {
	return m.cfg.SyncInterval + time.Duration(m.cfg.Rand()*float64(m.cfg.SyncInterval/5))
}

// Sync runs one step: the page walk if one is due, otherwise one poll.
func (m *TokenMirror) Sync(ctx context.Context) error {
	m.pollMu.Lock()
	defer m.pollMu.Unlock()
	var err error
	if m.needResync.Load() {
		err = m.resync(ctx)
	} else {
		err = m.poll(ctx)
	}
	// A quiet cell answers no change, so the poll above may not have
	// reached its release: try a kept one here once it is due.
	m.releaseUncarry(ctx, nil)
	return err
}

// TokenCatchUp is a token index that can catch up before it answers a
// forwarded miss (TokenMirror). TokenAuthenticator calls it only for a
// request a live cluster peer forwarded. fresh false means the copy could
// not be checked against the server tier for this token, so the caller
// answers 503 (retry), as for a stale copy.
type TokenCatchUp interface {
	LookupAfterCatchUp(ctx context.Context, id string) (rec TokenRecord, found, fresh bool)
}

// LookupAfterCatchUp answers a lookup that missed on a forwarded request:
// it waits for a catch-up poll that began at or after the miss, then looks
// again. A miss joins the poll pending or in flight. If that one began
// before the miss and the token is still unknown, it waits for the next
// one too, since the earlier poll may have read the server before the
// token was made. Either way the wait ends at CatchUpWait. A token the
// poll did not bring stays unknown, and a revoked one stays revoked (the
// poll merges under the version rule, in cursor order).
//
// When the token is still unknown and the server tier was not asked (the
// poll failed, it was skipped for a page walk, or the wait ran out), the
// answer is not fresh. The peer took the token from its own copy, so
// "unknown" would be a guess. Not fresh is a 503 the client can retry, and
// it still refuses the call: nothing is ever taken because a poll failed.
//
// The one exception is an id this copy saw deleted within its max-stale
// (tombstoned): then the peer's copy is the one behind, and unknown, fresh,
// is the 401 the token has on every copy that caught up (#2044). The
// tombstone turns only that "no word" answer into a 401, and only when
// its id cannot come back: a renewal successor's tombstone, or one for a
// row this copy never held, still gets the 503 (tombMark's renewed). The
// poll still runs first, because an id can come back: a renewal
// successor's id comes from its parent's (identitywire.RenewalTokenID),
// so one revoked unused is made again under the same id, and the poll
// brings that row (#2025).
func (m *TokenMirror) LookupAfterCatchUp(ctx context.Context, id string) (TokenRecord, bool, bool) {
	arrived := m.cfg.Now()
	ctx, cancel := context.WithTimeout(ctx, m.cfg.CatchUpWait)
	defer cancel()
	for {
		p := m.catchUp()
		select {
		case <-p.done:
		case <-ctx.Done():
			return m.lookupUnchecked(id, "timeout")
		}
		rec, found, fresh := m.LookupToken(id)
		if found {
			catchUpLookups.Add("found", 1)
			return rec, found, fresh
		}
		// The poll brought a record the gate could not check (record_gate
		// uncheckedReason), or the copy went stale: no word, as for a poll
		// that failed, not the 401 below.
		if p.skipped || p.err != nil || !fresh {
			return m.lookupUnchecked(id, "unchecked")
		}
		if !p.start.Before(arrived) {
			catchUpLookups.Add("unknown", 1)
			return rec, found, fresh
		}
	}
}

// lookupUnchecked is the copy's answer when the server tier gave no word
// (why: "timeout" or "unchecked"; the poll failed, was skipped, or ran out
// of time): a token the copy holds by now (the run loop may have brought
// it) as it stands; a miss on an id this copy saw deleted that cannot come
// back as unknown and fresh, a 401; any other miss as not fresh, a 503,
// the tombstone of a renewal successor included (tombMark's renewed). It
// counts the answer in catchUpLookups.
func (m *TokenMirror) lookupUnchecked(id, why string) (TokenRecord, bool, bool) {
	rec, found, fresh := m.LookupToken(id)
	if found {
		// The run loop brought it while the wait ran.
		catchUpLookups.Add(why, 1)
		return rec, found, fresh
	}
	if live, renewed := m.tombstoneOf(id); live && !renewed {
		catchUpLookups.Add("tombstoned", 1)
		return TokenRecord{}, false, true
	}
	catchUpLookups.Add(why, 1)
	return rec, false, false
}

// catchUp returns the catch-up poll pending or in flight, or starts one:
// now, or when CatchUpGap has passed since the last one was due.
func (m *TokenMirror) catchUp() *catchUpPoll {
	m.catchUpMu.Lock()
	defer m.catchUpMu.Unlock()
	if p := m.catchUpCur; p != nil {
		p.waiters++
		return p
	}
	start := m.cfg.Now()
	if !m.catchUpLast.IsZero() {
		if next := m.catchUpLast.Add(m.cfg.CatchUpGap); next.After(start) {
			start = next
		}
	}
	p := &catchUpPoll{start: start, done: make(chan struct{}), waiters: 1}
	m.catchUpCur, m.catchUpLast = p, start
	go m.runCatchUp(p)
	return p
}

// runCatchUp runs p at its start time, then lets every waiter look again.
// It runs under Run's context, bounded by CatchUpWait, so a request that
// gives up does not cancel a poll others share.
func (m *TokenMirror) runCatchUp(p *catchUpPoll) {
	base := context.Background()
	if rc := m.runCtx.Load(); rc != nil {
		base = *rc
	}
	if d := p.start.Sub(m.cfg.Now()); d > 0 && !m.cfg.Sleep(base, d) {
		p.err = base.Err()
	} else {
		ctx, cancel := context.WithTimeout(base, m.cfg.CatchUpWait)
		p.skipped, p.err = m.catchUpOnce(ctx)
		cancel()
	}
	switch {
	case p.skipped:
		catchUpPolls.Add("skipped", 1)
	case p.err != nil:
		catchUpPolls.Add("error", 1)
	default:
		catchUpPolls.Add("ok", 1)
	}
	m.catchUpMu.Lock()
	m.catchUpCur = nil
	m.catchUpMu.Unlock()
	close(p.done)
}

// catchUpOnce is one poll, as the loop runs it. A copy waiting for a page
// walk is skipped: a walk is the loop's to run, never a request's.
func (m *TokenMirror) catchUpOnce(ctx context.Context) (skipped bool, err error) {
	m.pollMu.Lock()
	defer m.pollMu.Unlock()
	if m.needResync.Load() {
		return true, nil
	}
	return false, m.poll(ctx)
}

func (m *TokenMirror) poll(ctx context.Context) error {
	for i := 0; i < maxPollsPerSync; i++ {
		m.mu.RLock()
		since := m.cursor
		m.mu.RUnlock()
		body, err := m.feed.FetchTokenChanges(ctx, since)
		if errors.Is(err, ErrTokensUnchanged) {
			// A quiet cell still lets its tombstones expire.
			m.mu.Lock()
			m.pruneTombstonesLocked(m.cfg.Now().UnixNano())
			m.mu.Unlock()
			m.markSynced()
			return nil
		}
		if err != nil {
			return err
		}
		var resp TokenChanges
		if err := decodeMirrorBody(body, &resp); err != nil {
			return err
		}
		if resp.Resnapshot {
			m.requestResnapshot(since, resp.Floor)
			return errResnapshot
		}
		var gone []string
		m.mu.Lock()
		now := m.cfg.Now().UnixNano()
		for _, ch := range resp.Changes {
			// Read before the merge drops it: whether the id can come back.
			prev, held := m.rows[ch.ID]
			mergeTokenChange(m.rows, ch)
			if _, ok := m.rows[ch.ID]; !ok {
				gone = append(gone, ch.ID)
				if ch.Deleted {
					m.tombstoneLocked(ch.ID, now, tombRenewed(prev, held))
				}
			} else {
				delete(m.tombs, ch.ID)
			}
		}
		m.pruneTombstonesLocked(now)
		if resp.Next > m.cursor {
			m.cursor = resp.Next
		}
		if m.synced {
			m.copyCursor = m.cursor
		}
		m.mu.Unlock()
		m.gate.forget(gone...)
		m.releaseUncarry(ctx, resp.Uncarry)
		if !resp.More {
			m.markSynced()
			return nil
		}
	}
	return nil
}

func (m *TokenMirror) requestResnapshot(since, floor uint64) {
	m.needResync.Store(true)
	m.forced.Store(true)
	mirrorResnapshots.Add(1)
	m.logInfo("identity: token mirror cursor is older than the server's change ring; resnapshotting",
		"since", since, "floor", floor)
}

// resync page-walks the full list, then replays every change since the
// lowest version any page was read at, and only then swaps the copy in.
func (m *TokenMirror) resync(ctx context.Context) error {
	// The generation the walk reads under, taken before the epoch: a
	// reset confirms its id before its event moves the epoch, so a walk
	// whose generation is already old is caught by the carry's key
	// (carryAfterWalk), and one that started first by the epoch.
	gen := m.cellGeneration()
	m.mu.RLock()
	epoch := m.resetEpoch
	m.mu.RUnlock()
	rows := make(map[string]TokenRecord)
	after := ""
	low := uint64(0)
	pages := 0
	var uncarry *TokenUncarry
	for {
		body, err := m.feed.FetchTokenPage(ctx, after, m.cfg.PageLimit)
		if err != nil {
			return err
		}
		var page TokenPage
		if err := decodeMirrorBody(body, &page); err != nil {
			return err
		}
		if pages == 0 || page.Version < low {
			low = page.Version
		}
		pages++
		uncarry = newerUncarry(uncarry, page.Uncarry)
		for _, rec := range page.Tokens {
			mergeTokenChange(rows, TokenChange{Index: rec.Version, ID: rec.ID, Token: &rec})
		}
		if page.Next == "" || page.Next <= after {
			break
		}
		after = page.Next
	}
	// Catch up from the lowest page version: a page served by a lagging
	// server, or read before a revoke landed, is corrected here, before
	// the copy is ever used (finding 4.4).
	cursor := low
	var deleted []string
	// deletedRenewed is tombMark's renewed for each deleted id, from the
	// row it last had.
	deletedRenewed := make(map[string]bool)
	for i := 0; i < maxPollsPerSync; i++ {
		body, err := m.feed.FetchTokenChanges(ctx, cursor)
		if errors.Is(err, ErrTokensUnchanged) {
			break
		}
		if err != nil {
			return err
		}
		var resp TokenChanges
		if err := decodeMirrorBody(body, &resp); err != nil {
			return err
		}
		if resp.Resnapshot {
			// The ring moved past the walk while it ran: walk again,
			// spread like any other resnapshot.
			m.requestResnapshot(cursor, resp.Floor)
			return errResnapshot
		}
		for _, ch := range resp.Changes {
			// Read before the merge drops it: whether the id can come
			// back. An id the walk did not hold is read from the old
			// copy below.
			if prev, held := rows[ch.ID]; held && ch.Deleted {
				deletedRenewed[ch.ID] = tombRenewed(prev, true)
			}
			mergeTokenChange(rows, ch)
			if ch.Deleted {
				deleted = append(deleted, ch.ID)
			}
		}
		uncarry = newerUncarry(uncarry, resp.Uncarry)
		if resp.Next > cursor {
			cursor = resp.Next
		}
		if !resp.More {
			break
		}
	}
	// A reset under the walk: it read a history the cell may no longer
	// have. Checked again under mu below, where the swap happens.
	if m.epochMoved(epoch) {
		return errResetDuringWalk
	}
	carried, carriedOK, err := m.carryAfterWalk(ctx, gen, rows)
	if err != nil {
		return err
	}
	// The deletes the catch-up replayed, and the ids the old copy held
	// that the walk did not find: each was deleted since this copy last
	// saw it (#2044); and the tombstoned ids the walk found again (a row
	// came back). Read under the read lock, so lookups go on: this walk
	// holds pollMu, so nothing else changes the rows or the tombstones
	// meanwhile.
	var back []string
	m.mu.RLock()
	for id, prev := range m.rows {
		if _, ok := rows[id]; !ok {
			deleted = append(deleted, id)
			if _, known := deletedRenewed[id]; !known {
				deletedRenewed[id] = tombRenewed(prev, true)
			}
		}
	}
	for id := range m.tombs {
		if _, ok := rows[id]; ok {
			back = append(back, id)
		}
	}
	m.mu.RUnlock()
	m.mu.Lock()
	if carriedOK {
		// Committed, so held whether or not this walk lands.
		m.carried = make(map[string]struct{}, len(carried))
		for _, id := range carried {
			m.carried[id] = struct{}{}
		}
	}
	if m.resetEpoch != epoch {
		m.mu.Unlock()
		return errResetDuringWalk
	}
	var gone []string
	for id := range m.carried {
		if _, ok := rows[id]; !ok {
			gone = append(gone, id)
			delete(m.carried, id)
		}
	}
	now := m.cfg.Now().UnixNano()
	for _, id := range deleted {
		if _, ok := rows[id]; !ok {
			// No entry: a replayed delete of a row neither the walk nor
			// the old copy held. This copy cannot tell, so it may come back.
			renewed, known := deletedRenewed[id]
			m.tombstoneLocked(id, now, renewed || !known)
		}
	}
	for _, id := range back {
		delete(m.tombs, id)
	}
	m.pruneTombstonesLocked(now)
	m.rows = rows
	m.cursor = cursor
	m.copyCursor = cursor
	m.copyGeneration = gen
	m.synced = true
	m.everSynced = true
	// Under mu: a poll may change the rows once they are the copy. The
	// gate never takes mu, so the order is safe.
	m.gate.retain(rows)
	// Under mu too: a reset moves the epoch under mu and sets these after,
	// so one that lands once mu is released is never cleared here (review
	// P3-1 on #2117).
	m.needResync.Store(false)
	m.forced.Store(false)
	endReset := m.resetting.Swap(false)
	m.mu.Unlock()
	m.markSynced()
	if carriedOK {
		m.dropCarryBase(ctx, gen)
	}
	m.pruneCarried(ctx, gone)
	if endReset {
		m.publishResetting()
	}
	// After the carry, so an uncarry of this generation lifts what the
	// walk just carried. A failure leaves the ids refused, the safe side,
	// and keeps the record for a retry.
	m.releaseUncarry(ctx, uncarry)
	m.logInfo("identity: token mirror synced from a full page walk", "tokens", len(rows), "cursor", cursor, "pages", pages)
	return nil
}

// epochMoved reports whether a reset came since epoch was read.
func (m *TokenMirror) epochMoved(epoch uint64) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.resetEpoch != epoch
}

// tombMark is one remembered delete: when this copy saw it (unix nano),
// the number of its expiry queue entry (seq), which tells a live entry
// from a spent one, and whether the id can come back (renewed).
//
// renewed: the deleted row was a renewal successor (RenewedFrom set), or
// this copy never held the row, so it cannot tell. A successor's id comes
// from its parent's, so a renewal makes it again with a new secret. A
// forwarded token under that id may be the new one, which works; this
// copy could not check it, so it is not refused as revoked (a 401) but
// left to retry (a 503). A plain token's id is random and never made
// again: its tombstone is proof enough for a 401.
type tombMark struct {
	at      int64
	seq     uint64
	renewed bool
}

// tombstone is one entry of the expiry queue: the id and its mark.
type tombstone struct {
	id  string
	at  int64
	seq uint64
}

// A tombstone answers a forwarded miss (LookupAfterCatchUp) that the server
// tier could not confirm, for an id this copy saw deleted: a 401, not the
// 503 a cut-off server tier would give a revoked token (#2044). It lasts
// the node's own max-stale (maxStale: SB_IDENTITY_MAX_STALE, or the higher
// floor of a remote-cell node, 6 h; aerolvm_identity_mirror_max_stale_seconds)
// from when this copy applied the delete. A peer forwards only a token its
// own copy holds while that copy is fresh, so after that no fresh peer can
// still hold a token deleted before then. An id can come back: a renewal
// successor revoked unused is made again under the same id (its id comes
// from its parent's, identitywire.RenewalTokenID). So the catch-up poll
// still runs first, and a row that comes back for the id wins over the
// tombstone and clears it. When the poll gives no word, only the tombstone
// of an id that cannot come back answers 401 (tombMark's renewed).

// tombstoneLocked remembers that id was deleted at now; renewed is
// tombMark's. An id already remembered keeps its first time, so a delete
// replayed again does not stretch its life. At MaxTombstones the oldest
// goes first.
func (m *TokenMirror) tombstoneLocked(id string, now int64, renewed bool) {
	if _, ok := m.tombs[id]; ok {
		return
	}
	for len(m.tombs) >= m.cfg.MaxTombstones && m.popTombstoneLocked() {
		mirrorTombstoneEvictions.Add(1)
	}
	m.tombSeq++
	m.tombs[id] = tombMark{at: now, seq: m.tombSeq, renewed: renewed}
	m.tombQueue = append(m.tombQueue, tombstone{id: id, at: now, seq: m.tombSeq})
}

// pruneTombstonesLocked drops the tombstones older than the max-stale. A
// spent entry at the front goes whatever its age; the first live one that
// is still young ends the prune.
func (m *TokenMirror) pruneTombstonesLocked(now int64) {
	cutoff := now - int64(m.maxStale())
	for m.tombHead < len(m.tombQueue) {
		e := m.tombQueue[m.tombHead]
		if t, live := m.tombs[e.id]; live && t.seq == e.seq && e.at >= cutoff {
			return
		}
		m.dropTombHeadLocked()
	}
}

// popTombstoneLocked drops the oldest live tombstone, and the spent
// entries before it. It reports whether one went.
func (m *TokenMirror) popTombstoneLocked() bool {
	for m.tombHead < len(m.tombQueue) {
		if m.dropTombHeadLocked() {
			return true
		}
	}
	return false
}

// dropTombHeadLocked takes the front queue entry off, and its tombstone
// with it if the entry is live (the id was not cleared, or cleared and
// deleted again, since). It reports whether a tombstone went.
func (m *TokenMirror) dropTombHeadLocked() bool {
	e := m.tombQueue[m.tombHead]
	m.tombQueue[m.tombHead] = tombstone{}
	m.tombHead++
	removed := false
	if t, ok := m.tombs[e.id]; ok && t.seq == e.seq {
		delete(m.tombs, e.id)
		removed = true
	}
	// Give the spent front back once it is most of the queue.
	if m.tombHead > 1024 && m.tombHead*2 > len(m.tombQueue) {
		m.tombQueue = append([]tombstone(nil), m.tombQueue[m.tombHead:]...)
		m.tombHead = 0
	}
	return removed
}

// tombstoned reports whether this copy saw id deleted within its
// max-stale.
func (m *TokenMirror) tombstoned(id string) bool {
	live, _ := m.tombstoneOf(id)
	return live
}

// tombstoneOf reports whether this copy saw id deleted within its
// max-stale, and whether the id can come back (tombMark's renewed).
func (m *TokenMirror) tombstoneOf(id string) (live, renewed bool) {
	m.mu.RLock()
	t, ok := m.tombs[id]
	m.mu.RUnlock()
	return ok && m.cfg.Now().UnixNano()-t.at <= int64(m.maxStale()), t.renewed
}

// tombRenewed is tombMark's renewed for a delete of id: prev is the row
// before the delete, held whether this copy had one.
func tombRenewed(prev TokenRecord, held bool) bool {
	return !held || prev.RenewedFrom != ""
}

// TombstoneLen is the number of deleted ids this copy remembers.
func (m *TokenMirror) TombstoneLen() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.tombs)
}

// mergeTokenChange applies one change under the higher-version rule.
func mergeTokenChange(rows map[string]TokenRecord, ch TokenChange) {
	cur, ok := rows[ch.ID]
	switch {
	case ch.Deleted:
		if ok && cur.Version <= ch.Index {
			delete(rows, ch.ID)
			if ch.Proposer == "" {
				mirrorUnknownDeletes.Add(1)
			}
		}
	case ch.Token != nil:
		if !ok || ch.Token.Version >= cur.Version {
			rows[ch.ID] = ch.Token.Clone()
		}
	}
}

func (m *TokenMirror) markSynced() { m.lastSync.Store(m.cfg.Now().UnixNano()) }

// noteFresh logs leaving the stale state once.
func (m *TokenMirror) noteFresh() {
	if m.staleLogged {
		m.staleLogged = false
		m.logInfo("identity: token mirror is current again; API tokens are accepted", "tokens", m.Len())
	}
}

// noteStale logs entering the stale state once.
func (m *TokenMirror) noteStale() {
	if limit := m.maxStale(); !m.staleLogged && m.age() > limit {
		m.staleLogged = true
		m.logWarn("identity: token mirror is stale; API tokens are refused with 503 except on metrics.read routes",
			"age", m.age().Round(time.Second), "max_stale", limit)
	}
}

func (m *TokenMirror) logWarn(msg string, args ...any) {
	if m.cfg.Logger != nil {
		m.cfg.Logger.Warn(msg, args...)
	}
}

func (m *TokenMirror) logInfo(msg string, args ...any) {
	if m.cfg.Logger != nil {
		m.cfg.Logger.Info(msg, args...)
	}
}

// decodeMirrorBody refuses an oversized body before decoding it (5.5).
func decodeMirrorBody(body []byte, out any) error {
	if len(body) > MaxMirrorPageBytes {
		mirrorPagesRefused.Add(1)
		return fmt.Errorf("%w: %d bytes, cap %d", ErrMirrorPageTooLarge, len(body), MaxMirrorPageBytes)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("identity: decode token feed: %w", err)
	}
	return nil
}

// Mirror metrics (plans/identity-and-access.md §5.15).
var (
	activeMirror atomic.Pointer[TokenMirror]
	// mirrorResnapshots counts page walks a server asked for.
	mirrorResnapshots = expvar.NewInt("aerolvm_identity_mirror_resnapshots_total")
	// mirrorPagesRefused counts feed responses refused over the size cap.
	mirrorPagesRefused = expvar.NewInt("aerolvm_identity_mirror_page_refused_total")
	// mirrorUnknownDeletes counts token deletes this copy applied that name
	// no proposer (TokenChange.Proposer): from before the cluster's gate,
	// or from a server on an older build. The action-log check raises no
	// alert for them; this count keeps them visible (Phase 4g A2c, D2).
	mirrorUnknownDeletes = expvar.NewInt("aerolvm_identity_mirror_unknown_deletes_total")
	// catchUpPolls counts catch-up polls by result: ok, error, or skipped
	// (the copy was waiting for a page walk).
	catchUpPolls = expvar.NewMap("aerolvm_identity_mirror_catchup_polls_total")
	// catchUpLookups counts forwarded misses by what the catch-up gave:
	// found (the token came with the poll), unknown (it did not: the same
	// 401 as before), unchecked (the poll failed or was skipped, or it
	// brought a record the record gate could not check yet: 503) or
	// timeout (no poll finished within CatchUpWait: 503). More lookups than
	// polls is the single-flight sharing one poll. tombstoned is a miss
	// the server tier could not confirm (it would have been unchecked or
	// timeout) on an id this copy saw deleted: 401, not 503 (#2044).
	catchUpLookups = expvar.NewMap("aerolvm_identity_mirror_catchup_lookups_total")
	// mirrorTombstoneEvictions counts tombstones dropped at the cap
	// (DefaultMaxTombstones) before their time: deletes came faster than
	// the max-stale lets them expire. Such an id gets the 503 again when
	// the server tier cannot be asked.
	mirrorTombstoneEvictions = expvar.NewInt("aerolvm_identity_mirror_tombstone_evictions_total")
)

func init() {
	// aerolvm_identity_mirror_age_seconds: how old this node's token copy
	// is. 0 on a node with no mirror (a single node or a Raft server reads
	// its own state, which is always current).
	expvar.Publish("aerolvm_identity_mirror_age_seconds", expvar.Func(func() any {
		if m := activeMirror.Load(); m != nil {
			return m.age().Seconds()
		}
		return 0
	}))
	// aerolvm_identity_mirror_max_stale_seconds: the age past which this
	// node refuses API tokens. The limit differs by mode (60 s, 6 h on a
	// remote-mode node), so an alert compares the age with this node's own
	// limit rather than a fixed number. 0 on a node with no mirror.
	expvar.Publish("aerolvm_identity_mirror_max_stale_seconds", expvar.Func(func() any {
		if m := activeMirror.Load(); m != nil {
			return m.maxStale().Seconds()
		}
		return 0
	}))
	// aerolvm_identity_mirror_tombstones: the deleted ids this node's copy
	// remembers (#2044), at most DefaultMaxTombstones. 0 on a node with no
	// mirror.
	expvar.Publish("aerolvm_identity_mirror_tombstones", expvar.Func(func() any {
		if m := activeMirror.Load(); m != nil {
			return m.TombstoneLen()
		}
		return 0
	}))
}

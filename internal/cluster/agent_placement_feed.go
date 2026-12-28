package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// Agent half of the placement delta feed (plans/ingress-proxy-routing.md
// §3.4, task T2). An Agent that wants it (placementFeedWanted: proxy
// routing, or an ingress whose edge serves sandbox links) keeps
// the whole placement view current from the server's change log instead of
// re-walking /internal/placements/page every 5s:
//
//	not synced ──▶ changes?since=0 (resnapshot, Next=V0) ──▶ page-walk ALL ──▶ cursor=V0, synced
//	synced ────▶ changes?since=cursor&wait=W ──▶ apply (merge by Version) ──▶ cursor=Next ──▶ signal
//	           └─ resnapshot ──▶ not synced
//
// Pages are not a consistent snapshot: each is read under its own lock. A
// row seen in the walk may already be older than a change the feed then
// replays, and vice versa. Every merge therefore keeps the row with the
// higher Placement.Version, and a delete removes a row only if the row is
// not newer than the delete's index, which makes replay idempotent.
//
// On a node that does not want it, none of this runs: PlacementsForShards
// keeps its page walk and SubscribePlacement returns nil.
//
// Age limit (plan C4 part 3, invariant I7). The rows are only as fresh as the
// last poll the control plane answered. An ingress cut off from every server
// used to keep routing by them for as long as the cut lasted, and so kept
// sending traffic to an owner the leader may have replaced. Once maxStale
// (OwnershipLease: half the dead-owner grace) passes without an answered poll
// or resync, the feed hands every failover.policy=recreate row out in flux:
// the same row, with the owner's addresses blanked (staleViewPlacement). Both
// ingress routers already read a row with no owner address as in flux and
// answer 503 + Retry-After (routedns.addPlacementHosts,
// service.buildClusterIngressIntents). Every other row keeps its route: the
// leader orphans such a sandbox when its owner dies and never starts a second
// copy, so its owner is the only place it can run, and an outage of the whole
// server tier does not take it offline. The next answered poll hands the real
// rows back.
//
//	fresh ──(no answered poll for maxStale)──▶ in flux: watchers get a full view with recreate rows in flux
//	in flux ──(an answered poll or resync)──▶ fresh: watchers get the real full view

type agentPlacementFeed struct {
	mu     sync.RWMutex
	rows   map[string]Placement
	synced bool
	cursor uint64
	// loadedOnce is set by the first full load and never cleared (synced
	// drops for each resync). A remote gateway is ready only once it is
	// set (Agent.PlacementFeedState).
	loadedOnce bool

	// lastAnswered is when the control plane last answered a poll or a
	// resync. maxStale is the age past which the rows are handed out in flux;
	// zero turns the limit off (a feed built without one, in tests).
	lastAnswered time.Time
	maxStale     time.Duration
	// inFluxSent says watchers were last given the all-in-flux view, so the
	// watchdog sends it once and the next answered poll knows to send the
	// real view back. Guarded by mu.
	inFluxSent bool
	// transitionMu orders the full views watchers receive: a view is built
	// and delivered under it, so a late in-flux view can never land after the
	// real view that replaced it (or the other way round).
	transitionMu sync.Mutex
	// clock is time.Now except in tests.
	clock func() time.Time
	// rand and sleep are the resnapshot wait's random source and timer
	// (resnapshotDelay); nil means math/rand/v2 and a real timer.
	rand  func() float64
	sleep func(ctx context.Context, d time.Duration) bool
	// beforeApply and beforePoll are nil except in tests: they run between
	// a poll's answer and its apply, and between the loop's read of the
	// cursor and the poll.
	beforeApply func()
	beforePoll  func()

	// A cell generation reset (a restore; cell_generation_followers.go)
	// leaves these rows and the cursor in a history the cell no longer
	// has. resets counts them: a poll answer or a page walk that began
	// before one is dropped, never merged. resetting holds the rows in the
	// stale view (recreate rows in flux) until the resync after the reset
	// lands; resetPending has the loop wait its spread before that resync.
	// pollCancel ends a parked poll when a reset comes. Guarded by mu.
	resets       uint64
	resetting    bool
	resetPending bool
	pollCancel   context.CancelFunc
	// generation is the cell generation id the rows and the cursor belong
	// to: the id this node had confirmed when the walk that loaded them
	// began (resyncPlacementFeed). It moves only when a walk lands, so it
	// is never newer than the history the rows came from: a poll after a
	// restore that lands before the reset is still labelled with the old
	// id. Every event carries it (PlacementFeedEvent.Generation). Guarded
	// by mu; written under transitionMu too.
	generation string
	// generationCut is the record's historyCut for generation, read with
	// it (PlacementFeedEvent.HistoryCut).
	generationCut bool

	subMu       sync.Mutex
	subs        []chan struct{}
	watchers    map[int]PlacementChangeHandler
	events      map[int]PlacementFeedHandler
	nextWatcher int

	stop context.CancelFunc
	done chan struct{}
}

// clusterPlacementFeedInFlux is 1 while this ingress hands out every
// recreate-policy route in flux because the control plane has not answered
// its feed within the age limit.
var clusterPlacementFeedInFlux = expvar.NewInt("aerolvm_cluster_placement_feed_in_flux")

// placementFeedUnknownDeletes counts placement deletes this node's feed
// applied that name no proposer (PlacementChange.Proposer), a reservation's
// cancel aside: from before the cluster's gate, or from a server on an
// older build. The action-log check raises no alert for them; this count
// keeps them visible (Phase 4g A2c, D2).
var placementFeedUnknownDeletes = expvar.NewInt("aerolvm_cluster_placement_feed_unknown_deletes_total")

// feedBackoff bounds retries after a failed poll or walk.
var (
	feedBackoffMin = 500 * time.Millisecond
	feedBackoffMax = 30 * time.Second
)

// feedResnapshotSpreadMax caps the random wait before the page walk a
// resnapshot answer asks for (resnapshotDelay): the token mirror's 30 s
// (identity.DefaultResnapshotSpread). A var so tests can shrink it.
var feedResnapshotSpreadMax = 30 * time.Second

// resnapshotDelay is how long a feed the server told to resnapshot waits
// before its page walk: uniform over [0, spread), like the token mirror's
// (identity.TokenMirror.ResnapshotDelay). One event can take away every
// gateway's cursor at once: a cell node restored from a snapshot newer
// than the cursors, or more than 65,536 changes during a long link cut.
// Without the wait every gateway walks every page at the same moment (62
// MiB each at 100k placements, and a read-lock hold per page). The spread
// is at most half the age limit, so the wait alone never puts the rows
// past it; the first load at start does not wait.
func (f *agentPlacementFeed) resnapshotDelay() time.Duration {
	spread := feedResnapshotSpreadMax
	if f.maxStale > 0 {
		spread = min(spread, f.maxStale/2)
	}
	r := rand.Float64
	if f.rand != nil {
		r = f.rand
	}
	return time.Duration(r() * float64(spread))
}

// waitBeforeResnapshot sleeps resnapshotDelay; false means ctx ended.
func (f *agentPlacementFeed) waitBeforeResnapshot(ctx context.Context) bool {
	d := f.resnapshotDelay()
	if f.sleep != nil {
		return f.sleep(ctx, d)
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

// errPlacementFeedReset: a cell generation reset came while a resync
// walked, so the walk read the history the reset left. The loop walks
// again.
var errPlacementFeedReset = errors.New("cluster: placement feed reset during its walk")

// resetPlacementFeed starts a cell generation reset of the feed: the rows
// go out in the stale view (recreate rows in flux, the rest keep their
// routes) until the resync after the reset lands, the cursor is dropped as
// on a resnapshot, and a parked poll is ended. The view is handed to
// watchers here, under transitionMu, so no later event of the old history
// can follow it.
func (a *Agent) resetPlacementFeed(f *agentPlacementFeed) {
	f.transitionMu.Lock()
	defer f.transitionMu.Unlock()
	f.mu.Lock()
	f.resets++
	f.synced = false
	f.resetPending = true
	f.resetting = true
	cancel := f.pollCancel
	var full []Placement
	send := f.loadedOnce && !f.inFluxSent
	if send {
		f.inFluxSent = true
		full = make([]Placement, 0, len(f.rows))
		for _, p := range f.rows {
			full = append(full, staleViewPlacement(p))
		}
	}
	next := f.cursor
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	// Under transitionMu, which every apply and the resync's landing hold:
	// an answer of the old history either raised the marks before this or
	// is dropped after it (resetSince), and the landing's own raise comes
	// after this, never before.
	a.resetPlacementMarks()
	cellGenerationResettingPlacements.Set(1)
	if send {
		f.notifyWatchers(PlacementFeedEvent{View: true, Full: clonePlacements(full), Next: next, InFlux: true}, nil)
		f.signal()
	}
}

// running reports whether the feed's loop still runs. It returns for good
// when the server has no change feed (an older build); the view is then the
// page walk's.
func (f *agentPlacementFeed) running() bool {
	select {
	case <-f.done:
		return false
	default:
		return true
	}
}

// takeResetPending reports and clears a reset the loop has not yet waited
// its spread for.
func (f *agentPlacementFeed) takeResetPending() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.resetPending
	f.resetPending = false
	return p
}

// startPoll is ctx for one poll, which a reset cancels. epoch is the reset
// count the loop read with the poll's cursor, under the same lock: a reset
// since then makes the cursor one of the old history, so the poll starts
// cancelled, and its answer, if one came, would be dropped at the apply
// (resetSince). Read here instead, the count would be the new one, and an
// old-cursor answer would pass as of the new history (review P3-2 on
// #2094).
func (f *agentPlacementFeed) startPoll(ctx context.Context, epoch uint64) context.Context {
	pctx, cancel := context.WithCancel(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pollCancel = cancel
	if f.resets != epoch {
		cancel()
	}
	return pctx
}

// endPoll releases the poll's ctx.
func (f *agentPlacementFeed) endPoll() {
	f.mu.Lock()
	cancel := f.pollCancel
	f.pollCancel = nil
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// resetSince reports whether a reset came after the read at epoch.
func (f *agentPlacementFeed) resetSince(epoch uint64) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.resets != epoch
}

// placementFeedWanted: the feed runs for proxy routing (which needs Caddy
// and a domain, IngressProxyRoutingApplies), on an ingress node whose edge
// serves sandbox links (Caddy and a domain), and for the agent-sandbox API
// on an ingress node (C17), whose hub needs it whether the node serves
// sandbox links or not. It also runs on every remote-mode gateway
// (SB_CLUSTER_ORCHESTRATOR=remote): when the link to the cell is cut, the
// gateway routes calls on running sandboxes from these rows (CutOwnerOf).
//
// An ingress with routing off still serves every link through its own
// per-sandbox Caddy routes, and the feed is what keeps them current: it
// wakes the ingress reconcile on each placement change
// (SubscribePlacement), and the reconcile reads the feed's rows instead of
// walking the placement pages. Without it a new link answers 404 through
// that ingress until the next reconcile tick (up to 5 s), and each tick
// walks the pages. Chart gateways run with routing off (#1997): tying the
// feed to the routing flag took it from them (review of #2007, P2-1).
func placementFeedWanted(cfg config.Config) bool {
	if cfg.IngressProxyRouting {
		return true
	}
	return cfg.IsIngress() && (cfg.IngressProxyRoutingApplies() || cfg.AgentSandboxAPI || cfg.OrchestratorRemote())
}

// startPlacementFeed launches the feed when placementFeedWanted. It is
// idempotent.
func (a *Agent) startPlacementFeed() {
	if a == nil || !placementFeedWanted(a.cfg) || a.feed != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.feed = &agentPlacementFeed{
		rows:     make(map[string]Placement),
		maxStale: OwnershipLease(a.cfg),
		stop:     cancel,
		done:     make(chan struct{}),
	}
	go a.watchPlacementFeedAge(ctx, a.feed)
	go a.runPlacementFeed(ctx, a.feed)
}

func (a *Agent) stopPlacementFeed() {
	if a == nil || a.feed == nil {
		return
	}
	a.feed.stop()
	<-a.feed.done
}

func (a *Agent) runPlacementFeed(ctx context.Context, f *agentPlacementFeed) {
	defer close(f.done)
	backoff := feedBackoffMin
	// Retries keep several attempts inside one age window, so a control plane
	// that comes back is noticed within a quarter of the window rather than
	// after a 30s backoff that would leave every route in flux meanwhile.
	maxBackoff := feedBackoffMax
	if f.maxStale > 0 {
		maxBackoff = max(min(maxBackoff, f.maxStale/4), feedBackoffMin)
	}
	sleep := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
		return true
	}
	for ctx.Err() == nil {
		if f.takeResetPending() {
			// Every node resets at about the same moment; spread the walks
			// as a resnapshot does. The rows meanwhile go out in the stale
			// view (staleLocked).
			if !f.waitBeforeResnapshot(ctx) {
				return
			}
		}
		f.mu.RLock()
		synced, cursor, epoch := f.synced, f.cursor, f.resets
		f.mu.RUnlock()
		if !synced {
			if err := a.resyncPlacementFeed(ctx, f); err != nil {
				if errors.Is(err, errPlacementFeedReset) {
					continue
				}
				if isStatus(err, http.StatusNotFound) || isStatus(err, http.StatusMethodNotAllowed) {
					a.logger.Warn("cluster agent: control plane has no placement change feed; staying on the page walk", "err", err)
					return
				}
				a.logger.Warn("cluster agent: placement feed resync failed", "err", err)
				if !sleep() {
					return
				}
				continue
			}
			backoff = feedBackoffMin
			continue
		}
		// While the rows are past the age limit, ask without parking: the
		// first answer ends the in-flux period, and a parked poll would
		// keep every route at 503 for up to one more wait.
		var resp PlacementChangesResponse
		var err error
		if f.beforePoll != nil {
			f.beforePoll()
		}
		pctx := f.startPoll(ctx, epoch)
		if f.isStale() {
			resp, err = a.fetchPlacementChanges(pctx, cursor, 0)
		} else {
			resp, err = a.pollPlacementChanges(pctx, cursor)
		}
		f.endPoll()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if f.resetSince(epoch) {
				// The reset ended this poll; it is no failure to back off from.
				continue
			}
			a.logger.Warn("cluster agent: placement feed poll failed", "err", err, "since", cursor)
			if !sleep() {
				return
			}
			continue
		}
		backoff = feedBackoffMin
		if resp.Resnapshot {
			f.mu.Lock()
			f.synced = false
			f.mu.Unlock()
			if !f.waitBeforeResnapshot(ctx) {
				return
			}
			continue
		}
		if f.beforeApply != nil {
			f.beforeApply()
		}
		f.transitionMu.Lock()
		if f.resetSince(epoch) {
			// An answer of the history the reset left. The reset holds
			// transitionMu while it hands watchers the stale view and drops
			// the marks, so past this check no reset can come between this
			// apply and its watchers.
			f.transitionMu.Unlock()
			continue
		}
		before := f.position()
		applied := a.applyPlacementChanges(f, resp)
		next := f.position()
		if full, wasInFlux := f.markAnswered(); wasInFlux {
			// Watchers hold the all-in-flux view: the deltas alone would
			// leave every untouched row in flux, so they get the whole real
			// view (which already includes these changes).
			f.notifyWatchers(PlacementFeedEvent{View: true, Full: full, Next: next}, nil)
			f.signal()
			a.logger.Info("cluster agent: placement feed answered again; routing by the real view")
		} else if len(applied) > 0 {
			f.notifyWatchers(PlacementFeedEvent{Changes: applied, Next: next}, resp.Changes)
			f.signal()
		} else if next > before {
			// Nothing changed, but the view is now current up to next.
			f.notifyWatchers(PlacementFeedEvent{Next: next}, nil)
		}
		f.transitionMu.Unlock()
	}
}

// resyncPlacementFeed takes a fresh view: record the server's version V0,
// walk every page, then resume the feed from V0. Rows changed during the
// walk are replayed by the feed and merged by Version.
func (a *Agent) resyncPlacementFeed(ctx context.Context, f *agentPlacementFeed) error {
	f.mu.RLock()
	epoch := f.resets
	f.mu.RUnlock()
	// Before the walk sends anything: each of its requests carries this
	// id or a later one, so the walk's rows are of this history or a newer
	// one, never an older one. A newer one is a restore whose reset has
	// not reached the feed yet; it ends this label with a new walk.
	rec := a.cellGenerationRecord()
	gen, genCut := rec.ID, rec.historyCut()
	head, err := a.fetchPlacementChanges(ctx, 0, 0)
	if err != nil {
		return err
	}
	v0 := head.Next
	walked, err := a.fetchPlacementPages(PlacementShardFilter{})
	if err != nil {
		return err
	}
	f.transitionMu.Lock()
	defer f.transitionMu.Unlock()
	f.mu.Lock()
	if f.resets != epoch {
		f.mu.Unlock()
		return errPlacementFeedReset
	}
	reset := f.resetting
	f.resetting = false
	// This walk began after every reset so far, so none still waits for
	// one (a reset during a resnapshot's wait would otherwise hold the
	// next poll back by another spread).
	f.resetPending = false
	next := make(map[string]Placement, len(walked))
	for _, p := range walked {
		if cur, ok := next[p.SandboxID]; !ok || placementAtLeast(p, cur) {
			next[p.SandboxID] = p
		}
	}
	f.rows = next
	f.cursor = v0
	f.generation, f.generationCut = gen, genCut
	f.synced = true
	f.loadedOnce = true
	f.lastAnswered = f.now()
	if f.inFluxSent {
		// The full view below replaces the all-in-flux one watchers hold.
		f.inFluxSent = false
		clusterPlacementFeedInFlux.Set(0)
	}
	full := make([]Placement, 0, len(next))
	for _, p := range next {
		full = append(full, p)
	}
	f.mu.Unlock()
	// Under transitionMu, as every marks reset is: no reset comes between
	// the epoch check above and this raise.
	a.observePlacementVersions(walked, a.placementMarksEpoch())
	if reset {
		// Counted before the signal: the reconcile it wakes must see it.
		a.placementViewResets.Add(1)
		cellGenerationResettingPlacements.Set(0)
	}
	f.notifyWatchers(PlacementFeedEvent{View: true, Full: full, Next: v0, Reset: reset, Generation: gen, HistoryCut: genCut}, nil)
	f.signal()
	return nil
}

// feedWait asks the server to park for a little less than this agent's own
// HTTP client timeout, so a parked poll is never cut off client-side, and for
// at most a third of the age limit, so a healthy but quiet feed is answered
// several times per window and never ages into in flux between two polls.
func (a *Agent) feedWait() time.Duration {
	wait := MaxPlacementChangesWait
	if a.internalClient != nil && a.internalClient.Timeout > 0 {
		wait = min(wait, a.internalClient.Timeout-2*time.Second)
	}
	if a.feed != nil && a.feed.maxStale > 0 {
		wait = min(wait, a.feed.maxStale/3)
	}
	return max(wait, time.Second)
}

func (a *Agent) pollPlacementChanges(ctx context.Context, since uint64) (PlacementChangesResponse, error) {
	return a.fetchPlacementChanges(ctx, since, a.feedWait())
}

func (a *Agent) fetchPlacementChanges(ctx context.Context, since uint64, wait time.Duration) (PlacementChangesResponse, error) {
	path := fmt.Sprintf("%s?since=%d&wait=%s", PublicInternalPlacementChangesPath, since, wait)
	reqCtx, cancel := context.WithTimeout(ctx, wait+controlPlanePlacementRequestTimeout)
	defer cancel()
	var resp PlacementChangesResponse
	if err := a.doControlPlaneJSON(reqCtx, http.MethodGet, path, path, nil, &resp); err != nil {
		return PlacementChangesResponse{}, err
	}
	return resp, nil
}

// applyPlacementChanges merges one delta and returns the changes that moved
// a row. For a delete, the returned change carries the row as it was, so a
// consumer that indexes rows by their owner knows whose row went. Merge rule: keep the higher Version, and at the same Version the
// later run state (placementAtLeast). A delete removes the row
// only if the row is not newer than the delete (a delete older than a
// re-create cannot remove it).
func (a *Agent) applyPlacementChanges(f *agentPlacementFeed, resp PlacementChangesResponse) []PlacementChange {
	var applied []PlacementChange
	var seen []Placement
	f.mu.Lock()
	for _, ch := range resp.Changes {
		cur, ok := f.rows[ch.SandboxID]
		switch {
		case ch.Deleted:
			if ok && cur.Version <= ch.Index {
				delete(f.rows, ch.SandboxID)
				gone := cur
				// A reservation never reached the data plane: its cancel is
				// no change an auditor checks, so it is not counted.
				if ch.Proposer == "" && !cur.IsReserved() {
					placementFeedUnknownDeletes.Add(1)
				}
				applied = append(applied, PlacementChange{Index: ch.Index, SandboxID: ch.SandboxID, Deleted: true, Placement: &gone,
					Proposer: ch.Proposer, CallID: ch.CallID})
			}
		case ch.Placement != nil:
			if !ok || placementAtLeast(*ch.Placement, cur) {
				row := *ch.Placement
				f.rows[ch.SandboxID] = row
				seen = append(seen, row)
				applied = append(applied, PlacementChange{Index: ch.Index, SandboxID: ch.SandboxID, Placement: &row})
			}
		}
	}
	if resp.Next > f.cursor {
		f.cursor = resp.Next
	}
	f.mu.Unlock()
	// The apply holds transitionMu, as every marks reset does.
	a.observePlacementVersions(seen, a.placementMarksEpoch())
	return applied
}

// feedPlacements answers PlacementsForShards from the synced view: no
// control-plane read at all. ok=false means "not synced, use the page walk".
// Past the age limit every recreate-policy row comes back in flux
// (staleViewPlacement); the page walk is not a way out, since its own cache
// is older still.
func (a *Agent) feedPlacements(filter PlacementShardFilter) ([]Placement, bool) {
	rows, _, ok := a.feedView(filter)
	return rows, ok
}

// feedView is feedPlacements with the cursor the rows are current to, read
// under the same lock: a cursor read on its own can belong to a feed that
// no longer answers (unsynced after a Resnapshot), whose rows the caller
// never got.
func (a *Agent) feedView(filter PlacementShardFilter) ([]Placement, uint64, bool) {
	if a == nil || a.feed == nil {
		return nil, 0, false
	}
	f := a.feed
	f.mu.RLock()
	defer f.mu.RUnlock()
	stale := f.staleLocked(f.now())
	if !f.synced && !stale {
		return nil, 0, false
	}
	filter = filter.Normalize()
	want := make(map[int]struct{}, len(filter.Shards))
	for _, s := range filter.Shards {
		want[s] = struct{}{}
	}
	all := filter.allShards()
	out := make([]Placement, 0, len(f.rows))
	for id, p := range f.rows {
		if !all {
			if _, ok := want[PlacementShardForSandbox(id, filter.ShardCount)]; !ok {
				continue
			}
		}
		if stale {
			p = staleViewPlacement(p)
		}
		out = append(out, p)
	}
	return clonePlacements(out), f.cursor, true
}

// inFluxPlacement is p with the owner's addresses blanked: what the two
// ingress routers read as "owner unknown right now" and answer with 503 +
// Retry-After. The owner id and the rest of the row stay, so the sandbox
// reads as in flux, not as orphaned (410) or unknown (404).
func inFluxPlacement(p Placement) Placement {
	p.OwnerAPIURL = ""
	p.OwnerDataPlaneHost = ""
	return p
}

// staleViewPlacement is how a row goes out once the view is past the age
// limit: in flux if the leader may have moved it (placementMovableOnFailover),
// unchanged otherwise.
func staleViewPlacement(p Placement) Placement {
	if placementMovableOnFailover(p) {
		return inFluxPlacement(p)
	}
	return p
}

func (f *agentPlacementFeed) now() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

// staleLocked reports whether the rows are past the age limit. A feed that
// has never been answered holds no rows and is not stale: the page walk
// serves it. A feed waiting to resync (after a resnapshot) still holds its
// last rows and ages like any other, since the page-walk cache it would fall
// back to is older still. The caller holds mu.
func (f *agentPlacementFeed) staleLocked(now time.Time) bool {
	// A reset makes the rows a history the cell no longer has: they go out
	// as a stale view until the walk after it lands (2.4). A feed with no
	// rows yet leaves the view to the page walk, as before its first load.
	if f.resetting && f.loadedOnce {
		return true
	}
	return f.maxStale > 0 && !f.lastAnswered.IsZero() && now.Sub(f.lastAnswered) > f.maxStale
}

// isStale is staleLocked at the current time, under mu.
func (f *agentPlacementFeed) isStale() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.staleLocked(f.now())
}

// markAnswered records an answered poll. When watchers were holding the
// all-in-flux view it returns the real full view to send them instead. The
// caller holds transitionMu.
func (f *agentPlacementFeed) markAnswered() (full []Placement, wasInFlux bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastAnswered = f.now()
	if !f.inFluxSent {
		return nil, false
	}
	f.inFluxSent = false
	clusterPlacementFeedInFlux.Set(0)
	full = make([]Placement, 0, len(f.rows))
	for _, p := range f.rows {
		full = append(full, p)
	}
	return clonePlacements(full), true
}

// checkPlacementFeedAge hands watchers the stale view (recreate-policy rows in
// flux) once the rows pass the age limit, and wakes the ingress reconciler so
// it re-reads them too. It reports whether it made that transition.
func (a *Agent) checkPlacementFeedAge(f *agentPlacementFeed) bool {
	f.transitionMu.Lock()
	defer f.transitionMu.Unlock()
	f.mu.Lock()
	now := f.now()
	if f.inFluxSent || !f.staleLocked(now) {
		f.mu.Unlock()
		return false
	}
	f.inFluxSent = true
	next := f.cursor
	age := now.Sub(f.lastAnswered)
	full := make([]Placement, 0, len(f.rows))
	inFlux := 0
	for _, p := range f.rows {
		if placementMovableOnFailover(p) {
			inFlux++
		}
		full = append(full, staleViewPlacement(p))
	}
	f.mu.Unlock()
	clusterPlacementFeedInFlux.Set(1)
	if a.logger != nil {
		a.logger.Warn("cluster agent: placement feed has had no answer from the control plane past its age limit; failover.policy=recreate sandbox routes are in flux (503) until it answers",
			"since_last_answer", age.Round(time.Millisecond), "age_limit", f.maxStale, "placements", len(full), "in_flux", inFlux)
	}
	f.notifyWatchers(PlacementFeedEvent{View: true, Full: clonePlacements(full), Next: next, InFlux: true}, nil)
	f.signal()
	return true
}

// watchPlacementFeedAge runs checkPlacementFeedAge a few times per age
// window. The poll loop cannot do it: it can sit inside one poll for longer
// than the window.
func (a *Agent) watchPlacementFeedAge(ctx context.Context, f *agentPlacementFeed) {
	if f.maxStale <= 0 {
		return
	}
	t := time.NewTicker(max(f.maxStale/10, 50*time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.checkPlacementFeedAge(f)
		}
	}
}

// subscribe registers a cap-1 wake channel, coalescing like the FSM's
// subscribers: "more than one change since the last wake" is still just
// "wake up".
func (f *agentPlacementFeed) subscribe(ctx context.Context) <-chan struct{} {
	ch := make(chan struct{}, 1)
	f.subMu.Lock()
	f.subs = append(f.subs, ch)
	f.subMu.Unlock()
	go func() {
		<-ctx.Done()
		f.subMu.Lock()
		defer f.subMu.Unlock()
		for i, c := range f.subs {
			if c == ch {
				f.subs = append(f.subs[:i], f.subs[i+1:]...)
				return
			}
		}
	}()
	return ch
}

func (f *agentPlacementFeed) signal() {
	f.subMu.Lock()
	subs := append([]chan struct{}(nil), f.subs...)
	f.subMu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// PlacementChangeHandler receives placement changes in order. full is
// non-nil after a (re)sync and is then the COMPLETE view; changes follow
// incrementally. Handlers must not block for long.
type PlacementChangeHandler func(full []Placement, changes []PlacementChange)

// PlacementChangeWatcher streams placement changes to a consumer that keeps
// its own index (the ingress route responder). It is implemented by the
// Agent (from its delta feed) and by a server Cluster (from its own change
// log, in-process).
type PlacementChangeWatcher interface {
	WatchPlacementChanges(ctx context.Context, fn PlacementChangeHandler) bool
}

// WatchPlacementChanges registers fn with the delta feed. It returns false
// when the feed is off (flag off). fn first gets the current full view, if
// already synced.
func (a *Agent) WatchPlacementChanges(ctx context.Context, fn PlacementChangeHandler) bool {
	if a == nil || a.feed == nil || fn == nil {
		return false
	}
	f := a.feed
	f.subMu.Lock()
	id := f.nextWatcher
	f.nextWatcher++
	if f.watchers == nil {
		f.watchers = map[int]PlacementChangeHandler{}
	}
	f.watchers[id] = fn
	f.subMu.Unlock()
	// Under transitionMu so a fresh or in-flux transition cannot deliver its
	// view to fn before this older initial view does.
	f.transitionMu.Lock()
	if rows, ok := a.feedPlacements(PlacementShardFilter{}); ok {
		fn(rows, nil)
	}
	f.transitionMu.Unlock()
	go func() {
		<-ctx.Done()
		f.subMu.Lock()
		delete(f.watchers, id)
		f.subMu.Unlock()
	}()
	return true
}

func (f *agentPlacementFeed) notifyWatchers(ev PlacementFeedEvent, legacy []PlacementChange) {
	if ev.Generation == "" {
		// Every caller holds transitionMu, as every write of generation
		// does: this is the label of the rows the event comes from.
		f.mu.RLock()
		ev.Generation, ev.HistoryCut = f.generation, f.generationCut
		f.mu.RUnlock()
	}
	f.subMu.Lock()
	ws := make([]PlacementChangeHandler, 0, len(f.watchers))
	for _, w := range f.watchers {
		ws = append(ws, w)
	}
	es := make([]PlacementFeedHandler, 0, len(f.events))
	for _, e := range f.events {
		es = append(es, e)
	}
	f.subMu.Unlock()
	if ev.View || len(legacy) > 0 {
		for _, w := range ws {
			w(ev.Full, legacy)
		}
	}
	for _, e := range es {
		e(ev)
	}
}

// position is how far the rows are current: the feed cursor.
func (f *agentPlacementFeed) position() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cursor
}

// PlacementFeedEvent is one step of the placement feed as an Agent applied
// it, for a consumer that keeps its own index and must know how far that
// index is current (the agent-sandbox API's watch hub, C17).
//
//   - View: Full is the whole view (nil when there are no rows); replace
//     everything. InFlux says it is the view past the age limit
//     (staleViewPlacement), not the real one.
//   - Otherwise Changes: only the rows that moved (merged by
//     placementAtLeast); a delete carries the row as it was.
//   - Next: every change at a Raft index <= Next is in the view. An event
//     that is not a View and has no Changes only moves Next.
type PlacementFeedEvent struct {
	View    bool
	Full    []Placement
	Changes []PlacementChange
	Next    uint64
	InFlux  bool
	// Reset marks the first real view after a cell generation reset (a
	// restore): Next may be below every position sent before it, and
	// positions sent before it name another history.
	Reset bool
	// Generation is the cell generation id the event's positions belong
	// to (agentPlacementFeed.generation): "" while this node has none. It
	// changes only on a View. The hub puts it in every resourceVersion
	// (issue #2081), so a version from another history is refused.
	Generation string
	// HistoryCut says a bare position (no id) may name a history that is
	// gone, under Generation (CellGenerationRecord.historyCut): a restore
	// or recover-quorum lies on its walk to the cell's first id, or this
	// node held another id before. It comes from the node's database, so
	// a gateway that restarted after a restore still refuses a bare
	// resourceVersion from before it (#2232).
	HistoryCut bool
}

// PlacementFeedHandler receives feed events in order, one at a time.
type PlacementFeedHandler func(PlacementFeedEvent)

// PlacementFeedWatcher is implemented by the Agent.
type PlacementFeedWatcher interface {
	WatchPlacementFeed(ctx context.Context, fn PlacementFeedHandler) bool
}

// WatchPlacementFeed registers fn with the delta feed and returns false when
// the feed is off. fn first gets the current full view with its position,
// if the feed has synced.
func (a *Agent) WatchPlacementFeed(ctx context.Context, fn PlacementFeedHandler) bool {
	if a == nil || a.feed == nil || fn == nil {
		return false
	}
	f := a.feed
	f.subMu.Lock()
	id := f.nextWatcher
	f.nextWatcher++
	if f.events == nil {
		f.events = map[int]PlacementFeedHandler{}
	}
	f.events[id] = fn
	f.subMu.Unlock()
	// Under transitionMu, as WatchPlacementChanges: no later event can
	// reach fn before this initial view.
	f.transitionMu.Lock()
	if ev, ok := f.view(); ok {
		fn(ev)
	}
	f.transitionMu.Unlock()
	go func() {
		<-ctx.Done()
		f.subMu.Lock()
		delete(f.events, id)
		f.subMu.Unlock()
	}()
	return true
}

// view is the current full view and its position, read under one lock.
func (f *agentPlacementFeed) view() (PlacementFeedEvent, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	stale := f.staleLocked(f.now())
	if !f.synced && !stale {
		return PlacementFeedEvent{}, false
	}
	full := make([]Placement, 0, len(f.rows))
	for _, p := range f.rows {
		if stale {
			p = staleViewPlacement(p)
		}
		full = append(full, p)
	}
	return PlacementFeedEvent{View: true, Full: clonePlacements(full), Next: f.cursor, InFlux: stale, Generation: f.generation, HistoryCut: f.generationCut}, true
}

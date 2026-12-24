package cluster

import (
	"expvar"
	"sync"
	"time"
)

// Cell generation followers (plans/cell-generation-id.md 2.4 and 5): the
// agent-side copies of cell state that keep a cursor or a version, and so
// are wrong after the cell is restored to an earlier point. No server
// tells a follower to reset (C1-1). Each reads this node's confirmed id
// changes (SubscribeCellGeneration) and acts on its own when a restore
// lies between the old id and the new one:
//
//	confirm event (Reset, or Overflow) ──▶ deny mirror: carry the key tombstones, version 0, poll now
//	                                   ├─▶ high-water marks: placementVersion, walkVersion to 0
//	                                   └─▶ placement feed: stale view out, cursor dropped, resync after its spread
//
// The token mirror (internal/identity) follows in its own change, with the
// carry of refused tokens. A server (*Cluster) follows nothing here: its
// copy is its own FSM, which the restore itself replaced.

var (
	// cellGenerationResets counts follower resets on this node by key:
	// placements, denied (tokens joins with the token mirror's reset).
	cellGenerationResets = expvar.NewMap("aerolvm_cluster_generation_resets_total")
	// cellGenerationResetting is 1 from the confirm event until the
	// follower's walk lands, by key. The deny mirror has no walk, so it has
	// no series.
	cellGenerationResetting           = expvar.NewMap("aerolvm_cluster_generation_resetting")
	cellGenerationResettingPlacements = new(expvar.Int)
)

func init() {
	cellGenerationResetting.Set("placements", cellGenerationResettingPlacements)
}

// startCellGenerationFollowers subscribes before the start probe can
// confirm an id, so no reset is missed, and runs the resets on their own
// goroutine. It is called after the followers exist: the goroutine reads
// a.feed, which startPlacementFeed sets.
func (a *Agent) startCellGenerationFollowers(events <-chan CellGenerationEvent, unsubscribe func()) {
	done := make(chan struct{})
	var once sync.Once
	a.followersStop = func() {
		once.Do(func() {
			close(done)
			unsubscribe()
		})
	}
	go func() {
		for {
			select {
			case <-done:
				return
			case ev := <-events:
				// Overflow: events were dropped, and one of them may have
				// been a reset (CellGenerationEvent).
				if ev.Reset || ev.Overflow {
					a.resetCellGenerationFollowers(ev)
				}
			}
		}
	}()
}

// resetCellGenerationFollowers resets every follower for one confirm event.
func (a *Agent) resetCellGenerationFollowers(ev CellGenerationEvent) {
	cut := ev.Cut
	if !ev.Reset {
		cut = "unknown"
	}
	logReset := func(follower string) {
		if a.logger != nil {
			a.logger.Warn("cluster agent: the cell was restored to an earlier point; resetting a copy of cell state",
				"follower", follower, "old_generation", ev.Previous, "new_generation", ev.ID, "cut", cut, "overflow", ev.Overflow)
		}
	}

	a.deny.beginReset(time.Now().UnixNano())
	a.deny.kickPoll()
	cellGenerationResets.Add("denied", 1)
	logReset("denied")

	if a.feed == nil || !a.feed.running() {
		// No feed, or one that stopped (a server without the change feed):
		// the view is the page walk, and a walk that starts from now on
		// reads the new history.
		a.resetPlacementMarks()
		a.placementViewResets.Add(1)
		return
	}
	// Resets the marks too, under the feed's transitionMu.
	a.resetPlacementFeed(a.feed)
	cellGenerationResets.Add("placements", 1)
	logReset("placements")
}

// resetPlacementMarks drops the placement high-water marks to 0. They only
// move up (raiseVersion): left alone after a restore, the route lag reads
// 0 and the installed version claims routes the new history has not
// installed, until it passes them (P3-6). A page walk that began before
// this cannot raise walkVersion afterwards (raiseWalkVersion).
func (a *Agent) resetPlacementMarks() {
	a.marksMu.Lock()
	defer a.marksMu.Unlock()
	a.marksEpoch++
	a.walkVersion.Store(0)
	a.placementVersion.Store(0)
}

// placementMarksEpoch is the reset count a walk records at its start.
func (a *Agent) placementMarksEpoch() uint64 {
	a.marksMu.Lock()
	defer a.marksMu.Unlock()
	return a.marksEpoch
}

// raiseWalkVersion raises walkVersion to v unless a reset came since the
// walk began at epoch: that walk read the history the reset left.
func (a *Agent) raiseWalkVersion(v, epoch uint64) {
	a.marksMu.Lock()
	defer a.marksMu.Unlock()
	if epoch == a.marksEpoch {
		raiseVersion(&a.walkVersion, v)
	}
}

// PlacementViewResets counts the cell generation resets this node's
// placement view has finished: with the feed, when the walk after one
// lands; without it, at the confirm event. The ingress reconcile reads it
// before the view: a change means the installed version must be set from
// the new view, not raised (service.ReconcileClusterIngress).
func (a *Agent) PlacementViewResets() uint64 {
	if a == nil {
		return 0
	}
	return a.placementViewResets.Load()
}

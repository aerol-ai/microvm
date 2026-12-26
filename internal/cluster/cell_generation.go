package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
)

// The generation loop: the only proposer of opSetCellGeneration
// (fsm_cell_generation.go, design note 1.2). One per server. It writes the
// cell's first id, and the new id a marker asks for (cell_generation_marker.go).
//
// "Design note" in the cell generation files is plans/cell-generation-id.md;
// the section numbers and finding codes (P2-1, C3-1, ...) cited are its own.
//
// It follows the lazy bootstrap pattern (Service.EnsureLayer4Ready): an
// atomic.Bool latch that closes once the FSM holds an id and no marker is
// pending, and a mutex so one pass runs at a time. Until the latch closes
// it runs on every leadership change this server sees and on a ticker.

// ErrCellGenerationPending refuses a join while this server holds a marker:
// it is the only Raft server of a history that has no new id yet. A 503,
// asked again (JoinErrorStatus).
var ErrCellGenerationPending = fmt.Errorf("%w: this server is naming a restored history; join again in a minute", ErrNotLeader)

// cellGenerationTick is how often the loop looks again while its latch is
// open. Leadership changes wake it at once.
var cellGenerationTick = 5 * time.Second

// cellGenerationProposeTimeout bounds one pass: the barrier and one Raft
// write.
var cellGenerationProposeTimeout = 30 * time.Second

// cellGenerationProposals counts the loop's writes by key: bootstrap,
// restore, recover-quorum, and lost_race (the compare-and-set found another
// change first).
var cellGenerationProposals = expvar.NewMap("aerolvm_cluster_generation_proposals_total")

type cellGenerationLoop struct {
	// marker is the pending marker; nil when none. Only this server's own
	// setupRaft writes one, before the loop starts, and only the loop
	// removes it, so after New it only ever goes to nil.
	marker atomic.Pointer[cellGenerationMarker]
	// done is the latch: the FSM holds an id and no marker is pending.
	done atomic.Bool
	mu   sync.Mutex
	stop context.CancelFunc
}

// loadCellGenerationMarker reads the marker setupRaft may have written.
func (c *Cluster) loadCellGenerationMarker() error {
	m, err := readCellGenerationMarker(c.cfg.RaftDataDir)
	if err != nil {
		return err
	}
	if m != nil {
		c.cellGen.marker.Store(m)
		cellGenerationMarkerPendingGauge.Set(1)
	} else {
		cellGenerationMarkerPendingGauge.Set(0)
	}
	return nil
}

// cellGenerationMarkerPending reports whether this server holds a history
// put back and not yet named. While it does, it answers no agent and makes
// no Raft membership change (design note 1.2, C3-1).
func (c *Cluster) cellGenerationMarkerPending() bool {
	return c != nil && c.cellGen.marker.Load() != nil
}

// startCellGenerationLoop runs the loop until Close. It wakes on every
// leadership observation, so a marker's op is proposed one barrier after
// this server leads, and on the ticker until its latch closes.
func (c *Cluster) startCellGenerationLoop() {
	if c.raft == nil || c.raft.raft == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cellGen.stop = cancel
	wake := make(chan raft.Observation, 4)
	obs := raft.NewObserver(wake, false, func(o *raft.Observation) bool {
		_, ok := o.Data.(raft.LeaderObservation)
		return ok
	})
	c.raft.raft.RegisterObserver(obs)
	// Read once, here, as startCellGenerationProbe does: nothing joins this
	// goroutine (the stop cancels, it does not wait), so it must not read
	// the package value a test sets, or puts back when it ends.
	every := cellGenerationTick
	go func() {
		defer c.raft.raft.DeregisterObserver(obs)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			if err := c.ensureCellGeneration(ctx); err != nil && !errors.Is(err, ErrNotLeader) && ctx.Err() == nil {
				c.logger.Warn("cell generation: pass failed; trying again", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-wake:
			case <-t.C:
			}
		}
	}()
}

// ensureCellGeneration is one pass. It returns nil when there is nothing to
// do on this server now (not the leader is ErrNotLeader, which the loop
// does not log).
func (c *Cluster) ensureCellGeneration(ctx context.Context) error {
	if c.cellGen.done.Load() {
		return nil
	}
	c.cellGen.mu.Lock()
	defer c.cellGen.mu.Unlock()
	if c.cellGen.done.Load() {
		return nil
	}
	if !c.IsLeader() {
		return ErrNotLeader
	}
	if !c.cellGenerationReplicated() {
		// Gate closed: an older server is in the configuration. A marker
		// stays pending, and agents get 503 from this server meanwhile.
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, cellGenerationProposeTimeout)
	defer cancel()
	// The term's barrier: this copy holds everything committed before this
	// term, so the history read below is the cell's, and a marker's op is
	// proposed only once the put-back history has been applied.
	if err := c.LeaderReadReady(ctx); err != nil {
		return err
	}
	if m := c.cellGen.marker.Load(); m != nil {
		if err := c.proposeMarkerGeneration(ctx, m); err != nil {
			return err
		}
	} else if _, ok := c.fsm.cellGenerationCurrent(); !ok {
		res, err := c.proposeCellGeneration(ctx, CellGenerationChange{ID: newCellGenerationID(), Reason: CellGenerationBootstrap})
		if err != nil {
			return err
		}
		c.countProposal(CellGenerationBootstrap, res)
	}
	if _, ok := c.fsm.cellGenerationCurrent(); ok && c.cellGen.marker.Load() == nil {
		c.cellGen.done.Store(true)
	}
	return nil
}

// proposeMarkerGeneration names the put-back history: a new id whose From
// is the id in effect at the marker's cut. The marker goes once its op has
// committed, whether the compare-and-set took it or not.
func (c *Cluster) proposeMarkerGeneration(ctx context.Context, m *cellGenerationMarker) error {
	hist := c.fsm.cellGenerationHistory()
	for _, g := range hist {
		if g.Nonce == m.Nonce {
			// The op committed before a crash or a lost answer.
			return c.clearCellGenerationMarker()
		}
	}
	if len(hist) == maxCellGenerationHistory && hist[0].Index > m.CutIndex {
		// Eight changes since the marker was written: it is stale, and a
		// new id now would name the wrong parent.
		cellGenerationMarkerSkipped.Add("stale", 1)
		c.logger.Warn("cell generation: marker older than the kept history; removing it", "cut_index", m.CutIndex, "nonce", m.Nonce)
		return c.clearCellGenerationMarker()
	}
	from := ""
	for _, g := range hist {
		if g.Index <= m.CutIndex {
			from = g.ID
		}
	}
	res, err := c.proposeCellGeneration(ctx, CellGenerationChange{
		ID: newCellGenerationID(), From: from, CutIndex: m.CutIndex, Nonce: m.Nonce, Reason: m.Reason,
	})
	if err != nil {
		return err
	}
	c.countProposal(m.Reason, res)
	c.logger.Warn("cell generation: new generation id for a history put back",
		"id", res.Current.ID, "from", from, "cut_index", m.CutIndex, "reason", m.Reason, "changed", res.Changed)
	return c.clearCellGenerationMarker()
}

func (c *Cluster) clearCellGenerationMarker() error {
	if err := removeCellGenerationMarker(c.cfg.RaftDataDir); err != nil {
		return err
	}
	c.cellGen.marker.Store(nil)
	cellGenerationMarkerPendingGauge.Set(0)
	return nil
}

// The server's own confirm (design note 2.3). A server reads the id from
// its FSM, so it needs no probe; but its database holds the id its local
// rows came from, which after a restore of this node can be an older one.
// The self-confirm writes the FSM's id there once this server is caught
// up, and until it has, the server's node-wide hold is armed
// (CellGenerationUnconfirmed): its local destroy paths act on nothing
// they read under another id.

// cellGenerationSelfConfirmTick is the backstop between FSM notifications.
var cellGenerationSelfConfirmTick = 5 * time.Second

// startCellGenerationSelfConfirm runs the self-confirm on every FSM change
// and on the ticker, until Close.
func (c *Cluster) startCellGenerationSelfConfirm() {
	ctx, cancel := context.WithCancel(context.Background())
	c.cellGenSelfStop = cancel
	wake := make(chan struct{}, 1)
	unsub := c.fsm.subscribe(wake)
	// Read once, here: nothing joins this goroutine either (see
	// startCellGenerationLoop).
	every := cellGenerationSelfConfirmTick
	go func() {
		defer unsub()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			if err := c.selfConfirmCellGeneration(ctx); err != nil && ctx.Err() == nil {
				c.logger.Warn("cell generation: self-confirm failed; trying again", "err", err)
			}
			c.publishCellGenerationHold()
			select {
			case <-ctx.Done():
				return
			case <-wake:
			case <-t.C:
			}
		}
	}()
}

// selfConfirmCellGeneration writes the FSM's id as this server's confirmed
// id. A server still catching up, or holding a marker, waits: its FSM may
// still be the history being put back.
func (c *Cluster) selfConfirmCellGeneration(ctx context.Context) error {
	if c.cellNode == nil || c.cellGenerationMarkerPending() || !c.PlacementViewCaughtUp() {
		return nil
	}
	hist := c.fsm.cellGenerationHistory()
	if len(hist) == 0 {
		return nil
	}
	stored := c.cellNode.current()
	cur := hist[len(hist)-1]
	if stored.ID == cur.ID {
		return nil
	}
	// The FSM on an id this database held before: its Raft state went back
	// (P2-2). Keep the stored id; the hold stays armed (fail closed).
	if err := c.cellNode.refuseWentBack(cur.ID); err != nil {
		return err
	}
	v := cellGenerationVerdict(hist, stored.ID, stored.ID == "")
	switch v.Kind {
	case verdictAdopt:
		return c.cellNode.confirm(ctx, cur.ID, v.RootCut.headerValue(), false, "")
	default:
		return c.cellNode.confirm(ctx, cur.ID, v.RootCut.headerValue(), true, v.Cut.headerValue())
	}
}

// publishCellGenerationHold sets aerolvm_cluster_generation_unconfirmed
// from this server's hold, as an agent's arm and disarm do. Without it the
// gauge followed only agents, and SandboxdCellGenerationUnconfirmed never
// fired on a server whose self-confirm keeps failing (review P3-8 on
// #2079). The alert leaves out a server with a pending marker, which has
// its own (SandboxdCellGenerationPending).
func (c *Cluster) publishCellGenerationHold() {
	if c.CellGenerationUnconfirmed() {
		cellGenerationUnconfirmedGauge.Set(1)
		return
	}
	cellGenerationUnconfirmedGauge.Set(0)
}

// CellGenerationUnconfirmed is the server's node-wide hold: a marker is
// pending, or the id its database holds is not its FSM's (before the
// self-confirm, or after a restore of this node's database).
func (c *Cluster) CellGenerationUnconfirmed() bool {
	if c == nil || c.cellNode == nil {
		return false
	}
	if c.cellGenerationMarkerPending() {
		return true
	}
	cur, _ := c.fsm.cellGenerationCurrent()
	return c.cellNode.current().ID != cur.ID
}

// CellGeneration is the id this server confirmed; "" for none.
func (c *Cluster) CellGeneration() string {
	if c == nil || c.cellNode == nil {
		return ""
	}
	return c.cellNode.current().ID
}

// SubscribeCellGeneration returns this server's confirmed id changes.
func (c *Cluster) SubscribeCellGeneration() (<-chan CellGenerationEvent, func()) {
	return c.cellNode.subscribe()
}

func (c *Cluster) countProposal(reason CellGenerationReason, res cellGenerationApplyResult) {
	if !res.Changed {
		cellGenerationProposals.Add("lost_race", 1)
		return
	}
	cellGenerationProposals.Add(string(reason), 1)
}

package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/raft"
)

// The mass-death brake (plans/managed-sandbox-plane.md Phase 3 item 1).
//
// When more than a share of a cell's workers (SB_CLUSTER_BRAKE_SHARE, 50 %
// by default) die inside one window (SB_CLUSTER_BRAKE_WINDOW), that is far
// more often a cut link than a dead fleet. So the leader holds every move
// and orphaning it cannot confirm until the share drops, like Kubernetes'
// node-lifecycle controller in an unhealthy zone. A death the gateways
// confirm (liveness.go) still goes ahead, and so does a node an operator
// deleted or called gone. On a remote cell the brake also holds whenever a
// node's death cannot be heard at all (D8), whatever the share.
//
// It is on by default on an orchestrator node with SB_CLUSTER_LINK_LISTEN,
// and off on a flat cluster unless an operator turns it on (D11). With
// cluster mode off there is no dead-owner loop, so it does nothing.
//
// States, on the leader, each tick (5 s) of the dead-owner loop:
//
//	free --(more than the share died in the window, or a death unheard)--> held
//	held --(the share at or below, nothing unheard, for brakeClearAfter)--> free
//	held --(a manual release, with a reason)--> released until one window passes
//	released --(the window passes)--> held again if the share is still over
//
// Where it lives. The leader decides in memory every tick, and writes each
// change between free and held to Raft (opSetBrake), so a new leader starts
// held when the old one was (fail safe): it clears only once its own view
// has been under the share for brakeClearAfter. A manual release is Raft
// state too (opReleaseBrake), so it holds across a leader change and ends
// on the leader's clock at its Until. Both ops are versioned
// (brakeFSMOpsVersion): until every server applies them the leader keeps
// the brake in memory only and refuses a release. Their apply reads only
// the command and the FSM, never a clock, so a replay ends the same.
//
// The manual release (ER3, D23) is the customer's admin's or the fleet
// manager's (fleet.admin), never a node's. It needs a reason, and writes
// one action-log event through ActionLog, the seam Phase 4g fills.

const (
	opSetBrake     opCode = 57 // the leader holds or frees the mass-death brake
	opReleaseBrake opCode = 58 // an admin's manual release, with a reason

	// brakeFSMOpsVersion is the build that applies opSetBrake and
	// opReleaseBrake.
	brakeFSMOpsVersion = 30

	// brakeClearAfter is how long the leader's own view must stay under
	// the share, with nothing unheard, before it frees a held brake. A new
	// leader starts the wait again, so a view not filled in yet cannot
	// free it.
	brakeClearAfter = 30 * time.Second

	// BrakeReasonShare holds because more than the share died in a window;
	// BrakeReasonUnheard because the cell cannot hear a death either way.
	BrakeReasonShare   = "share"
	BrakeReasonUnheard = "unheard"

	// maxBrakeReasonLen bounds a release's reason, maxBrakeByLen its actor.
	maxBrakeReasonLen = 1024
	maxBrakeByLen     = 256
)

var (
	// ErrBrakeNotHeld is a release of a brake that holds nothing.
	ErrBrakeNotHeld = errors.New("cluster: the mass-death brake is not held")
	// ErrBrakeReasonRequired is a release with no reason, or a bad one.
	ErrBrakeReasonRequired = errors.New("cluster: a brake release needs a reason")
	// errBrakeOpNotForwardable refuses brake ops on the generic forward
	// path: only the leader's brake code proposes them.
	errBrakeOpNotForwardable = errors.New("cluster: the brake is written only by the leader")

	// brakeHeldGauge is 1 while this server leads and its brake holds.
	brakeHeldGauge = expvar.NewInt("aerolvm_cluster_brake_held")
	// brakeRefusals counts the nodes whose move the brake held, once per
	// node each time the brake holds, by reason (share, unheard).
	brakeRefusals = expvar.NewMap("aerolvm_cluster_brake_refusals_total")
	// brakeConfirmed counts the confirmed deaths moved while it held.
	brakeConfirmed = expvar.NewInt("aerolvm_cluster_brake_confirmed_total")
	// brakeReleases counts manual releases.
	brakeReleases = expvar.NewInt("aerolvm_cluster_brake_releases_total")
)

func isBrakeOp(op opCode) bool { return op == opSetBrake || op == opReleaseBrake }

// BrakeRecord is the brake as the FSM keeps it (snapshotted).
type BrakeRecord struct {
	Held      bool      `json:"held,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Since     time.Time `json:"since,omitzero"`
	Dead      int       `json:"dead,omitempty"`
	Workers   int       `json:"workers,omitempty"`
	ClearedAt time.Time `json:"cleared_at,omitzero"`
	// ReleasedUntil ends the last manual release; Release is that release.
	ReleasedUntil time.Time     `json:"released_until,omitzero"`
	Release       *BrakeRelease `json:"release,omitempty"`
}

// BrakeChange is opSetBrake's payload: the leader's decision and what it
// saw, at its own clock.
type BrakeChange struct {
	Held    bool      `json:"held,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	At      time.Time `json:"at"`
	Dead    int       `json:"dead,omitempty"`
	Workers int       `json:"workers,omitempty"`
}

// BrakeRelease is opReleaseBrake's payload and the FSM's record of it. Seq
// is the Raft index it applied at, set by the apply.
type BrakeRelease struct {
	By     string    `json:"by"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until"`
	Seq    uint64    `json:"seq,omitempty"`
}

// ActionLogEvent is one admin action on the cell, for the customer's
// action log (Phase 4g).
type ActionLogEvent struct {
	Seq    uint64    `json:"seq"`
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	Target string    `json:"target,omitempty"`
	Reason string    `json:"reason,omitempty"`
}

// ActionLogBrakeRelease is the manual release's action name.
const ActionLogBrakeRelease = "cluster.brake.release"

// ActionLog is the seam Phase 4g fills with its Raft-ordered outbox. The FSM
// calls Record inside the apply that carries the action, on every server,
// and again with the same Seq when a server replays its log, so an
// implementation keeps one event per Seq. Record runs under the FSM lock:
// it must not block or call into the cluster. Until 4g lands no log is
// set; the release stays in BrakeRecord.Release and in the audit log.
type ActionLog interface {
	Record(ActionLogEvent)
}

// BrakeEvent is a brake change for the audit log: "held", "cleared" or
// "released".
type BrakeEvent struct {
	Kind    string
	Reason  string
	By      string
	Dead    int
	Workers int
	At      time.Time
	Until   time.Time
}

// BrakeRecorder audits brake changes; the service implements it. Optional.
type BrakeRecorder interface {
	RecordBrake(BrakeEvent)
}

// BrakeController is the brake's admin API, on a server.
type BrakeController interface {
	BrakeStatus() BrakeStatus
	ReleaseBrake(ctx context.Context, by, reason string) (BrakeStatus, error)
}

// BrakeStatus is the leader's view of the brake.
type BrakeStatus struct {
	// Enabled is the share rule (SB_CLUSTER_BRAKE); Link is a remote cell,
	// where a death the cell cannot hear is held whatever the share.
	Enabled bool      `json:"enabled"`
	Link    bool      `json:"link"`
	Held    bool      `json:"held"`
	Reason  string    `json:"reason,omitempty"`
	Since   time.Time `json:"since,omitzero"`
	Share   float64   `json:"share"`
	// WindowSeconds is the window the share counts deaths in, and how long
	// a manual release lasts.
	WindowSeconds int             `json:"window_seconds"`
	Workers       int             `json:"workers"`
	Dead          int             `json:"dead"`
	RecentDead    int             `json:"recent_dead"`
	Unheard       int             `json:"unheard"`
	HeldNodes     []BrakeHeldNode `json:"held_nodes,omitempty"`
	ReleasedUntil time.Time       `json:"released_until,omitzero"`
	LastRelease   *BrakeRelease   `json:"last_release,omitempty"`
	Gateways      int             `json:"gateways_reporting"`
	Leader        string          `json:"leader,omitempty"`
}

// BrakeHeldNode is one node whose move the brake holds.
type BrakeHeldNode struct {
	NodeID string `json:"node_id"`
	Reason string `json:"reason"`
}

// BrakeView is what the leader counted on its last tick: the workers (nodes
// that may own sandboxes), the dead among them, those that died inside the
// window, and those it cannot hear.
type BrakeView struct {
	Workers, Dead, RecentDead, Unheard int
}

// massDeathBrake is the leader's in-memory brake.
type massDeathBrake struct {
	shareOn bool
	share   float64
	window  time.Duration

	mu         sync.Mutex
	held       bool
	reason     string
	since      time.Time
	clearSince time.Time
	// moved is each node this leader began to move inside the window, by
	// when it died, so it still counts once it is gone from gossip.
	moved map[string]time.Time
	// down is each worker with nothing to move that is not alive, by when
	// this leader first saw it so. The dead-owner loop marks only owners
	// and voters, so without it idle workers that die would count as
	// workers but never as dead, and hide a mass death.
	down map[string]time.Time
	// holding is the nodes held since the brake last held, by reason.
	holding map[string]string
	last    BrakeView
}

func newMassDeathBrake(cfg config.Config) *massDeathBrake {
	share := cfg.ClusterBrakeShare
	if share <= 0 || share >= 1 {
		share = config.DefaultBrakeShare
	}
	window := cfg.ClusterBrakeWindow
	if window <= 0 {
		window = max(config.DefaultBrakeWindow, 2*DeadOwnerGrace(cfg))
	}
	return &massDeathBrake{shareOn: cfg.ClusterBrake, share: share, window: window,
		moved: map[string]time.Time{}, down: map[string]time.Time{}, holding: map[string]string{}}
}

// decide takes the leader's view and the FSM's record and returns whether
// the brake holds, why, and whether that changed on this call.
func (b *massDeathBrake) decide(v BrakeView, rec BrakeRecord, now time.Time) (held bool, why string, changed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	was := b.held
	defer func() { changed = was != held }()
	b.last = v
	limit := b.share * float64(v.Workers)
	over := b.shareOn && float64(v.RecentDead) > limit
	stillOver := b.shareOn && float64(v.Dead) > limit
	reason := ""
	switch {
	case v.Unheard > 0:
		reason = BrakeReasonUnheard
	case over || stillOver:
		reason = BrakeReasonShare
	}
	if !b.held {
		switch {
		case v.Unheard > 0 || over:
			b.held, b.since = true, now
		case rec.Held:
			// The last leader held it: hold until this view clears it.
			b.held, b.since = true, rec.Since
			if reason == "" {
				reason = rec.Reason
			}
		}
		b.clearSince = time.Time{}
	}
	if b.held {
		if v.Unheard > 0 || stillOver {
			b.clearSince = time.Time{}
		} else if b.clearSince.IsZero() {
			b.clearSince = now
		} else if now.Sub(b.clearSince) >= brakeClearAfter {
			b.held, b.since, b.clearSince = false, time.Time{}, time.Time{}
			clear(b.holding)
		}
	}
	if !b.held {
		reason = ""
	} else if reason == "" {
		reason = b.reason
	}
	b.reason = reason
	return b.held, reason, false
}

func (b *massDeathBrake) isHeld() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held
}

// noteHolding counts nodeID held for reason, once while the brake holds.
func (b *massDeathBrake) noteHolding(nodeID, reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.holding[nodeID]; !ok {
		brakeRefusals.Add(reason, 1)
	}
	b.holding[nodeID] = reason
}

// noteMoved records that the leader began to move nodeID, dead since.
func (b *massDeathBrake) noteMoved(nodeID string, since time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.moved[nodeID] = since
	delete(b.holding, nodeID)
}

// movedWithin is the nodes moved whose death is inside the window.
func (b *massDeathBrake) movedWithin(now time.Time) map[string]time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]time.Time, len(b.moved))
	for id, since := range b.moved {
		if now.Sub(since) > b.window {
			delete(b.moved, id)
			continue
		}
		out[id] = since
	}
	return out
}

// downSince takes this tick's idle workers that are not alive and returns
// when this leader first saw each one so. A worker that is alive again, or
// gone from the view, is forgotten.
func (b *massDeathBrake) downSince(ids map[string]bool, now time.Time) map[string]time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id := range b.down {
		if !ids[id] {
			delete(b.down, id)
		}
	}
	out := make(map[string]time.Time, len(ids))
	for id := range ids {
		at, ok := b.down[id]
		if !ok {
			at = now
			b.down[id] = at
		}
		out[id] = at
	}
	return out
}

// lostLead forgets what this server decided as leader: the next leader
// starts from the FSM's record.
func (b *massDeathBrake) lostLead() {
	brakeHeldGauge.Set(0)
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held, b.reason, b.since, b.clearSince = false, "", time.Time{}, time.Time{}
	clear(b.moved)
	clear(b.down)
	clear(b.holding)
	b.last = BrakeView{}
}

// brakeActive reports whether the leader judges the brake at all: the
// share rule is on, the cell serves the link, or the FSM says it holds.
// A flat cluster with the brake off skips it, and acts as before.
func (c *Cluster) brakeActive(rec BrakeRecord) bool {
	return c.brake != nil && (c.brake.shareOn || c.link != nil || rec.Held)
}

// evaluateBrake is the leader's brake step in the dead-owner loop, after
// the marks: count, decide, write a change to Raft, and return the FSM's
// record for the moves that follow.
func (c *Cluster) evaluateBrake(ctx context.Context, live map[string]bool, now time.Time) BrakeRecord {
	rec := c.fsm.brakeRecord()
	if !c.brakeActive(rec) {
		brakeHeldGauge.Set(0)
		return rec
	}
	v := c.brakeView(live, now)
	held, reason, changed := c.brake.decide(v, rec, now)
	if held {
		brakeHeldGauge.Set(1)
	} else {
		brakeHeldGauge.Set(0)
	}
	at := now.UTC()
	switch replicated := c.brakeReplicated(); {
	case replicated && held != rec.Held:
		change := BrakeChange{Held: held, Reason: reason, At: at, Dead: v.Dead, Workers: v.Workers}
		if err := c.applyCommand(ctx, command{Op: opSetBrake, Brake: &change}); err != nil {
			c.logger.Warn("cluster: could not write the brake change; it holds in memory and retries next tick",
				"held", held, "err", err)
			return rec
		}
		rec = c.fsm.brakeRecord()
	case !replicated && changed:
		// A server on an older build: the brake holds in this leader's
		// memory only, and a new leader judges it afresh.
	default:
		return rec
	}
	kind := "cleared"
	if held {
		kind = "held"
		c.logger.Warn("cluster: mass-death brake holds: no move or orphaning the cluster cannot confirm",
			"reason", reason, "dead", v.Dead, "recent_dead", v.RecentDead, "unheard", v.Unheard, "workers", v.Workers)
	} else {
		c.logger.Info("cluster: mass-death brake cleared", "dead", v.Dead, "workers", v.Workers)
	}
	c.recordBrakeEvent(BrakeEvent{Kind: kind, Reason: reason, Dead: v.Dead, Workers: v.Workers, At: at})
	return rec
}

// brakeView counts the workers: every node that may own sandboxes in the
// member list, every owner of a placement, and every node this leader
// began to move inside the window. Dead are those not alive with a
// dead-owner mark, or moved, and the idle workers not alive. An idle
// worker counts for one window after the leader saw it go down; after
// that it is gone, not a worker, so the dead that stay in the member list
// never hold the brake for good. A node an operator deleted or called gone
// is left out: that is the operator's word, not a sign of a cut, and its
// moves go ahead anyway (brakeHolds).
func (c *Cluster) brakeView(live map[string]bool, now time.Time) BrakeView {
	workers := map[string]bool{}
	for _, m := range c.gossip.members() {
		if m.NodeID != "" && CanOwnSandboxRole(m.Role) {
			workers[m.NodeID] = true
		}
	}
	for _, id := range c.fsm.ownerNodeIDs() {
		workers[id] = true
	}
	moved := c.brake.movedWithin(now)
	for id := range moved {
		workers[id] = true
	}
	marks := c.deadOwners.snapshot()
	idle := map[string]bool{}
	for id := range workers {
		if c.fsm.isNodeDenied(id) || c.gone.isGone(id) {
			delete(workers, id)
			continue
		}
		_, marked := marks[id]
		_, wasMoved := moved[id]
		if !live[id] && !marked && !wasMoved {
			idle[id] = true
		}
	}
	down := c.brake.downSince(idle, now)
	var v BrakeView
	for id := range workers {
		if live[id] {
			v.Workers++
			continue
		}
		since, dead := marks[id]
		if movedAt, ok := moved[id]; ok && !dead {
			since, dead = movedAt, true
		}
		if downAt, ok := down[id]; ok && now.Sub(downAt) <= c.brake.window {
			since, dead = downAt, true
		}
		if !dead {
			continue // idle and down for more than a window: not a worker now
		}
		v.Workers++
		v.Dead++
		if now.Sub(since) <= c.brake.window {
			v.RecentDead++
		}
		if c.deadOwners.isUnheard(id) {
			v.Unheard++
		}
	}
	return v
}

// brakeHolds reports whether the brake holds nodeID's move this tick. An
// operator's word (a deleted node, a machine called gone) and a death the
// gateways confirm go ahead; a manual release lets the rest go until it
// ends.
func (c *Cluster) brakeHolds(nodeID string, rec BrakeRecord, now time.Time) bool {
	if c.brake == nil || !c.brakeActive(rec) {
		return false
	}
	if c.fsm.isNodeDenied(nodeID) || c.gone.isGone(nodeID) || now.Before(rec.ReleasedUntil) {
		return false
	}
	verdict := deathUnconfirmed
	if c.link != nil {
		verdict = c.ownerVerdict(nodeID)
	}
	switch {
	case verdict == deathUnheard:
		c.brake.noteHolding(nodeID, BrakeReasonUnheard)
		return true
	case !c.brake.isHeld():
		return false
	case verdict == deathConfirmed:
		brakeConfirmed.Add(1)
		return false
	}
	c.brake.noteHolding(nodeID, BrakeReasonShare)
	return true
}

// brakeReplicated reports whether every Raft server applies the brake ops.
func (c *Cluster) brakeReplicated() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.raftServersSupport(brakeFSMOpsVersion, "the mass-death brake") == nil
}

func (c *Cluster) recordBrakeEvent(ev BrakeEvent) {
	if rec, ok := c.currentRecreator().(BrakeRecorder); ok {
		rec.RecordBrake(ev)
	}
}

// ReleaseBrake is the manual release (ER3, D23): the brake lets the moves
// it holds go ahead for one window, then holds again if the share is still
// over. by names the admin; reason is required. It runs on the leader; the
// API forwards a call that reaches another server. A release while one is
// in force changes nothing and writes no second event.
func (c *Cluster) ReleaseBrake(ctx context.Context, by, reason string) (BrakeStatus, error) {
	by, reason = strings.TrimSpace(by), strings.TrimSpace(reason)
	if reason == "" || len(reason) > maxBrakeReasonLen {
		return BrakeStatus{}, fmt.Errorf("%w (at most %d characters)", ErrBrakeReasonRequired, maxBrakeReasonLen)
	}
	if by == "" {
		by = "operator"
	}
	if len(by) > maxBrakeByLen {
		by = by[:maxBrakeByLen]
	}
	if c.raft == nil || c.raft.raft == nil || c.raft.raft.State() != raft.Leader {
		return BrakeStatus{}, ErrNotLeader
	}
	if !c.brakeReplicated() {
		return BrakeStatus{}, fmt.Errorf("%w: the mass-death brake", ErrClusterVersion)
	}
	window := config.DefaultBrakeWindow
	if c.brake != nil {
		window = c.brake.window
	}
	now := time.Now().UTC()
	before := c.fsm.brakeRecord()
	rel := BrakeRelease{By: by, Reason: reason, At: now, Until: now.Add(window)}
	if err := c.applyCommand(ctx, command{Op: opReleaseBrake, BrakeRelease: &rel}); err != nil {
		return BrakeStatus{}, err
	}
	after := c.fsm.brakeRecord()
	if after.Release != nil && (before.Release == nil || before.Release.Seq != after.Release.Seq) {
		brakeReleases.Add(1)
		c.logger.Warn("cluster: mass-death brake released by hand", "by", by, "reason", reason, "until", after.ReleasedUntil)
		c.recordBrakeEvent(BrakeEvent{Kind: "released", Reason: reason, By: by, At: now, Until: after.ReleasedUntil})
	}
	return c.BrakeStatus(), nil
}

// BrakeStatus is the brake as this server sees it; the leader's view is
// the one that acts.
func (c *Cluster) BrakeStatus() BrakeStatus {
	rec := c.fsm.brakeRecord()
	st := BrakeStatus{Link: c.link != nil, Held: rec.Held, Reason: rec.Reason, Since: rec.Since,
		ReleasedUntil: rec.ReleasedUntil, LastRelease: rec.Release, Leader: c.Leader()}
	if c.link != nil {
		st.Gateways = c.link.witness.reporting()
	}
	if b := c.brake; b != nil {
		b.mu.Lock()
		st.Enabled, st.Share, st.WindowSeconds = b.shareOn, b.share, int(b.window/time.Second)
		if b.held {
			st.Held, st.Reason = true, b.reason
			if st.Since.IsZero() {
				st.Since = b.since
			}
		}
		st.Workers, st.Dead, st.RecentDead, st.Unheard = b.last.Workers, b.last.Dead, b.last.RecentDead, b.last.Unheard
		for id, reason := range b.holding {
			st.HeldNodes = append(st.HeldNodes, BrakeHeldNode{NodeID: id, Reason: reason})
		}
		b.mu.Unlock()
	}
	slices.SortFunc(st.HeldNodes, func(a, b BrakeHeldNode) int { return strings.Compare(a.NodeID, b.NodeID) })
	return st
}

// SetActionLog sets the seam the brake release writes its event to.
func (c *Cluster) SetActionLog(l ActionLog) { c.fsm.setActionLog(l) }

// applySetBrakeLocked holds or frees the brake. A change to the state it
// already has is a no-op, so a leader that retries after a commit it did
// not hear about writes nothing new.
func (f *placementFSM) applySetBrakeLocked(cmd command) error {
	ch := cmd.Brake
	if ch == nil || ch.At.IsZero() {
		return errors.New("cluster: a brake change carries no state")
	}
	switch {
	case ch.Held && !f.brake.Held:
		f.brake.Held, f.brake.Reason, f.brake.Since = true, ch.Reason, ch.At
		f.brake.Dead, f.brake.Workers, f.brake.ClearedAt = ch.Dead, ch.Workers, time.Time{}
	case !ch.Held && f.brake.Held:
		f.brake.Held, f.brake.Reason, f.brake.ClearedAt = false, "", ch.At
	}
	return nil
}

// applyReleaseBrakeLocked records a manual release and its action-log
// event. It is refused while the brake holds nothing, and a no-op while an
// earlier release is still in force at the command's time.
func (f *placementFSM) applyReleaseBrakeLocked(cmd command, index uint64) error {
	rel := cmd.BrakeRelease
	if rel == nil || strings.TrimSpace(rel.By) == "" || strings.TrimSpace(rel.Reason) == "" || rel.At.IsZero() || !rel.Until.After(rel.At) {
		return ErrBrakeReasonRequired
	}
	if !f.brake.Held {
		return ErrBrakeNotHeld
	}
	if rel.At.Before(f.brake.ReleasedUntil) {
		return nil
	}
	r := *rel
	r.Seq = index
	f.brake.ReleasedUntil, f.brake.Release = r.Until, &r
	if f.actionLog != nil {
		f.actionLog.Record(ActionLogEvent{Seq: index, At: r.At, Action: ActionLogBrakeRelease, Actor: r.By, Target: "cluster", Reason: r.Reason})
	}
	return nil
}

// brakeRecord is a copy of the FSM's brake record.
func (f *placementFSM) brakeRecord() BrakeRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.brakeSnapshotLocked()
}

func (f *placementFSM) brakeSnapshotLocked() BrakeRecord {
	out := f.brake
	if f.brake.Release != nil {
		r := *f.brake.Release
		out.Release = &r
	}
	return out
}

// brakePayload is the brake for a snapshot: nil for one never written, so
// a cluster that never used it writes the snapshot it wrote before.
func (s *fsmSnapshot) brakePayload() *BrakeRecord {
	b := s.brake
	if !b.Held && b.Since.IsZero() && b.ClearedAt.IsZero() && b.ReleasedUntil.IsZero() && b.Release == nil {
		return nil
	}
	return &b
}

func (f *placementFSM) restoreBrakeLocked(rec *BrakeRecord) {
	f.brake = BrakeRecord{}
	if rec != nil {
		f.brake = *rec
	}
}

func (f *placementFSM) setActionLog(l ActionLog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actionLog = l
}

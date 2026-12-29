package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The mass-death brake (plans/managed-sandbox-plane.md Phase 3 item 1).
//
// When more than a share of a cell's workers (SB_CLUSTER_BRAKE_SHARE, 50 %
// by default) die inside one window (SB_CLUSTER_BRAKE_WINDOW), that is far
// more often a cut link than a dead fleet. So the leader holds every move
// and orphaning it cannot confirm until the share drops, like Kubernetes'
// node-lifecycle controller in an unhealthy zone. A death the gateways
// confirm (liveness.go) still goes ahead, and so does a node an operator
// deleted or called gone. On a remote cell the brake also holds every node
// whose death it cannot hear (D8), whatever the share: the default there
// is hold, and only positive evidence of death moves a node.
//
// It is on by default on an orchestrator node with SB_CLUSTER_LINK_LISTEN,
// and off on a flat cluster unless an operator turns it on (D11). With
// cluster mode off there is no dead-owner loop, so it does nothing.
//
// States, on the leader, each tick (5 s) of the dead-owner loop:
//
//	free --(more than the share died in the window, or a death unheard)--> held
//	held --(the share at or below, nothing unheard, for brakeClearAfter)--> free
//	held --(a manual release)--> the nodes held at that moment move; a node cut after it is held
//
// One source of truth. Each tick judges every node once (livenessJudge),
// and the count, each hold, held_nodes and the gauges all read that one
// verdict. A node is unheard while it has a verdict of unheard and still
// owns something to move; the brake holds while any node is.
//
// Where it lives. The leader decides in memory every tick, and writes each
// change between free and held to Raft (opSetBrake), so a new leader starts
// held when the old one was (fail safe): it clears only once its own view
// has been under the share for brakeClearAfter, and only once it has kept
// its own record of the workers for a whole window (a fresh server does not
// know who died before it started). A manual release is Raft state too
// (opReleaseBrake): it names the nodes it frees, so it holds across a
// leader change. Both ops are versioned (brakeFSMOpsVersion): until every
// server applies them the leader keeps the brake in memory only and
// refuses a release. Their apply reads only the command and the FSM, never
// a clock, so a replay ends the same.
//
// The manual release (ER3, D23) is a named person's: the customer's admin
// (fleet.admin) or Aerol's fleet manager (a fleet ticket for
// cluster.brake-release), never a node, a background loop or the shared
// operator token. It needs a reason. On a remote cell it writes one
// action-log event, in the apply that frees the nodes (fsm_action_log.go).

const (
	opSetBrake     opCode = 57 // the leader holds or frees the mass-death brake
	opReleaseBrake opCode = 58 // an admin's manual release, with a reason

	// brakeFSMOpsVersion is the build that applies opSetBrake and
	// opReleaseBrake.
	brakeFSMOpsVersion = 31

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
	// maxBrakeReleaseNodes bounds the nodes one release names, so one Raft
	// entry stays small. A cut wider than this is released in more calls:
	// each one frees the next nodes still held.
	maxBrakeReleaseNodes = 4096
)

var (
	// ErrBrakeNotHeld is a release of a brake that holds nothing.
	ErrBrakeNotHeld = errors.New("cluster: the mass-death brake holds no node")
	// ErrBrakeReasonRequired is a release with no reason, or a bad one.
	ErrBrakeReasonRequired = errors.New("cluster: a brake release needs a reason")
	// ErrBrakeHoldChanged is a release that named the held nodes it saw
	// (expect), when the brake holds others now: nothing was released.
	ErrBrakeHoldChanged = errors.New("cluster: the brake holds other nodes than the release names")
	// ErrBrakeActorRequired is a release with no person's name.
	ErrBrakeActorRequired = errors.New("cluster: a brake release needs the name of the person who asks")
	// errBrakeOpNotForwardable refuses brake ops on the generic forward
	// path: only the leader's brake code proposes them.
	errBrakeOpNotForwardable = errors.New("cluster: the brake is written only by the leader")

	// brakeHeldGauge is 1 while this server leads and its brake holds.
	brakeHeldGauge = expvar.NewInt("aerolvm_cluster_brake_held")
	// brakeHeldNodes is how many nodes' moves the brake holds now.
	brakeHeldNodes = expvar.NewInt("aerolvm_cluster_brake_held_nodes")
	// brakeOldestUnheard is how long the longest-held unheard node has been
	// held, in seconds: a node stranded with no one releasing it.
	brakeOldestUnheard = expvar.NewInt("aerolvm_cluster_brake_oldest_unheard_seconds")
	// brakeRefusals counts the nodes whose move the brake held, once per
	// node each time it starts to hold it, by reason (share, unheard).
	brakeRefusals = expvar.NewMap("aerolvm_cluster_brake_refusals_total")
	// brakeConfirmed counts the confirmed deaths moved while it held.
	brakeConfirmed = expvar.NewInt("aerolvm_cluster_brake_confirmed_total")
	// brakeReleases counts manual releases, one per release the FSM took.
	brakeReleases = expvar.NewInt("aerolvm_cluster_brake_releases_total")
	// livenessVetoOldest is how long, in seconds, the longest gateway veto
	// has lasted: a gateway names a node alive while the node's own link
	// is down. Such a node is never moved, so it must not strand quietly.
	livenessVetoOldest = expvar.NewInt("aerolvm_cluster_liveness_veto_oldest_seconds")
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
	// ReleasedNodes is each node a manual release freed, until when. Only
	// these nodes move past the hold, for the cut they were held for: a
	// node cut after the release is held, and so is a released node cut
	// again after it was heard alive (BrakeChange.Heard ends its release).
	// The brake clearing ends every release.
	ReleasedNodes map[string]time.Time `json:"released_nodes,omitempty"`
	// ReleasedUntil ends the last manual release; Release is that release.
	ReleasedUntil time.Time     `json:"released_until,omitzero"`
	Release       *BrakeRelease `json:"release,omitempty"`
}

// releasedAt reports whether a manual release frees nodeID at now. The
// until is the releasing leader's clock. A release that ends more than two
// spans after now was written by a leader whose clock ran far ahead; it
// frees nothing, so a bad clock cannot switch the brake off for good, and
// a clock a little ahead lengthens a release by less than one span.
func (r BrakeRecord) releasedAt(nodeID string, now time.Time, span time.Duration) bool {
	until, ok := r.ReleasedNodes[nodeID]
	return ok && now.Before(until) && until.Sub(now) <= 2*span
}

// BrakeChange is opSetBrake's payload: the leader's decision and what it
// saw, at its own clock. A change with Heard changes no hold: it ends the
// releases of the nodes heard alive again under them, each by the end
// of the release it was heard under (a newer release of the node stays).
type BrakeChange struct {
	Held    bool                 `json:"held,omitempty"`
	Reason  string               `json:"reason,omitempty"`
	At      time.Time            `json:"at"`
	Dead    int                  `json:"dead,omitempty"`
	Workers int                  `json:"workers,omitempty"`
	Heard   map[string]time.Time `json:"heard,omitempty"`
}

// BrakeRelease is opReleaseBrake's payload and the FSM's record of it: the
// nodes it frees, by ID, until Until. Seq is the Raft index it applied at,
// set by the apply.
type BrakeRelease struct {
	// By names the person, "name (id)"; ByKind and ByID are their
	// credential's kind and ID (BrakeActor).
	By     string    `json:"by"`
	ByKind string    `json:"by_kind,omitempty"`
	ByID   string    `json:"by_id,omitempty"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until"`
	Nodes  []string  `json:"nodes,omitempty"`
	Seq    uint64    `json:"seq,omitempty"`
}

// BrakeActor is the person behind a manual release: their credential's
// kind (a controlplane.PrincipalKind) and ID, and their name. The
// customer's people come as an API token, single sign-on, Kubernetes or
// the managed control plane (a customer's user through the managed
// provider); Aerol's fleet manager comes only as fleet_ticket. The kind is
// what tells a release by the fleet manager from one by the customer's
// admin (D23).
//
// Via is the node a call came through (a gateway, for a call over the
// link) and Team the team a team-bound credential acts for, as the house
// mapping keeps them (callerFromAccess in internal/service): the audit
// record tells a release over the link from one made on the cell (#2012).
// None of it is written to Raft.
type BrakeActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Via  string `json:"via,omitempty"`
	Team string `json:"team,omitempty"`
}

// clipped is the actor with each field trimmed and bounded, as every admin
// change takes it.
func (a BrakeActor) clipped() BrakeActor {
	f := func(s string) string { return clip(strings.TrimSpace(s), maxBrakeByLen) }
	return BrakeActor{Kind: f(a.Kind), ID: f(a.ID), Name: f(a.Name), Via: f(a.Via), Team: f(a.Team)}
}

// label is the actor in one line: "name (id)", or the ID alone.
func (a BrakeActor) label() string {
	if a.Name == "" || a.Name == a.ID {
		return a.ID
	}
	return a.Name + " (" + a.ID + ")"
}

// clip bounds s to n bytes.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// brakeReleaseApplyResult is opReleaseBrake's FSM answer. Changed is false
// when every node the release names was already freed by a release in
// force: a retry, or a second admin a moment later. Only a changed release
// is counted and audited, once, however many admins asked.
type brakeReleaseApplyResult struct {
	Changed bool
}

func (r brakeReleaseApplyResult) unchangedForActionLog() bool { return !r.Changed }

// BrakeEvent is a brake change for the audit log: "held", "cleared" or
// "released".
type BrakeEvent struct {
	Kind   string
	Reason string
	By     string
	// Actor is the person behind a release, for the record's structured
	// caller; By is the same person in one line.
	Actor   BrakeActor
	Dead    int
	Workers int
	Nodes   []string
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
	ReleaseBrake(ctx context.Context, by BrakeActor, reason string, expect []string) (BrakeStatus, error)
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
	WindowSeconds int `json:"window_seconds"`
	// GraceSeconds is the dead-owner grace the leader uses: the configured
	// one, or the workers' ownership lease plus a margin when that is longer.
	// It is the least a node waits: a held node's own is in HeldNodes.
	GraceSeconds  int             `json:"grace_seconds,omitempty"`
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

// BrakeHeldNode is one node whose move the brake holds, and since when.
// GraceSeconds is its own dead-owner grace: the cell's, or longer for a
// node that told this server a long ownership lease (deadOwnerGraces). A
// release lets it move only once that much has passed since its death was
// marked (#2012 item 6).
type BrakeHeldNode struct {
	NodeID       string    `json:"node_id"`
	Reason       string    `json:"reason"`
	Since        time.Time `json:"since,omitzero"`
	GraceSeconds int       `json:"grace_seconds,omitempty"`
}

// BrakeView is what the leader counted on its last tick: the workers (nodes
// that may own sandboxes), the dead among them, those that died inside the
// window, and the nodes it cannot hear that still own something to move.
type BrakeView struct {
	Workers, Dead, RecentDead, Unheard int
}

// brakeHold is one held node: why, since when, and its own dead-owner
// grace as of the last tick (setGraces).
type brakeHold struct {
	reason string
	since  time.Time
	grace  time.Duration
}

// massDeathBrake is the brake's in-memory state on one server.
type massDeathBrake struct {
	shareOn bool
	share   float64
	window  time.Duration

	mu         sync.Mutex
	held       bool
	reason     string
	since      time.Time
	clearSince time.Time
	// grace is the dead-owner grace the leader used on its last tick, and
	// linkMissing the servers it saw without the link (for their logs).
	grace       time.Duration
	linkMissing int
	// started is when this server began to keep seen and flat. A hold it
	// took over from the FSM is not freed before it has kept them for a
	// whole window: a fresh server never saw the workers that died before
	// it started, so its count is low.
	started time.Time
	// seen is each worker in the member list, by when this server last saw
	// it alive (or first saw it, dead). Every server keeps it, followers
	// too, so a new leader has it. The count reads the entries of the last
	// window (seenWithin): the member list drops a dead node on its next
	// refresh, and without this a mass death of idle workers would leave
	// the count. An entry outlives the window, while its node is in the
	// list and for linkForgetAfter after, so a node that stays dead in the
	// list is not taken for a new one and counted again each window.
	seen map[string]time.Time
	// flat is each node this server saw in gossip at its own address, by
	// when, on a remote cell: such a node is judged by gossip even once it
	// left the list. Kept for linkForgetAfter.
	flat map[string]time.Time
	// moved is each node this leader began to move inside the window, by
	// when it died, so it still counts once it is gone.
	moved map[string]time.Time
	// holding is the nodes the brake holds now (this tick), and vetoes the
	// nodes a gateway keeps alive while their own link is down, by since.
	holding map[string]brakeHold
	vetoes  map[string]time.Time
	// spent is each released node heard alive again, by the end of the
	// release it was heard under (noteHeard). Every server keeps it.
	spent map[string]time.Time
	last  BrakeView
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
	return &massDeathBrake{shareOn: cfg.ClusterBrake, share: share, window: window, grace: DeadOwnerGrace(cfg),
		seen: map[string]time.Time{}, flat: map[string]time.Time{}, moved: map[string]time.Time{},
		holding: map[string]brakeHold{}, vetoes: map[string]time.Time{}, spent: map[string]time.Time{}}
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
		// A server that has kept its own record of the workers for less
		// than a window may not count the dead it never saw: it does not
		// free a hold the FSM keeps.
		young := rec.Held && (b.started.IsZero() || now.Sub(b.started) < b.window)
		switch {
		case v.Unheard > 0 || stillOver || young:
			b.clearSince = time.Time{}
		case b.clearSince.IsZero():
			b.clearSince = now
		case now.Sub(b.clearSince) >= brakeClearAfter:
			b.held, b.since, b.clearSince = false, time.Time{}, time.Time{}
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

// observe keeps this server's record of the workers (seen) and, on a
// remote cell, of the flat nodes, from this tick's member list and
// verdicts. It runs on every server.
func (b *massDeathBrake) observe(j *livenessJudge, members []Member, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started.IsZero() {
		b.started = now
	}
	listed := make(map[string]bool, len(members))
	for _, m := range members {
		if m.NodeID == "" || m.NodeID == j.c.nodeID {
			continue
		}
		listed[m.NodeID] = true
		if j.remote && !isLinkInternalURL(m.InternalURL) {
			b.flat[m.NodeID] = now
		}
		if !CanOwnSandboxRole(m.Role) {
			continue
		}
		if _, ok := b.seen[m.NodeID]; !ok || j.verdict(m.NodeID) == deathNone {
			b.seen[m.NodeID] = now
		}
	}
	keep := max(b.window, linkForgetAfter)
	for id, at := range b.seen {
		if !listed[id] && now.Sub(at) > keep {
			delete(b.seen, id)
		}
	}
	for id, at := range b.flat {
		if now.Sub(at) > linkForgetAfter {
			delete(b.flat, id)
		}
	}
}

// noteHeard records each released node heard alive again (verdict none),
// by the end of the release it was heard under: that release has done its
// work, the cut it was for is over, and a second cut of the node is held
// again (evaluateBrake). It runs on every server with the brake on, so a
// follower that becomes leader knows of a heal its old leader had no time
// to write to Raft. Keyed by the release's end, so a heal never spends a
// newer release of the node.
func (b *massDeathBrake) noteHeard(j *livenessJudge, rec BrakeRecord) {
	// The verdicts first: a judge may read this brake (wasFlat).
	heard := map[string]time.Time{}
	for id, until := range rec.ReleasedNodes {
		if j.verdict(id) == deathNone {
			heard[id] = until
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, until := range b.spent {
		if cur, ok := rec.ReleasedNodes[id]; !ok || !cur.Equal(until) {
			delete(b.spent, id)
		}
	}
	maps.Copy(b.spent, heard)
}

// spentReleases is each node of rec's releases heard alive again under
// its release, by that release's end.
func (b *massDeathBrake) spentReleases(rec BrakeRecord) map[string]time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]time.Time{}
	for id, until := range b.spent {
		if cur, ok := rec.ReleasedNodes[id]; ok && cur.Equal(until) {
			out[id] = until
		}
	}
	return out
}

// wasFlat reports whether this server saw nodeID in gossip at its own
// address within linkForgetAfter.
func (b *massDeathBrake) wasFlat(nodeID string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.flat[nodeID]
	return ok
}

// setHolding replaces the held set with this tick's, counts each node that
// starts to be held, and sets the gauges.
func (b *massDeathBrake) setHolding(holds map[string]string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := make(map[string]brakeHold, len(holds))
	var oldest time.Time
	for id, reason := range holds {
		h, ok := b.holding[id]
		if !ok || h.reason != reason {
			brakeRefusals.Add(reason, 1)
			h = brakeHold{reason: reason, since: now}
		}
		next[id] = h
		if reason == BrakeReasonUnheard && (oldest.IsZero() || h.since.Before(oldest)) {
			oldest = h.since
		}
	}
	b.holding = next
	brakeHeldNodes.Set(int64(len(next)))
	brakeOldestUnheard.Set(0)
	if !oldest.IsZero() {
		brakeOldestUnheard.Set(int64(now.Sub(oldest) / time.Second))
	}
}

// setGraces keeps each held node's own dead-owner grace, for the status.
// The tick works them out before it takes the brake's lock.
func (b *massDeathBrake) setGraces(graces map[string]time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, h := range b.holding {
		h.grace = graces[id]
		b.holding[id] = h
	}
}

// heldNodeIDs is the nodes held now, sorted, at most maxBrakeReleaseNodes.
func (b *massDeathBrake) heldNodeIDs() []string {
	ids, _ := b.heldNodesIf(nil)
	return ids
}

// heldNodesIf is heldNodeIDs, when the nodes held now are exactly expect
// (in any order): the check and the list are one read, so a release frees
// only what its caller saw. A nil expect checks nothing. A mismatch
// returns the nodes held now, all of them, for the caller's answer. The
// cap applies after the check: a cut wider than it is still named whole.
func (b *massDeathBrake) heldNodesIf(expect []string) ([]string, bool) {
	if b == nil {
		return nil, expect == nil || len(expect) == 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := slices.Sorted(maps.Keys(b.holding))
	if expect != nil {
		want := make([]string, 0, len(expect))
		for _, id := range expect {
			want = append(want, strings.TrimSpace(id))
		}
		slices.Sort(want)
		if !slices.Equal(slices.Compact(want), ids) {
			return ids, false
		}
	}
	if len(ids) > maxBrakeReleaseNodes {
		ids = ids[:maxBrakeReleaseNodes]
	}
	return ids, true
}

// noteVetoes keeps when each gateway veto began and sets its gauge.
func (b *massDeathBrake) noteVetoes(ids map[string]bool, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var oldest time.Time
	for id := range b.vetoes {
		if !ids[id] {
			delete(b.vetoes, id)
		}
	}
	for id := range ids {
		at, ok := b.vetoes[id]
		if !ok {
			at = now
			b.vetoes[id] = at
		}
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
	}
	livenessVetoOldest.Set(0)
	if !oldest.IsZero() {
		livenessVetoOldest.Set(int64(now.Sub(oldest) / time.Second))
	}
}

// noteMoved records that the leader began to move nodeID, dead since, and
// drops the moves whose death left the window.
func (b *massDeathBrake) noteMoved(nodeID string, since, now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, at := range b.moved {
		if now.Sub(at) > b.window {
			delete(b.moved, id)
		}
	}
	b.moved[nodeID] = since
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

// seenWithin is the workers this server saw inside the window, by when.
func (b *massDeathBrake) seenWithin(now time.Time) map[string]time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]time.Time, len(b.seen))
	for id, at := range b.seen {
		if now.Sub(at) <= b.window {
			out[id] = at
		}
	}
	return out
}

// lostLead forgets what this server decided as leader: the next leader
// starts from the FSM's record. What every server keeps (seen, flat) stays.
func (b *massDeathBrake) lostLead() {
	brakeHeldGauge.Set(0)
	brakeHeldNodes.Set(0)
	brakeOldestUnheard.Set(0)
	livenessVetoOldest.Set(0)
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held, b.reason, b.since, b.clearSince = false, "", time.Time{}, time.Time{}
	b.grace, b.linkMissing = 0, 0 // a new term logs them again
	clear(b.moved)
	clear(b.holding)
	clear(b.vetoes)
	b.last = BrakeView{}
}

// setGrace keeps the grace the leader used this tick, and reports whether
// it changed.
func (b *massDeathBrake) setGrace(grace time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := b.grace != grace
	b.grace = grace
	return changed
}

// setLinkMissing keeps how many servers miss the link, and reports whether
// that changed.
func (b *massDeathBrake) setLinkMissing(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := b.linkMissing != n
	b.linkMissing = n
	return changed
}

// releaseSpan is how long a manual release lasts: one window, or the grace
// when that is longer, so the freed moves come due inside it.
func (b *massDeathBrake) releaseSpan() time.Duration {
	if b == nil {
		return config.DefaultBrakeWindow
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return max(b.window, b.grace)
}

// brakeActive reports whether the brake judges at all: the share rule is
// on, the cell is a remote one, or the FSM says it holds. A flat cluster
// with the brake off skips it, and acts as before.
func (c *Cluster) brakeActive(rec BrakeRecord, remote bool) bool {
	return c.brake != nil && (c.brake.shareOn || remote || rec.Held)
}

// brakeTick is the brake's answer for one dead-owner tick.
type brakeTick struct {
	braked bool              // the brake holds
	holds  map[string]string // node → reason
}

// held reports whether the brake holds nodeID's move this tick.
func (t brakeTick) held(nodeID string) bool {
	_, ok := t.holds[nodeID]
	return ok
}

// evaluateBrake is the leader's brake step in the dead-owner loop, after
// the marks: count, decide, write a change to Raft, and work out which
// marked nodes' moves it holds, from the tick's one verdict per node.
func (c *Cluster) evaluateBrake(ctx context.Context, j *livenessJudge, live map[string]bool, active bool, graceOf func(string) time.Duration, now time.Time) brakeTick {
	if !active {
		brakeHeldGauge.Set(0)
		if c.brake != nil {
			c.brake.setHolding(nil, now)
		}
		return brakeTick{}
	}
	marks := c.deadOwners.snapshot()
	rec := c.fsm.brakeRecord()
	span := c.brake.releaseSpan()

	// The nodes it cannot hear that still own something to move. A node
	// with nothing left is not held: there is nothing to run twice. Rows
	// frozen by a restore and kept on it are not something to move: the
	// leader moves none of them, released or not (ownsFailoverWork). A
	// deleted node's verdict is confirmed, so it is never unheard or held.
	unheard := map[string]bool{}
	keep := c.lazyOrphanKeepsFrozen()
	for id := range marks {
		if live[id] || c.gone.isGone(id) {
			continue
		}
		if j.verdict(id) == deathUnheard && (j.serverSet()[id] || c.fsm.ownsFailoverWork(id, keep())) {
			unheard[id] = true
		}
	}
	v := c.brakeView(j, live, marks, unheard, now)
	held, reason, changed := c.brake.decide(v, rec, now)
	if held {
		brakeHeldGauge.Set(1)
	} else {
		brakeHeldGauge.Set(0)
	}
	c.writeBrake(ctx, v, rec, held, reason, changed, now)
	rec = c.fsm.brakeRecord()
	// A release frees the cut it was for: a released node heard alive
	// again is held if it is cut again, at once, and its release is
	// ended in Raft too.
	spent := c.brake.spentReleases(rec)
	c.endSpentReleases(ctx, spent, now)

	holds := map[string]string{}
	for id := range marks {
		if live[id] || c.gone.isGone(id) {
			continue
		}
		if _, heard := spent[id]; !heard && rec.releasedAt(id, now, span) {
			continue
		}
		switch {
		case unheard[id]:
			holds[id] = BrakeReasonUnheard
		case held && j.verdict(id) != deathConfirmed:
			holds[id] = BrakeReasonShare
		}
	}
	c.brake.setHolding(holds, now)
	graces := make(map[string]time.Duration, len(holds))
	for id := range holds {
		graces[id] = graceOf(id)
	}
	c.brake.setGraces(graces)
	c.brake.noteVetoes(j.vetoes, now)
	return brakeTick{braked: held, holds: holds}
}

// writeBrake writes a change of the leader's decision to Raft, and audits
// it. On a cluster with a server too old for the brake ops the brake holds
// in this leader's memory only, and a new leader judges it afresh.
func (c *Cluster) writeBrake(ctx context.Context, v BrakeView, rec BrakeRecord, held bool, reason string, changed bool, now time.Time) {
	at := now.UTC()
	switch replicated := c.brakeReplicated(); {
	case replicated && held != rec.Held:
		change := BrakeChange{Held: held, Reason: reason, At: at, Dead: v.Dead, Workers: v.Workers}
		if _, err := c.applyLeaderOnlyOp(ctx, command{Op: opSetBrake, Brake: &change}); err != nil {
			c.logger.Warn("cluster: could not write the brake change; it holds in memory and retries next tick",
				"held", held, "err", err)
			return
		}
	case !replicated && changed:
	default:
		return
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
}

// endSpentReleases ends in Raft the releases of the nodes heard alive
// again under them, so the record says so and a server that restarted
// since agrees. A failed write is retried next tick: the heal stays in
// this server's memory while the release does (noteHeard).
func (c *Cluster) endSpentReleases(ctx context.Context, spent map[string]time.Time, now time.Time) {
	if len(spent) == 0 || !c.brakeReplicated() {
		return
	}
	change := BrakeChange{At: now.UTC(), Heard: spent}
	if _, err := c.applyLeaderOnlyOp(ctx, command{Op: opSetBrake, Brake: &change}); err != nil {
		c.logger.Warn("cluster: could not end the releases of nodes heard again; they are held again and the write retries next tick",
			"nodes", len(spent), "err", err)
	}
}

// brakeView counts the workers: every node that may own sandboxes in the
// member list, every owner of a placement, every worker this server saw in
// the window (seen), every node this leader began to move inside it, and
// every unheard node. Dead are those not alive with a dead-owner mark, or
// moved, and the workers seen in the window that are not alive. A worker
// counts for one window after it was last seen alive; after that it is
// gone, not a worker, so the dead never hold the brake for good. A node an
// operator deleted or called gone is left out: that is the operator's
// word, not a sign of a cut, and its moves go ahead anyway.
func (c *Cluster) brakeView(j *livenessJudge, live map[string]bool, marks map[string]time.Time, unheard map[string]bool, now time.Time) BrakeView {
	workers := map[string]bool{}
	for _, m := range c.gossip.members() {
		if m.NodeID != "" && m.NodeID != c.nodeID && CanOwnSandboxRole(m.Role) {
			workers[m.NodeID] = true
		}
	}
	for _, id := range c.fsm.ownerNodeIDs() {
		workers[id] = true
	}
	moved := c.brake.movedWithin(now)
	seen := c.brake.seenWithin(now)
	for _, ids := range []map[string]time.Time{moved, seen} {
		for id := range ids {
			workers[id] = true
		}
	}
	for id := range unheard {
		workers[id] = true
	}
	v := BrakeView{Unheard: len(unheard)}
	for id := range workers {
		if id == c.nodeID || c.fsm.isNodeDenied(id) || c.gone.isGone(id) {
			continue
		}
		if live[id] || j.verdict(id) == deathNone {
			v.Workers++
			continue
		}
		since, dead := marks[id]
		if at, ok := moved[id]; ok && !dead {
			since, dead = at, true
		}
		if at, ok := seen[id]; ok && !dead {
			since, dead = at, true
		}
		if !dead {
			continue // not seen alive for a window: not a worker now
		}
		v.Workers++
		v.Dead++
		if now.Sub(since) <= c.brake.window {
			v.RecentDead++
		}
	}
	return v
}

// brakeReplicated reports whether every Raft server applies the brake ops.
func (c *Cluster) brakeReplicated() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.raftServersSupport(brakeFSMOpsVersion, "the mass-death brake") == nil
}

// applyLeaderOnlyOp proposes an op on this server, never forwarded: only
// the leader's own code writes the brake and the create control
// (fsm_create_control.go), after its checks. A leader that lost the lead
// gets ErrNotLeader, so the caller can retry on the new one.
func (c *Cluster) applyLeaderOnlyOp(ctx context.Context, cmd command) (any, error) {
	if !c.IsLeader() {
		return nil, ErrNotLeader
	}
	payload, err := encodeCommand(cmd)
	if err != nil {
		return nil, fmt.Errorf("cluster: encode command: %w", err)
	}
	// The leader's admission, as on the other ways in: it bounds a release's
	// stamp, drops it if the gate closed since actionLogStamp, and sets its
	// time. The brake's stamp always names its action and actor, so this
	// never refuses a brake op; a command with no stamp passes at its first
	// check.
	if payload, _, err = c.admitActionLog(payload, cmd, true); err != nil {
		return nil, err
	}
	return c.applyEncodedLocalResult(ctx, payload)
}

// brakeNodeList names nodes in one line for an error: the first few and a
// count, since a cut can hold thousands.
func brakeNodeList(ids []string) string {
	const show = 10
	if len(ids) <= show {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:show], ", "), len(ids)-show)
}

func (c *Cluster) recordBrakeEvent(ev BrakeEvent) {
	if rec, ok := c.currentRecreator().(BrakeRecorder); ok {
		rec.RecordBrake(ev)
	}
}

// ReleaseBrake is the manual release (ER3, D23): the nodes the brake holds
// now move, by ID, for one window; a node cut after it is held at once. by
// is the person who asks, reason is required. It runs on the leader;
// the API forwards a call that reaches another server. A release that
// frees no node a release in force does not already free changes nothing
// and writes no second event, however many admins ask at once.
//
// expect, when not nil, is the held nodes the caller saw: the release goes
// ahead only if the brake holds exactly those, and is ErrBrakeHoldChanged
// otherwise (#2012). A signed call (a fleet ticket binds the body) then
// frees what its signer saw, not a cut that grew while it was on its way.
// The check runs here on the leader, before the apply, so the Raft entry
// and the FSM are as before.
func (c *Cluster) ReleaseBrake(ctx context.Context, by BrakeActor, reason string, expect []string) (BrakeStatus, error) {
	reason = strings.TrimSpace(reason)
	by = by.clipped()
	if reason == "" || len(reason) > maxBrakeReasonLen {
		return BrakeStatus{}, fmt.Errorf("%w (at most %d characters)", ErrBrakeReasonRequired, maxBrakeReasonLen)
	}
	if by.Kind == "" || by.ID == "" {
		return BrakeStatus{}, ErrBrakeActorRequired
	}
	label := clip(by.label(), maxBrakeByLen)
	if !c.IsLeader() {
		return BrakeStatus{}, ErrNotLeader
	}
	if !c.brakeReplicated() {
		return BrakeStatus{}, fmt.Errorf("%w: the mass-death brake", ErrClusterVersion)
	}
	nodes, same := c.brake.heldNodesIf(expect)
	if len(nodes) == 0 {
		return BrakeStatus{}, ErrBrakeNotHeld
	}
	if !same {
		return BrakeStatus{}, fmt.Errorf("%w: held now: %s", ErrBrakeHoldChanged, brakeNodeList(nodes))
	}
	now := time.Now().UTC()
	rel := BrakeRelease{By: label, ByKind: by.Kind, ByID: by.ID, Reason: reason, At: now,
		Until: now.Add(c.brake.releaseSpan()), Nodes: nodes}
	stamp := c.actionLogStamp(ActionLogEvent{Action: ActionLogBrakeRelease, Actor: label, ActorKind: by.Kind,
		Target: "cluster", Reason: reason, Nodes: nodes}, now)
	res, err := c.applyLeaderOnlyOp(ctx, command{Op: opReleaseBrake, BrakeRelease: &rel, ActionLogStamp: stamp})
	if err != nil {
		return BrakeStatus{}, err
	}
	if r, ok := res.(brakeReleaseApplyResult); ok && r.Changed {
		brakeReleases.Add(1)
		c.logger.Warn("cluster: mass-death brake released by hand", "by", label, "by_kind", by.Kind, "reason", reason,
			"nodes", len(nodes), "until", rel.Until)
		c.recordBrakeEvent(BrakeEvent{Kind: "released", Reason: reason, By: label, Actor: by, Nodes: nodes, At: now, Until: rel.Until})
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
		st.GraceSeconds = int(b.grace / time.Second)
		if b.held {
			st.Held, st.Reason = true, b.reason
			if st.Since.IsZero() {
				st.Since = b.since
			}
		}
		st.Workers, st.Dead, st.RecentDead, st.Unheard = b.last.Workers, b.last.Dead, b.last.RecentDead, b.last.Unheard
		for id, h := range b.holding {
			st.HeldNodes = append(st.HeldNodes, BrakeHeldNode{NodeID: id, Reason: h.reason, Since: h.since, GraceSeconds: int(h.grace / time.Second)})
		}
		b.mu.Unlock()
	}
	slices.SortFunc(st.HeldNodes, func(a, b BrakeHeldNode) int { return strings.Compare(a.NodeID, b.NodeID) })
	return st
}

// applySetBrakeLocked holds or frees the brake. A change to the state it
// already has is a no-op, so a leader that retries after a commit it did
// not hear about writes nothing new. Freeing the brake ends every release.
// A change with Heard only ends those nodes' releases, and is as safe to
// retry.
func (f *placementFSM) applySetBrakeLocked(cmd command) error {
	ch := cmd.Brake
	if ch == nil || ch.At.IsZero() {
		return errors.New("cluster: a brake change carries no state")
	}
	if len(ch.Heard) > 0 {
		for id, until := range ch.Heard {
			if cur, ok := f.brake.ReleasedNodes[id]; ok && cur.Equal(until) {
				delete(f.brake.ReleasedNodes, id)
			}
		}
		return nil
	}
	switch {
	case ch.Held && !f.brake.Held:
		f.brake.Held, f.brake.Reason, f.brake.Since = true, ch.Reason, ch.At
		f.brake.Dead, f.brake.Workers, f.brake.ClearedAt = ch.Dead, ch.Workers, time.Time{}
	case !ch.Held && f.brake.Held:
		f.brake.Held, f.brake.Reason, f.brake.ClearedAt = false, "", ch.At
		f.brake.ReleasedNodes = nil
	}
	return nil
}

// applyReleaseBrakeLocked records a manual release and its action-log
// event. It is refused while the brake holds nothing. A node a release in
// force already frees is not freed again: one whose release ends after
// this one starts and within two spans of it (the bound releasedAt reads
// with). So admins who release at once, whose ops may apply in any order
// with Untils nanoseconds apart, land one release, one event and one
// count. A release that frees no new node changes nothing (Changed false).
// When one does, the FSM drops the releases that ended before it starts
// and any that ends past that bound, which only a leader whose clock ran
// ahead can write.
func (f *placementFSM) applyReleaseBrakeLocked(cmd command, index uint64) any {
	rel := cmd.BrakeRelease
	if rel == nil || strings.TrimSpace(rel.By) == "" || strings.TrimSpace(rel.Reason) == "" || rel.At.IsZero() || !rel.Until.After(rel.At) {
		return ErrBrakeReasonRequired
	}
	if !f.brake.Held || len(rel.Nodes) == 0 {
		return ErrBrakeNotHeld
	}
	limit := rel.At.Add(2 * rel.Until.Sub(rel.At))
	covered := func(id string) bool {
		until, ok := f.brake.ReleasedNodes[id]
		return ok && until.After(rel.At) && !until.After(limit)
	}
	if !slices.ContainsFunc(rel.Nodes, func(id string) bool { return !covered(id) }) {
		return brakeReleaseApplyResult{}
	}
	for id, until := range f.brake.ReleasedNodes {
		if !until.After(rel.At) || until.After(limit) {
			delete(f.brake.ReleasedNodes, id)
		}
	}
	if f.brake.ReleasedNodes == nil {
		f.brake.ReleasedNodes = make(map[string]time.Time, len(rel.Nodes))
	}
	for _, id := range rel.Nodes {
		f.brake.ReleasedNodes[id] = rel.Until
	}
	r := *rel
	r.Seq = index
	r.Nodes = slices.Clone(rel.Nodes)
	f.brake.ReleasedUntil, f.brake.Release = r.Until, &r
	return brakeReleaseApplyResult{Changed: true}
}

// brakeRecord is a copy of the FSM's brake record.
func (f *placementFSM) brakeRecord() BrakeRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.brakeSnapshotLocked()
}

func (f *placementFSM) brakeSnapshotLocked() BrakeRecord {
	out := f.brake
	out.ReleasedNodes = maps.Clone(f.brake.ReleasedNodes)
	if f.brake.Release != nil {
		r := *f.brake.Release
		r.Nodes = slices.Clone(r.Nodes)
		out.Release = &r
	}
	return out
}

// brakePayload is the brake for a snapshot: nil for one never written, so
// a cluster that never used it writes the snapshot it wrote before.
func (s *fsmSnapshot) brakePayload() *BrakeRecord {
	b := s.brake
	if !b.Held && b.Since.IsZero() && b.ClearedAt.IsZero() && b.ReleasedUntil.IsZero() && b.Release == nil && len(b.ReleasedNodes) == 0 {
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

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// Decommission, the leader's half (C9, plans/kubernetes-v2-architecture.md
// §10.5; the worker's half is internal/service/decommission.go).
//
// The operator decommissions a worker before its machine goes: it cordons
// the node, waits the drain window, then calls EvacuateNode (POST
// /v1/cluster/nodes/{id}/evacuate) until nothing is left, and deletes the
// node. Each call is one bounded, idempotent pass, so the operator records
// progress on the AerolNode and a leader change loses nothing: the next
// leader's pass picks up from the placements as they stand.
//
// A pass:
//
//   - moves up to EvacuateRequest.Max failover.policy=recreate sandboxes,
//     each "prepare before break" (keeps I1, one executor): the target
//     pulls the image, the source stops and fences its copy, then one
//     compare-and-swap on the source as owner moves the placement, and the
//     target's owner watcher recreates it. The target is in another zone
//     when one has room (C10). Targets are picked first, in ID order from
//     where the last pass stopped: a sandbox with no target takes no slot,
//     and at most maxEvacuatePickFailures picks find none (pickMoves).
//   - tells the owner of every other sandbox, once per leader, that it
//     stops at the deadline (an audit record on the sandbox);
//   - with StopRemaining (the deadline passed), stops those others. They
//     are orphaned when the node is deleted.
//
// A move whose release or swap fails is left for the next pass. A snapshot
// move that fails before its swap is the exception when its source starts
// the sandbox again at once (the resume action, never on the deadline's
// pass, whose stop follows): passes leave it running for MoveFenceTTL
// first (moveHold). A source that dies mid-decommission is
// no longer evacuated: the dead-owner failover takes it from there. A KMS
// sandbox's move that finds no target, where only workers with another
// KMS key or issuer could take it, is left for the next pass too, but said
// as not moved (moveOtherKeysOnlyError): it released nothing. So is a KVM
// sandbox whose snapshot no worker loads: its source boots it again in its
// own format first (convertBeforeMove, D10), and a pass moves it once
// that is done.
//
// A sandbox that cannot move is one of the others, whatever its policy
// asked for: it is noticed, stopped at the deadline and orphaned (a
// recreate-policy one goes to the failover when the node is deleted). The
// leader knows it cannot move when
//
//   - its placement says so: its image is kept on this node only
//     (local_only, or built here), so no other node can run it;
//   - no other worker can restore its snapshot (snapshotRestorers): a
//     gVisor checkpoint of the source's privilege mode, a build and
//     architecture the source's snapshot fits, or, for a KMS sandbox's
//     disk, the source's KMS key and issuer. Checked again every pass, so
//     a worker that joins makes it movable again. Nothing stops it before
//     the deadline: no release, no fence;
//   - its source refused the move for good (MoveRefusedPrefix: a warm-pool
//     gVisor sandbox, a runtime that moves nothing by snapshot). This
//     leader remembers that for the decommission; a new leader asks again;
//   - the deadline passed and its move failed: past the deadline every
//     sandbox gets one more try, and one that fails it is stopped with the
//     rest. Before the deadline a failure is retried every pass. A move
//     that runs out of the pass's own time (passMovesDeadline) has had its
//     try too; only one whose caller went away has not.
//
// Without that, a sandbox that was counted as movable but never moved kept
// RemainingMovable above zero, and the operator, which ends a decommission
// past its deadline only once nothing movable is left, never ended it.

// ErrEvacuatePassTimeout is the cause of a pass's context that ran out of
// the pass's own time: its moves' budget (passMovesDeadline), or the
// evacuate route's bound. A move cut by it had its try, so past the
// deadline it is given up (passTried). A caller that went away
// (context.Canceled) is not a try: the next pass tries again.
var ErrEvacuatePassTimeout = errors.New("cluster: the evacuate pass ran out of its time")

// MoveHandler is the worker's half, which the leader calls on a peer over
// its internal route and on itself directly. *service.Service implements
// it; AttachMoveHandler wires it in.
type MoveHandler interface {
	// ReleaseForMove and StopForDecommission take, per id, the incarnation
	// the leader read (MoveAction.Incarnations): a row of another lifetime
	// is not the sandbox the leader means.
	ReleaseForMove(ctx context.Context, ids []string, lifetimes map[string]string) map[string]string
	StopForDecommission(ctx context.Context, ids []string, lifetimes map[string]string) map[string]string
	PrepareMove(ctx context.Context, spec models.CreateSandboxRequest) error
	NoticeDecommission(ctx context.Context, ids []string, deadline time.Time) int
}

// NodeEvacuator is the leader side of POST /v1/cluster/nodes/{id}/evacuate.
type NodeEvacuator interface {
	EvacuateNode(ctx context.Context, nodeID string, req EvacuateRequest) (EvacuateResult, error)
}

// EvacuateRequest is the body of an evacuate pass.
type EvacuateRequest struct {
	// DeadlineUnix is when the sandboxes that cannot move are stopped; the
	// owner notice names it. Zero: one hour from now.
	DeadlineUnix int64 `json:"deadline_unix,omitempty"`
	// StopRemaining stops every sandbox that cannot move: the deadline
	// passed.
	StopRemaining bool `json:"stop_remaining,omitempty"`
	// Max bounds the moves this pass makes (default 8, at most 64).
	Max int `json:"max,omitempty"`
}

// EvacuateResult is one pass's outcome.
type EvacuateResult struct {
	NodeID string            `json:"node_id"`
	Moved  []string          `json:"moved,omitempty"`
	Failed map[string]string `json:"failed,omitempty"`
	// RemainingMovable is how many sandboxes that can still move are on
	// the node after this pass: recreate-policy and snapshot moves, less
	// those that cannot move (see above).
	RemainingMovable int `json:"remaining_movable"`
	// Remaining is how many other sandboxes are still placed on it.
	Remaining int `json:"remaining"`
	// Frozen is how many of its sandboxes are from before the cell's
	// restore and not yet confirmed (restored_frozen.go). The leader does
	// not move them, and the deadline does not stop them: the admin keeps
	// or deletes them (aerolvm unplaced keep|delete --node), or the node's
	// own confirm ends the freeze. Done waits for them.
	Frozen  int `json:"frozen,omitempty"`
	Noticed int `json:"noticed,omitempty"`
	Stopped int `json:"stopped,omitempty"`
	// CreatesInFlight is how many creates were on their way to the node
	// when the pass began: reserved there, not yet placed or released
	// (createsInFlight). Each becomes a sandbox the node owns or is gone
	// within a create's time, and the reservation's TTL bounds the rest.
	CreatesInFlight int `json:"creates_in_flight,omitempty"`
	// Done is true when no sandbox is placed on the node and no create is
	// on its way to it: delete it. Deleting it with a create on its way
	// cut that create off: its caller got a 502 after its forward timed
	// out (live, EKS, 2026-12-18: five creates, three workers).
	Done bool `json:"done"`
}

const (
	defaultEvacuateMoves = 8
	maxEvacuateMoves     = 64
	// maxEvacuatePickFailures bounds the target picks that find none in one
	// pass (pickMoves). Such a pick takes no move slot, so without a bound
	// a node with thousands of sandboxes no worker can take now would make
	// one pass scan the fleet for each of them.
	maxEvacuatePickFailures = 64
	// prepareMoveTimeout bounds the target's image pull. A slower pull is
	// left to the recreate: the move goes on without it.
	prepareMoveTimeout = 90 * time.Second
	// evacuateMovesBudget bounds a pass's moves when its caller sets no
	// deadline: a little under the evacuate route's 5 minutes.
	evacuateMovesBudget = 4*time.Minute + 30*time.Second
	// evacuateWrapUp is what a pass keeps back from its caller's deadline
	// after the moves, for the notice, the deadline stop and the count (at
	// most a fifth of the time the caller gave).
	evacuateWrapUp = 30 * time.Second
	// moveStepTimeout bounds the release call to the source.
	moveStepTimeout = 30 * time.Second
	// maxMoveActionTimeout caps the time a worker takes from a move
	// action's TimeoutMillis: above the longest any leader sends (an
	// import's importMoveTimeout), so it only bounds a bad value.
	maxMoveActionTimeout = time.Hour
	// MoveFenceTTL is how long a source keeps a sandbox it released for a
	// move fenced (the worker's default, service defaultMoveFenceTTL): if
	// the leader never swaps the placement, the source starts the sandbox
	// again once it lapses. It is also how long this leader leaves a
	// sandbox running after a snapshot move that failed before its swap and
	// that its source took back at once (moveResumedError), before a pass
	// tries to move it again.
	MoveFenceTTL = 5 * time.Minute
	// MoveSuffix is the worker's internal move route: POST
	// /v1/cluster/nodes/{id}/move.
	MoveSuffix = "/move"
	// MoveRefusedPrefix starts a source's answer to a release it refuses
	// for good, followed by why: the sandbox cannot move from there at all,
	// so trying again changes nothing. Any other answer that is not
	// released or gone is an error the leader tries again. A leader from
	// before reads it as such an error.
	MoveRefusedPrefix = "refused: "
)

var (
	// ErrNodeNotDrained refuses an evacuate of a node still taking new
	// sandboxes: what moves off it would be replaced.
	ErrNodeNotDrained = errors.New("cluster: cordon the node before evacuating it")
	// ErrNodeNotAlive refuses an evacuate of a node gossip sees dead: its
	// sandboxes are the dead-owner failover's.
	ErrNodeNotAlive = errors.New("cluster: the node is not alive; the dead-owner failover handles its sandboxes")
	// ErrNoMoveHandler: the worker side was never attached.
	ErrNoMoveHandler = errors.New("cluster: this node cannot release sandboxes for a move")

	// decommissionMoves counts each pass's outcome per sandbox it tried:
	// moved; failed (a failed move or pick, with refused or given_up added
	// when it no longer moves); not_moved (a KMS sandbox only workers with
	// another key could take, a sealed-env sandbox no worker opens, or a KVM
	// sandbox its source boots again in its own snapshot format, before the
	// deadline). The
	// AerolVMDecommissionMovesFailing alert reads failed only.
	decommissionMoves = expvar.NewMap("aerolvm_cluster_decommission_moves_total")
)

// MoveAction is the body of the worker's internal move route.
type MoveAction struct {
	// Action is release, stop, notice or prepare; for a snapshot move
	// (snapshot_move.go) release-snapshot, import, drop, start-moved,
	// resume, audit-handoff (fsm_move_audit.go) or convert
	// (snapshot_convert.go).
	Action string   `json:"action"`
	IDs    []string `json:"ids,omitempty"`
	// Incarnations names, per id, the lifetime the leader read when it
	// chose the action (R10). The worker checks it under the sandbox's
	// lifecycle lock before it stops anything: an id that is a new lifetime
	// by then is not the sandbox meant. The swap that follows checks it
	// too, but cannot undo a stop. A worker from before R10 ignores it.
	Incarnations map[string]string            `json:"incarnations,omitempty"`
	DeadlineUnix int64                        `json:"deadline_unix,omitempty"`
	Spec         *models.CreateSandboxRequest `json:"spec,omitempty"`
	// Target is release-snapshot's: the only node that may pull the bundle.
	Target string `json:"target,omitempty"`
	// Source is import's: the node to pull the bundle from.
	Source string `json:"source,omitempty"`
	// Recreate is start-moved's: what the target rebuilds a gVisor sandbox
	// from, out of the leader's full placement (a worker's placement reads
	// carry no spec).
	Recreate *MoveRecreate `json:"recreate,omitempty"`
	// MoveToken is release-snapshot's and resume's: the handoff token of
	// the snapshot move they belong to ("" where the cluster records no
	// handoffs). The source keeps it with the release's fence, and a resume
	// ends only the fence of the release that named the same token, never
	// a later release's. A worker from before it ignores it.
	MoveToken string `json:"move_token,omitempty"`
	// TargetSnapshotFormat is release-snapshot's for a KVM sandbox: the
	// snapshot format the target's Firecracker writes, as its heartbeat
	// said (capacity.Snapshot.FirecrackerSnapshotFormat). The source checks
	// the sandbox's own format against it before it stops anything, and
	// answers MoveNeedsConversionPrefix when the target cannot load it. ""
	// (a target that reports none) checks nothing there; the import still
	// refuses a format the target cannot load. A worker from before it
	// ignores it.
	TargetSnapshotFormat string `json:"target_snapshot_format,omitempty"`
	// TimeoutMillis is the time the leader gives an action it sends over
	// the network: what was left of its call's deadline when it sent it
	// (moveCall). The worker runs the action within that time
	// (RunMoveAction), so a source's stop for a move has the deadline the
	// leader gave it, and each wait on the guest keeps time for the pause.
	// A duration, not a time: two nodes' clocks may differ. A worker from
	// before it ignores it and runs the action until the call ends.
	TimeoutMillis int64 `json:"timeout_ms,omitempty"`
}

// MoveActionResult answers a move action.
type MoveActionResult struct {
	Results map[string]string `json:"results,omitempty"`
	Count   int               `json:"count,omitempty"`
	Error   string            `json:"error,omitempty"`
	// AuditHandoff answers a snapshot move's import (what the target took
	// in) and its audit-handoff action (what the source handed off), for
	// the leader's compare (fsm_move_audit.go). A worker from before it
	// sends none.
	AuditHandoff *AuditHandoff `json:"audit_handoff,omitempty"`
}

// RunMoveAction runs a on h: the worker side of the internal route. A
// remote leader's time for the action (TimeoutMillis) bounds ctx, which
// otherwise ends only when the leader's call does.
func RunMoveAction(ctx context.Context, h MoveHandler, a MoveAction) (MoveActionResult, error) {
	if h == nil {
		return MoveActionResult{}, ErrNoMoveHandler
	}
	if a.TimeoutMillis > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(min(a.TimeoutMillis, maxMoveActionTimeout.Milliseconds()))*time.Millisecond)
		defer cancel()
	}
	switch a.Action {
	case "release":
		return MoveActionResult{Results: h.ReleaseForMove(ctx, a.IDs, a.Incarnations)}, nil
	case "stop":
		return MoveActionResult{Results: h.StopForDecommission(ctx, a.IDs, a.Incarnations)}, nil
	case "notice":
		return MoveActionResult{Count: h.NoticeDecommission(ctx, a.IDs, time.Unix(a.DeadlineUnix, 0))}, nil
	case "prepare":
		if a.Spec == nil {
			return MoveActionResult{}, errors.New("prepare needs the sandbox spec")
		}
		if err := h.PrepareMove(ctx, *a.Spec); err != nil {
			return MoveActionResult{Error: err.Error()}, nil
		}
		return MoveActionResult{}, nil
	case "release-snapshot", "import", "drop", "start-moved", "resume", "audit-handoff", "convert":
		return runSnapshotMoveAction(ctx, h, a)
	default:
		return MoveActionResult{}, errors.New("unknown move action " + a.Action)
	}
}

// moveHandlerHolder keeps the attached MoveHandler.
type moveHandlerHolder struct {
	mu sync.RWMutex
	h  MoveHandler
	// decom is what this leader remembers of each node it evacuates. It is
	// not Raft state: a new leader starts empty, tells the owners again
	// and asks each source again.
	decom map[string]*decomMemory
	// peers stands in for other nodes' handlers in tests: a move action
	// for one of them runs here instead of over the internal route.
	peers map[string]MoveHandler
}

// decomMemory is one node's: the sandboxes whose owners were told, those
// this leader no longer tries to move, those it leaves running for now
// after a move its source took back (moveHold), and where its next pass
// starts picking (pickFrom).
type decomMemory struct {
	noticed   map[string]bool
	unmovable map[string]unmovableMark
	held      map[string]moveHold
	// conversions are the KVM sandboxes whose source said they need
	// converting before they can move, or that one is under way
	// (snapshot_convert.go): their moves skip the handoff and the release
	// while it holds.
	conversions map[string]conversionMark
	// pickFrom is the ID after which the next pass picks first, when the
	// last one stopped before the end of its movable sandboxes (pickMoves);
	// "" for the first. One ID per node, not per sandbox. A new leader
	// starts from the first, which only means the first sandboxes get
	// their picks again.
	pickFrom string
}

// moveOutcome is how one sandbox's move, or its pick, ended in a pass.
type moveOutcome struct {
	p   Placement
	err error
}

// pickFrom is the ID after which this leader's next pass over nodeID
// picks first, or "" for the first.
func (c *Cluster) pickFrom(nodeID string) string {
	c.moves.mu.RLock()
	defer c.moves.mu.RUnlock()
	if m := c.moves.decom[nodeID]; m != nil {
		return m.pickFrom
	}
	return ""
}

// setPickFrom records where this leader's next pass over nodeID picks
// first. A node with no memory yet gets none for "".
func (c *Cluster) setPickFrom(nodeID, id string) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	if id == "" && c.moves.decom[nodeID] == nil {
		return
	}
	c.moves.decomLocked(nodeID).pickFrom = id
}

// moveHold is a sandbox a pass leaves on its source until until: its last
// snapshot move failed before the swap, and its source started it again at
// once (moveResumedError). Without it, the next pass, seconds later, would
// stop it again for a move that may well fail again. It is for the lifetime
// the move was for: a new lifetime with the same id is not held.
//
// Leader memory only, like the rest of decomMemory: a new leader holds
// nothing, so its first pass may try the move once more, which costs one
// stop and one start more. That try is an ordinary move, so the handoff
// still keeps it to one copy (N3).
type moveHold struct {
	incarnation string
	until       time.Time
}

// unmovableMark is why a sandbox no longer moves, for the lifetime it was
// learned on: a new lifetime with the same id is asked again.
type unmovableMark struct {
	incarnation string
	reason      string
}

// moveRefusedError is a move its source refused for good
// (MoveRefusedPrefix).
type moveRefusedError struct {
	source, reason string
}

func (e *moveRefusedError) Error() string {
	return e.source + " refuses to move it: " + e.reason
}

// releaseRefusal is the error for a release on source that answered r
// instead of released.
func releaseRefusal(source, r string) error {
	if reason, ok := strings.CutPrefix(r, MoveRefusedPrefix); ok {
		return &moveRefusedError{source: source, reason: reason}
	}
	return errors.New("release on " + source + ": " + r)
}

// AttachMoveHandler wires in the worker side (the service).
func (c *Cluster) AttachMoveHandler(h MoveHandler) {
	c.moves.mu.Lock()
	c.moves.h = h
	c.moves.mu.Unlock()
}

func (c *Cluster) moveHandler() MoveHandler {
	c.moves.mu.RLock()
	defer c.moves.mu.RUnlock()
	return c.moves.h
}

// decomLocked is nodeID's memory, made on first use. Caller holds mu.
func (h *moveHandlerHolder) decomLocked(nodeID string) *decomMemory {
	if h.decom == nil {
		h.decom = make(map[string]*decomMemory)
	}
	m := h.decom[nodeID]
	if m == nil {
		m = &decomMemory{noticed: map[string]bool{}, unmovable: map[string]unmovableMark{}, held: map[string]moveHold{},
			conversions: map[string]conversionMark{}}
		h.decom[nodeID] = m
	}
	return m
}

// noticeOnce is those of ids whose owners this leader has not told yet
// about nodeID's decommission, and records that it now has. A sandbox that
// turns out not to move later in the decommission is told then.
func (c *Cluster) noticeOnce(nodeID string, ids []string) []string {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	m := c.moves.decomLocked(nodeID)
	var fresh []string
	for _, id := range ids {
		if !m.noticed[id] {
			m.noticed[id] = true
			fresh = append(fresh, id)
		}
	}
	return fresh
}

// markUnmovable records that this leader no longer tries to move p off
// nodeID, and why.
func (c *Cluster) markUnmovable(nodeID string, p Placement, reason string) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	c.moves.decomLocked(nodeID).unmovable[p.SandboxID] = unmovableMark{incarnation: strings.TrimSpace(p.IncarnationID), reason: reason}
}

// holdMove records that this leader leaves p running on nodeID until until.
func (c *Cluster) holdMove(nodeID string, p Placement, until time.Time) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	c.moves.decomLocked(nodeID).held[p.SandboxID] = moveHold{incarnation: strings.TrimSpace(p.IncarnationID), until: until}
}

// heldUntil is when this leader tries to move p off nodeID again, or zero
// when nothing holds it at now. A hold that ended is forgotten.
func (c *Cluster) heldUntil(nodeID string, p Placement, now time.Time) time.Time {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	m := c.moves.decom[nodeID]
	if m == nil {
		return time.Time{}
	}
	h, ok := m.held[p.SandboxID]
	if !ok || h.incarnation != strings.TrimSpace(p.IncarnationID) {
		return time.Time{}
	}
	if !now.Before(h.until) {
		delete(m.held, p.SandboxID)
		return time.Time{}
	}
	return h.until
}

// unmovableReason is why this leader no longer tries to move p off nodeID,
// or "" when it still does.
func (c *Cluster) unmovableReason(nodeID string, p Placement) string {
	c.moves.mu.RLock()
	defer c.moves.mu.RUnlock()
	m := c.moves.decom[nodeID]
	if m == nil {
		return ""
	}
	mark, ok := m.unmovable[p.SandboxID]
	if !ok || mark.incarnation != strings.TrimSpace(p.IncarnationID) {
		return ""
	}
	return mark.reason
}

// keepDecommission forgets what this leader remembers of nodeID's
// sandboxes that are not in owned, and all of nodeID with owned nil (the
// node was deleted), so the memory stays as large as the sandboxes still on
// nodes being evacuated.
func (c *Cluster) keepDecommission(nodeID string, owned map[string]bool) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	m := c.moves.decom[nodeID]
	if m == nil {
		return
	}
	if owned == nil {
		delete(c.moves.decom, nodeID)
		return
	}
	for id := range m.noticed {
		if !owned[id] {
			delete(m.noticed, id)
		}
	}
	for id := range m.unmovable {
		if !owned[id] {
			delete(m.unmovable, id)
		}
	}
	for id := range m.held {
		if !owned[id] {
			delete(m.held, id)
		}
	}
	for id := range m.conversions {
		if !owned[id] {
			delete(m.conversions, id)
		}
	}
}

// moveCall runs a move action on node m: locally when it is this node.
func (c *Cluster) moveCall(ctx context.Context, m Member, a MoveAction) (MoveActionResult, error) {
	if m.NodeID == c.nodeID {
		return RunMoveAction(ctx, c.moveHandler(), a)
	}
	c.moves.mu.RLock()
	peer := c.moves.peers[m.NodeID]
	c.moves.mu.RUnlock()
	if peer != nil {
		return RunMoveAction(ctx, peer, a)
	}
	// Over the network the worker's context is the request's, which ends
	// only when this call does: it gets this call's deadline as a time
	// left, so its stop knows how long it has (MoveAction.TimeoutMillis).
	if dl, ok := ctx.Deadline(); ok {
		a.TimeoutMillis = max(time.Until(dl).Milliseconds(), 1)
	}
	body, err := json.Marshal(a)
	if err != nil {
		return MoveActionResult{}, err
	}
	var out MoveActionResult
	err = c.peerJSON(ctx, m, http.MethodPost, PublicNodesPath+url.PathEscape(m.NodeID)+MoveSuffix, body, &out)
	return out, err
}

// EvacuateNode runs one decommission pass over nodeID's sandboxes.
func (c *Cluster) EvacuateNode(ctx context.Context, nodeID string, req EvacuateRequest) (EvacuateResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	res := EvacuateResult{NodeID: nodeID}
	if c == nil || c.raft == nil || c.raft.raft == nil || c.raft.raft.State() != raft.Leader {
		return res, ErrNotLeader
	}
	if nodeID == "" {
		return res, errors.New("cluster: node id required")
	}
	drained := c.fsm.drainedNodesSnapshot()
	if !drained[nodeID] {
		return res, ErrNodeNotDrained
	}
	source, ok := c.gossip.lookupMember(nodeID)
	if !ok || !source.Alive {
		return res, ErrNodeNotAlive
	}
	// Read before the owned count at the end of the pass: a create that
	// finishes between the two reads is then counted as placed, so no
	// create is missed by both. None can start after this read: the node
	// is cordoned (checked above), and the leader refuses a reservation on
	// a cordoned node under the same lock this read takes.
	inFlight, err := c.createsInFlight(nodeID)
	if err != nil {
		return res, err
	}
	res.CreatesInFlight = inFlight
	// Its capacity, labels included, comes in its heartbeats, not with
	// gossip: whether it moves gVisor sandboxes is a label (checkpointMover).
	source.Capacity = c.heartbeatCapacity(source)
	limit := req.Max
	if limit <= 0 {
		limit = defaultEvacuateMoves
	}
	limit = min(limit, maxEvacuateMoves)
	deadline := time.Now().Add(time.Hour)
	if req.DeadlineUnix > 0 {
		deadline = time.Unix(req.DeadlineUnix, 0)
	}
	restorers := &snapshotRestorers{c: c, source: source, drained: drained}

	var movable []evacuee
	var others []string
	othersLifetimes := make(map[string]string)
	stays := func(p Placement) {
		others = append(others, p.SandboxID)
		if inc := strings.TrimSpace(p.IncarnationID); inc != "" {
			othersLifetimes[p.SandboxID] = inc
		}
	}
	notMoved := func(id, why string) {
		if res.Failed == nil {
			res.Failed = make(map[string]string)
		}
		res.Failed[id] = "not moved: " + why
	}
	now := time.Now()
	for _, id := range c.fsm.idsOwnedBy(nodeID) {
		p, ok := c.fsm.get(id)
		if !ok || strings.TrimSpace(p.OwnerNodeID) != nodeID || p.IsDeleting() {
			continue
		}
		// Not moved, not noticed and not stopped: the move would release
		// the source's copy first, and the cell cannot prove the row. Not
		// listed one by one either: the pass counts them (Frozen), and the
		// drain says so in one line.
		if frozen, reason := c.restoredFrozenRow(p); frozen {
			c.skipFrozen("decommission", p, reason)
			continue
		}
		kind, why := c.evacuationOf(p, source, restorers)
		if kind != evacuateStays {
			// Still movable, and counted so, but left running for now. Past
			// the deadline it gets its last try with the rest.
			if until := c.heldUntil(nodeID, p, now); !until.IsZero() && !req.StopRemaining {
				notMoved(id, "its last move failed and it runs here again; the next try is after "+until.UTC().Format(time.RFC3339))
				continue
			}
			movable = append(movable, evacuee{p: p, kind: kind})
			continue
		}
		if why != "" {
			notMoved(id, why)
		}
		stays(p)
	}
	sort.Slice(movable, func(i, j int) bool { return movable[i].p.SandboxID < movable[j].p.SandboxID })

	// Targets are picked first, in leader memory: a sandbox whose pick
	// finds none takes no move slot, and is reported with the moves that
	// failed. Moves run side by side: the slow part is each target's image
	// pull. They get the pass's time less its wrap-up, so a move that runs
	// long (a VM's import may take 15 minutes) is cut by the pass itself,
	// and the notice, the deadline stop and the count still fit in this
	// pass.
	batch, pickFailed := c.pickMoves(nodeID, movable, source, limit)
	mctx, cancelMoves := context.WithDeadlineCause(ctx, passMovesDeadline(ctx, time.Now()), ErrEvacuatePassTimeout)
	defer cancelMoves()
	results := make(chan moveOutcome, len(batch)+len(pickFailed))
	for _, o := range pickFailed {
		results <- o
	}
	var wg sync.WaitGroup
	for _, pk := range batch {
		wg.Add(1)
		go func(pk movePick) {
			defer wg.Done()
			var err error
			if pk.e.kind == evacuateSnapshot {
				// Past the deadline a failed move is stopped below, so its
				// source must not start it again first.
				err = c.moveSnapshotOne(mctx, pk, source, !req.StopRemaining)
			} else {
				err = c.moveOne(mctx, pk, source)
			}
			results <- moveOutcome{p: pk.e.p, err: err}
		}(pk)
	}
	wg.Wait()
	close(results)
	for o := range results {
		id := o.p.SandboxID
		if o.err == nil {
			res.Moved = append(res.Moved, id)
			decommissionMoves.Add("moved", 1)
			continue
		}
		counted := "failed"
		var refused *moveRefusedError
		var otherKeys *moveOtherKeysOnlyError
		var noEnvKey *moveNoEnvKeyError
		var noTarget *noTargetError
		var needsConversion *moveNeedsConversionError
		var converting *moveConvertingError
		switch {
		case errors.As(o.err, &refused):
			// Trying again changes nothing: it does not move, from now on.
			c.markUnmovable(nodeID, o.p, refused.Error())
			decommissionMoves.Add("refused", 1)
			c.logger.Info("cluster: decommission: a sandbox cannot move; it stops at the deadline", "node_id", nodeID, "sandbox_id", id, "err", o.err)
			notMoved(id, refused.Error())
			stays(o.p)
		case req.StopRemaining && passTried(ctx):
			// Its last try, past the deadline, failed: it stops now with the
			// rest. Each failed move of the batch is judged on its own, so a
			// slow one does not hold back the others.
			why := "its move past the deadline failed: " + o.err.Error()
			c.markUnmovable(nodeID, o.p, why)
			decommissionMoves.Add("given_up", 1)
			c.logger.Warn("cluster: decommission: a sandbox did not move by the deadline; it stops with the rest", "node_id", nodeID, "sandbox_id", id, "err", o.err)
			notMoved(id, why)
			stays(o.p)
		case errors.As(o.err, &otherKeys):
			// Before the deadline, a KMS sandbox only workers with another
			// key could take: not a failed try, as the move released
			// nothing, so it is said as not moved. It stays movable, so
			// the next pass looks again, and past the deadline the case
			// above stops it. Its owner is told then, with the rest, as
			// for any sandbox that may still move. Counted apart from
			// failed moves: a sandbox waiting for a worker with its key
			// is no move failing (AerolVMDecommissionMovesFailing reads
			// only "failed").
			counted = "not_moved"
			notMoved(id, otherKeys.Error())
		case errors.As(o.err, &needsConversion):
			// Before the deadline, a KVM sandbox whose own snapshot format
			// no worker that can take it loads: its source stopped
			// nothing, so it is said as not moved, and the next pass asks
			// again. Counted as failed, as for no target: unless it runs in
			// a format some worker loads by the deadline, it stops then.
			notMoved(id, needsConversion.Error())
		case errors.As(o.err, &converting):
			// Before the deadline, a KVM sandbox its source boots again in
			// its own format, or will once it can (snapshot_convert.go),
			// past this pass's wait for it: no failed try, as nothing was
			// released. The next pass asks again and moves it once done.
			counted = "not_moved"
			notMoved(id, converting.Error())
		case errors.As(o.err, &noEnvKey):
			// The same for a sealed-env sandbox no worker opens: it waits
			// for a worker with its env key (moveNoEnvKeyError).
			counted = "not_moved"
			notMoved(id, noEnvKey.Error())
		case errors.As(o.err, &noTarget):
			// Before the deadline, a sandbox no worker can take now: its
			// pick released nothing, so it is said as not moved, and the
			// next pass looks again. Still counted as failed: unlike the
			// wait for a worker with its KMS key, a worker that can take
			// it may never come, and then it stops at the deadline, which
			// is what AerolVMDecommissionMovesFailing warns of.
			notMoved(id, noTarget.Error())
		default:
			// Before the deadline: the next pass tries again. One whose
			// source runs it again is left running for a fence's time
			// first, not stopped again by the next pass seconds later.
			var resumed *moveResumedError
			if errors.As(o.err, &resumed) {
				c.holdMove(nodeID, o.p, time.Now().Add(MoveFenceTTL))
			}
			if res.Failed == nil {
				res.Failed = make(map[string]string)
			}
			res.Failed[id] = o.err.Error()
		}
		decommissionMoves.Add(counted, 1)
	}
	sort.Strings(res.Moved)
	sort.Strings(others)

	if fresh := c.noticeOnce(nodeID, others); len(fresh) > 0 {
		out, err := c.moveCall(ctx, source, MoveAction{Action: "notice", IDs: fresh, DeadlineUnix: deadline.Unix()})
		if err != nil {
			// Told on the next leader's pass, or not at all: the notice is
			// a courtesy, the deadline stop still comes.
			c.logger.Warn("cluster: decommission notice failed", "node_id", nodeID, "err", err)
		}
		res.Noticed = out.Count
	}
	if req.StopRemaining && len(others) > 0 {
		out, err := c.moveCall(ctx, source, MoveAction{Action: "stop", IDs: others, Incarnations: othersLifetimes})
		if err != nil {
			return res, err
		}
		for _, r := range out.Results {
			if r == "stopped" || r == "gone" {
				res.Stopped++
			}
		}
	}

	owned := make(map[string]bool)
	for _, id := range c.fsm.idsOwnedBy(nodeID) {
		p, ok := c.fsm.get(id)
		if !ok || strings.TrimSpace(p.OwnerNodeID) != nodeID {
			continue
		}
		owned[id] = true
		if c.restoredFrozenNow(p) {
			res.Frozen++
			continue
		}
		if kind, _ := c.evacuationOf(p, source, restorers); kind != evacuateStays {
			res.RemainingMovable++
		} else {
			res.Remaining++
		}
	}
	if c.fsm.isNodeDrained(nodeID) {
		c.keepDecommission(nodeID, owned)
	} else {
		// Uncordoned while this pass ran: what it learned is not carried
		// into a later decommission (forgetUncordoned).
		c.keepDecommission(nodeID, nil)
	}
	res.Done = res.RemainingMovable == 0 && res.Remaining == 0 && res.Frozen == 0 && res.CreatesInFlight == 0
	c.logger.Info("cluster: decommission pass", "node_id", nodeID, "moved", len(res.Moved), "failed", len(res.Failed),
		"remaining_movable", res.RemainingMovable, "remaining", res.Remaining, "frozen", res.Frozen, "stopped", res.Stopped, "creates_in_flight", res.CreatesInFlight)
	return res, nil
}

// passMovesDeadline is when a pass started at now cuts its moves: its
// budget, or its caller's deadline less the wrap-up, whichever is first.
func passMovesDeadline(ctx context.Context, now time.Time) time.Time {
	d := now.Add(evacuateMovesBudget)
	if dl, ok := ctx.Deadline(); ok {
		if t := dl.Add(-min(evacuateWrapUp, max(dl.Sub(now)/5, 0))); t.Before(d) {
			d = t
		}
	}
	return d
}

// passTried reports whether a move that failed in a pass run under ctx had
// its try: ctx is still live (the moves' own budget may have cut it), or it
// ran out of time (ErrEvacuatePassTimeout, or any deadline: the pass's time
// is up either way). Not when the caller went away: a cancel.
func passTried(ctx context.Context) bool {
	return !errors.Is(ctx.Err(), context.Canceled)
}

// forgetUncordoned drops this leader's decommission memory of a node being
// uncordoned, so a later decommission of it starts fresh: its owners are
// told again, and no sandbox is given up for an earlier deadline. The
// leader calls it for every proposal it applies, its own or forwarded.
func (c *Cluster) forgetUncordoned(cmd command) {
	if cmd.Op == opSetNodeDrainState && !cmd.Drained {
		c.keepDecommission(strings.TrimSpace(cmd.NodeID), nil)
	}
}

// evacuation is how a decommission pass treats one sandbox.
type evacuation int

const (
	// evacuateStays: one of the others, noticed, stopped at the deadline
	// and orphaned when the node is deleted.
	evacuateStays evacuation = iota
	// evacuateRecreate: moveOne, stopped here and recreated on the target.
	evacuateRecreate
	// evacuateSnapshot: moveSnapshotOne, moved with its memory.
	evacuateSnapshot
)

// evacuee is a sandbox a pass moves, and how.
type evacuee struct {
	p    Placement
	kind evacuation
}

// evacuationOf is how a pass treats p on source, and, for a sandbox that
// asked to move but cannot, why not (see the package comment above). Both
// counts of a pass, and the move it makes, read it, so a sandbox that
// cannot move is never counted as movable.
func (c *Cluster) evacuationOf(p Placement, source Member, restorers *snapshotRestorers) (evacuation, string) {
	kind := evacuateStays
	switch {
	case placementRebuildsElsewhere(p):
		kind = evacuateRecreate
	case placementWantsSnapshotMove(p, source):
		kind = evacuateSnapshot
	default:
		if refusal := hostOnlyRefusal(p); refusal != nil && placementWantsFailoverRecreate(p) {
			// Refused up front: another node would not rebuild it
			// (rebuild_refusal.go).
			return evacuateStays, refusal.Error()
		}
		return evacuateStays, ""
	}
	if why := c.unmovableReason(source.NodeID, p); why != "" {
		return evacuateStays, why
	}
	if why := imageStaysOn(p, source.NodeID); why != "" {
		return evacuateStays, why
	}
	if kind == evacuateSnapshot {
		if why := restorers.refusal(p); why != "" {
			return evacuateStays, why
		}
	}
	return kind, ""
}

// imageStaysOn is why p's image runs only on nodeID, or "": no target
// selection takes it elsewhere (selectRecreationTargetAvoiding).
func imageStaysOn(p Placement, nodeID string) string {
	if p.Spec == nil {
		return ""
	}
	if p.Spec.ImageDistributionMode == models.ImageDistributionLocalOnly {
		return "its image is kept on this node only (image distribution local_only)"
	}
	if node, ok := docker.BuiltImagePlacementNode(p.Spec.Image); ok && node == nodeID {
		return "its image was built on this node and is kept there only"
	}
	return ""
}

// releaseAction is the action that stops p on its source, naming the
// lifetime this leader read (R10).
func releaseAction(action string, p Placement) MoveAction {
	a := MoveAction{Action: action, IDs: []string{p.SandboxID}}
	if inc := strings.TrimSpace(p.IncarnationID); inc != "" {
		a.Incarnations = map[string]string{p.SandboxID: inc}
	}
	return a
}

// movePick is a move whose target is picked: what takes one of a pass's
// move slots (pickMoves).
type movePick struct {
	e      evacuee
	target PlacementTarget
	// tm is a snapshot move's target member, read with its fresh capacity
	// (pickSnapshotTarget).
	tm Member
}

// pickMove picks e's target off source, over v, the pass's view (the
// fleet read now when v is nil). Like the picks it calls, it reads leader
// memory only: a pick that finds none has released, fenced and started
// nothing. One that finds no target says so (noTargetError).
func (c *Cluster) pickMove(e evacuee, source Member, v *evacuateView) (movePick, error) {
	var pk movePick
	var err error
	if e.kind == evacuateSnapshot {
		var target PlacementTarget
		var tm Member
		target, tm, err = c.pickSnapshotTarget(e.p, source, v)
		pk = movePick{e: e, target: target, tm: tm}
	} else {
		var target PlacementTarget
		target, err = c.selectRecreationTargetIn(v, e.p, c.lastKnownZone(source.NodeID), nil, source.NodeID)
		pk = movePick{e: e, target: target}
	}
	if errors.Is(err, ErrNoReassignTarget) {
		err = &noTargetError{}
	}
	return pk, err
}

// noTargetError is a pick that found no target (ErrNoReassignTarget): no
// worker can take the sandbox now. Room is one cause; the scan also skips
// a worker with no fresh heartbeat (all of them, on a new leader's first
// pass), one without the sandbox's runtime, template or egress gateway,
// one that cannot restore its snapshot, and one outside its placement
// labels when only the source is inside. So the text does not say why. The
// pass says it as not moved, so the CLI prints it once, not as a failed
// try on every pass. It is still counted as failed: if no worker can take
// it by the deadline the sandbox stops, which is what
// AerolVMDecommissionMovesFailing warns of.
type noTargetError struct{}

func (*noTargetError) Error() string { return "no worker can take it now" }

func (*noTargetError) Unwrap() error { return ErrNoReassignTarget }

// pickMoves picks the targets of up to limit of movable's moves off
// nodeID, in ID order from where this leader's last pass over nodeID
// stopped (pickFrom). A sandbox whose pick finds none takes no slot: it
// released and started nothing, so the pass goes on to the next one, and
// it is reported with the moves that failed (failed). Without that, the
// first limit sandboxes by ID, if no worker could take them, used every
// slot of every pass, and a sandbox behind them that could move waited
// for the deadline and was stopped.
//
// At most maxEvacuatePickFailures picks find none in one pass: each scans
// the fleet. A pass that stops before the end of movable leaves where it
// stopped for the next, so each sandbox gets its pick in turn however
// many cannot move.
//
// The picks share one view of the fleet (evacuateView), read here, and
// each pick's sandbox counts on its target for the picks after it, so two
// picks of one pass never fill one worker past what it has room for. That
// holds within the pass only: a pass over another node, and a create, see
// this pass's picks only once their moves land (the unreported load), and
// this pass sees theirs no sooner. The target's admitter refuses what
// overfills it.
//
// With nothing to move there is nothing to pick, so the fleet is not read:
// a pass whose sandboxes all stay or are held back pays nothing here.
func (c *Cluster) pickMoves(nodeID string, movable []evacuee, source Member, limit int) (picks []movePick, failed []moveOutcome) {
	if len(movable) == 0 {
		c.setPickFrom(nodeID, "")
		return nil, nil
	}
	order := rotateAfter(movable, c.pickFrom(nodeID))
	v := c.newEvacuateView()
	if c.evacuateViewHook != nil {
		c.evacuateViewHook()
	}
	next := ""
	for i, e := range order {
		if len(picks) == limit || len(failed) == maxEvacuatePickFailures {
			next = order[i-1].p.SandboxID
			break
		}
		pk, err := c.pickMove(e, source, v)
		if err != nil {
			failed = append(failed, moveOutcome{p: e.p, err: err})
			continue
		}
		v.add(pk.target.NodeID, e.p.Spec)
		picks = append(picks, pk)
	}
	if len(failed) == maxEvacuatePickFailures && next != "" {
		c.logger.Info("cluster: decommission: a pass stopped picking targets, as too many sandboxes have none; the next pass goes on after the last one tried",
			"node_id", nodeID, "picks_without_target", len(failed), "last_tried", next)
	}
	c.setPickFrom(nodeID, next)
	return picks, failed
}

// rotateAfter is movable (sorted by ID) starting at the first sandbox
// after the ID after, then the rest from the first: ID order, from where a
// pass stopped. All of movable, from the first, when after is "".
func rotateAfter(movable []evacuee, after string) []evacuee {
	if after == "" {
		return movable
	}
	i := sort.Search(len(movable), func(i int) bool { return movable[i].p.SandboxID > after })
	out := make([]evacuee, 0, len(movable))
	out = append(out, movable[i:]...)
	return append(out, movable[:i]...)
}

// moveOne moves pk's sandbox off source to its picked target, prepare
// before break. The order is what keeps one executor: the source's copy is
// stopped and fenced before the placement names the target, and the swap
// is fenced on source as owner and on p's incarnation, so a placement
// another path moved meanwhile stays put.
func (c *Cluster) moveOne(ctx context.Context, pk movePick, source Member) error {
	p, target := pk.e.p, pk.target
	if p.Spec != nil {
		if m, ok := c.gossip.lookupMember(target.NodeID); ok || target.IsSelf {
			if target.IsSelf {
				m = Member{NodeID: c.nodeID}
			}
			pctx, cancel := context.WithTimeout(ctx, prepareMoveTimeout)
			out, perr := c.moveCall(pctx, m, MoveAction{Action: "prepare", Spec: p.Spec})
			cancel()
			if perr != nil || out.Error != "" {
				// Best effort: the recreate pulls what was not pulled here.
				c.logger.Info("cluster: decommission move goes on without a pre-pull",
					"sandbox_id", p.SandboxID, "target", target.NodeID, "err", perr, "reason", out.Error)
			}
		}
	}
	rctx, cancel := context.WithTimeout(ctx, moveStepTimeout)
	out, err := c.moveCall(rctx, source, releaseAction("release", p))
	cancel()
	if err != nil {
		return err
	}
	if r := out.Results[p.SandboxID]; r != "released" && r != "gone" {
		return releaseRefusal(source.NodeID, r)
	}
	return c.applyCommand(ctx, command{
		Op:                     opReassign,
		SandboxID:              p.SandboxID,
		OwnerNodeID:            target.NodeID,
		OwnerAPIURL:            target.APIURL,
		OwnerDataPlaneHost:     target.DataPlaneHost,
		ExpectedIncarnationID:  strings.TrimSpace(p.IncarnationID),
		ExpectedOwnerNodeID:    source.NodeID,
		ExpectedOwnerNodeIDSet: true,
		// Counted as a failover move in the FSM: the target's load is
		// unreported until its next heartbeat, as after any failover. A new
		// cause would apply differently on an older server.
		ReassignCause: reassignCauseFailover,
	})
}

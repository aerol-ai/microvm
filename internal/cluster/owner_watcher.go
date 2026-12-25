package cluster

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// ownerWatcherInterval is the polling cadence for the owner watcher loop. The
// loop's only job is to re-materialize sandboxes whose placement was
// reassigned to this node by the dead-owner reconciler — a coarse-grained
// recovery flow where a few seconds of latency is invisible. Faster polling
// would just churn the FSM snapshot during steady state.
const ownerWatcherInterval = 5 * time.Second

// maxRecreateFailuresBeforeReassign is the consecutive-failure threshold at
// which the watcher gives up on local recreation and asks the cluster to
// reassign the placement to a different node. The previous behavior was to
// retry forever on the same owner — a permanent local failure (image not
// pullable, runtime missing, capacity gone, etc.) would leave the placement
// stuck without ever trying an alternate target. Five attempts at 5s intervals
// = ~25s before we look for a new home.
const maxRecreateFailuresBeforeReassign = 5

// recreateWaitLogEvery is how many waiting ticks pass between two log lines
// about one sandbox's earlier copy: about five minutes at ownerWatcherInterval.
const recreateWaitLogEvery = 60

// startOwnerWatcher spawns the per-node loop that bridges FSM placements into
// the service layer. It runs on every node (not just the leader): each node
// is responsible for materializing the sandboxes it owns. The loop is a no-op
// until AttachRecreator wires in the service hook. Only placements whose spec
// opts into failover.policy=recreate are materialized; all others remain
// ordinary non-HA sandboxes and are orphaned when their owner dies.
func (c *Cluster) startOwnerWatcher() {
	c.recreateFailures = &recreateFailureTracker{counts: make(map[string]int), permanent: make(map[string]struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	c.ownerWatcherStop = cancel
	go func() {
		t := time.NewTicker(ownerWatcherInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.recreateOwnedSandboxes(ctx)
			}
		}
	}()
}

// recreateFailureTracker counts consecutive recreate failures per sandbox so
// the watcher can escalate from "retry locally" to "ask for reassignment"
// instead of looping forever on a permanent failure. permanent holds ids that
// must not be reassigned (e.g. recipient-denied — walking the fleet cannot help).
type recreateFailureTracker struct {
	mu        sync.Mutex
	counts    map[string]int
	permanent map[string]struct{}
	// waits counts the ticks each sandbox has waited for its earlier copy
	// (ErrEarlierCopyPresent), for the log; cleared like counts.
	waits map[string]int
}

// waited records one wait for id and returns how many in a row.
func (t *recreateFailureTracker) waited(id string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.waits == nil {
		t.waits = make(map[string]int)
	}
	t.waits[id]++
	return t.waits[id]
}

func (t *recreateFailureTracker) record(id string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.counts[id]++
	return t.counts[id]
}

func (t *recreateFailureTracker) clear(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.counts, id)
	delete(t.waits, id)
}

func (t *recreateFailureTracker) markPermanent(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.permanent == nil {
		t.permanent = make(map[string]struct{})
	}
	t.permanent[id] = struct{}{}
	delete(t.counts, id)
}

func (t *recreateFailureTracker) isPermanent(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.permanent[id]
	return ok
}

// recreateOwnedSandboxes scans the FSM for placements where this node is the
// owner and a spec is available, and asks the service layer to recreate any
// that aren't already present locally. The recreator is responsible for
// idempotency (existing sandboxes are no-ops). One slow recreate must not
// block the others — we run sequentially today; if recreate latency becomes a
// problem we can fan out, but typical failover bursts are <100 sandboxes.
func (c *Cluster) recreateOwnedSandboxes(ctx context.Context) {
	r := c.currentRecreator()
	if r == nil {
		return
	}
	// A view still catching up after a restart can list a self-owned
	// placement the cluster has since deleted (its local row is gone too, so
	// it looks exactly like a failover to recreate). Wait for the read index.
	if !c.PlacementViewCaughtUp() {
		return
	}
	placements := c.fsm.fullPlacementsForOwner(c.nodeID)
	for id, p := range placements {
		// Never started, and so never counted as a failure or escalated:
		// a row from before the restore waits for this node's confirm or
		// the admin (restored_frozen.go).
		if frozen, reason := c.restoredFrozenRow(p); frozen {
			c.skipFrozen("owner_watcher", p, reason)
			continue
		}
		recreateOwnedPlacement(ctx, ownerRecreateDeps{
			recreator: r,
			failures:  c.recreateFailures,
			logger:    c.logger,
			escalate: func(ctx context.Context, id string, p Placement, cause error) {
				// The local watcher keeps retrying on failure; the log in
				// tryReassignStuckPlacement already carries the reason.
				if refusedForCapacity(cause) {
					_ = c.handBackRefusedPlacement(ctx, id, p)
					return
				}
				_ = c.tryReassignStuckPlacement(ctx, id, p)
			},
			refused: rebuildRefusalReport{selfNodeID: c.nodeID, logger: c.logger, recreator: r, runStates: c}.report,
		}, id, p)
	}
}

// ownerRecreateDeps is everything one owner-recreate attempt needs. It exists
// so the dedicated-worker loop and the server-side owner watcher run the SAME
// recreation, failure-accounting and escalation logic: a worker that cannot
// recreate its reassigned sandboxes is a failover that silently did not
// happen, and a second copy of this logic is how the two would drift.
type ownerRecreateDeps struct {
	recreator SandboxRecreator
	failures  *recreateFailureTracker
	logger    *slog.Logger
	// escalate hands a repeatedly failing placement to whoever can move it,
	// with the last recreate error. The server does it through its own FSM; a
	// worker asks the leader.
	escalate func(context.Context, string, Placement, error)
	// refused reports a rebuild this node will never do (ErrHostOnlySpec),
	// once (rebuildRefusalReport).
	refused func(context.Context, string, Placement, error)
}

// refusedForCapacity reports whether a recreate failed because this node's
// admitter (or a full network-slot pool) had no room for it. Retrying here
// cannot help until something on the node goes away; only another node, or
// handing the sandbox back, ends it.
func refusedForCapacity(err error) bool {
	return errors.Is(err, capacity.ErrCapacityExceeded)
}

// RecreateInputs is what rebuilding p's sandbox on its owner takes: its
// spec, its secret provider handle, passed through unchanged (only the
// service resolves and merges credentials), and its exposed ports. ok is
// false for a placement without a spec. The owner watcher's failover
// recreate and a gVisor move's target (C21) both rebuild from it.
func RecreateInputs(p Placement) (spec models.CreateSandboxRequest, secrets PlacementSecrets, ports map[int]ExposedPortRoute, ok bool) {
	if p.Spec == nil {
		return models.CreateSandboxRequest{}, PlacementSecrets{}, nil, false
	}
	return *p.Spec, secretsFromPlacement(p), exposedPortRoutesForPlacement(p), true
}

func recreateOwnedPlacement(ctx context.Context, deps ownerRecreateDeps, id string, p Placement) {
	if deps.recreator == nil {
		return
	}
	if !placementWantsFailoverRecreate(p) {
		return
	}
	if deps.failures != nil && deps.failures.isPermanent(id) {
		return
	}
	spec, sealed, ports, ok := RecreateInputs(p)
	if !ok {
		// Pre-cluster sandbox or never-replicated spec. Without a spec we
		// can't reconstruct the container; leave it unhandled. The
		// dead-owner reconciler still won't reassign such placements
		// because there's no way to recover them.
		return
	}
	attempted := true
	var err error
	if reporter, ok := deps.recreator.(SandboxRecreateReporter); ok {
		attempted, err = reporter.RecreateSandboxReport(ctx, id, spec, sealed, ports, p.OwnerSinceUnixNano)
	} else {
		err = deps.recreator.RecreateSandbox(ctx, id, spec, sealed, ports)
	}
	// An earlier copy still holds the sandbox: in pod mode its old pod,
	// being stopped or waiting out its lease fence (D17). Waiting is the
	// fix, and any other node would meet the same copy, so it is neither a
	// failure nor a reason to reassign. Counted, five ticks of waiting would
	// move the placement on, and the next node would start its wait over.
	if errors.Is(err, models.ErrEarlierCopyPresent) {
		clusterFailoverRecreateWaits.Add(1)
		waits := 1
		if deps.failures != nil {
			waits = deps.failures.waited(id)
		}
		// Once at the start and then about every five minutes, not on
		// every tick: a copy nothing can confirm gone waits for good.
		if deps.logger != nil && (waits == 1 || waits%recreateWaitLogEvery == 0) {
			deps.logger.Warn("cluster: recreate waits for the sandbox's earlier copy to stop",
				"sandbox_id", id, "waits", waits, "reason", err)
		}
		return
	}
	if attempted || err != nil {
		recordFailoverRecreate(err)
	}
	if err == nil {
		if deps.failures != nil {
			deps.failures.clear(id)
		}
		return
	}
	// A spec this node will not rebuild without host powers
	// (rebuild_refusal.go) is the same on every node: never retried here,
	// never moved on, and reported once so it shows why it is not running.
	if errors.Is(err, ErrHostOnlySpec) {
		if deps.failures != nil {
			deps.failures.markPermanent(id)
		}
		if deps.refused != nil {
			deps.refused(ctx, id, p, err)
		}
		return
	}
	// Recipient-denied cannot be fixed by reassigning to another
	// arbitrary node (D5 / outside-voice #7) — stop churn permanently.
	if errors.Is(err, secrets.ErrRecipientDenied) {
		if deps.failures != nil {
			deps.failures.markPermanent(id)
		}
		if deps.logger != nil {
			deps.logger.Error("cluster: recreate permanently failed: recipient denied; not reassigning",
				"sandbox_id", id, "err", err)
		}
		return
	}
	fails := 0
	if deps.failures != nil {
		fails = deps.failures.record(id)
	}
	if deps.logger != nil {
		deps.logger.Warn("cluster: recreate owned sandbox failed",
			"sandbox_id", id, "consecutive_failures", fails, "err", err)
	}
	if fails >= maxRecreateFailuresBeforeReassign && deps.escalate != nil {
		deps.escalate(ctx, id, p, err)
	}
}

// ErrNoReassignTarget reports that no live node other than the failing owner
// can host the placement. The caller keeps retrying where it is rather than
// orphaning a recoverable sandbox — but it must not be told the placement
// moved, or it resets the failure counter that drives the escalation.
var ErrNoReassignTarget = errors.New("cluster: no alternate node available for stuck placement")

// tryReassignStuckPlacement asks the cluster to hand a stuck placement to a
// different node. It excludes the node the placement is stuck ON — which is
// the placement's current owner, NOT necessarily the node running this code.
// The local watcher is the owner, so the two coincided; the worker RPC path
// runs on a control-plane server, and excluding that server instead left the
// failing worker in the candidate set. With the most free capacity it would
// be chosen again and the RPC would report success, resetting the very
// failure counter that asked for the move.
//
// Returns nil only when the FSM accepted a fenced ownership transition, so
// the caller's "reassigned" bookkeeping reflects something that happened.
func (c *Cluster) tryReassignStuckPlacement(ctx context.Context, id string, p Placement) error {
	if !placementWantsFailoverRecreate(p) {
		return ErrNoReassignTarget
	}
	// A row from before the restore is not moved, nor handed back: its
	// owner watcher does not start it, so nothing should escalate it, and
	// an older worker that does is told no (restored_frozen.go).
	if frozen, reason := c.restoredFrozenRow(p); frozen {
		c.skipFrozen("reassign_stuck", p, reason)
		return ErrRestoredRowFrozen
	}
	if refusal := hostOnlyRefusal(p); refusal != nil {
		// Another node would refuse to rebuild it (rebuild_refusal.go), so
		// it is not moved: it stays where it is.
		c.logger.Warn("cluster: not moving a stuck placement with host-only settings; it stays on its owner",
			"sandbox_id", id, "owner", strings.TrimSpace(p.OwnerNodeID), "err", refusal)
		return ErrNoReassignTarget
	}
	stuckOwner := strings.TrimSpace(p.OwnerNodeID)
	if stuckOwner == "" {
		// An orphaned placement has no owner to avoid; keep the old
		// self-exclusion so a server that just failed it isn't re-elected.
		stuckOwner = c.nodeID
	}
	target, err := c.selectRecreationTargetFor(p, stuckOwner)
	if err != nil {
		if errors.Is(err, ErrPlacementUnsatisfiable) {
			c.reportFailoverRefused(p, stuckOwner, err)
		}
		c.logger.Warn("cluster: no alternate node available for stuck placement; will keep retrying locally",
			"sandbox_id", id, "stuck_owner", stuckOwner, "reason", err)
		return ErrNoReassignTarget
	}
	cmd := command{
		Op:                 opReassign,
		SandboxID:          id,
		OwnerNodeID:        target.NodeID,
		OwnerAPIURL:        target.APIURL,
		OwnerDataPlaneHost: target.DataPlaneHost,
		// Fence BOTH axes through the mutation. opReassign preserves the
		// incarnation, so the incarnation CAS alone cannot tell "still stuck
		// on the owner I read" from "already moved to a new owner" — and a
		// late escalation must not bounce a sandbox off the node that has
		// just taken it over.
		ExpectedIncarnationID:  strings.TrimSpace(p.IncarnationID),
		ExpectedOwnerNodeID:    stuckOwner,
		ExpectedOwnerNodeIDSet: true,
		ReassignCause:          reassignCauseFailover,
	}
	if err := c.applyCommand(ctx, cmd); err != nil {
		c.logger.Warn("cluster: reassign stuck placement failed; will retry on next tick",
			"sandbox_id", id, "target", target.NodeID, "err", err)
		return err
	}
	// The leader apply wrapper increments the metric only when its FSM reports
	// a real transition. This acknowledgement is deliberately not used as the
	// metric signal because this path can forward to a remote leader.
	c.recreateFailures.clear(id)
	c.logger.Warn("cluster: reassigned stuck placement to alternate owner",
		"sandbox_id", id, "from", stuckOwner, "to", target.NodeID)
	return nil
}

// handBackRefusedPlacement escalates a recreate the owner's own admitter
// refused for capacity. It moves the sandbox to a node with room when there is
// one, like any stuck placement. When there is none it orphans the placement
// instead of leaving it where it is.
//
// Left in place, such a sandbox is placed on a node that can never run it,
// for good (I6): the eviction scores every reassign of a dead node against
// heartbeats that do not yet show the reassigns before it, so a mass failover
// can hand a survivor more than it has room for, and nothing else ever moves
// the overflow. Orphaning is what the eviction itself does with a sandbox it
// finds no room for, so the outcome no longer depends on that timing. The
// fence is the owner that refused: a placement that moved meanwhile is left
// alone. The orphan records that owner as its previous one, which never ran
// it, so the dead node it came from cannot reclaim it on return.
func (c *Cluster) handBackRefusedPlacement(ctx context.Context, id string, p Placement) error {
	err := c.tryReassignStuckPlacement(ctx, id, p)
	stuckOwner := strings.TrimSpace(p.OwnerNodeID)
	if !errors.Is(err, ErrNoReassignTarget) || stuckOwner == "" {
		return err
	}
	cmd := command{
		Op:                     opReassign,
		SandboxID:              id,
		ExpectedIncarnationID:  strings.TrimSpace(p.IncarnationID),
		ExpectedOwnerNodeID:    stuckOwner,
		ExpectedOwnerNodeIDSet: true,
	}
	if err := c.applyCommand(ctx, cmd); err != nil {
		c.logger.Warn("cluster: hand back of a placement refused for capacity failed; will retry on next tick",
			"sandbox_id", id, "owner", stuckOwner, "err", err)
		return err
	}
	c.recreateFailures.clear(id)
	c.logger.Warn("cluster: no node has room for a failover recreate its owner refused for capacity; placement orphaned",
		"sandbox_id", id, "refused_by", stuckOwner)
	return nil
}

// selectRecreationTarget picks a placement target for a failover recreate,
// skipping any node ID listed in exclude. A placement with sealed secrets is
// restricted to its replicated recipient set: those are the only nodes that
// can both hold and decrypt the local-provider row. Placements without a
// secret handle retain ordinary fleet-wide placement behavior.
func (c *Cluster) selectRecreationTarget(p Placement, exclude ...string) (PlacementTarget, bool) {
	target, err := c.selectRecreationTargetFor(p, exclude...)
	return target, err == nil
}

// selectRecreationTargetFor is selectRecreationTarget with the reason it
// found none. ErrPlacementUnsatisfiable means the sandbox's placement rule
// excludes every candidate: the failover must not move it (P1.5), and the
// caller says so in a counter and an audit record rather than a bare log.
func (c *Cluster) selectRecreationTargetFor(p Placement, exclude ...string) (PlacementTarget, error) {
	return c.selectRecreationTargetAvoiding(p, "", exclude...)
}

// selectFailoverTarget is selectRecreationTargetFor for a dead owner's
// sandbox: it keeps the sandbox out of the dead node's zone unless no other
// zone has room for it (C10). A zone loss takes its nodes one by one, so a
// sandbox moved to a neighbour in the same zone would likely move again.
func (c *Cluster) selectFailoverTarget(p Placement, deadNodeID string) (PlacementTarget, error) {
	return c.selectRecreationTargetAvoiding(p, c.lastKnownZone(deadNodeID))
}

// lastKnownZone is the zone nodeID last reported to this server (C10).
func (c *Cluster) lastKnownZone(nodeID string) string {
	if c == nil {
		return ""
	}
	return c.capacityLeases.lastKnownZone(nodeID)
}

func (c *Cluster) selectRecreationTargetAvoiding(p Placement, avoidZone string, exclude ...string) (PlacementTarget, error) {
	return c.selectRecreationTargetWhere(p, avoidZone, nil, exclude...)
}

// selectRecreationTargetWhere is selectRecreationTargetAvoiding over only
// the members accept takes (all, when nil): a snapshot move's target must
// restore the snapshot, not merely have room.
func (c *Cluster) selectRecreationTargetWhere(p Placement, avoidZone string, accept func(Member) bool, exclude ...string) (PlacementTarget, error) {
	return c.selectRecreationTargetIn(nil, p, avoidZone, accept, exclude...)
}

// recreateRequestFromSpec is capacityRequestFromSpec for a failover, a move
// or an evacuation. A spec that names no runtime (one promoted before its
// owner wrote the runtime it ran into the spec, or never promoted with a
// spec) is placed as a create that names none would be: on a node whose own
// default meets this server's default (SB_CONTAINER_RUNTIME), never a
// weaker wall. A spec that names one is unchanged.
func (c *Cluster) recreateRequestFromSpec(spec *models.CreateSandboxRequest) capacity.Request {
	req := capacityRequestFromSpec(spec)
	if req.Runtime == "" {
		req.DefaultRuntimeFloor = c.cfg.Runtime
	}
	return req
}

// selectRecreationTargetIn is selectRecreationTargetWhere over v, one
// decommission pass's view of the fleet with the load of the pass's picks
// so far (evacuate_view.go), or, with v nil, over the fleet read now.
func (c *Cluster) selectRecreationTargetIn(v *evacuateView, p Placement, avoidZone string, accept func(Member) bool, exclude ...string) (PlacementTarget, error) {
	spec := p.Spec
	if spec == nil {
		return PlacementTarget{}, ErrNoReassignTarget
	}
	if spec.ImageDistributionMode == models.ImageDistributionLocalOnly {
		return PlacementTarget{}, ErrNoReassignTarget
	}
	excluded := make(map[string]struct{}, len(exclude))
	for _, id := range exclude {
		excluded[id] = struct{}{}
	}
	req := c.recreateRequestFromSpec(spec)
	// Preserve the existing O(1) power-of-two placement path for the initial
	// failover of a sandbox that has no secret row. The full deterministic scan
	// is needed only when exclusions apply or a small recipient set constrains
	// the candidates.
	if v == nil && !placementHasSecretHandle(p) && len(exclude) == 0 && accept == nil {
		target, _, err := c.selectPlacement(req, placementOpts{avoidZone: avoidZone})
		return target, err
	}
	// Score every eligible candidate that isn't excluded and pick the one with
	// the highest headroom. Secret-bearing placements normally have only the
	// owner plus two backups, so the recipient lookup remains O(recipients)
	// rather than scanning a 2,000-node fleet for every failed sandbox.
	var drained, denied map[string]bool
	var all []Member
	var pending pendingLoad
	if v == nil {
		drained = c.fsm.drainedNodesSnapshot()
		denied = c.fsm.deniedNodeSet()
		all = c.withCatalogueTemplateHolders(c.recreationCandidates(p), req.TemplateID)
		pending = c.pendingLoadByNode(time.Now().Unix())
	} else {
		drained, denied, pending = v.drained, v.denied, v.pending
		all = v.candidates(c, p)
	}
	var best Member
	bestScore := -1.0
	bestTier := 0
	found := false
	// The best outside avoidZone, which wins over best when there is one
	// (C10: never back into the zone that just failed if another has room).
	var bestAway Member
	bestAwayScore := -1.0
	bestAwayTier := 0
	foundAway := false
	// An older spec that names no runtime, under a runc floor, prefers a
	// worker that gives runc by default, as a create does
	// (wantsRuncDefault): tier 0 beats tier 1 whatever the score. A
	// recreate takes a stronger default when no runc worker fits rather
	// than wait, since its sandbox is down meanwhile.
	preferRunc := wantsRuncDefault(req)
	better := func(tier int, s float64, haveTier int, haveScore float64) bool {
		return tier < haveTier || (tier == haveTier && s > haveScore)
	}
	labelMatched := false
	for _, m := range all {
		// A node going down to restart (C8) is no failover target: the
		// sandbox would move again when it leaves.
		if !m.Alive || m.Restarting {
			continue
		}
		if v != nil {
			m = v.withTemplate(c, m, req.TemplateID)
		}
		if !CanOwnSandboxRole(m.Role) {
			continue
		}
		// Labels are checked before the exclusion: a stuck owner that is the
		// only node in the rule makes the rule satisfiable, so having no
		// alternative is "stay put and retry", not a refused failover.
		if len(req.Labels) > 0 {
			if !models.LabelsSatisfy(m.Capacity.Labels, req.Labels) {
				continue
			}
			labelMatched = true
		}
		// A sandbox whose create asked for a confidential one is rebuilt
		// only where its guest is confidential too (placementFilter.scan);
		// a plain Nitro one only on a node in direct mode (nodeFits, below).
		if req.NeedsConfidential && !confidentialFits(req, m) {
			continue
		}
		if _, skip := excluded[m.NodeID]; skip {
			continue
		}
		if req.RequiredNodeID != "" && m.NodeID != req.RequiredNodeID {
			continue
		}
		if drained[m.NodeID] || denied[m.NodeID] {
			continue
		}
		if m.APIURL == "" && m.NodeID != c.nodeID {
			continue
		}
		if accept != nil && !accept(m) {
			continue
		}
		// As the first placement does (placementFilter.scan): a recreate or a
		// move of a hostname-filtered or KMS sandbox to a node without a
		// ready gateway could only answer 501.
		if gatewayMissing(req, m) {
			continue
		}
		extra, extraByRuntime := v.loadOf(pending, m.NodeID)
		if !nodeFits(m, req, extra) {
			continue
		}
		// A recreate needs a network slot as much as a first create did.
		if !slotsFit(m, req, extraByRuntime) {
			continue
		}
		s := placementScore(m, req, extra, extraByRuntime)
		tier := 0
		if preferRunc && !runcDefaultWorker(m.Capacity) {
			tier = 1
		}
		if !found || better(tier, s, bestTier, bestScore) {
			best = m
			bestScore, bestTier = s, tier
			found = true
		}
		if avoidZone != "" && memberZone(m) != avoidZone && (!foundAway || better(tier, s, bestAwayTier, bestAwayScore)) {
			bestAway = m
			bestAwayScore, bestAwayTier = s, tier
			foundAway = true
		}
	}
	if !found {
		if len(req.Labels) > 0 && !labelMatched {
			return PlacementTarget{}, models.PlacementUnsatisfiableError(req.Labels)
		}
		return PlacementTarget{}, ErrNoReassignTarget
	}
	if foundAway {
		best = bestAway
	}
	if best.NodeID == c.nodeID {
		return PlacementTarget{NodeID: c.nodeID, APIURL: c.apiURL, DataPlaneHost: c.dataPlaneHost, IsSelf: true}, nil
	}
	return PlacementTarget{NodeID: best.NodeID, APIURL: best.APIURL, DataPlaneHost: best.DataPlaneHost, IsSelf: false}, nil
}

// recreationCandidates returns the existing fleet gossip view for a stuck
// sandbox without sealed secrets. When a handle is present it resolves only
// the recorded recipient IDs through the gossip index, because a non-recipient
// cannot open (and normally does not even store) the local secret row.
func (c *Cluster) recreationCandidates(p Placement) []Member {
	if !placementHasSecretHandle(p) {
		// This path is used only for stuck-owner reassignment (initial
		// secretless failover returned through SelectPlacement above). With
		// the capacity heartbeats overlaid: a gossip member carries no
		// capacity, so on the bare view no peer ever fit and a stuck sandbox
		// could not move even to an empty node.
		return c.membersWithCapacity()
	}
	if c == nil || c.gossip == nil {
		return nil
	}
	recipientIDs := normalizeSecretRecipientIDs(p.SecretRecipients)
	members := make([]Member, 0, len(recipientIDs))
	for _, id := range recipientIDs {
		if member, ok := c.gossip.lookupMember(id); ok {
			members = append(members, member)
		}
	}
	if c.capacityLeases != nil {
		members = c.capacityLeases.apply(members, time.Now())
	}
	return members
}

func placementHasSecretHandle(p Placement) bool {
	return strings.TrimSpace(p.SecretRef) != "" || p.SecretVersion != 0 || p.SecretSealGeneration != 0
}

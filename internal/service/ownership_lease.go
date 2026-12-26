package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Worker ownership lease (plan C4 part 1, invariant I1: one executor).
//
// The leader reassigns a dead node's failover.policy=recreate sandboxes once
// it has seen the node dead for SB_DEAD_OWNER_GRACE (Cluster.evictDeadOwner).
// The old owner stops its copy only in reconcileStaleOwnership, which needs a
// reachable leader. A worker cut off by a network partition therefore kept
// running and serving its copy while the leader started the replacement: two
// live copies, possibly writing the same volumes.
//
// So a worker keeps a lease on what it owns. The lease is renewed by an
// authoritative read: AuthoritativePlacementsByIDs, answered only by the
// leader (a follower refuses it, and the leader refuses a peer its gossip
// sees as dead). It runs out after cluster.OwnershipLease, half the grace,
// without one. Then the worker fences every local recreate-policy sandbox: it
// freezes the running ones in place (runtime.Freezer), refuses to start them,
// skips their lifecycle timers, clusterroute.Wrap answers 503 for them, and
// their public HTTP port routes answer 503 + Retry-After instead of proxying
// (a frozen process keeps its listening socket, so the proxy would take each
// connection and never answer it).
// When a read succeeds again, a sandbox whose placement still names this node
// and the same lifetime is thawed; one that moved stays frozen until
// reconcileStaleOwnership removes it, as it always has.
//
// Why half the grace is safe. The leader's grace clock for this node starts
// when its gossip first sees the node dead, and its eviction loop ticks every
// 5 s on top of that. A successful read means the leader's gossip saw this
// node alive when it answered (withInternalMTLS refuses a peer it sees as
// dead), so that clock cannot have started before the read was sent. The
// lease counts from the send time, and the expiry check runs every lease/15,
// so the freeze lands at most lease + lease/15 (16 s by default) after the
// last proven contact, against an earliest reassignment of grace (30 s) after
// it: 14 s of margin before the leader can even ask another node to start a
// copy, which then still has to boot it.
//
// Why a slow but healthy network does not trip it. A read is tried every
// lease/3 (5 s) with a lease/3 timeout, so the lease survives two consecutive
// failed reads and needs three, spanning more than the whole lease, to run
// out. A leader election (1-2 s with the raft defaults) costs at most one.
// A pod-mode worker reads more often (every lease/5) and tries a failed read
// again within lease/15, because its fenced pods end for good when the lease
// runs out (ownership_lease_pod.go).
//
// Only recreate-policy sandboxes are fenced: every other sandbox is orphaned
// on owner death, never moved, so this node stays its only executor.

// ErrOwnershipFenced is the answer for a sandbox this node has not been able
// to prove it still owns: it is frozen until the control plane answers.
var ErrOwnershipFenced = errors.New("cluster: this node cannot reach the control plane to confirm it still owns the sandbox; it is paused until it can")

// ownershipFencedSandboxes is the number of sandboxes this node holds fenced.
var ownershipFencedSandboxes = expvar.NewInt("aerolvm_cluster_ownership_fenced_sandboxes")

// ownershipLease is the worker's lease state. The zero value is a lease that
// has not begun, which fences nothing.
type ownershipLease struct {
	// mu guards the fields below. It is never held across a runtime or
	// control-plane call, so the request path's OwnershipFenced never waits.
	mu sync.Mutex
	// confirmed is when the last successful authoritative read was sent
	// (process start before the first). Zero: the lease has not begun.
	confirmed time.Time
	// read is when the last successful authoritative read was sent, and
	// zero until one has: unlike confirmed it never counts the start. It
	// is what a new recreate-policy sandbox needs (requireFreshOwnership).
	read time.Time
	// confirmedSinceStart is set by the first successful read after start.
	// That read also thaws what a previous process may have left frozen.
	confirmedSinceStart bool
	// started guards StartOwnershipLease against a second set of loops.
	started bool
	fenced  map[string]*fencedSandbox
	// routeRestore holds sandboxes whose fence has been lifted but whose
	// public HTTP routes still answer 503: the swap back failed, and every
	// check retries it until it lands.
	routeRestore map[string]struct{}

	// actionMu serializes the expiry check and the confirm, which both
	// freeze or thaw runtime instances. Lock order: actionMu, then a
	// sandbox's lifecycle lock (enforceOwnershipLease takes them in that
	// order). So nothing that holds a lifecycle lock may take actionMu:
	// readOwnership, requireFreshOwnership and persistSandboxCreate all do.
	actionMu sync.Mutex

	// owned is what the last successful authoritative read proved, per
	// local sandbox: the placement names this node, is placed, is the same
	// lifetime as the local row, at this OwnerEpoch. ownedAt is when that
	// read was sent. Kept only with SB_CLUSTER_OWNER_CACHE on (E3b): the
	// router then serves a forward whose epoch matches without looking the
	// sandbox up again (OwnerLeaseCheck).
	owned   map[string]uint64
	ownedAt time.Time

	// onRead runs after each read that proved the lease (OnOwnershipRead:
	// in pod mode, the kubepod driver's renewal). Nil otherwise.
	onRead func()

	// starting counts, by sandbox ID, the failover.policy=recreate creates
	// that passed their ownership check (requireOwnershipToStart) and have
	// not ended yet. Their rows do not exist yet, so every read covers them
	// too. Without them a node whose only recreate-policy sandbox was the
	// one being made sent no read while the create ran, and its lease stood
	// still: a pod-mode pod that took longer than a lease to start (a slow
	// image pull) was refused its first grant as "this worker's own lease
	// has run out" (review of #1546).
	starting map[string]int
	// startingSeen is the placement the latest read answered for each
	// starting create, kept while it starts: requireFreshOwnership refuses
	// a create whose placement moved to another node (or another lifetime)
	// while it ran, even on a read recent enough to need no new one.
	startingSeen map[string]cluster.Placement
	// readWaits are the creates that found no recent read and wait on
	// actionMu to send their own (requireFreshOwnershipWithin). Every read
	// carries their ids and gives each its answer, so a burst of creates
	// on a node with no recent read costs one read, not one each in turn,
	// and each create still gets the leader's answer for its own sandbox.
	readWaits map[*readWait]struct{}

	// leaseProven is, for each local sandbox its pod lease stopped, the
	// last read that proved this node still owns that lifetime of it; a
	// read that does not prove it removes it. restarts is their
	// single-flight and backoff state, base the daemon context they run
	// under, and goRestart a test seam that runs one
	// (ownership_lease_restart.go).
	leaseProven map[string]leaseProof
	restarts    leaseRestarts
	base        context.Context
	goRestart   func(func())
}

// ownershipReadFailures counts authoritative reads that failed: a read the
// leader did not answer, on the lease's cadence or a create's own. A count
// that keeps rising means this worker cannot reach the leader; in pod mode
// its fenced pods end once its lease runs out.
var ownershipReadFailures = expvar.NewInt("aerolvm_cluster_ownership_read_failures_total")

// OwnerLeaseVerdict is what the owner's last authoritative read says about a
// forward that carries an owner epoch (cluster.HeaderOwnerEpoch).
type OwnerLeaseVerdict int

const (
	// OwnerLeaseUnknown: the read cannot decide (no read, too old, no
	// entry, an older epoch than the forward's, the sandbox is fenced, the
	// flag is off). The router looks the sandbox up, as without E3b.
	OwnerLeaseUnknown OwnerLeaseVerdict = iota
	// OwnerLeaseOwned: the read proves this node owns the sandbox at the
	// forward's epoch. Two authoritative readings agree, so the router
	// serves without a lookup.
	OwnerLeaseOwned
	// OwnerLeaseNewer: the read holds a newer epoch than the forward's: the
	// edge's view predates an owner change this node already saw.
	OwnerLeaseNewer
)

// ownerLeaseHintedMaxAge bounds how old a read may be to vouch for a
// cache-routed forward. The edge's entry may be up to the cache TTL old, so
// the owner's read is the only fresh evidence; 2 s matches how far behind a
// follower may answer a lookup before it refuses (cluster stale-read bound),
// which is what the owner's own lookup would have risked.
const ownerLeaseHintedMaxAge = 2 * time.Second

// ownerFastPathEnabled reports whether the lease keeps per-sandbox owner
// epochs for the router (E3b). It rides the owner cache flag: the two halves
// are turned on together. A server-role node answers lookups from its own
// placement copy, so it has no round trip to save and keeps the lease's
// smaller read, as the owner cache ignores the flag there too.
func (s *Service) ownerFastPathEnabled() bool {
	return s != nil && s.cfg.EnableCluster && s.cfg.ClusterOwnerCache && !s.cfg.IsServer()
}

// OwnerLeaseCheck compares a forward's owner epoch with the last
// authoritative read. A forward that came from a fresh edge lookup (hinted
// false) may lean on a read as old as the lease itself: the edge's lookup is
// the fresh evidence and the read only has to agree with it. A cache-routed
// forward (hinted true) needs a read under ownerLeaseHintedMaxAge.
func (s *Service) OwnerLeaseCheck(id string, epoch uint64, hinted bool, now time.Time) OwnerLeaseVerdict {
	if !s.ownerFastPathEnabled() || epoch == 0 || id == "" {
		return OwnerLeaseUnknown
	}
	maxAge := cluster.OwnershipLease(s.cfg)
	if hinted {
		maxAge = min(maxAge, ownerLeaseHintedMaxAge)
	}
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	if s.ownership.owned == nil || s.ownership.ownedAt.IsZero() || now.Sub(s.ownership.ownedAt) > maxAge {
		return OwnerLeaseUnknown
	}
	if _, fenced := s.ownership.fenced[id]; fenced {
		return OwnerLeaseUnknown
	}
	have, ok := s.ownership.owned[id]
	switch {
	case !ok:
		return OwnerLeaseUnknown
	case have == epoch:
		return OwnerLeaseOwned
	case have > epoch:
		return OwnerLeaseNewer
	default:
		return OwnerLeaseUnknown
	}
}

// SetOwnerLeaseForTest installs an owned-epoch reading taken at at, for
// tests outside this package that exercise the router's fast path.
func (s *Service) SetOwnerLeaseForTest(owned map[string]uint64, at time.Time) {
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	s.ownership.owned, s.ownership.ownedAt = owned, at
}

// fencedSandbox is one sandbox held by the fence.
type fencedSandbox struct {
	// frozen: the runtime froze it, so a resume must thaw it.
	frozen bool
	// cannotFreeze: its runtime has no Freezer; logged once.
	cannotFreeze bool
	// routesFenced: every public HTTP port answers 503. Until it is set,
	// every check retries the swap.
	routesFenced bool
	// stopFailed: the last stop of a sandbox nothing can freeze failed
	// (stopUnfenceable). Every check tries again, but a run of failures
	// writes one audit record and one log line, not one per check.
	stopFailed bool
}

// ownershipLeaseApplies reports whether this node runs a lease at all: only
// in cluster mode, where another node can be handed this node's sandboxes.
func (s *Service) ownershipLeaseApplies() bool {
	return s != nil && s.cfg.EnableCluster && s.store != nil && s.Cluster() != nil
}

// StartOwnershipLease begins the lease and runs its two loops: authoritative
// reads, and an expiry check every lease/15 (a local clock comparison; it
// touches the runtime only when the lease has run out). The reads come every
// lease/3 on the default install; on a pod-mode worker (OnOwnershipRead set
// before this is called) the first comes as soon as the loop starts, then
// one every lease/5, and a failed one again within lease/15
// (runPodOwnershipReads). A no-op in single-node mode, and when already
// started.
func (s *Service) StartOwnershipLease(ctx context.Context) {
	if !s.ownershipLeaseApplies() {
		return
	}
	s.ownership.mu.Lock()
	if s.ownership.started {
		s.ownership.mu.Unlock()
		return
	}
	s.ownership.started = true
	s.ownership.base = ctx
	s.ownership.mu.Unlock()
	s.beginOwnershipLease(time.Now())
	// The moves a previous process took in but never started (N4).
	// Independent of the fences below: it holds and starts the target's
	// rows (movesIn), the fences hold the source's (moves).
	s.resumeMovedIn(ctx)
	// The move fences a previous process left in the rows (R11).
	s.rearmMoveFences(ctx)

	lease := cluster.OwnershipLease(s.cfg)
	probe := max(lease/3, 10*time.Millisecond)
	check := max(lease/15, 10*time.Millisecond)
	// Recreate-policy sandboxes made before creates of them were refused
	// here, on a runtime the supervisor cannot freeze alone: their policy
	// is turned off, retried every probe until the cluster takes it (V4).
	s.startDisarmUnfencedRecreate(ctx, probe)
	if s.podReads() {
		// Pod mode: fenced pods end for good when the lease runs out, so
		// the worker reads more often and tries a failed read again within
		// lease/15 (ownership_lease_pod.go).
		go s.runPodOwnershipReads(ctx)
	} else {
		s.startPeriodic(ctx, probe, probe, func(c context.Context) {
			_ = s.confirmOwnershipNow(c)
		})
	}
	s.startPeriodic(ctx, check, lease, func(c context.Context) {
		s.enforceOwnershipLease(c, time.Now())
	})
}

// beginOwnershipLease starts the lease clock at now: a node that has just
// started has seen no evidence against its ownership yet, and gets one lease
// to find some for it.
func (s *Service) beginOwnershipLease(now time.Time) {
	if !s.ownershipLeaseApplies() {
		return
	}
	s.ownership.mu.Lock()
	if s.ownership.confirmed.IsZero() {
		s.ownership.confirmed = now
	}
	s.ownership.mu.Unlock()
}

// OwnershipFenced reports whether id is held by the ownership fence. It is
// what clusterroute.Wrap asks before serving a sandbox locally.
func (s *Service) OwnershipFenced(id string) bool {
	if s == nil {
		return false
	}
	s.ownership.mu.Lock()
	_, ok := s.ownership.fenced[id]
	s.ownership.mu.Unlock()
	// A sandbox released for a decommission move (C9) is held the same way:
	// its placement is about to name another node.
	return ok || s.moveFenced(id)
}

// FenceOwnershipForTest marks ids fenced without touching the runtime, for
// tests outside this package that exercise the 503.
func (s *Service) FenceOwnershipForTest(ids ...string) {
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	for _, id := range ids {
		s.fenceLocked(id)
	}
}

func (s *Service) fenceLocked(id string) *fencedSandbox {
	if s.ownership.fenced == nil {
		s.ownership.fenced = make(map[string]*fencedSandbox)
	}
	f, ok := s.ownership.fenced[id]
	if !ok {
		f = &fencedSandbox{}
		s.ownership.fenced[id] = f
		ownershipFencedSandboxes.Set(int64(len(s.ownership.fenced)))
	}
	return f
}

func (s *Service) unfenceLocked(id string) {
	if _, ok := s.ownership.fenced[id]; ok {
		// Its routes may answer 503 (all of them, or the ones a partly
		// failed swap reached) until restoreFencedRoutes swaps them back.
		if s.ownership.routeRestore == nil {
			s.ownership.routeRestore = make(map[string]struct{})
		}
		s.ownership.routeRestore[id] = struct{}{}
	}
	delete(s.ownership.fenced, id)
	ownershipFencedSandboxes.Set(int64(len(s.ownership.fenced)))
}

// confirmOwnership is one authoritative read, sent at sent. On success the
// lease runs from sent, and every fenced sandbox whose placement proves this
// node still owns it is thawed.
func (s *Service) confirmOwnership(ctx context.Context, sent time.Time) error {
	_, err := s.readOwnership(ctx, sent)
	return err
}

// confirmOwnershipNow is confirmOwnership sent now, once the action lock is
// held (readOwnershipNow).
func (s *Service) confirmOwnershipNow(ctx context.Context) error {
	_, _, err := s.readOwnershipNow(ctx)
	return err
}

// readOwnershipNow is readOwnershipSent with sent taken once actionMu is
// held, and returned. That is still before the read goes out, so the lease
// it proves is safe; and a read that waited behind a slow one answers the
// creates it carries with its real age, so they take its answer rather
// than send one each (readOwnershipFor). With no lease, sent is the time
// of the call.
func (s *Service) readOwnershipNow(ctx context.Context) (sent time.Time, read bool, err error) {
	if !s.ownershipLeaseApplies() {
		return time.Now(), false, nil
	}
	s.ownership.actionMu.Lock()
	defer s.ownership.actionMu.Unlock()
	sent = time.Now()
	_, read, err = s.readOwnershipLocked(ctx, sent)
	return sent, read, err
}

// readOwnership is confirmOwnership that also returns what the leader
// answered. extra names sandboxes with no row yet that the read must cover
// too (requireFreshOwnership), so their placements are in the answer.
//
// A node with no recreate-policy sandbox has nothing to read, so it sends
// no read, and then nothing is proven: the lease is not renewed and the
// file's read time stays where it was (V3). Renewing it anyway let a late
// create on an idle node, cut off from the servers, start on a lease the
// leader never saw, while the leader recreated the sandbox elsewhere. Such
// a node's lease runs out, which fences nothing until it has a
// recreate-policy sandbox, and that sandbox's create reads first. While
// that create runs, every read covers it (starting), so the lease moves
// with each read the leader answers, not only once the row exists.
func (s *Service) readOwnership(ctx context.Context, sent time.Time, extra ...string) (map[string]cluster.Placement, error) {
	placements, _, err := s.readOwnershipSent(ctx, sent, extra...)
	return placements, err
}

// readOwnershipSent is readOwnership that also reports whether a read went
// out: false when there was nothing to read, which proves nothing (V3): no
// local sandbox to read (with the owner cache on, the default on a worker,
// a read covers every live sandbox; without it, the recreate-policy ones),
// none starting, no extra. The pod read loop counts those
// (ownershipReadsSkipped).
func (s *Service) readOwnershipSent(ctx context.Context, sent time.Time, extra ...string) (map[string]cluster.Placement, bool, error) {
	if !s.ownershipLeaseApplies() {
		return nil, false, nil
	}
	s.ownership.actionMu.Lock()
	defer s.ownership.actionMu.Unlock()
	return s.readOwnershipLocked(ctx, sent, extra...)
}

// errOwnershipLocalList marks a read that never went out because this node
// could not list its own sandboxes (the store): a local fault, not the
// control plane's. It proves nothing, like a read the leader did not
// answer.
var errOwnershipLocalList = errors.New("ownership read: could not list this node's sandboxes, so no read went out")

// ownershipReadLocalErrors counts those reads. They are not in
// ownershipReadFailures, which counts reads the leader did not answer.
var ownershipReadLocalErrors = expvar.NewInt("aerolvm_cluster_ownership_read_local_errors_total")

// readOwnershipLocked is readOwnershipSent with actionMu held.
func (s *Service) readOwnershipLocked(ctx context.Context, sent time.Time, extra ...string) (map[string]cluster.Placement, bool, error) {
	ctx, cancel := s.sharedReadContext(ctx)
	defer cancel()
	live, err := s.localLiveSandboxes(ctx)
	if err != nil {
		if ctx.Err() != nil {
			// The caller gave up (shutdown, or its own bound): not a fault.
			return nil, false, err
		}
		ownershipReadLocalErrors.Add(1)
		if s.logger != nil {
			s.logger.Debug("cluster: ownership lease read could not list this node's sandboxes", "error", err)
		}
		return nil, false, fmt.Errorf("%w: %w", errOwnershipLocalList, err)
	}
	rows := recreateSandboxes(live)
	// The lease itself needs only the recreate-policy sandboxes: no other
	// sandbox is ever moved away from a live node. With the router's fast
	// path on (E3b), the read covers every local sandbox, so the router can
	// trust its epochs for all of them.
	read := rows
	if s.ownerFastPathEnabled() {
		read = live
	}
	c := s.Cluster()
	ids := make([]string, 0, len(read)+len(extra))
	seen := make(map[string]bool, len(read)+len(extra))
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, sb := range read {
		add(sb.ID)
	}
	starting := s.startingRecreates()
	for _, id := range starting {
		add(id)
	}
	for _, id := range extra {
		add(id)
	}
	waits := s.openReadWaits()
	for _, w := range waits {
		add(w.id)
	}
	// proven: a read went out and the leader answered it.
	proven := len(ids) > 0
	var placements map[string]cluster.Placement
	if proven {
		placements, err = authoritativePlacementsForLease(ctx, c, ids)
		if err != nil {
			ownershipReadFailures.Add(1)
			if s.logger != nil {
				s.logger.Debug("cluster: ownership lease read failed", "sandboxes", len(ids), "error", err)
			}
			s.answerReadWaits(waits, sent, nil, err)
			return nil, true, err
		}
		s.noteStartingPlacements(starting, placements)
		s.answerReadWaits(waits, sent, placements, nil)
	}

	self := strings.TrimSpace(c.SelfNodeID())
	// Read before s.ownership.mu, which podReads takes.
	leaseRestarts := s.podLeaseRestartsOn()
	if proven {
		// The file first, so the runtime supervisor thaws a group it froze
		// before the thaws below resume the tasks in it.
		s.recordOwnershipRead(ctx, sent, rows, placements, self)
	} else {
		s.rewriteOwnershipFence(ctx)
	}
	s.ownership.mu.Lock()
	if proven && sent.After(s.ownership.confirmed) {
		s.ownership.confirmed = sent
	}
	if proven && sent.After(s.ownership.read) {
		s.ownership.read = sent
	}
	onRead := s.ownership.onRead
	if proven && s.ownerFastPathEnabled() && sent.After(s.ownership.ownedAt) {
		owned := make(map[string]uint64, len(read))
		for _, sb := range read {
			if p, ok := placements[sb.ID]; ownershipProven(p, ok, self, sb) && p.OwnerEpoch != 0 {
				owned[sb.ID] = p.OwnerEpoch
			}
		}
		s.ownership.owned, s.ownership.ownedAt = owned, sent
	}
	// Pod mode: the sandboxes a pod lease stopped that this read proves
	// are still this node's are started again below, once the fences are
	// lifted.
	var restart []string
	if leaseRestarts {
		s.forgetGoneLeaseRestartsLocked(rows)
	}
	if proven && leaseRestarts {
		restart = s.noteLeaseProofLocked(sent, rows, placements, self)
	}
	firstSinceStart := !s.ownership.confirmedSinceStart && len(rows) > 0
	if len(rows) > 0 {
		s.ownership.confirmedSinceStart = true
	}
	present := make(map[string]struct{}, len(rows))
	for _, sb := range rows {
		present[sb.ID] = struct{}{}
	}
	fenced := make(map[string]bool, len(s.ownership.fenced))
	for id, f := range s.ownership.fenced {
		if _, ok := present[id]; !ok {
			// The row is gone (the stale-ownership path removed it).
			s.unfenceLocked(id)
			continue
		}
		fenced[id] = f.frozen
	}
	s.ownership.mu.Unlock()
	if proven && onRead != nil {
		// Pod mode: the pods' leases follow this read now, not at their
		// next renewal tick (ownership_lease_pod.go).
		onRead()
	}

	for _, sb := range rows {
		frozen, isFenced := fenced[sb.ID]
		if !isFenced && !firstSinceStart {
			continue
		}
		p, ok := placements[sb.ID]
		if !ownershipProven(p, ok, self, sb) {
			continue
		}
		// After a restart a previous process may have left the instance
		// frozen with no record of it here; a thaw of an instance that is
		// not frozen is a no-op.
		if frozen || (!isFenced && sb.Status == models.SandboxStatusStarted) {
			if err := s.thawSandbox(ctx, sb); err != nil {
				if s.logger != nil {
					s.logger.Warn("cluster: thaw after ownership was confirmed failed; will retry", "sandbox_id", sb.ID, "error", err)
				}
				continue
			}
		}
		if isFenced {
			s.ownership.mu.Lock()
			s.unfenceLocked(sb.ID)
			s.ownership.mu.Unlock()
			if s.logger != nil {
				// A stopped one was not resumed: only its fence is gone.
				msg := "cluster: ownership confirmed; sandbox resumed"
				if sb.Status != models.SandboxStatusStarted {
					msg = "cluster: ownership confirmed; the sandbox may start again"
				}
				s.logger.Info(msg, "sandbox_id", sb.ID, "status", string(sb.Status))
			}
		}
	}
	s.restoreFencedRoutes(ctx)
	s.startLeaseRestarts(restart)
	return placements, proven, nil
}

// requireFreshOwnership is what a new failover.policy=recreate sandbox needs,
// on the create, recreate and moved-in paths alike: an authoritative read
// sent within the last two thirds of a lease. It runs twice: before the
// create starts anything (requireOwnershipToStart, which takes lease/5 on a
// pod-mode worker: startReadWithin) and again before its row is written
// (persistSandboxCreate, two thirds of a lease in every mode), for a create
// whose image pull outlasted the first read.
//
// A node that runs recreate-policy sandboxes reads every lease/3, so it has
// a fresh read and this costs a clock read. A node that had none (its
// confirms send no read), or whose reads fail, or that has not read since it
// started, reads now with id in the read, and the answer must still give id
// to this node: a placement that exists, is not orphaned or being deleted,
// names this node, and is incarnation's lifetime when both carry one (a
// reservation counts: a new create's placement is one). Otherwise the create
// fails. A node cut off from the servers while a create waited must not
// start it on a lease the leader never saw, nor after the leader gave the
// sandbox to another node meanwhile (V3). Two thirds, not the whole lease:
// the next regular read (every lease/3) then lands before the lease runs
// out, so a new sandbox is never frozen just because its node was idle.
//
// On a pod-mode worker (OnOwnershipRead set) the two calls take different
// bounds on purpose. Keep them so. A pod's first grant is taken during the
// start, between the two calls: kubepod reads PodLeaseEnd (this process's
// last read + lease) before it makes the pod (requireGrant, in
// Driver.Create) and for the grant itself (renew, in handOver). So the
// first call decides how old that grant's read may be, and it takes
// lease/5, the read cadence. A pod that outlives its grant ends for good,
// where the default install's freeze is undone by the next read, and an
// older read left a new pod as little as lease/3 of grant, not the
// lease - lease/5 every other pod has: in the v0.8.0 pod rehearsal a read
// with nothing to send (the node's last sandbox to read had just gone)
// left a create on a 14 s old read, and its pod ended 39 s into a
// cut, not 48 or more. A pod-mode create past lease/5 reads now, and if
// that read fails it is refused (ErrOwnershipFenced) before anything
// starts. Once it starts, each of the loop's reads carries its id
// (startingRecreates), so however long the start, its grant is within
// lease/5 of a read. The second call (persistSandboxCreate) shapes no
// grant; it only guards V3 at the row. At lease/5 it would read again
// after the pod was made whenever the start outlasted lease/5, and a short
// blip would then undo a started pod.
func (s *Service) requireFreshOwnership(ctx context.Context, id, incarnation string) error {
	lease := cluster.OwnershipLease(s.cfg)
	return s.requireFreshOwnershipWithin(ctx, id, incarnation, lease-lease/3)
}

// startReadWithin is how old a read requireOwnershipToStart takes: lease/5
// on a pod-mode worker, two thirds of a lease elsewhere
// (requireFreshOwnership says why).
func (s *Service) startReadWithin() time.Duration {
	lease := cluster.OwnershipLease(s.cfg)
	if s.podReads() {
		every, _, _ := podReadTimes(lease)
		return every
	}
	return lease - lease/3
}

// requireFreshOwnershipWithin is requireFreshOwnership taking a read up to
// within old.
func (s *Service) requireFreshOwnershipWithin(ctx context.Context, id, incarnation string, within time.Duration) error {
	if !s.ownershipLeaseApplies() {
		return nil
	}
	self := strings.TrimSpace(s.Cluster().SelfNodeID())
	s.ownership.mu.Lock()
	read := s.ownership.read
	seen, starting := s.ownership.startingSeen[id]
	s.ownership.mu.Unlock()
	if !read.IsZero() && time.Since(read) <= within {
		// A recent read needs no new one, but if a read since the create
		// began answered for it, that answer must still give it here: the
		// leader may have handed the sandbox on meanwhile (an operator's
		// move, a reassignment). No answer for it is not a refusal: a
		// create whose placement comes only with its row has none yet.
		if starting && !placementGivesStart(seen, true, self, incarnation) {
			return fmt.Errorf("start a failover.policy=recreate sandbox: while its create ran the leader gave %s to %q (state %q): %w",
				id, strings.TrimSpace(seen.OwnerNodeID), seen.State, ErrOwnershipFenced)
		}
		return nil
	}
	// Registered before it waits on the action lock, so a read that takes
	// its ids after this carries this one too (readOwnershipFor).
	w, unregister := s.waitForRead(id)
	defer unregister()
	// The read it sends is bounded on its own (sharedReadContext), so the
	// wait is bounded by the reads ahead of it on the action lock.
	p, ok, err := s.readOwnershipFor(ctx, within, w)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			// Its own end, not the leader's: never a start.
			return fmt.Errorf("start a failover.policy=recreate sandbox: the create ended while it waited for an ownership read: %w", cerr)
		}
		return fmt.Errorf("start a failover.policy=recreate sandbox: this node has no recent ownership read and a new one failed (%v): %w", err, ErrOwnershipFenced)
	}
	if !placementGivesStart(p, ok, self, incarnation) {
		return fmt.Errorf("start a failover.policy=recreate sandbox: the leader does not give %s to this node (owner %q, state %q): %w",
			id, strings.TrimSpace(p.OwnerNodeID), p.State, ErrOwnershipFenced)
	}
	return nil
}

// readWait is one create that found no recent read and waits for one that
// carries its sandbox (ownership.readWaits). The read that took its id sets
// the rest, under ownership.mu.
type readWait struct {
	id       string
	answered bool
	sent     time.Time         // when the read that answered it went out
	p        cluster.Placement // the leader's answer for id
	ok       bool              // the answer named id
	err      error             // that read failed
}

// waitForRead registers a create's id for the reads to come. The func it
// returns removes it again: defer it, so every exit does.
func (s *Service) waitForRead(id string) (*readWait, func()) {
	w := &readWait{id: id}
	s.ownership.mu.Lock()
	if s.ownership.readWaits == nil {
		s.ownership.readWaits = make(map[*readWait]struct{})
	}
	s.ownership.readWaits[w] = struct{}{}
	s.ownership.mu.Unlock()
	return w, func() {
		s.ownership.mu.Lock()
		delete(s.ownership.readWaits, w)
		s.ownership.mu.Unlock()
	}
}

// openReadWaits is the registered creates no read has answered yet. A read
// takes them once it holds actionMu, with its other ids, and answers just
// those (answerReadWaits): a create that registers after that is not in
// the read and gets no answer from it.
func (s *Service) openReadWaits() []*readWait {
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	out := make([]*readWait, 0, len(s.ownership.readWaits))
	for w := range s.ownership.readWaits {
		if !w.answered {
			out = append(out, w)
		}
	}
	return out
}

// answerReadWaits gives each of waits the outcome of the read that carried
// it, sent at sent: the leader's answer for its id, or the read's error.
func (s *Service) answerReadWaits(waits []*readWait, sent time.Time, placements map[string]cluster.Placement, err error) {
	if len(waits) == 0 {
		return
	}
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	for _, w := range waits {
		w.answered, w.sent, w.err = true, sent, err
		w.p, w.ok = placements[w.id]
	}
}

// readOwnershipFor is a create's own read (requireFreshOwnershipWithin),
// for w, registered before it waited on actionMu. If a read that carried
// w's id ran meanwhile, its answer is w's: within the bound it sends none,
// and if that read failed it fails too, at once, not after a timeout of its
// own. Otherwise (w registered after the read in flight took its ids, or
// that answer is older than within) it sends one, and that read also
// answers every create still waiting. So a burst of creates on a node with
// no recent read costs one read, and one more for those that came while it
// was out, not one each in turn; and each create still needs the leader's
// answer for its own sandbox, as before.
//
// Its read is sent once the lock is held, so its age is its own and not
// the wait behind other reads, and the answer counts only if it came back
// within the bound of that send. The read runs on its own context
// (sharedReadContext): a create whose own context ends while the read is
// out lets it finish for the creates it carries, then returns its own
// context's error.
func (s *Service) readOwnershipFor(ctx context.Context, within time.Duration, w *readWait) (cluster.Placement, bool, error) {
	s.ownership.actionMu.Lock()
	defer s.ownership.actionMu.Unlock()
	if err := ctx.Err(); err != nil {
		// It ran out while it waited: no read for a create that is gone.
		return cluster.Placement{}, false, err
	}
	s.ownership.mu.Lock()
	a := *w
	s.ownership.mu.Unlock()
	if a.answered && (a.err != nil || time.Since(a.sent) <= within) {
		return a.p, a.ok, a.err
	}
	sent := time.Now()
	placements, _, err := s.readOwnershipLocked(ctx, sent, w.id)
	if cerr := ctx.Err(); cerr != nil {
		return cluster.Placement{}, false, cerr
	}
	if err != nil {
		return cluster.Placement{}, false, err
	}
	if age := time.Since(sent); age > within {
		return cluster.Placement{}, false, fmt.Errorf("the ownership read came back %v after it was sent, past the %v a start may take", age.Round(time.Millisecond), within)
	}
	p, ok := placements[w.id]
	return p, ok, nil
}

// sharedReadContext is the context one ownership read runs on, from the
// list of local sandboxes to the thaws its answer allows. It keeps ctx's
// values but not its end: the read answers every create it carries
// (answerReadWaits), and its answer moves the lease for all of them, so
// one caller that gives up (a create's client, a create's budget, a loop's
// tick) must not fail it for the rest. It has its own timeout instead,
// ownershipReadTimeout from just before the send, so actionMu is held no
// longer than before, and a timeout means the leader was slow, which is
// true for everyone it answers. Shutdown still ends it: the daemon's
// context (ownership.base, set by StartOwnershipLease before the API
// serves). With no such context (a test that never started the lease) it
// keeps ctx's end.
func (s *Service) sharedReadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	s.ownership.mu.Lock()
	base := s.ownership.base
	s.ownership.mu.Unlock()
	if base == nil {
		return context.WithTimeout(ctx, s.ownershipReadTimeout())
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.ownershipReadTimeout())
	stop := context.AfterFunc(base, cancel)
	return rctx, func() {
		stop()
		cancel()
	}
}

// ownershipReadTimeout bounds one authoritative read: lease/5 on a
// pod-mode worker, as its read loop's (ownership_lease_pod.go), lease/3
// elsewhere, as the default timer's.
func (s *Service) ownershipReadTimeout() time.Duration {
	lease := cluster.OwnershipLease(s.cfg)
	if s.podReads() {
		_, _, timeout := podReadTimes(lease)
		return timeout
	}
	return max(lease/3, 10*time.Millisecond)
}

// noteStartingPlacements keeps what a read answered for the creates that
// were starting when it went out (startingSeen), for those still starting.
func (s *Service) noteStartingPlacements(ids []string, placements map[string]cluster.Placement) {
	if len(ids) == 0 {
		return
	}
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	for _, id := range ids {
		p, ok := placements[id]
		if !ok || s.ownership.starting[id] <= 0 {
			continue
		}
		if s.ownership.startingSeen == nil {
			s.ownership.startingSeen = make(map[string]cluster.Placement)
		}
		s.ownership.startingSeen[id] = p
	}
}

// placementGivesStart reports whether the leader's placement p lets this node
// start sandbox p.SandboxID now: like ownershipProven, but a reservation
// counts, since a new create's placement is one until the create answers.
func placementGivesStart(p cluster.Placement, ok bool, self, incarnation string) bool {
	if !ok || p.IsOrphaned() || p.IsDeleting() || strings.TrimSpace(p.OwnerNodeID) != self {
		return false
	}
	local, placed := strings.TrimSpace(incarnation), strings.TrimSpace(p.IncarnationID)
	return local == "" || placed == "" || local == placed
}

// requireOwnershipToStart is requireFreshOwnership's first call, for a
// create that is about to reserve capacity and start its instance (on a
// pod-mode worker, with a read no older than lease/5): called just before
// admitCreate on every create path, so a refusal has nothing to roll back
// and no executor ever ran. Only failover.policy=recreate creates.
//
// On success the create is counted as starting until done is called (the
// caller defers it, so it runs after the row is written or the create
// failed): every lease read covers it meanwhile (readOwnership). done is
// never nil.
func (s *Service) requireOwnershipToStart(ctx context.Context, id, incarnation string, failover *models.Failover) (done func(), err error) {
	if failover == nil || !failover.ShouldRecreate() || !s.ownershipLeaseApplies() {
		return func() {}, nil
	}
	if err := s.requireFreshOwnershipWithin(ctx, id, incarnation, s.startReadWithin()); err != nil {
		return func() {}, err
	}
	return s.beginStartingRecreate(id), nil
}

// beginStartingRecreate counts a create of id as starting until the
// returned func is called (once; later calls do nothing).
func (s *Service) beginStartingRecreate(id string) func() {
	s.ownership.mu.Lock()
	if s.ownership.starting == nil {
		s.ownership.starting = make(map[string]int)
	}
	s.ownership.starting[id]++
	s.ownership.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.ownership.mu.Lock()
			if s.ownership.starting[id]--; s.ownership.starting[id] <= 0 {
				delete(s.ownership.starting, id)
				delete(s.ownership.startingSeen, id)
			}
			s.ownership.mu.Unlock()
		})
	}
}

// startingRecreates is the IDs of the recreate-policy creates now starting.
func (s *Service) startingRecreates() []string {
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	out := make([]string, 0, len(s.ownership.starting))
	for id := range s.ownership.starting {
		out = append(out, id)
	}
	return out
}

// ownershipProven reports whether a placement proves this node still owns the
// local sandbox sb: it exists, is placed (not reserved, being deleted or
// orphaned), names this node, and belongs to the same lifetime of the id.
func ownershipProven(p cluster.Placement, ok bool, self string, sb *models.Sandbox) bool {
	if !ok || p.IsOrphaned() || p.IsDeleting() || p.IsReserved() {
		return false
	}
	if strings.TrimSpace(p.OwnerNodeID) != self {
		return false
	}
	local, placed := strings.TrimSpace(sb.AuditIncarnationID), strings.TrimSpace(p.IncarnationID)
	return local == "" || placed == "" || local == placed
}

// enforceOwnershipLease fences every local recreate-policy sandbox once the
// lease has run out at now. A sandbox already fenced and frozen is left alone;
// a freeze that failed is tried again.
func (s *Service) enforceOwnershipLease(ctx context.Context, now time.Time) {
	if !s.ownershipLeaseApplies() {
		return
	}
	s.ownership.actionMu.Lock()
	defer s.ownership.actionMu.Unlock()
	s.restoreFencedRoutes(ctx)
	lease := cluster.OwnershipLease(s.cfg)
	s.ownership.mu.Lock()
	confirmed := s.ownership.confirmed
	wasFenced := len(s.ownership.fenced)
	s.ownership.mu.Unlock()
	if confirmed.IsZero() || now.Sub(confirmed) <= lease {
		return
	}
	rows, err := s.localRecreateSandboxes(ctx)
	if err != nil {
		return
	}
	for _, sb := range rows {
		if s.fenceSettled(sb) {
			continue
		}
		s.fenceSandbox(ctx, sb.ID)
	}
	s.ownership.mu.Lock()
	nowFenced := len(s.ownership.fenced)
	s.ownership.mu.Unlock()
	if nowFenced > wasFenced && s.logger != nil {
		s.logger.Warn("cluster: no authoritative read from the control plane within the ownership lease; failover.policy=recreate sandboxes are paused until one succeeds",
			"since_last_read", now.Sub(confirmed).Round(time.Millisecond), "lease", lease, "fenced", nowFenced)
	}
}

// fenceSettled reports whether sb is already fenced with nothing left to do:
// frozen, not freezable, or not running (a fenced sandbox cannot be started).
// It keeps a long partition from re-locking every sandbox on every check.
func (s *Service) fenceSettled(sb *models.Sandbox) bool {
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	f, ok := s.ownership.fenced[sb.ID]
	return ok && f.routesFenced && (f.frozen || f.cannotFreeze || sb.Status != models.SandboxStatusStarted)
}

// fenceSandbox fences id and freezes its instance if it is running. It holds
// the sandbox's lifecycle boundary, so a start, stop or destroy in flight
// finishes first and none begins until the fence is in place.
func (s *Service) fenceSandbox(ctx context.Context, id string) {
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	sb, err := s.store.Get(ctx, id)
	if err != nil {
		return
	}
	// The caller listed the recreate-policy rows before taking this lock.
	// A policy turned off since (disarmUnfencedRecreate, which holds the
	// same lock) means nothing can recreate it elsewhere: it keeps running,
	// unfenced. Before, the fence acted on the stale listing and stopped it.
	if sb.Failover == nil || !sb.Failover.ShouldRecreate() {
		return
	}
	s.ownership.mu.Lock()
	f := s.fenceLocked(id)
	frozen, cannot, routed := f.frozen, f.cannotFreeze, f.routesFenced
	s.ownership.mu.Unlock()
	// The ingress proxy's warm fast path must not reach it either.
	s.invalidateWarm(id)
	// Its public URLs answer 503 before it freezes, so no request is
	// proxied to a process that will never answer.
	if !routed {
		s.fenceSandboxRoutes(ctx, sb)
	}
	if frozen || cannot || sb.Status != models.SandboxStatusStarted {
		return
	}
	rt, err := s.runtimeForSandbox(sb)
	if err != nil {
		return
	}
	fr, ok := rt.(runtime.Freezer)
	if !ok {
		// On a node that writes the lease file it is stopped instead
		// (V4); a stop that failed is tried again at the next check.
		if s.ownershipLeaseFileOn() {
			s.stopUnfenceable(ctx, sb, f)
			return
		}
		s.ownership.mu.Lock()
		f.cannotFreeze = true
		s.ownership.mu.Unlock()
		if s.logger != nil {
			s.logger.Warn("cluster: this runtime cannot pause a sandbox in place; it is refused but keeps running until ownership is confirmed",
				"sandbox_id", id, "runtime", sb.Runtime)
		}
		return
	}
	if err := fr.Freeze(ctx, s.runtimeRef(sb)); err != nil {
		if errors.Is(err, runtime.ErrCannotFreeze) {
			if s.ownershipLeaseFileOn() {
				s.stopUnfenceable(ctx, sb, f)
				return
			}
			// This one cannot be frozen where it runs (a Firecracker VM
			// with no group of its own): refused, as for a runtime with no
			// Freezer, not retried every check.
			s.ownership.mu.Lock()
			f.cannotFreeze = true
			s.ownership.mu.Unlock()
			if s.logger != nil {
				s.logger.Warn("cluster: this sandbox cannot be paused in place; it is refused but keeps running until ownership is confirmed",
					"sandbox_id", id, "runtime", sb.Runtime, "error", err)
			}
			return
		}
		if s.logger != nil {
			s.logger.Warn("cluster: freeze of a fenced sandbox failed; will retry", "sandbox_id", id, "error", err)
		}
		return
	}
	s.ownership.mu.Lock()
	f.frozen = true
	s.ownership.mu.Unlock()
}

// fenceSandboxRoutes swaps every public route of a fenced sandbox for its
// fenced shape (syncPublicRoutes): 503 for HTTP ports, the root (toolbox)
// route and custom domains; an immediate close for raw TCP and TLS ports. A
// failure leaves routesFenced unset, so the next check retries; routes
// already swapped are rewritten in place, which is idempotent.
func (s *Service) fenceSandboxRoutes(ctx context.Context, sb *models.Sandbox) {
	err := s.syncPublicRoutes(ctx, sb)
	s.ownership.mu.Lock()
	if f, ok := s.ownership.fenced[sb.ID]; ok {
		f.routesFenced = err == nil
	}
	// A fence that comes back before the last swap back landed owns the
	// routes again.
	delete(s.ownership.routeRestore, sb.ID)
	s.ownership.mu.Unlock()
	if err != nil && s.logger != nil {
		s.logger.Warn("cluster: could not point a fenced sandbox's public URLs at 503; will retry", "sandbox_id", sb.ID, "error", err)
	}
}

// restoreFencedRoutes swaps the public HTTP routes of every sandbox whose
// fence has been lifted back to their normal shape. Rollback rule: until a
// sandbox's swap back has fully landed it stays in routeRestore, its routes
// keep answering 503 (a quick, retryable answer, never a hang), and every
// check tries again. A sandbox fenced again is left to the fence; one whose
// row is gone was destroyed, and the destroy removed its routes. The caller
// holds actionMu, so no fence runs meanwhile.
func (s *Service) restoreFencedRoutes(ctx context.Context) {
	s.ownership.mu.Lock()
	ids := make([]string, 0, len(s.ownership.routeRestore))
	for id := range s.ownership.routeRestore {
		ids = append(ids, id)
	}
	s.ownership.mu.Unlock()
	for _, id := range ids {
		if s.OwnershipFenced(id) {
			continue
		}
		sb, err := s.store.Get(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err == nil {
			if err := s.syncPublicRoutes(ctx, sb); err != nil {
				if s.logger != nil {
					s.logger.Warn("cluster: could not restore a resumed sandbox's public URLs; they answer 503 until a retry lands", "sandbox_id", id, "error", err)
				}
				continue
			}
		}
		s.ownership.mu.Lock()
		delete(s.ownership.routeRestore, id)
		s.ownership.mu.Unlock()
	}
}

// syncPublicRoutes rewrites every public route of sb in the shape its state
// asks for, fenced or not: its exposed ports of every protocol
// (syncExposedPortRoutes), its root route and custom domains
// (syncSandboxPublicRoute, then the WASM mediator dials). The fence and the
// restore both call it.
func (s *Service) syncPublicRoutes(ctx context.Context, sb *models.Sandbox) error {
	err := s.syncExposedPortRoutes(ctx, sb)
	if rerr := s.syncSandboxPublicRoute(ctx, sb); rerr != nil && err == nil {
		err = rerr
	}
	if werr := s.syncWasmCustomDomainRoutes(ctx, sb); werr != nil && err == nil {
		err = werr
	}
	return err
}

// syncExposedPortRoutes rewrites the route of every exposure of sb, in the
// shape its state asks for (syncExposedPortRoute: public or not, then
// applyHTTPPortRoute, installTCPPortRoute or installTLSPortRoute: fenced or
// not, serverless or not).
func (s *Service) syncExposedPortRoutes(ctx context.Context, sb *models.Sandbox) error {
	var firstErr error
	for _, port := range sb.ExposedPorts {
		if err := s.syncExposedPortRoute(ctx, sb, port); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// applyFencedHTTPPortRoute is applyHTTPPortRoute for a fenced sandbox: the
// port answers 503 + Retry-After under the port route's own id, and a wake
// route (serverless, token-gated) goes the way the direct shape removes it.
// The caller holds the port's httpRouteLocks.
func (s *Service) applyFencedHTTPPortRoute(ctx context.Context, id string, port int) error {
	if err := s.publicRoutes().UpsertFencedPortRoute(ctx, id, port); err != nil {
		return err
	}
	_ = s.publicRoutes().DeleteWakeHTTPPortRoute(ctx, id, port)
	return nil
}

// thawSandbox thaws sb's instance under its lifecycle boundary. A runtime
// without Freezer never froze it.
func (s *Service) thawSandbox(ctx context.Context, sb *models.Sandbox) error {
	unlock, err := s.lifecycleLocks.lockCtx(ctx, sb.ID)
	if err != nil {
		return err
	}
	defer unlock()
	rt, err := s.runtimeForSandbox(sb)
	if err != nil {
		return err
	}
	fr, ok := rt.(runtime.Freezer)
	if !ok {
		return nil
	}
	return fr.Thaw(ctx, s.runtimeRef(sb))
}

// localRecreateSandboxes lists this node's failover.policy=recreate rows: the
// only sandboxes another node can be handed while this one still runs them.
func (s *Service) localRecreateSandboxes(ctx context.Context) ([]*models.Sandbox, error) {
	live, err := s.localLiveSandboxes(ctx)
	if err != nil {
		return nil, err
	}
	return recreateSandboxes(live), nil
}

// localLiveSandboxes lists every local sandbox row that is not destroyed.
func (s *Service) localLiveSandboxes(ctx context.Context) ([]*models.Sandbox, error) {
	all, err := s.store.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*models.Sandbox, 0, len(all))
	for _, sb := range all {
		if sb == nil || sb.ID == "" || sb.Status == models.SandboxStatusDestroyed {
			continue
		}
		out = append(out, sb)
	}
	return out, nil
}

// recreateSandboxes keeps the failover.policy=recreate rows of live.
func recreateSandboxes(live []*models.Sandbox) []*models.Sandbox {
	out := make([]*models.Sandbox, 0, len(live))
	for _, sb := range live {
		if sb.Failover != nil && sb.Failover.ShouldRecreate() {
			out = append(out, sb)
		}
	}
	return out
}

// authoritativePlacementsForLease reads ids from the leader in pages the
// control plane accepts. Any failed page fails the read: a partial answer
// proves nothing about the rest.
func authoritativePlacementsForLease(ctx context.Context, c cluster.Client, ids []string) (map[string]cluster.Placement, error) {
	out := make(map[string]cluster.Placement, len(ids))
	for start := 0; start < len(ids); start += cluster.MaxPlacementPageLimit {
		end := min(start+cluster.MaxPlacementPageLimit, len(ids))
		page, err := c.AuthoritativePlacementsByIDs(ctx, ids[start:end])
		if err != nil {
			return nil, err
		}
		for id, p := range page {
			out[id] = p
		}
	}
	return out, nil
}

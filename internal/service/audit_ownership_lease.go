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
	"github.com/aerol-ai/microvm/internal/store"
	"golang.org/x/sync/singleflight"
)

// Egress audit binding: making the check cost O(lifecycle), not O(events).
//
// validateEgressAuditBinding runs on every ingested egress record, and in
// cluster mode it resolved the placement each time. On an agent that is a
// control-plane round trip PER EVENT: at one event per second for each of
// 100k sandboxes the fleet issues ~100k placement reads/s, ahead of the
// sink's own rate limiter, so the limiter cannot protect the control plane.
//
// The check itself has a real security purpose — a capability retained by a
// terminated or reassigned worker must not keep appending evidence under its
// old sandbox — so it cannot simply be dropped. Instead it is answered from a
// short-lived, explicitly fenced local lease:
//
//   - The lease records the (owner, incarnation) pair the control plane last
//     confirmed, and is valid for auditOwnershipLeaseTTL.
//   - Every local lifecycle boundary invalidates it immediately
//     (see invalidateAuditOwnershipLease), so a destroyed or recreated
//     sandbox is rejected on the very next event rather than at TTL. That is
//     the common case by far.
//   - The residual window is only "Raft moved ownership while this node's row
//     is still live" — i.e. the dead-owner path, where the node has already
//     been declared dead by gossip. auditOwnershipLeaseTTL is deliberately far
//     shorter than that grace period.
//   - Refreshes are single-flighted per sandbox, so an event flood produces at
//     most ONE in-flight control-plane read for that sandbox no matter how
//     many records arrive. That is the overload admission: it bounds expensive
//     remote validation structurally, ahead of the work, instead of relying on
//     a limiter that only runs after it.
//   - A refresh that cannot reach an authoritative answer fails CLOSED, exactly
//     as the per-event read did.

const (
	// auditOwnershipLeaseTTL bounds how long a confirmed (owner, incarnation)
	// answer is reused. It is orders of magnitude below the dead-owner grace
	// period, and local lifecycle boundaries pre-empt it entirely.
	auditOwnershipLeaseTTL = 15 * time.Second
	// auditOwnershipLeaseMaxEntries bounds the map. Entries are normally
	// dropped by the sandbox's own lifecycle boundary; the cap is the backstop
	// for ids whose boundary this process never observed (a crash between
	// create and destroy, say). Past it, expired entries are swept.
	auditOwnershipLeaseMaxEntries = 100_000
	// auditOwnershipLeaseFenceTTL is how long a pure fence — an entry that
	// carries no answer and exists only to hold the epoch — is retained after
	// a lifecycle boundary. It only has to outlive the slowest in-flight
	// resolve (one placement read or one SQLite row read). Same reasoning and
	// same value as auditIdentityFenceTTL.
	auditOwnershipLeaseFenceTTL = 10 * time.Minute
	// auditBindingReadErrorTTL is how long a failed placement read is
	// remembered (#2073 review). A failed read is never a "not owned"
	// lease: the memo keeps the error, so the ingest still answers 503 and
	// the worker still spills. It only stops each record from reading
	// again. Without it, during a leader or quorum loss every egress record
	// was one read, and each read tried every server, which answer it 503
	// fast: the load landed on servers that were already failing. The value
	// is the servers' own Retry-After for that 503
	// (cluster.LeaderChangeRetryAfterSeconds); the agent's read error does
	// not carry the header, so the memo uses its value.
	auditBindingReadErrorTTL = 2 * time.Second
	// auditBindingStoreReadTimeout bounds the local store reads (the
	// standalone row, the cut-off journal row), which run apart from the
	// request (see resolveAuditBinding): the same bound the agent's
	// placement read has.
	auditBindingStoreReadTimeout = 5 * time.Second
)

var (
	auditBindingLeaseHits   = expvar.NewInt("aerolvm_audit_binding_lease_hits_total")
	auditBindingLeaseMisses = expvar.NewInt("aerolvm_audit_binding_lease_misses_total")
)

// auditOwnershipLease is one sandbox's last authoritative binding answer.
type auditOwnershipLease struct {
	incarnationID string
	// ownedBySelf records whether the authoritative view named THIS node as
	// the owner. A false lease is cached too: a fenced worker must keep being
	// rejected without re-reading the control plane for every record it
	// retries.
	ownedBySelf bool
	// readErr is a failed read's error, kept until expiresAt
	// (auditBindingReadErrorTTL): a record in that window gets the same
	// error, never a verdict.
	readErr   error
	expiresAt time.Time
	// epoch increments on every lifecycle boundary for this sandbox id. A
	// resolve that started before the boundary can no longer install — or be
	// answered from — after it. Same fence as the audit identity cache
	// (auditIdentity.epoch); without it, deleting the entry only means the
	// in-flight read reinstalls its old answer a moment later, and the stale
	// permit survives for a full TTL.
	epoch uint64
	// fencedAt stamps a pure fence: an entry that carries no answer and holds
	// only the epoch until in-flight resolves have drained.
	fencedAt time.Time
}

// leaseResolution is what one refresh flight produces: the answer plus the
// lifecycle it belongs to, so a caller that joined the flight after a
// boundary can tell that the answer is not about its lifecycle.
type leaseResolution struct {
	lease auditOwnershipLease
	epoch uint64
}

// auditOwnershipLeases holds the per-sandbox leases and the single-flight
// group that collapses concurrent refreshes.
type auditOwnershipLeases struct {
	mu      sync.Mutex
	entries map[string]auditOwnershipLease
	group   singleflight.Group
	// ttl is how long a resolved answer is reused: auditOwnershipLeaseTTL.
	// Set once, before any use. Only a test that counts reads over many
	// events sets a longer one, so a slow host cannot end a lease mid-test
	// (#1977).
	ttl time.Duration
	// errTTL is how long a failed read is remembered:
	// auditBindingReadErrorTTL. Set once, before any use; a test may
	// change it.
	errTTL time.Duration
	// storeReadHook, when set (tests), sees the context each local store
	// read gets, just before the read: a test pins that the read runs
	// apart from the request and has its own bound.
	storeReadHook func(context.Context)
}

// sawStoreRead hands a local store read's context to storeReadHook.
func (l *auditOwnershipLeases) sawStoreRead(ctx context.Context) {
	if l.storeReadHook != nil {
		l.storeReadHook(ctx)
	}
}

func (s *Service) ownershipLeases() *auditOwnershipLeases {
	s.auditLeaseOnce.Do(func() {
		s.auditLeases = &auditOwnershipLeases{entries: make(map[string]auditOwnershipLease), ttl: auditOwnershipLeaseTTL,
			errTTL: auditBindingReadErrorTTL}
	})
	return s.auditLeases
}

// invalidateAuditOwnershipLease ends a sandbox's binding lease. Called at
// every local lifecycle boundary — a lifetime ENDING and a lifetime STARTING
// — so the common cases (destroyed, recreated, reclaimed, and a new lifetime
// under a reused id) are answered from the control plane on the next event
// instead of from the previous lifetime's answer.
//
// It leaves a fence rather than deleting outright: a delete alone lets a
// resolve that started before the boundary finish afterwards and install its
// old answer, which keeps the retired capability valid for a further TTL.
func (s *Service) invalidateAuditOwnershipLease(sandboxID string) {
	if s == nil || strings.TrimSpace(sandboxID) == "" {
		return
	}
	l := s.ownershipLeases()
	l.mu.Lock()
	l.entries[sandboxID] = auditOwnershipLease{
		epoch:    l.entries[sandboxID].epoch + 1,
		fencedAt: time.Now(),
	}
	l.mu.Unlock()
}

// observe returns the live lease if there is one, plus the epoch the caller's
// resolve belongs to. A fence has no expiry, so it reads as a miss that still
// carries its lifecycle.
func (l *auditOwnershipLeases) observe(sandboxID string, now time.Time) (auditOwnershipLease, bool, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[sandboxID]
	if !ok || !now.Before(entry.expiresAt) {
		return auditOwnershipLease{}, false, entry.epoch
	}
	return entry, true, entry.epoch
}

// put installs a refresh result only while the lifecycle it was resolved
// under is still current.
func (l *auditOwnershipLeases) put(sandboxID string, entry auditOwnershipLease, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if current, ok := l.entries[sandboxID]; ok && current.epoch != entry.epoch {
		return false
	}
	if len(l.entries) >= auditOwnershipLeaseMaxEntries {
		for id, e := range l.entries {
			if e.fencedAt.IsZero() && !now.Before(e.expiresAt) {
				delete(l.entries, id)
			}
		}
	}
	if len(l.entries) < auditOwnershipLeaseMaxEntries {
		l.entries[sandboxID] = entry
		return true
	}
	return false
}

// pruneAuditOwnershipLeaseFences drops fences older than the fence TTL. Live
// leases are untouched; those are replaced by their own refresh or dropped by
// the sandbox's next boundary. Called from the secret-maintenance tick, next
// to pruneAuditIdentityFences, for the same reason.
func (s *Service) pruneAuditOwnershipLeaseFences(now time.Time) int {
	if s == nil {
		return 0
	}
	l := s.ownershipLeases()
	l.mu.Lock()
	defer l.mu.Unlock()
	pruned := 0
	for id, entry := range l.entries {
		if entry.fencedAt.IsZero() {
			continue
		}
		if now.Sub(entry.fencedAt) > auditOwnershipLeaseFenceTTL {
			delete(l.entries, id)
			pruned++
		}
	}
	return pruned
}

// validateEgressAuditBinding prevents a capability retained by a terminated or
// reassigned worker from continuing to append evidence under its old sandbox.
// Cluster placement is authoritative when enabled; standalone mode uses the
// local sandbox row. Incarnation and owner checks also fence failover races.
//
// The authoritative answer is leased (see the file comment): the check is now
// proportional to sandbox lifecycles, not to sandbox traffic.
func (s *Service) validateEgressAuditBinding(ctx context.Context, sandboxID, incarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if s == nil || sandboxID == "" || incarnationID == "" {
		return errAuditIngestBindingStale
	}
	now := time.Now()
	leases := s.ownershipLeases()
	if lease, ok, _ := leases.observe(sandboxID, now); ok {
		auditBindingLeaseHits.Add(1)
		return bindingVerdict(lease, incarnationID)
	}
	auditBindingLeaseMisses.Add(1)
	// Collapse concurrent refreshes for this sandbox into one. A flood of
	// records with an expired lease must not become a flood of reads.
	resolved, err, _ := leases.group.Do(sandboxID, func() (any, error) {
		// Re-check under the flight: a concurrent refresh may have just
		// installed a fresh lease.
		at := time.Now()
		if lease, ok, epoch := leases.observe(sandboxID, at); ok {
			return leaseResolution{lease: lease, epoch: epoch}, nil
		}
		// The epoch read with the miss is the lifecycle this resolve belongs
		// to; a boundary crossed while the read is in flight makes the answer
		// unusable, both for installing and for answering callers.
		_, _, epoch := leases.observe(sandboxID, at)
		lease, err := s.resolveAuditBinding(ctx, sandboxID)
		if err != nil {
			// Remembered briefly, as the error it is: the records in the
			// window answer 503 without a read of their own. A lifecycle
			// boundary replaces it with a fence, like any lease. Never the
			// caller's own end: a sender that hung up says nothing about
			// the cell, and remembering it would turn the sandbox's next
			// records into 503s for the window (#2073 review, round 2).
			if cerr := ctx.Err(); cerr == nil || !errors.Is(err, cerr) {
				leases.put(sandboxID, auditOwnershipLease{readErr: err, expiresAt: time.Now().Add(leases.errTTL), epoch: epoch}, time.Now())
			}
			return leaseResolution{}, err
		}
		lease.epoch = epoch
		leases.put(sandboxID, lease, time.Now())
		return leaseResolution{lease: lease, epoch: epoch}, nil
	})
	if err != nil {
		return err
	}
	res, _ := resolved.(leaseResolution)
	// Singleflight reuse is a second way to inherit a stale answer: a caller
	// that arrived after the boundary can be handed a flight that started
	// before it. Its answer is not used: the record is not accepted here,
	// and the next event re-resolves under the current lifecycle. But it is
	// not refused either (#2058). The record's dial may well have come
	// before the boundary, under a capability that was good then, and a
	// worker drops a refused record for good. errAuditIngestBindingRaced is
	// a 503: the worker spills the record, and the drain keeps it under its
	// capability, with an egress_unverified record, as for a failed read.
	if _, _, current := leases.observe(sandboxID, time.Now()); current != res.epoch {
		return errAuditIngestBindingRaced
	}
	return bindingVerdict(res.lease, incarnationID)
}

func bindingVerdict(lease auditOwnershipLease, incarnationID string) error {
	if lease.readErr != nil {
		return lease.readErr
	}
	if !lease.ownedBySelf || lease.incarnationID == "" || lease.incarnationID != incarnationID {
		return errAuditIngestBindingStale
	}
	return nil
}

// resolveAuditBinding reads the authoritative (owner, incarnation) pair. An
// unavailable authority is an error, never a lease: failing open here would
// let a fenced worker append for a full TTL.
func (s *Service) resolveAuditBinding(ctx context.Context, sandboxID string) (auditOwnershipLease, error) {
	expiresAt := time.Now().Add(s.ownershipLeases().ttl)
	if s.cfg.EnableCluster {
		c := s.Cluster()
		if c == nil {
			return auditOwnershipLease{}, errAuditIngestBindingStale
		}
		// Both reads run apart from the request: other records join this
		// resolve's single flight, so the first sender hanging up must not
		// fail them all (#2073 review, round 2).
		readCtx := context.WithoutCancel(ctx)
		// A sandbox this node made while cut off has no placement until it
		// registers, yet it is this node's and its egress is real: an open
		// journal row binds it to self, with the record's incarnation, so
		// none of its audit records is dropped meanwhile.
		if s.store != nil {
			jctx, cancel := context.WithTimeout(readCtx, auditBindingStoreReadTimeout)
			s.ownershipLeases().sawStoreRead(jctx)
			inc, held, err := s.store.OpenCutoffJournalIncarnation(jctx, sandboxID)
			cancel()
			if err != nil {
				return auditOwnershipLease{}, err
			}
			if held {
				return auditOwnershipLease{incarnationID: strings.TrimSpace(inc), ownedBySelf: true, expiresAt: expiresAt}, nil
			}
		}
		// In cluster mode the Noop is only ever New's stand-in: the daemon
		// attaches its real client, or exits, before it serves sandboxes,
		// but the ingest is already up. The Noop finds no placement, and
		// that is not an answer (#2058).
		if _, pending := c.(*cluster.Noop); pending {
			return auditOwnershipLease{}, errAuditIngestClusterPending
		}
		// A failed read is not an answer (#2054). An agent's PlacementOf
		// answers a timeout, a 5xx or a connection error with "not found",
		// which leased "not owned" here and dropped every record for the
		// lease's life: the ingest said 401, and a worker never retries a
		// 4xx. As an error it becomes a 503, and the worker spills the
		// record for the drain instead. The read keeps its own timeout, as
		// PlacementOf always had.
		p, ok, err := cluster.LookupPlacement(readCtx, c, sandboxID)
		if err != nil {
			return auditOwnershipLease{}, fmt.Errorf("egress audit binding: placement read: %w", err)
		}
		// An orphan has no active owner and therefore no legitimate worker. Do
		// not let a capability retained by the dead owner's process continue to
		// append after Raft has fenced that owner.
		if !ok {
			return auditOwnershipLease{expiresAt: expiresAt}, nil
		}
		owner := strings.TrimSpace(p.OwnerNodeID)
		self := strings.TrimSpace(c.SelfNodeID())
		return auditOwnershipLease{
			incarnationID: strings.TrimSpace(p.IncarnationID),
			// An orphan has a blank owner. Requiring both sides to be
			// non-empty keeps a node that has not learned its own id from
			// matching one.
			ownedBySelf: owner != "" && self != "" && owner == self,
			expiresAt:   expiresAt,
		}, nil
	}
	if s.store == nil {
		return auditOwnershipLease{}, errAuditIngestBindingStale
	}
	// Apart from the request, as in the cluster branch: other records join
	// this read's single flight, so the first sender hanging up must not
	// fail them all (#2073 review, round 2).
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditBindingStoreReadTimeout)
	defer cancel()
	s.ownershipLeases().sawStoreRead(readCtx)
	sandbox, err := s.store.Get(readCtx, sandboxID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// A deleted sandbox is a settled answer, so it is worth leasing:
			// a worker retrying a stale capability gets rejected without
			// re-reading the row each time.
			return auditOwnershipLease{expiresAt: expiresAt}, nil
		}
		return auditOwnershipLease{}, err
	}
	// Standalone has exactly one node, so a live local row is self-owned.
	return auditOwnershipLease{
		incarnationID: strings.TrimSpace(sandbox.AuditIncarnationID),
		ownedBySelf:   true,
		expiresAt:     expiresAt,
	}, nil
}

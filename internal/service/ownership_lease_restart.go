package service

import (
	"context"
	"errors"
	"expvar"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Starting a pod-mode sandbox again after its lease ended it (#2241).
//
// In pod mode a failover.policy=recreate sandbox's pod holds a lease its
// worker renews, and toolboxd ends the pod when it runs out
// (internal/runtime/kubepod lease.go). That is what lets the leader recreate
// the sandbox on another worker after its grace: the old copy has ended
// first. But the leader moves it only when it sees the worker dead for the
// whole grace, and on a remote cell only when it can confirm the death at
// all (the mass-death brake holds every node whose death it cannot hear).
// A worker cut off for longer than the lease and then back, before the
// grace or under the brake, still owns the sandbox, whose pod has ended.
// Nothing started it again: the die event recorded a crash, and the confirm
// that lifted the fence only thaws, which pod mode never needs. Every
// recreate-policy sandbox stayed stopped until someone started it, while a
// sandbox with no policy ran through the same cut.
//
// So the die event of a pod its lease ended (docker.DockerEvent.LeaseEnded)
// records ownership_lease_expired, not crashed, and so does reconcile for
// such a pod whose die the worker never saw, because its sandboxd was down
// longer than the lease (an upgrade, a crash loop: #2249,
// SandboxRuntimeState.LeaseEnded). Once a read proves
// again that this node still owns the sandbox, the worker starts it again
// through the ordinary start: a new pod from its kept spec, fresh from its
// image, as a recreate on another worker would have made it. Its status
// reason is then failover.
//
// It starts nothing that is not exactly that:
//   - only a row stopped with ownership_lease_expired, recreate policy, on
//     the kubepod engine, on a pod-mode worker with no lease file
//     (podLeaseRestartsOn). The same reason is on a sandbox the fence
//     stopped because nothing could freeze it (stopUnfenceable), which
//     stays stopped until someone starts it; that stop needs the lease
//     file, which pod mode refuses (config: kubepod.go), and a non-pod
//     sandbox is never a candidate here. A user's stop or pause of a
//     lease-stopped row replaces its reason (stopSandboxLocked,
//     PauseSandbox), and a crash never carries it, so restart on failure
//     (crashed, out_of_memory) and this never both start one stop;
//   - only on proof: the last authoritative read proved the placement still
//     names this node, is placed (not reserved for a move, orphaned or
//     being deleted) and is the row's lifetime (ownershipProven), the
//     proof is that lifetime's and recent (two thirds of a lease, as
//     requireFreshOwnership), and the sandbox is not fenced. A read that
//     does not prove it takes the proof away;
//   - under the sandbox's lifecycle boundary, after the row is read again,
//     so a stop, start or destroy that came first wins;
//   - not while the runtime says its instance still runs. The driver
//     makes the new pod only once the old one is gone from Kubernetes
//     (kubepod startPod), and gives it a lease only from this worker's
//     own live lease.
//
// The read only queues it: a restart runs on its own goroutine, never
// under the lease's action lock, which every read holds (lease/5 apart in
// pod mode). A pod create can wait minutes on an image pull; under that
// lock it would hold up every other pod's renewal and end them too. It
// takes the locks as a start call does: the action lock only inside its
// read, if it needs one, then the lifecycle lock, then what the start
// takes under it.
//
// One restart per sandbox at a time, and each try waits before the next
// (restartBackoff): a failed one, and a start too, so a pod whose lease
// keeps ending soon after each start waits longer each time (leaseTries).
// A started sandbox is no longer a candidate, so repeated confirms start it
// once. A daemon that restarts
// keeps the row's reason, and its first proven read starts it.

// podLeaseEndError is the last_error of a sandbox its pod lease ended.
const podLeaseEndError = "its pod ended itself: its worker could not reach the control plane to renew the sandbox's lease"

// systemActionLeaseRestart is the audit record of a lease restart.
const systemActionLeaseRestart = "failover.lease_restart"

var (
	// podLeaseEndsTotal counts sandboxes whose pod lease ended them.
	podLeaseEndsTotal = expvar.NewInt("aerolvm_cluster_pod_lease_ends_total")
	// podLeaseRestartsTotal counts lease restart attempts by result:
	// started, start_failed, not_owned (no recent proof, a moved or
	// orphaned placement, a fence), changed (no longer a lease stop: a
	// user stopped, started or paused it), deleted, pod_alive (the runtime
	// says its instance still runs) and busy (its lifecycle was held past
	// the attempt's time).
	podLeaseRestartsTotal = expvar.NewMap("aerolvm_cluster_pod_lease_restarts_total")
)

const (
	leaseRestartStarted     = "started"
	leaseRestartStartFailed = "start_failed"
	leaseRestartNotOwned    = "not_owned"
	leaseRestartChanged     = "changed"
	leaseRestartDeleted     = "deleted"
	leaseRestartPodAlive    = "pod_alive"
	leaseRestartBusy        = "busy"
)

// leaseProof is the last read that proved this node still owns one lifetime
// of a lease-stopped sandbox: when it was sent, and the lifetime.
type leaseProof struct {
	at          time.Time
	incarnation string
}

// podLeaseRestartsOn reports whether this node starts again the sandboxes
// its pod leases stopped: a pod-mode cluster worker (its pods follow its
// reads), never a node that writes the lease file, where the same reason
// means the fence stopped one it could not freeze.
func (s *Service) podLeaseRestartsOn() bool {
	return s.ownershipLeaseApplies() && s.podReads() && !s.ownershipLeaseFileOn()
}

// leaseRestarts is the single-flight and backoff state of lease restarts,
// by sandbox ID. In memory only: a restarted daemon tries each candidate at
// its first proven read. mu comes after ownership.mu when both are held
// (noteLeaseProofLocked prunes it), never before.
type leaseRestarts struct {
	mu       sync.Mutex
	inflight map[string]bool
	tries    map[string]*leaseTries
}

// leaseTries is one sandbox's run of restarts and the wait before its next.
// Every try counts, a start too, as restart on failure counts each crash: a
// pod whose lease keeps ending soon after each start (its renewals fail
// while the worker's reads succeed) waits longer each time, up to
// restartBackoffMax, rather than once a lease. The count starts over once
// a start has run restartResetAfter.
type leaseTries struct {
	n         int
	notBefore time.Time
	// started is when the last try started the sandbox; zero after a try
	// that failed.
	started time.Time
	// failing is whether the last try failed: a run of failures logs once.
	failing bool
}

// podLeaseEnds reports whether sb is a sandbox whose pod holds a lease: a
// pod-mode row with the recreate policy.
func podLeaseEnds(sb *models.Sandbox) bool {
	return isPodSandbox(sb) && sb.Failover != nil && sb.Failover.ShouldRecreate()
}

// podLeaseEndEvent reports whether event is the end of sb's pod by its
// lease: a die the kubepod driver marked, of a row whose pod holds one.
// Reconcile reads the same off a pod whose die the worker never saw
// (SandboxRuntimeState.LeaseEnded).
func podLeaseEndEvent(sb *models.Sandbox, event docker.DockerEvent) bool {
	return event.Action == "die" && event.LeaseEnded && podLeaseEnds(sb)
}

// podLeaseStopped reports whether sb is a sandbox its pod lease stopped and
// nobody has stopped, started or deleted since.
func podLeaseStopped(sb *models.Sandbox) bool {
	return sb != nil && sb.Status == models.SandboxStatusStopped &&
		sb.StatusReason == statusReasonOwnershipLeaseExpired && isPodSandbox(sb) &&
		sb.Failover != nil && sb.Failover.ShouldRecreate()
}

// noteLeaseProof records what one proven read says about rows' lease-stopped
// sandboxes: sent for each it proves this node still owns, and no proof for
// one it does not. It returns those it proved. The caller holds actionMu and
// s.ownership.mu.
func (s *Service) noteLeaseProofLocked(sent time.Time, rows []*models.Sandbox, placements map[string]cluster.Placement, self string) []string {
	var proved []string
	for _, sb := range rows {
		if !podLeaseStopped(sb) {
			delete(s.ownership.leaseProven, sb.ID)
			continue
		}
		p, ok := placements[sb.ID]
		if !ownershipProven(p, ok, self, sb) {
			delete(s.ownership.leaseProven, sb.ID)
			continue
		}
		if s.ownership.leaseProven == nil {
			s.ownership.leaseProven = map[string]leaseProof{}
		}
		inc := strings.TrimSpace(sb.AuditIncarnationID)
		if last, ok := s.ownership.leaseProven[sb.ID]; !ok || last.incarnation != inc || sent.After(last.at) {
			s.ownership.leaseProven[sb.ID] = leaseProof{at: sent, incarnation: inc}
		}
		proved = append(proved, sb.ID)
	}
	return proved
}

// forgetGoneLeaseRestartsLocked drops the proof, restart count and wait of
// each sandbox no longer among rows (destroyed, reaped), at every read, a
// read with no rows to send too. Absence needs no proof. Caller holds
// ownership.mu.
func (s *Service) forgetGoneLeaseRestartsLocked(rows []*models.Sandbox) {
	present := make(map[string]bool, len(rows))
	for _, sb := range rows {
		present[sb.ID] = true
	}
	for id := range s.ownership.leaseProven {
		if !present[id] {
			delete(s.ownership.leaseProven, id)
		}
	}
	r := &s.ownership.restarts
	r.mu.Lock()
	for id := range r.tries {
		if !present[id] {
			delete(r.tries, id)
		}
	}
	r.mu.Unlock()
}

// leaseRestartProven reports whether the last read still proves that this
// node owns the incarnation lifetime of id, recently enough for a start: as
// requireFreshOwnership, two thirds of a lease, so the next regular read
// lands before the lease runs out. A proof of another lifetime of the same
// ID (deleted and made again since) proves nothing. It sends no read, so it
// may run under a lifecycle lock.
func (s *Service) leaseRestartProven(id, incarnation string) bool {
	lease := cluster.OwnershipLease(s.cfg)
	s.ownership.mu.Lock()
	proof, ok := s.ownership.leaseProven[id]
	_, fenced := s.ownership.fenced[id]
	s.ownership.mu.Unlock()
	return ok && !fenced && proof.incarnation == strings.TrimSpace(incarnation) &&
		time.Since(proof.at) <= lease-lease/3
}

// startLeaseRestarts starts, in the background, a restart of each of ids
// that has none running and is not waiting out a failed one. It never
// blocks: the caller holds the lease's action lock.
func (s *Service) startLeaseRestarts(ids []string) {
	if len(ids) == 0 {
		return
	}
	now := time.Now()
	r := &s.ownership.restarts
	r.mu.Lock()
	var due []string
	for _, id := range ids {
		if t := r.tries[id]; r.inflight[id] || (t != nil && now.Before(t.notBefore)) {
			continue
		}
		if r.inflight == nil {
			r.inflight = map[string]bool{}
		}
		r.inflight[id] = true
		due = append(due, id)
	}
	r.mu.Unlock()
	s.ownership.mu.Lock()
	base, goFn := s.ownership.base, s.ownership.goRestart
	s.ownership.mu.Unlock()
	if base == nil {
		base = context.Background()
	}
	if goFn == nil {
		goFn = func(f func()) { go f() }
	}
	for _, id := range due {
		goFn(func() { s.runLeaseRestart(base, id) })
	}
}

// runLeaseRestart is one restart of id and its bookkeeping.
func (s *Service) runLeaseRestart(base context.Context, id string) {
	ctx, cancel := context.WithTimeout(withAuditSubsystem(base, auditSubsystemFailover), restartStartTimeout)
	defer cancel()
	result, err := s.restartLeaseEnded(ctx, id)
	podLeaseRestartsTotal.Add(result, 1)
	r := &s.ownership.restarts
	r.mu.Lock()
	delete(r.inflight, id)
	firstFailure := false
	switch result {
	case leaseRestartDeleted, leaseRestartChanged:
		// Gone, or no longer a stop of its lease (its user started or
		// stopped it): nothing is left to wait for.
		delete(r.tries, id)
	default:
		now := time.Now()
		t := r.tries[id]
		if t == nil {
			if r.tries == nil {
				r.tries = map[string]*leaseTries{}
			}
			t = &leaseTries{}
			r.tries[id] = t
		}
		if !t.started.IsZero() && now.Sub(t.started) >= restartResetAfter {
			t.n = 0
		}
		t.n++
		t.notBefore = now.Add(restartBackoff(t.n))
		t.started = time.Time{}
		if result == leaseRestartStarted {
			t.started = now
		}
		failed := result != leaseRestartStarted
		firstFailure = failed && !t.failing
		t.failing = failed
	}
	r.mu.Unlock()
	if s.logger == nil {
		return
	}
	switch result {
	case leaseRestartStarted:
		s.logger.Info("cluster: started a sandbox again that its pod lease ended; ownership is confirmed", "sandbox_id", id)
	case leaseRestartStartFailed, leaseRestartNotOwned, leaseRestartPodAlive, leaseRestartBusy:
		// One line for the first failure of a run, then quiet until a
		// try starts it: a later read tries it again. The error's text,
		// as the handler would print it: pod_alive has no error.
		if firstFailure {
			s.logger.Warn("cluster: could not start a sandbox again that its pod lease ended; a later read tries again",
				"sandbox_id", id, "result", result, "error", errText(err))
		}
	}
}

// restartLeaseEnded starts id again if it is still a sandbox its pod lease
// stopped and this node still owns, and says what it did.
func (s *Service) restartLeaseEnded(ctx context.Context, id string) (string, error) {
	sb, err := s.store.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return leaseRestartDeleted, nil
	}
	if err != nil {
		return leaseRestartStartFailed, err
	}
	if !podLeaseStopped(sb) {
		return leaseRestartChanged, nil
	}
	incarnation := sb.AuditIncarnationID
	// A read if the last one is not recent, before the lifecycle lock (a
	// read takes the lease's action lock, which comes first). From here on
	// every read covers the start (beginStartingRecreate), so the new pod
	// gets its first grant.
	done, err := s.requireOwnershipToStart(ctx, id, incarnation, sb.Failover)
	if err != nil {
		return leaseRestartNotOwned, err
	}
	defer done()
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return leaseRestartBusy, err
	}
	defer unlock()
	// Again under the boundary: a stop, pause, start or destroy that came
	// first wins, and so does a new lifetime of the same ID.
	sb, err = s.store.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return leaseRestartDeleted, nil
	}
	if err != nil {
		return leaseRestartStartFailed, err
	}
	if !podLeaseStopped(sb) || strings.TrimSpace(sb.AuditIncarnationID) != strings.TrimSpace(incarnation) {
		return leaseRestartChanged, nil
	}
	if !s.leaseRestartProven(id, incarnation) {
		return leaseRestartNotOwned, errors.New("no recent authoritative read proves this node still owns the sandbox")
	}
	// The pod must have ended. The driver never makes a second pod of the
	// same name, but a pod still running means the stop was not its end.
	rt, err := s.runtimeForSandbox(sb)
	if err != nil {
		return leaseRestartStartFailed, err
	}
	if st, err := rt.Inspect(ctx, s.runtimeRef(sb)); err == nil && st != nil && st.Status == models.SandboxStatusStarted {
		return leaseRestartPodAlive, nil
	}
	// The start writes its reason, failover, with the status. A failed one
	// leaves the row stopped with the lease's reason, for a later read.
	record := s.beginSystemActionReason(ctx, id, systemActionLeaseRestart, statusReasonOwnershipLeaseExpired)
	_, err = s.startSandboxLocked(ctx, id, startForLeaseRestart)
	record(err)
	if err != nil {
		return leaseRestartStartFailed, err
	}
	// The new pod's start event takes no lifecycle lock, and the kubepod
	// watch sees the pod run while the start still waits for it, so the
	// event can write started first, with no reason. The store writes a
	// reason only with the status change, so the start's failover is then
	// lost (lab run r12). Say it again while the row still runs, as restart
	// on failure does; a row stopped again since keeps that stop's reason.
	// Best effort: a lost reason costs a hint, not the sandbox.
	if _, err := s.store.SetStatusReasonIfStatus(ctx, id, models.SandboxStatusStarted, models.StatusReasonFailover, nil); err != nil && s.logger != nil {
		s.logger.Warn("cluster: the reason of a sandbox started again after its pod lease ended was not recorded", "sandbox_id", id, "error", err)
	}
	return leaseRestartStarted, nil
}

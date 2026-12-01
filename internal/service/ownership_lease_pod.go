package service

import (
	"context"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// PodLeaseEnd is what a pod-mode worker may grant sandbox id's pod (the
// kubepod lease fence, plans/security-gaps-m1-m4.md D17): the end of the
// ownership lease that this process's last authoritative read proved, on
// this process's clock. The pod's own toolboxd ends the sandbox when its
// lease runs out (cmd/toolboxd pod_lease.go), so a pod never runs past the
// lease the leader saw, which is what lets the leader recreate the sandbox
// elsewhere after its grace (ownership_lease.go says why that margin holds).
//
// It counts from read, never confirmed: confirmed also counts this
// process's start, which no read proved. So a restarted worker grants
// nothing until its first read succeeds, and a crash loop never extends a
// pod's lease, as the lease file never does (ownership_lease_file.go).
//
// false, with nothing to grant: not in cluster mode (no other node can be
// handed the sandbox, and pods there have no lease), no read has succeeded
// since this process started, or the sandbox is fenced (its lease ran out
// here, or it is being moved): its pod's lease then runs out too.
func (s *Service) PodLeaseEnd(id string) (time.Time, bool) {
	if !s.ownershipLeaseApplies() || s.OwnershipFenced(id) {
		return time.Time{}, false
	}
	s.ownership.mu.Lock()
	read := s.ownership.read
	s.ownership.mu.Unlock()
	if read.IsZero() {
		return time.Time{}, false
	}
	return read.Add(cluster.OwnershipLease(s.cfg)), true
}

// OnOwnershipRead registers fn to run after each authoritative read that
// proved this worker's lease: in pod mode, the kubepod driver's RenewNow,
// so each pod's lease moves with the read at once. Renewing on a timer of
// its own instead left the pod up to a third of a lease behind the worker
// (the two timers keep their offset for the life of the process), and one
// failed read then ended every fenced pod. fn must not block: it runs under
// the lease's action lock.
func (s *Service) OnOwnershipRead(fn func()) {
	s.ownership.mu.Lock()
	s.ownership.onRead = fn
	s.ownership.mu.Unlock()
}

// firstReadForPods reads at once when pods follow the reads
// (OnOwnershipRead), instead of a third of a lease after start: a restarted
// worker grants its pods nothing before a read, and they would wait out
// that third. Off the boot path (its own goroutine), and only in pod mode,
// so every other worker keeps its timing.
func (s *Service) firstReadForPods(ctx context.Context) {
	s.ownership.mu.Lock()
	on := s.ownership.onRead != nil
	s.ownership.mu.Unlock()
	if !on {
		return
	}
	timeout := max(cluster.OwnershipLease(s.cfg)/3, 10*time.Millisecond)
	go func() {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		_ = s.confirmOwnership(c, time.Now())
	}()
}

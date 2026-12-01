package service

import (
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

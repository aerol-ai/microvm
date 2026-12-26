package service

import (
	"context"
	"errors"
	"expvar"
	"log/slog"
	"math/rand/v2"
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

// podReads reports whether pods follow this worker's reads
// (OnOwnershipRead): pod mode in a cluster, the only place the hook is set.
func (s *Service) podReads() bool {
	s.ownership.mu.Lock()
	defer s.ownership.mu.Unlock()
	return s.ownership.onRead != nil
}

// How often a pod-mode worker reads its ownership. A failed read on the
// default install only delays a freeze, which a later read undoes. A
// fenced pod cannot be undone: its toolboxd ends the sandbox once the last
// read's lease runs out, so a pod lives through a control-plane outage
// only if a read lands before then. Here the reads come every lease/5 (3 s
// of a 15 s lease), each with a lease/5 timeout, and a failed one is tried
// again after lease/15 at most (1 s), not at the next third of a lease.
// The worst case is an outage that starts just before a read. When reads
// fail fast (a leader election, a server that is down or answers 503, the
// usual case) it is survived if it ends before
//
//	lease - lease/5 - lease/15 - lease/64 (the grant's clock margin)
//
// minus the read's own round trip: about 10.8 s of a 15 s lease. A server
// that takes the read and never answers costs that read its timeout first,
// so such an outage is survived up to about lease/5 less: 7.8 s. The
// default install's cadence (a read every third of a lease, each with that
// timeout) ended every fenced pod after about 5 s in the worst case: two
// reads in a row inside the outage. The cost is one leader read every
// lease/5 instead of lease/3, and only from a worker that holds a fenced pod
// or is making one: an idle worker sends none. A read slower than lease/5
// on a healthy network fails and is tried again, rather than holding the
// next one back.
const (
	podReadShare  = 5
	podRetryShare = 15
)

// podReadTimes is the cadence for a lease: the time between two reads that
// worked, the longest wait before trying a failed one again, and each
// read's timeout.
func podReadTimes(lease time.Duration) (every, retry, timeout time.Duration) {
	every = max(lease/podReadShare, 10*time.Millisecond)
	return every, max(lease/podRetryShare, 10*time.Millisecond), every
}

// nextPodRead is when the read after one sent at sent, which ended at done
// with err, goes out: every after the send, so the reads keep their pace
// whatever each takes; or, after a failure, at a random point of the second
// half of retry after it ended, so the workers of a cell that lost their
// leader together do not all ask the new one in the same instant. jitter
// is in [0, 1).
func nextPodRead(sent, done time.Time, err error, every, retry time.Duration, jitter float64) time.Time {
	if err != nil {
		half := retry / 2
		return done.Add(half + time.Duration(jitter*float64(half)))
	}
	return sent.Add(every)
}

// ownershipReadsSkipped counts a pod-mode worker's cadence reads that had
// nothing to send: no local sandbox to read and no create in flight
// (readOwnershipSent). Such a read proves nothing and moves no lease (V3).
// The v0.8.0 pod rehearsal could not tell a read that never went out from
// one that was lost; this tells them apart.
var ownershipReadsSkipped = expvar.NewInt("aerolvm_cluster_ownership_reads_skipped_total")

// podReadWarnEvery is how often a run of failed pod-mode reads is logged
// at WARN: its first failure, then at most this often. The others stay at
// DEBUG (readOwnership), as a failure every lease/15 would flood the log.
const podReadWarnEvery = time.Minute

// podReadRun is the pod read loop's run of failed reads, for its log. Only
// the loop's goroutine touches it.
type podReadRun struct {
	failed   int       // reads failed in this run
	since    time.Time // the run's first failed read was sent
	warnedAt time.Time // the run's last WARN
}

// note takes one read of the loop, sent at sent and done at now: whether
// it went out (read) and its error. The first failure of a run is a WARN,
// then one at most every podReadWarnEvery; a read that works after a run
// is one INFO line, and ends the run. A read with nothing to send is
// counted, and neither ends a run nor adds to it.
func (r *podReadRun) note(logger *slog.Logger, sent, now time.Time, read bool, err error) {
	switch {
	case err != nil:
		r.failed++
		if r.failed == 1 {
			r.since = sent
		}
		if r.failed == 1 || now.Sub(r.warnedAt) >= podReadWarnEvery {
			r.warnedAt = now
			msg := "cluster: ownership reads to the control plane are failing; pods end when the last read's lease runs out"
			if errors.Is(err, errOwnershipLocalList) {
				// No read went out: the fault is this node's store, and
				// the control plane may be fine.
				msg = "cluster: ownership reads cannot list this node's sandboxes, so none goes to the control plane; pods end when the last read's lease runs out"
			}
			if logger != nil {
				logger.Warn(msg, "failed", r.failed, "failing_for", now.Sub(r.since).Round(time.Second), "error", err)
			}
		}
	case !read:
		ownershipReadsSkipped.Add(1)
	case r.failed > 0:
		if logger != nil {
			logger.Info("cluster: ownership reads to the control plane recovered",
				"failed", r.failed, "failed_for", now.Sub(r.since).Round(time.Second))
		}
		*r = podReadRun{}
	}
}

// runPodOwnershipReads is a pod-mode worker's read loop, in place of the
// default install's timer: its first read as soon as the loop starts (a
// restarted worker grants its pods nothing before one, and would otherwise
// wait out a third of a lease), then the cadence above until ctx ends. Its
// own goroutine, off the boot path.
func (s *Service) runPodOwnershipReads(ctx context.Context) {
	every, retry, timeout := podReadTimes(cluster.OwnershipLease(s.cfg))
	var run podReadRun
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if ctx.Err() != nil {
			return
		}
		sent := time.Now()
		c, cancel := context.WithTimeout(ctx, timeout)
		_, read, err := s.readOwnershipSent(c, sent)
		cancel()
		if ctx.Err() != nil {
			// Shut down mid-read: that read's error is not a failure.
			return
		}
		done := time.Now()
		run.note(s.logger, sent, done, read, err)
		next := nextPodRead(sent, done, err, every, retry, rand.Float64())
		t.Reset(max(time.Until(next), 0))
	}
}

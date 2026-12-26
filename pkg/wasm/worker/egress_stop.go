package worker

import (
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// The stop drain (#2315). sandboxd stops a worker with SIGTERM and kills it
// workerStopGrace later (Supervisor.Stop). Before this, it killed at once,
// and every egress record still in memory went with the worker: the queue
// to the posters, posts the ingest had not answered, and records waiting
// for the spill writer. Nothing marked the loss.
//
// On SIGTERM the worker (stopWorker):
//
//  1. refuses every new connection, as a recorded denial
//     (NetMediator.refuseNewEgress), so none goes out unrecorded;
//  2. stops posting: a post could outlast the grace, and the spill file is
//     the record's durable path either way;
//  3. takes the records the posters hold (a post that went out is spilled
//     with posted set, so sandboxd keeps one copy if the post landed too)
//     and the records still queued for them;
//  4. asks the spill writer for its last write: it closes its queue, then
//     appends every queued record and the loss ledger in one batch, one
//     fsync. A record that comes after the queue closed is counted in that
//     ledger as worker_stopped.
//
// Then it exits. A worker with nothing to write writes nothing.

// workerEgressDraining is set when the worker stops: records go straight to
// the spill writer, and no new post goes out.
var workerEgressDraining atomic.Bool

// workerStopSettle bounds the drain's wait for a job between the queue and
// a poster's hold. That is a few instructions and one random read, never
// I/O. A job still there after it is counted as worker_stopped, under no
// sandbox (the drain cannot see it), so it is still on disk as a loss.
const workerStopSettle = 50 * time.Millisecond

// workerEgressHeld are the jobs the posters hold, from when one takes a job
// off the queue until it has posted it or handed it to the spill writer.
// The stop drain takes them, so a poster stuck in a post the ingest never
// answers costs the stop nothing.
var workerEgressHeld struct {
	mu   sync.Mutex
	jobs map[*heldEgressJob]struct{}
}

// heldEgressJob is one held job, and whether its post went out.
type heldEgressJob struct {
	job     egressAuditJob
	posting bool // under workerEgressHeld.mu
}

func holdWorkerEgress(job egressAuditJob) *heldEgressJob {
	h := &heldEgressJob{job: job}
	workerEgressHeld.mu.Lock()
	if workerEgressHeld.jobs == nil {
		workerEgressHeld.jobs = make(map[*heldEgressJob]struct{})
	}
	workerEgressHeld.jobs[h] = struct{}{}
	workerEgressHeld.mu.Unlock()
	return h
}

// markPosting records that the job's post is about to go out. false: the
// stop drain took the job first and spilled it as not posted, so the post
// must not go out; a posted copy the spill line does not mark could be kept
// twice.
func (h *heldEgressJob) markPosting() bool {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	if _, ok := workerEgressHeld.jobs[h]; !ok {
		return false
	}
	h.posting = true
	return true
}

// release ends the hold. false: the stop drain took the job and spilled
// it, and the poster does nothing more with it.
func (h *heldEgressJob) release() bool {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	_, ok := workerEgressHeld.jobs[h]
	delete(workerEgressHeld.jobs, h)
	return ok
}

// takeHeldWorkerEgress takes every held job from the posters.
func takeHeldWorkerEgress() []heldEgressJob {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	out := make([]heldEgressJob, 0, len(workerEgressHeld.jobs))
	for h := range workerEgressHeld.jobs {
		out = append(out, *h)
	}
	clear(workerEgressHeld.jobs)
	return out
}

// spillHeldWorkerEgress takes every held job and spills it, marked posted
// when its post went out.
func spillHeldWorkerEgress() {
	for _, h := range takeHeldWorkerEgress() {
		spillWorkerEgressJob(h.job, h.posting)
	}
}

// workerStopDrainStep, when set, runs in each drain round between the
// pending read and the take (tests: a poster that holds its job there).
var workerStopDrainStep func()

// spillWorkerEgressJob hands job to its spill writer without a post.
func spillWorkerEgressJob(job egressAuditJob, posted bool) {
	if !prepareWorkerEgressJob(&job) {
		return
	}
	job.spill.enqueueRecord(workerEgressRecord(job, posted))
}

// drainWorkerEgress is steps 2 to 4 above. The mediator refuses new
// connections already. It returns an error when the last write put
// neither the records nor their loss count on disk.
func drainWorkerEgress() error {
	spill := workerEgressSpill.Load()
	// The writer holds its batches from here, so the last write takes
	// everything in one append.
	spill.hold()
	workerEgressDraining.Store(true)
	settle := time.Now().Add(workerStopSettle)
	q := workerEgressQ
	for {
		// pending first, then the take. A poster holds its job before it
		// lowers pending, so once this read sees 0, every job a poster took
		// is held already, and the take below gets it. Taken the other way
		// round, a job held between the take and the read was missed: the
		// read saw 0 and the drain ended with the job still held.
		var left int64
		if q != nil {
			left = q.pending.Load()
		}
		if step := workerStopDrainStep; step != nil {
			step()
		}
		spillHeldWorkerEgress()
		if q != nil {
			for drained := false; !drained; {
				select {
				case job := <-q.ch:
					q.pending.Add(-1)
					spillWorkerEgressJob(job, false)
				default:
					drained = true
				}
			}
		}
		if left <= 0 {
			break
		}
		if time.Now().After(settle) {
			// Still not held: counted, under no sandbox. The take after the
			// read gets a job held in between, which is then both written
			// and counted: the count is an upper bound, never short.
			n := q.pending.Load()
			spillHeldWorkerEgress()
			if n > 0 {
				spill.noteLoss("", "", auditlog.LossWorkerStopped, n)
			}
			break
		}
		time.Sleep(50 * time.Microsecond)
	}
	return spill.finish()
}

// hold makes the writer stop writing batches of its own: what reaches its
// queue from now waits for the last write. A batch already in hand is
// written.
func (s *workerEgressSpiller) hold() {
	if s == nil {
		return
	}
	s.holding.Store(true)
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// finish asks the writer for its last write and waits for it. A spiller
// whose writer never started, or was parked (Close), writes here. Only
// the first call writes; after it the worker exits.
func (s *workerEgressSpiller) finish() error {
	if s == nil {
		return nil
	}
	var res chan error
	s.finishOnce.Do(func() {
		res = make(chan error, 1)
		if s.done == nil {
			res <- s.writeFinal()
			return
		}
		s.finishing <- res
		close(s.wake)
	})
	if res == nil {
		return nil
	}
	select {
	case err := <-res:
		return err
	case <-s.done:
		// The writer answers before it returns, so an answer is there
		// now if it took the request.
		select {
		case err := <-res:
			return err
		default:
		}
		return s.writeFinal()
	}
}

// writeFinal is the last write. It closes the queue, then appends what is
// queued and what the ledger owes, the ledger last so it counts what came
// after the close. If the append fails, the records are owed as
// spill_write_failed and a second, small append carries the markers alone:
// the loss is then on disk with its count. It returns an error only when
// neither append landed.
func (s *workerEgressSpiller) writeFinal() error {
	s.intake.Lock()
	s.cut = true
	s.intake.Unlock()
	recs := s.heldBack
	s.heldBack = nil
	for drained := false; !drained; {
		select {
		case rec := <-s.ch:
			recs = append(recs, rec)
		default:
			drained = true
		}
	}
	owed := s.takeOwed()
	batch := append(s.lossMarkers(owed, time.Now().UTC(), len(recs)), recs...)
	if len(batch) == 0 {
		return nil
	}
	err := s.file.AppendRecords(batch)
	if err == nil {
		s.wroteBatch(len(owed))
		return nil
	}
	s.failedAppend(err, owed, recs)
	if len(recs) == 0 {
		// The markers alone did not fit: a second try would not either.
		return err
	}
	owed = s.takeOwed()
	if err2 := s.file.AppendRecords(s.lossMarkers(owed, time.Now().UTC(), 0)); err2 != nil {
		s.failedAppend(err2, owed, nil)
		return errors.Join(err, err2)
	}
	s.wroteBatch(len(owed))
	slog.Warn("wasm worker stop: the last egress audit write failed; its records are counted in loss markers",
		"err", err, "records", len(recs))
	return nil
}

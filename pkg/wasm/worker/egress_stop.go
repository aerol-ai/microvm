package worker

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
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
//     (NetMediator.refuseNewEgress), so none goes out unrecorded. It cuts
//     the dials already under way and waits up to workerStopDialWait for
//     each to come back refused and recorded; one still out then is
//     counted as worker_stopped and records nothing later;
//  2. stops posting: a new post could outlast the grace, and the spill
//     file is the record's durable path either way;
//  3. takes the records still queued for the posters, and the ones a
//     poster holds but has not posted yet;
//  4. lets the posts already out finish, up to StopPostWait after
//     the drain began. A post answered 2xx is done: its record is in the
//     chain and is not spilled. A post still out then is spilled, marked
//     posted, and sandboxd keeps one copy if it lands too: its ingest
//     keeps the key of every post it writes egressPostLate or more after
//     the worker sent it (internal/service), and egressPostLate is half
//     this wait. Unless the ingest's answer took more than that half to
//     come back: then the record is written twice, never lost;
//  5. asks the spill writer for its last write: it closes its queue, then
//     appends every queued record and the loss ledger, in chunks under
//     the file's cap, and the ledger again until nothing is owed. Once the
//     queue is closed, whatever would make a new record (a dial, a denial
//     on an open connection) waits for the exit instead
//     (waitForWorkerExit): it never completes, so it leaves nothing to
//     record.
//
// Then it exits. A worker with nothing to write writes nothing.
//
// All along, a worker with a spill folder of its own keeps one empty stop
// file in it (markStop, #2057): auditlog.WorkerStopDraining from the
// start, WorkerStopWriting from the first append of step 5, and
// WorkerStopDone once the last write landed. sandboxd reads it when the
// worker has exited, so a worker it had to kill after its last write
// landed gets no mark, and one it killed during that write gets
// worker_killed_writing (Supervisor.Stop). A worker with no spill folder
// that drops records in the drain exits workerStopUnwritten, so sandboxd
// marks it too.

// workerEgressDraining is set when the worker stops: records go straight to
// the spill writer, and no new post goes out.
var workerEgressDraining atomic.Bool

// workerStopSettle bounds the drain's wait for a job between the queue and
// a poster's hold. That is a few instructions and one random read, never
// I/O. A job still there after it is counted as worker_stopped, under no
// sandbox (the drain cannot see it), so it is still on disk as a loss.
const workerStopSettle = 50 * time.Millisecond

// StopPostWait is how long, from the start of the stop drain, the posts
// already out get to finish (step 4 above). It is about 100 ms of the
// 250 ms grace: the rest is for the last write's fsync. A post on a healthy
// ingest is answered in a few ms. sandboxd's ingest keys every post it
// writes half this or more after its send (egressPostLate), so a post the
// drain spills as posted has a key there: it was sent before the drain
// began and had no answer this long after. Half, not all: the answer
// still has to reach the worker after the ingest wrote the record. One
// whose answer took longer than the other half is written twice, never
// lost.
const StopPostWait = 100 * time.Millisecond

// workerStopClock is the clock a post's send time and the stop drain's
// start read. Their order against workerEgressDraining is what makes the
// drain's wait a lower bound on how long a post it spills was out. Tests
// stand it in to check that order.
var workerStopClock = time.Now

// workerStopFinalRounds bounds the last write's rounds for the ledger
// (writeFinal): a count that came in during an append is written in the
// next. Once the queue is closed nothing makes a new record, so a second
// round is rare and a fourth would mean something still counts: the last
// write then reports an error (exit status 4). A var for tests.
var workerStopFinalRounds = 3

// workerEgressFinalChunk is the most records one append of the last write
// takes. The spill file has a cap (auditlog.WorkerSpillMaxBytes): a write
// past it is refused whole, so the last write goes in chunks, and only the
// chunks the file cannot take are lost (and counted). A chunk is a few
// hundred KB; the queue holds at most workerEgressSpillQueue records, so a
// last write is a few appends at most. A var for tests.
var workerEgressFinalChunk = 1024

// waitForWorkerExit is what a record that comes after the last write
// closed the queue does: it waits for the worker's exit, which follows at
// once. Its caller is the dial, or the connection write, that made the
// record, so that dial or write never completes: no connection opens and
// no byte leaves after the last write, and there is nothing to record. A
// count in memory instead would be lost with the exit. Tests stand it in.
var waitForWorkerExit = func() { select {} }

// workerEgressHeld are the jobs the posters hold, from when one takes a job
// off the queue until it has posted it or handed it to the spill writer.
// The stop drain takes them, so a poster stuck in a post the ingest never
// answers costs the stop nothing.
var workerEgressHeld struct {
	mu   sync.Mutex
	jobs map[*heldEgressJob]struct{}
	// idle, when set, is closed by the next release of a job whose post
	// was out: the stop drain waits on it (awaitWorkerEgressPosts).
	idle chan struct{}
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

// release ends the hold. rec, when not nil, is the record's spill line:
// it goes to its spill writer before the hold ends, under the same lock,
// so once the stop drain sees the job gone, the record is in the writer's
// queue and the last write takes it. Queued after the lock, it could reach
// the queue after the last write closed it. false: the stop drain took the
// job and spilled it, and the poster does nothing more with it.
//
// Lock order: workerEgressHeld.mu, then the writer's intake. The last
// write takes the intake alone.
func (h *heldEgressJob) release(rec *workerEgressSpillRecord) bool {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	if _, ok := workerEgressHeld.jobs[h]; !ok {
		return false
	}
	if rec != nil {
		h.job.spill.enqueueRecord(*rec)
	}
	delete(workerEgressHeld.jobs, h)
	if h.posting && workerEgressHeld.idle != nil {
		close(workerEgressHeld.idle)
		workerEgressHeld.idle = nil
	}
	return true
}

// takeHeldWorkerEgress takes the held jobs from the posters: all of them,
// or only those whose post is not out.
func takeHeldWorkerEgress(all bool) []heldEgressJob {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	out := make([]heldEgressJob, 0, len(workerEgressHeld.jobs))
	for h := range workerEgressHeld.jobs {
		if h.posting && !all {
			continue
		}
		out = append(out, *h)
		delete(workerEgressHeld.jobs, h)
	}
	return out
}

// spillHeldWorkerEgress takes held jobs (takeHeldWorkerEgress) and spills
// them, marked posted when their post went out.
func spillHeldWorkerEgress(all bool) {
	for _, h := range takeHeldWorkerEgress(all) {
		spillWorkerEgressJob(h.job, h.posting)
	}
}

// awaitWorkerEgressPosts waits until no held job's post is out, or until
// deadline.
func awaitWorkerEgressPosts(deadline time.Time) {
	for {
		workerEgressHeld.mu.Lock()
		out := false
		for h := range workerEgressHeld.jobs {
			if h.posting {
				out = true
				break
			}
		}
		if !out {
			workerEgressHeld.mu.Unlock()
			return
		}
		idle := make(chan struct{})
		workerEgressHeld.idle = idle
		workerEgressHeld.mu.Unlock()
		wait := time.Until(deadline)
		if wait <= 0 {
			return
		}
		t := time.NewTimer(wait)
		select {
		case <-idle:
			t.Stop()
		case <-t.C:
			return
		}
	}
}

// workerStopDrainStep, when set, runs in each drain round between the
// pending read and the take (tests: a poster that holds its job there).
var workerStopDrainStep func()

// workerStopPostsAwaited, when set, runs once the drain's wait for the
// posts out (step 4) is over, before the last take and the last write
// (tests). StopPostWait and workerStopSettle bound the drain up to here.
// Nothing bounds the last write's fsync but the rest of the grace, so a
// test that timed the whole drain also timed the disk, and failed on a
// busy runner (#2450).
var workerStopPostsAwaited func()

// spillWorkerEgressJob hands job to its spill writer without a post.
func spillWorkerEgressJob(job egressAuditJob, posted bool) {
	if !prepareWorkerEgressJob(&job) {
		return
	}
	job.spill.enqueueRecord(workerEgressRecord(job, posted))
}

// drainWorkerEgress is steps 2 to 5 above. The mediator refuses new
// connections already. It returns an error when the last write put
// neither the records nor their loss count on disk.
func drainWorkerEgress() error {
	spill := workerEgressSpill.Load()
	spill.markStop(auditlog.WorkerStopDraining)
	// A worker with no spill folder drops what it holds here. It has no
	// file to count the loss in, so it says so with its exit status
	// (#2057): sandboxd marks a gap for it.
	droppedBefore := workerEgressDropped.Load()
	// The writer holds its batches from here, so the last write takes
	// everything.
	spill.hold()
	workerEgressDraining.Store(true)
	// After the store: a poster that saw draining unset read its post's
	// send time before (postOrSpillQueued), so every post out was sent
	// before start, and the wait below is a lower bound on how long it
	// was out.
	start := workerStopClock()
	settle := start.Add(workerStopSettle)
	q := workerEgressQ
	for {
		// pending first, then the take. A poster holds its job before it
		// lowers pending, so once this read sees 0, every job a poster took
		// is held already, and the take below gets it. Taken the other way
		// round, a job held between the take and the read was missed: the
		// read saw 0 and the drain ended with the job still held.
		//
		// The take leaves a job whose post is out (step 4). A post goes
		// out only after its poster saw draining unset and marked it,
		// under the lock this take holds: so every post that is out was
		// marked before the first take, right after draining was set, and
		// a job held after it sees draining and is not posted.
		var left int64
		if q != nil {
			left = q.pending.Load()
		}
		if step := workerStopDrainStep; step != nil {
			step()
		}
		spillHeldWorkerEgress(false)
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
			spillHeldWorkerEgress(false)
			if n > 0 {
				spill.noteLoss("", "", auditlog.LossWorkerStopped, n)
			}
			break
		}
		time.Sleep(50 * time.Microsecond)
	}
	awaitWorkerEgressPosts(start.Add(StopPostWait))
	if done := workerStopPostsAwaited; done != nil {
		done()
	}
	// Still out: spilled, marked posted. A poster's answer after this
	// finds its job gone (release) and does nothing more.
	spillHeldWorkerEgress(true)
	if err := spill.finish(); err != nil {
		return err
	}
	if spill == nil && workerEgressDropped.Load() > droppedBefore {
		return errStopDropped
	}
	// Only now: every append of the last write landed, so sandboxd needs
	// no mark for this worker, even if it kills it before it exits.
	spill.markStop(auditlog.WorkerStopDone)
	return nil
}

// errStopDropped: the worker had no spill folder, and dropped records it
// held when it stopped.
var errStopDropped = errors.New("no spill folder: records held at the stop were dropped")

// workerOwnsSpillFolder reports whether the spill folder is this worker's
// alone, which a stop file needs: sandboxd reads one per folder. A worker
// that dropped its privileges got one (privateSpill, or the root helper's
// in privilege mode split); one kept root spills into the folder all such
// workers share. A var so tests can stand in a dropped worker.
var workerOwnsSpillFolder = workerConfined

// markStop moves the worker's stop file on to name: it makes the file at
// the first step and renames it after. Best effort: a step that fails
// leaves sandboxd an earlier step or none, and stops the later ones. An
// earlier step can only add a mark (sandboxd's stopEndOf), and none is
// read as a worker from before the stop file, as it was then.
func (s *workerEgressSpiller) markStop(name string) {
	if s == nil || s.dir == "" || !workerOwnsSpillFolder() {
		return
	}
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if s.stopBroken || s.stopAt == name {
		return
	}
	to := filepath.Join(s.dir, name)
	var err error
	if s.stopAt == "" {
		mode := s.file.Mode
		if mode == 0 {
			mode = 0o600
		}
		var f *os.File
		if f, err = os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode); err == nil {
			err = f.Close()
		}
	} else {
		err = os.Rename(filepath.Join(s.dir, s.stopAt), to)
	}
	if err != nil {
		s.stopBroken = true
		slog.Warn("wasm worker stop: could not keep the stop file; sandboxd reads an earlier step", "file", name, "err", err)
		return
	}
	s.stopAt = name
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
// queued, in chunks of at most workerEgressFinalChunk records, the first
// with the markers for what the ledger owes. A chunk the file does not
// take is lost with every chunk after it: their records are owed as
// spill_write_failed (failedAppend). Then it appends the markers for what
// is owed, round after round, until nothing is: a failed chunk's count, or
// one that came in during an append. So the loss is on disk with its
// count. It returns an error when a count could not be written.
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
	var failed error
	lost := 0
	for first := true; len(recs) > 0; first = false {
		var owed []owedLoss
		if first {
			owed = s.takeOwed()
		}
		n := min(len(recs), workerEgressFinalChunk)
		s.markStop(auditlog.WorkerStopWriting)
		if err := s.file.AppendRecords(append(s.lossMarkers(owed, time.Now().UTC(), n), recs[:n]...)); err != nil {
			s.failedAppend(err, owed, recs)
			failed, lost = err, len(recs)
			break
		}
		s.wroteBatch(len(owed))
		recs = recs[n:]
	}
	for round := 0; ; round++ {
		owed := s.takeOwed()
		if len(owed) == 0 {
			break
		}
		if round == workerStopFinalRounds {
			return errors.Join(failed, errStillOwed)
		}
		s.markStop(auditlog.WorkerStopWriting)
		if err := s.file.AppendRecords(s.lossMarkers(owed, time.Now().UTC(), 0)); err != nil {
			s.failedAppend(err, owed, nil)
			return errors.Join(failed, err)
		}
		s.wroteBatch(len(owed))
	}
	if failed != nil {
		slog.Warn("wasm worker stop: the last egress audit write failed; its records are counted in loss markers",
			"err", failed, "records", lost)
	}
	return nil
}

// errStillOwed: the last write's rounds ran out with a count still owed.
var errStillOwed = errors.New("loss counts still coming in after the last write's rounds")

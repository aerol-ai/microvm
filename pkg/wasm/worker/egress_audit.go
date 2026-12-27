package worker

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

// Worker subprocesses cannot call internal/service.emitEgressAudit. They POST
// egress events to the daemon's loopback audit ingest
// (SB_AUDIT_INGEST_PORT + per-sandbox capability). Workers never write
// secrets.jsonl or its tip. When IPC is unavailable they append to the audit
// directory's shared spill file (auditlog.SpillFile — the same writer, lock
// and format the daemon's own sink uses) for the daemon's drain path.
//
// Nothing here runs on a sandbox's dial path except a non-blocking channel
// send. A full queue costs a counter, one short lock to note whose record it
// was, and a kick; a full spill queue costs the same. The spill file is written by exactly one goroutine, in batches,
// one flock and one fsync per batch, with backoff when the disk misbehaves —
// so audit backpressure can slow evidence down, but it can never stall a
// tenant's egress, and one tenant's burst can never hold the audit lock
// against another's.

const (
	workerEgressSpillFile  = auditlog.SpillFileName
	workerEgressWorkers    = 8
	workerEgressQueue      = 1024
	workerEgressIngestPath = "/internal/audit/egress"
	workerEgressCapHdr     = "X-Aerol-Audit-Capability"
	// workerEgressSpillHdr tells the ingest whether this worker spills a
	// record it answers 5xx ("1") or drops it ("0"), so the ingest counts
	// only real losses (internal/service auditIngestUnverifiedLostTotal).
	workerEgressSpillHdr = "X-Aerol-Audit-Spill"
	// workerEgressEventIDHdr carries the record's event id. A post can
	// time out here and still reach the ingest; the record then also goes
	// to the spill with the same id, so sandboxd keeps one copy (#2290).
	workerEgressEventIDHdr = "X-Aerol-Audit-Event-Id"
	// workerEgressSentHdr is when the post was sent (Unix microseconds),
	// so the ingest can tell a post this worker may have given up on.
	workerEgressSentHdr = "X-Aerol-Audit-Sent"
	// workerEgressIngestRetry is how long records go straight to the spill
	// after a post the ingest never answered. A worker that outlives a
	// sandboxd restart keeps the old port (SB_AUDIT_INGEST_PORT=0 picks a
	// new one each start), and the worker fence drops packets to it, so
	// each post would wait out the client's timeout: 8 posters would pass
	// about 4 records a second, and the rest would overflow into gaps.
	workerEgressIngestRetry = 5 * time.Second
	// workerEgressSpillQueue is how many IPC-failed events may wait for the
	// spill writer before they are counted as dropped (and reported by the
	// next loss marker for their sandbox). Sized for a daemon restart, not an outage: an
	// outage is what the marker is for.
	workerEgressSpillQueue = 4096
	// workerEgressSpillBatch bounds one group-committed append.
	workerEgressSpillBatch      = 256
	workerEgressSpillBackoffMin = time.Second
	workerEgressSpillBackoffMax = 30 * time.Second
	// workerEgressOwedMax bounds the sandboxes the loss ledger names at once.
	// A worker serves one sandbox, or one owner's on a resident host; past
	// this a loss is still counted, in a marker that names no sandbox.
	workerEgressOwedMax = 1024
)

type workerEgressAuditEvent = auditlog.Event

// workerEgressSpillRecord is what actually hits the spill file: the event
// plus the capability the daemon would have verified on the ingest header.
// Without it the daemon's drain has no way to tell this worker's record from
// a forged one and chains it as a gap.
type workerEgressSpillRecord = auditlog.SpillRecord

type egressAuditJob struct {
	port, capability, node                     string
	spill                                      *workerEgressSpiller
	sandboxID, incarnationID, network, address string
	eventTime                                  time.Time
	// deniedReason marks a policy denial (H5); empty for a connection made.
	deniedReason string
	// eventID is the record's id: the post's header and the spill line
	// carry the same one. postOrSpillWorkerEgress makes it, once.
	eventID string
}

type egressAuditBinding struct {
	capability    string
	incarnationID string
}

type egressAuditBindingResolver func(sandboxID string) (egressAuditBinding, bool)

var (
	workerEgressOnce    sync.Once
	workerEgressQ       *egressQueue
	workerEgressDropped atomic.Int64
	workerEgressIPCFail = expvar.NewInt("aerolvm_wasm_egress_audit_ipc_fail_total")
	workerEgressHTTP    = &http.Client{Timeout: 2 * time.Second}
	// workerEgressIngestDown is the ingest port that last failed to answer
	// and when a post may try it again (workerEgressIngestRetry); nil: none.
	workerEgressIngestDown atomic.Pointer[ingestDown]
	// workerEgressIngestSkipped counts records spilled without a post while
	// the ingest was down.
	workerEgressIngestSkipped = expvar.NewInt("aerolvm_wasm_egress_audit_ingest_skipped_total")
	// workerEgressSpill is the installed spill writer; the dial-path overflow
	// branch only needs it to count.
	workerEgressSpill atomic.Pointer[workerEgressSpiller]
	// workerEgressGapMarkers counts coalesced markers written (not drops).
	workerEgressGapMarkers   = expvar.NewInt("aerolvm_wasm_egress_audit_gap_markers_total")
	workerEgressSpillBatches = expvar.NewInt("aerolvm_wasm_egress_audit_spill_batches_total")
	workerEgressSpillFail    = expvar.NewInt("aerolvm_wasm_egress_audit_spill_fail_total")
	// workerEgressSpillFull counts batches held back because the spill file
	// was at its cap (auditlog.WorkerSpillMaxBytes). Their records are drops,
	// owed like a failed write's: under each sandbox as spill_write_failed,
	// written as loss markers once the drain has taken the file. This
	// counter, not the reason, tells a full file from a failed write.
	workerEgressSpillFull = expvar.NewInt("aerolvm_wasm_egress_audit_spill_full_total")
	// workerEgressThrottled counts records the daemon refused under the
	// sandbox's egress evidence budget (429). They are not spilled: the daemon
	// already owes them to the sandbox's coalesced rate_limited record, and
	// the spill file is a path into the log, not around the budget.
	workerEgressThrottled = expvar.NewInt("aerolvm_wasm_egress_audit_throttled_total")
	// workerEgressRejected counts records the daemon refused on identity or
	// shape (4xx other than 429: a stale or forged capability, a bad body).
	// They are not spilled either: the spill file exists for a daemon that is
	// unreachable, not for a daemon that already said no.
	workerEgressRejected = expvar.NewInt("aerolvm_wasm_egress_audit_rejected_total")
)

// installDefaultEgressObserver wires destination attribution when
// SB_EGRESS_ATTRIBUTION_ENABLED is unset/true. Prefers SB_AUDIT_INGEST_PORT
// and always carries the spill writer as the durable fallback when IPC is
// unavailable or temporarily fails.
func installDefaultEgressObserver(m *NetMediator, resolvers ...egressAuditBindingResolver) {
	if m == nil || !envBoolDefaultTrue("SB_EGRESS_ATTRIBUTION_ENABLED") {
		return
	}
	port := strings.TrimSpace(os.Getenv("SB_AUDIT_INGEST_PORT"))
	var resolve egressAuditBindingResolver
	if len(resolvers) > 0 {
		resolve = resolvers[0]
	}
	spillDir := workerEgressSpillDir()
	if port == "" && spillDir == "" {
		return
	}
	node := strings.TrimSpace(os.Getenv("SB_NODE_ID"))
	spill := newWorkerEgressSpiller(spillDir, node)
	if spill != nil {
		spill.start()
	}
	workerEgressSpill.Store(spill)
	ensureWorkerEgressPool()
	enqueue := func(sandboxID, network, address, deniedReason string) {
		binding := egressAuditBinding{}
		if resolve != nil {
			binding, _ = resolve(sandboxID)
		}
		job := egressAuditJob{
			port: port, capability: binding.capability, spill: spill, node: node,
			sandboxID: sandboxID, incarnationID: binding.incarnationID, network: network, address: address,
			eventTime: time.Now().UTC(), deniedReason: deniedReason,
		}
		sendWorkerEgress(workerEgressQ, job)
	}
	m.SetEgressObserver(func(sandboxID, network, address string) { enqueue(sandboxID, network, address, "") })
	m.SetEgressDenialObserver(enqueue)
}

// sendWorkerEgress queues job for the posters without blocking the dial,
// or counts it lost to its own sandbox when the queue is full.
func sendWorkerEgress(q *egressQueue, job egressAuditJob) {
	// Counted before the draining check and the send, so the stop drain
	// sees the job from here until a poster holds it. A drain sets draining
	// before it reads pending: so either it counts this job, or this send
	// sees draining and spills the record itself.
	q.pending.Add(1)
	if workerEgressDraining.Load() {
		// The worker is stopping (#2315): no poster hop and no post. The
		// record goes to the spill writer, whose last write takes it.
		q.pending.Add(-1)
		spillWorkerEgressJob(job, false)
		return
	}
	select {
	case q.ch <- job:
	default:
		// Counted before pending drops: a stop drain that sees pending at
		// 0 then knows the count is in the ledger, and its last write
		// takes it.
		noteWorkerEgressOverflow(job.sandboxID, job.capability)
		q.pending.Add(-1)
	}
}

// egressQueue is the posters' queue. pending counts its jobs that no
// poster holds yet: in the channel, or just taken off it. A poster takes a
// job off the channel before it can hold it, so the channel and the holds
// alone can miss one; the stop drain waits for pending instead.
type egressQueue struct {
	ch      chan egressAuditJob
	pending atomic.Int64
}

func newEgressQueue(n int) *egressQueue { return &egressQueue{ch: make(chan egressAuditJob, n)} }

// noteWorkerEgressOverflow is the entire dial-path cost of a full queue: a
// counter, one short lock to add the record to its sandbox's loss, and a
// non-blocking kick. The spill writer turns the loss into one marker per
// sandbox, with that sandbox's capability, so the drain can file it under
// the sandbox (#2290).
func noteWorkerEgressOverflow(sandboxID, capability string) {
	workerEgressSpill.Load().noteLoss(sandboxID, capability, auditlog.LossOverflow, 1)
}

func ensureWorkerEgressPool() {
	workerEgressOnce.Do(func() {
		q := newEgressQueue(workerEgressQueue)
		workerEgressQ = q
		for i := 0; i < workerEgressWorkers; i++ {
			go func() {
				for job := range q.ch {
					postOrSpillQueued(job, q)
				}
			}()
		}
	})
}

// workerEgressSpillDir is where this worker spills: the folder sandboxd
// named, as the worker reaches it after dropping its privileges
// (openWorkerDirs).
func workerEgressSpillDir() string {
	if via := spillDirOverride.Load(); via != nil {
		return *via
	}
	return strings.TrimSpace(os.Getenv("SB_AUDIT_SPILL_DIR"))
}

// prepareWorkerEgressJob gives job its time and event id, once. false: the
// job names no sandbox or destination, and is not sent.
func prepareWorkerEgressJob(job *egressAuditJob) bool {
	if strings.TrimSpace(job.sandboxID) == "" || strings.TrimSpace(job.address) == "" {
		return false
	}
	if job.eventTime.IsZero() {
		job.eventTime = time.Now().UTC()
	}
	if job.eventID == "" {
		// Made here, not on the dial path: one random read per record,
		// and only for a record that is sent.
		job.eventID = auditlog.NewEventID(job.node)
	}
	return true
}

func postOrSpillWorkerEgress(job egressAuditJob) { postOrSpillQueued(job, nil) }

// postOrSpillQueued posts or spills job. q: the queue a poster took it
// off, where it stops being pending once it is held.
func postOrSpillQueued(job egressAuditJob, q *egressQueue) {
	ok := prepareWorkerEgressJob(&job)
	var held *heldEgressJob
	if ok {
		// Held with its event id: a record the stop drain spills as
		// posted must carry the id its post did.
		held = holdWorkerEgress(job)
	}
	if q != nil {
		q.pending.Add(-1)
	}
	if !ok {
		return
	}
	// posted: a post went out and got no answer. It may still reach the
	// ingest, so the spill line says so, and sandboxd keeps its id.
	posted := false
	post := job.port != "" && job.capability != ""
	// The send time is read before the draining check: a post that goes
	// out then was sent before the stop drain began (its start is read
	// after draining is set), so the drain's wait for it is a lower bound
	// on how long it was out. sandboxd keeps the key of a post written
	// egressPostLate after this time (internal/service).
	sent := workerStopClock()
	if post && workerEgressDraining.Load() {
		// Stopping (#2315): a post now could outlast the stop. The record
		// goes to the spill writer's last write instead.
		post = false
	}
	if post && job.spill != nil && !workerEgressIngestUp(job.port, workerEgressNow()) {
		// A worker with no spill folder keeps trying each post: it can
		// only drop the record, and the ingest may be back on that port.
		workerEgressIngestSkipped.Add(1)
		post = false
	}
	if post {
		if !held.markPosting() {
			// The stop drain took the job first and spilled it, not
			// posted: a post now would be a copy sandboxd keeps twice.
			return
		}
		err := postWorkerEgressAudit(job, sent)
		var status statusError
		rejected := err != nil && errors.As(err, &status) && status >= http.StatusBadRequest && status < http.StatusInternalServerError
		// No answer at all: the ingest is gone, or on another port. A 5xx
		// is an answer, about this record only.
		posted = err != nil && !errors.As(err, &status)
		// IPC unavailable — the record goes to the spill writer, as part
		// of the release; never to secrets.jsonl. A nil writer (no spill
		// dir) counts a drop.
		var rec *workerEgressSpillRecord
		if err != nil && !rejected {
			r := workerEgressRecord(job, posted)
			rec = &r
		}
		if !held.release(rec) {
			// The stop drain took the record while its post was out and
			// spilled it, marked posted.
			return
		}
		switch {
		case err == nil:
		case rejected:
			// The daemon was reachable and refused this record's identity
			// or shape. Spilling it would only re-present the same
			// rejected capability to the same daemon's drain.
			workerEgressRejected.Add(1)
		default:
			if posted {
				workerEgressIngestDown.Store(&ingestDown{port: job.port, until: workerEgressNow().Add(workerEgressIngestRetry)})
			}
			workerEgressIPCFail.Add(1)
		}
		return
	}
	rec := workerEgressRecord(job, false)
	// A false release: the stop drain took the job, and spilled it.
	_ = held.release(&rec)
}

// workerEgressRecord is job's spill line. The identity fields ride along
// for operators reading the raw spill, but the drain rebinds
// sandbox/incarnation from the capability and stamps actor/owner itself,
// so a worker cannot spill under another sandbox's name.
func workerEgressRecord(job egressAuditJob, posted bool) workerEgressSpillRecord {
	result, reason := "success", "ok"
	if job.deniedReason != "" {
		result, reason = "failure", job.deniedReason
	}
	return workerEgressSpillRecord{
		Event: workerEgressAuditEvent{
			EventID:       job.eventID,
			Time:          job.eventTime,
			Actor:         job.node,
			SandboxID:     strings.TrimSpace(job.sandboxID),
			Result:        result,
			Reason:        reason,
			NodeID:        job.node,
			Kind:          "egress",
			Destination:   strings.TrimSpace(job.address),
			Network:       strings.TrimSpace(job.network),
			IncarnationID: strings.TrimSpace(job.incarnationID),
		},
		Capability: strings.TrimSpace(job.capability),
		Posted:     posted,
	}
}

// postWorkerEgressAudit posts job to the ingest. sent is its send time,
// for the ingest (workerEgressSentHdr).
func postWorkerEgressAudit(job egressAuditJob, sent time.Time) error {
	fields := map[string]any{
		"network":     strings.TrimSpace(job.network),
		"destination": job.address,
	}
	if job.deniedReason != "" {
		fields["result"], fields["reason"] = "failure", job.deniedReason
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	url := "http://127.0.0.1:" + job.port + workerEgressIngestPath
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if job.spill != nil {
		req.Header.Set(workerEgressSpillHdr, "1")
	} else {
		req.Header.Set(workerEgressSpillHdr, "0")
	}
	if job.capability != "" {
		req.Header.Set(workerEgressCapHdr, job.capability)
	}
	if job.eventID != "" {
		req.Header.Set(workerEgressEventIDHdr, job.eventID)
		req.Header.Set(workerEgressSentHdr, strconv.FormatInt(sent.UnixMicro(), 10))
	}
	resp, err := workerEgressHTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		// Read the answer to its end, so the client keeps the connection
		// for the next post. An unread 5xx body closes it, and a run of
		// them opened a connection per post until the host ran out of
		// local ports. Bounded: the ingest answers a few bytes.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, workerEgressBodyDrain))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode == http.StatusTooManyRequests {
		// Terminal: the daemon counted this record toward the sandbox's
		// coalesced rate_limited entry. Spilling it would re-submit the load
		// the budget refused.
		workerEgressThrottled.Add(1)
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errStatus(resp.StatusCode)
	}
	return nil
}

// workerEgressBodyDrain is the most of an answer a post reads to keep its
// connection. A longer one is not the ingest's: the connection closes.
const workerEgressBodyDrain = 64 << 10

// ingestDown is an ingest port that did not answer, and until when.
type ingestDown struct {
	port  string
	until time.Time
}

// spillSharedWithGroup reports whether this worker shares what it makes
// with its group (privilege mode split). Tests stand it in: the engine's
// switch is the whole process's.
var spillSharedWithGroup = wasmengine.SharesFilesWithGroup

// workerEgressNow is the clock the skip window reads. Tests stand it in.
var workerEgressNow = time.Now

// workerEgressIngestUp reports whether a post to port may try the ingest
// at now: not within workerEgressIngestRetry of one it never answered.
func workerEgressIngestUp(port string, now time.Time) bool {
	d := workerEgressIngestDown.Load()
	return d == nil || d.port != port || !now.Before(d.until)
}

type statusError int

func (e statusError) Error() string { return "audit ingest status " + strconv.Itoa(int(e)) }

func errStatus(code int) error { return statusError(code) }

// workerEgressSpiller is the single writer of this process's spill records.
// Producers (the IPC pool on failure, the dial path on overflow) only touch
// its channel, counters and loss ledger; the goroutine behind run does every
// byte of I/O.
type workerEgressSpiller struct {
	file auditlog.SpillFile
	node string
	ch   chan workerEgressSpillRecord
	kick chan struct{}
	// owed is the loss the next batch reports, one loss marker per sandbox
	// and reason. It is never cleared by a failed write: the loss stays
	// owed until the disk takes it.
	owedMu sync.Mutex
	owed   map[workerEgressLoss]int64
	// failing is set while the last append failed: a record the spill
	// queue cannot take then is lost to the failed write, not to a burst.
	failing atomic.Bool
	once    sync.Once
	// sleep is the retry pause after a failed append (tests replace it).
	sleep func(time.Duration)
	// stop/done let Close park the writer so tests can release t.TempDir
	// without racing a flock or a recreate-after-unlink. Workers just exit.
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}

	// intake and cut close the queue for the last write, when the worker
	// stops (#2315). Once cut, a record is not queued: its maker waits for
	// the exit (waitForWorkerExit). enqueueRecord holds intake for reading
	// across its check and its send, so no record lands in the queue after
	// the last write has emptied it.
	intake sync.RWMutex
	cut    bool
	// finishing carries the stop drain's request for the last write. wake
	// closes with it, so a writer pausing after a failed append does not
	// sleep through the stop.
	finishing  chan chan error
	wake       chan struct{}
	finishOnce sync.Once
	// holding is set by the stop drain: the writer stops writing batches
	// of its own, and heldBack keeps a record it took off the queue after
	// that, for the last write. heldBack is the writer goroutine's alone
	// until it runs writeFinal.
	holding  atomic.Bool
	heldBack []workerEgressSpillRecord

	// dir is the spill folder. stopAt is the stop file the worker keeps
	// in it while it stops (auditlog.WorkerStopDraining and the others,
	// markStop), "" before; stopBroken is set once a step could not be
	// made, and then no later step is.
	dir        string
	stopMu     sync.Mutex
	stopAt     string
	stopBroken bool
}

func newWorkerEgressSpiller(dir, node string) *workerEgressSpiller {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	file := auditlog.SpillFileIn(dir)
	file.MaxBytes = auditlog.WorkerSpillMaxBytes
	if spillSharedWithGroup() {
		// Privilege mode split: the drain is sandboxd's, which is not this
		// worker's user but is in its group, and reads the file and takes
		// the lock. The folder keeps every other user out.
		file.Mode = 0o640
	}
	s := &workerEgressSpiller{
		file:      file,
		dir:       dir,
		node:      node,
		ch:        make(chan workerEgressSpillRecord, workerEgressSpillQueue),
		kick:      make(chan struct{}, 1),
		stop:      make(chan struct{}),
		finishing: make(chan chan error, 1),
		wake:      make(chan struct{}),
	}
	s.sleep = s.pause
	return s
}

// pause is the writer's backoff: d, or less when the worker stops.
func (s *workerEgressSpiller) pause(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-s.wake:
	}
}

func (s *workerEgressSpiller) start() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.done = make(chan struct{})
		go s.run()
	})
}

// Close stops the writer and waits for it. Safe on a nil or never-started
// spiller. Tests must call this before t.TempDir cleanup: a live writer
// holds the audit flock and recreates files under the temp dir.
func (s *workerEgressSpiller) Close() {
	if s == nil || s.stop == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.stop) })
	if s.done != nil {
		<-s.done
	}
}

// workerEgressLoss is whose lost records the ledger counts, and why: the
// sandbox and capability they carried (both empty when they carried no
// capability: the drain could not name a sandbox for them anyway) and an
// auditlog loss reason.
type workerEgressLoss struct {
	sandboxID, capability, reason string
}

func workerEgressLossFor(sandboxID, capability, reason string) workerEgressLoss {
	capability = strings.TrimSpace(capability)
	if capability == "" {
		return workerEgressLoss{reason: reason}
	}
	return workerEgressLoss{sandboxID: strings.TrimSpace(sandboxID), capability: capability, reason: reason}
}

// noteLoss accounts n lost events of one sandbox, for one reason. Safe on
// a nil spiller (no spill dir): the counter is then the only evidence.
func (s *workerEgressSpiller) noteLoss(sandboxID, capability, reason string, n int64) {
	workerEgressDropped.Add(n)
	if s == nil {
		return
	}
	s.owe(workerEgressLossFor(sandboxID, capability, reason), n)
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// owe adds n to the ledger. Past workerEgressOwedMax sandboxes a new one's
// loss is owed with no sandbox: still counted, only not attributed.
func (s *workerEgressSpiller) owe(k workerEgressLoss, n int64) {
	s.owedMu.Lock()
	defer s.owedMu.Unlock()
	if s.owed == nil {
		s.owed = make(map[workerEgressLoss]int64)
	}
	if _, ok := s.owed[k]; !ok && len(s.owed) >= workerEgressOwedMax {
		k = workerEgressLoss{reason: k.reason}
	}
	s.owed[k] += n
}

// owedLoss is one ledger entry taken for a batch.
type owedLoss struct {
	workerEgressLoss
	n int64
}

// takeOwed empties the ledger, in a fixed order so a batch's markers do
// not shuffle from one write to the next.
func (s *workerEgressSpiller) takeOwed() []owedLoss {
	s.owedMu.Lock()
	owed := s.owed
	s.owed = nil
	s.owedMu.Unlock()
	out := make([]owedLoss, 0, len(owed))
	for k, n := range owed {
		out = append(out, owedLoss{k, n})
	}
	slices.SortFunc(out, func(a, b owedLoss) int {
		return cmp.Or(cmp.Compare(a.reason, b.reason), cmp.Compare(a.sandboxID, b.sandboxID), cmp.Compare(a.capability, b.capability))
	})
	return out
}

// owedTotal is how many lost records the ledger holds (tests).
func (s *workerEgressSpiller) owedTotal() int64 {
	s.owedMu.Lock()
	defer s.owedMu.Unlock()
	var n int64
	for _, v := range s.owed {
		n += v
	}
	return n
}

// enqueue hands one capability-less record (a marker, a test event) to the
// writer without blocking. A full spill queue is a drop, reported by the next
// gap marker.
func (s *workerEgressSpiller) enqueue(ev workerEgressAuditEvent) {
	s.enqueueRecord(workerEgressSpillRecord{Event: ev})
}

// enqueueRecord is enqueue for a record that carries its capability.
func (s *workerEgressSpiller) enqueueRecord(rec workerEgressSpillRecord) {
	if s == nil {
		workerEgressDropped.Add(1)
		return
	}
	s.intake.RLock()
	if s.cut {
		// The last write has closed the queue (#2315), and may have
		// taken the ledger already: a count now could be lost with the
		// exit. The dial or write that made this record waits for the
		// exit instead, so it never completes (waitForWorkerExit).
		s.intake.RUnlock()
		waitForWorkerExit()
		return
	}
	defer s.intake.RUnlock()
	select {
	case s.ch <- rec:
	default:
		// The queue fills while the writer backs off after a failed
		// append: the cause is the write, not the burst.
		reason := auditlog.LossOverflow
		if s.failing.Load() {
			reason = auditlog.LossSpillWriteFailed
		}
		s.noteLoss(rec.Event.SandboxID, rec.Capability, reason, 1)
	}
}

// drainOnce group-commits one batch: a loss marker for each sandbox and
// reason with records owed, then first (if any) and whatever else is
// queued, up to workerEgressSpillBatch records. One lock, one write, one
// fsync. On failure every record in the batch is a loss, owed under its
// own sandbox as spill_write_failed, and each marker's count is owed again
// under its own reason, so nothing is lost silently and no reason changes.
func (s *workerEgressSpiller) drainOnce(first *workerEgressSpillRecord) (written int, err error) {
	owed := s.takeOwed()
	batch := s.lossMarkers(owed, time.Now().UTC(), workerEgressSpillBatch)
	markers := len(batch)
	if first != nil {
		batch = append(batch, *first)
	}
	for len(batch)-markers < workerEgressSpillBatch && !s.holding.Load() {
		select {
		case ev := <-s.ch:
			batch = append(batch, ev)
			continue
		default:
		}
		break
	}
	if len(batch) == 0 {
		return 0, nil
	}
	if err := s.file.AppendRecords(batch); err != nil {
		s.failedAppend(err, owed, batch[markers:])
		return 0, err
	}
	s.wroteBatch(markers)
	return len(batch), nil
}

// lossMarkers is a batch that starts with one loss marker per ledger
// entry, with room for more records after them.
func (s *workerEgressSpiller) lossMarkers(owed []owedLoss, now time.Time, room int) []workerEgressSpillRecord {
	batch := make([]workerEgressSpillRecord, 0, len(owed)+room)
	for _, o := range owed {
		batch = append(batch, workerEgressSpillRecord{
			Event:      auditlog.LossMarker(s.node, o.sandboxID, o.reason, o.n, now),
			Capability: o.capability,
		})
	}
	return batch
}

// failedAppend accounts a batch the file did not take: every record in it
// is a loss, owed under its own sandbox as spill_write_failed, and each
// marker's count is owed again under its own reason, so nothing is lost
// silently and no reason changes. A full file (ErrSpillFull) is a write the
// cap refused: its records are lost like a failed write's, and counted
// apart on the spill-full counter.
func (s *workerEgressSpiller) failedAppend(err error, owed []owedLoss, lost []workerEgressSpillRecord) {
	if errors.Is(err, auditlog.ErrSpillFull) {
		workerEgressSpillFull.Add(1)
	} else {
		workerEgressSpillFail.Add(1)
	}
	s.failing.Store(true)
	for _, o := range owed {
		s.owe(o.workerEgressLoss, o.n)
	}
	workerEgressDropped.Add(int64(len(lost))) // a marker is not an event
	for _, rec := range lost {
		s.owe(workerEgressLossFor(rec.Event.SandboxID, rec.Capability, auditlog.LossSpillWriteFailed), 1)
	}
}

// wroteBatch counts a batch the file took.
func (s *workerEgressSpiller) wroteBatch(markers int) {
	s.failing.Store(false)
	workerEgressSpillBatches.Add(1)
	workerEgressGapMarkers.Add(int64(markers))
}

// run is the writer loop. After a failed append it backs off (1s doubling
// to 30s) rather than retrying per event: a dead disk must cost the node
// one warning per backoff, not one per dial. Records that arrive meanwhile
// queue up to the spill queue's capacity and are counted beyond it.
//
// A full spill file is not a failing disk: the drain takes the file within
// a scan (about a second) and the worker may write again. So it waits the
// shortest backoff each time, never longer, and warns once per full spell.
func (s *workerEgressSpiller) run() {
	if s.done != nil {
		defer close(s.done)
	}
	var backoff time.Duration
	full := false
	for {
		// A stop's last write goes before any queued record: it takes
		// them all in one append.
		select {
		case res := <-s.finishing:
			res <- s.writeFinal()
			return
		default:
		}
		if s.holding.Load() {
			select {
			case <-s.stop:
			case res := <-s.finishing:
				res <- s.writeFinal()
			}
			return
		}
		var first *workerEgressSpillRecord
		select {
		case <-s.stop:
			return
		case res := <-s.finishing:
			res <- s.writeFinal()
			return
		case ev := <-s.ch:
			if s.holding.Load() {
				s.heldBack = append(s.heldBack, ev)
				continue
			}
			first = &ev
		case <-s.kick:
		}
		if _, err := s.drainOnce(first); err != nil {
			if errors.Is(err, auditlog.ErrSpillFull) {
				if !full {
					slog.Warn("wasm egress audit spill file is full; records are counted as drops until sandboxd drains it",
						"max_bytes", s.file.MaxBytes, "dropped_total", workerEgressDropped.Load())
				}
				full = true
				backoff = 0
				s.sleep(workerEgressSpillBackoffMin)
				continue
			}
			if backoff == 0 {
				backoff = workerEgressSpillBackoffMin
			} else {
				backoff = min(backoff*2, workerEgressSpillBackoffMax)
			}
			slog.Warn("wasm egress audit spill append failed; backing off",
				"err", err, "retry_in", backoff, "dropped_total", workerEgressDropped.Load())
			s.sleep(backoff)
			continue
		}
		backoff = 0
		full = false
	}
}

func envBoolDefaultTrue(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return true
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return true
	}
	return b
}

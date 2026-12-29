package service

import (
	"expvar"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// NoteWasmWorkerGap files the node's mark of a possible gap in a WASM
// sandbox's egress records: the worker that served it ended without
// writing the records it held (#2335). The WASM driver calls it once per
// such end and sandbox (wasm.Driver.SetWorkerGapRecorder), and logs the
// end with its cause (a worker.WorkerEnd); the record does not carry the
// cause, so a SIEM matches two reasons only, worker_stopped and
// worker_killed_writing (below).
//
// The mark is the sandbox's egress record with reason worker_stopped and
// no dropped count. The worker's own loss record (spillLossRecord) always
// counts at least 1, so the empty count is the node's alone: a worker
// cannot post it (workerEgressOutcome) nor spill it (a spilled gap counts
// at least 1). It says records may be missing, and never how many: those
// records and their count were in the worker's memory. The supervisor
// leaves out a worker that exited after its last write landed, so an end
// the worker counted itself is not counted again.
//
// One cause has a reason of its own: a worker sandboxd killed in its last
// write (worker.WorkerEndKilledWriting, #2057) gets worker_killed_writing.
// Some of what it held may be in its spill file, so a reviewer looks there
// before counting those records lost. Every other cause is worker_stopped.
//
// Filed under the sandbox like spillLossRecord, not as a node gap, which
// every sandbox's page would show. A sandbox "" is the one exception: a
// worker that served sandboxes the node cannot name (a resident host a
// restarted sandboxd did not take back, #2382). Its mark is a node gap,
// with the same reason and no count: records of any sandbox on the node
// may be missing. The worker's own spilled gaps count at least 1 too, so
// no count is still the node's alone.
//
// The caller is inside a worker stop, or a mark's timer, and must not wait
// on the log's fsync. One Emit each did not wait, but a resident host
// that served many sandboxes writes one mark per sandbox at once, and so
// do their trailing marks a minute later: past the log's queue, a mark was
// kept only as a count in the node's overflow gap, with no sandbox
// (#2431). So a sandbox's mark goes to the gap writer (workerGapWriter),
// which writes the marks due in durable batches, off the stop path. The
// mark is made here, not there: a Destroy forgets the sandbox's lifetime
// and owner right after its stop, and the mark must carry them. A node's
// mark, one per resident host a restart did not take back, and every mark
// to a sink that is not the log file, still go by Emit.
func (s *Service) NoteWasmWorkerGap(sandboxID, cause string) {
	sandboxID = strings.TrimSpace(sandboxID)
	if s == nil || !s.cfg.EgressAttributionEnabled {
		// With attribution off a worker holds no records to lose.
		return
	}
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	ev := s.workerGapEvent(sandboxID, cause)
	if file, ok := sink.(*fileAuditSink); ok && sandboxID != "" && s.workerGaps.add(ev, func() { s.writeWorkerGaps(file) }) {
		return
	}
	sink.Emit(ev)
}

// workerGapPendingMax bounds the marks the gap writer holds: one per
// sandbox a node runs at the scale the driver's marks are bounded for
// (100,000, TestTrailingGapMarksAreBoundedAt100kSandboxes), so a whole
// node's marks at once still fit. A mark is about half a KiB, so that is
// some 50 MB, held only while the writer is behind the log. A mark past
// it goes by Emit, where one that is not queued is counted, as before.
// A var so tests can lower it.
var workerGapPendingMax = 100_000

// auditWorkerGapWriterFullTotal counts the marks the gap writer could not
// take because it held workerGapPendingMax: each went by Emit, under its
// sandbox if the log's queue had room, else counted in the node's
// overflow gap.
var auditWorkerGapWriterFullTotal = expvar.NewInt("aerolvm_audit_worker_gap_writer_full_total")

// workerGapWriteBatch writes one batch of marks for the gap writer;
// tests stand it in.
var workerGapWriteBatch = func(file *fileAuditSink, batch []SecretAuditEvent) error {
	_, err := file.EmitDurableBatch(batch)
	return err
}

// workerGapWriter holds the WASM workers' gap marks due at run time until
// one goroutine writes them (#2431). No goroutine waits for marks: add
// starts one when the first mark comes and none runs, and it ends once it
// has written all there are. CloseSecretAuditSink waits for it, so every
// mark taken is in the log before the log closes; marks after that go by
// Emit, as marks went before.
type workerGapWriter struct {
	mu      sync.Mutex
	pending []SecretAuditEvent
	running bool
	closed  bool
	runs    sync.WaitGroup
}

// add takes ev for the writer, and starts it with start when none runs.
// false: closed or full; the caller writes ev itself.
func (w *workerGapWriter) add(ev SecretAuditEvent, start func()) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return false
	}
	if len(w.pending) >= workerGapPendingMax {
		auditWorkerGapWriterFullTotal.Add(1)
		return false
	}
	w.pending = append(w.pending, ev)
	if !w.running {
		w.running = true
		w.runs.Add(1)
		go start()
	}
	return true
}

// take hands the writer every mark held; nil, and the writer stops, when
// there is none.
func (w *workerGapWriter) take() []SecretAuditEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	marks := w.pending
	w.pending = nil
	if len(marks) == 0 {
		w.running = false
	}
	return marks
}

// close takes no more marks, and waits for the writer to write those it
// has.
func (w *workerGapWriter) close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	w.runs.Wait()
}

// writeWorkerGaps is the gap writer: it writes the marks held, and those
// that come meanwhile, until there are none.
func (s *Service) writeWorkerGaps(file *fileAuditSink) {
	defer s.workerGaps.runs.Done()
	for {
		marks := s.workerGaps.take()
		if marks == nil {
			return
		}
		writeWorkerGapBatches(file, file, marks)
	}
}

// writeWorkerGapBatches writes marks to the log file in durable batches of
// workerGapCloseBatch, in the order given: past the log's queue, one fsync
// each. A batch the file refuses (or no file) goes to sink one Emit each,
// where a mark that is not queued is counted.
func writeWorkerGapBatches(file *fileAuditSink, sink SecretAuditSink, marks []SecretAuditEvent) {
	for len(marks) > 0 {
		n := min(len(marks), workerGapCloseBatch)
		batch := marks[:n]
		marks = marks[n:]
		if file != nil && workerGapWriteBatch(file, batch) == nil {
			continue
		}
		for _, ev := range batch {
			sink.Emit(ev)
		}
	}
}

// workerGapCloseBatch is how many owed marks NoteWasmWorkerGaps writes in
// one batch: one fsync each, and one batch in memory at a time.
const workerGapCloseBatch = 1000

// NoteWasmWorkerGaps files the marks a WASM driver still owes when the
// audit log closes (wasm.Driver.TakeWorkerGapMarks), sandbox to cause, each
// as NoteWasmWorkerGap would. There can be one per running sandbox. One
// Emit each, back to back, ran past the log's queue, where a mark is kept
// only as a count in the node's overflow gap, with no sandbox. The close
// may wait, so they go to the log file in durable batches
// (EmitDurableBatch), past the queue and in sandbox order. A batch the file
// refuses goes the Emit way, where a mark that is not queued is counted.
// A blank sandbox is skipped: the driver owes marks only to sandboxes, and
// writes a node's mark (NoteWasmWorkerGap with "") at once.
func (s *Service) NoteWasmWorkerGaps(marks map[string]string) {
	if s == nil || len(marks) == 0 || !s.cfg.EgressAttributionEnabled {
		return
	}
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	ids := make([]string, 0, len(marks))
	for id := range marks {
		if strings.TrimSpace(id) != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	file, _ := sink.(*fileAuditSink)
	for len(ids) > 0 {
		n := min(len(ids), workerGapCloseBatch)
		batch := make([]SecretAuditEvent, 0, n)
		for _, id := range ids[:n] {
			batch = append(batch, s.workerGapEvent(strings.TrimSpace(id), marks[id]))
		}
		ids = ids[n:]
		writeWorkerGapBatches(file, sink, batch)
	}
}

// workerGapEvent is the mark NoteWasmWorkerGap files for sandboxID: a
// node gap when sandboxID is "".
func (s *Service) workerGapEvent(sandboxID, cause string) SecretAuditEvent {
	reason := secretAuditReasonWorkerStopped
	if cause == string(worker.WorkerEndKilledWriting) {
		reason = secretAuditReasonWorkerKilledWriting
	}
	if sandboxID == "" {
		ev := SecretAuditEvent{Time: time.Now().UTC(), Result: secretAuditResultGap, Reason: reason, Kind: secretAuditKindGap}
		ensureSecretAuditEventID(&ev)
		return ev
	}
	actor := s.auditActor()
	incarnationID, ownerRef := s.auditIdentityFor(sandboxID)
	ev := SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         actor,
		NodeID:        actor,
		SandboxID:     sandboxID,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
		Result:        secretAuditResultSuccess,
		Reason:        reason,
		Kind:          secretAuditKindEgress,
	}
	ensureSecretAuditEventID(&ev)
	return ev
}

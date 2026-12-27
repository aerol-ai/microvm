package service

import (
	"slices"
	"strings"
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
// no count is still the node's alone. Emit, not EmitDurable: the caller
// is inside a worker stop, which must not wait on the log's fsync.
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
	sink.Emit(s.workerGapEvent(sandboxID, cause))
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
		if file != nil {
			if _, err := file.EmitDurableBatch(batch); err == nil {
				continue
			}
		}
		for _, ev := range batch {
			sink.Emit(ev)
		}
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

package service

import (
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
// Filed under the sandbox like spillLossRecord, never as a node gap, which
// every sandbox's page would show. Emit, not EmitDurable: the caller is
// inside a worker stop, which must not wait on the log's fsync.
func (s *Service) NoteWasmWorkerGap(sandboxID, cause string) {
	sandboxID = strings.TrimSpace(sandboxID)
	if s == nil || sandboxID == "" || !s.cfg.EgressAttributionEnabled {
		// With attribution off a worker holds no records to lose.
		return
	}
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	reason := secretAuditReasonWorkerStopped
	if cause == string(worker.WorkerEndKilledWriting) {
		reason = secretAuditReasonWorkerKilledWriting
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
	sink.Emit(ev)
}

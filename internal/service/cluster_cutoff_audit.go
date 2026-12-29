package service

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// auditKindCutoffOutcome is the audit record of one cut-off copy's outcome
// (internal/cluster/fsm_cutoff_register.go): a worker's row decided by the
// register op, or an admin's keep. Reason is the outcome. Like
// create_control.set it uses only fields every build already hashes.
const auditKindCutoffOutcome = "cutoff.outcome"

// RecordCutoffOutcome writes the record of one outcome
// (cluster.CutoffOutcomeRecorder). The leader calls it after the op lands;
// Emit queues, so the worker's call never waits on the disk.
//
// A worker's row is written again each time it is re-sent, because the
// leader that should have written it may have gone with the first answer.
// Its id is a hash of (sandbox, incarnation, outcome) and its time is the
// deciding entry's, so every copy is the same record and the audit read
// shows it once (cut-off design note 9.4; dedupeSecretAuditEvents). A keep
// is written once: a retried keep is refused as stale.
//
// NodeID is the node the outcome is about: the worker that made the row's
// copy, or the node of the copy a keep keeps. Actor is the leader that
// writes the record. Before #2142 both were the leader, so the record lost
// the worker, and copies of one re-sent row written by two leaders
// differed in NodeID.
func (s *Service) RecordCutoffOutcome(ev cluster.CutoffOutcomeEvent) {
	if s == nil {
		return
	}
	sink := s.secretAuditSink()
	actor := s.auditActor()
	fields := []string{"source=" + ev.Source}
	if ev.NameDropped {
		fields = append(fields, "name_dropped=true")
	}
	if ev.OverQuota {
		fields = append(fields, "over_quota=true")
	}
	at := time.Now().UTC()
	if ev.DecidedUnix > 0 {
		at = time.Unix(ev.DecidedUnix, 0).UTC()
	}
	node := strings.TrimSpace(ev.NodeID)
	if node == "" {
		node = actor
	}
	rec := SecretAuditEvent{
		Time:          at,
		Actor:         actor,
		NodeID:        node,
		SandboxID:     ev.SandboxID,
		IncarnationID: ev.IncarnationID,
		OwnerRef:      ev.OwnerRef,
		Result:        secretAuditResultSuccess,
		Reason:        ev.Outcome,
		Kind:          auditKindCutoffOutcome,
		Destination:   strings.Join(fields, " "),
	}
	if ev.Source == cluster.CutoffSourceRegister {
		rec.EventID = cutoffOutcomeEventID(ev.SandboxID, ev.IncarnationID, ev.Outcome)
	} else if s.auditCallerWritesAllowed() {
		rec.Caller = brakeCaller(ev.Actor)
	}
	ensureSecretAuditEventID(&rec)
	sink.Emit(rec)
}

// cutoffOutcomeEventID is a row outcome's record id: the same for every
// copy of the record, and never one auditlog.NewEventID makes ("ae-").
func cutoffOutcomeEventID(sandboxID, incarnationID, outcome string) string {
	sum := sha256.Sum256([]byte("aerolvm cutoff outcome\x00" + sandboxID + "\x00" + incarnationID + "\x00" + outcome))
	return "co-" + hex.EncodeToString(sum[:16])
}

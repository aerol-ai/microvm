package service

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// auditKindClusterBrake is the audit record of a mass-death brake change
// (internal/cluster/brake.go): it held, it cleared, or an admin released
// it. Like failover_refused it uses only fields every build already
// hashes, so an older reader verifies it.
const auditKindClusterBrake = "cluster_brake"

// auditSubsystemBrake is the system caller of brake records: the leader's
// dead-owner loop holds and frees it. A release names its admin in the
// record's destination, and the API record of the call names its caller.
const auditSubsystemBrake = "brake"

// RecordBrake writes the record of one brake change
// (cluster.BrakeRecorder). The leader calls it from its dead-owner tick or
// the release route, only when the brake changes; Emit queues, so it never
// waits on the disk.
func (s *Service) RecordBrake(ev cluster.BrakeEvent) {
	if s == nil {
		return
	}
	// secretAuditSink is never nil on a Service: without a data dir it is
	// the sink that counts the record as lost.
	sink := s.secretAuditSink()
	actor := s.auditActor()
	fields := []string{"brake=" + ev.Kind}
	if ev.Workers > 0 {
		fields = append(fields, fmt.Sprintf("dead=%d/%d", ev.Dead, ev.Workers))
	}
	if by := strings.TrimSpace(ev.By); by != "" {
		// Quoted: the name has spaces ("name (id)"), and fields split on them.
		fields = append(fields, "by="+strconv.Quote(by))
	}
	if len(ev.Nodes) > 0 {
		// The count only: the IDs are in the FSM's release record and the
		// action log, and a long list would not fit one audit line.
		fields = append(fields, fmt.Sprintf("nodes=%d", len(ev.Nodes)))
	}
	if !ev.Until.IsZero() {
		fields = append(fields, "until="+ev.Until.UTC().Format(time.RFC3339))
	}
	at := ev.At
	if at.IsZero() {
		at = time.Now()
	}
	rec := SecretAuditEvent{
		Time:        at.UTC(),
		Actor:       actor,
		NodeID:      actor,
		Result:      secretAuditResultSuccess,
		Reason:      ev.Reason,
		Kind:        auditKindClusterBrake,
		Destination: strings.Join(fields, " "),
	}
	if s.auditCallerWritesAllowed() {
		rec.Caller = AuditCallerFromContext(controlplane.ContextWithSystemCaller(context.Background(), auditSubsystemBrake))
	}
	ensureSecretAuditEventID(&rec)
	sink.Emit(rec)
}

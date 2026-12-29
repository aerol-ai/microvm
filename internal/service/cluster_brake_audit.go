package service

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// auditKindClusterBrake is the audit record of a mass-death brake change
// (internal/cluster/brake.go): it held, it cleared, or an admin released
// it. Like failover_refused it uses only fields every build already
// hashes, so an older reader verifies it.
const auditKindClusterBrake = "cluster_brake"

// auditSubsystemBrake is the system caller of a hold or a clear: the
// leader's dead-owner loop holds and frees the brake. A release's caller is
// the person who released it (brakeCaller), also named in the record's
// destination.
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
		rec.Caller = brakeCaller(ev.Actor)
	}
	ensureSecretAuditEventID(&rec)
	sink.Emit(rec)
}

// brakeCaller is a brake record's structured caller: the person who
// released it, by their credential's kind and ID (so a release by the
// fleet manager, kind fleet_ticket, is told apart from one by the
// customer's admin, D23), or the brake subsystem for a hold or a clear.
func brakeCaller(by cluster.BrakeActor) *auditlog.Caller {
	if by.ID == "" || by.Kind == "" {
		return AuditCallerFromContext(controlplane.ContextWithSystemCaller(context.Background(), auditSubsystemBrake))
	}
	// Via and Team as callerFromAccess keeps them, so a release that came
	// over the link is told apart from one made on the cell (#2012).
	c := &auditlog.Caller{Kind: by.Kind, ID: by.ID, Via: by.Via, Team: by.Team}
	if name := controlplane.SanitizeDisplayName(by.Name); name != "" && name != by.ID {
		c.Name = name
	}
	return c
}

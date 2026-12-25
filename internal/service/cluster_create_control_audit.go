package service

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// auditKindCreateControl is the audit record of a create-control change
// (internal/cluster/fsm_create_control.go): an admin paused or resumed new
// creates, or set or removed the cut-off grant. Like cluster_brake it uses
// only fields every build already hashes, so an older reader verifies it.
const auditKindCreateControl = "create_control.set"

// RecordCreateControl writes the record of one change
// (cluster.CreateControlRecorder). The leader calls it after a change
// lands, never for one that changed nothing; Emit queues, so the admin's
// PUT never waits on the disk.
func (s *Service) RecordCreateControl(ev cluster.CreateControlEvent) {
	if s == nil {
		return
	}
	sink := s.secretAuditSink()
	actor := s.auditActor()
	prev, next := ev.Previous, ev.Next
	fields := []string{fmt.Sprintf("version=%d->%d", prev.Version, next.Version),
		fmt.Sprintf("paused=%t->%t", prev.Paused, next.Paused)}
	if by := strings.TrimSpace(ev.By); by != "" {
		// Quoted: the name has spaces ("name (id)"), and fields split on them.
		fields = append(fields, "by="+strconv.Quote(by))
	}
	fields = append(fields, "grant="+createControlGrantField(prev.Grant)+"->"+createControlGrantField(next.Grant))
	at := next.At
	if at.IsZero() {
		at = time.Now()
	}
	rec := SecretAuditEvent{
		Time:        at.UTC(),
		Actor:       actor,
		NodeID:      actor,
		Result:      secretAuditResultSuccess,
		Reason:      next.PauseReason,
		Kind:        auditKindCreateControl,
		Destination: strings.Join(fields, " "),
	}
	if s.auditCallerWritesAllowed() {
		rec.Caller = brakeCaller(ev.Actor)
	}
	ensureSecretAuditEventID(&rec)
	sink.Emit(rec)
}

// createControlGrantField is a grant in one audit field: "none", or its
// budget with no spaces, so the fields still split on them.
func createControlGrantField(g *cluster.CutoffGrant) string {
	if g == nil {
		return "none"
	}
	return fmt.Sprintf("%s/%dsb/%gcpu/%dmb/%ds", strconv.Quote(g.DataPlane), g.Sandboxes, g.VCPU, g.MemoryMB, g.LifeSeconds)
}

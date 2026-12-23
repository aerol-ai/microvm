package service

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

func TestRecordBrakeWritesAuditRecord(t *testing.T) {
	audit := &memSecretAuditSink{}
	svc := &Service{
		cfg:         config.Config{},
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		cluster:     cluster.NewNoop("srv-1", "", ""),
		secretAudit: audit,
	}
	var _ cluster.BrakeRecorder = svc
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	svc.RecordBrake(cluster.BrakeEvent{Kind: "held", Reason: cluster.BrakeReasonShare, Dead: 3, Workers: 4, At: at})
	svc.RecordBrake(cluster.BrakeEvent{Kind: "released", Reason: "AZ lost", By: "Ana Admin (tok_1)", Nodes: []string{"w-1", "w-2"}, At: at, Until: at.Add(5 * time.Minute)})
	svc.RecordBrake(cluster.BrakeEvent{Kind: "cleared"})
	var got []SecretAuditEvent
	for _, ev := range audit.Events() {
		if ev.Kind == auditKindClusterBrake {
			got = append(got, ev)
		}
	}
	if len(got) != 3 {
		t.Fatalf("records = %d, want 3", len(got))
	}
	held, released, cleared := got[0], got[1], got[2]
	if held.Destination != "brake=held dead=3/4" || held.Reason != cluster.BrakeReasonShare || !held.Time.Equal(at) ||
		held.Result != secretAuditResultSuccess || held.EventID == "" || held.NodeID != "srv-1" {
		t.Fatalf("held record = %+v", held)
	}
	if released.Destination != `brake=released by="Ana Admin (tok_1)" nodes=2 until=2026-12-24T10:05:00Z` || released.Reason != "AZ lost" {
		t.Fatalf("released record = %+v", released)
	}
	if cleared.Destination != "brake=cleared" || cleared.Time.IsZero() {
		t.Fatalf("cleared record = %+v", cleared)
	}
	if held.Caller == nil || held.Caller.ID != "system:"+auditSubsystemBrake {
		t.Fatalf("caller = %+v", held.Caller)
	}
	var nilSvc *Service
	nilSvc.RecordBrake(cluster.BrakeEvent{})
	(&Service{logger: svc.logger}).RecordBrake(cluster.BrakeEvent{})
}

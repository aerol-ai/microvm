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
	svc.RecordBrake(cluster.BrakeEvent{Kind: "released", Reason: "AZ lost", By: "Ana Admin (tok_1)",
		Actor: cluster.BrakeActor{Kind: "token", ID: "tok_1", Name: "Ana\x07 Admin", Via: "gw-1", Team: "payments"}, Nodes: []string{"w-1", "w-2"}, At: at, Until: at.Add(5 * time.Minute)})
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
	if held.Caller == nil || held.Caller.ID != "system:"+auditSubsystemBrake || cleared.Caller == nil || cleared.Caller.ID != held.Caller.ID {
		t.Fatalf("hold and clear callers = %+v, %+v; want the brake subsystem", held.Caller, cleared.Caller)
	}
	// A release's caller is the person, by kind and ID (D23: a fleet
	// release is told apart from the customer's), and a name with a
	// control character in it is cleaned.
	// It keeps the gateway the call came through and the team, as
	// callerFromAccess does (#2012 item 4).
	if c := released.Caller; c == nil || c.Kind != "token" || c.ID != "tok_1" || c.Name != "Ana Admin" || c.Via != "gw-1" || c.Team != "payments" {
		t.Fatalf("release caller = %+v", released.Caller)
	}
	if c := brakeCaller(cluster.BrakeActor{Kind: "controlplane", ID: "cp:ops", Name: "cp:ops"}); c.Kind != "controlplane" || c.ID != "cp:ops" || c.Name != "" {
		t.Fatalf("a name that is the ID = %+v", c)
	}
	if c := brakeCaller(cluster.BrakeActor{ID: "tok_1"}); c.ID != "system:"+auditSubsystemBrake {
		t.Fatalf("an actor with no kind = %+v", c)
	}
	var nilSvc *Service
	nilSvc.RecordBrake(cluster.BrakeEvent{})
	(&Service{logger: svc.logger}).RecordBrake(cluster.BrakeEvent{})
}

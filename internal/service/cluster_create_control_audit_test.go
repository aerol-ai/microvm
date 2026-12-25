package service

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// TestRecordCreateControlWritesAuditRecord: each change that lands is one
// audit record with the person as its caller, the pause's reason, and the
// old and new state in fields that split on spaces.
func TestRecordCreateControlWritesAuditRecord(t *testing.T) {
	audit := &memSecretAuditSink{}
	svc := &Service{
		cfg:         config.Config{},
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		cluster:     cluster.NewNoop("srv-1", "", ""),
		secretAudit: audit,
	}
	var _ cluster.CreateControlRecorder = svc
	at := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	grant := &cluster.CutoffGrant{DataPlane: "dp eu", Sandboxes: 20, VCPU: 40, MemoryMB: 81920, LifeSeconds: 3600}
	svc.RecordCreateControl(cluster.CreateControlEvent{
		Actor: cluster.BrakeActor{Kind: "fleet_ticket", ID: "fleet_ticket:0a1b", Name: "Ravi at Aerol"}, By: "Ravi at Aerol (fleet_ticket:0a1b)",
		Previous: cluster.CreateControl{Version: 3},
		Next:     cluster.CreateControl{Version: 9, Paused: true, PauseReason: "db migration", Grant: grant, At: at},
	})
	svc.RecordCreateControl(cluster.CreateControlEvent{
		Previous: cluster.CreateControl{Version: 9, Paused: true, PauseReason: "db migration", Grant: grant},
		Next:     cluster.CreateControl{Version: 12},
	})
	var got []SecretAuditEvent
	for _, ev := range audit.Events() {
		if ev.Kind == auditKindCreateControl {
			got = append(got, ev)
		}
	}
	if len(got) != 2 {
		t.Fatalf("records = %d, want 2", len(got))
	}
	pause, resume := got[0], got[1]
	want := `version=3->9 paused=false->true by="Ravi at Aerol (fleet_ticket:0a1b)" grant=none->"dp eu"/20sb/40cpu/81920mb/3600s`
	if pause.Destination != want || pause.Reason != "db migration" || !pause.Time.Equal(at) ||
		pause.Result != secretAuditResultSuccess || pause.EventID == "" || pause.NodeID != "srv-1" {
		t.Fatalf("pause record = %+v\nwant destination %s", pause, want)
	}
	if c := pause.Caller; c == nil || c.Kind != "fleet_ticket" || c.ID != "fleet_ticket:0a1b" || c.Name != "Ravi at Aerol" {
		t.Fatalf("pause caller = %+v", pause.Caller)
	}
	if resume.Destination != `version=9->12 paused=true->false grant="dp eu"/20sb/40cpu/81920mb/3600s->none` ||
		resume.Reason != "" || resume.Time.IsZero() {
		t.Fatalf("resume record = %+v", resume)
	}
	var nilSvc *Service
	nilSvc.RecordCreateControl(cluster.CreateControlEvent{})
	(&Service{logger: svc.logger}).RecordCreateControl(cluster.CreateControlEvent{})
}

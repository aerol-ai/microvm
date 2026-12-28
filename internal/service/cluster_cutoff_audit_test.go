package service

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// TestRecordCutoffOutcome: a worker's row is one record per outcome, with
// an id and time every copy shares, scoped to the copy's lifetime and
// tenant; a re-sent row's copy reads as one record; an admin's keep names
// the person as its caller.
func TestRecordCutoffOutcome(t *testing.T) {
	audit := &memSecretAuditSink{}
	svc := &Service{
		cfg:         config.Config{},
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		cluster:     cluster.NewNoop("srv-1", "", ""),
		secretAudit: audit,
	}
	var _ cluster.CutoffOutcomeRecorder = svc
	decided := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	row := cluster.CutoffOutcomeEvent{Source: cluster.CutoffSourceRegister, SandboxID: "sb-a", IncarnationID: "inc-a",
		OwnerRef: "team:risk", NodeID: "w1", Outcome: cluster.CutoffOutcomeNameDropped, NameDropped: true, OverQuota: true,
		DecidedUnix: decided.Unix()}
	svc.RecordCutoffOutcome(row)
	svc.RecordCutoffOutcome(row) // re-sent
	// Re-sent after a leader change: another server writes the record. It
	// differs in the writer (Actor) and keeps the worker's node.
	leader2 := &Service{
		cfg:         config.Config{},
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		cluster:     cluster.NewNoop("srv-2", "", ""),
		secretAudit: audit,
	}
	leader2.RecordCutoffOutcome(row)
	svc.RecordCutoffOutcome(cluster.CutoffOutcomeEvent{Source: cluster.CutoffSourceAdminKeep,
		Actor:     cluster.BrakeActor{Kind: "user", ID: "user:alice", Name: "Alice"},
		SandboxID: "sb-b", IncarnationID: "inc-b", OwnerRef: "team:risk", NodeID: "w2", Outcome: cluster.CutoffKeepKept})
	var got []SecretAuditEvent
	for _, ev := range audit.Events() {
		if ev.Kind == auditKindCutoffOutcome {
			got = append(got, ev)
		}
	}
	if len(got) != 4 {
		t.Fatalf("records = %d, want 4", len(got))
	}
	first, again, moved, keep := got[0], got[1], got[2], got[3]
	if first.EventID != cutoffOutcomeEventID("sb-a", "inc-a", cluster.CutoffOutcomeNameDropped) || !strings.HasPrefix(first.EventID, "co-") ||
		!first.Time.Equal(decided) || first.Reason != cluster.CutoffOutcomeNameDropped || first.SandboxID != "sb-a" ||
		first.IncarnationID != "inc-a" || first.OwnerRef != "team:risk" || first.NodeID != "w1" || first.Actor != "srv-1" ||
		first.Destination != "source=register name_dropped=true over_quota=true" || first.Caller != nil {
		t.Fatalf("row record = %+v", first)
	}
	if again.EventID != first.EventID || !again.Time.Equal(first.Time) {
		t.Fatalf("a re-sent row's record = %+v", again)
	}
	if moved.EventID != first.EventID || !moved.Time.Equal(first.Time) || moved.NodeID != "w1" || moved.Actor != "srv-2" {
		t.Fatalf("a row re-sent to another leader = %+v", moved)
	}
	if n := len(dedupeSecretAuditEvents(got)); n != 2 {
		t.Fatalf("the audit read shows %d records, want 2", n)
	}
	// Two outcomes of one lifetime, or one outcome of two, are two ids.
	if cutoffOutcomeEventID("sb-a", "inc-a", "registered") == first.EventID || cutoffOutcomeEventID("sb-a", "inc-z", cluster.CutoffOutcomeNameDropped) == first.EventID {
		t.Fatal("event ids collide")
	}
	if strings.HasPrefix(keep.EventID, "co-") || keep.Reason != cluster.CutoffKeepKept || keep.Destination != "source=admin_keep" ||
		keep.Time.IsZero() || keep.OwnerRef != "team:risk" || keep.NodeID != "w2" || keep.Actor != "srv-1" {
		t.Fatalf("keep record = %+v", keep)
	}
	if c := keep.Caller; c == nil || c.ID != "user:alice" {
		t.Fatalf("keep caller = %+v", keep.Caller)
	}
	// Other kinds keep their dedupe: two records that differ only in a
	// field, with one id and time, both stay.
	other := []SecretAuditEvent{{Time: decided, EventID: "x", Kind: "secret.open", Reason: "a"}, {Time: decided, EventID: "x", Kind: "secret.open", Reason: "b"}}
	if n := len(dedupeSecretAuditEvents(other)); n != 2 {
		t.Fatalf("other kinds deduped to %d", n)
	}
	// An event that names no node is the writer's, as before.
	svc.RecordCutoffOutcome(cluster.CutoffOutcomeEvent{Source: cluster.CutoffSourceRegister, SandboxID: "sb-c", IncarnationID: "inc-c",
		NodeID: "  ", Outcome: cluster.CutoffOutcomeRegistered})
	events := audit.Events()
	if last := events[len(events)-1]; last.SandboxID != "sb-c" || last.NodeID != "srv-1" {
		t.Fatalf("a record with no node = %+v", last)
	}
	var nilSvc *Service
	nilSvc.RecordCutoffOutcome(row)
}

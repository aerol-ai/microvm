package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// stubbedIDs are the records of the file retention cut to stubs, in order.
func stubbedIDs(evs []SecretAuditEvent) []string {
	var out []string
	for _, ev := range evs {
		if ev.Kind == secretAuditKindRetentionRedacted {
			out = append(out, ev.EventID)
		}
	}
	return out
}

// With an external witness, a prune cuts a stub only at or before the
// record of the witness's retention anchor (#2666), so the offline verifier
// can prove every stub it cuts. An expired record behind a newer one waits,
// whole, until the anchor passes it: one written after a clock stepped
// back, or a move's carried records, which keep their source's older
// times. The expired prefix is dropped as before.
func TestFileAuditSinkPruneCutsStubsOnlyBeforeTheAnchor(t *testing.T) {
	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour)
	for _, tc := range []struct {
		name   string
		anchor func(evs []SecretAuditEvent) pruneAnchor
		want   []string
	}{
		{
			name:   "no external witness: every expired record behind a newer one",
			anchor: func([]SecretAuditEvent) pruneAnchor { return pruneAnchor{} },
			want:   []string{"stepped-back", "carried-1", "carried-2"},
		},
		{
			name:   "no anchor: no stub",
			anchor: func([]SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true} },
		},
		{
			name:   "the anchor is before them: they wait",
			anchor: func(evs []SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true, head: evs[1].EventHash} },
		},
		{
			name:   "the anchor names the record a clock step put behind a newer one",
			anchor: func(evs []SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true, head: evs[2].EventHash} },
			want:   []string{"stepped-back"},
		},
		{
			name:   "the anchor is inside the carried records",
			anchor: func(evs []SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true, head: evs[3].EventHash} },
			want:   []string{"stepped-back", "carried-1"},
		},
		{
			name:   "the anchor is after them",
			anchor: func(evs []SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true, head: evs[5].EventHash} },
			want:   []string{"stepped-back", "carried-1", "carried-2"},
		},
		{
			name:   "the anchor's record is in the dropped prefix",
			anchor: func(evs []SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true, head: evs[0].EventHash} },
		},
		{
			name: "the anchor is not in the file",
			anchor: func([]SecretAuditEvent) pruneAnchor {
				return pruneAnchor{required: true, head: strings.Repeat("ab", 32)}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureRetentionWarnings(t)
			sink := retentionTestSink(t,
				SecretAuditEvent{Time: now.Add(-96 * time.Hour), EventID: "old-prefix", SandboxID: "sb", Result: secretAuditResultSuccess},
				SecretAuditEvent{Time: now.Add(-10 * time.Second), EventID: "fresh-1", SandboxID: "sb", Result: secretAuditResultSuccess},
				SecretAuditEvent{Time: now.Add(-48 * time.Hour), EventID: "stepped-back", SandboxID: "sb", Result: secretAuditResultSuccess},
			)
			if _, err := sink.EmitDurableBatch([]SecretAuditEvent{
				{Time: now.Add(-72 * time.Hour), EventID: "carried-1", SandboxID: "sb", Result: secretAuditResultSuccess},
				{Time: now.Add(-71 * time.Hour), EventID: "carried-2", SandboxID: "sb", Result: secretAuditResultSuccess},
			}); err != nil {
				t.Fatal(err)
			}
			if err := sink.EmitDurable(SecretAuditEvent{Time: now, EventID: "fresh-2", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
				t.Fatal(err)
			}
			before := retentionTestEvents(t, sink.path)
			if len(before) != 6 {
				t.Fatalf("records = %d, want 6", len(before))
			}
			headBefore, _, err := RecomputeChainHead(sink.path)
			if err != nil {
				t.Fatal(err)
			}

			if err := sink.pruneWithAnchor(cutoff, "", "", tc.anchor(before)); err != nil {
				t.Fatal(err)
			}

			after := retentionTestEvents(t, sink.path)
			if len(after) != 6 || after[0].Kind != secretAuditKindRetentionCheckpoint || after[0].PrevHash != before[0].EventHash {
				t.Fatalf("the expired prefix was not dropped: %+v", after)
			}
			if got := stubbedIDs(after); !slices.Equal(got, tc.want) {
				t.Fatalf("stubs = %q, want %q", got, tc.want)
			}
			for i, ev := range after[1:] {
				if !slices.Contains(tc.want, ev.EventID) && ev != before[i+1] {
					t.Fatalf("record %s changed: %+v, was %+v", ev.EventID, ev, before[i+1])
				}
			}
			if head, _, err := RecomputeChainHead(sink.path); err != nil || head != headBefore {
				t.Fatalf("head %s (%v), want %s", head, err, headBefore)
			}
			// With an external witness, a cut stub means a clock ran ahead,
			// and the server says so (review K24). Without one, stubs are
			// the usual spill-drain case, and nothing is said.
			warned := slices.ContainsFunc(logs.take(), func(m string) bool {
				return strings.HasPrefix(m, "audit retention cut stubs with an external witness")
			})
			if want := tc.anchor(before).required && len(tc.want) > 0; warned != want {
				t.Fatalf("warned %v, want %v", warned, want)
			}
		})
	}
}

// retentionWarnings keeps the messages of the retention prune's warnings
// while a test runs.
type retentionWarnings struct {
	mu   sync.Mutex
	msgs []string
}

func (w *retentionWarnings) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (w *retentionWarnings) WithAttrs([]slog.Attr) slog.Handler           { return w }
func (w *retentionWarnings) WithGroup(string) slog.Handler                { return w }
func (w *retentionWarnings) Handle(_ context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "audit retention") {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.msgs = append(w.msgs, r.Message)
	}
	return nil
}

func (w *retentionWarnings) take() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.msgs
	w.msgs = nil
	return out
}

func captureRetentionWarnings(t *testing.T) *retentionWarnings {
	t.Helper()
	w := &retentionWarnings{}
	old := slog.Default()
	slog.SetDefault(slog.New(w))
	t.Cleanup(func() { slog.SetDefault(old) })
	return w
}

// recordNamed is the record of the audit file with id.
func recordNamed(t *testing.T, path, id string) SecretAuditEvent {
	t.Helper()
	for _, ev := range retentionTestEvents(t, path) {
		if ev.EventID == id {
			return ev
		}
	}
	t.Fatalf("no record %s", id)
	return SecretAuditEvent{}
}

// anchorWitness is a witness that reads back retention anchors.
type anchorWitness struct {
	stubWitness
	anchors map[string]controlplane.AnchorHead
	err     error
	asked   []string
	days    []time.Time
}

func (w *anchorWitness) AnchorHead(_ context.Context, nodeID string, day time.Time) (controlplane.AnchorHead, bool, error) {
	w.asked = append(w.asked, nodeID)
	w.days = append(w.days, day)
	// With err set it answers the anchor too: an error must win.
	a, ok := w.anchors[nodeID]
	return a, ok, w.err
}

// secretAuditPruneAnchor names an anchor only when the witness stored it
// within its own day and before the cutoff: a version added to an old day's
// key later is never trusted as old (#2666). Anything else, an error
// included, cuts no stub.
func TestSecretAuditPruneAnchor(t *testing.T) {
	// The cutoff is one margin past a day's end, so a version stored at
	// the very end of AnchorDayFor's day plus the margin is not before it.
	cutoff := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	day := auditlog.AnchorDayFor(cutoff)
	if want := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC); !day.Equal(want) {
		t.Fatalf("AnchorDayFor = %s, want %s", day, want)
	}
	head := strings.Repeat("c", 64)
	inDay := controlplane.AnchorHead{HeadHex: head, StoredAt: day.Add(23 * time.Hour), Day: day}
	for _, tc := range []struct {
		name    string
		witness controlplane.Witness
		want    string
	}{
		{name: "a witness that reads no anchors", witness: &stubWitness{}},
		{name: "stored within its day", witness: &anchorWitness{anchors: map[string]controlplane.AnchorHead{"node-a": inDay}}, want: head},
		{name: "stored on an older day", witness: &anchorWitness{anchors: map[string]controlplane.AnchorHead{"node-a": {
			HeadHex: head, StoredAt: day.Add(-47 * time.Hour), Day: day.Add(-48 * time.Hour)}}}, want: head},
		{name: "no anchor", witness: &anchorWitness{}},
		{name: "the witness cannot be read", witness: &anchorWitness{err: errors.New("s3 down"),
			anchors: map[string]controlplane.AnchorHead{"node-a": inDay}}},
		{name: "stored after its day ended", witness: &anchorWitness{anchors: map[string]controlplane.AnchorHead{"node-a": {
			HeadHex: head, StoredAt: day.Add(24*time.Hour + auditlog.RetentionAnchorMargin + time.Second), Day: day}}}},
		{name: "stored before its day began", witness: &anchorWitness{anchors: map[string]controlplane.AnchorHead{"node-a": {
			HeadHex: head, StoredAt: day.Add(-time.Second), Day: day}}}},
		{name: "stored in its day, but not before the cutoff", witness: &anchorWitness{anchors: map[string]controlplane.AnchorHead{"node-a": {
			HeadHex: head, StoredAt: cutoff, Day: day}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: config.Config{NodeID: "node-a"}}
			svc.auditWitness = tc.witness
			got := svc.secretAuditPruneAnchor(context.Background(), cutoff)
			if !got.required || got.head != tc.want {
				t.Fatalf("anchor = %+v, want required with head %q", got, tc.want)
			}
			if w, ok := tc.witness.(*anchorWitness); ok && (len(w.days) != 1 || !w.days[0].Equal(day) || w.asked[0] != "node-a") {
				t.Fatalf("asked %q for %v, want node-a for %s once", w.asked, w.days, day)
			}
		})
	}
}

// PruneSecretAudit with an external witness: the stub waits for an anchor.
// A witness that reads no anchors leaves the expired record whole; one
// whose anchor is after it lets the prune cut it.
func TestSecretAuditPruneWithAWitnessWaitsForTheAnchor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		anchor bool
		want   []string
	}{
		{name: "no anchor", want: nil},
		{name: "an anchor after the record", anchor: true, want: []string{"stepped-back"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: config.Config{
				DBPath:                     filepath.Join(t.TempDir(), "state.db"),
				SecretAuditExternalWitness: true,
				NodeID:                     "node-a",
			}}
			svc.ensureSecretAuditSink()
			t.Cleanup(svc.CloseSecretAuditSink)
			stopSecretAuditPruneTickerForTest(svc)
			svc.cfg.SecretAuditRetentionDays = 1
			now := time.Now().UTC()
			for _, ev := range []SecretAuditEvent{
				{Time: now.Add(-10 * time.Second), EventID: "fresh-1", SandboxID: "sb"},
				{Time: now.Add(-48 * time.Hour), EventID: "stepped-back", SandboxID: "sb"},
				{Time: now, EventID: "fresh-2", SandboxID: "sb"},
			} {
				if err := svc.secretAuditFile.EmitDurable(ev); err != nil {
					t.Fatal(err)
				}
			}
			w := &anchorWitness{}
			if tc.anchor {
				day := auditlog.AnchorDayFor(now.AddDate(0, 0, -1))
				w.anchors = map[string]controlplane.AnchorHead{"node-a": {HeadHex: recordNamed(t, svc.secretAuditFile.path, "fresh-2").EventHash, StoredAt: day.Add(time.Hour), Day: day}}
			}
			svc.auditWitness = w
			if err := svc.PruneSecretAudit(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := stubbedIDs(retentionTestEvents(t, svc.secretAuditFile.path)); !slices.Equal(got, tc.want) {
				t.Fatalf("stubs = %q, want %q", got, tc.want)
			}
			if ev := recordNamed(t, svc.secretAuditFile.path, "stepped-back"); tc.want == nil && ev.SandboxID != "sb" {
				t.Fatalf("the record waiting for the anchor lost its payload: %+v", ev)
			}
		})
	}
}

// A prune that only waits for the anchor changes nothing: with no prefix
// to drop and no stub to cut, the file is not rewritten, so its export
// generation does not restart.
func TestFileAuditSinkPruneThatWaitsForTheAnchorRewritesNothing(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		anchor func(evs []SecretAuditEvent) pruneAnchor
	}{
		{name: "no anchor", anchor: func([]SecretAuditEvent) pruneAnchor { return pruneAnchor{required: true} }},
		{name: "the anchor is before the expired record", anchor: func(evs []SecretAuditEvent) pruneAnchor {
			return pruneAnchor{required: true, head: evs[0].EventHash}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := retentionTestSink(t,
				SecretAuditEvent{Time: now.Add(-10 * time.Second), EventID: "fresh-1", SandboxID: "sb", Result: secretAuditResultSuccess},
				SecretAuditEvent{Time: now.Add(-48 * time.Hour), EventID: "stepped-back", SandboxID: "sb", Result: secretAuditResultSuccess},
				SecretAuditEvent{Time: now, EventID: "fresh-2", SandboxID: "sb", Result: secretAuditResultSuccess},
			)
			before, err := os.ReadFile(sink.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := sink.pruneWithAnchor(now.Add(-24*time.Hour), "", "", tc.anchor(retentionTestEvents(t, sink.path))); err != nil {
				t.Fatal(err)
			}
			if after, _ := os.ReadFile(sink.path); !bytes.Equal(before, after) {
				t.Fatalf("the prune rewrote the file:\n%s\n---\n%s", before, after)
			}
		})
	}
}

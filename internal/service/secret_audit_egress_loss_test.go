package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// lossLine is a worker's loss line, as the worker writes it
// (auditlog.LossMarker): what it lost, why, and for which sandbox, with that
// sandbox's capability. The node name is the worker's claim.
func lossLine(t *testing.T, claim, reason string, dropped int64, capability string) []byte {
	t.Helper()
	line, err := json.Marshal(auditlog.SpillRecord{
		Event:      auditlog.LossMarker("evil-node", claim, reason, dropped, time.Now().UTC()),
		Capability: capability,
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

func readChain(t *testing.T, path string) []SecretAuditEvent {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []SecretAuditEvent
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// TestDrainTurnsAVerifiedLossIntoTheSandboxRecord is #2290's second and
// third points: a worker reports why it lost records, and for which
// sandbox. A loss whose capability checks becomes an egress record of that
// sandbox, like the budget's rate_limited record: indexed under the sandbox
// alone, so no other tenant's page shows it. One that does not check stays
// a node gap, as before, with the reason.
func TestDrainTurnsAVerifiedLossIntoTheSandboxRecord(t *testing.T) {
	now := time.Now().UTC()
	foreign, err := auditlog.MintEgressCapability("some-other-key", "sb-a", "inc-a", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		line       func(t *testing.T) []byte
		wantKind   string
		wantSB     string
		wantReason string
		wantDrop   int64
	}{
		{
			name: "a queue overflow for a sandbox",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "overflow", 5, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonOverflow, wantDrop: 5,
		},
		{
			name: "a failed spill write for a sandbox",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "spill_write_failed", 5, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonSpillWriteFailed, wantDrop: 5,
		},
		{
			// #2315: records that reached a stopping worker after its last
			// write closed its queue. The reason is kept, not read as
			// overflow.
			name: "records a stopping worker could not write",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "worker_stopped", 4, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonWorkerStopped, wantDrop: 4,
		},
		{
			// #2057 review (R33): worker_killed_writing is sandboxd's own
			// mark, for a worker it killed in its last write. A worker that
			// claims it, to make its loss look like one, gets overflow.
			name: "a worker cannot claim sandboxd's killed-in-its-last-write",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "worker_killed_writing", 3, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonOverflow, wantDrop: 3,
		},
		{
			name: "the sandbox is the capability's, not the claim's",
			line: func(t *testing.T) []byte {
				return lossLine(t, "victim", "overflow", 2, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonOverflow, wantDrop: 2,
		},
		{
			name: "a reason not on the list is overflow",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "disk_on_fire", 1, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonOverflow, wantDrop: 1,
		},
		{
			name: "no count is one",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "overflow", 0, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(time.Hour)))
			},
			wantKind: secretAuditKindEgress, wantSB: "sb-a", wantReason: secretAuditReasonOverflow, wantDrop: 1,
		},
		{
			name:     "no capability: a node gap with the reason",
			line:     func(t *testing.T) []byte { return lossLine(t, "sb-a", "spill_write_failed", 5, "") },
			wantKind: secretAuditKindGap, wantReason: secretAuditReasonSpillWriteFailed, wantDrop: 5,
		},
		{
			name: "an expired capability: a node gap",
			line: func(t *testing.T) []byte {
				return lossLine(t, "sb-a", "overflow", 5, mintDrainTestCapability(t, "sb-a", "inc-a", now.Add(-time.Minute)))
			},
			wantKind: secretAuditKindGap, wantReason: secretAuditReasonOverflow, wantDrop: 5,
		},
		{
			name:     "a capability under another key: a node gap",
			line:     func(t *testing.T) []byte { return lossLine(t, "sb-a", "overflow", 5, foreign) },
			wantKind: secretAuditKindGap, wantReason: secretAuditReasonOverflow, wantDrop: 5,
		},
		{
			name:     "an old worker's gap",
			line:     func(t *testing.T) []byte { return gapLine(t, "old-gap") },
			wantKind: secretAuditKindGap, wantReason: secretAuditReasonOverflow, wantDrop: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := newDrainTestSink(t)
			if err := os.WriteFile(sink.spillPath, tc.line(t), 0o600); err != nil {
				t.Fatal(err)
			}
			requireSpillDrained(t, sink, "drainSpill returned false")
			chain := readChain(t, sink.path)
			if len(chain) != 1 {
				t.Fatalf("chain = %+v, want one record", chain)
			}
			got := chain[0]
			if got.Kind != tc.wantKind || got.SandboxID != tc.wantSB || got.Reason != tc.wantReason || got.Dropped != tc.wantDrop {
				t.Fatalf("record %+v, want kind %s sandbox %q reason %s dropped %d", got, tc.wantKind, tc.wantSB, tc.wantReason, tc.wantDrop)
			}
			switch tc.wantKind {
			case secretAuditKindEgress:
				// Everything identity-bearing is the server's, as on an
				// egress line, and it is no dial.
				if got.IncarnationID != "inc-a" || got.OwnerRef != "acct-sb-a" || got.Actor != "node-self" || got.NodeID != "node-self" ||
					got.Result != secretAuditResultSuccess || got.Destination != "" || got.Network != "" {
					t.Fatalf("loss record %+v", got)
				}
				key, ok := secretAuditIndexKeyFor(got)
				if !ok || key.SandboxID != "sb-a" || key.IncarnationID != "inc-a" {
					t.Fatalf("loss record indexed under %+v, %v; want sb-a's own list", key, ok)
				}
				if secretAuditEventMatches(got, "sb-b", "", "", time.Time{}, "") {
					t.Fatal("another sandbox's page shows the loss record")
				}
				if !secretAuditEventMatches(got, "sb-a", "inc-a", secretAuditKindEgress, time.Time{}, "") {
					t.Fatal("the sandbox's own page does not show its loss record")
				}
			case secretAuditKindGap:
				if got.SandboxID != "" || got.IncarnationID != "" || got.OwnerRef != "" || got.Actor != "" {
					t.Fatalf("a node gap named someone: %+v", got)
				}
			}
			raw, _ := os.ReadFile(sink.path)
			if strings.Contains(string(raw), "evil-node") || strings.Contains(string(raw), "victim") || strings.Contains(string(raw), "capability") {
				t.Fatalf("worker-claimed fields reached the chain:\n%s", raw)
			}
		})
	}
}

// TestASiblingCannotFileALossForAnotherSandbox: in privilege mode split
// each worker writes only its own folder (the 0700 root above the folders,
// and the one folder descriptor the helper hands it). If a line with
// another sandbox's capability is still found in a sandbox's folder, the
// drain refuses that capability there, for a loss line as for an egress
// line, so the loss stays a node gap that names no one.
func TestASiblingCannotFileALossForAnotherSandbox(t *testing.T) {
	s, root := workerSpillSink(t)
	s.spillVerify = func(capability string, _ time.Time) (string, string, error) {
		return capability, "inc-" + capability, nil
	}
	s.spillActor = func() string { return "node-self" }
	mine := filepath.Join(root, "sb-alpha")
	if err := os.Mkdir(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(mine, auditlog.LockFileName), nil)
	cov96aWrite(t, filepath.Join(mine, auditlog.SpillFileName), append(
		lossLine(t, "alpha", "overflow", 2, "alpha"),
		lossLine(t, "beta", "spill_write_failed", 7, "beta")...))
	unauthenticated := auditSpillUnauthenticatedTotal.Value()
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	if d := auditSpillUnauthenticatedTotal.Value() - unauthenticated; d != 1 {
		t.Fatalf("aerolvm_audit_spill_unauthenticated_total +%d, want +1 (beta's line)", d)
	}
	var alpha, nodeGap int64
	for _, ev := range readChain(t, s.path) {
		switch {
		case ev.SandboxID == "beta" || ev.IncarnationID == "inc-beta":
			t.Fatalf("a loss for beta was filed from alpha's folder: %+v", ev)
		case ev.Kind == secretAuditKindEgress && ev.SandboxID == "alpha":
			alpha += ev.Dropped
		case ev.Kind == secretAuditKindGap && ev.SandboxID == "":
			if ev.Reason != secretAuditReasonSpillWriteFailed {
				t.Fatalf("the refused loss lost its reason: %+v", ev)
			}
			nodeGap += ev.Dropped
		}
	}
	if alpha != 2 || nodeGap != 7 {
		t.Fatalf("alpha's loss %d, node gap %d; want 2 and 7 (no loss is dropped, only its name)", alpha, nodeGap)
	}
}

// A loss record is not a dial: the budget does not refuse it, and the
// egress_unverified record counts only the dials.
func TestLossRecordSkipsTheBudgetAndTheUnverifiedCount(t *testing.T) {
	sink := newDrainTestSink(t)
	sink.egressQuota = newEgressAuditQuota(0.001, 1, time.Hour)
	capability := mintDrainTestCapability(t, "sb-a", "inc-a", time.Now().Add(time.Hour))
	payload := spillLines(t, auditlog.SpillRecord{
		Event:      SecretAuditEvent{EventID: "ae-dial", Kind: secretAuditKindEgress, Destination: "1.1.1.1:443", Network: "tcp"},
		Capability: capability,
	})
	payload = append(payload, lossLine(t, "sb-a", "overflow", 3, capability)...)
	if err := os.WriteFile(sink.spillPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	requireSpillDrained(t, sink, "drainSpill returned false")
	var dials, losses int
	var marked int64
	for _, ev := range readChain(t, sink.path) {
		switch {
		case ev.Kind == secretAuditKindEgress && ev.Dropped > 0:
			losses++
		case ev.Kind == secretAuditKindEgress:
			dials++
		case ev.Kind == secretAuditKindEgressUnverified:
			marked += ev.Dropped
		}
	}
	if dials != 1 || losses != 1 || marked != 1 {
		t.Fatalf("dials %d, loss records %d, egress_unverified count %d; want 1, 1, 1", dials, losses, marked)
	}
}

package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// lossWant is one loss marker a test expects on the spill, in order.
type lossWant struct {
	sandboxID, capability, reason string
	dropped                       int64
}

// TestWorkerEgressLossMarkers is #2290's two other points on the worker's
// side: a loss says why (a full queue, or a spill write that failed), and
// for which sandbox, with that sandbox's capability, so the drain can file
// it under the sandbox instead of as a node gap every page shows.
func TestWorkerEgressLossMarkers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		queue int
		run   func(t *testing.T, s *workerEgressSpiller)
		want  []lossWant
	}{
		{
			name: "a full post queue, per sandbox",
			run: func(t *testing.T, s *workerEgressSpiller) {
				prev := workerEgressSpill.Swap(s)
				t.Cleanup(func() { workerEgressSpill.Store(prev) })
				for range 3 {
					noteWorkerEgressOverflow("sb-a", "cap-a")
				}
				noteWorkerEgressOverflow("sb-b", " cap-b ")
				noteWorkerEgressOverflow("sb-b", "cap-b")
			},
			want: []lossWant{{"sb-a", "cap-a", auditlog.LossOverflow, 3}, {"sb-b", "cap-b", auditlog.LossOverflow, 2}},
		},
		{
			name: "the dial path's full queue",
			run: func(t *testing.T, s *workerEgressSpiller) {
				prev := workerEgressSpill.Swap(s)
				t.Cleanup(func() { workerEgressSpill.Store(prev) })
				full := newEgressQueue(1)
				sendWorkerEgress(full, egressAuditJob{sandboxID: "sb-a", capability: "cap-a"})
				sendWorkerEgress(full, egressAuditJob{sandboxID: "sb-a", capability: "cap-a"})
				sendWorkerEgress(full, egressAuditJob{sandboxID: "sb-b", capability: "cap-b"})
				if len(full.ch) != 1 || full.pending.Load() != 1 {
					t.Fatalf("queue holds %d jobs (%d pending), want the first", len(full.ch), full.pending.Load())
				}
			},
			want: []lossWant{{"sb-a", "cap-a", auditlog.LossOverflow, 1}, {"sb-b", "cap-b", auditlog.LossOverflow, 1}},
		},
		{
			name: "a record with no capability names no sandbox",
			run: func(t *testing.T, s *workerEgressSpiller) {
				s.noteLoss("sb-a", "  ", auditlog.LossOverflow, 2)
				s.noteLoss("sb-b", "", auditlog.LossOverflow, 1)
			},
			want: []lossWant{{"", "", auditlog.LossOverflow, 3}},
		},
		{
			name: "a failed write: each record under its own sandbox",
			run: func(t *testing.T, s *workerEgressSpiller) {
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-b", Kind: "egress"}, Capability: "cap-b"})
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
				s.noteLoss("sb-a", "cap-a", auditlog.LossOverflow, 5)
				failOnce(t, s)
			},
			want: []lossWant{
				{"sb-a", "cap-a", auditlog.LossOverflow, 5},
				{"sb-a", "cap-a", auditlog.LossSpillWriteFailed, 2},
				{"sb-b", "cap-b", auditlog.LossSpillWriteFailed, 1},
			},
		},
		{
			name:  "a full spill queue while the writer fails",
			queue: 1,
			run: func(t *testing.T, s *workerEgressSpiller) {
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
				failOnce(t, s)
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
			},
			// One lost by the failed write, one by the queue it left full;
			// the third is still queued and written as a record.
			want: []lossWant{{"sb-a", "cap-a", auditlog.LossSpillWriteFailed, 2}},
		},
		{
			name:  "a full spill queue after a good write is a full queue again",
			queue: 1,
			run: func(t *testing.T, s *workerEgressSpiller) {
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
				failOnce(t, s)
				if _, err := s.drainOnce(nil); err != nil {
					t.Fatal(err)
				}
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
				s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-a", Kind: "egress"}, Capability: "cap-a"})
			},
			// The first write reports the failed one; the full queue after
			// it is a burst.
			want: []lossWant{{"sb-a", "cap-a", auditlog.LossSpillWriteFailed, 1}, {"sb-a", "cap-a", auditlog.LossOverflow, 1}},
		},
		{
			name: "past the ledger's bound a loss names no sandbox",
			run: func(t *testing.T, s *workerEgressSpiller) {
				for i := range workerEgressOwedMax {
					s.noteLoss(fmt.Sprintf("sb-%04d", i), fmt.Sprintf("cap-%04d", i), auditlog.LossOverflow, 1)
				}
				s.noteLoss("sb-late", "cap-late", auditlog.LossOverflow, 3)
				s.noteLoss("sb-0000", "cap-0000", auditlog.LossOverflow, 1)
			},
			want: func() []lossWant {
				// "" sorts first; sb-0000 got its second record, sb-late
				// did not fit.
				w := []lossWant{{"", "", auditlog.LossOverflow, 3}}
				for i := range workerEgressOwedMax {
					n := int64(1)
					if i == 0 {
						n = 2
					}
					w = append(w, lossWant{fmt.Sprintf("sb-%04d", i), fmt.Sprintf("cap-%04d", i), auditlog.LossOverflow, n})
				}
				return w
			}(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := newWorkerEgressSpiller(dir, "n-loss")
			if tc.queue > 0 {
				s.ch = make(chan workerEgressSpillRecord, tc.queue)
			}
			before := workerEgressDropped.Load()
			tc.run(t, s)
			var wantDropped int64
			for _, w := range tc.want {
				wantDropped += w.dropped
			}
			if got := workerEgressDropped.Load() - before; got != wantDropped {
				t.Fatalf("drop count +%d, want +%d", got, wantDropped)
			}
			for {
				n, err := s.drainOnce(nil)
				if err != nil {
					t.Fatal(err)
				}
				if n == 0 {
					break
				}
			}
			var got []lossWant
			for _, rec := range readWorkerSpillRecords(t, dir) {
				ev := rec.Event
				if ev.Kind != "gap" {
					continue
				}
				if ev.Result != "gap" || ev.NodeID != "n-loss" || ev.Actor != "n-loss" {
					t.Fatalf("loss marker %+v", ev)
				}
				got = append(got, lossWant{ev.SandboxID, rec.Capability, ev.Reason, ev.Dropped})
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("loss markers\n got %v\nwant %v", got, tc.want)
			}
			if s.owedTotal() != 0 {
				t.Fatalf("%d still owed after a good write", s.owedTotal())
			}
		})
	}
}

// failOnce makes s's next append fail, as a spill folder the worker cannot
// write does, and puts the good file back after.
func failOnce(t *testing.T, s *workerEgressSpiller) {
	t.Helper()
	bad := t.TempDir()
	if err := os.Mkdir(filepath.Join(bad, workerEgressSpillFile), 0o700); err != nil {
		t.Fatal(err)
	}
	good := s.file
	s.file = auditlog.SpillFileIn(bad)
	if _, err := s.drainOnce(nil); err == nil {
		t.Fatal("an append into a folder named like the spill file worked")
	}
	if !s.failing.Load() {
		t.Fatal("a failed append left the writer marked healthy")
	}
	s.file = good
}

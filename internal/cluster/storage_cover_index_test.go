package cluster

import (
	"bytes"
	"expvar"
	"io"
	"reflect"
	"sort"
	"testing"
	"time"
)

// Regression tests for storage_cover_index.go (#2702, cluster version 56):
// the cover by log index, the reused-ID bound, the orphaned reports of
// deleted owners, the raise of the active version, replay from every
// snapshot cut and the rule below the version (CLAUDE.md rule 6).

// indexLog applies commands at consecutive log indexes from 1, as Raft
// does.
type indexLog struct {
	t *testing.T
	f *placementFSM
	n uint64
}

func newIndexLog(t *testing.T) *indexLog {
	return &indexLog{t: t, f: newPlacementFSM()}
}

func (l *indexLog) apply(cmds ...command) uint64 {
	l.t.Helper()
	for _, cmd := range cmds {
		l.n++
		if err, ok := applyDenyLogAt(l.t, l.f, l.n, cmd).(error); ok && err != nil {
			l.t.Fatalf("entry %d (op %d): %v", l.n, cmd.Op, err)
		}
	}
	return l.n
}

func ownerReport(reporter string, seq uint64, at int64, owed map[string]int) command {
	return command{Op: opReportStorageObligations, StampUnixNano: at, ObligationReports: []StorageObligationReport{
		{Reporter: reporter, Seq: seq, Owed: owed},
	}}
}

func retireCmd(node string, fence int64) command {
	return command{Op: opRetireNodeStorage, NodeID: node, StampUnixNano: fence,
		StorageRetirement: &NodeStorageRetirement{NodeID: node, AttestedUnixNano: fence}}
}

// owedAndOrphaned reads the two gauges' figures straight from the FSM.
func owedAndOrphaned(f *placementFSM) (owed, orphaned map[string]int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.owedNoJobLocked(), f.orphanedCopiesLocked()
}

// The #2694 review's probe B, both ways: a dead owner's last report is
// batched by the leader at t, and the server that takes the attestation a
// moment later has a clock a second behind. Below the version the stamp
// rule leaves the report listed for good; at 56 the attestation covers it
// because it came earlier in the log, and a report after it shows again.
func TestAttestationCoversByLogIndex(t *testing.T) {
	const t0 = int64(10_000_000_000)
	sec := int64(time.Second)
	for _, tc := range []struct {
		name   string
		fv     int
		listed bool
	}{
		{"below the version: the stamp rule", storageCoverIndexFSMOpsVersion - 1, true},
		{"at the version: the log index", storageCoverIndexFSMOpsVersion, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newIndexLog(t)
			l.apply(activeCmd(tc.fv, 0, "v0.8.1", t0))
			at := l.apply(ownerReport("w-dead", 1, t0+10*sec, map[string]int{"n1": 3}))
			attested := l.apply(retireCmd("n1", t0+10*sec-sec))
			owed, _ := owedAndOrphaned(l.f)
			if listed := owed["n1"] == 3; listed != tc.listed {
				t.Fatalf("owed %v, want n1 listed %v", owed, tc.listed)
			}
			rec := l.f.storageRetirements["n1"]
			r := l.f.obligationReports["w-dead"]
			if tc.fv < storageCoverIndexFSMOpsVersion {
				if rec.CoverIndex != 0 || r.ReceivedIndex != 0 {
					t.Fatalf("below the version: record %+v, report %+v; want no index, as an older build", rec, r)
				}
				return
			}
			if rec.CoverIndex != attested || r.ReceivedIndex != at || rec.AttestedUnixNano != t0+9*sec {
				t.Fatalf("record %+v, report %+v; want the entries' indexes and the fence unchanged", rec, r)
			}
			l.apply(ownerReport("w-dead", 2, t0, map[string]int{"n1": 1}))
			if owed, _ := owedAndOrphaned(l.f); owed["n1"] != 1 {
				t.Fatalf("a report after the attestation: owed %v, want n1 1, whatever its stamp", owed)
			}
		})
	}
}

// The index is the FSM's word, never the entry's: a proposer that sends
// one is overwritten, below the version too, where it stays 0 as an
// older build, which drops the field, records it. A report applied before
// the version has no index and came before any attestation with one.
func TestCoverIndexIsTheFSMsOwn(t *testing.T) {
	const t0 = int64(10_000_000_000)
	l := newIndexLog(t)
	l.apply(activeCmd(storageCoverIndexFSMOpsVersion-1, 0, "v0.8.0", t0))
	sent := ownerReport("w1", 1, t0+5, map[string]int{"n1": 2})
	sent.ObligationReports[0].ReceivedIndex = 999
	l.apply(sent)
	forged := retireCmd("n2", t0+6)
	forged.StorageRetirement.CoverIndex = 999
	l.apply(forged)
	if r, rec := l.f.obligationReports["w1"], l.f.storageRetirements["n2"]; r.ReceivedIndex != 0 || rec.CoverIndex != 0 {
		t.Fatalf("below the version: report %+v, record %+v; want both indexes 0", r, rec)
	}
	l.apply(activeCmd(storageCoverIndexFSMOpsVersion, storageCoverIndexFSMOpsVersion-1, "v0.8.1", t0+7))
	sent = ownerReport("w2", 1, t0+8, map[string]int{"n3": 1})
	sent.ObligationReports[0].ReceivedIndex = 1
	at := l.apply(sent)
	forged = retireCmd("n1", t0) // a fence before w1's stamp: the stamp rule would list it
	forged.StorageRetirement.CoverIndex = 1
	attested := l.apply(forged)
	if r, rec := l.f.obligationReports["w2"], l.f.storageRetirements["n1"]; r.ReceivedIndex != at || rec.CoverIndex != attested {
		t.Fatalf("report %+v, record %+v; want the indexes %d and %d", r, rec, at, attested)
	}
	if owed, _ := owedAndOrphaned(l.f); owed["n1"] != 0 || owed["n3"] != 1 {
		t.Fatalf("owed %v: want w1's report from before the version covered, and n3 listed", owed)
	}
}

// reusedIDCoverLog is a reused ID's log at version fv: wkr-x is deleted,
// w1 reports a debt to it between the delete and the fresh join, the
// join, then w2 reports one after it, which can be the new machine's.
// The attestation's fence is the delete's (the proposer's clamp). raiseAt
// raises the version to 56 just before the attestation when fv is lower.
func reusedIDCoverLog(t *testing.T, fv int, raise bool) (*indexLog, uint64) {
	t.Helper()
	const stamp = int64(10_000_000_000)
	del := stamp + 1
	minute := int64(time.Minute)
	_, tok := testJoinToken(t, JoinRoleWorker, stamp, 0, true)
	l := newIndexLog(t)
	l.apply(
		activeCmd(fv, 0, "v0.8.0", stamp),
		putTokenCmd(tok, stamp),
		admitCmd(tok.ID, "wkr-x", JoinRoleWorker, testKey("old"), stamp),
		denyCmd("wkr-x", del),
		drainCmd("wkr-x", true, false, del),
		ownerReport("w1", 1, del+minute, map[string]int{"wkr-x": 3}),
	)
	join := l.apply(admitCmd(tok.ID, "wkr-x", JoinRoleWorker, testKey("new"), del+2*minute))
	l.apply(ownerReport("w2", 1, del+3*minute, map[string]int{"wkr-x": 2}))
	if raise {
		l.apply(activeCmd(storageCoverIndexFSMOpsVersion, fv, "v0.8.1", del+4*minute))
	}
	l.apply(retireCmd("wkr-x", del))
	return l, join
}

// A reused ID (P3-1, P3-2): the attestation covers no report received
// after the fresh join, which can count the new machine's copies, and
// covers every one before it, between the delete and the join too, which
// the stamp rule left listed. The join's index is the tombstone's, read
// from the FSM. A tombstone from before the version has none, and the
// stamp rule stays.
func TestCoverIndexOfAReusedID(t *testing.T) {
	l, join := reusedIDCoverLog(t, storageCoverIndexFSMOpsVersion, false)
	if tomb := l.f.revokedKeys[nodeCertsTombstoneKey("wkr-x")]; tomb.RevokedIndex != join {
		t.Fatalf("tombstone %+v, want the join's index %d", tomb, join)
	}
	if rec := l.f.storageRetirements["wkr-x"]; rec.CoverIndex != join {
		t.Fatalf("record %+v, want the cover bound at the join, %d", rec, join)
	}
	views := l.f.storageObligationViews(nil, time.Unix(0, 20_000_000_000))
	if len(views) != 1 || !views[0].NoJob || views[0].PendingDeletes != 2 || len(views[0].Reporters) != 1 || views[0].Reporters[0].NodeID != "w2" {
		t.Fatalf("views %+v, want only w2's debt after the join listed", views)
	}

	for _, tc := range []struct {
		name  string
		fv    int
		raise bool
	}{
		{"below the version", storageCoverIndexFSMOpsVersion - 1, false},
		{"a tombstone from before the version", storageCoverIndexFSMOpsVersion - 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, _ := reusedIDCoverLog(t, tc.fv, tc.raise)
			if tomb, rec := l.f.revokedKeys[nodeCertsTombstoneKey("wkr-x")], l.f.storageRetirements["wkr-x"]; tomb.RevokedIndex != 0 || rec.CoverIndex != 0 {
				t.Fatalf("tombstone %+v, record %+v; want the stamp rule", tomb, rec)
			}
			if owed, _ := owedAndOrphaned(l.f); owed["wkr-x"] != 5 {
				t.Fatalf("owed %v, want both reports listed, as the stamp rule does", owed)
			}
		})
	}
}

// A deleted owner's report (P2-1, option a): at the version the delete
// moves it to the orphaned reports, so the node it names leaves the
// no-job list and its gauge, and shows its orphaned copies instead, with
// no alert. An attestation of the node covers them; its revoke brings
// them back. A report the leader batched before the delete and applies
// after it updates the orphaned one, never the live list. Below the
// version the report stays live, as an older build keeps it.
func TestDeletedOwnersReportIsOrphaned(t *testing.T) {
	const t0 = int64(10_000_000_000)
	now := time.Unix(0, t0+int64(time.Hour))
	l := newIndexLog(t)
	g, og := owedGauge(l.f), orphanedGauge(l.f)
	l.apply(
		activeCmd(storageCoverIndexFSMOpsVersion, 0, "v0.8.1", t0),
		ownerReport("w1", 1, t0+1, map[string]int{"n1": 2, "n2": 1}),
		ownerReport("w-quiet", 1, t0+1, nil),
	)
	if owed, orphaned := owedAndOrphaned(l.f); owed["n1"] != 2 || owed["n2"] != 1 || len(orphaned) != 0 {
		t.Fatalf("before the delete: owed %v, orphaned %v", owed, orphaned)
	}
	l.apply(denyCmd("w1", t0+2), denyCmd("w-quiet", t0+2))
	if _, live := l.f.obligationReports["w1"]; live {
		t.Fatal("the deleted owner's report is still a live report")
	}
	if _, kept := l.f.obligationReports["w-quiet"]; kept || len(l.f.orphanedReports) != 1 {
		t.Fatalf("orphaned %v: want only w1's, a report that owes nothing records no copy", l.f.orphanedReports)
	}
	owed, orphaned := owedAndOrphaned(l.f)
	if len(owed) != 0 || orphaned["n1"] != 2 || orphaned["n2"] != 1 {
		t.Fatalf("after the delete: owed %v, orphaned %v; want no debt owed and both copies orphaned", owed, orphaned)
	}
	if s, o := owedSeries(g), owedSeries(og); len(s) != 0 || o["n1"] != 2 || o["n2"] != 1 {
		t.Fatalf("gauges: owed %v, orphaned %v", s, o)
	}
	views := l.f.storageObligationViews(nil, now)
	if len(views) != 2 {
		t.Fatalf("views %+v, want n1 and n2", views)
	}
	if v := views[0]; v.NodeID != "n1" || !v.NoJob || v.PendingDeletes != 0 || v.OrphanedCopies != 2 || v.ReadyForAttestation ||
		!reflect.DeepEqual(v.OrphanedOwners, []StorageObligationReporter{{NodeID: "w1", Owed: 2, ReportedAt: time.Unix(0, t0+1).UTC()}}) {
		t.Fatalf("n1 = %+v, want 2 orphaned copies from w1, nothing owed, never ready", v)
	}

	// An attestation of n2 covers its orphaned copy; the revoke brings it
	// back.
	l.apply(retireCmd("n2", t0+3))
	if _, orphaned := owedAndOrphaned(l.f); orphaned["n2"] != 0 || orphaned["n1"] != 2 || owedSeries(og)["n2"] != 0 {
		t.Fatalf("after n2's attestation: orphaned %v, gauge %v", orphaned, owedSeries(og))
	}
	l.apply(command{Op: opRevokeNodeStorage, NodeID: "n2"})
	if _, orphaned := owedAndOrphaned(l.f); orphaned["n2"] != 1 || owedSeries(og)["n2"] != 1 {
		t.Fatalf("after the revoke: orphaned %v", orphaned)
	}

	// The late report of the deleted owner: newer counts update its
	// orphaned report; an older or empty one changes nothing.
	l.apply(ownerReport("w1", 2, t0+4, map[string]int{"n1": 1}))
	l.apply(ownerReport("w1", 1, t0+5, map[string]int{"n1": 9}))
	l.apply(ownerReport("w1", 3, t0+6, nil))
	if _, live := l.f.obligationReports["w1"]; live {
		t.Fatal("a late report of a deleted owner went live")
	}
	if _, orphaned := owedAndOrphaned(l.f); orphaned["n1"] != 1 || orphaned["n2"] != 0 {
		t.Fatalf("after the late reports: orphaned %v, want w1's newest counts only", orphaned)
	}

	// A new machine that joins with the ID reports live; the old owner's
	// copies stay orphaned. A second delete keeps both owners' counts.
	_, tok := testJoinToken(t, JoinRoleWorker, t0, 0, true)
	l.apply(putTokenCmd(tok, t0+7), admitCmd(tok.ID, "w1", JoinRoleWorker, testKey("w1-new"), t0+8))
	l.apply(ownerReport("w1", 4, t0+9, map[string]int{"n1": 5}))
	if owed, orphaned := owedAndOrphaned(l.f); owed["n1"] != 5 || orphaned["n1"] != 1 {
		t.Fatalf("after the rejoin: owed %v, orphaned %v", owed, orphaned)
	}
	l.apply(denyCmd("w1", t0+10))
	if owed, orphaned := owedAndOrphaned(l.f); len(owed) != 0 || orphaned["n1"] != 6 || len(l.f.orphanedReports) != 2 {
		t.Fatalf("after the second delete: owed %v, orphaned %v (%d reports), want both owners' copies", owed, orphaned, len(l.f.orphanedReports))
	}

	// Below the version the deleted owner's report stays live.
	old := newIndexLog(t)
	old.apply(
		activeCmd(storageCoverIndexFSMOpsVersion-1, 0, "v0.8.0", t0),
		ownerReport("w1", 1, t0+1, map[string]int{"n1": 2}),
		denyCmd("w1", t0+2),
	)
	if owed, orphaned := owedAndOrphaned(old.f); owed["n1"] != 2 || len(orphaned) != 0 || len(old.f.orphanedReports) != 0 {
		t.Fatalf("below the version: owed %v, orphaned %v", owed, orphaned)
	}
}

// orphanedGauge gives f an orphaned-copies gauge of its own.
func orphanedGauge(f *placementFSM) *expvar.Map {
	g := new(expvar.Map).Init()
	f.mu.Lock()
	f.orphanedCopiesGauge = g
	f.mu.Unlock()
	return g
}

// A node whose only debts are orphaned still gets its storage job (the
// coordinator's check on option a): a drain or a delete of it opens one,
// and a job opened before the owner's delete stays open. Orphaned copies
// do not hold the job back from ready; the attestation covers them.
func TestOrphanedCopiesKeepTheStorageJob(t *testing.T) {
	const t0 = int64(10_000_000_000)
	now := time.Unix(0, t0+int64(time.Minute))
	l := newIndexLog(t)
	l.apply(
		activeCmd(storageCoverIndexFSMOpsVersion, 0, "v0.8.1", t0),
		ownerReport("w1", 1, t0+1, map[string]int{"n-drain": 2, "n-delete": 1, "n-open": 4}),
		drainCmd("n-open", true, false, t0+2),
		denyCmd("w1", t0+3),
	)
	if _, open := l.f.storageObligations["n-open"]; !open {
		t.Fatal("the job opened before the owner's delete did not stay open")
	}
	l.apply(
		drainCmd("n-drain", true, false, t0+4),
		denyCmd("n-delete", t0+5),
		drainCmd("n-delete", true, false, t0+5),
	)
	for _, node := range []string{"n-drain", "n-delete", "n-open"} {
		if _, open := l.f.storageObligations[node]; !open {
			t.Fatalf("%s has no job: its orphaned copies must open it", node)
		}
	}
	for _, v := range l.f.storageObligationViews(nil, now) {
		if v.NoJob || v.PendingDeletes != 0 || v.OrphanedCopies == 0 || !v.ReadyForAttestation {
			t.Fatalf("%s = %+v, want a job with its orphaned copies, ready", v.NodeID, v)
		}
	}
	l.apply(retireCmd("n-drain", t0+6))
	if _, orphaned := owedAndOrphaned(l.f); orphaned["n-drain"] != 0 {
		t.Fatalf("after the attestation: orphaned %v", orphaned)
	}
}

// The raise of the active version (P2-2): crossing 56 by
// opSetActiveVersion moves the reports of the owners deleted before it,
// in that entry (a rollout's finalize: TestFSMRolloutFinalizeCrossesStorageCoverIndex).
// A jump from 55 to 57 crosses it too. A raise from 56 does not, nor a
// re-set of 56, nor a restore.
func TestStorageCoverIndexRaise(t *testing.T) {
	const t0 = int64(10_000_000_000)
	below := storageCoverIndexFSMOpsVersion - 1
	deletedBefore := func(l *indexLog) {
		l.apply(
			ownerReport("w-gone", 1, t0+1, map[string]int{"n1": 2}),
			ownerReport("w-live", 1, t0+1, map[string]int{"n1": 1}),
			denyCmd("w-gone", t0+2),
		)
		if _, live := l.f.obligationReports["w-gone"]; !live {
			l.t.Fatal("below the version the deleted owner's report left the live ones")
		}
	}
	moved := func(t *testing.T, l *indexLog) {
		t.Helper()
		owed, orphaned := owedAndOrphaned(l.f)
		if _, live := l.f.obligationReports["w-gone"]; live || owed["n1"] != 1 || orphaned["n1"] != 2 {
			t.Fatalf("after the raise: owed %v, orphaned %v; want w-gone's report orphaned and w-live's live", owed, orphaned)
		}
	}
	for _, tc := range []struct {
		name string
		to   int
	}{
		{"55 to 56", storageCoverIndexFSMOpsVersion},
		{"55 to 57", storageCoverIndexFSMOpsVersion + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newIndexLog(t)
			l.apply(activeCmd(below, 0, "v0.8.0", t0))
			deletedBefore(l)
			l.apply(activeCmd(tc.to, below, "v0.8.1", t0+3))
			moved(t, l)
		})
	}

	// At or above the version a raise moves nothing: the delete did. A
	// live report of a denied owner, which no log makes at 56, stays where
	// a restore or a raise from 56 finds it.
	planted := func(fv int) *indexLog {
		l := newIndexLog(t)
		l.apply(activeCmd(fv, 0, "v0.8.1", t0))
		l.f.mu.Lock()
		l.f.obligationReports["w-gone"] = StorageObligationReport{Reporter: "w-gone", Seq: 1, Owed: map[string]int{"n1": 2}, ReceivedUnixNano: t0}
		if l.f.deniedNodes == nil {
			l.f.deniedNodes = map[string]NodeDenyRecord{}
		}
		l.f.deniedNodes["w-gone"] = NodeDenyRecord{NodeID: "w-gone", DeniedUnixNano: t0}
		l.f.mu.Unlock()
		return l
	}
	for _, tc := range []struct {
		name string
		cmd  command
	}{
		{"56 to 57", activeCmd(storageCoverIndexFSMOpsVersion+1, storageCoverIndexFSMOpsVersion, "v0.9.0", t0+1)},
		{"56 again, a new release", activeCmd(storageCoverIndexFSMOpsVersion, storageCoverIndexFSMOpsVersion, "v0.8.2", t0+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := planted(storageCoverIndexFSMOpsVersion)
			l.apply(tc.cmd)
			if _, live := l.f.obligationReports["w-gone"]; !live || len(l.f.orphanedReports) != 0 {
				t.Fatalf("a raise that does not cross the version moved a report: %v", l.f.orphanedReports)
			}
		})
	}
	t.Run("a restore", func(t *testing.T) {
		l := planted(storageCoverIndexFSMOpsVersion)
		resumed := snapshotRoundTrip(t, l.f)
		if _, live := resumed.obligationReports["w-gone"]; !live || len(resumed.orphanedReports) != 0 || resumed.activeFVValue() != storageCoverIndexFSMOpsVersion {
			t.Fatalf("a restore moved a report: live %v, orphaned %v", resumed.obligationReports, resumed.orphanedReports)
		}
	})
}

// snapshotRoundTrip persists f's snapshot and restores it into a new FSM.
func snapshotRoundTrip(t *testing.T, f *placementFSM) *placementFSM {
	t.Helper()
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	snap.Release()
	out := newPlacementFSM()
	if err := out.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	return out
}

// coverReplayLog runs the cases above in one log, with the raise of the
// version in its middle when raise is set: owners deleted before and
// after it, a late report, a reused ID's join, attestations on both sides
// of the raise, a revoke and a drain.
func coverReplayLog(t *testing.T, raise bool) []reusedIDStep {
	t.Helper()
	const t0 = int64(10_000_000_000)
	below := storageCoverIndexFSMOpsVersion - 1
	_, tok := testJoinToken(t, JoinRoleWorker, t0, 0, true)
	steps := []command{
		activeCmd(below, 0, "v0.8.0", t0),
		putTokenCmd(tok, t0),
		admitCmd(tok.ID, "wkr-x", JoinRoleWorker, testKey("old"), t0),
		ownerReport("w-a", 1, t0+10, map[string]int{"n1": 2, "wkr-x": 1}),
		ownerReport("w-b", 1, t0+10, map[string]int{"n2": 3}),
		denyCmd("w-a", t0+20),
		retireCmd("n2", t0+5),
	}
	if raise {
		steps = append(steps, activeCmd(storageCoverIndexFSMOpsVersion, below, "v0.8.1", t0+30))
	}
	steps = append(steps,
		ownerReport("w-c", 1, t0+40, map[string]int{"n1": 1, "n3": 4}),
		denyCmd("wkr-x", t0+50),
		drainCmd("wkr-x", true, false, t0+50),
		ownerReport("w-c", 2, t0+60, map[string]int{"wkr-x": 2, "n3": 4}),
		admitCmd(tok.ID, "wkr-x", JoinRoleWorker, testKey("new"), t0+70),
		ownerReport("w-b", 2, t0+80, map[string]int{"wkr-x": 1, "n2": 3}),
		retireCmd("wkr-x", t0+50),
		denyCmd("w-c", t0+90),
		ownerReport("w-c", 3, t0+95, map[string]int{"n3": 1}),
		retireCmd("n3", t0+90),
		command{Op: opRevokeNodeStorage, NodeID: "n3"},
		drainCmd("n1", true, false, t0+100),
	)
	log := make([]reusedIDStep, len(steps))
	for i, cmd := range steps {
		log[i] = reusedIDStep{name: "entry", cmd: cmd}
	}
	return log
}

// coverView is everything the fixes touch: the operator's view, both
// gauges' figures, and the indexes recorded.
func coverView(f *placementFSM) any {
	owed, orphaned := owedAndOrphaned(f)
	f.mu.RLock()
	received := map[string]uint64{}
	for id, r := range f.obligationReports {
		received[id] = r.ReceivedIndex
	}
	orphanedKeys := make([]string, 0, len(f.orphanedReports))
	for key, r := range f.orphanedReports {
		orphanedKeys = append(orphanedKeys, key)
		received[key] = r.ReceivedIndex
	}
	sort.Strings(orphanedKeys)
	cover := map[string]uint64{}
	for id, rec := range f.storageRetirements {
		cover[id] = rec.CoverIndex
	}
	f.mu.RUnlock()
	return []any{f.storageObligationViews(nil, time.Unix(0, 20_000_000_000)), owed, orphaned, received, orphanedKeys, cover}
}

// Replay safety: the same log reaches the same view from a snapshot taken
// after any prefix, restored, then the rest applied, with the raise in
// the log and without it.
func TestStorageCoverIndexReplaysFromEveryCut(t *testing.T) {
	for _, raise := range []bool{false, true} {
		replayEveryCut(t, coverReplayLog(t, raise), coverView)
	}
}

// Mixed versions: without the raise a new build applies the log as an
// older build does. No index is recorded, no report moves, and the cover
// keeps the stamp rule, so its owed list is the one the old rule gives.
// With the raise, the same log ends with the deleted owners' copies
// orphaned and the attestations indexed.
func TestStorageCoverIndexBelowTheVersion(t *testing.T) {
	old := newPlacementFSM()
	for i, s := range coverReplayLog(t, false) {
		applyDenyLogAt(t, old, uint64(i+1), s.cmd)
	}
	if len(old.orphanedReports) != 0 {
		t.Fatalf("orphaned reports below the version: %v", old.orphanedReports)
	}
	for id, r := range old.obligationReports {
		if r.ReceivedIndex != 0 {
			t.Fatalf("report %s has index %d below the version", id, r.ReceivedIndex)
		}
	}
	for id, rec := range old.storageRetirements {
		if rec.CoverIndex != 0 {
			t.Fatalf("record %s has index %d below the version", id, rec.CoverIndex)
		}
	}
	for k, rk := range old.revokedKeys {
		if rk.RevokedIndex != 0 {
			t.Fatalf("tombstone %s has index %d below the version", k, rk.RevokedIndex)
		}
	}
	for _, id := range []string{"w-a", "w-c"} {
		if _, live := old.obligationReports[id]; !live {
			t.Fatalf("deleted owner %s's report left the live ones below the version", id)
		}
	}
	// The stamp rule by hand: every live debt to a node with no job that
	// no attestation is fenced at or after.
	want := map[string]int{}
	for _, r := range old.obligationReports {
		for node, n := range r.Owed {
			if _, open := old.storageObligations[node]; open {
				continue
			}
			if rec, ok := old.storageRetirements[node]; ok && rec.AttestedUnixNano >= r.ReceivedUnixNano {
				continue
			}
			want[node] += n
		}
	}
	if owed, _ := owedAndOrphaned(old); !reflect.DeepEqual(owed, want) {
		t.Fatalf("owed %v below the version, want the stamp rule's %v", owed, want)
	}

	raised := newPlacementFSM()
	for i, s := range coverReplayLog(t, true) {
		applyDenyLogAt(t, raised, uint64(i+1), s.cmd)
	}
	if _, orphaned := owedAndOrphaned(raised); orphaned["n1"] != 2 || len(raised.orphanedReports) != 2 {
		t.Fatalf("with the raise: orphaned %v from %v", orphaned, raised.orphanedReports)
	}
	if rec := raised.storageRetirements["wkr-x"]; rec.CoverIndex == 0 {
		t.Fatalf("with the raise: wkr-x's record %+v has no index", rec)
	}
}

// Restore publishes the orphaned-copies gauge from the restored reports,
// and drops a series the snapshot no longer counts.
func TestOrphanedCopiesGaugeFollowsRestore(t *testing.T) {
	const t0 = int64(10_000_000_000)
	l := newIndexLog(t)
	l.apply(
		activeCmd(storageCoverIndexFSMOpsVersion, 0, "v0.8.1", t0),
		ownerReport("w1", 1, t0+1, map[string]int{"n1": 2}),
		denyCmd("w1", t0+2),
	)
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	other := newPlacementFSM()
	og := orphanedGauge(other)
	other.mu.Lock()
	other.orphanedCopiesPublished = publishNodeGauge(og, nil, map[string]int{"gone": 7})
	other.mu.Unlock()
	if err := other.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if got := owedSeries(og); !reflect.DeepEqual(got, map[string]int64{"n1": 2}) {
		t.Fatalf("gauge after restore %v, want n1 2 and no stale series", got)
	}
}

// The guards: a zero-value FSM stores an orphaned report, a count of 0 or
// less counts nowhere, and a nil gauge publishes nothing.
func TestStorageCoverIndexGuards(t *testing.T) {
	f := &placementFSM{}
	if !f.keepOrphanedReportLocked("w1@1", StorageObligationReport{Reporter: "w1", Seq: 1}) || len(f.orphanedReports) != 1 {
		t.Fatalf("a zero-value FSM kept %v", f.orphanedReports)
	}
	f.orphanedReports["w2@1"] = StorageObligationReport{Reporter: "w2", Owed: map[string]int{"n1": 0, "n2": -1}}
	f.obligationReports = map[string]StorageObligationReport{"w3": {Reporter: "w3", Owed: map[string]int{"n1": 0}}}
	if owed, orphaned := f.owedNoJobLocked(), f.orphanedCopiesLocked(); len(owed) != 0 || len(orphaned) != 0 {
		t.Fatalf("counts of 0 or less: owed %v, orphaned %v", owed, orphaned)
	}
	published := map[string]int{"n1": 1}
	if got := publishNodeGauge(nil, published, map[string]int{"n2": 2}); !reflect.DeepEqual(got, published) {
		t.Fatalf("a nil gauge published %v", got)
	}
}

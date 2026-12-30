package cluster

import (
	"bytes"
	"context"
	"expvar"
	"fmt"
	"io"
	"math/rand"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// owedGauge gives f a gauge of its own, so the test reads only what this
// FSM published.
func owedGauge(f *placementFSM) *expvar.Map {
	g := new(expvar.Map).Init()
	f.mu.Lock()
	f.owedNoJobGauge = g
	f.mu.Unlock()
	return g
}

// owedSeries is every series in g, by node.
func owedSeries(g *expvar.Map) map[string]int64 {
	out := map[string]int64{}
	g.Do(func(kv expvar.KeyValue) { out[kv.Key] = kv.Value.(*expvar.Int).Value() })
	return out
}

func attestStorage(t *testing.T, f *placementFSM, node string, stamp int64) {
	t.Helper()
	applyObligationCmd(t, f, command{Op: opRetireNodeStorage, NodeID: node, StampUnixNano: stamp,
		StorageRetirement: &NodeStorageRetirement{NodeID: node, AttestedUnixNano: stamp}})
}

// The operator's view lists a node the owners owe deletes to with no job
// open as "owed, no job", next to the open jobs: its count and its
// reporters, never ready for attestation, since there is nothing to attest.
// An attestation of the node covers the reports made before it.
func TestStorageObligationViewsListOwedNoJob(t *testing.T) {
	now := time.Unix(0, 10*int64(time.Hour))
	fresh := now.Add(-time.Minute).UnixNano()
	f := newPlacementFSM()
	placeHolding(t, f, "sb-1", "owner-a", "worker-y")
	drain(t, f, "worker-x", true, 1000)
	report(t, f, fresh, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"worker-x": 2, "worker-y": 3}})
	report(t, f, fresh, StorageObligationReport{Reporter: "owner-b", Seq: 1, Owed: map[string]int{"worker-y": 1}})

	views := f.storageObligationViews([]string{"owner-a", "owner-b"}, now)
	if len(views) != 2 || views[0].NodeID != "worker-x" || views[1].NodeID != "worker-y" {
		t.Fatalf("views = %+v, want worker-x's job and worker-y with no job", views)
	}
	if job := views[0]; job.NoJob || job.OpenedAt.IsZero() || job.PendingDeletes != 2 {
		t.Fatalf("the job = %+v", job)
	}
	y := views[1]
	if !y.NoJob || !y.OpenedAt.IsZero() || y.PendingDeletes != 4 || len(y.Reporters) != 2 || y.Holders != 1 {
		t.Fatalf("owed, no job = %+v, want 4 deletes from two owners and its one copy", y)
	}
	if !y.Complete || y.ReadyForAttestation {
		t.Fatalf("owed, no job = %+v: every owner is fresh, but with no job there is nothing to attest", y)
	}

	// An attestation covers both reports; a newer one from owner-a
	// shows again, alone.
	attestStorage(t, f, "worker-y", fresh+1)
	if views := f.storageObligationViews(nil, now); len(views) != 1 || views[0].NodeID != "worker-x" {
		t.Fatalf("views after worker-y's attestation = %+v", views)
	}
	report(t, f, fresh+2, StorageObligationReport{Reporter: "owner-a", Seq: 2, Owed: map[string]int{"worker-x": 2, "worker-y": 1}})
	views = f.storageObligationViews(nil, now)
	if len(views) != 2 || !views[1].NoJob || views[1].PendingDeletes != 1 || len(views[1].Reporters) != 1 || views[1].Reporters[0].NodeID != "owner-a" {
		t.Fatalf("views after a report newer than the attestation = %+v, want worker-y owed 1 by owner-a only", views)
	}

	// Owed nothing, no job: no entry.
	report(t, f, fresh+3, StorageObligationReport{Reporter: "owner-a", Seq: 3, Owed: map[string]int{"worker-x": 2}})
	report(t, f, fresh+3, StorageObligationReport{Reporter: "owner-b", Seq: 2})
	if views := f.storageObligationViews(nil, now); len(views) != 1 || views[0].NodeID != "worker-x" {
		t.Fatalf("views after the debts were paid = %+v", views)
	}
	// No job and nothing owed: no views at all.
	if views := newPlacementFSM().storageObligationViews(nil, now); views != nil {
		t.Fatalf("an empty FSM's views = %+v", views)
	}
	// No job anywhere, one debt: still listed.
	f2 := newPlacementFSM()
	report(t, f2, fresh, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"worker-z": 1}})
	if views := f2.storageObligationViews([]string{"owner-a"}, now); len(views) != 1 || !views[0].NoJob || views[0].ReadyForAttestation {
		t.Fatalf("a debt with no job in a cluster with no jobs: views = %+v", views)
	}
}

// The cover's edges. An attestation fenced at the very stamp a report was
// received covers it; one a nanosecond earlier does not. A job that a drain
// opens after the attestation lists every owner's debt, covered or not: a
// job counts what its node is owed, and the operator closes it.
func TestOwedNoJobAttestationEdges(t *testing.T) {
	now := time.Unix(0, 10*int64(time.Hour))
	at := now.Add(-time.Minute).UnixNano()
	for _, tc := range []struct {
		name   string
		fence  int64
		listed bool
	}{
		{"fenced at the report's stamp", at, false},
		{"fenced a nanosecond before it", at - 1, true},
		{"fenced after it", at + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			g := owedGauge(f)
			report(t, f, at, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"worker-y": 3}})
			attestStorage(t, f, "worker-y", tc.fence)
			views := f.storageObligationViews([]string{"owner-a"}, now)
			if listed := len(views) == 1 && views[0].NoJob && views[0].PendingDeletes == 3; listed != tc.listed || (!tc.listed && views != nil) {
				t.Fatalf("views %+v, want listed %v", views, tc.listed)
			}
			if got, want := owedSeries(g)["worker-y"], map[bool]int64{true: 3}[tc.listed]; got != want {
				t.Fatalf("gauge %d, want %d", got, want)
			}
		})
	}

	f := newPlacementFSM()
	report(t, f, at, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"worker-y": 3}})
	attestStorage(t, f, "worker-y", at+1)
	drain(t, f, "worker-y", true, at+2)
	views := f.storageObligationViews([]string{"owner-a"}, now)
	if len(views) != 1 || views[0].NoJob || views[0].PendingDeletes != 3 || len(views[0].Reporters) != 1 || views[0].ReadyForAttestation {
		t.Fatalf("a job opened after the attestation = %+v, want owner-a's 3 deletes listed", views)
	}
}

// One view struct carries all three marks. A debt to a reused ID that an
// owner reports after the window opens no job, so the ID shows as owed
// with no job, marked as reused. A drain of the new machine then opens
// the job, which keeps the mark and shows the cordon.
func TestOwedNoJobOfAReusedID(t *testing.T) {
	const del = int64(10_000_000_000) + 1
	joinAt := del + int64(time.Minute)
	log := reusedIDLog(t, del, nil, nil, joinAt, reusedIDStep{})
	f := newPlacementFSM()
	for i, s := range log {
		applyDenyLogAt(t, f, uint64(i+1), s.cmd)
	}
	late := del + int64(time.Hour)
	applyDenyLogAt(t, f, uint64(len(log)+1), owesX(1, 2, late))
	byID := func() map[string]StorageObligationView {
		out := map[string]StorageObligationView{}
		for _, v := range f.storageObligationViews(nil, time.Unix(0, late)) {
			out[v.NodeID] = v
		}
		return out
	}
	views := byID()
	if x := views["wkr-x"]; !x.NoJob || !x.ReusedID || x.Drained || x.PendingDeletes != 2 {
		t.Fatalf("wkr-x after a late report = %+v, want owed 2 with no job, reused, not drained", x)
	}
	if live := views["wkr-live"]; !live.NoJob || live.ReusedID || live.Drained {
		t.Fatalf("wkr-live = %+v, want owed with no job, not reused", live)
	}
	applyDenyLogAt(t, f, uint64(len(log)+2), drainCmd("wkr-x", true, false, late+1))
	if x := byID()["wkr-x"]; x.NoJob || !x.ReusedID || !x.Drained || x.PendingDeletes != 2 {
		t.Fatalf("wkr-x after a drain of the new machine = %+v, want its job, reused and drained", x)
	}
}

// naiveObligationViews is the view as it was built before the one pass:
// for each node, a walk of every report, live and orphaned. The one pass
// must give the same answer.
func naiveObligationViews(f *placementFSM, expected []string, now time.Time) []StorageObligationView {
	f.mu.RLock()
	defer f.mu.RUnlock()
	fresh := func(r StorageObligationReport) bool {
		return r.ReceivedUnixNano > 0 && now.Sub(time.Unix(0, r.ReceivedUnixNano)) <= obligationStaleAfter
	}
	owedNoJob := f.owedNoJobLocked()
	shown := map[string]bool{}
	for nodeID := range f.storageObligations {
		shown[nodeID] = true
	}
	for nodeID := range owedNoJob {
		shown[nodeID] = true
	}
	for nodeID := range f.orphanedCopiesLocked() {
		shown[nodeID] = true
	}
	if len(shown) == 0 {
		return nil
	}
	var stale []StorageObligationReporter
	for _, id := range expected {
		r, ok := f.obligationReports[id]
		if ok && fresh(r) {
			continue
		}
		entry := StorageObligationReporter{NodeID: id, Stale: true}
		if ok {
			entry.ReportedAt = time.Unix(0, r.ReceivedUnixNano).UTC()
		}
		stale = append(stale, entry)
	}
	has := func(list []StorageObligationReporter, id string) bool {
		for _, r := range list {
			if r.NodeID == id {
				return true
			}
		}
		return false
	}
	orphanedKeys := make([]string, 0, len(f.orphanedReports))
	for key := range f.orphanedReports {
		orphanedKeys = append(orphanedKeys, key)
	}
	sort.Strings(orphanedKeys)
	var views []StorageObligationView
	for nodeID := range shown {
		v := StorageObligationView{NodeID: nodeID, ReusedID: f.reusedIDLocked(nodeID), Drained: f.drainedNodes[nodeID]}
		for _, p := range f.placements {
			for _, r := range p.SecretRecipients {
				if r == nodeID {
					v.Holders++
				}
			}
		}
		job, open := f.storageObligations[nodeID]
		v.NoJob = !open
		if job.OpenedUnixNano > 0 {
			v.OpenedAt = time.Unix(0, job.OpenedUnixNano).UTC()
		}
		staleForJob := append([]StorageObligationReporter(nil), stale...)
		for id, r := range f.obligationReports {
			owed := r.Owed[nodeID]
			if owed <= 0 || (!open && f.attestationCoversLocked(nodeID, r)) {
				continue
			}
			entry := StorageObligationReporter{NodeID: id, Owed: owed, ReportedAt: time.Unix(0, r.ReceivedUnixNano).UTC(), Stale: !fresh(r)}
			v.Reporters = append(v.Reporters, entry)
			v.PendingDeletes += owed
			if entry.Stale && !has(staleForJob, id) {
				staleForJob = append(staleForJob, entry)
			}
		}
		for _, key := range orphanedKeys {
			r := f.orphanedReports[key]
			owed := r.Owed[nodeID]
			if owed <= 0 || (!open && f.attestationCoversLocked(nodeID, r)) {
				continue
			}
			v.OrphanedOwners = append(v.OrphanedOwners, StorageObligationReporter{NodeID: r.Reporter, Owed: owed, ReportedAt: time.Unix(0, r.ReceivedUnixNano).UTC()})
			v.OrphanedCopies += owed
		}
		sort.Slice(v.Reporters, func(i, j int) bool { return v.Reporters[i].NodeID < v.Reporters[j].NodeID })
		sort.Slice(staleForJob, func(i, j int) bool { return staleForJob[i].NodeID < staleForJob[j].NodeID })
		v.StaleReporters = staleForJob
		v.Complete = len(staleForJob) == 0
		v.ReadyForAttestation = open && v.Complete && v.Holders == 0 && v.PendingDeletes == 0
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].NodeID < views[j].NodeID })
	return views
}

// The one-pass view gives what a walk of every report per node gives, with
// each node's reporters and stale reporters in ID order: random clusters of
// jobs, attestations, holders, fresh, dead and deleted owners, and
// expected owners with no report, on both sides of
// storageCoverIndexFSMOpsVersion. Every entry has its own log index, as
// Raft gives it.
func TestStorageObligationViewsOnePassMatchesTheWalk(t *testing.T) {
	now := time.Unix(0, 100*int64(time.Hour))
	rng := rand.New(rand.NewSource(2694))
	for round := 0; round < 200; round++ {
		f := newPlacementFSM()
		var index uint64
		apply := func(cmd command) {
			index++
			applyDenyLogAt(t, f, index, cmd)
		}
		apply(activeCmd(storageCoverIndexFSMOpsVersion-rng.Intn(2), 0, "v", 1))
		nodes, owners := 1+rng.Intn(8), 1+rng.Intn(8)
		node := func() string { return fmt.Sprintf("node-%d", rng.Intn(nodes)) }
		owner := func() string { return fmt.Sprintf("owner-%d", rng.Intn(owners)) }
		for i := 0; i < rng.Intn(4); i++ {
			apply(command{Op: opPlace, SandboxID: fmt.Sprintf("sb-%d", i), OwnerNodeID: "owner-0", IncarnationID: fmt.Sprintf("inc-%d", i),
				Spec: &models.CreateSandboxRequest{Image: "alpine"}, SecretRecipients: []string{"owner-0", node(), node()}})
		}
		at := now.Add(-3 * time.Hour).UnixNano()
		for i := 0; i < 2+rng.Intn(10); i++ {
			at += int64(rng.Intn(3)) * int64(time.Hour/2)
			switch rng.Intn(5) {
			case 0:
				apply(drainCmd(node(), rng.Intn(3) > 0, false, at))
			case 1:
				apply(retireCmd(node(), at-int64(rng.Intn(2))*int64(time.Hour)))
			case 2:
				apply(denyCmd(owner(), at))
			default:
				owed := map[string]int{}
				for k := 0; k < rng.Intn(nodes+1); k++ {
					owed[node()] = rng.Intn(4) - 1
				}
				apply(command{Op: opReportStorageObligations, StampUnixNano: at, ObligationReports: []StorageObligationReport{
					{Reporter: owner(), Seq: uint64(i + 1), Owed: owed}}})
			}
		}
		var expected []string
		for o := 0; o < owners+1; o++ {
			if rng.Intn(2) == 0 {
				expected = append(expected, fmt.Sprintf("owner-%d", o))
			}
		}
		got, want := f.storageObligationViews(expected, now), naiveObligationViews(f, expected, now)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d, expected %v:\n one pass %+v\n walk     %+v", round, expected, got, want)
		}
	}
}

// The gauge follows every apply that changes a report, a job or an
// attestation, with plain Sets, and deletes a node's series once it is
// owed nothing with no job: a paid debt, a job that opens, an attestation
// that covers the reports, an owner forgotten. 2,000 nodes owed and then
// paid leave no series behind.
func TestOwedNoJobGauge(t *testing.T) {
	f := newPlacementFSM()
	g := owedGauge(f)
	day := int64(24 * time.Hour)
	steps := []struct {
		name string
		do   func()
		want map[string]int64
	}{
		{"a report owes two nodes", func() {
			report(t, f, 1000, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"worker-x": 2, "worker-y": 3}})
		}, map[string]int64{"worker-x": 2, "worker-y": 3}},
		{"a second owner adds to one", func() {
			report(t, f, 1001, StorageObligationReport{Reporter: "owner-b", Seq: 1, Owed: map[string]int{"worker-y": 1}})
		}, map[string]int64{"worker-x": 2, "worker-y": 4}},
		{"a drain opens worker-x's job", func() { drain(t, f, "worker-x", true, 1002) }, map[string]int64{"worker-y": 4}},
		{"an uncordon withdraws it", func() { drain(t, f, "worker-x", false, 1003) }, map[string]int64{"worker-x": 2, "worker-y": 4}},
		{"owner-a pays worker-x and part of worker-y", func() {
			report(t, f, 1004, StorageObligationReport{Reporter: "owner-a", Seq: 2, Owed: map[string]int{"worker-y": 1}})
		}, map[string]int64{"worker-y": 2}},
		{"a stale retry changes nothing", func() {
			report(t, f, 1005, StorageObligationReport{Reporter: "owner-a", Seq: 2, Owed: map[string]int{"worker-x": 9}})
		}, map[string]int64{"worker-y": 2}},
		{"both owners pay", func() {
			report(t, f, 1006,
				StorageObligationReport{Reporter: "owner-a", Seq: 3},
				StorageObligationReport{Reporter: "owner-b", Seq: 2})
		}, map[string]int64{}},
		{"a debt to a drained node opens its job, not a series", func() {
			drain(t, f, "worker-z", true, 1007)
			report(t, f, 1008, StorageObligationReport{Reporter: "owner-a", Seq: 4, Owed: map[string]int{"worker-z": 5}})
			report(t, f, 1009, StorageObligationReport{Reporter: "owner-b", Seq: 3, Owed: map[string]int{"worker-z": 1}})
		}, map[string]int64{}},
		{"an uncordon withdraws the job: the debt shows", func() { drain(t, f, "worker-z", false, 1010) }, map[string]int64{"worker-z": 6}},
		{"an attestation covers the reports before it", func() { attestStorage(t, f, "worker-z", 1011) }, map[string]int64{}},
		{"a report after it counts", func() {
			report(t, f, 1012, StorageObligationReport{Reporter: "owner-a", Seq: 5, Owed: map[string]int{"worker-z": 2}})
		}, map[string]int64{"worker-z": 2}},
		{"a revoke counts the older report again", func() {
			applyObligationCmd(t, f, command{Op: opRevokeNodeStorage, NodeID: "worker-z"})
		}, map[string]int64{"worker-z": 3}},
		{"owner-b pays", func() {
			report(t, f, 1014, StorageObligationReport{Reporter: "owner-b", Seq: 4})
		}, map[string]int64{"worker-z": 2}},
		{"owner-a pays, then is forgotten a day later", func() {
			report(t, f, 1015, StorageObligationReport{Reporter: "owner-a", Seq: 6})
			report(t, f, 1015+day+1, StorageObligationReport{Reporter: "owner-c", Seq: 1})
			if _, kept := f.obligationReport("owner-a"); kept {
				t.Fatal("owner-a, idle with nothing owed for a day, was not forgotten")
			}
		}, map[string]int64{}},
	}
	for _, s := range steps {
		s.do()
		if got := owedSeries(g); !reflect.DeepEqual(got, s.want) {
			t.Fatalf("%s: gauge = %v, want %v", s.name, got, s.want)
		}
	}

	owed := map[string]int{}
	for i := range 2000 {
		owed[fmt.Sprintf("n-%04d", i)] = 1
	}
	report(t, f, 2*day, StorageObligationReport{Reporter: "owner-c", Seq: 2, Owed: owed})
	if n := len(owedSeries(g)); n != 2000 {
		t.Fatalf("%d series, want 2000", n)
	}
	report(t, f, 2*day+1, StorageObligationReport{Reporter: "owner-c", Seq: 3})
	if got := owedSeries(g); len(got) != 0 {
		t.Fatalf("after the 2,000 were paid: %d series left", len(got))
	}
}

// A snapshot restore recomputes the gauge from the restored jobs, reports
// and attestations, and drops a series this replica published that the
// snapshot does not owe.
func TestOwedNoJobGaugeFollowsRestore(t *testing.T) {
	src := newPlacementFSM()
	owedGauge(src)
	drain(t, src, "worker-x", true, 1000)
	report(t, src, 2000, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"worker-x": 2, "worker-y": 3, "worker-z": 4}})
	attestStorage(t, src, "worker-z", 2001)
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}

	dst := newPlacementFSMWithRecoveryStore(src.recoveryStore)
	g := owedGauge(dst)
	report(t, dst, 1500, StorageObligationReport{Reporter: "owner-old", Seq: 1, Owed: map[string]int{"worker-old": 7}})
	if got := owedSeries(g); !reflect.DeepEqual(got, map[string]int64{"worker-old": 7}) {
		t.Fatalf("before the restore: %v", got)
	}
	if err := dst.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	if got := owedSeries(g); !reflect.DeepEqual(got, map[string]int64{"worker-y": 3}) {
		t.Fatalf("after the restore: gauge = %v, want worker-y 3 only (worker-x has a job, worker-z is attested, worker-old is not in the snapshot)", got)
	}
}

// Only the FSM Raft applies to publishes the gauge. A throwaway FSM (the
// boot version guard's replay, lost-quorum recovery) publishes nothing,
// so it can leave no series behind. On a real cluster a debt to a node
// with no job reaches the gauge, and goes once it is paid.
func TestOwedNoJobGaugeOnlyOnRaftsFSM(t *testing.T) {
	scratch := newPlacementFSM()
	report(t, scratch, 1000, StorageObligationReport{Reporter: "owner-a", Seq: 1, Owed: map[string]int{"owed-scratch-x": 1}})
	if v := storageOwedNoJob.Get("owed-scratch-x"); v != nil {
		t.Fatalf("a scratch FSM published %v", v)
	}

	c, cleanup := newTestCluster(t, "node1", true, nil)
	defer cleanup()
	if c.fsm.owedNoJobGauge != storageOwedNoJob || c.fsm.orphanedCopiesGauge != storageOrphanedCopies {
		t.Fatal("New did not give Raft's FSM the gauges")
	}
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	if err := c.ReportStorageObligations(ctx, StorageObligationReport{Reporter: "node1", Seq: 1, Owed: map[string]int{"owed-wiring-x": 2}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "the debt to reach the gauge", func() bool {
		v, ok := storageOwedNoJob.Get("owed-wiring-x").(*expvar.Int)
		return ok && v.Value() == 2
	})
	if err := c.ReportStorageObligations(ctx, StorageObligationReport{Reporter: "node1", Seq: 2}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "the paid debt's series to go", func() bool {
		return storageOwedNoJob.Get("owed-wiring-x") == nil
	})
}

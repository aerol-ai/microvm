package cluster

import (
	"bytes"
	"context"
	"expvar"
	"fmt"
	"io"
	"reflect"
	"testing"
	"time"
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
	if c.fsm.owedNoJobGauge != storageOwedNoJob {
		t.Fatal("New did not give Raft's FSM the gauge")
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

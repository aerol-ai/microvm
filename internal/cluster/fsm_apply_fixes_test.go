package cluster

import (
	"bytes"
	"context"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// The three fixes at applyFixesFSMOpsVersion (fsm_apply_fixes.go). Each
// row runs with the active version one below and at the gate: below, the
// FSM applies the entry as before.

// drainTestLog: the active version at fv, then two deleted nodes (the
// delete's deny, then its cordon), a node an operator cordoned, and the
// joins that end both deletes. wkr-del joins again with a new key, which
// replaces its deny; wkr-plain never comes back, and a join past its
// certs' life prunes its deny.
func drainTestLog(t *testing.T, fv int) []command {
	const stamp = int64(10_000_000_000)
	_, tok := testJoinToken(t, JoinRoleWorker, stamp, 0, true)
	gone := certsGoneAt(0, stamp+1)
	return []command{
		activeCmd(fv, 0, "v0.8.0", stamp),
		putTokenCmd(tok, stamp),
		admitCmd(tok.ID, "wkr-del", JoinRoleWorker, testKey("old"), stamp),
		denyCmd("wkr-del", stamp+1),
		drainCmd("wkr-del", true, false, stamp+1),
		denyCmd("wkr-plain", stamp+1),
		drainCmd("wkr-plain", true, false, stamp+1),
		drainCmd("wkr-cordoned", true, false, stamp+1),
		admitCmd(tok.ID, "wkr-del", JoinRoleWorker, testKey("new"), stamp+2),
		admitCmd(tok.ID, "wkr-next", JoinRoleWorker, testKey("next"), gone),
	}
}

func TestDeletedNodesLoseTheirCordon(t *testing.T) {
	for _, tc := range []struct {
		name string
		fv   int
		want map[string]bool
	}{
		{"before the gate", applyFixesFSMOpsVersion - 1, map[string]bool{"wkr-del": true, "wkr-plain": true, "wkr-cordoned": true}},
		{"at the gate", applyFixesFSMOpsVersion, map[string]bool{"wkr-cordoned": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := drainTestLog(t, tc.fv)
			f := newPlacementFSM()
			for i, cmd := range log[:len(log)-2] {
				applyDenyLogAt(t, f, uint64(i+1), cmd)
			}
			// The delete's job for the old machine's storage stays open
			// through the join: only an operator's attestation closes it.
			f.mu.Lock()
			f.storageObligations["wkr-del"] = StorageObligation{NodeID: "wkr-del", OpenedUnixNano: 1}
			f.mu.Unlock()
			res, ok := applyDenyLogAt(t, f, uint64(len(log)-1), log[len(log)-2]).(JoinAdmitResult)
			if !ok || !res.ReplacedDeny {
				t.Fatalf("the fresh join = %+v", res)
			}
			if got := f.isNodeDrained("wkr-del"); got != tc.want["wkr-del"] {
				t.Fatalf("wkr-del drained after its fresh join = %v, want %v", got, tc.want["wkr-del"])
			}
			applyDenyLogAt(t, f, uint64(len(log)), log[len(log)-1])
			if f.isNodeDenied("wkr-plain") {
				t.Fatal("the join past wkr-plain's certs kept its deny")
			}
			if got := f.drainedNodesSnapshot(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("drained = %v, want %v", got, tc.want)
			}
			f.mu.RLock()
			_, open := f.storageObligations["wkr-del"]
			f.mu.RUnlock()
			if !open {
				t.Fatal("the fresh join closed the old machine's storage job")
			}
		})
	}
}

// The same fix through the real paths (#2658): a forced delete of a node
// the cluster does not know denies and cordons the ID, and a fresh join of
// the ID takes the cordon away, so the new machine gets sandboxes. Cluster
// mode off has no node delete (TestForcedDeleteDeniesANodeTheClusterDoesNotKnow).
func TestFreshJoinAfterAForcedDeleteIsNotCordoned(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newJoinTestCluster(t, "cordon-seed", true, nil, joinClusterOpts{caDir: writeSharedCAStore(t)})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	stopGossipRefresh(t, leader)
	writeActiveVersionForTest(t, leader)
	deadline := time.Now().Add(10 * time.Second)
	for !leader.PlacementViewCaughtUp() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ctx := context.Background()
	const id = "wkr-replaced"
	if res, err := leader.DeleteNode(ctx, id, true); err != nil || !res.Denied {
		t.Fatalf("forced delete = %+v %v", res, err)
	}
	if !leader.fsm.isNodeDrained(id) {
		t.Fatal("the forced delete did not cordon the ID")
	}
	tok, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	key, _, _ := NewNodeKey()
	_, leaf, _ := leader.ca.get().SignNodeCert(NodeCertRequest{PublicKey: &key.PublicKey, NodeID: id, Role: JoinRoleWorker})
	written, err := leader.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmit, Admit: &JoinAdmitCommand{
		TokenID: tok.ID, NodeID: id, Role: JoinRoleWorker, KeyHash: CertKeyHash(leaf),
	}})
	if err != nil || written.Admit == nil || !written.Admit.ReplacedDeny {
		t.Fatalf("fresh join = %+v %v", written, err)
	}
	if leader.fsm.isNodeDrained(id) {
		t.Fatal("the fresh join kept the delete's cordon")
	}
}

// Replay safety: a snapshot taken anywhere in the log, then the rest of
// it, reaches the same drain marks and deny set as applying it all. A log
// whose joins ran before the gate keeps their marks when the active
// version moves on later: an old entry replays the old way.
func TestDeletedNodesLoseTheirCordonReplay(t *testing.T) {
	old := drainTestLog(t, applyFixesFSMOpsVersion-1)
	moved := append(append([]command(nil), old...), activeCmd(applyFixesFSMOpsVersion, applyFixesFSMOpsVersion-1, "v0.8.1", 20_000_000_000))
	for _, tc := range []struct {
		name string
		log  []command
		want map[string]bool
	}{
		{"at the gate", drainTestLog(t, applyFixesFSMOpsVersion), map[string]bool{"wkr-cordoned": true}},
		{"joins before the gate, then the gate", moved, map[string]bool{"wkr-del": true, "wkr-plain": true, "wkr-cordoned": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := func(f *placementFSM) any {
				return []any{f.drainedNodesSnapshot(), deniedIDs(f), f.activeFVValue()}
			}
			full := newPlacementFSM()
			for i, cmd := range tc.log {
				applyDenyLogAt(t, full, uint64(i+1), cmd)
			}
			if got := full.drainedNodesSnapshot(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("drained = %v, want %v", got, tc.want)
			}
			want := view(full)
			for cut := 1; cut < len(tc.log); cut++ {
				prefix := newPlacementFSM()
				for i := 0; i < cut; i++ {
					applyDenyLogAt(t, prefix, uint64(i+1), tc.log[i])
				}
				snap, err := prefix.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				sink := &memSnapshotSink{}
				if err := snap.Persist(sink); err != nil {
					t.Fatal(err)
				}
				snap.Release()
				resumed := newPlacementFSM()
				if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
					t.Fatal(err)
				}
				for i := cut; i < len(tc.log); i++ {
					applyDenyLogAt(t, resumed, uint64(i+1), tc.log[i])
				}
				if got := view(resumed); !reflect.DeepEqual(got, want) {
					t.Fatalf("cut at %d: resumed %+v, want %+v", cut, got, want)
				}
			}
		})
	}
}

// atActiveVersion sets f's active version to fv with no log entry, as
// atActionLogGate does.
func atActiveVersion(f *placementFSM, fv int) *placementFSM {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activeVersion = &ActiveVersion{FV: fv, SetUnixNano: 1}
	f.publishActiveLocked()
	return f
}

// A place sent again after its answer was lost (#2608) writes the call's
// event once from the gate. The retry still writes the row (its version
// moves), as before; only the event goes. A place that writes something
// new still writes its event.
func TestPlaceRetryWritesOneEvent(t *testing.T) {
	cpus := 2.0
	spec := &models.CreateSandboxRequest{Name: "app", CPU: cpus}
	place := command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "w1", OwnerAPIURL: "https://w1", IncarnationID: "inc-a", ExpectedIncarnationID: "inc-a", Spec: spec}
	bare := command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "w1", IncarnationID: "inc-a", ExpectedIncarnationID: "inc-a"}
	other := place
	other.Spec = &models.CreateSandboxRequest{Name: "app", CPU: cpus + 1}
	newURL := place
	newURL.OwnerAPIURL = "https://w1-new"
	ran := command{Op: opSetRunStates, RunStates: []RunStateReport{runReport("sb-a", "w1", "inc-a", RunStateSuspended)}}
	reserve := command{Op: opReserve, SandboxID: "sb-a", OwnerNodeID: "w1", IncarnationID: "inc-a", Spec: spec, ExpiresUnix: time.Now().Add(time.Hour).Unix()}
	for _, tc := range []struct {
		name  string
		fv    int
		setup []command
		first command
		again command
		want  int
	}{
		{"a retry with its spec, before the gate", applyFixesFSMOpsVersion - 1, nil, place, place, 2},
		{"a retry with its spec", applyFixesFSMOpsVersion, nil, place, place, 1},
		{"a retry with no spec, before the gate", applyFixesFSMOpsVersion - 1, nil, place, bare, 2},
		{"a retry with no spec", applyFixesFSMOpsVersion, nil, place, bare, 1},
		{"a new spec", applyFixesFSMOpsVersion, nil, place, other, 2},
		{"a new owner address", applyFixesFSMOpsVersion, nil, place, newURL, 2},
		// The owner's run state report is on the row; a place clears it.
		{"a place after a run state", applyFixesFSMOpsVersion, nil, place, place, 2},
		// The promote writes its event (a reserved row becomes placed);
		// its retry, which finds the placed row, writes none.
		{"a reservation's promote", applyFixesFSMOpsVersion, []command{reserve}, place, place, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &alApplier{t: t, f: atActiveVersion(newPlacementFSM(), tc.fv)}
			for _, c := range tc.setup {
				if err := asApplyErr(a.apply(c)); err != nil {
					t.Fatalf("setup: %v", err)
				}
			}
			stamped := func(c command) command {
				c.ActionLogStamp = &ActionLogEvent{Action: "sandbox.create", Actor: "ravi", ActorKind: "fleet_ticket", At: alT0}
				return c
			}
			if err := asApplyErr(a.apply(stamped(tc.first))); err != nil {
				t.Fatalf("first: %v", err)
			}
			if n := alActionCount(a, "sandbox.create"); n != 1 {
				t.Fatalf("the first place wrote %d events, want 1", n)
			}
			if tc.name == "a place after a run state" {
				if err := asApplyErr(a.apply(ran)); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := a.f.get("sb-a")
			if err := asApplyErr(a.apply(stamped(tc.again))); err != nil {
				t.Fatalf("again: %v", err)
			}
			after, _ := a.f.get("sb-a")
			if n := alActionCount(a, "sandbox.create"); n != tc.want {
				t.Fatalf("the call wrote %d events, want %d", n, tc.want)
			}
			// The row is written as before the gate: a write with a spec
			// moves its version even when nothing else changed.
			if tc.again.Spec != nil && after.Version == before.Version {
				t.Fatalf("the place did not write the row (version %d)", after.Version)
			}
		})
	}
}

// The compare's unsure answers count as a change: a list that is nil on
// one side and empty on the other writes the event, as before the gate.
func TestPlaceChangesNothingIsExact(t *testing.T) {
	p := Placement{SandboxID: "sb", OwnerNodeID: "w1", Version: 3, UpdatedUnix: 9, RecoveryRef: "r1",
		Spec: &models.CreateSandboxRequest{Name: "app"}, SecretRecipients: []string{"w1"}}
	same := p
	same.Version, same.UpdatedUnix, same.RecoveryRef = 4, 10, ""
	same.Spec = &models.CreateSandboxRequest{Name: "app"}
	if !placeChangesNothing(p, same) {
		t.Fatal("a write of the same row counts as a change")
	}
	for name, mut := range map[string]func(*Placement){
		"the owner":          func(q *Placement) { q.OwnerNodeID = "w2" },
		"the spec":           func(q *Placement) { q.Spec = &models.CreateSandboxRequest{Name: "app2"} },
		"the secret handle":  func(q *Placement) { q.SecretRef = "ref-2" },
		"an empty list":      func(q *Placement) { q.SecretRecipients = []string{} },
		"a run state":        func(q *Placement) { q.RunState = RunStateSuspended },
		"the creation time":  func(q *Placement) { q.CreatedUnix = 1 },
		"the exposed ports":  func(q *Placement) { q.ExposedPorts = map[int]string{80: "x"} },
		"the incarnation id": func(q *Placement) { q.IncarnationID = "inc-2" },
	} {
		q := same
		mut(&q)
		if placeChangesNothing(p, q) {
			t.Errorf("a new %s counts as no change", name)
		}
	}
}

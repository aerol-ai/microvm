package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The delete proofs that wait for their nodes (delete_proof_await.go): a
// record a remote cell's delete keeps until the nodes that may hold a copy
// say it is gone.

// proofLog is one FSM and its next log index.
type proofLog struct {
	t *testing.T
	f *placementFSM
	i uint64
	// awaitMax is the cap the leader stamps on a flagged delete (0: none,
	// the default applies).
	awaitMax int64
}

// newProofLog is an FSM whose active version is fv (none for 0).
func newProofLog(t *testing.T, fv int) *proofLog {
	t.Helper()
	l := &proofLog{t: t, f: newPlacementFSM()}
	if fv > 0 {
		l.must(activeCmd(fv, 0, "v1", 1))
	}
	return l
}

func (l *proofLog) apply(cmd command) any {
	l.t.Helper()
	l.i++
	return applyFSMCommand(l.t, l.f, l.i, cmd)
}

func (l *proofLog) must(cmd command) any {
	l.t.Helper()
	res := l.apply(cmd)
	if err, ok := res.(error); ok {
		l.t.Fatalf("entry %d (op %d): %v", l.i, cmd.Op, err)
	}
	return res
}

func (l *proofLog) place(id, owner string) {
	l.t.Helper()
	l.must(command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id})
}

// del deletes id's lifetime as proposer, its record expiring at 100.
func (l *proofLog) del(id, proposer string, await bool, indexMax int64) {
	l.t.Helper()
	cmd := command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: "inc-" + id, ExpiresUnix: 100,
		AuditIndexMax: indexMax, Proposer: proposer, AwaitOwnerConfirm: await}
	if await {
		cmd.AuditAwaitMax = l.awaitMax
	}
	l.must(cmd)
}

func (l *proofLog) record(id string) (AuditACL, bool) {
	l.f.mu.RLock()
	defer l.f.mu.RUnlock()
	acl, ok := l.f.auditACLs[auditACLKey(id, "inc-"+id)]
	return acl, ok
}

// indexes is the record count of each audit index: all, waiting, in the
// version ordering, in the expiry ordering, and the nodes waited for.
func (l *proofLog) indexes() (all, waiting, byVersion, byExpiry int, nodes []string) {
	l.f.mu.RLock()
	defer l.f.mu.RUnlock()
	for n := range l.f.auditACLAwaitByNode {
		nodes = append(nodes, n)
	}
	slices.Sort(nodes)
	return len(l.f.auditACLs), l.f.auditACLAwaiting, l.f.auditACLByVersion.Len(), l.f.auditACLByExpiry.Len(), nodes
}

func rowOf(id string) DestroyedRow { return DestroyedRow{SandboxID: id, IncarnationID: "inc-" + id} }

// TestDeleteAwaitNodes: a remote cell's delete waits for every node that
// may still hold a copy, and for no one else.
func TestDeleteAwaitNodes(t *testing.T) {
	gate := deleteProofAwaitFSMOpsVersion
	server := ServerProposer("s-1")
	for _, tc := range []struct {
		name     string
		fv       int
		setup    func(l *proofLog)
		proposer string
		await    bool
		want     []string
	}{
		{name: "a server's delete waits for the owner", fv: gate, proposer: server, await: true, want: []string{"w-a"}},
		{name: "the owner's own delete waits for no one", fv: gate, proposer: NodeProposer("w-a"), await: true},
		{name: "a server that owns it, deleting it itself", fv: gate, proposer: ServerProposer("w-a"), await: true},
		{name: "a moved sandbox waits for the node it left", fv: gate, proposer: NodeProposer("w-b"), await: true,
			setup: func(l *proofLog) {
				l.must(command{Op: opReassign, SandboxID: "sb", OwnerNodeID: "w-b", ExpectedIncarnationID: "inc-sb"})
			}, want: []string{"w-a"}},
		{name: "a moved sandbox a server deletes waits for both", fv: gate, proposer: server, await: true,
			setup: func(l *proofLog) {
				l.must(command{Op: opReassign, SandboxID: "sb", OwnerNodeID: "w-b", ExpectedIncarnationID: "inc-sb"})
			}, want: []string{"w-b", "w-a"}},
		{name: "an orphan waits for the node it was orphaned from", fv: gate, proposer: NodeProposer("gw-1"), await: true,
			setup: func(l *proofLog) { l.must(command{Op: opOrphanOwner, NodeID: "w-a"}) }, want: []string{"w-a"}},
		{name: "a deleted node is not waited for", fv: gate, proposer: server, await: true,
			setup: func(l *proofLog) { l.must(denyCmd("w-a", 1)) }},
		{name: "no flag: today's record", fv: gate, proposer: server},
		{name: "below the gate the flag does nothing", fv: gate - 1, proposer: server, await: true},
		{name: "no active version", proposer: server, await: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newProofLog(t, tc.fv)
			l.place("sb", "w-a")
			if tc.setup != nil {
				tc.setup(l)
			}
			l.del("sb", tc.proposer, tc.await, 0)
			acl, ok := l.record("sb")
			if !ok {
				t.Fatal("the delete kept no record")
			}
			if !slices.Equal(acl.AwaitNodes, tc.want) {
				t.Fatalf("the record waits for %v, want %v", acl.AwaitNodes, tc.want)
			}
			_, waiting, byVersion, _, _ := l.indexes()
			if wantWaiting := min(len(tc.want), 1); waiting != wantWaiting || byVersion != 1-wantWaiting {
				t.Fatalf("waiting %d, in the cap's ordering %d", waiting, byVersion)
			}
		})
	}

	// A reservation's delete is its create's rollback: no node is waited for.
	l := newProofLog(t, gate)
	l.must(command{Op: opReserve, SandboxID: "sb-r", OwnerNodeID: "w-a", IncarnationID: "inc-sb-r", ExpiresUnix: 4_000_000_000})
	l.del("sb-r", server, true, 0)
	if acl, ok := l.record("sb-r"); ok && len(acl.AwaitNodes) > 0 {
		t.Fatalf("a reservation's record waits for %v", acl.AwaitNodes)
	}
}

// TestDeleteProofOutlivesTheGraceAndTheCap is the gap (plan Phase 3 item
// 7, ER20): a worker cut off while a user deletes its sandbox comes back
// to a cell that passed its record cap and its grace. Today the record is
// gone, so the fence lets the copy be placed again; a record that waits
// for the worker is still there, so the copy is refused, and it ends only
// when the worker says the copy is gone.
func TestDeleteProofOutlivesTheGraceAndTheCap(t *testing.T) {
	for _, tc := range []struct {
		name  string
		await bool
	}{
		{"today: evicted and pruned, the deleted sandbox is placed again", false},
		{"waiting for its node: kept until the node says the copy is gone", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
			l.place("sb-away", "w-away")
			l.del("sb-away", ServerProposer("s-1"), tc.await, 2)
			// The cell passes its cap of 2, then its grace.
			for i := range 5 {
				id := fmt.Sprintf("sb-%d", i)
				l.place(id, "w-b")
				l.del(id, NodeProposer("w-b"), tc.await, 2)
			}
			if all, waiting, _, _, _ := l.indexes(); all-waiting != 2 {
				t.Fatalf("%d ordinary records, want the cap of 2", all-waiting)
			}
			l.must(command{Op: opPruneAuditACL, ExpiresUnix: 1_000})

			_, found := l.f.auditACLForSandbox("sb-away", "inc-sb-away", 5_000)
			res := l.apply(command{Op: opPlace, SandboxID: "sb-away", OwnerNodeID: "w-away", IncarnationID: "inc-sb-away",
				RefuseDeletedLifecycle: true})
			refused, _ := res.(error)
			if found != tc.await || errors.Is(refused, ErrPlacementDeleted) != tc.await {
				t.Fatalf("the record is found %v, the copy refused %v (%v); want both %v", found, refused != nil, refused, tc.await)
			}
			if !tc.await {
				return
			}
			if all, waiting, byVersion, byExpiry, nodes := l.indexes(); all != 1 || waiting != 1 || byVersion != 0 || byExpiry != 0 ||
				!slices.Equal(nodes, []string{"w-away"}) {
				t.Fatalf("indexes: all %d waiting %d version %d expiry %d nodes %v", all, waiting, byVersion, byExpiry, nodes)
			}
			// The worker destroys its copy and says so: an ordinary record
			// again, with its first expiry, so the next prune takes it.
			if got := l.must(destroyedConfirmCommand("w-away", []DestroyedRow{rowOf("sb-away")})); got != (DestroyedConfirmResult{Confirmed: 1}) {
				t.Fatalf("the confirm answered %+v", got)
			}
			if acl, ok := l.record("sb-away"); !ok || acl.AwaitNodes != nil {
				t.Fatalf("after the confirm the record is %+v, %v", acl, ok)
			}
			if _, ok := l.f.auditACLForSandbox("sb-away", "inc-sb-away", 5_000); ok {
				t.Fatal("an ordinary record past its expiry still answers")
			}
			l.must(command{Op: opPruneAuditACL, ExpiresUnix: 1_000})
			if all, _, _, _, nodes := l.indexes(); all != 0 || len(nodes) != 0 {
				t.Fatalf("after the prune: %d records, nodes %v", all, nodes)
			}
		})
	}
}

// TestConfirmDestroyedApply: a node takes only itself off a record; a
// retry, an unknown row or another node's confirm changes nothing; the
// last node out makes the record ordinary, or removes one the grace does
// not keep. Below the gate nothing changes, and a replay ends the same.
func TestConfirmDestroyedApply(t *testing.T) {
	gate := deleteProofAwaitFSMOpsVersion
	confirm := func(node string, ids ...string) command {
		rows := make([]DestroyedRow, 0, len(ids))
		for _, id := range ids {
			rows = append(rows, rowOf(id))
		}
		return destroyedConfirmCommand(node, rows)
	}
	run := func(l *proofLog) []any {
		l.place("sb-two", "w-a")
		l.must(command{Op: opReassign, SandboxID: "sb-two", OwnerNodeID: "w-b", ExpectedIncarnationID: "inc-sb-two"})
		l.del("sb-two", ServerProposer("s-1"), true, 0)
		l.place("sb-off", "w-a")
		// SB_AUDIT_DELETED_GRACE=0: no expiry, kept only while it waits.
		l.must(command{Op: opDelete, SandboxID: "sb-off", ExpectedIncarnationID: "inc-sb-off", Proposer: ServerProposer("s-1"), AwaitOwnerConfirm: true})
		var out []any
		for _, cmd := range []command{
			{Op: opConfirmDestroyed, DestroyedConfirm: &DestroyedConfirm{NodeID: "w-a"}},
			confirm("w-c", "sb-two"),
			confirm("w-a", "sb-two", "sb-none"),
			confirm("w-a", "sb-two"),
			confirm("w-b", "sb-two"),
			confirm("w-a", "sb-off"),
		} {
			res := l.apply(cmd)
			if err, ok := res.(error); ok {
				res = errors.Is(err, ErrDestroyedConfirmInvalid)
			}
			out = append(out, res)
		}
		return out
	}
	l := newProofLog(t, gate)
	got := run(l)
	want := []any{true, DestroyedConfirmResult{Skipped: 1}, DestroyedConfirmResult{Confirmed: 1, Skipped: 1},
		DestroyedConfirmResult{Skipped: 1}, DestroyedConfirmResult{Confirmed: 1}, DestroyedConfirmResult{Confirmed: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("answers %v, want %v", got, want)
	}
	if acl, ok := l.record("sb-two"); !ok || acl.AwaitNodes != nil {
		t.Fatalf("sb-two after both nodes: %+v, %v", acl, ok)
	}
	if _, ok := l.record("sb-off"); ok {
		t.Fatal("a record the grace does not keep stayed after its node confirmed")
	}
	if all, waiting, byVersion, byExpiry, nodes := l.indexes(); all != 1 || waiting != 0 || byVersion != 1 || byExpiry != 1 || len(nodes) != 0 {
		t.Fatalf("indexes: all %d waiting %d version %d expiry %d nodes %v", all, waiting, byVersion, byExpiry, nodes)
	}

	replay := newProofLog(t, gate)
	if got2 := run(replay); !reflect.DeepEqual(got2, got) || !reflect.DeepEqual(replay.f.auditACLs, l.f.auditACLs) {
		t.Fatalf("a replay answered %v and kept %v", got2, replay.f.auditACLs)
	}

	// Below the gate a server on an older build would not know the op, so
	// this build changes nothing either, even for a record that waits.
	below := newProofLog(t, gate-1)
	below.f.mu.Lock()
	below.f.retainAuditACLLocked(AuditACL{SandboxID: "sb-two", IncarnationID: "inc-sb-two", ExpiresUnix: 100, AwaitNodes: []string{"w-a"}}, 0)
	below.f.mu.Unlock()
	if res := below.apply(confirm("w-a", "sb-two")); res != (DestroyedConfirmResult{Skipped: 1}) {
		t.Fatalf("below the gate: %+v", res)
	}
	if acl, _ := below.record("sb-two"); !slices.Equal(acl.AwaitNodes, []string{"w-a"}) {
		t.Fatalf("below the gate the record waits for %v", acl.AwaitNodes)
	}
	for r, unchanged := range map[DestroyedConfirmResult]bool{{Confirmed: 1}: false, {Skipped: 2}: true} {
		if r.unchangedForActionLog() != unchanged {
			t.Errorf("%+v: unchanged = %v", r, !unchanged)
		}
	}
}

// TestDenyReleasesDeleteProofs: a deleted node never comes back to
// confirm, so its deny takes it off every record.
func TestDenyReleasesDeleteProofs(t *testing.T) {
	l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	l.place("sb-a", "w-a")
	l.del("sb-a", ServerProposer("s-1"), true, 0)
	l.place("sb-ab", "w-a")
	l.must(command{Op: opReassign, SandboxID: "sb-ab", OwnerNodeID: "w-b", ExpectedIncarnationID: "inc-sb-ab"})
	l.del("sb-ab", ServerProposer("s-1"), true, 0)
	l.must(denyCmd("w-a", 1))
	if acl, _ := l.record("sb-a"); acl.AwaitNodes != nil {
		t.Fatalf("sb-a still waits for %v", acl.AwaitNodes)
	}
	if acl, _ := l.record("sb-ab"); !slices.Equal(acl.AwaitNodes, []string{"w-b"}) {
		t.Fatalf("sb-ab waits for %v, want w-b", acl.AwaitNodes)
	}
	if all, waiting, byVersion, _, nodes := l.indexes(); all != 2 || waiting != 1 || byVersion != 1 || !slices.Equal(nodes, []string{"w-b"}) {
		t.Fatalf("indexes: all %d waiting %d version %d nodes %v", all, waiting, byVersion, nodes)
	}
	// A deny of a node no record waits for, and a second deny, change
	// nothing.
	l.must(denyCmd("w-z", 1))
	l.must(denyCmd("w-a", 2))
	if _, waiting, _, _, _ := l.indexes(); waiting != 1 {
		t.Fatalf("waiting %d", waiting)
	}
}

// TestDenyReleasesInBatches: a deny takes the node off its first
// denyReleaseBatch records, in row order, and no more: the rest wait for
// the leader's confirms in its name (ReleaseDeniedDeleteProofs). A page
// read after it starts at the first record left.
func TestDenyReleasesInBatches(t *testing.T) {
	old := denyReleaseBatch
	t.Cleanup(func() { denyReleaseBatch = old })
	denyReleaseBatch = 2

	l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	ids := []string{"sb-5", "sb-1", "sb-4", "sb-2", "sb-3"}
	for _, id := range ids {
		l.place(id, "w-a")
		l.del(id, ServerProposer("s-1"), true, 0)
	}
	l.must(denyCmd("w-a", 1))
	for _, id := range ids {
		acl, _ := l.record(id)
		wantWait := id != "sb-1" && id != "sb-2"
		if (acl.AwaitNodes != nil) != wantWait {
			t.Fatalf("%s waits for %v after the deny; want waiting %v", id, acl.AwaitNodes, wantWait)
		}
	}
	if all, waiting, byVersion, _, nodes := l.indexes(); all != 5 || waiting != 3 || byVersion != 2 || !slices.Equal(nodes, []string{"w-a"}) {
		t.Fatalf("indexes: all %d waiting %d version %d nodes %v", all, waiting, byVersion, nodes)
	}
	if got := l.f.deniedNodesAwaited(); !slices.Equal(got, []string{"w-a"}) {
		t.Fatalf("denied nodes still waited for: %v", got)
	}
	page := l.f.deleteProofsAwaiting("w-a", DestroyedRow{}, 2)
	if !slices.Equal(page.Rows, []DestroyedRow{rowOf("sb-3"), rowOf("sb-4")}) || !page.More {
		t.Fatalf("first page after the deny: %+v", page)
	}
	// A second deny takes the next batch.
	l.must(denyCmd("w-a", 2))
	if _, waiting, _, _, _ := l.indexes(); waiting != 3 {
		t.Fatalf("a second deny changed the records: waiting %d", waiting)
	}
}

// TestReleaseForDeniedNeedsADeny: the leader's release in a node's name
// (ForDenied) applies only while the FSM holds that node denied at the
// entry. For a live node it is refused and changes nothing, on every
// replica and on replay. A deny that records still wait for is not
// pruned, so the release can always finish.
func TestReleaseForDeniedNeedsADeny(t *testing.T) {
	old := denyReleaseBatch
	t.Cleanup(func() { denyReleaseBatch = old })
	denyReleaseBatch = 1

	l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	for _, id := range []string{"sb-a1", "sb-a2", "sb-a3"} {
		l.place(id, "w-a")
		l.del(id, ServerProposer("s-1"), true, 0)
	}
	l.place("sb-b", "w-b")
	l.del("sb-b", ServerProposer("s-1"), true, 0)
	l.must(denyCmd("w-a", 1))
	release := func(node string, ids ...string) command {
		rows := make([]DestroyedRow, 0, len(ids))
		for _, id := range ids {
			rows = append(rows, rowOf(id))
		}
		cmd := destroyedConfirmCommand(node, rows)
		cmd.DestroyedConfirm.ForDenied = true
		return cmd
	}
	start := l.i
	if err, _ := l.apply(release("w-b", "sb-b")).(error); !errors.Is(err, ErrDestroyedConfirmNotDenied) {
		t.Fatalf("a release for a live node: %v", err)
	}
	if acl, _ := l.record("sb-b"); !slices.Equal(acl.AwaitNodes, []string{"w-b"}) {
		t.Fatalf("a refused release changed sb-b: waits for %v", acl.AwaitNodes)
	}

	// The deny's batch released sb-a1; two wait. The prune keeps the deny
	// while they do, even past its expiry.
	never := int64(1) << 62
	prune := func() bool {
		l.f.mu.Lock()
		defer l.f.mu.Unlock()
		l.f.pruneDeniedNodesLocked(never)
		_, denied := l.f.deniedNodes["w-a"]
		return denied
	}
	if !prune() {
		t.Fatal("the prune dropped a deny that records still wait for")
	}
	if res, _ := l.apply(release("w-a", "sb-a2", "sb-a3")).(DestroyedConfirmResult); res.Confirmed != 2 {
		t.Fatalf("the release for the denied node: %+v", res)
	}
	if _, waiting, _, _, nodes := l.indexes(); waiting != 1 || !slices.Equal(nodes, []string{"w-b"}) {
		t.Fatalf("after the release: waiting %d nodes %v", waiting, nodes)
	}
	if prune() {
		t.Fatal("the prune kept a deny that nothing waits for past its expiry")
	}

	// Replay from the first release: the same answers on a second replica.
	replica := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	replica.awaitMax = l.awaitMax
	for _, id := range []string{"sb-a1", "sb-a2", "sb-a3"} {
		replica.place(id, "w-a")
		replica.del(id, ServerProposer("s-1"), true, 0)
	}
	replica.place("sb-b", "w-b")
	replica.del("sb-b", ServerProposer("s-1"), true, 0)
	replica.must(denyCmd("w-a", 1))
	if replica.i != start {
		t.Fatalf("the replica is at %d, the log at %d", replica.i, start)
	}
	if err, _ := replica.apply(release("w-b", "sb-b")).(error); !errors.Is(err, ErrDestroyedConfirmNotDenied) {
		t.Fatalf("the replica took the release for a live node: %v", err)
	}
	replica.apply(release("w-a", "sb-a2", "sb-a3"))
	for _, id := range []string{"sb-a1", "sb-a2", "sb-a3", "sb-b"} {
		a, _ := l.record(id)
		b, _ := replica.record(id)
		if !slices.Equal(a.AwaitNodes, b.AwaitNodes) {
			t.Fatalf("%s: %v on the first, %v on the replica", id, a.AwaitNodes, b.AwaitNodes)
		}
	}
}

// TestDeleteProofSafetyCap: past the cap the leader stamped
// (SB_AUDIT_DELETED_AWAIT_MAX) a delete keeps an ordinary record; a record
// kept again for a lifetime keeps the nodes the first one waits for, at
// the cap too; the gauges read the server's FSM and its setting.
func TestDeleteProofSafetyCap(t *testing.T) {
	oldSource, oldCap := rolloutMetricsSource.Load(), deleteProofAwaitCap.Load()
	t.Cleanup(func() { rolloutMetricsSource.Store(oldSource); deleteProofAwaitCap.Store(oldCap) })

	l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	l.awaitMax = 2
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		l.place(id, "w-a")
		l.del(id, ServerProposer("s-1"), true, 0)
	}
	if acl, _ := l.record("sb-3"); acl.AwaitNodes != nil {
		t.Fatalf("past the cap a record waits for %v", acl.AwaitNodes)
	}
	rolloutMetricsSource.Store(l.f)
	deleteProofAwaitCap.Store(2)
	if got := expvar.Get("aerolvm_cluster_delete_proofs_awaiting").String(); got != "2" {
		t.Fatalf("awaiting gauge %s", got)
	}
	if got := expvar.Get("aerolvm_cluster_delete_proofs_awaiting_cap").String(); got != "2" {
		t.Fatalf("cap gauge %s", got)
	}
	rolloutMetricsSource.Store(nil)
	if got := expvar.Get("aerolvm_cluster_delete_proofs_awaiting").String(); got != "0" {
		t.Fatalf("a node with no FSM reports %s", got)
	}

	// The same lifetime kept again (a cut-off register of its tombstone):
	// the nodes it waited for stay, with the new ones, and at the cap it
	// still counts once.
	l.f.mu.Lock()
	l.f.putAuditACLLocked(AuditACL{SandboxID: "sb-1", IncarnationID: "inc-sb-1", ExpiresUnix: 200, AwaitNodes: []string{"w-b"}}, 0, 2)
	l.f.putAuditACLLocked(AuditACL{SandboxID: "sb-2", IncarnationID: "inc-sb-2", ExpiresUnix: 200}, 0, 2)
	l.f.mu.Unlock()
	if acl, _ := l.record("sb-1"); !slices.Equal(acl.AwaitNodes, []string{"w-a", "w-b"}) || acl.ExpiresUnix != 200 {
		t.Fatalf("sb-1 kept again: %+v", acl)
	}
	if acl, _ := l.record("sb-2"); !slices.Equal(acl.AwaitNodes, []string{"w-a"}) {
		t.Fatalf("sb-2 kept again: %+v", acl)
	}
	if all, waiting, byVersion, _, nodes := l.indexes(); all != 3 || waiting != 2 || byVersion != 1 || !slices.Equal(nodes, []string{"w-a", "w-b"}) {
		t.Fatalf("indexes: all %d waiting %d version %d nodes %v", all, waiting, byVersion, nodes)
	}
	if (*placementFSM)(nil).deleteProofsAwaitingCount() != 0 {
		t.Fatal("a nil FSM counts records")
	}
	// An entry flagged with no cap (none is written so) takes the frozen
	// default, whatever the setting's default is in this build.
	// The value is written out: it is part of the apply, so a change to it
	// (or to what awaitMaxOf falls back to) must fail here, not move with
	// the constant.
	if awaitMaxOf(command{AuditAwaitMax: 7}) != 7 || awaitMaxOf(command{}) != 100_000 || defaultAwaitMax != 100_000 {
		t.Fatal("the cap of an entry")
	}
	// The leader's stamp: its setting, the setting's default for 0, and
	// never past the bound, whatever the config check let through.
	for set, want := range map[int]int64{0: config.DefaultAuditDeletedAwaitMax, 5: 5,
		config.MaxAuditDeletedAwaitMax + 1: config.MaxAuditDeletedAwaitMax} {
		if got := (&Cluster{cfg: config.Config{AuditDeletedAwaitMax: set}}).awaitMax(); got != want {
			t.Errorf("SB_AUDIT_DELETED_AWAIT_MAX=%d: cap %d, want %d", set, got, want)
		}
	}
}

// TestDeleteProofSnapshotRestore: a snapshot brings the waiting records
// back as they were, outside the orderings and with no cap (a cap would
// let the map's order pick which records wait), and the indexes are
// derived again from the map alone.
func TestDeleteProofSnapshotRestore(t *testing.T) {
	l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	for _, id := range []string{"sb-1", "sb-2"} {
		l.place(id, "w-a")
		l.del(id, ServerProposer("s-1"), true, 0)
	}
	l.place("sb-3", "w-a")
	l.del("sb-3", NodeProposer("w-a"), true, 0)

	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	restored := &proofLog{t: t, f: newPlacementFSM(), i: l.i}
	if err := restored.f.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	check := func(what string, p *proofLog) {
		t.Helper()
		if all, waiting, byVersion, byExpiry, nodes := p.indexes(); all != 3 || waiting != 2 || byVersion != 1 || byExpiry != 1 ||
			!slices.Equal(nodes, []string{"w-a"}) {
			t.Fatalf("%s: all %d waiting %d version %d expiry %d nodes %v", what, all, waiting, byVersion, byExpiry, nodes)
		}
	}
	check("restored", restored)
	if !reflect.DeepEqual(restored.f.auditACLs, l.f.auditACLs) {
		t.Fatalf("restored records %+v, want %+v", restored.f.auditACLs, l.f.auditACLs)
	}
	// A map filled without the retain path (an older snapshot, a test)
	// gets every index from the map.
	restored.f.mu.Lock()
	restored.f.auditACLByVersion, restored.f.auditACLAwaitByNode, restored.f.auditACLAwaiting = nil, nil, 0
	restored.f.ensureAuditACLIndexesLocked()
	restored.f.mu.Unlock()
	check("derived", restored)
	// The restored records still end on their node's confirm.
	if got := restored.must(destroyedConfirmCommand("w-a", []DestroyedRow{rowOf("sb-1"), rowOf("sb-2")})); got != (DestroyedConfirmResult{Confirmed: 2}) {
		t.Fatalf("confirm after the restore: %+v", got)
	}
}

// TestDeleteProofsAwaitingPages: a node reads its own records in
// (sandbox, incarnation) order, a page at a time.
func TestDeleteProofsAwaitingPages(t *testing.T) {
	l := newProofLog(t, deleteProofAwaitFSMOpsVersion)
	for _, id := range []string{"sb-e", "sb-a", "sb-c", "sb-b", "sb-d"} {
		l.place(id, "w-a")
		l.del(id, ServerProposer("s-1"), true, 0)
	}
	l.place("sb-other", "w-b")
	l.del("sb-other", ServerProposer("s-1"), true, 0)

	c := &Cluster{nodeID: "w-a", fsm: l.f}
	first, err := c.DeleteProofsAwaiting(context.Background(), DestroyedRow{}, 2)
	if err != nil || !first.More || !slices.Equal(first.Rows, []DestroyedRow{rowOf("sb-a"), rowOf("sb-b")}) {
		t.Fatalf("first page %+v, %v", first, err)
	}
	rest := c.DeleteProofsAwaitingFor("w-a", first.Rows[1], 2)
	if !rest.More || !slices.Equal(rest.Rows, []DestroyedRow{rowOf("sb-c"), rowOf("sb-d")}) {
		t.Fatalf("second page %+v", rest)
	}
	last := c.DeleteProofsAwaitingFor("w-a", rest.Rows[1], 2)
	if last.More || !slices.Equal(last.Rows, []DestroyedRow{rowOf("sb-e")}) {
		t.Fatalf("last page %+v", last)
	}
	for _, limit := range []int{0, -1, MaxDestroyedConfirmRows + 1} {
		if all := c.DeleteProofsAwaitingFor("w-a", DestroyedRow{}, limit); all.More || len(all.Rows) != 5 {
			t.Fatalf("limit %d: %+v", limit, all)
		}
	}
	if got := c.DeleteProofsAwaitingFor("w-none", DestroyedRow{}, 2); got.More || len(got.Rows) != 0 {
		t.Fatalf("a node no record waits for: %+v", got)
	}
	if !c.AwaitsDeleteConfirms() || (&Cluster{nodeID: "w-none", fsm: l.f}).AwaitsDeleteConfirms() {
		t.Fatal("a server asks whether a record waits for it from its own copy")
	}
	var none *Cluster
	if none.AwaitsDeleteConfirms() || len(none.DeleteProofsAwaitingFor("w-a", DestroyedRow{}, 1).Rows) != 0 {
		t.Fatal("a nil cluster answered")
	}
	if err := c.ConfirmDestroyed(context.Background(), []DestroyedRow{rowOf("sb-a")}); err == nil {
		t.Fatal("a cluster with no Raft confirmed")
	}
}

// TestStampProposalAwaitOwnerConfirm: whether a delete's record waits is
// the leader's word: set on a remote cell at the gate, cleared anywhere
// else, whatever the sender wrote; the admin route's op keeps its own.
func TestStampProposalAwaitOwnerConfirm(t *testing.T) {
	gate := deleteProofAwaitFSMOpsVersion
	remote := config.Config{ClusterLinkListenAddr: "127.0.0.1:7443", AuditDeletedAwaitMax: 300}
	unset := config.Config{ClusterLinkListenAddr: "127.0.0.1:7443"}
	for _, tc := range []struct {
		name    string
		cfg     config.Config
		fv      int
		cmd     command
		want    bool
		wantMax int64
		reenc   bool
	}{
		{name: "a remote cell's delete", cfg: remote, fv: gate, cmd: command{Op: opDelete, SandboxID: "sb"}, want: true, wantMax: 300, reenc: true},
		{name: "the default cap", cfg: unset, fv: gate, cmd: command{Op: opDelete, SandboxID: "sb"}, want: true, wantMax: defaultAwaitMax, reenc: true},
		{name: "already set", cfg: remote, fv: gate, cmd: command{Op: opDelete, SandboxID: "sb", AwaitOwnerConfirm: true, AuditAwaitMax: 300, Proposer: NodeProposer("w-1")},
			want: true, wantMax: 300},
		{name: "the sender's cap is replaced", cfg: remote, fv: gate, cmd: command{Op: opDelete, SandboxID: "sb", AwaitOwnerConfirm: true, AuditAwaitMax: 1 << 40},
			want: true, wantMax: 300, reenc: true},
		{name: "below the gate a sent flag is cleared", cfg: remote, fv: gate - 1, cmd: command{Op: opDelete, SandboxID: "sb", AwaitOwnerConfirm: true, AuditAwaitMax: 5}, reenc: true},
		{name: "a flat cluster clears it", fv: gate, cmd: command{Op: opDelete, SandboxID: "sb", AwaitOwnerConfirm: true}, reenc: true},
		{name: "another op's is cleared", cfg: remote, fv: gate, cmd: command{Op: opCancelReserve, SandboxID: "sb", AwaitOwnerConfirm: true}, reenc: true},
		{name: "the admin route's own op keeps it", cfg: remote, fv: gate, cmd: command{Op: opAdminEndFreeze, AwaitOwnerConfirm: true, AuditAwaitMax: 9},
			want: true, wantMax: 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{nodeID: "s-1", fsm: activeAt(t, tc.fv), cfg: tc.cfg}
			payload := mustEncode(t, tc.cmd)
			out, cmd, err := c.stampProposal(payload, tc.cmd, "w-1", false)
			if err != nil {
				t.Fatal(err)
			}
			if cmd.AwaitOwnerConfirm != tc.want || cmd.AuditAwaitMax != tc.wantMax || bytes.Equal(out, payload) == tc.reenc {
				t.Fatalf("flag %v cap %d (want %v %d), re-encoded %v (want %v)", cmd.AwaitOwnerConfirm, cmd.AuditAwaitMax, tc.want, tc.wantMax,
					!bytes.Equal(out, payload), tc.reenc)
			}
			if decoded, err := decodeCommand(out); err != nil || decoded.AwaitOwnerConfirm != tc.want || decoded.AuditAwaitMax != tc.wantMax {
				t.Fatalf("the entry says %v %d, %v", decoded.AwaitOwnerConfirm, decoded.AuditAwaitMax, err)
			}
		})
	}
}

// TestDestroyedConfirmRules: the shape, the sender (a node speaks only for
// itself) and the leader's gate.
func TestDestroyedConfirmRules(t *testing.T) {
	many := make([]DestroyedRow, MaxDestroyedConfirmRows+1)
	for i := range many {
		many[i] = rowOf(fmt.Sprint(i))
	}
	for _, tc := range []struct {
		name string
		d    *DestroyedConfirm
		ok   bool
	}{
		{"one row", &DestroyedConfirm{NodeID: "w-1", Rows: []DestroyedRow{rowOf("sb")}}, true},
		{"none", nil, false},
		{"no node", &DestroyedConfirm{Rows: []DestroyedRow{rowOf("sb")}}, false},
		{"no rows", &DestroyedConfirm{NodeID: "w-1"}, false},
		{"too many", &DestroyedConfirm{NodeID: "w-1", Rows: many}, false},
		{"no incarnation", &DestroyedConfirm{NodeID: "w-1", Rows: []DestroyedRow{{SandboxID: "sb"}}}, false},
		{"no sandbox", &DestroyedConfirm{NodeID: "w-1", Rows: []DestroyedRow{{IncarnationID: "inc"}}}, false},
	} {
		if err := tc.d.validate(); (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrDestroyedConfirmInvalid)) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err := validateCommandLifecycle(command{Op: opConfirmDestroyed, DestroyedConfirm: tc.d}); (err == nil) != tc.ok {
			t.Errorf("%s: the lifecycle check says %v", tc.name, err)
		}
	}

	var st fakeProposalState
	own := destroyedConfirmCommand("w-1", []DestroyedRow{rowOf("sb")})
	if !peerMayPropose(JoinRoleWorker, "w-1", own, st) {
		t.Fatal("a worker may not confirm its own copies")
	}
	if peerMayPropose(JoinRoleWorker, "w-2", own, st) || peerMayPropose(JoinRoleIngress, "gw-1", own, st) {
		t.Fatal("a node confirmed another node's copies")
	}
	if peerMayPropose(JoinRoleWorker, "w-1", command{Op: opConfirmDestroyed}, st) {
		t.Fatal("a confirm with no body passed")
	}
	if !peerMayPropose(JoinRoleServer, "s-1", own, st) {
		t.Fatal("a server may not send a confirm")
	}
	forDenied := destroyedConfirmCommand("w-1", []DestroyedRow{rowOf("sb")})
	forDenied.DestroyedConfirm.ForDenied = true
	if peerMayPropose(JoinRoleWorker, "w-1", forDenied, st) {
		t.Fatal("a peer sent the leader's release of a deleted node's records")
	}

	below := &Cluster{fsm: activeAt(t, deleteProofAwaitFSMOpsVersion-1)}
	if err := below.admitDestroyedConfirm(own); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("below the gate the leader took the confirm: %v", err)
	}
	if err := below.admitDestroyedConfirm(command{Op: opDelete}); err != nil {
		t.Fatalf("another op: %v", err)
	}
	if err := (&Cluster{fsm: activeAt(t, deleteProofAwaitFSMOpsVersion)}).admitDestroyedConfirm(own); err != nil {
		t.Fatalf("at the gate: %v", err)
	}

	for p, want := range map[string]string{NodeProposer("w-1"): "w-1", ServerProposer("s-1"): "s-1", "": "", "other": ""} {
		if got := proposerNodeID(p); got != want {
			t.Errorf("proposerNodeID(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestAdminEndFreezeDeleteWaitsForTheOwner: the admin's delete of a frozen
// row destroyed no copy, so its record waits for the row's owner when the
// leader set the flag.
func TestAdminEndFreezeDeleteWaitsForTheOwner(t *testing.T) {
	for _, tc := range []struct {
		name  string
		await bool
		max   int64
		want  []string
	}{
		{name: "no flag"},
		{name: "the flag", await: true, max: 5, want: []string{"wkr-dead"}},
		// One record already waits: at a cap of 1 this one is ordinary.
		{name: "the leader's cap reaches the inner delete", await: true, max: 1},
	} {
		f := unplacedCellAt(t, time.Now()).fsm
		applyLogAppendedAt(t, f, 1000, activeCmd(deleteProofAwaitFSMOpsVersion, 0, "v1", 1), time.Now())
		f.mu.Lock()
		f.putAuditACLLocked(AuditACL{SandboxID: "sb-old", IncarnationID: "inc-old", ExpiresUnix: 100, AwaitNodes: []string{"wkr-1"}}, 0, 0)
		f.mu.Unlock()
		p := f.placements["sb-dead"]
		p.SandboxID = "sb-dead"
		cmd := endFreezeCmd(genID('b'), p, true)
		cmd.AwaitOwnerConfirm, cmd.AuditAwaitMax = tc.await, tc.max
		if res := applyLogAppendedAt(t, f, 1001, cmd, time.Now()); res != (AdminEndFreezeResult{Outcome: UnplacedDeleted}) {
			t.Fatalf("%s: the delete answered %+v", tc.name, res)
		}
		if acl := f.auditACLs[auditACLKey("sb-dead", "inc-sb-dead")]; !slices.Equal(acl.AwaitNodes, tc.want) {
			t.Fatalf("%s: the record waits for %v, want %v", tc.name, acl.AwaitNodes, tc.want)
		}
	}
}

// TestAgentDeleteProofs: a remote-mode worker reads its records from a
// server, as itself, and confirms in its own name; a flat cluster's node
// or a gateway never asks.
func TestAgentDeleteProofs(t *testing.T) {
	var queries []string
	var applied []command
	fail := false
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PublicInternalDeleteProofsPath:
			if fail {
				http.Error(w, "no leader", http.StatusServiceUnavailable)
				return
			}
			queries = append(queries, r.URL.RawQuery)
			_ = json.NewEncoder(w).Encode(DeleteProofsPage{Rows: []DestroyedRow{rowOf("sb-1")}, More: true})
		case PublicInternalApplyPath, InternalAPIPath:
			body, _ := io.ReadAll(r.Body)
			cmd, err := decodeCommand(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			applied = append(applied, cmd)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	ctx := context.Background()

	page, err := agent.DeleteProofsAwaiting(ctx, DestroyedRow{}, 10)
	if err != nil || !page.More || !slices.Equal(page.Rows, []DestroyedRow{rowOf("sb-1")}) {
		t.Fatalf("first page %+v, %v", page, err)
	}
	if _, err := agent.DeleteProofsAwaiting(ctx, rowOf("sb-1"), 10); err != nil {
		t.Fatal(err)
	}
	if len(queries) != 2 || queries[0] != "limit=10" ||
		!strings.Contains(queries[1], "after_sandbox_id=sb-1") || !strings.Contains(queries[1], "after_incarnation_id=inc-sb-1") {
		t.Fatalf("queries %q", queries)
	}
	fail = true
	if _, err := agent.DeleteProofsAwaiting(ctx, DestroyedRow{}, 10); err == nil {
		t.Fatal("a failed read answered")
	}
	if err := agent.ConfirmDestroyed(ctx, []DestroyedRow{rowOf("sb-1")}); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0].Op != opConfirmDestroyed || applied[0].DestroyedConfirm.NodeID != "worker-self" {
		t.Fatalf("applied %+v", applied)
	}
	if err := agent.ConfirmDestroyed(ctx, nil); !errors.Is(err, ErrDestroyedConfirmInvalid) || len(applied) != 1 {
		t.Fatalf("an empty confirm: %v", err)
	}

	if agent.AwaitsDeleteConfirms() {
		t.Fatal("a flat cluster's node asks")
	}
	agent.cfg.ClusterOrchestratorRemote = true
	if agent.AwaitsDeleteConfirms() {
		t.Fatal("a node asks before the control plane runs the build")
	}
	for _, m := range agent.gossip.members() {
		if m.NodeID == "server-1" {
			m.FSMOpsVersion = deleteProofAwaitFSMOpsVersion
			agent.gossip.currentMemberIndex().upsert(m)
		}
	}
	if !agent.AwaitsDeleteConfirms() {
		t.Fatal("a remote worker does not ask")
	}
	// The same worker in a flat cluster, its servers now at the version:
	// it still never asks. Only a remote cell's leader makes records wait,
	// so its asking would be a wasted call every reconcile pass.
	agent.cfg.ClusterOrchestratorRemote = false
	if !agent.deleteProofReadServed() || agent.AwaitsDeleteConfirms() {
		t.Fatalf("a flat cluster's worker with its servers at the version: served=%v asks=%v",
			agent.deleteProofReadServed(), agent.AwaitsDeleteConfirms())
	}
	agent.cfg.ClusterOrchestratorRemote = true
	// A remote gateway, the servers at the version: it never owns a
	// sandbox, so no record waits for it.
	agent.cfg.NodeRole = config.NodeRoleIngress
	if !agent.deleteProofReadServed() || agent.AwaitsDeleteConfirms() {
		t.Fatalf("a remote gateway with its servers at the version: served=%v asks=%v",
			agent.deleteProofReadServed(), agent.AwaitsDeleteConfirms())
	}

	var none *Agent
	if none.AwaitsDeleteConfirms() {
		t.Fatal("a nil agent asks")
	}
	if _, err := none.DeleteProofsAwaiting(ctx, DestroyedRow{}, 1); err == nil {
		t.Fatal("a nil agent read")
	}
	if err := none.ConfirmDestroyed(ctx, []DestroyedRow{rowOf("sb")}); err == nil {
		t.Fatal("a nil agent confirmed")
	}
}

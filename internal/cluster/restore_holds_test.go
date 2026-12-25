package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

func restoredConfirmCmd(node, gen string, rows ...RestoredPlacementRow) command {
	return command{Op: opConfirmRestoredPlacements, RestoredConfirm: &RestoredPlacementsConfirm{NodeID: node, Generation: gen, Rows: rows}}
}

func placeHeldRow(t *testing.T, f *placementFSM, index uint64, id, owner, incarnation string) {
	t.Helper()
	if got := applyDenyLogAt(t, f, index, command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: incarnation}); got != nil {
		t.Fatalf("place %s: %v", id, got)
	}
}

// TestConfirmRestoredPlacementsApply (plans/cell-generation-id.md, section
// 11.3): the owner's confirm is a compare-and-set per row on owner,
// incarnation and version, and moves the row's version to its own entry,
// above the restore's cut. The whole op is skipped under another cell id,
// so a confirm proved in one history never acts in the next. A row that
// changed, a reservation and a delete in flight are skipped. A replay
// changes nothing more, and a bad shape is refused.
func TestConfirmRestoredPlacementsApply(t *testing.T) {
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	placeHeldRow(t, f, 1, "sb-1", "wkr-1", "inc-1")
	placeHeldRow(t, f, 2, "sb-2", "wkr-2", "inc-2")
	placeHeldRow(t, f, 3, "sb-3", "wkr-1", "inc-3")
	placeHeldRow(t, f, 4, "sb-del", "wkr-1", "inc-del")
	if got := applyDenyLogAt(t, f, 5, command{Op: opBeginDelete, SandboxID: "sb-del", ExpectedIncarnationID: "inc-del",
		ExpectedOwnerNodeID: "wkr-1", ExpectedOwnerNodeIDSet: true}); got != nil {
		t.Fatalf("begin delete: %v", got)
	}
	if got := applyDenyLogAt(t, f, 6, command{Op: opReserve, SandboxID: "sb-resv", OwnerNodeID: "wkr-1", IncarnationID: "inc-resv"}); got != nil {
		t.Fatalf("reserve: %v", got)
	}
	rows := []RestoredPlacementRow{
		{SandboxID: "sb-1", IncarnationID: "inc-1", Version: 1},
		{SandboxID: "sb-2", IncarnationID: "inc-2", Version: 2},       // another owner
		{SandboxID: "sb-3", IncarnationID: "inc-3", Version: 99},      // changed since the read
		{SandboxID: "sb-del", IncarnationID: "inc-del", Version: 5},   // a delete in flight
		{SandboxID: "sb-none", IncarnationID: "inc-x", Version: 1},    // gone
		{SandboxID: "sb-resv", IncarnationID: "inc-resv", Version: 6}, // a reservation
	}
	// No cell id yet, then another id than the rows were proved under.
	if got, ok := applyDenyLogAt(t, f, 7, restoredConfirmCmd("wkr-1", a, rows...)).(RestoredConfirmResult); !ok || got.Skipped != len(rows) || got.Confirmed != 0 {
		t.Fatalf("no cell id: %+v", got)
	}
	applyDenyLogAt(t, f, 8, genChangeCmd(genBoot(a)))
	applyDenyLogAt(t, f, 9, genChangeCmd(genRestore(b, a, 6)))
	if got, _ := applyDenyLogAt(t, f, 10, restoredConfirmCmd("wkr-1", a, rows...)).(RestoredConfirmResult); got.Skipped != len(rows) {
		t.Fatalf("a confirm of the old id: %+v", got)
	}
	if p, _ := f.get("sb-1"); p.Version != 1 {
		t.Fatalf("a confirm of the old id rewrote the row: version %d", p.Version)
	}
	got, _ := applyDenyLogAt(t, f, 11, restoredConfirmCmd("wkr-1", b, rows...)).(RestoredConfirmResult)
	if got.Confirmed != 1 || got.Skipped != 5 {
		t.Fatalf("confirm = %+v, want 1 confirmed, 5 skipped", got)
	}
	if p, _ := f.get("sb-1"); p.Version != 11 || p.OwnerNodeID != "wkr-1" || p.IncarnationID != "inc-1" {
		t.Fatalf("the confirmed row: %+v", p)
	}
	for id, v := range map[string]uint64{"sb-2": 2, "sb-3": 3, "sb-resv": 6} {
		if p, _ := f.get(id); p.Version != v {
			t.Fatalf("a skipped row %s moved to version %d", id, p.Version)
		}
	}
	// The same op again (a retry, a replay): the version no longer matches.
	if got, _ := applyDenyLogAt(t, f, 12, restoredConfirmCmd("wkr-1", b, rows[0])).(RestoredConfirmResult); got.Confirmed != 0 {
		t.Fatalf("a repeated confirm: %+v", got)
	}

	many := make([]RestoredPlacementRow, MaxRestoredConfirmRows+1)
	for i := range many {
		many[i] = RestoredPlacementRow{SandboxID: "sb-" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + time.Duration(i).String(), IncarnationID: "inc", Version: 1}
	}
	for name, cmd := range map[string]command{
		"no record":        {Op: opConfirmRestoredPlacements},
		"no node":          restoredConfirmCmd(" ", b, rows[0]),
		"a bad id":         restoredConfirmCmd("wkr-1", "gen-b", rows[0]),
		"no rows":          restoredConfirmCmd("wkr-1", b),
		"past the bound":   restoredConfirmCmd("wkr-1", b, many...),
		"a row twice":      restoredConfirmCmd("wkr-1", b, rows[0], rows[0]),
		"no incarnation":   restoredConfirmCmd("wkr-1", b, RestoredPlacementRow{SandboxID: "sb-1", Version: 1}),
		"no version":       restoredConfirmCmd("wkr-1", b, RestoredPlacementRow{SandboxID: "sb-1", IncarnationID: "inc-1"}),
		"no sandbox":       restoredConfirmCmd("wkr-1", b, RestoredPlacementRow{IncarnationID: "inc-1", Version: 1}),
		"a sandbox blank ": restoredConfirmCmd("wkr-1", b, RestoredPlacementRow{SandboxID: " ", IncarnationID: "inc-1", Version: 1}),
	} {
		if err := validateCommandLifecycle(cmd); !errors.Is(err, ErrRestoredConfirmInvalid) {
			t.Errorf("%s: proposer check %v", name, err)
		}
		if err := asError(applyDenyLogAt(t, f, 13, cmd)); !errors.Is(err, ErrRestoredConfirmInvalid) {
			t.Errorf("%s: apply %v", name, err)
		}
	}
}

// TestPeerMayProposeRestoredConfirm: a node confirms only its own rows; a
// server may send any.
func TestPeerMayProposeRestoredConfirm(t *testing.T) {
	var st fakeProposalState
	b := genID('b')
	own := restoredConfirmCmd("wkr-1", b, RestoredPlacementRow{SandboxID: "sb-1", IncarnationID: "inc-1", Version: 1})
	if !peerMayPropose(JoinRoleWorker, "wkr-1", own, st) {
		t.Fatal("a worker may not confirm its own rows")
	}
	if peerMayPropose(JoinRoleWorker, "wkr-2", own, st) {
		t.Fatal("a worker confirmed another node's rows")
	}
	if peerMayPropose(JoinRoleWorker, "wkr-1", command{Op: opConfirmRestoredPlacements}, st) {
		t.Fatal("a confirm with no record passed")
	}
	if !peerMayPropose(JoinRoleServer, "srv-1", own, st) {
		t.Fatal("a server may not send a confirm")
	}
}

// TestConfirmRestoredPlacementsThroughRaft: a server that hosts sandboxes
// reads its rows through the release read and confirms them through Raft;
// the leader refuses the confirm while a Raft server runs an older build,
// and RestoredConfirmSupported says so first.
func TestConfirmRestoredPlacementsThroughRaft(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	bare := &Cluster{fsm: newPlacementFSM()}
	if bare.RestoredConfirmSupported() || (*Cluster)(nil).RestoredConfirmSupported() {
		t.Fatal("a cluster with no Raft supports the confirm")
	}
	if err := bare.ConfirmRestoredPlacements(context.Background(), genID('a'), nil); err == nil {
		t.Fatal("a cluster with no Raft confirmed")
	}
	if _, err := bare.RestoreReleasePlacementsByIDs(context.Background(), []string{"sb-1"}); err == nil {
		t.Fatal("a cluster with no Raft served a release read")
	}
	follower := &Cluster{fsm: newPlacementFSM(), leaderTermHook: func() (bool, uint64) { return false, 0 }}
	if _, err := follower.RestoreReleasePlacementsByIDs(context.Background(), []string{"sb-1"}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("a follower with no Raft: %v", err)
	}

	c, cleanup := newTestCluster(t, "rh-conf-a", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	cmds := []command{{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: c.nodeID, IncarnationID: "inc-1"}}
	if _, ok := c.fsm.cellGenerationCurrent(); !ok {
		cmds = append(cmds, genChangeCmd(genBoot(genID('a'))))
	}
	for _, cmd := range cmds {
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.applyEncodedLocal(ctx, payload); err != nil {
			t.Fatal(err)
		}
	}
	if !c.RestoredConfirmSupported() {
		t.Fatal("a one-server cell of this build does not support the confirm")
	}
	cur, _ := c.fsm.cellGenerationCurrent()
	got, err := c.RestoreReleasePlacementsByIDs(ctx, []string{"sb-1", "sb-none"})
	if err != nil || len(got) != 1 || got["sb-1"].OwnerNodeID != c.nodeID {
		t.Fatalf("release read = %+v, %v", got, err)
	}
	before := got["sb-1"].Version
	row := RestoredPlacementRow{SandboxID: "sb-1", IncarnationID: "inc-1", Version: before}
	if err := c.ConfirmRestoredPlacements(ctx, cur.ID, []RestoredPlacementRow{row}); err != nil {
		t.Fatal(err)
	}
	if p, _ := c.fsm.get("sb-1"); p.Version <= before {
		t.Fatalf("the confirm left the version at %d", p.Version)
	}

	if err := c.raft.raft.AddNonvoter("rh-conf-b", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "rh-conf-b", Alive: false, FSMOpsVersion: restoreHoldFSMOpsVersion - 1})
	if c.RestoredConfirmSupported() {
		t.Fatal("a cell with a server on the previous build supports the confirm")
	}
	if err := c.ConfirmRestoredPlacements(ctx, cur.ID, []RestoredPlacementRow{row}); !errors.Is(err, ErrClusterVersion) ||
		!strings.Contains(err.Error(), "the restored placements confirm") {
		t.Fatalf("a server on the previous build: %v", err)
	}
	if c.raft.raft.State() != raft.Leader {
		t.Fatal("lost leadership")
	}
	// The forwarded path refuses it the same way.
	payload, err := encodeCommand(restoredConfirmCommand("wkr-9", cur.ID, []RestoredPlacementRow{row}))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.admitRestoredConfirm(command{Op: opPlace}); err != nil {
		t.Fatalf("another op: %v", err)
	}
	cmd, err := decodeCommand(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.admitRestoredConfirm(cmd); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("forwarded: %v", err)
	}
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), payload); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a forwarded payload: %v", err)
	}
}

// noIORecoveryStore counts every read and refuses every write of the store
// it wraps.
type noIORecoveryStore struct {
	placementRecoveryStore
	gets, puts *int
}

func (s noIORecoveryStore) Put(string, placementRecovery) (string, error) {
	*s.puts++
	return "", errors.New("forced put failure")
}

func (s noIORecoveryStore) Get(ref string) (placementRecovery, bool, error) {
	*s.gets++
	return s.placementRecoveryStore.Get(ref)
}

// The confirm changes only the hot row, in place (review P3-1): no
// recovery-store read or write per row, so no I/O can fail a batch half
// way, and the burst after a restore does no file work in Apply. The spec
// stays where it was.
func TestConfirmRestoredPlacementsDoesNoRecoveryIO(t *testing.T) {
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	for i, id := range []string{"sb-1", "sb-2", "sb-3"} {
		if got := applyDenyLogAt(t, f, uint64(i+1), command{Op: opPlace, SandboxID: id, OwnerNodeID: "wkr-1", IncarnationID: "inc-" + id,
			Spec: &models.CreateSandboxRequest{Image: "x"}}); got != nil {
			t.Fatalf("place %s: %v", id, got)
		}
	}
	applyDenyLogAt(t, f, 4, genChangeCmd(genBoot(a)))
	applyDenyLogAt(t, f, 5, genChangeCmd(genRestore(b, a, 3)))
	if f.recoveryStore == nil {
		t.Fatal("the FSM has no recovery store to wrap")
	}
	refs := map[string]string{}
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		if refs[id] = f.placements[id].RecoveryRef; refs[id] == "" {
			t.Fatalf("%s has no recovery ref before the confirm", id)
		}
	}
	var gets, puts int
	f.recoveryStore = noIORecoveryStore{f.recoveryStore, &gets, &puts}
	var rows []RestoredPlacementRow
	for i, id := range []string{"sb-1", "sb-2", "sb-3"} {
		rows = append(rows, RestoredPlacementRow{SandboxID: id, IncarnationID: "inc-" + id, Version: uint64(i + 1)})
	}
	got, _ := applyDenyLogAt(t, f, 6, restoredConfirmCmd("wkr-1", b, rows...)).(RestoredConfirmResult)
	if got.Confirmed != 3 || gets != 0 || puts != 0 {
		t.Fatalf("confirm = %+v with %d reads and %d writes; want 3 confirmed, no I/O", got, gets, puts)
	}
	// The stored row is still the hot half (splitPlacement): no recovery
	// payload in the hot map or the snapshot, and the same ref.
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		hot := f.placements[id]
		if hot.Spec != nil || hot.SecretRef != "" || hot.SecretVersion != 0 || hot.RecoveryRef != refs[id] {
			t.Fatalf("%s hot row after the confirm carries the payload or lost its ref: %+v", id, hot)
		}
	}
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		if p, ok := f.get(id); !ok || p.Version != 6 || p.Spec == nil || p.Spec.Image != "x" {
			t.Fatalf("%s after the confirm: %+v", id, p)
		}
	}
	// The change feed carries the new version, so agent and gateway views
	// that follow it do not keep the restored one.
	ch := f.placementChanges(5)
	seen := map[string]uint64{}
	for _, c := range ch.Changes {
		if c.Placement != nil {
			seen[c.SandboxID] = c.Placement.Version
		}
	}
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		if seen[id] != 6 {
			t.Fatalf("the change feed after the confirm = %+v, want %s at version 6", ch, id)
		}
	}
}

// TestAgentRestoreRelease: a worker's release read asks the leader with the
// release query, its confirm goes to the control plane in its own name,
// and it supports the confirm only once every control-plane member does.
func TestAgentRestoreRelease(t *testing.T) {
	var query string
	var applied []command
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PublicInternalPlacementsByIDsPath:
			query = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]Placement{"sb-1": {SandboxID: "sb-1", OwnerNodeID: "worker-self", Version: 7}})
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

	got, err := agent.RestoreReleasePlacementsByIDs(context.Background(), []string{"sb-1"})
	if err != nil || got["sb-1"].Version != 7 {
		t.Fatalf("release read = %+v, %v", got, err)
	}
	if !strings.Contains(query, LeaderReadQuery) || !strings.Contains(query, RestoreReleaseQuery) {
		t.Fatalf("release read query %q", query)
	}
	row := RestoredPlacementRow{SandboxID: "sb-1", IncarnationID: "inc-1", Version: 7}
	if err := agent.ConfirmRestoredPlacements(context.Background(), genID('b'), []RestoredPlacementRow{row}); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0].Op != opConfirmRestoredPlacements || applied[0].RestoredConfirm.NodeID != "worker-self" ||
		applied[0].RestoredConfirm.Generation != genID('b') || len(applied[0].RestoredConfirm.Rows) != 1 {
		t.Fatalf("applied %+v", applied)
	}
	if err := agent.ConfirmRestoredPlacements(context.Background(), genID('b'), nil); !errors.Is(err, ErrRestoredConfirmInvalid) || len(applied) != 1 {
		t.Fatalf("an empty confirm: %v, applied %d", err, len(applied))
	}

	if agent.RestoredConfirmSupported() {
		t.Fatal("a server of an unknown build counted as supporting the confirm")
	}
	for _, m := range agent.gossip.members() {
		if m.NodeID == "server-1" {
			m.FSMOpsVersion = restoreHoldFSMOpsVersion
			agent.gossip.currentMemberIndex().upsert(m)
		}
	}
	if !agent.RestoredConfirmSupported() {
		t.Fatal("a control plane of this build does not support the confirm")
	}
	var nilAgent *Agent
	if nilAgent.RestoredConfirmSupported() || nilAgent.ConfirmRestoredPlacements(context.Background(), genID('b'), nil) == nil {
		t.Fatal("a nil agent")
	}
	if err := (&Noop{}).ConfirmRestoredPlacements(context.Background(), genID('b'), nil); err != nil {
		t.Fatalf("Noop: %v", err)
	}
}

// TestBeginRestoreReleaseRead: release reads share the token page reads'
// slots, and a refusal is counted by kind.
func TestBeginRestoreReleaseRead(t *testing.T) {
	prev := apiTokenPageReadsMax
	apiTokenPageReadsMax = 2
	t.Cleanup(func() { apiTokenPageReadsMax = prev })
	c := &Cluster{}
	page, ok := c.BeginAPITokenPageRead()
	if !ok {
		t.Fatal("first slot")
	}
	release, ok := c.BeginRestoreReleaseRead()
	if !ok {
		t.Fatal("second slot")
	}
	busy := restoreReleaseBusy.Value()
	if _, ok := c.BeginRestoreReleaseRead(); ok || restoreReleaseBusy.Value() != busy+1 {
		t.Fatal("a release read past the shared bound was served")
	}
	page()
	if done, ok := c.BeginRestoreReleaseRead(); !ok {
		t.Fatal("a freed slot was not reused")
	} else {
		done()
	}
	release()
	release()
	if c.tokenPageReads.Load() != 0 {
		t.Fatalf("slots held after done: %d", c.tokenPageReads.Load())
	}
	if done, ok := (*Cluster)(nil).BeginRestoreReleaseRead(); !ok {
		t.Fatal("a nil cluster refused")
	} else {
		done()
	}
}

// fakeResetStore is fakeCarryStore that also takes a reset's holds, as the
// node's database does (store migration 24).
type fakeResetStore struct {
	fakeCarryStore
	resets   []CellGenerationResetWrite
	resetErr error
}

func (s *fakeResetStore) ConfirmCellGenerationReset(ctx context.Context, id, rootCut string, now time.Time, w CellGenerationResetWrite) (CellGenerationRecord, error) {
	if s.resetErr != nil {
		return CellGenerationRecord{}, s.resetErr
	}
	s.resets = append(s.resets, w)
	return s.ConfirmCellGeneration(ctx, id, rootCut, now)
}

// TestNodeCellGenerationResetHolds (section 11.1): a reset confirms through
// the reset write, with the holds and the carry base in one call; an adopt
// holds nothing; a failed write confirms nothing and tells no one.
func TestNodeCellGenerationResetHolds(t *testing.T) {
	ctx := context.Background()
	a, b, c := genID('a'), genID('b'), genID('c')
	st := &fakeResetStore{}
	g, err := loadNodeCellGeneration(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	events, unsubscribe := g.subscribe()
	defer unsubscribe()
	src := func() (CellGenerationTokenCopy, bool) {
		return CellGenerationTokenCopy{Cursor: 7, TokenIDs: []string{"tok_1"}}, true
	}
	g.tokenCopy.Store(&src)

	if err := g.confirm(ctx, a, "none", false, ""); err != nil || len(st.resets) != 0 || len(st.bases) != 0 {
		t.Fatalf("an adopt went through the reset write: %v, %+v", err, st.resets)
	}
	<-events
	if err := g.confirmWith(ctx, b, "none", true, "40", 0); err != nil {
		t.Fatal(err)
	}
	if len(st.resets) != 1 || !st.resets[0].Hold || st.resets[0].CarryBase == nil || st.resets[0].CarryBase.Cut != "40" ||
		st.resets[0].CarryBase.Cursor != 7 || len(st.bases) != 0 || g.current().ID != b {
		t.Fatalf("reset write %+v, bases %+v, id %q", st.resets, st.bases, g.current().ID)
	}
	if ev := <-events; !ev.Reset || ev.ID != b {
		t.Fatalf("event %+v", ev)
	}
	st.resetErr = errors.New("disk full")
	if err := g.confirmWith(ctx, c, "none", true, "50", 0); err == nil || g.current().ID != b {
		t.Fatalf("a failed reset write: %v, id %q", err, g.current().ID)
	}
	select {
	case ev := <-events:
		t.Fatalf("an event after a failed reset write: %+v", ev)
	default:
	}
	// With no mirror the reset still holds, with the cut alone.
	st.resetErr = nil
	g.tokenCopy.Store(nil)
	if err := g.confirmWith(ctx, c, "none", true, "50", 0); err != nil || len(st.resets) != 2 || !st.resets[1].Hold ||
		st.resets[1].CarryBase == nil || !st.resets[1].CarryBase.CutOnly {
		t.Fatalf("a reset without a mirror: %v, %+v", err, st.resets)
	}
	<-events
}

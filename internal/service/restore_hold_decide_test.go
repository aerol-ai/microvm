package service

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The holder's side of the admin's keep and delete (C3b, plan 11.5): the
// node answers from its own hold and a strict read of the cell, whatever
// the leader asked.

var _ cluster.RestoreHoldHandler = (*Service)(nil)

// has reports whether a JSON line carries every field of want.
func logHas(t *testing.T, l *lockedLog, want map[string]string) bool {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(l.String()), "\n") {
		var got map[string]any
		if json.Unmarshal([]byte(line), &got) != nil {
			continue
		}
		match := true
		for k, v := range want {
			if s, _ := got[k].(string); s != v {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func rewrite(t *testing.T, st *store.Store, id string, edit func(*models.Sandbox)) {
	t.Helper()
	sb, err := st.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	edit(sb)
	if err := st.Upsert(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreHoldAction(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newDeletedLifecycleCluster(nil)
	svc.AttachCluster(c)
	holdAfterReset(t, st, map[string]string{
		"sb-pend": "inc-pend", "sb-view": "inc-view", "sb-kept": "inc-kept", "sb-notkept": "inc-notkept",
		"sb-del": "inc-del", "sb-placed": "inc-placed", "sb-noinc": "", "sb-swap": "inc-swap",
		"sb-res": "inc-res", "sb-dying": "inc-dying", "sb-orphan": "inc-orphan", "sb-badspec": "inc-badspec",
		"sb-fail": "inc-fail", "sb-busy": "inc-busy",
	})
	if err := st.SetRestoreHoldReasons(ctx, genB, map[string]string{
		"sb-view": store.RestoreHoldUnplaced, "sb-kept": store.RestoreHoldOtherIncarnation, "sb-notkept": store.RestoreHoldUnplaced,
		"sb-del": store.RestoreHoldPlacedElsewhere, "sb-placed": store.RestoreHoldUnplaced, "sb-noinc": store.RestoreHoldUnplaced,
		"sb-swap": store.RestoreHoldUnplaced, "sb-res": store.RestoreHoldUnplaced, "sb-dying": store.RestoreHoldUnplaced,
		"sb-orphan": store.RestoreHoldUnplaced, "sb-badspec": store.RestoreHoldUnplaced, "sb-fail": store.RestoreHoldUnplaced,
		"sb-busy": store.RestoreHoldUnplaced,
	}); err != nil {
		t.Fatal(err)
	}
	// A registry password the view must not carry.
	if svc.cipher == nil {
		svc.cipher = newTestCipher(t)
	}
	sealed, err := svc.sealRegistry(&models.RegistryAuth{Server: "ghcr.io", Username: "alice", Password: "secret-pw"})
	if err != nil {
		t.Fatal(err)
	}
	rewrite(t, st, "sb-view", func(sb *models.Sandbox) {
		sb.OwnerRef = "acct-1"
		sb.RegistryAuthSealed = sealed
	})
	logs := &lockedLog{}
	svc.logger = slog.New(slog.NewJSONHandler(logs, nil))
	self := c.SelfNodeID()
	c.placements = map[string]cluster.Placement{
		"sb-kept":   {SandboxID: "sb-kept", OwnerNodeID: self, IncarnationID: "inc-kept", Version: 9},
		"sb-placed": {SandboxID: "sb-placed", OwnerNodeID: self, IncarnationID: "inc-placed", Version: 9},
		// The cell places the copy, but elsewhere: not this node's to end.
		"sb-notkept": {SandboxID: "sb-notkept", OwnerNodeID: "node-z", IncarnationID: "inc-notkept", Version: 9},
		// The cell places another lifetime here: the held one may go.
		"sb-del": {SandboxID: "sb-del", OwnerNodeID: self, IncarnationID: "inc-other", Version: 9},
		// The cell's own work on this copy here, in flight: not this delete's.
		"sb-res":   {SandboxID: "sb-res", OwnerNodeID: self, IncarnationID: "inc-res", Version: 9, State: cluster.PlacementStateReserved},
		"sb-dying": {SandboxID: "sb-dying", OwnerNodeID: self, IncarnationID: "inc-dying", Version: 9, State: cluster.PlacementStateDeleting},
		// An orphaned row of this copy is the failover's: the held copy may
		// go, and the row stays.
		"sb-orphan": {SandboxID: "sb-orphan", OwnerNodeID: self, IncarnationID: "inc-orphan", Version: 9, OwnerState: cluster.PlacementOwnerStateOrphaned},
	}
	asked := func(action, id, inc, gen string) cluster.RestoreHoldAction {
		return cluster.RestoreHoldAction{Action: action, SandboxID: id, IncarnationID: inc, Generation: gen,
			CallID: "call-" + action + "-" + id, Actor: "Ana (tok_1)", ActorKind: "token"}
	}
	act := func(action, id, inc string) cluster.RestoreHoldActionResult {
		t.Helper()
		res, err := svc.RestoreHoldAction(ctx, asked(action, id, inc, genB))
		if err != nil {
			t.Fatalf("%s %s: %v", action, id, err)
		}
		return res
	}
	for _, tc := range []struct {
		action, id, inc, want string
	}{
		{cluster.RestoreHoldActionView, "sb-none", "inc-none", cluster.RestoreHoldNotHeld},
		{cluster.RestoreHoldActionView, "sb-view", "inc-other", cluster.RestoreHoldNotHeld},
		{cluster.RestoreHoldActionView, "sb-pend", "inc-pend", cluster.RestoreHoldPendingAnswer},
		{cluster.RestoreHoldActionKept, "sb-pend", "inc-pend", cluster.RestoreHoldNotPlaced},
		{cluster.RestoreHoldActionDelete, "sb-pend", "inc-pend", cluster.RestoreHoldPendingAnswer},
		{cluster.RestoreHoldActionKept, "sb-notkept", "inc-notkept", cluster.RestoreHoldNotPlaced},
		{cluster.RestoreHoldActionKept, "sb-noinc", "", cluster.RestoreHoldNotPlaced},
		{cluster.RestoreHoldActionKept, "sb-none", "inc-none", cluster.RestoreHoldNotHeld},
		{cluster.RestoreHoldActionDelete, "sb-placed", "inc-placed", cluster.RestoreHoldPlacedHere},
		{cluster.RestoreHoldActionDelete, "sb-res", "inc-res", cluster.RestoreHoldPlacedHere},
		{cluster.RestoreHoldActionDelete, "sb-dying", "inc-dying", cluster.RestoreHoldPlacedHere},
		{cluster.RestoreHoldActionKept, "sb-res", "inc-res", cluster.RestoreHoldNotPlaced},
		{cluster.RestoreHoldActionDelete, "sb-view", "inc-other", cluster.RestoreHoldNotHeld},
	} {
		if got := act(tc.action, tc.id, tc.inc); got.Outcome != tc.want || got.View != nil {
			t.Errorf("%s %s (%s) = %+v, want %s", tc.action, tc.id, tc.inc, got, tc.want)
		}
	}
	// A list under another cell id: no action acts on this one's hold.
	for _, action := range []string{cluster.RestoreHoldActionView, cluster.RestoreHoldActionKept, cluster.RestoreHoldActionDelete} {
		res, err := svc.RestoreHoldAction(ctx, asked(action, "sb-kept", "inc-kept", genA))
		if err != nil || res.Outcome != cluster.RestoreHoldNotHeld || res.View != nil || res.Hold != nil {
			t.Fatalf("%s under another cell id = %+v, %v", action, res, err)
		}
	}
	requireHold(t, st, "sb-kept", store.RestoreHoldOpen, store.RestoreHoldOtherIncarnation)
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("a refused action destroyed %v", rt.destroyIDs)
	}

	// The view: the hold, the tenant, and the spec exactly as the cell
	// keeps it for a placed sandbox. Its JSON has only the pinned fields.
	view := act(cluster.RestoreHoldActionView, "sb-view", "inc-view")
	if view.Outcome != cluster.RestoreHoldHeld || view.View == nil || view.View.OwnerRef != "acct-1" || view.View.Spec == nil ||
		view.View.Spec.Image != "alpine" || len(view.View.Spec.Env) != 0 || view.View.OwnerAPIURL != "" {
		t.Fatalf("view = %+v", view)
	}
	sb, err := st.Get(ctx, "sb-view")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := svc.specFromSandbox(ctx, sb)
	if err != nil {
		t.Fatal(err)
	}
	// Compared on the wire: what the cell would get either way.
	gotSpec, _ := json.Marshal(view.View.Spec)
	cellSpec, _ := json.Marshal(RedactClusterSecrets(*spec))
	if string(gotSpec) != string(cellSpec) || spec.Registry == nil || spec.Registry.Password != "secret-pw" || view.View.Spec.Registry == nil ||
		view.View.Spec.Registry.Username != "alice" || RedactClusterSecrets(models.CreateSandboxRequest{Env: map[string]string{"K": "v"}}).Env != nil {
		t.Fatalf("the view's spec is not the cell's copy:\n%s\n%s", gotSpec, cellSpec)
	}
	if h := view.Hold; h == nil || *h != (cluster.RestoreHoldSummary{State: store.RestoreHoldOpen, Generation: genB, IncarnationID: "inc-view",
		Reason: store.RestoreHoldUnplaced, HeldUnix: h.HeldUnix}) || h.HeldUnix == 0 {
		t.Fatalf("view's hold = %+v", view.Hold)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-pw") {
		t.Fatalf("the view carries the registry password: %s", raw)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for k := range top {
		if k != "outcome" && k != "hold" && k != "view" {
			t.Fatalf("the answer has a field %q", k)
		}
	}

	// Kept: the hold ends once the cell places this copy here; a retry
	// answers closed again; the copy stays.
	released := restoreMetric(restoreHoldsReleased, store.RestoreHoldReleasedAdminKeep)
	for range 2 {
		if got := act(cluster.RestoreHoldActionKept, "sb-kept", "inc-kept"); got.Outcome != cluster.RestoreHoldClosed {
			t.Fatalf("kept = %+v", got)
		}
	}
	requireHold(t, st, "sb-kept", store.RestoreHoldReleased, store.RestoreHoldReleasedAdminKeep)
	if restoreMetric(restoreHoldsReleased, store.RestoreHoldReleasedAdminKeep)-released != 1 || st.CellHeld("sb-kept") {
		t.Fatal("the kept hold was not counted once, or still holds")
	}
	if got := act(cluster.RestoreHoldActionKept, "sb-kept", "inc-other"); got.Outcome != cluster.RestoreHoldNotHeld {
		t.Fatalf("kept of another copy = %+v", got)
	}

	// Delete: the copy is destroyed with the act token, which closes its
	// hold; a retry answers gone.
	if got := act(cluster.RestoreHoldActionDelete, "sb-del", "inc-del"); got.Outcome != cluster.RestoreHoldDestroyed {
		t.Fatalf("delete = %+v", got)
	}
	if !slices.Contains(rt.destroyIDs, "ctr-sb-del") && !slices.Contains(rt.destroyIDs, "sb-del") {
		t.Fatalf("runtime destroys = %v", rt.destroyIDs)
	}
	if _, err := st.Get(ctx, "sb-del"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the deleted row: %v", err)
	}
	requireHold(t, st, "sb-del", store.RestoreHoldClosed, cellReasonAdminDelete)
	if got := act(cluster.RestoreHoldActionDelete, "sb-del", "inc-del"); got.Outcome != cluster.RestoreHoldGone {
		t.Fatalf("a retried delete = %+v", got)
	}
	// A kept copy's hold is not open: a delete leaves the live row alone.
	if got := act(cluster.RestoreHoldActionDelete, "sb-kept", "inc-kept"); got.Outcome != cluster.RestoreHoldNotHeld {
		t.Fatalf("delete of a kept copy = %+v", got)
	}

	// A copy with no lifetime id cannot keep an audit record: not destroyed.
	if got := act(cluster.RestoreHoldActionDelete, "sb-noinc", ""); got.Outcome != cluster.RestoreHoldNoIncarnation {
		t.Fatalf("delete of a copy with no incarnation = %+v", got)
	}
	// A copy the cell has no row for goes as a user delete does.
	if got := act(cluster.RestoreHoldActionDelete, "sb-swap", "inc-swap"); got.Outcome != cluster.RestoreHoldDestroyed {
		t.Fatalf("delete of an unplaced copy = %+v", got)
	}
	requireHold(t, st, "sb-swap", store.RestoreHoldClosed, cellReasonAdminDelete)
	if _, ok := c.placements["sb-del"]; !ok {
		t.Fatal("the cell row of another lifetime went with the held copy")
	}
	if got := act(cluster.RestoreHoldActionDelete, "sb-orphan", "inc-orphan"); got.Outcome != cluster.RestoreHoldDestroyed {
		t.Fatalf("delete of an orphaned copy = %+v", got)
	}
	if _, err := st.Get(ctx, "sb-orphan"); !errors.Is(err, store.ErrNotFound) || c.placements["sb-orphan"].SandboxID == "" {
		t.Fatalf("the orphaned copy: %v; the cell row must stay", err)
	}

	// The runtime fails: the copy, its row and its hold stay for a retry.
	rt.destroyErr = errors.New("runtime down")
	if res, err := svc.RestoreHoldAction(ctx, asked(cluster.RestoreHoldActionDelete, "sb-fail", "inc-fail", genB)); err == nil {
		t.Fatalf("a failed destroy answered %+v", res)
	}
	rt.destroyErr = nil
	requireHold(t, st, "sb-fail", store.RestoreHoldOpen, store.RestoreHoldUnplaced)
	// Another call holds the sandbox and this one's context ends first.
	unlock := svc.lifecycleLocks.lock("sb-busy")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := svc.RestoreHoldAction(cancelled, asked(cluster.RestoreHoldActionDelete, "sb-busy", "inc-busy", genB)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a delete that could not take the lock = %v", err)
	}
	unlock()
	// A row whose registry auth does not open has no view.
	rewrite(t, st, "sb-badspec", func(sb *models.Sandbox) { sb.RegistryAuthSealed = []byte("not-sealed") })
	if res, err := svc.RestoreHoldAction(ctx, asked(cluster.RestoreHoldActionView, "sb-badspec", "inc-badspec", genB)); err == nil {
		t.Fatalf("a view of a row that does not open = %+v", res)
	}
	// With no logger the node still answers.
	keep := svc.logger
	svc.logger = nil
	if got := act(cluster.RestoreHoldActionView, "sb-none", "inc-none"); got.Outcome != cluster.RestoreHoldNotHeld {
		t.Fatalf("view with no logger = %+v", got)
	}
	svc.logger = keep
	if _, err := (*Service)(nil).RestoreHoldAction(ctx, asked(cluster.RestoreHoldActionView, "sb-view", "inc-view", genB)); !errors.Is(err, ErrClusterFinalizationUnavailable) {
		t.Fatalf("a nil service = %v", err)
	}

	// The node's own line for each call, refused ones too: the call, the
	// cell id, the copy, the outcome and the admin the cell names.
	for _, want := range []map[string]string{
		{"action": "delete", "sandbox_id": "sb-del", "cell_generation": genB, "incarnation_id": "inc-del", "outcome": "destroyed"},
		{"action": "delete", "sandbox_id": "sb-placed", "cell_generation": genB, "incarnation_id": "inc-placed", "outcome": "placed_here"},
		{"action": "kept", "sandbox_id": "sb-kept", "cell_generation": genA, "incarnation_id": "inc-kept", "outcome": "not_held"},
	} {
		if !logHas(t, logs, map[string]string{"msg": "cluster: restore hold action asked by the cell", "call_id": "call-" + want["action"] + "-" + want["sandbox_id"],
			"actor": "Ana (tok_1)", "actor_kind": "token", "action": want["action"], "sandbox_id": want["sandbox_id"],
			"cell_generation": want["cell_generation"], "incarnation_id": want["incarnation_id"], "outcome": want["outcome"]}) {
			t.Fatalf("no line for %v in\n%s", want, logs.String())
		}
	}

	// Errors: a bad body, no cluster, a strict read that fails.
	if _, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: "stop", SandboxID: "sb-view", CallID: "call-bad"}); !errors.Is(err, cluster.ErrUnplacedDecisionInvalid) {
		t.Fatalf("a bad action = %v", err)
	}
	if !logHas(t, logs, map[string]string{"call_id": "call-bad", "action": "stop", "outcome": "error"}) {
		t.Fatalf("a refused body was not logged:\n%s", logs.String())
	}
	c.authErr = errors.New("no quorum")
	for _, action := range []string{cluster.RestoreHoldActionKept, cluster.RestoreHoldActionDelete} {
		if _, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: action, SandboxID: "sb-view", IncarnationID: "inc-view", Generation: genB}); err == nil {
			t.Fatalf("%s with no strict read answered", action)
		}
	}
	c.authErr = nil
	svc.cfg.EnableCluster = false
	if _, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: cluster.RestoreHoldActionView, SandboxID: "sb-view", Generation: genB}); !errors.Is(err, ErrClusterFinalizationUnavailable) {
		t.Fatalf("no cluster = %v", err)
	}
}

// onReadCluster runs onRead each time the cell is read: a test's way to
// change the node between the node's read of the cell and its next step.
type onReadCluster struct {
	*deletedLifecycleCluster
	onRead func()
}

func (c *onReadCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.onRead()
	return c.deletedLifecycleCluster.AuthoritativePlacementsByIDs(ctx, ids)
}

// TestRestoreHoldDeleteLosesItsRace: another delete (a user's, say) takes
// the row between the node's read of the cell and its destroy: gone, and
// nothing is destroyed twice. With a cell row of another copy, the
// teardown removes nothing, and the answer is gone, never destroyed
// (#2205 review, P3-2).
// An unproven copy's hold (N1 point 1) ends as any hold does: the admin's
// keep, once the cell places this copy here, and the admin's delete,
// which destroys the copy with the act token.
func TestRestoreHoldActionOnAnUnprovenCopy(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.ClusterOrchestratorRemote = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newDeletedLifecycleCluster(nil)
	c.gen = genB
	svc.AttachCluster(c)
	old := time.Now().Add(-2 * time.Hour)
	for _, id := range []string{"sb-keep", "sb-drop"} {
		seedReplayRow(t, st, id, "inc-"+id, old)
		if opened, err := st.HoldUnprovenCopy(ctx, id, "inc-"+id, genB, time.Now()); !opened || err != nil {
			t.Fatalf("hold %s = %v, %v", id, opened, err)
		}
	}
	act := func(action, id string) cluster.RestoreHoldActionResult {
		t.Helper()
		res, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: action, SandboxID: id, IncarnationID: "inc-" + id,
			Generation: genB, CallID: "call-" + action + "-" + id, Actor: "Ana (tok_1)", ActorKind: "token"})
		if err != nil {
			t.Fatalf("%s %s: %v", action, id, err)
		}
		return res
	}
	if res := act(cluster.RestoreHoldActionView, "sb-keep"); res.Outcome != cluster.RestoreHoldHeld || res.View == nil ||
		res.Hold == nil || res.Hold.Reason != store.RestoreHoldUnproven {
		t.Fatalf("view = %+v", res)
	}
	// Before the cell places it, a keep ends nothing.
	if res := act(cluster.RestoreHoldActionKept, "sb-keep"); res.Outcome != cluster.RestoreHoldNotPlaced {
		t.Fatalf("keep before the cell places it = %+v", res)
	}
	c.placements["sb-keep"] = cluster.Placement{SandboxID: "sb-keep", OwnerNodeID: c.SelfNodeID(), IncarnationID: "inc-sb-keep", Version: 9}
	if res := act(cluster.RestoreHoldActionKept, "sb-keep"); res.Outcome != cluster.RestoreHoldClosed {
		t.Fatalf("keep = %+v", res)
	}
	requireHold(t, st, "sb-keep", store.RestoreHoldReleased, store.RestoreHoldReleasedAdminKeep)
	if st.CellHeld("sb-keep") {
		t.Fatal("a kept copy is still held")
	}
	if res := act(cluster.RestoreHoldActionDelete, "sb-drop"); res.Outcome != cluster.RestoreHoldDestroyed {
		t.Fatalf("delete = %+v", res)
	}
	if _, err := st.Get(ctx, "sb-drop"); !errors.Is(err, store.ErrNotFound) || !slices.Contains(rt.destroyIDs, "sb-drop") {
		t.Fatalf("the deleted copy: row %v, runtime destroyed %v", err, rt.destroyIDs)
	}
	if slices.Contains(rt.destroyIDs, "sb-keep") {
		t.Fatal("the kept copy was destroyed")
	}
}

func TestRestoreHoldDeleteLosesItsRace(t *testing.T) {
	for name, cellRow := range map[string]*cluster.Placement{
		"no cell row":                nil,
		"a cell row of another copy": {SandboxID: "sb-1", OwnerNodeID: "node-z", IncarnationID: "inc-other", Version: 9},
	} {
		t.Run(name, func(t *testing.T) {
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.EnableCluster = true
			svc.cfg.AuditDeletedGrace = time.Hour
			holdAfterReset(t, st, map[string]string{"sb-1": "inc-1"})
			if err := st.SetRestoreHoldReasons(context.Background(), genB, map[string]string{"sb-1": store.RestoreHoldUnplaced}); err != nil {
				t.Fatal(err)
			}
			c := &onReadCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil)}
			if cellRow != nil {
				c.placements["sb-1"] = *cellRow
			}
			deleted := false
			c.onRead = func() {
				if deleted {
					return
				}
				deleted = true
				if err := st.Delete(withCellLocalDecision(context.Background(), "test"), "sb-1"); err != nil {
					t.Errorf("the other delete: %v", err)
				}
			}
			svc.AttachCluster(c)
			res, err := svc.RestoreHoldAction(context.Background(), cluster.RestoreHoldAction{Action: cluster.RestoreHoldActionDelete,
				SandboxID: "sb-1", IncarnationID: "inc-1", Generation: genB})
			if err != nil || res.Outcome != cluster.RestoreHoldGone || len(rt.destroyIDs) != 0 {
				t.Fatalf("a delete that lost its race = %+v, %v; destroyed %v", res, err, rt.destroyIDs)
			}
		})
	}
}

// TestRestoreHoldDeleteChecksTheRowsCopy: the hold was written before the
// row had a lifetime id, so it names none; the row has one now, and the
// cell places that copy here. The delete is placed_here: it starts no
// teardown and destroys nothing (#2205 review, P3-2).
func TestRestoreHoldDeleteChecksTheRowsCopy(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	logs := &lockedLog{}
	svc.logger = slog.New(slog.NewJSONHandler(logs, nil))
	holdAfterReset(t, st, map[string]string{"sb-1": ""})
	if err := st.SetRestoreHoldReasons(ctx, genB, map[string]string{"sb-1": store.RestoreHoldUnplaced}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSandboxAuditACL(ctx, "sb-1", "acct-1", "inc-late"); err != nil {
		t.Fatal(err)
	}
	c := newDeletedLifecycleCluster(nil)
	svc.AttachCluster(c)
	c.placements["sb-1"] = cluster.Placement{SandboxID: "sb-1", OwnerNodeID: c.SelfNodeID(), IncarnationID: "inc-late", Version: 9}
	res, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: cluster.RestoreHoldActionDelete, SandboxID: "sb-1", Generation: genB})
	if err != nil || res.Outcome != cluster.RestoreHoldPlacedHere || len(rt.destroyIDs) != 0 {
		t.Fatalf("a delete of a copy the cell places here = %+v, %v; destroyed %v", res, err, rt.destroyIDs)
	}
	if strings.Contains(logs.String(), "destroying a held sandbox") {
		t.Fatalf("a teardown started:\n%s", logs.String())
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnplaced)
	if _, err := st.Get(ctx, "sb-1"); err != nil {
		t.Fatalf("the row: %v", err)
	}
}

// TestRestoreHoldKeptWriteFails: the hold's end fails to write: an error,
// and the hold stays open for the leader's retry.
func TestRestoreHoldKeptWriteFails(t *testing.T) {
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &onReadCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), onRead: cancel}
	svc.AttachCluster(c)
	holdAfterReset(t, st, map[string]string{"sb-1": "inc-1"})
	if err := st.SetRestoreHoldReasons(context.Background(), genB, map[string]string{"sb-1": store.RestoreHoldOtherIncarnation}); err != nil {
		t.Fatal(err)
	}
	c.placements["sb-1"] = cluster.Placement{SandboxID: "sb-1", OwnerNodeID: c.SelfNodeID(), IncarnationID: "inc-1", Version: 9}
	if res, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: cluster.RestoreHoldActionKept, SandboxID: "sb-1",
		IncarnationID: "inc-1", Generation: genB}); err == nil {
		t.Fatalf("kept with a failed write = %+v", res)
	}
	requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldOtherIncarnation)
}

// TestRestoreHoldActionStoreFailure: a store that fails answers an error
// for every action, and acts on nothing.
func TestRestoreHoldActionStoreFailure(t *testing.T) {
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, rt)
	svc.cfg.EnableCluster = true
	svc.AttachCluster(newDeletedLifecycleCluster(nil))
	holdAfterReset(t, st, map[string]string{"sb-1": "inc-1"})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{cluster.RestoreHoldActionView, cluster.RestoreHoldActionKept, cluster.RestoreHoldActionDelete} {
		if res, err := svc.RestoreHoldAction(context.Background(), cluster.RestoreHoldAction{Action: action, SandboxID: "sb-1", IncarnationID: "inc-1", Generation: genB}); err == nil {
			t.Fatalf("%s on a closed store = %+v", action, res)
		}
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("destroyed %v", rt.destroyIDs)
	}
}

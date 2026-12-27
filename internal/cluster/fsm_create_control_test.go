package cluster

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/models"
)

var ccT0 = time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)

func ccGrant(sandboxes int) *CutoffGrant {
	return &CutoffGrant{DataPlane: "dp-eu", Sandboxes: sandboxes, VCPU: 40, MemoryMB: 81920, LifeSeconds: 3600}
}

func ccCmd(version uint64, paused bool, reason string, grant *CutoffGrant) command {
	return command{Op: opSetCreateControl, CreateControl: &CreateControlChange{Version: version, Paused: paused, PauseReason: reason,
		Grant: grant, By: "Ana Admin (tok_1)", ByKind: "token", ByID: "tok_1", At: ccT0}}
}

// ccLogs is one create-control history: a bad change, a resume of a
// record never written, a pause, the same pause again at an old version,
// another change at an old version, a grant, a resume that keeps it, a
// grant change, and the grant removed.
func ccLogs(t *testing.T) []*raft.Log {
	t.Helper()
	cmds := []command{
		{Op: opSetCreateControl},
		ccCmd(0, false, "", nil),
		ccCmd(0, true, "db migration", nil),
		ccCmd(0, true, "db migration", nil),
		ccCmd(0, true, "another reason", nil),
		ccCmd(12, true, "db migration", ccGrant(20)),
		ccCmd(15, false, "", ccGrant(20)),
		ccCmd(16, false, "", ccGrant(30)),
		ccCmd(17, false, "", nil),
	}
	logs := make([]*raft.Log, 0, len(cmds))
	for i, cmd := range cmds {
		data, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		logs = append(logs, &raft.Log{Index: uint64(10 + i), Data: data})
	}
	return logs
}

// TestCreateControlFSMApply pins the op's apply, in log order: a change
// with no payload is refused; a change to the state the record has
// answers it and writes nothing, whatever version it read; one that read
// an older version is a conflict that answers the record; any other lands
// with its Raft index as the version. The grant's id is the index of the
// change that set it, kept while later changes leave it as it is. Each
// change that lands writes one action-log event; the paused gauge follows.
func TestCreateControlFSMApply(t *testing.T) {
	f := atActionLogGate(newPlacementFSM())
	var got []any
	for _, l := range ccLogs(t) {
		// Each change carries the leader's stamp, as SetCreateControl's does.
		cmd, err := decodeCommand(l.Data)
		if err != nil {
			t.Fatal(err)
		}
		cmd.ActionLogStamp = &ActionLogEvent{Action: ActionLogCreateControlSet, Actor: "Ana Admin (tok_1)", ActorKind: "token", Target: "cluster", At: ccT0}
		data, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, f.Apply(&raft.Log{Index: l.Index, Data: data}))
	}
	if !errors.Is(asError(got[0]), ErrCreateControlInvalid) {
		t.Fatalf("a change with no payload = %v", got[0])
	}
	result := func(i int) createControlApplyResult {
		t.Helper()
		r, ok := got[i].(createControlApplyResult)
		if !ok {
			t.Fatalf("entry %d = %T %v", i, got[i], got[i])
		}
		return r
	}
	if r := result(1); r.Changed || r.Conflict || r.Control.Version != 0 {
		t.Fatalf("a resume of a record never written = %+v", r)
	}
	if r := result(2); !r.Changed || r.Control.Version != 12 || !r.Control.Paused || r.Control.By != "Ana Admin (tok_1)" {
		t.Fatalf("pause = %+v", r)
	}
	if r := result(3); r.Changed || r.Conflict || r.Control.Version != 12 {
		t.Fatalf("the same pause at an old version = %+v, want the record and no write", r)
	}
	if r := result(4); !r.Conflict || r.Changed || r.Control.PauseReason != "db migration" {
		t.Fatalf("another reason at an old version = %+v, want a conflict with the record", r)
	}
	if r := result(5); !r.Changed || r.Control.Version != 15 || r.Control.GrantID != 15 || r.Control.Grant.Sandboxes != 20 {
		t.Fatalf("grant = %+v", r)
	}
	if r := result(6); !r.Changed || r.Control.Paused || r.Control.GrantID != 15 || r.Control.Version != 16 {
		t.Fatalf("a resume that keeps the grant = %+v", r)
	}
	if r := result(7); r.Control.GrantID != 17 || r.Control.Grant.Sandboxes != 30 {
		t.Fatalf("a grant change = %+v", r)
	}
	rec := f.createControlRecord()
	if rec.Version != 18 || rec.Grant != nil || rec.GrantID != 0 || rec.Paused {
		t.Fatalf("record = %+v", rec)
	}
	// Only the five changes that landed wrote an event, worded by the apply.
	events := map[uint64]ActionLogEvent{}
	for _, e := range f.actionLogSince(0, 0).Events {
		if e.Action == ActionLogCreateControlSet {
			events[e.RaftIndex] = e
		}
	}
	if len(events) != 5 {
		t.Fatalf("action log: %d events, want 5: %+v", len(events), events)
	}
	for seq, want := range map[uint64]string{
		12: "pause: db migration",
		15: "cut-off grant for dp-eu: 20 sandboxes, 40 vCPU, 81920 MB, life 3600s",
		16: "resume",
		17: "cut-off grant for dp-eu: 30 sandboxes, 40 vCPU, 81920 MB, life 3600s",
		18: "cut-off grant removed",
	} {
		ev := events[seq]
		if ev.Reason != want || ev.Phase != ActionLogPhaseInApply || ev.Actor != "Ana Admin (tok_1)" || ev.ActorKind != "token" ||
			ev.Target != "cluster" || !ev.At.Equal(ccT0) {
			t.Fatalf("event %d = %+v, want reason %q", seq, ev, want)
		}
	}
	if createsPausedGauge.Value() != 0 {
		t.Fatal("the paused gauge says paused after a resume")
	}

	// A copy is a copy.
	f2 := newPlacementFSM()
	applyDenyLogAt(t, f2, 3, ccCmd(0, false, "", ccGrant(5)))
	cp := f2.createControlRecord()
	cp.Grant.Sandboxes = 999
	if f2.createControlRecord().Grant.Sandboxes != 5 {
		t.Fatal("createControlRecord hands out the FSM's own grant")
	}
	if r, _ := applyDenyLogAt(t, f2, 4, ccCmd(3, true, "x", ccGrant(5))).(createControlApplyResult); !r.Changed ||
		createsPausedGauge.Value() != 1 {
		t.Fatalf("pause = %+v, gauge %d", r, createsPausedGauge.Value())
	}
	applyDenyLogAt(t, f2, 5, ccCmd(4, false, "", ccGrant(5)))
}

// TestCreateControlApplyRefusesABadChange: the apply re-checks what the
// leader checked, so a change that skipped the leader changes nothing.
func TestCreateControlApplyRefusesABadChange(t *testing.T) {
	f := newPlacementFSM()
	noPerson := ccCmd(0, true, "x", nil)
	noPerson.CreateControl.By = " "
	noTime := ccCmd(0, true, "x", nil)
	noTime.CreateControl.At = time.Time{}
	for name, cmd := range map[string]command{
		"no person":            noPerson,
		"no time":              noTime,
		"pause with no reason": ccCmd(0, true, "", nil),
		"reason with no pause": ccCmd(0, false, "why", nil),
		"bad grant":            ccCmd(0, false, "", &CutoffGrant{DataPlane: "dp"}),
	} {
		if got := applyDenyLogAt(t, f, 7, cmd); !errors.Is(asError(got), ErrCreateControlInvalid) {
			t.Fatalf("%s: apply = %v", name, got)
		}
	}
	if rec := f.createControlRecord(); !reflect.DeepEqual(rec, CreateControl{}) {
		t.Fatalf("a refused change wrote %+v", rec)
	}
}

func TestCreateControlChangeValidate(t *testing.T) {
	ok := CutoffGrant{DataPlane: "dp-eu", Sandboxes: 1, VCPU: 0.5, MemoryMB: 512, LifeSeconds: 300}
	bad := func(mut func(*CutoffGrant)) *CutoffGrant { g := ok; mut(&g); return &g }
	for name, tc := range map[string]struct {
		ch   CreateControlChange
		want bool
	}{
		"nothing":                    {CreateControlChange{}, true},
		"pause":                      {CreateControlChange{Paused: true, PauseReason: "x"}, true},
		"grant":                      {CreateControlChange{Grant: &ok}, true},
		"pause, no reason":           {CreateControlChange{Paused: true}, false},
		"pause, long reason":         {CreateControlChange{Paused: true, PauseReason: strings.Repeat("r", maxCreateControlReasonLen+1)}, false},
		"reason, no pause":           {CreateControlChange{PauseReason: "x"}, false},
		"no data plane":              {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.DataPlane = "" })}, false},
		"long data plane":            {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.DataPlane = strings.Repeat("d", maxCutoffGrantDataPlane+1) })}, false},
		"control char in data plane": {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.DataPlane = "dp\x1b" })}, false},
		"no sandboxes":               {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.Sandboxes = 0 })}, false},
		"too many sandboxes":         {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.Sandboxes = maxCutoffGrantSandboxes + 1 })}, false},
		"no vcpu":                    {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.VCPU = 0 })}, false},
		"NaN vcpu":                   {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.VCPU = math.NaN() })}, false},
		"too much vcpu":              {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.VCPU = maxCutoffGrantVCPU + 1 })}, false},
		"no memory":                  {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.MemoryMB = 0 })}, false},
		"too much memory":            {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.MemoryMB = maxCutoffGrantMemoryMB + 1 })}, false},
		"short life":                 {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.LifeSeconds = 299 })}, false},
		"long life":                  {CreateControlChange{Grant: bad(func(g *CutoffGrant) { g.LifeSeconds = int(maxCutoffGrantLife/time.Second) + 1 })}, false},
	} {
		err := tc.ch.validate()
		if (err == nil) != tc.want || (err != nil && !errors.Is(err, ErrCreateControlInvalid)) {
			t.Fatalf("%s: validate = %v, want ok=%v", name, err, tc.want)
		}
	}
	ch := CreateControlChange{PauseReason: "  why ", Paused: true, Grant: &CutoffGrant{DataPlane: " dp "}}
	ch.normalize()
	if ch.PauseReason != "why" || ch.Grant.DataPlane != "dp" {
		t.Fatalf("normalize = %+v %+v", ch, ch.Grant)
	}
}

// TestCreateControlPauseRefusesNewReservations: a pause refuses a new
// create's reservation, alone or in a batch (before the batch writes
// anything), and an expired one's. It refuses no reservation made before
// the pause (its retry refreshes the TTL, so the create finishes) and no
// keyed retry of a create that landed (it gets its conflict and replays).
// A resume lets new creates in again.
func TestCreateControlPauseRefusesNewReservations(t *testing.T) {
	f := newPlacementFSM()
	exp := time.Now().Add(time.Hour).Unix()
	reserve := func(id, inc string, expires int64) command {
		return command{Op: opReserve, SandboxID: id, OwnerNodeID: "node-a", IncarnationID: inc, ExpiresUnix: expires,
			Spec: &models.CreateSandboxRequest{Image: "alpine", Name: id}}
	}
	if got := applyDenyLogAt(t, f, 1, reserve("sb-before", "inc-1", exp)); got != nil {
		t.Fatalf("reserve before the pause: %v", got)
	}
	if got := applyDenyLogAt(t, f, 2, command{Op: opPlace, SandboxID: "sb-landed", OwnerNodeID: "node-a", IncarnationID: "inc-1"}); got != nil {
		t.Fatalf("place: %v", got)
	}
	if got := applyDenyLogAt(t, f, 3, reserve("sb-old", "inc-1", time.Now().Add(-time.Hour).Unix())); got != nil {
		t.Fatalf("reserve that will be expired: %v", got)
	}
	applyDenyLogAt(t, f, 4, ccCmd(0, true, "maintenance", nil))

	if got := applyDenyLogAt(t, f, 5, reserve("sb-new", "inc-1", exp)); !errors.Is(asError(got), ErrCreatesPaused) {
		t.Fatalf("a new reservation while paused = %v", got)
	}
	if got := applyDenyLogAt(t, f, 6, reserve("sb-old", "inc-2", exp)); !errors.Is(asError(got), ErrCreatesPaused) {
		t.Fatalf("a new reservation over an expired one while paused = %v", got)
	}
	if got := applyDenyLogAt(t, f, 7, reserve("sb-before", "inc-1", exp+60)); got != nil {
		t.Fatalf("a retry of a reservation made before the pause = %v", got)
	}
	if got := applyDenyLogAt(t, f, 8, reserve("sb-landed", "inc-9", exp)); !errors.Is(asError(got), ErrReservationConflict) {
		t.Fatalf("a keyed retry of a create that landed = %v, want its conflict", got)
	}
	batch := command{Op: opReserveBatch, Reservations: []reservationCommand{
		{SandboxID: "sb-b1", OwnerNodeID: "node-a", IncarnationID: "inc-1", ExpiresUnix: exp, Spec: &models.CreateSandboxRequest{Image: "alpine"}},
		{SandboxID: "sb-b2", OwnerNodeID: "node-a", IncarnationID: "inc-1", ExpiresUnix: exp, Spec: &models.CreateSandboxRequest{Image: "alpine"}},
	}}
	if got := applyDenyLogAt(t, f, 9, batch); !errors.Is(asError(got), ErrCreatesPaused) {
		t.Fatalf("a batch while paused = %v", got)
	}
	for _, id := range []string{"sb-new", "sb-b1", "sb-b2"} {
		if _, ok := f.get(id); ok {
			t.Fatalf("%s was written while paused", id)
		}
	}
	if !f.createsPaused() {
		t.Fatal("createsPaused = false while paused")
	}

	applyDenyLogAt(t, f, 10, ccCmd(4, false, "", nil))
	if got := applyDenyLogAt(t, f, 11, reserve("sb-new", "inc-1", exp)); got != nil {
		t.Fatalf("a new reservation after the resume: %v", got)
	}
	if got := applyDenyLogAt(t, f, 12, batch); got != nil {
		t.Fatalf("a batch after the resume: %v", got)
	}
}

// TestCreateControlPauseRefusesAnUnreservedPromote: a create that made no
// reservation (a local-only create) writes one entry, its promote, marked
// QuotaAdmit. While paused that promote is refused for a sandbox with no
// row, and nothing is written. A reserved create's promote (its row
// exists), an unmarked promote (boot replay, a failover move) and a re-place
// of a sandbox that landed before the pause are not refused.
func TestCreateControlPauseRefusesAnUnreservedPromote(t *testing.T) {
	f := newPlacementFSM()
	spec := func(name string) *models.CreateSandboxRequest {
		return &models.CreateSandboxRequest{Image: "alpine:3.20", Name: name}
	}
	promote := func(id string, admit bool) command {
		return command{Op: opPlace, SandboxID: id, OwnerNodeID: "node-a", IncarnationID: "inc-" + id, Spec: spec(id), QuotaAdmit: admit}
	}
	exp := time.Now().Add(time.Hour).Unix()
	if got := applyDenyLogAt(t, f, 1, command{Op: opReserve, SandboxID: "sb-reserved", OwnerNodeID: "node-a",
		IncarnationID: "inc-sb-reserved", ExpiresUnix: exp, Spec: spec("sb-reserved")}); got != nil {
		t.Fatalf("reserve before the pause: %v", got)
	}
	if got := applyDenyLogAt(t, f, 2, promote("sb-landed", true)); got != nil {
		t.Fatalf("a local-only create before the pause: %v", got)
	}
	applyDenyLogAt(t, f, 3, ccCmd(0, true, "maintenance", nil))

	if got := applyDenyLogAt(t, f, 4, promote("sb-local", true)); !errors.Is(asError(got), ErrCreatesPaused) {
		t.Fatalf("a local-only create's promote while paused = %v, want ErrCreatesPaused", got)
	}
	if _, ok := f.get("sb-local"); ok {
		t.Fatal("a refused promote wrote its row")
	}
	reservedPromote := command{Op: opPlace, SandboxID: "sb-reserved", OwnerNodeID: "node-a", ExpectedIncarnationID: "inc-sb-reserved", QuotaAdmit: true}
	if got := applyDenyLogAt(t, f, 5, reservedPromote); got != nil {
		t.Fatalf("the promote of a create reserved before the pause = %v", got)
	}
	if got := applyDenyLogAt(t, f, 6, promote("sb-moved", false)); got != nil {
		t.Fatalf("an unmarked promote (replay, move) while paused = %v", got)
	}
	again := promote("sb-landed", true)
	again.ExpectedIncarnationID = "inc-sb-landed"
	if got := applyDenyLogAt(t, f, 7, again); got != nil {
		t.Fatalf("a re-place of a sandbox that landed before the pause = %v", got)
	}

	applyDenyLogAt(t, f, 8, ccCmd(3, false, "", nil))
	if got := applyDenyLogAt(t, f, 9, promote("sb-local", true)); got != nil {
		t.Fatalf("a local-only create after the resume: %v", got)
	}
}

// TestCreateControlReplayAndSnapshot: a replay and a restore give the same
// record; a snapshot of a cell that never used it carries none, so it
// writes the snapshot it wrote before, and restoring one clears a record
// and the paused gauge.
func TestCreateControlReplayAndSnapshot(t *testing.T) {
	logs := ccLogs(t)
	paused := logs[:6] // ends on the change that pauses, with a grant
	a := newPlacementFSM()
	for _, l := range paused {
		a.Apply(l)
	}
	replayed := newPlacementFSM()
	for _, l := range paused {
		replayed.Apply(l)
	}
	if !reflect.DeepEqual(replayed.createControlRecord(), a.createControlRecord()) {
		t.Fatalf("replay = %+v, want %+v", replayed.createControlRecord(), a.createControlRecord())
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, a))); err != nil {
		t.Fatal(err)
	}
	if got := restored.createControlRecord(); !reflect.DeepEqual(got, a.createControlRecord()) || !got.Paused || got.Grant == nil {
		t.Fatalf("restored = %+v, want %+v", got, a.createControlRecord())
	}
	if createsPausedGauge.Value() != 1 || !restored.createsPaused() {
		t.Fatalf("a restore of a paused record: gauge %d, createsPaused %v", createsPausedGauge.Value(), restored.createsPaused())
	}

	fresh := newPlacementFSM()
	snap, err := fresh.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if p := snap.(*fsmSnapshot).createControlPayload(); p != nil {
		t.Fatalf("an unused create control is in the snapshot: %+v", p)
	}
	snap.Release()
	if err := restored.Restore(io.NopCloser(persistFSM(t, fresh))); err != nil {
		t.Fatal(err)
	}
	if rec := restored.createControlRecord(); !reflect.DeepEqual(rec, CreateControl{}) || createsPausedGauge.Value() != 0 || restored.createsPaused() {
		t.Fatalf("restore of a snapshot without it left %+v, gauge %d", rec, createsPausedGauge.Value())
	}
}

// TestSetCreateControlChecksBeforeTheLeader: a change names a person, and
// is valid, before it needs the leader.
func TestSetCreateControlChecksBeforeTheLeader(t *testing.T) {
	c := &Cluster{}
	ctx := context.Background()
	if _, err := c.SetCreateControl(ctx, BrakeActor{Kind: " ", ID: "x"}, CreateControlChange{}); !errors.Is(err, ErrCreateControlActorRequired) {
		t.Fatalf("no person = %v", err)
	}
	if _, err := c.SetCreateControl(ctx, brakeAdmin("alice"), CreateControlChange{Paused: true}); !errors.Is(err, ErrCreateControlInvalid) {
		t.Fatalf("pause with no reason = %v", err)
	}
	if _, err := c.SetCreateControl(ctx, brakeAdmin("alice"), CreateControlChange{Paused: true, PauseReason: "x"}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("off the leader = %v", err)
	}
	if _, err := c.applyLeaderOnlyOp(ctx, ccCmd(0, true, "x", nil)); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("applyLeaderOnlyOp off the leader = %v", err)
	}
}

// ccRecorder is a recreator that keeps the create control's audit events.
type ccRecorder struct {
	brakeTestRecorder
	mu  sync.Mutex
	evs []CreateControlEvent
}

func (r *ccRecorder) RecordCreateControl(ev CreateControlEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
}

func (r *ccRecorder) events() []CreateControlEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]CreateControlEvent(nil), r.evs...)
}

// TestSetCreateControlOnALeader runs the route's cluster side on a real
// single-server Raft: a pause lands, is audited once with its person and
// both states, and refuses a new create on the leader before it is
// proposed; the same pause again writes nothing; a change at an old
// version is refused with the record; a grant on a cell with no link is
// refused, and lands on one with a link; the op cannot be forwarded.
func TestSetCreateControlOnALeader(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-create-control", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	rec := &ccRecorder{}
	c.AttachRecreator(rec)
	ctx := context.Background()
	by := BrakeActor{Kind: "token", ID: "tok_1", Name: "Ana Admin"}

	st, err := c.SetCreateControl(ctx, by, CreateControlChange{Paused: true, PauseReason: " db migration ", By: "Mallory", ByKind: "token", ByID: "tok_m"})
	if err != nil || !st.Paused || st.PauseReason != "db migration" || st.Version == 0 || st.By != "Ana Admin (tok_1)" || st.ByID != "tok_1" || st.Link {
		t.Fatalf("pause = %+v, %v", st, err)
	}
	evs := rec.events()
	if len(evs) != 1 || evs[0].Actor != by || evs[0].Previous.Paused || !evs[0].Next.Paused || evs[0].By != "Ana Admin (tok_1)" {
		t.Fatalf("audit events = %+v", evs)
	}
	if got := c.CreateControlStatus(); got.Version != st.Version || !got.Paused || got.Leader != c.SelfNodeID() {
		t.Fatalf("status = %+v", got)
	}

	// The same pause again, at an old version: the record, no write.
	again, err := c.SetCreateControl(ctx, by, CreateControlChange{Paused: true, PauseReason: "db migration"})
	if err != nil || again.Version != st.Version || len(rec.events()) != 1 {
		t.Fatalf("same pause again = %+v, %v; %d events", again, err, len(rec.events()))
	}
	// Another change at an old version: refused, with the record.
	cur, err := c.SetCreateControl(ctx, by, CreateControlChange{Paused: true, PauseReason: "other"})
	if !errors.Is(err, ErrCreateControlVersion) || cur.Version != st.Version || cur.PauseReason != "db migration" {
		t.Fatalf("a stale change = %+v, %v", cur, err)
	}

	// The leader refuses a new create before it proposes it.
	target := PlacementTarget{NodeID: c.SelfNodeID(), APIURL: "http://self"}
	err = c.ReserveOnTarget(ctx, "sb-paused", target, &models.CreateSandboxRequest{Image: "alpine"},
		PlacementSecrets{IncarnationID: "inc-1"}, time.Minute)
	if !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a create while paused = %v", err)
	}
	if ApplyErrorStatus(err) != http.StatusServiceUnavailable || ApplyErrorRetryAfterSeconds(err) != CreatesPausedRetryAfterSeconds {
		t.Fatalf("the pause's apply status = %d, Retry-After %d", ApplyErrorStatus(err), ApplyErrorRetryAfterSeconds(err))
	}
	// A create that made no reservation (local-only) writes only its
	// promote; the leader refuses that too, before it proposes it.
	localSpec := &models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	before := c.raft.raft.LastIndex()
	if TeamQuotaAdmissionMarked(ctx) || !TeamQuotaAdmissionMarked(WithTeamQuotaAdmission(ctx)) {
		t.Fatal("TeamQuotaAdmissionMarked does not read the mark WithTeamQuotaAdmission sets")
	}
	err = c.RecordPlacement(WithTeamQuotaAdmission(ctx), "sb-local-only", localSpec, PlacementSecrets{IncarnationID: "inc-local"})
	if !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a local-only create's promote while paused = %v, want ErrCreatesPaused", err)
	}
	if _, ok := c.fsm.get("sb-local-only"); ok {
		t.Fatal("a local-only create was placed while paused")
	}
	if after := c.raft.raft.LastIndex(); after != before {
		t.Fatalf("a refused promote was proposed: last index %d -> %d", before, after)
	}
	// The same promote forwarded to the leader, as another node's create
	// sends it.
	fwd, err := encodeCommand(markQuotaAdmit(WithTeamQuotaAdmission(ctx), command{Op: opPlace, SandboxID: "sb-local-fwd",
		OwnerNodeID: c.SelfNodeID(), IncarnationID: "inc-fwd", Spec: localSpec}))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.SelfNodeID(), nil), fwd); !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a forwarded local-only promote while paused = %v, want ErrCreatesPaused", err)
	}
	if after := c.raft.raft.LastIndex(); after != before {
		t.Fatalf("a refused forwarded promote was proposed: last index %d -> %d", before, after)
	}
	// An unmarked promote (a boot replay, a failover move) is not a new
	// create: the leader takes it while paused.
	if err := c.RecordPlacement(ctx, "sb-replayed", localSpec, PlacementSecrets{IncarnationID: "inc-replayed"}); err != nil {
		t.Fatalf("an unmarked promote while paused = %v, want it taken", err)
	}
	// A marked promote of a sandbox that has a row (a retry of a create
	// that landed) is not a new create either.
	if err := c.RecordPlacement(WithTeamQuotaAdmission(ctx), "sb-replayed", localSpec, PlacementSecrets{IncarnationID: "inc-replayed"}); err != nil {
		t.Fatalf("a marked promote of a placed sandbox while paused = %v, want it taken", err)
	}

	// A grant needs a link.
	grant := ccGrant(20)
	if _, err := c.SetCreateControl(ctx, by, CreateControlChange{Version: st.Version, Paused: true, PauseReason: "db migration", Grant: grant}); !errors.Is(err, ErrCreateControlNoLink) {
		t.Fatalf("a grant with no link = %v", err)
	}
	// The rest runs on a remote cell's server, paused as the first one
	// was. A second cluster, because New builds the link before its loops
	// start, and they read c.link with no lock.
	c, cleanupLink := newRemoteCellTestServer(t, "ldr-create-control-link", nil, nil)
	defer cleanupLink()
	waitForLeader(t, c, 10*time.Second)
	rec = &ccRecorder{}
	c.AttachRecreator(rec)
	if st, err = c.SetCreateControl(ctx, by, CreateControlChange{Paused: true, PauseReason: "db migration"}); err != nil || !st.Paused || !st.Link {
		t.Fatalf("pause on a server with the link = %+v, %v", st, err)
	}
	st2, err := c.SetCreateControl(ctx, by, CreateControlChange{Version: st.Version, Grant: grant})
	if err != nil || st2.Paused || st2.Grant == nil || st2.GrantID != st2.Version || !st2.Link {
		t.Fatalf("resume with a grant = %+v, %v", st2, err)
	}
	if evs := rec.events(); len(evs) != 2 || evs[1].Previous.Grant != nil || evs[1].Next.Grant == nil {
		t.Fatalf("audit events = %+v", evs)
	}
	// Resumed: the local-only create goes in.
	if err := c.RecordPlacement(WithTeamQuotaAdmission(ctx), "sb-local-only", localSpec, PlacementSecrets{IncarnationID: "inc-local"}); err != nil {
		t.Fatalf("a local-only create after the resume: %v", err)
	}

	// No peer may forward the op.
	payload, err := encodeCommand(ccCmd(0, true, "x", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errCreateControlOpNotForwardable) {
		t.Fatalf("a forwarded create-control op = %v", err)
	}

	// A cluster whose active version predates the op: refused before it
	// is proposed, so no replica that would skip it ever sees it.
	prevFV := c.fsm.activeFV.Swap(int64(createControlFSMOpsVersion - 1))
	defer c.fsm.activeFV.Store(prevFV)
	if _, err := c.SetCreateControl(ctx, by, CreateControlChange{Version: st2.Version, Paused: true, PauseReason: "late"}); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a change below the op's version = %v, want ErrClusterVersion", err)
	}
	if got := c.CreateControlStatus(); got.Version != st2.Version || got.Paused || len(rec.events()) != 2 {
		t.Fatalf("a refused change wrote: %+v, %d events", got, len(rec.events()))
	}
}

// TestCreateControlPauseOnTheReservePath: on a leader with a worker that
// has room, a pause refuses a new create before the leader proposes it (no
// log entry per refused create), a create reserved before the pause still
// refreshes, and a resume lets a new create in.
func TestCreateControlPauseOnTheReservePath(t *testing.T) {
	bc := newReserveTestCluster(t, 0, 4)
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64}
	ctx := context.Background()
	if err := bc.leader.ReserveOnTarget(ctx, "sb-before", bc.target, spec, PlacementSecrets{IncarnationID: "inc-1"}, time.Minute); err != nil {
		t.Fatalf("a create before the pause: %v", err)
	}
	// A create that landed before the pause: reserved, then placed.
	if err := bc.leader.ReserveOnTarget(ctx, "sb-landed", bc.target, spec, PlacementSecrets{IncarnationID: "inc-landed"}, time.Minute); err != nil {
		t.Fatalf("a create that lands before the pause: %v", err)
	}
	applyRaftCommand(t, bc.leader, command{Op: opPlace, SandboxID: "sb-landed", OwnerNodeID: bc.target.NodeID,
		ExpectedIncarnationID: "inc-landed"})
	if _, err := bc.leader.applyLeaderOnlyOp(ctx, ccCmd(0, true, "maintenance", nil)); err != nil {
		t.Fatalf("pause: %v", err)
	}
	before := bc.leader.raft.raft.LastIndex()
	if err := bc.leader.ReserveOnTarget(ctx, "sb-new", bc.target, spec, PlacementSecrets{}, time.Minute); !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a create while paused = %v", err)
	}
	if after := bc.leader.raft.raft.LastIndex(); after != before {
		t.Fatalf("a refused create was proposed: last index %d -> %d", before, after)
	}
	if err := bc.leader.ReserveOnTarget(ctx, "sb-before", bc.target, spec, PlacementSecrets{IncarnationID: "inc-1"}, 2*time.Minute); err != nil {
		t.Fatalf("a retry of a create reserved before the pause = %v", err)
	}
	// A keyed retry of the create that landed gets the apply's verdict, the
	// conflict the create path replays the sandbox from, never the pause.
	err := bc.leader.ReserveOnTarget(ctx, "sb-landed", bc.target, spec, PlacementSecrets{IncarnationID: "inc-landed"}, time.Minute)
	if !errors.Is(err, ErrReservationConflict) || errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("a keyed retry of a create that landed = %v, want the reservation conflict", err)
	}
	version := bc.leader.fsm.createControlRecord().Version
	if _, err := bc.leader.applyLeaderOnlyOp(ctx, ccCmd(version, false, "", nil)); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := bc.leader.ReserveOnTarget(ctx, "sb-after", bc.target, spec, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatalf("a create after the resume = %v", err)
	}
}

// The pause crosses both hops as its sentinel: the leader-forward one and
// the agent's control-plane one, so the create path answers its own 503.
func TestCreatesPausedCrossesTheHops(t *testing.T) {
	round := forwardApplyStatus(ApplyErrorStatus(ErrCreatesPaused), ErrCreatesPaused.Error())
	if !errors.Is(round, ErrCreatesPaused) {
		t.Fatalf("leader forward = %v", round)
	}
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == PublicInternalApplyPath || r.URL.Path == InternalAPIPath) {
			http.Error(w, "cluster: fsm apply: "+ErrCreatesPaused.Error(), http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
	}))
	err := agent.ReserveOnTarget(context.Background(), "sb-x", PlacementTarget{NodeID: "node2", APIURL: "http://node2"}, nil,
		PlacementSecrets{IncarnationID: "inc"}, time.Minute)
	if !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("agent hop = %v", err)
	}
}

func TestDescribeCreateControlChange(t *testing.T) {
	g := ccGrant(20)
	for _, tc := range []struct {
		prev, next CreateControl
		want       string
	}{
		{CreateControl{}, CreateControl{Paused: true, PauseReason: "a"}, "pause: a"},
		{CreateControl{Paused: true, PauseReason: "a"}, CreateControl{Paused: true, PauseReason: "b"}, "pause: b"},
		{CreateControl{Paused: true, PauseReason: "a"}, CreateControl{Grant: g}, "resume; cut-off grant for dp-eu: 20 sandboxes, 40 vCPU, 81920 MB, life 3600s"},
		{CreateControl{Grant: g}, CreateControl{Grant: g, Paused: true, PauseReason: "x"}, "pause: x"},
		{CreateControl{Grant: g}, CreateControl{}, "cut-off grant removed"},
	} {
		if got := describeCreateControlChange(tc.prev, tc.next); got != tc.want {
			t.Fatalf("describe(%+v -> %+v) = %q, want %q", tc.prev, tc.next, got, tc.want)
		}
	}
}

// On a remote cell, a change the leader makes writes one in-apply event in
// the action log, with the person and the change in words; the same change
// again writes none. Before #2098 the event went to a server-local seam
// that nothing set.
func TestCreateControlWritesTheActionLog(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	c, ctx := b.c, context.Background()
	by := BrakeActor{Kind: "token", ID: "tok_1", Name: "Ana Admin"}
	for range 2 {
		if _, err := c.SetCreateControl(ctx, by, CreateControlChange{Paused: true, PauseReason: "db migration"}); err != nil {
			t.Fatal(err)
		}
	}
	var got []ActionLogEvent
	for _, e := range c.ActionLogSince(0, 0).Events {
		if e.Action == ActionLogCreateControlSet {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Phase != ActionLogPhaseInApply || got[0].Reason != "pause: db migration" ||
		got[0].Actor != "Ana Admin (tok_1)" || got[0].ActorKind != "token" || got[0].Target != "cluster" {
		t.Fatalf("create-control events = %+v, want one pause", got)
	}
}

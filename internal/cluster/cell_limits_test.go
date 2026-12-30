package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// podWorker is a slot worker that reports pod mode, as a Kubernetes worker
// does in its capacity heartbeat.
func podWorker(nodeID string, cores int) Member {
	m := slotWorker(nodeID, cores, containerAndFC)
	m.Capacity.PrivilegeMode = models.PrivilegeModePod
	return m
}

func withFailover(cmd command, policy string) command {
	spec := *cmd.Spec
	spec.Failover = &models.Failover{Policy: policy}
	cmd.Spec = &spec
	return cmd
}

// promoteCmd is a create's promote with no reservation before it, as the
// create path marks it (WithTeamQuotaAdmission).
func promoteCmd(id, owner string) command {
	return command{
		Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id, QuotaAdmit: true,
		Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64},
	}
}

func TestCellCreates(t *testing.T) {
	batch := command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "sb-1"}, {SandboxID: "sb-2"}}}
	unmarked := promoteCmd("sb-p", "w1")
	unmarked.QuotaAdmit = false
	cases := []struct {
		name string
		cmd  command
		want []string
	}{
		{"reservation", ledgerReserve("sb-r", "w1", "inc-r", 1), []string{"sb-r"}},
		{"batch", batch, []string{"sb-1", "sb-2"}},
		{"marked promote", promoteCmd("sb-p", "w1"), []string{"sb-p"}},
		// A replay, a failover move or an orphan claim: a sandbox that runs
		// already, so the trial check never refuses it. The sandbox cap
		// counts it only when it adds a row (cellSandboxAdds).
		{"unmarked promote", unmarked, nil},
		{"spec write", command{Op: opUpsertSpec, SandboxID: "sb-s", QuotaAdmit: true}, nil},
		{"delete", command{Op: opDelete, SandboxID: "sb-d"}, nil},
	}
	for _, tc := range cases {
		var got []string
		for _, r := range cellCreates(tc.cmd) {
			got = append(got, r.SandboxID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: creates %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTakesCellLimitAdmission(t *testing.T) {
	unmarked := func(id string) command {
		cmd := promoteCmd(id, "w1")
		cmd.QuotaAdmit = false
		return cmd
	}
	cases := []struct {
		name string
		cfg  config.Config
		cmd  command
		want bool
	}{
		{"off", config.Config{}, promoteCmd("sb-p", "w1"), false},
		{"cap on, marked promote", config.Config{ClusterMaxSandboxes: 5}, promoteCmd("sb-p", "w1"), true},
		{"trial on, marked promote", config.Config{ClusterTrial: true}, promoteCmd("sb-p", "w1"), true},
		// A place with no mark for an ID with no row adds one (a worker's
		// own place, the reconcile pass placing a create in flight): the
		// cap counts it, whoever sends it.
		{"cap on, unmarked place of a new ID", config.Config{ClusterMaxSandboxes: 5}, unmarked("sb-new"), true},
		// For a row that exists (a promote of a reserved row, a replay, a
		// move) too: whether it adds a row is decided under the lock, so a
		// delete that commits first cannot slip it past the ledger
		// (TestCellSandboxCapHeldPlaceOfADeletedRow).
		{"cap on, unmarked place of a row", config.Config{ClusterMaxSandboxes: 5}, unmarked("sb-row"), true},
		{"trial alone, unmarked place of a new ID", config.Config{ClusterTrial: true}, unmarked("sb-new"), false},
		{"off, unmarked place of a new ID", config.Config{}, unmarked("sb-new"), false},
		// Reservations always take the admission path (applyCommand).
		{"cap on, reservation", config.Config{ClusterMaxSandboxes: 5}, ledgerReserve("sb-r", "w1", "inc-r", 1), false},
		{"worker cap alone", config.Config{ClusterMaxWorkers: 5}, promoteCmd("sb-p", "w1"), false},
	}
	for _, tc := range cases {
		c := &Cluster{cfg: tc.cfg, fsm: newPlacementFSM()}
		c.fsm.placements["sb-row"] = Placement{SandboxID: "sb-row", State: PlacementStateReserved}
		if got := c.takesCellLimitAdmission(tc.cmd); got != tc.want {
			t.Errorf("%s: takes = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCellSandboxAdds(t *testing.T) {
	batch := command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "sb-1"}, {SandboxID: "sb-2"}}}
	unmarked := promoteCmd("sb-u", "w1")
	unmarked.QuotaAdmit = false
	for _, tc := range []struct {
		name string
		cmd  command
		want []string
	}{
		{"reservation", ledgerReserve("sb-r", "w1", "inc-r", 1), []string{"sb-r"}},
		{"batch", batch, []string{"sb-1", "sb-2"}},
		{"marked promote", promoteCmd("sb-p", "w1"), []string{"sb-p"}},
		{"unmarked place", unmarked, []string{"sb-u"}},
		{"spec write", command{Op: opUpsertSpec, SandboxID: "sb-s", QuotaAdmit: true}, nil},
		{"delete", command{Op: opDelete, SandboxID: "sb-d"}, nil},
	} {
		if got := cellSandboxAdds(tc.cmd); !slices.Equal(got, tc.want) {
			t.Errorf("%s: adds %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Every row counts whatever its state; held creates count once unless
// they are rows already; new IDs count once unless held or rows.
func TestCellSandboxCount(t *testing.T) {
	f := newPlacementFSM()
	for id, state := range map[string]PlacementState{"row-reserved": PlacementStateReserved, "row-placed": PlacementStatePlaced, "row-deleting": PlacementStateDeleting} {
		f.placements[id] = Placement{SandboxID: id, State: state}
	}
	cases := []struct {
		name       string
		held, adds []string
		wantHolds  int
		wantGrow   int
	}{
		{"rows only", nil, nil, 3, 0},
		{"a held create", []string{"h1"}, nil, 4, 0},
		{"a held create applied already", []string{"row-placed"}, nil, 3, 0},
		{"a hold twice (a resend in flight)", []string{"h1", "h1"}, nil, 4, 0},
		{"a new create", nil, []string{"n1"}, 3, 1},
		{"a retry of a row", nil, []string{"row-reserved"}, 3, 0},
		{"a resend of a held create", []string{"h1"}, []string{"h1"}, 4, 0},
		{"a batch with a repeat", nil, []string{"n1", "n2", "n1"}, 3, 2},
		{"empty ids are nothing", []string{""}, []string{""}, 3, 0},
	}
	for _, tc := range cases {
		holds, grow := f.cellSandboxCount(tc.held, tc.adds)
		if holds != tc.wantHolds || grow != tc.wantGrow {
			t.Errorf("%s: holds %d grow %d, want %d %d", tc.name, holds, grow, tc.wantHolds, tc.wantGrow)
		}
	}
}

// The sandbox cap on the leader's admission path: rows plus creates in
// flight count, a resend or retry adds nothing, only growth is refused,
// and the refusal names the cap.
func TestCellSandboxCapAdmission(t *testing.T) {
	l := newLedgerLeader(slotWorker("w1", 64, containerAndFC))
	l.c.cfg.ClusterMaxSandboxes = 3
	a := ledgerReserve("sb-a", "w1", "inc-a", 1)
	l.applyToFSM(t, 1, a)
	b := ledgerReserve("sb-b", "w1", "inc-b", 1)
	idB, err := l.admit(b)
	if err != nil {
		t.Fatalf("second create: %v", err)
	}
	if _, err := l.admit(ledgerReserve("sb-c", "w1", "inc-c", 1)); err != nil {
		t.Fatalf("third create: %v", err)
	}
	full := models.CellSandboxLimitError(3, 1, 3).Error()
	refused := func(name string, cmd command, want string) {
		t.Helper()
		_, err := l.admit(cmd)
		if !errors.Is(err, ErrCellSandboxLimit) || !errors.Is(err, models.ErrCellSandboxLimit) || err.Error() != want {
			t.Fatalf("%s = %v, want %q", name, err, want)
		}
	}
	refused("a fourth create with one row and two in flight", ledgerReserve("sb-d", "w1", "inc-d", 1), full)
	refused("a promote of a new sandbox", promoteCmd("sb-p", "w1"), full)
	for name, cmd := range map[string]command{"a resend of a held create": b, "a retry of a row": a} {
		if _, err := l.admit(cmd); err != nil {
			t.Fatalf("%s at the cap = %v, want admitted (it adds nothing)", name, err)
		}
	}
	// Applied but not settled, then settled: sb-b counts once throughout.
	l.applyToFSM(t, 2, b)
	refused("a create after sb-b applied", ledgerReserve("sb-d", "w1", "inc-d", 1), full)
	l.c.settleHold(idB, outcomeSettled)
	refused("a create after sb-b settled", ledgerReserve("sb-d", "w1", "inc-d", 1), full)

	l.c.cfg.ClusterMaxSandboxes = 4
	batch := command{Op: opReserveBatch, Reservations: []reservationCommand{
		reservationFromCommand(ledgerReserve("sb-e", "w1", "inc-e", 1)),
		reservationFromCommand(ledgerReserve("sb-f", "w1", "inc-f", 1)),
	}}
	refused("a batch of two with one slot left", batch, models.CellSandboxLimitError(3, 2, 4).Error())
	if _, err := l.admit(ledgerReserve("sb-e", "w1", "inc-e", 1)); err != nil {
		t.Fatalf("one create into the last slot: %v", err)
	}

	// A cap lowered below the count refuses new creates and nothing else.
	l.c.cfg.ClusterMaxSandboxes = 2
	if _, err := l.admit(a); err != nil {
		t.Fatalf("a retry under a lowered cap = %v, want admitted", err)
	}
	refused("a create under a lowered cap", ledgerReserve("sb-g", "w1", "inc-g", 1), models.CellSandboxLimitError(4, 1, 2).Error())

	// Off: no cap at all.
	l.c.cfg.ClusterMaxSandboxes = 0
	if _, err := l.admit(ledgerReserve("sb-g", "w1", "inc-g", 1)); err != nil {
		t.Fatalf("a create with the cap off = %v", err)
	}
}

// A create's promote with no reservation holds its slot from admission until
// it applies, as a held reservation does, and a resend of it adds nothing. A
// spec write on the same admission path (a resize under a team quota) is no
// create, and passes at the cap.
func TestCellSandboxCapCountsHeldPromotes(t *testing.T) {
	l := newLedgerLeader(slotWorker("w1", 64, containerAndFC))
	l.c.cfg.ClusterMaxSandboxes = 2
	p := promoteCmd("sb-p", "w1")
	if _, err := l.admit(p); err != nil {
		t.Fatalf("a promote into an empty cell: %v", err)
	}
	if _, err := l.admit(ledgerReserve("sb-a", "w1", "inc-a", 1)); err != nil {
		t.Fatalf("a create into the last slot: %v", err)
	}
	want := models.CellSandboxLimitError(2, 1, 2).Error()
	if _, err := l.admit(ledgerReserve("sb-b", "w1", "inc-b", 1)); !errors.Is(err, ErrCellSandboxLimit) || err.Error() != want {
		t.Fatalf("a create behind a held promote = %v, want %q", err, want)
	}
	if _, err := l.admit(p); err != nil {
		t.Fatalf("a resend of the held promote at the cap = %v, want admitted", err)
	}
	resize := command{Op: opUpsertSpec, SandboxID: "sb-p", Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 2, MemoryMB: 64}}
	if _, err := l.admit(resize); err != nil {
		t.Fatalf("a spec write at the cap = %v, want admitted (it is no create)", err)
	}

	// An unmarked place of a new ID is held and counted the same way: it
	// is refused at the cap, and once held under a raised cap it takes a
	// slot from the next create.
	u := promoteCmd("sb-u", "w1")
	u.QuotaAdmit = false
	if _, err := l.admit(u); !errors.Is(err, ErrCellSandboxLimit) || err.Error() != want {
		t.Fatalf("an unmarked place of a new sandbox at the cap = %v, want %q", err, want)
	}
	l.c.cfg.ClusterMaxSandboxes = 3
	if _, err := l.admit(u); err != nil {
		t.Fatalf("an unmarked place into the last slot: %v", err)
	}
	if held := l.c.admission.heldSandboxes(); !slices.Contains(held, "sb-u") {
		t.Fatalf("held %v: the unmarked place holds no slot", held)
	}
	if _, err := l.admit(ledgerReserve("sb-c", "w1", "inc-c", 1)); !errors.Is(err, ErrCellSandboxLimit) {
		t.Fatalf("a create behind a held unmarked place = %v, want the cap", err)
	}
}

// A trial cell refuses a recreate-policy create on a pod-mode worker, on
// every create path, before any other check; everything else passes.
func TestTrialRecreateRefusal(t *testing.T) {
	pod, split := podWorker("w-pod", 64), slotWorker("w-split", 64, containerAndFC)
	split.Capacity.PrivilegeMode = "split"
	batchOn := func(owner, policy string) command {
		return command{Op: opReserveBatch, Reservations: []reservationCommand{
			reservationFromCommand(ledgerReserve("sb-b1", "w-split", "inc-b1", 1)),
			reservationFromCommand(withFailover(ledgerReserve("sb-b2", owner, "inc-b2", 1), policy)),
		}}
	}
	type create struct {
		name string
		cmd  func(owner, policy string) command
	}
	creates := []create{
		{"reservation", func(o, p string) command { return withFailover(ledgerReserve("sb-r", o, "inc-r", 1), p) }},
		{"promote", func(o, p string) command { return withFailover(promoteCmd("sb-p", o), p) }},
		{"batch", batchOn},
	}
	for _, trial := range []bool{true, false} {
		for _, owner := range []string{"w-pod", "w-split"} {
			for _, policy := range []string{models.FailoverPolicyRecreate, models.FailoverPolicyNone} {
				for _, cr := range creates {
					name := fmt.Sprintf("trial=%v/%s/%s/%s", trial, owner, policy, cr.name)
					t.Run(name, func(t *testing.T) {
						l := newLedgerLeader(pod, split)
						l.c.cfg.ClusterTrial = trial
						_, err := l.admit(cr.cmd(owner, policy))
						wantRefused := trial && owner == "w-pod" && policy == models.FailoverPolicyRecreate
						if !wantRefused {
							if err != nil {
								t.Fatalf("admit = %v, want admitted", err)
							}
							return
						}
						if !errors.Is(err, ErrTrialRecreateUnavailable) || err.Error() != models.TrialRecreateError().Error() {
							t.Fatalf("admit = %v, want the trial refusal", err)
						}
						if l.holds() != 0 {
							t.Fatal("a refused create left a hold")
						}
					})
				}
			}
		}
	}

	// The trial refusal is the final verdict, ahead of the cap.
	l := newLedgerLeader(pod)
	l.c.cfg.ClusterTrial, l.c.cfg.ClusterMaxSandboxes = true, 1
	l.applyToFSM(t, 1, ledgerReserve("sb-full", "w-pod", "inc-full", 1))
	if _, err := l.admit(withFailover(ledgerReserve("sb-r", "w-pod", "inc-r", 1), models.FailoverPolicyRecreate)); !errors.Is(err, ErrTrialRecreateUnavailable) {
		t.Fatalf("a recreate create on a full trial cell = %v, want the trial refusal first", err)
	}
	// An owner the leader has no heartbeat for: the trial check lets it
	// through (capacity admission refuses it on its own).
	if err := l.c.admitCellLimits(withFailover(ledgerReserve("sb-r", "w-gone", "inc-r", 1), models.FailoverPolicyRecreate)); !errors.Is(err, ErrCellSandboxLimit) {
		t.Fatalf("unknown owner = %v, want only the cap's answer", err)
	}
}

// Both verdicts keep their sentinel and their exact text across the two
// hops a create can take to the leader: the leader forward between servers
// (forwardApplyStatus) and a worker's or gateway's control-plane call
// (Agent). Neither reads as backpressure or a generic failure.
func TestCellLimitVerdictsSurviveForwarding(t *testing.T) {
	limit := models.CellSandboxLimitError(5, 1, 5)
	trial := models.TrialRecreateError()
	cases := []struct {
		name     string
		err      error
		status   int
		sentinel error
	}{
		{"sandbox cap", limit, http.StatusTooManyRequests, ErrCellSandboxLimit},
		{"trial recreate", trial, http.StatusBadRequest, ErrTrialRecreateUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if s := ApplyErrorStatus(tc.err); s != tc.status {
				t.Fatalf("apply status %d, want %d", s, tc.status)
			}
			if r := ApplyErrorRetryAfterSeconds(tc.err); r != 0 {
				t.Fatalf("Retry-After %d, want none: no retry frees the room", r)
			}
			back := forwardApplyStatus(tc.status, tc.err.Error())
			if !errors.Is(back, tc.sentinel) || errors.Is(back, ErrCreateBackpressure) || back.Error() != tc.err.Error() {
				t.Fatalf("leader forward = %q, want %q matching its sentinel", back, tc.err)
			}
			agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && (r.URL.Path == PublicInternalApplyPath || r.URL.Path == InternalAPIPath) {
					_, _ = io.Copy(io.Discard, r.Body)
					http.Error(w, tc.err.Error(), tc.status)
					return
				}
				http.NotFound(w, r)
			}))
			spec := &models.CreateSandboxRequest{Image: "alpine"}
			err := agent.RecordPlacement(WithTeamQuotaAdmission(context.Background()), "sb-hop", spec, PlacementSecrets{IncarnationID: "inc-hop"})
			if !errors.Is(err, tc.sentinel) || !strings.Contains(err.Error(), tc.err.Error()) {
				t.Fatalf("control-plane hop = %v, want %q matching its sentinel", err, tc.err)
			}
		})
	}
	// A 400 without the trial's words stays a plain forwarded failure.
	if back := forwardApplyStatus(http.StatusBadRequest, "bad body"); errors.Is(back, ErrTrialRecreateUnavailable) {
		t.Fatalf("a plain 400 = %v, want no trial verdict", back)
	}
}

// The cap through real Raft: many creates at once, on the reservation path
// the API takes, get exactly the cap; the rest get the cap's refusal, and
// a create's promote with no reservation is refused too.
func TestCellSandboxCapConcurrentReservesThroughRaft(t *testing.T) {
	const limit, reserves = 5, 24
	bc := newReserveTestCluster(t, time.Millisecond, 64)
	bc.leader.cfg.ClusterMaxSandboxes = limit
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 0.25, MemoryMB: 64}
	var granted, refused atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, reserves)
	for i := range reserves {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := bc.leader.ReserveOnTarget(context.Background(), fmt.Sprintf("sb-cap-%02d", i), bc.target, spec, PlacementSecrets{}, time.Minute)
			switch {
			case err == nil:
				granted.Add(1)
			case errors.Is(err, ErrCellSandboxLimit):
				refused.Add(1)
			default:
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("reserve ended without a verdict: %v", err)
	}
	if granted.Load() != limit || refused.Load() != reserves-limit {
		t.Fatalf("granted %d, refused %d; want exactly %d and %d", granted.Load(), refused.Load(), limit, reserves-limit)
	}
	if n := len(bc.leader.fsm.snapshot()); n != limit {
		t.Fatalf("the FSM holds %d rows, want %d", n, limit)
	}
	err := bc.leader.RecordPlacement(WithTeamQuotaAdmission(context.Background()), "sb-promote", spec, PlacementSecrets{})
	if !errors.Is(err, ErrCellSandboxLimit) {
		t.Fatalf("a promote with no reservation on a full cell = %v, want the cap", err)
	}
}

// The worker cap on a real leader: workers past it are refused with the
// cap named, whether admitted by certificate or by token; gateways and a
// retried join are never counted; a deleted worker frees its slot.
func TestCellWorkerCapAtJoin(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestClusterWithCfg(t, "wcap-seed", true, nil, func(cfg *config.Config) { cfg.ClusterMaxWorkers = 2 })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	notAfter := time.Now().Add(time.Hour).UnixNano()
	byCert := func(id, role string) (JoinWriteResponse, error) {
		return c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmitByCert, Admit: &JoinAdmitCommand{
			NodeID: id, Role: role, KeyHash: testKey(id), NotAfterUnixNano: notAfter,
		}})
	}
	for _, id := range []string{"wkr-1", "wkr-2"} {
		if _, err := byCert(id, JoinRoleWorker); err != nil {
			t.Fatalf("%s inside the cap: %v", id, err)
		}
	}
	if _, err := byCert("gw-1", JoinRoleIngress); err != nil {
		t.Fatalf("a gateway is not a worker: %v", err)
	}
	if out, err := byCert("wkr-1", JoinRoleWorker); err != nil || out.Admit == nil || !out.Admit.Replay {
		t.Fatalf("a retried join at the cap = %+v %v, want a replay", out, err)
	}
	_, err := byCert("wkr-3", JoinRoleWorker)
	want := "cluster: this cell is at its worker cap: this cell admits at most 2 workers and has 2; delete a worker node to make room"
	if !errors.Is(err, ErrCellWorkerLimit) || err.Error() != want {
		t.Fatalf("a third worker = %v, want %q", err, want)
	}
	if JoinReason(err) != "worker_limit" || JoinErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("reason %q status %d, want worker_limit and 403", JoinReason(err), JoinErrorStatus(err))
	}
	// The refusal survives a follower's forward (the write's code).
	out := JoinWriteOutcome(err)
	if out.Code != "worker_limit" || !errors.Is(out.err(), ErrCellWorkerLimit) {
		t.Fatalf("forwarded outcome = %+v", out)
	}
	if _, ok := c.fsm.admittedNode("wkr-3"); ok {
		t.Fatal("a refused worker was admitted")
	}

	// A deleted worker frees its slot.
	if _, err := c.writeNodeDeny(ctx, "wkr-1", config.NodeRoleWorker); err != nil {
		t.Fatal(err)
	}
	if _, err := byCert("wkr-3", JoinRoleWorker); err != nil {
		t.Fatalf("a worker after a delete: %v", err)
	}
	// The token path is capped the same way.
	tok, err := c.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmit, Admit: &JoinAdmitCommand{
		TokenID: tok.ID, NodeID: "wkr-4", Role: JoinRoleWorker, KeyHash: testKey("wkr-4"), NotAfterUnixNano: notAfter,
	}})
	if !errors.Is(err, ErrCellWorkerLimit) {
		t.Fatalf("a token join past the cap = %v, want the cap", err)
	}
}

// Joins for the last slots at once are decided one after the other: the
// cap's lock spans each admit's commit, so exactly the cap gets in.
func TestCellWorkerCapConcurrentJoins(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	const limit, joins = 3, 12
	c, cleanup := newTestClusterWithCfg(t, "wcap-race", true, nil, func(cfg *config.Config) { cfg.ClusterMaxWorkers = limit })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	var admitted, refused atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, joins)
	for i := range joins {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			id := fmt.Sprintf("wkr-race-%02d", i)
			_, err := c.WriteJoin(context.Background(), JoinWriteRequest{Kind: joinWriteAdmitByCert, Admit: &JoinAdmitCommand{
				NodeID: id, Role: JoinRoleWorker, KeyHash: testKey(id), NotAfterUnixNano: time.Now().Add(time.Hour).UnixNano(),
			}})
			switch {
			case err == nil:
				admitted.Add(1)
			case errors.Is(err, ErrCellWorkerLimit):
				refused.Add(1)
			default:
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("join ended without a verdict: %v", err)
	}
	if admitted.Load() != limit || refused.Load() != joins-limit {
		t.Fatalf("admitted %d, refused %d; want exactly %d and %d", admitted.Load(), refused.Load(), limit, joins-limit)
	}
	if n := c.fsm.admittedWorkersExcept(""); n != limit {
		t.Fatalf("the FSM holds %d workers, want %d", n, limit)
	}
}

// A server that has lost the lead answers ErrNotLeader and lets go of the
// cap's lock; with the cap off, or for a role it does not cover, nothing
// is taken at all.
func TestAdmitWorkerLimitEdges(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM(), cfg: config.Config{ClusterMaxWorkers: 1}}
	c.leaderTermHook = func() (bool, uint64) { return false, 3 }
	worker := JoinWriteRequest{Kind: joinWriteAdmit, Admit: &JoinAdmitCommand{NodeID: "w", Role: JoinRoleWorker}}
	if _, _, err := c.admitWorkerLimit(context.Background(), worker); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("not leading = %v, want ErrNotLeader", err)
	}
	if !c.workerAdmitMu.TryLock() {
		t.Fatal("the cap's lock was kept after a refusal")
	}
	c.workerAdmitMu.Unlock()
	for name, tc := range map[string]struct {
		cfg config.Config
		req JoinWriteRequest
	}{
		"cap off":      {config.Config{}, worker},
		"a server":     {config.Config{ClusterMaxWorkers: 1}, JoinWriteRequest{Kind: joinWriteAdmit, Admit: &JoinAdmitCommand{NodeID: "s", Role: JoinRoleServer}}},
		"no admit set": {config.Config{ClusterMaxWorkers: 1}, JoinWriteRequest{Kind: joinWriteAdmit}},
	} {
		c.cfg = tc.cfg
		gone, cancel := context.WithCancel(context.Background())
		cancel()
		applyCtx, release, err := c.admitWorkerLimit(gone, tc.req)
		if err != nil || !c.workerAdmitMu.TryLock() {
			t.Fatalf("%s: err %v, or the lock was taken", name, err)
		}
		if applyCtx != gone {
			t.Fatalf("%s: with no lock taken, the admit runs with the caller's own context", name)
		}
		c.workerAdmitMu.Unlock()
		release()
	}
}

// #2696 review, P3-1: the cap is read again under the lock. A join that
// waited on the lock while the file changed the cap counts against the
// cap of that moment, not the one it read before it waited: lowered, it
// is refused; taken off, it goes through and keeps no lock.
func TestAdmitWorkerLimitReadsTheCapUnderTheLock(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM(), cfg: config.Config{ClusterMaxWorkers: 3}}
	c.fsm.admitted["w0"] = AdmittedNode{NodeID: "w0", Role: JoinRoleWorker, KeyHash: "k0"}
	type result struct {
		release func()
		err     error
	}
	joinWhileLocked := func(caps *fileCaps) result {
		t.Helper()
		c.cellFileCaps.Store(nil)
		c.workerAdmitMu.Lock()
		done := make(chan result, 1)
		go func() {
			_, release, err := c.admitWorkerLimit(context.Background(), JoinWriteRequest{Kind: joinWriteAdmit,
				Admit: &JoinAdmitCommand{NodeID: "w1", Role: JoinRoleWorker, KeyHash: "k1"}})
			done <- result{release, err}
		}()
		// Time for the join to read the cap of 3 and wait on the lock. A
		// join slower than this reads the new cap anyway: the test then
		// passes without the re-read, but never fails with it.
		time.Sleep(50 * time.Millisecond)
		c.cellFileCaps.Store(caps)
		c.workerAdmitMu.Unlock()
		return <-done
	}
	if r := joinWhileLocked(&fileCaps{maxWorkers: 1}); !errors.Is(r.err, ErrCellWorkerLimit) {
		t.Fatalf("a join under a cap lowered to 1 while it waited = %v, want the cap", r.err)
	}
	if !c.workerAdmitMu.TryLock() {
		t.Fatal("the cap's lock was kept after a refusal")
	}
	c.workerAdmitMu.Unlock()
	r := joinWhileLocked(&fileCaps{maxWorkers: 0})
	if r.err != nil || !c.workerAdmitMu.TryLock() {
		t.Fatalf("a join with the cap taken off while it waited: err %v, or the lock was kept", r.err)
	}
	c.workerAdmitMu.Unlock()
	r.release()
}

// Review of #2130 (P2-1): a place with no create mark for an ID that has no
// row adds a row, and the cap counts it, whoever sends it: this leader's
// own write (the reconcile pass placing a create still in flight) or a
// peer's forward (a worker placing a sandbox of its own). Before, cap 2
// ended with 5 rows. A place of a row that exists still passes at the cap.
func TestCellSandboxCapCountsUnmarkedNewRows(t *testing.T) {
	const limit = 2
	bc := newReserveTestCluster(t, time.Millisecond, 64)
	bc.leader.cfg.ClusterMaxSandboxes = limit
	ctx := context.Background()
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 0.25, MemoryMB: 64}
	for i := range limit {
		if err := bc.leader.ReserveOnTarget(ctx, fmt.Sprintf("sb-%d", i), bc.target, spec, PlacementSecrets{}, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := bc.leader.RecordPlacement(WithTeamQuotaAdmission(ctx), "sb-marked", spec, PlacementSecrets{}); !errors.Is(err, ErrCellSandboxLimit) {
		t.Fatalf("a marked promote at the cap = %v, want the cap", err)
	}
	for i := range 3 {
		if err := bc.leader.RecordPlacement(ctx, fmt.Sprintf("sb-unmarked-%d", i), spec, PlacementSecrets{}); !errors.Is(err, ErrCellSandboxLimit) {
			t.Fatalf("unmarked place %d of a new sandbox at the cap = %v, want the cap", i, err)
		}
	}
	inc, err := MintIncarnationID()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := encodeCommand(command{Op: opPlace, SandboxID: "sb-forwarded", OwnerNodeID: bc.target.NodeID, Spec: spec,
		IncarnationID: inc, StampUnixNano: time.Now().UnixNano()})
	if err != nil {
		t.Fatal(err)
	}
	if err := bc.leader.ApplyEncoded(ContextWithApplyPeer(ctx, bc.target.NodeID, nil), payload); !errors.Is(err, ErrCellSandboxLimit) {
		t.Fatalf("a peer's forwarded place of a new sandbox at the cap = %v, want the cap", err)
	}
	if err := bc.leader.RecordPlacement(ctx, "sb-0", spec, PlacementSecrets{}); err != nil {
		t.Fatalf("an unmarked place of a row at the cap = %v, want it to pass (it adds nothing)", err)
	}
	if n := len(bc.leader.fsm.snapshot()); n != limit {
		t.Fatalf("the FSM holds %d rows with cap %d", n, limit)
	}
}

// Review of #2130 round 2 (R2-P3-1): a place of a row that exists still
// goes through admission, so the ledger holds its ID until it settles. If
// the row's delete commits after the place is admitted and before it
// applies, the place re-creates the row, and the held ID keeps that slot:
// a create admitted in between is refused. The steps are forced in the
// order the race needs: the place's admission, the delete, a create, then
// the place's commit, held behind the leader's log-store gate while one
// more create tries. Before, the place took the plain path on a row check
// made before the lock, held nothing, and cap 2 ended with 3 rows.
func TestCellSandboxCapHeldPlaceOfADeletedRow(t *testing.T) {
	const limit = 2
	bc := newReserveTestCluster(t, 0, 64)
	c := bc.leader
	c.cfg.ClusterMaxSandboxes = limit
	ctx := context.Background()
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 0.25, MemoryMB: 64}
	// The reserves also run the term's first admission barrier, so none
	// runs while the place below holds its enqueue lock.
	for i := range limit {
		if err := c.ReserveOnTarget(ctx, fmt.Sprintf("sb-%d", i), bc.target, spec, PlacementSecrets{}, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	inc, err := MintIncarnationID()
	if err != nil {
		t.Fatal(err)
	}
	cmd := command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: bc.target.NodeID, Spec: spec,
		IncarnationID: inc, StampUnixNano: time.Now().UnixNano()}
	payload, err := encodeCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	refusedAtCap := func(id string) {
		t.Helper()
		if err := c.ReserveOnTarget(ctx, id, bc.target, spec, PlacementSecrets{}, time.Minute); !errors.Is(err, ErrCellSandboxLimit) {
			t.Fatalf("create %s = %v, want the cap", id, err)
		}
	}

	// 1. The leader routes the place to admission and admits it, as
	// applyQuotaAdmittedEncodedLocal does: its row exists, so it adds
	// nothing at the cap.
	if !c.takesCellLimitAdmission(cmd) {
		t.Fatal("a place of an existing row took the plain path: the ledger holds nothing for it")
	}
	hold, enqueued, err := c.admitHold(cmd, func() error { return c.admitQuotaWrite(cmd) })
	if err != nil {
		t.Fatalf("a place of an existing row at the cap = %v, want admitted", err)
	}
	defer enqueued()

	// 2. The row's delete commits before the place reaches raft.
	if err := c.CancelReservation(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.fsm.get("sb-1"); ok {
		t.Fatal("sb-1 has a row after its cancel")
	}

	// 3. The slot the delete freed is the held place's.
	refusedAtCap("sb-new-1")

	// 4. The place is proposed, and its commit stops at the leader's log
	// store: in flight, its row gone. It still holds the slot.
	gate := newStoreGate()
	bc.leaderStore.gate.Store(gate)
	defer gate.open()
	placed := make(chan error, 1)
	go func() {
		_, _, err := c.applyEncodedLocalOutcome(ctx, payload, enqueued, func(o admissionOutcome) { c.settleHold(hold, o) })
		placed <- err
	}()
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the place never reached the leader's log")
	}
	refusedAtCap("sb-new-2")
	gate.open()
	if err := <-placed; err != nil {
		t.Fatalf("the place's commit: %v", err)
	}

	// The place re-created the row: the cell is at its cap, not over it,
	// and the hold is gone.
	if _, ok := c.fsm.get("sb-1"); !ok {
		t.Fatal("the place did not re-create sb-1")
	}
	if n := len(c.fsm.snapshot()); n != limit {
		t.Fatalf("the FSM holds %d rows with cap %d", n, limit)
	}
	c.reservationAdmissionMu.Lock()
	held := c.admission.heldSandboxes()
	c.reservationAdmissionMu.Unlock()
	if len(held) != 0 {
		t.Fatalf("held %v after the place settled, want none", held)
	}
	refusedAtCap("sb-new-3")
}

// Review of #2130 (P3-1): a join whose caller goes away right after it
// asks still holds the cap's lock until its admit commits, so the next
// join counts it. Before, cap 1 ended with 2 workers in 20 of 20 rounds.
func TestCellWorkerCapCancelledJoin(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	const rounds = 20
	for r := range rounds {
		func() {
			c, cleanup := newTestClusterWithCfg(t, fmt.Sprintf("wcap-cancel-%d", r), true, nil, func(cfg *config.Config) { cfg.ClusterMaxWorkers = 1 })
			defer cleanup()
			waitForLeader(t, c, 10*time.Second)
			if err := c.LeaderReadReady(context.Background()); err != nil {
				t.Fatal(err)
			}
			notAfter := time.Now().Add(time.Hour).UnixNano()
			join := func(ctx context.Context, id string) error {
				_, err := c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmitByCert, Admit: &JoinAdmitCommand{
					NodeID: id, Role: JoinRoleWorker, KeyHash: testKey(id), NotAfterUnixNano: notAfter,
				}})
				return err
			}
			gone, cancel := context.WithCancel(context.Background())
			cancel()
			errA := join(gone, "wkr-a")
			errB := join(context.Background(), "wkr-b")
			if n := c.fsm.admittedWorkersExcept(""); n != 1 {
				t.Fatalf("round %d: %d workers with cap 1 (A: %v, B: %v)", r, n, errA, errB)
			}
		}()
	}
}

// Review of #2130 (P3-2): a worker already admitted with the same key
// joins again at any cap, even one below the count (a cap lowered after
// the workers joined): it adds no worker. A new worker, or the same ID
// with another key, is refused.
func TestCellWorkerCapReadmitUnderALoweredCap(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestClusterWithCfg(t, "wcap-lowered", true, nil, func(cfg *config.Config) { cfg.ClusterMaxWorkers = 2 })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	notAfter := time.Now().Add(time.Hour).UnixNano()
	// Three workers, past the cap of 2: adopt is not capped, so the cell
	// is as if the cap was lowered after they joined.
	adopt := []AdmittedNode{{NodeID: "gw-1", Role: JoinRoleIngress, KeyHash: testKey("gw-1"), NotAfterUnixNano: notAfter}}
	for _, id := range []string{"wkr-1", "wkr-2", "wkr-3"} {
		adopt = append(adopt, AdmittedNode{NodeID: id, Role: JoinRoleWorker, KeyHash: testKey(id), NotAfterUnixNano: notAfter})
	}
	if _, err := c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdopt, Adopt: &JoinAdoptCommand{Nodes: adopt}}); err != nil {
		t.Fatal(err)
	}
	byCert := func(id, key string) (JoinWriteResponse, error) {
		return c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmitByCert, Admit: &JoinAdmitCommand{
			NodeID: id, Role: JoinRoleWorker, KeyHash: key, NotAfterUnixNano: notAfter,
		}})
	}
	if _, err := byCert("wkr-1", testKey("wkr-1")); err != nil {
		t.Fatalf("an admitted worker's join under a lowered cap = %v, want it admitted", err)
	}
	for name, join := range map[string][2]string{
		"a new worker":                    {"wkr-4", testKey("wkr-4")},
		"an admitted ID with another key": {"wkr-1", testKey("other")},
		"a gateway joining as a worker":   {"gw-1", testKey("gw-1")},
	} {
		if _, err := byCert(join[0], join[1]); !errors.Is(err, ErrCellWorkerLimit) {
			t.Fatalf("%s under a lowered cap = %v, want the cap", name, err)
		}
	}
	if n := c.fsm.admittedWorkersExcept(""); n != 3 {
		t.Fatalf("the FSM holds %d workers, want the 3 it had", n)
	}
}

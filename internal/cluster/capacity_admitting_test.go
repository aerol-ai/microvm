package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// admittingOf is the Snapshot.Admitting entry a worker reports for a create
// of id that it admitted at req's size.
func admittingOf(id string, req capacity.Request) capacity.AdmittingReservation {
	return capacity.AdmittingReservation{ID: id, CPU: req.CPU, MemoryMB: req.MemoryMB, DiskGB: req.DiskGB, GPUs: req.GPUs}
}

// F4, live run fu1 on EKS (2026-12-18): bursts of 72 and 96 creates at
// concurrency 12 onto nearly full workers placed only 60 of 72 and 86 of 96.
// The rest got 503 "target capacity exceeded after pending reservations"
// while the workers had room, and a retry placed every one. A worker admits
// a create when it starts it, so a heartbeat requested during the create
// already counts it, and the server counted it a second time: as the
// reservation still in flight, and after the promote as load the heartbeat
// "has not shown yet". Both last until the next heartbeat, about 5 s.
//
// One worker with 6 CPUs, a 4-CPU create admitted there and in its
// heartbeat: 2 CPUs are free, and must be granted, through both the
// leader's admission and placement. Then the worker is full, and one more
// CPU must be refused: the fix may not count anything less than once.
func TestServerCountsAnAdmittedCreateOnce(t *testing.T) {
	fill := &models.CreateSandboxRequest{Image: "alpine", CPU: 4, MemoryMB: 1024}
	small := &models.CreateSandboxRequest{Image: "alpine", CPU: 2, MemoryMB: 1024}
	one := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 512}
	fillReq := capacityRequestFromSpec(fill)
	listed := []capacity.AdmittingReservation{admittingOf("sb-fill", fillReq)}
	cases := []struct {
		name string
		// promote: the worker promoted sb-fill after its heartbeat was
		// requested, so the server holds it as unreported load.
		promote bool
		// alsoUnreported: the server also holds an unreported entry of
		// sb-fill beside its claim (a replayed promote of an older lifetime).
		alsoUnreported bool
		admitting      []capacity.AdmittingReservation
		wantRoom       bool
	}{
		{name: "in flight, listed", admitting: listed, wantRoom: true},
		{name: "promoted after the heartbeat, listed", promote: true, admitting: listed, wantRoom: true},
		// A worker on an older build lists nothing: counted twice, as before.
		{name: "in flight, listed by no one", wantRoom: false},
		{name: "promoted, listed by no one", promote: true, wantRoom: false},
		// A list naming another sandbox covers nothing of sb-fill.
		{name: "in flight, the list names another sandbox", admitting: []capacity.AdmittingReservation{admittingOf("sb-other", fillReq)}, wantRoom: false},
		// One listed entry covers the claim or the entry, not both:
		// 4 listed + 4 claim + 4 entry - 4 = 8 of 6.
		{name: "a claim and an unreported entry of the listed sandbox: one is covered", alsoUnreported: true, admitting: listed, wantRoom: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			worker := slotWorker("worker-a", 6, []string{models.RuntimeDocker})
			c := unreportedCluster(worker)
			applyOp(t, c.fsm, command{Op: opReserve, SandboxID: "sb-fill", OwnerNodeID: "worker-a", Spec: fill, IncarnationID: "inc-fill", ExpiresUnix: time.Now().Add(time.Minute).Unix()})
			// The worker admitted sb-fill; this heartbeat was requested
			// during its create.
			hb := worker.Capacity
			hb.ReservedCPU, hb.ReservedMemoryMB, hb.ReservedDiskGB = fillReq.CPU, fillReq.MemoryMB, fillReq.DiskGB
			hb.SandboxesActive = 1
			hb.Admitting = tc.admitting
			c.capacityLeases.set("worker-a", hb, time.Now())
			if tc.alsoUnreported {
				c.capacityLeases.unreported.recordFor("worker-a", "sb-fill", fillReq)
			}
			if tc.promote {
				applyOp(t, c.fsm, command{Op: opPlace, SandboxID: "sb-fill", OwnerNodeID: "worker-a", IncarnationID: "inc-fill", ExpectedIncarnationID: "inc-fill"})
			}

			_, selErr := c.SelectPlacement(capacityRequestFromSpec(small))
			admitErr := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-small", OwnerNodeID: "worker-a", Spec: small, IncarnationID: "inc-small"})
			if !tc.wantRoom {
				if selErr == nil {
					t.Fatal("placement put 2 CPUs on the worker it counts as full (4 held, counted twice)")
				}
				if !errors.Is(admitErr, ErrCapacityExceeded) {
					t.Fatalf("leader admission of 2 CPUs = %v, want ErrCapacityExceeded (counted twice, as before)", admitErr)
				}
				return
			}
			if selErr != nil {
				t.Fatalf("placement of 2 CPUs on a worker with 4 of 6 held = %v, want worker-a (sb-fill counted once)", selErr)
			}
			if admitErr != nil {
				t.Fatalf("leader admission of 2 CPUs on a worker with 4 of 6 held = %v, want granted (sb-fill counted once)", admitErr)
			}
			applyOp(t, c.fsm, command{Op: opReserve, SandboxID: "sb-small", OwnerNodeID: "worker-a", Spec: small, IncarnationID: "inc-small", ExpiresUnix: time.Now().Add(time.Minute).Unix()})
			if err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-one", OwnerNodeID: "worker-a", Spec: one, IncarnationID: "inc-one"}); !errors.Is(err, ErrCapacityExceeded) {
				t.Fatalf("leader admission of 1 more CPU on the full worker = %v, want ErrCapacityExceeded (6 of 6 held)", err)
			}
			if target, err := c.SelectPlacement(capacityRequestFromSpec(one)); err == nil {
				t.Fatalf("placement put 1 more CPU on %s, which is full", target.NodeID)
			}
		})
	}
}

// The real worker path on a node that is its own worker: the create's
// admission (capacity.Admitter.Admit, as admitCreate does) lists it, and
// this server reads its own heartbeat from that admitter on every
// placement call. Same room rule as above: 8 CPUs, 4 held by an admitted
// create still reserved, 4 more fit, and then not 1.
func TestOwnAdmittedCreateCountsOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "f4-self", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	admitter := giveFreshCapacity(c) // 8 CPUs

	ctx := context.Background()
	target := PlacementTarget{NodeID: c.nodeID, APIURL: c.apiURL}
	spec := func(cpu float64) *models.CreateSandboxRequest {
		return &models.CreateSandboxRequest{Image: "alpine", CPU: cpu, MemoryMB: 512}
	}
	if err := c.ReserveOnTarget(ctx, "sb-1", target, spec(4), PlacementSecrets{}, time.Minute); err != nil {
		t.Fatalf("reserve 4 of 8 CPUs: %v", err)
	}
	if err := admitter.Admit("sb-1", capacityRequestFromSpec(spec(4))); err != nil {
		t.Fatalf("the create admits sb-1: %v", err)
	}
	if err := c.ReserveOnTarget(ctx, "sb-2", target, spec(4), PlacementSecrets{}, time.Minute); err != nil {
		t.Fatalf("reserve the other 4 CPUs while sb-1 is admitted and still reserved = %v, want granted (sb-1 counted once)", err)
	}
	if err := c.ReserveOnTarget(ctx, "sb-3", target, spec(1), PlacementSecrets{}, time.Minute); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("reserve 1 more CPU on the full node = %v, want ErrCapacityExceeded", err)
	}
}

func TestSubtractAdmittedClaims(t *testing.T) {
	const now = int64(1_000)
	claim := func(node string, cpu float64, mem int, expires int64) pendingReservationClaim {
		return pendingReservationClaim{OwnerNodeID: node, Request: capacity.Request{CPU: cpu, MemoryMB: mem, DiskGB: 10}, ExpiresUnix: expires}
	}
	listed := func(id string, cpu float64, mem int) capacity.AdmittingReservation {
		return capacity.AdmittingReservation{ID: id, CPU: cpu, MemoryMB: mem, DiskGB: 10}
	}
	cases := []struct {
		name      string
		claims    map[string]pendingReservationClaim
		admitting map[string][]capacity.AdmittingReservation
		wantCPU   float64
		wantMem   int
		wantUsed  []string // listed IDs on w1 whose claim came out
	}{
		{
			name:      "a listed claim is taken out",
			claims:    map[string]pendingReservationClaim{"sb-a": claim("w1", 4, 1024, now+60), "sb-b": claim("w1", 2, 512, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {listed("sb-a", 4, 1024)}},
			wantCPU:   2, wantMem: 512, wantUsed: []string{"sb-a"},
		},
		{
			name:      "a list smaller than the claim takes out only what it holds",
			claims:    map[string]pendingReservationClaim{"sb-a": claim("w1", 4, 1024, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {listed("sb-a", 1, 2048)}},
			wantCPU:   3, wantMem: 0, wantUsed: []string{"sb-a"},
		},
		{
			name:      "a claim on another node is not covered",
			claims:    map[string]pendingReservationClaim{"sb-a": claim("w2", 4, 1024, now+60), "sb-b": claim("w1", 2, 512, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {listed("sb-a", 4, 1024)}},
			wantCPU:   2, wantMem: 512,
		},
		{
			name:      "an expired claim is no longer counted, so nothing comes out",
			claims:    map[string]pendingReservationClaim{"sb-a": claim("w1", 4, 1024, now-1), "sb-b": claim("w1", 2, 512, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {listed("sb-a", 4, 1024)}},
			wantCPU:   2, wantMem: 512,
		},
		{
			name:      "a listed ID with no claim is left for the ledger, and an empty ID matches no claim",
			claims:    map[string]pendingReservationClaim{"sb-b": claim("w1", 2, 512, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {listed("sb-promoted", 4, 1024), listed("", 9, 9)}},
			wantCPU:   2, wantMem: 512,
		},
		{
			name:      "a node with no claim pending is passed over",
			claims:    map[string]pendingReservationClaim{"sb-a": claim("w2", 4, 1024, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {listed("sb-a", 4, 1024), listed("sb-x", 1, 1)}},
			wantCPU:   0, wantMem: 0,
		},
		{
			name:   "only the listed IDs with a live claim on the node are used",
			claims: map[string]pendingReservationClaim{"sb-b": claim("w1", 2, 512, now+60), "sb-c": claim("w1", 1, 256, now+60)},
			admitting: map[string][]capacity.AdmittingReservation{"w1": {
				listed("sb-a", 4, 1024), listed("sb-b", 2, 512), listed("sb-x", 1, 1), listed("sb-y", 1, 1)}},
			wantCPU: 1, wantMem: 256, wantUsed: []string{"sb-b"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			f.mu.Lock()
			for id, cl := range tc.claims {
				f.claimPendingReservationLocked(id, Placement{OwnerNodeID: cl.OwnerNodeID, State: PlacementStateReserved, ExpiresUnix: cl.ExpiresUnix,
					Spec: &models.CreateSandboxRequest{CPU: cl.Request.CPU, MemoryMB: cl.Request.MemoryMB, DiskGB: cl.Request.DiskGB}})
			}
			f.mu.Unlock()
			load, _, claimed := f.pendingReservationLoadCovering(now, tc.admitting)
			if got := load["w1"]; got.CPU != tc.wantCPU || got.MemoryMB != tc.wantMem {
				t.Fatalf("w1 pending = %v CPU %d MB, want %v CPU %d MB", got.CPU, got.MemoryMB, tc.wantCPU, tc.wantMem)
			}
			if !slices.Equal(claimed["w1"], tc.wantUsed) {
				t.Fatalf("claims used = %v, want %v", claimed["w1"], tc.wantUsed)
			}
		})
	}
	// No list: the copy is the plain one, and nothing is left over.
	f := newPlacementFSM()
	if _, _, claimed := f.pendingReservationLoadCovering(now, nil); claimed != nil {
		t.Fatalf("claims used with no list = %v, want nil", claimed)
	}
}

func TestUnreportedLoadCovering(t *testing.T) {
	req := func(cpu float64, mem int) capacity.Request {
		return capacity.Request{CPU: cpu, MemoryMB: mem, Runtime: models.RuntimeDocker}
	}
	listed := func(id string, cpu float64, mem int) capacity.AdmittingReservation {
		return capacity.AdmittingReservation{ID: id, CPU: cpu, MemoryMB: mem}
	}
	cases := []struct {
		name    string
		record  func(u *unreportedLoad)
		listed  []capacity.AdmittingReservation
		claimed []string
		wantCPU float64
		wantMem int
	}{
		{
			name: "a listed entry is taken out",
			record: func(u *unreportedLoad) {
				u.recordFor("w1", "sb-a", req(4, 1024))
				u.recordFor("w1", "sb-b", req(2, 512))
			},
			listed:  []capacity.AdmittingReservation{listed("sb-a", 4, 1024)},
			wantCPU: 2, wantMem: 512,
		},
		{
			name:    "a list smaller than the entry takes out only what it holds",
			record:  func(u *unreportedLoad) { u.recordFor("w1", "sb-a", req(4, 1024)) },
			listed:  []capacity.AdmittingReservation{listed("sb-a", 1, 4096)},
			wantCPU: 3, wantMem: 0,
		},
		{
			name: "one listed ID covers one entry of it",
			record: func(u *unreportedLoad) {
				u.recordFor("w1", "sb-a", req(4, 1024))
				u.recordFor("w1", "sb-a", req(4, 1024))
			},
			listed:  []capacity.AdmittingReservation{listed("sb-a", 4, 1024)},
			wantCPU: 4, wantMem: 1024,
		},
		{
			name:    "an entry recorded for no sandbox is covered by none",
			record:  func(u *unreportedLoad) { u.recordFor("w1", "", req(4, 1024)) },
			listed:  []capacity.AdmittingReservation{listed("", 4, 1024)},
			wantCPU: 4, wantMem: 1024,
		},
		{
			name: "an ID whose claim already came out covers no entry",
			record: func(u *unreportedLoad) {
				u.recordFor("w1", "sb-a", req(4, 1024))
				u.recordFor("w1", "sb-b", req(2, 512))
			},
			listed:  []capacity.AdmittingReservation{listed("sb-a", 4, 1024), listed("sb-b", 2, 512)},
			claimed: []string{"sb-a"},
			wantCPU: 4, wantMem: 1024,
		},
		{
			name:    "no list: the plain sum",
			record:  func(u *unreportedLoad) { u.recordFor("w1", "sb-a", req(4, 1024)) },
			wantCPU: 4, wantMem: 1024,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := newUnreportedLoad()
			tc.record(u)
			got, runtimes, ok := u.loadCovering("w1", tc.listed, tc.claimed)
			if !ok || got.CPU != tc.wantCPU || got.MemoryMB != tc.wantMem {
				t.Fatalf("w1 = %v CPU %d MB (ok %v), want %v CPU %d MB", got.CPU, got.MemoryMB, ok, tc.wantCPU, tc.wantMem)
			}
			if runtimes[models.RuntimeDocker] == 0 {
				t.Fatalf("runtime counts = %v: slot counts are not covered, they stay", runtimes)
			}
		})
	}
	// A frozen copy keeps sums only: nothing to match, the sum stands.
	u := newUnreportedLoad()
	u.recordFor("w1", "sb-a", req(4, 1024))
	if got, _, ok := u.frozen().loadCovering("w1", []capacity.AdmittingReservation{listed("sb-a", 4, 1024)}, nil); !ok || got.CPU != 4 {
		t.Fatalf("frozen copy = %v (ok %v), want 4 CPU uncovered", got.CPU, ok)
	}
	if _, _, ok := u.loadCovering("w-unknown", []capacity.AdmittingReservation{listed("sb-a", 4, 1024)}, nil); ok {
		t.Fatal("a node with no entries reported load")
	}
	var nilLedger *unreportedLoad
	if _, _, ok := nilLedger.loadCovering("w1", []capacity.AdmittingReservation{listed("sb-a", 4, 1024)}, nil); ok {
		t.Fatal("a nil ledger reported load")
	}
}

func TestAdmittingByNode(t *testing.T) {
	if got := admittingByNode([]Member{{NodeID: "w1"}, {NodeID: "w2"}}); got != nil {
		t.Fatalf("no lists = %v, want nil", got)
	}
	list := []capacity.AdmittingReservation{{ID: "sb-a", CPU: 1}}
	got := admittingByNode([]Member{{NodeID: "w1", Capacity: capacity.Snapshot{Admitting: list}}, {NodeID: "", Capacity: capacity.Snapshot{Admitting: list}}, {NodeID: "w2"}})
	if len(got) != 1 || len(got["w1"]) != 1 {
		t.Fatalf("lists = %v, want only w1's", got)
	}
}

// The sampled path, which decides once a fleet has sampledPlacementMinOwners
// owners, counts a listed create once too. Every worker's heartbeat holds 13
// of its 15 CPUs, 4 of them a create it admitted and lists, still reserved
// here. Counted twice, no worker has 2 CPUs; counted once, every worker has
// exactly 2. The full scan decides when the sample finds fewer than two
// candidates, and it counts once as well, so the test asks for decisions the
// sample made.
func TestSampledPlacementCountsAnAdmittedCreateOnce(t *testing.T) {
	const n = 300
	admitted := func(i int) string { return fmt.Sprintf("sb-admitted-%04d", i) }
	c := sampledFleet(n, nil, func(i int, m *Member) {
		m.Capacity.ReservedCPU = 13
		m.Capacity.Admitting = []capacity.AdmittingReservation{{ID: admitted(i), CPU: 4}}
	})
	expires := time.Now().Add(time.Minute).Unix()
	c.fsm.mu.Lock()
	for i := range n {
		c.fsm.claimPendingReservationLocked(admitted(i), Placement{OwnerNodeID: fmt.Sprintf("worker-%04d", i),
			State: PlacementStateReserved, ExpiresUnix: expires, Spec: &models.CreateSandboxRequest{CPU: 4}})
	}
	c.fsm.mu.Unlock()

	sampled := placementSampledDecisions.Value()
	for range 50 {
		if _, err := c.SelectPlacement(capacity.Request{CPU: 2, MemoryMB: 1024}); err != nil {
			t.Fatalf("placement of 2 CPUs on workers with 13 of 15 held = %v, want a worker (the admitted create counted once)", err)
		}
	}
	if got := placementSampledDecisions.Value() - sampled; got < 50 {
		t.Fatalf("sampled decisions = %d of 50, want all: the sample found too few workers with room", got)
	}
	// Never less than once: 3 CPUs fit on no worker.
	if _, err := c.SelectPlacement(capacity.Request{CPU: 3, MemoryMB: 1024}); !errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("placement of 3 CPUs = %v, want ErrClusterAtCapacity", err)
	}
}

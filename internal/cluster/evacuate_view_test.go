package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// evacuateEquivFleet is a 30-worker fleet, built the same on every call,
// with each input a pick reads (and no two workers with the same score):
// zones, a drained and a denied worker, one
// with no heartbeat, load from an earlier pass that no heartbeat shows
// yet, a template that only the catalogue names a holder of, gVisor
// checkpoint modes and KMS keys. worker-0001 is the best target for a
// 4-CPU sandbox and has room for one; worker-0007 has room for one too,
// with less memory free. worker-0008, the template's holder, has room for
// the small sandbox and both template sandboxes, so a pick counted twice
// leaves the second template sandbox without. The drained worker-0016 is empty: a pick that did not skip it
// would take it. The source, worker-src, is in zone z-a.
func evacuateEquivFleet(t *testing.T) (*Cluster, Member) {
	t.Helper()
	c := sampledFleet(30, nil, func(i int, m *Member) {
		m.Arch, m.Version = "amd64", "v1"
		cp := &m.Capacity
		cp.SupportedRuntimes = []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeFirecracker, models.RuntimeFirecrackerNitro}
		cp.LocalTemplateInventoryKnown = true
		// Room for 1 to 3 CPUs on most workers. No two workers score the
		// same: a scan keeps the first of equal scores, in gossip's map
		// order, so with ties the old way's answer was chance.
		cp.ReservedCPU = 12 + float64(i%3)
		cp.ReservedMemoryMB = 10 * i
		switch {
		case i == 1:
			cp.ReservedCPU = 11
		case i == 7:
			cp.ReservedCPU, cp.ReservedMemoryMB = 11, 50000
		case i == 8:
			cp.ReservedCPU = 12
		case i == 16:
			cp.ReservedCPU = 0
		case i >= 20 && i < 25:
			cp.Labels[CheckpointMovesLabel] = CheckpointMovesSingle
		case i >= 25:
			cp.Labels[CheckpointMovesLabel] = CheckpointMovesSplit
		}
		if i >= 13 && i < 16 {
			cp.ConfidentialGuests, cp.ConfidentialProfile, cp.EgressGatewayReady = true, "sealed", true
			cp.ConfidentialKMS = testKMSA
		}
		if i == 15 {
			// The only KMS worker with room for 3 CPUs uses another key.
			cp.ConfidentialKMS, cp.ReservedCPU = testKMSB, 12
		}
	})
	c.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	c.capacityLeases = newCapacityLeaseCache(c.nodeID, nil, time.Hour, nil)
	source := Member{NodeID: "worker-src", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://worker-src", Arch: "amd64", Version: "v1",
		Capacity: capacity.Snapshot{HostCPUCores: 16, HostMemoryTotalMB: 65536, CPUBudget: 15, MemoryBudgetMB: 60000,
			ConfidentialGuests: true, ConfidentialProfile: "sealed", ConfidentialKMS: testKMSA, EgressGatewayReady: true,
			Labels: map[string]string{models.PlacementZoneLabel: "z-a", CheckpointMovesLabel: CheckpointMovesSingle}}}
	members := append(c.gossip.members(), source)
	var beats []Member
	for _, m := range members {
		if m.NodeID != "worker-0005" {
			beats = append(beats, m)
		}
	}
	seedCapacityHeartbeats(c, beats)
	for i := range members {
		members[i].Capacity = capacity.Snapshot{}
	}
	c.gossip.memberIndex.replace(members)
	set := map[string]bool{"worker-0004": true}
	c.fsm.deniedSet.Store(&set)
	applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: "worker-0016", Drained: true})
	applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: source.NodeID, Drained: true})
	seedCommittedCatalog(c.fsm, ArtifactKindTemplate, "worker-0008", 1, 1, catalogRows("", "tpl-a")...)
	// An earlier pass's move to worker-0006, not in its heartbeat yet.
	c.capacityLeases.unreported.recordFor("worker-0006", "", capacity.Request{CPU: 2, Runtime: models.RuntimeDocker})
	source.Capacity = c.heartbeatCapacity(source)
	return c, source
}

// evacuateEquivSandboxes is one of each kind of sandbox a pass moves, in
// ID order, as pickMoves gets them.
func evacuateEquivSandboxes() []evacuee {
	recreate := func(id string, cpu float64, edit func(*models.CreateSandboxRequest)) evacuee {
		p := failoverRecreatePlacement(id, "worker-src")
		p.Spec.CPU, p.Spec.MemoryMB = cpu, 256
		if edit != nil {
			edit(p.Spec)
		}
		return evacuee{p: p, kind: evacuateRecreate}
	}
	snapshot := func(id string, cpu float64, confidential bool) evacuee {
		spec := &models.CreateSandboxRequest{Image: "alpine", CPU: cpu, MemoryMB: 256, Runtime: models.RuntimeGvisor}
		if confidential {
			spec.Runtime = models.RuntimeFirecrackerNitro
			spec.Identity = &models.IdentityRequest{AWSRoleARN: "arn:aws:iam::111122223333:role/r"}
			spec.Confidential = &models.ConfidentialRequest{}
		}
		return evacuee{kind: evacuateSnapshot, p: Placement{SandboxID: id, OwnerNodeID: "worker-src", IncarnationID: "inc-" + id,
			State: PlacementStatePlaced, Confidential: confidential, Spec: spec}}
	}
	sealed := recreate("sb-07-sealed", 1, nil)
	sealed.p.SecretRef, sealed.p.SecretVersion = "sec-1", 1
	// worker-0010 would be its best target, but is not a recipient.
	sealed.p.SecretRecipients = []string{"worker-0012", "worker-0011", "worker-0009"}
	return []evacuee{
		// worker-0001 has room for one of the two: the second goes to
		// worker-0007, and the third finds none.
		recreate("sb-01-big", 4, nil),
		recreate("sb-02-big", 4, nil),
		recreate("sb-03-big", 4, nil),
		recreate("sb-04-small", 1, nil),
		recreate("sb-05-template", 1, func(s *models.CreateSandboxRequest) { s.TemplateID = "tpl-a" }),
		recreate("sb-06-template", 1, func(s *models.CreateSandboxRequest) { s.TemplateID = "tpl-a" }),
		sealed,
		recreate("sb-08-zone-b", 1, func(s *models.CreateSandboxRequest) { s.Placement = &models.PlacementRule{Zone: "z-b"} }),
		recreate("sb-09-no-zone", 1, func(s *models.CreateSandboxRequest) { s.Placement = &models.PlacementRule{Zone: "z-q"} }),
		recreate("sb-10-huge", 1, func(s *models.CreateSandboxRequest) { s.MemoryMB = 1 << 20 }),
		snapshot("sb-11-gvisor", 1, false),
		snapshot("sb-12-gvisor", 2, false),
		snapshot("sb-13-kms", 1, true),
		snapshot("sb-14-kms", 3, true),
		recreate("sb-15-small", 1, nil),
		recreate("sb-16-small", 2, nil),
	}
}

// pickAnswer is one sandbox's pick, as text: its target, or its error.
func pickAnswer(id string, pk movePick, err error) string {
	if err != nil {
		return fmt.Sprintf("%s: %T %s", id, err, err)
	}
	return fmt.Sprintf("%s -> %s (member %q)", id, pk.target.NodeID, pk.tm.NodeID)
}

// The shared view (evacuateView) makes the picks the old way made, each
// pick reading the fleet again, for every kind of sandbox a pass moves.
// One thing differs, on purpose: in-pass load. The old way saw each worker
// as it was when the pass began, however many of the pass's picks had
// taken it. So the reference here is the old way plus each pick's load,
// recorded as the FSM records a move once it lands (unreportedLoad.record).
// That is, the view gives the same picks as before, except where the load
// of an earlier pick in the same pass decides; there it gives the pick
// the old way made once that move had landed. The pass below has such
// picks (worker-0001 has room for one of two big sandboxes), and the
// test checks that the old way without the load differs there.
func TestEvacuateViewPicksAsBefore(t *testing.T) {
	movable := evacuateEquivSandboxes()

	cView, source := evacuateEquivFleet(t)
	picks, failed := cView.pickMoves(source.NodeID, movable, source, maxEvacuateMoves)
	viewByID := map[string]string{}
	for _, pk := range picks {
		viewByID[pk.e.p.SandboxID] = pickAnswer(pk.e.p.SandboxID, pk, nil)
	}
	for _, o := range failed {
		viewByID[o.p.SandboxID] = pickAnswer(o.p.SandboxID, movePick{}, o.err)
	}

	oldWay := func(withLoad bool) []string {
		c, source := evacuateEquivFleet(t)
		var out []string
		for _, e := range movable {
			pk, err := c.pickMove(e, source, nil)
			out = append(out, pickAnswer(e.p.SandboxID, pk, err))
			if err == nil && withLoad {
				c.capacityLeases.unreported.recordFor(pk.target.NodeID, "", capacityRequestFromSpec(e.p.Spec))
			}
		}
		return out
	}
	reference, without := oldWay(true), oldWay(false)
	var view []string
	for _, e := range movable {
		view = append(view, viewByID[e.p.SandboxID])
	}
	if got, want := strings.Join(view, "\n"), strings.Join(reference, "\n"); got != want {
		t.Fatalf("picks with the shared view:\n%s\nthe old way, with each pick's load:\n%s", got, want)
	}

	// The pass has every kind of answer, so the comparison above covers
	// each path of a pick.
	for _, want := range []string{
		"sb-01-big -> worker-0001", "sb-02-big -> worker-0007", "sb-03-big: *cluster.noTargetError",
		"sb-05-template -> worker-0008", "sb-06-template -> worker-0008",
		"sb-07-sealed -> worker-0011", "sb-08-zone-b -> ", "sb-09-no-zone: ", "sb-10-huge: *cluster.noTargetError",
		"sb-11-gvisor -> worker-002", "sb-13-kms -> worker-001", "sb-14-kms: *cluster.moveOtherKeysOnlyError",
	} {
		if !strings.Contains(strings.Join(view, "\n"), want) {
			t.Errorf("no pick %q in:\n%s", want, strings.Join(view, "\n"))
		}
	}
	if !strings.Contains(viewByID["sb-09-no-zone"], "placement") {
		t.Errorf("sb-09-no-zone: %s, want the unmet placement rule", viewByID["sb-09-no-zone"])
	}
	// Where in-pass load decides, the old way without it differs.
	differ := 0
	for i := range view {
		if view[i] != without[i] {
			differ++
		}
	}
	if differ == 0 || without[1] != pickAnswer("sb-02-big", movePick{target: PlacementTarget{NodeID: "worker-0001"}}, nil) {
		t.Fatalf("the old way without the load gives the same picks: the pass does not test in-pass load\n%s", strings.Join(without, "\n"))
	}
}

// A view's load: none on a worker the pass picked nothing on, and on a
// picked one the pass's picks added to the pending load, the runtimes
// merged with the FSM's. The view never writes a member's template list
// in place: the list is shared with the capacity lease.
func TestEvacuateViewLoad(t *testing.T) {
	var none *evacuateView
	pending := pendingLoad{reserved: map[string]capacity.Request{"w": {CPU: 1, MemoryMB: 10, DiskGB: 1, GPUs: 1}},
		runtimes: map[string]map[string]int{"w": {models.RuntimeDocker: 1}}}
	if got, rts := none.loadOf(pending, "w"); got.CPU != 1 || rts[models.RuntimeDocker] != 1 {
		t.Fatalf("no view = %+v %v", got, rts)
	}
	none.add("w", nil)
	v := &evacuateView{}
	v.add("", &models.CreateSandboxRequest{CPU: 9})
	if len(v.picked) != 0 {
		t.Fatalf("a pick with no target counted: %v", v.picked)
	}
	a := &models.CreateSandboxRequest{CPU: 2, MemoryMB: 300, DiskGB: 4, Runtime: models.RuntimeGvisor}
	b := &models.CreateSandboxRequest{CPU: 1, MemoryMB: 100, DiskGB: 4}
	v.add("w", a)
	v.add("w", b)
	got, rts := v.loadOf(pending, "w")
	ra, rb := capacityRequestFromSpec(a), capacityRequestFromSpec(b)
	want := capacity.Request{CPU: 4, MemoryMB: 410, DiskGB: 1 + ra.DiskGB + rb.DiskGB, GPUs: 1}
	// b names no runtime: it is counted under "", the default of the worker
	// it lands on (freeSlotsAfterPending), not as docker.
	if got.CPU != want.CPU || got.MemoryMB != want.MemoryMB || got.DiskGB != want.DiskGB || got.GPUs != want.GPUs ||
		rts[models.RuntimeDocker] != 1 || rts[""] != 1 || rts[models.RuntimeGvisor] != 1 || len(rts) != 3 {
		t.Fatalf("load = %+v %v, want %+v docker 1, no runtime 1, gvisor 1", got, rts, want)
	}
	if pending.runtimes["w"][models.RuntimeDocker] != 1 {
		t.Fatalf("the FSM's runtime map was written: %v", pending.runtimes)
	}
	if got, rts := v.loadOf(pending, "other"); got.CPU != 0 || len(rts) != 0 {
		t.Fatalf("a worker the pass picked nothing on = %+v %v", got, rts)
	}

	c, _ := evacuateEquivFleet(t)
	ids := make([]string, 1, 4)
	ids[0] = "tpl-old"
	m := Member{NodeID: "worker-0008", Capacity: capacity.Snapshot{LocalTemplateInventoryKnown: true, LocalTemplateIDs: ids}}
	got8 := v.withTemplate(c, m, "tpl-a")
	if strings.Join(got8.Capacity.LocalTemplateIDs, ",") != "tpl-old,tpl-a" || ids[:2][1] != "" {
		t.Fatalf("holder = %v; the shared list's spare room = %q", got8.Capacity.LocalTemplateIDs, ids[:2][1])
	}
	for _, tc := range []struct {
		name string
		m    Member
		tpl  string
	}{
		{"no template", m, ""},
		{"not a holder", Member{NodeID: "worker-0009", Capacity: m.Capacity}, "tpl-a"},
		{"inventory unknown", Member{NodeID: "worker-0008", Capacity: capacity.Snapshot{LocalTemplateIDs: ids}}, "tpl-a"},
		{"already listed", m, "tpl-old"},
	} {
		if got := v.withTemplate(c, tc.m, tc.tpl); strings.Join(got.Capacity.LocalTemplateIDs, ",") != "tpl-old" {
			t.Fatalf("%s: %v", tc.name, got.Capacity.LocalTemplateIDs)
		}
	}
	if (&evacuateView{}).holdsTemplate(nil, "tpl-a", "worker-0008") {
		t.Fatal("a holder without a cluster")
	}
}

// evacuateLoadRig is a leader, also the source, draining, with workers
// that each answer through their own fake, and recreate-policy sandboxes
// of cpus CPUs on the source. Each worker has room for room[id] of them,
// and the later ones by ID have less memory free, so the first is the
// best target.
func evacuateLoadRig(t *testing.T, name string, cpus float64, room map[string]int, ids ...string) (*Cluster, map[string]*fakeMoves, func()) {
	t.Helper()
	c, cleanup := newTestClusterWithCfg(t, name, true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	waitForLeader(t, c, 10*time.Second)
	c.AttachMoveHandler(&fakeMoves{})
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	members := []Member{self}
	peers := map[string]MoveHandler{}
	workers := map[string]*fakeMoves{}
	n := 0
	for _, id := range slices.Sorted(maps.Keys(room)) {
		workers[id] = &fakeMoves{}
		peers[id] = workers[id]
		members = append(members, Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, APIURL: "http://" + id,
			Capacity: capacity.Snapshot{HostCPUCores: 16, HostMemoryTotalMB: 16384, CPUBudget: 16, MemoryBudgetMB: 16384, CanAdmit: true,
				ReservedCPU: 16 - cpus*float64(room[id]), ReservedMemoryMB: 4000 * n}})
		n++
	}
	c.moves.mu.Lock()
	c.moves.peers = peers
	c.moves.mu.Unlock()
	seedGossipView(t, c, members)
	for _, id := range ids {
		p := failoverRecreatePlacement(id, c.nodeID)
		p.Spec.CPU, p.Spec.MemoryMB = cpus, 128
		raw, err := encodeCommand(command{Op: opPlace, SandboxID: id, OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID,
			IncarnationID: p.IncarnationID, Spec: p.Spec})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
			t.Fatal(err)
		}
	}
	applyDrain(t, c, c.nodeID)
	return c, workers, cleanup
}

// owners is each sandbox's owner after a pass, as "id=owner,...".
func owners(t *testing.T, c *Cluster, ids ...string) string {
	t.Helper()
	var out []string
	for _, id := range ids {
		o, err := c.OwnerOf(id)
		if err != nil {
			t.Fatal(err)
		}
		owner := o.NodeID
		if owner == c.nodeID {
			owner = "source"
		}
		out = append(out, id+"="+owner)
	}
	return strings.Join(out, ",")
}

// Each pick of a pass counts on its target for the picks after it.
// Before (since well before #1609), every pick of a pass saw each worker
// as it was when the pass began: both sandboxes here were picked for
// wkr-b, which has room for one, and both moves were made, so wkr-b was
// filled past its room. Now the second goes to the next worker with room,
// or, with none, is not moved: no worker can take it now.
func TestEvacuateNodeCountsEachPickOnItsTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, tc := range []struct {
		name   string
		room   map[string]int
		moved  string
		owners string
		failed map[string]string
	}{
		{"no other worker has room", map[string]int{"wkr-b": 1}, "sb-1", "sb-1=wkr-b,sb-2=source",
			map[string]string{"sb-2": "not moved: no worker can take it now"}},
		{"another worker has room", map[string]int{"wkr-b": 1, "wkr-c": 1}, "sb-1,sb-2", "sb-1=wkr-b,sb-2=wkr-c", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, workers, cleanup := evacuateLoadRig(t, "ldr-inpass", 2, tc.room, "sb-1", "sb-2")
			defer cleanup()
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(res.Moved, ","); got != tc.moved {
				t.Fatalf("moved %q, want %q (failed %v)", got, tc.moved, res.Failed)
			}
			if got := owners(t, c, "sb-1", "sb-2"); got != tc.owners {
				t.Fatalf("owners %s, want %s", got, tc.owners)
			}
			if fmt.Sprint(res.Failed) != fmt.Sprint(tc.failed) {
				t.Fatalf("failed %v, want %v", res.Failed, tc.failed)
			}
			if got := strings.Join(workers["wkr-b"].prepared, ","); got != "alpine" {
				t.Fatalf("wkr-b was asked to prepare %q, want one sandbox", got)
			}
		})
	}
}

// A move counts once on its target: in the pass that picks it (the view),
// then, once it lands, in the FSM's unreported load until the target's
// heartbeat shows it. wkr-b has room for two. The first pass moves one.
// The next pass moves the second, though no heartbeat shows the first
// yet, and then has no room for the third.
func TestEvacuateNodeCountsAMoveOnceAcrossPasses(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, _, cleanup := evacuateLoadRig(t, "ldr-twopass", 2, map[string]int{"wkr-b": 2}, "sb-1", "sb-2", "sb-3")
	defer cleanup()
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{Max: 1})
	if err != nil || strings.Join(res.Moved, ",") != "sb-1" {
		t.Fatalf("first pass = %+v %v", res, err)
	}
	if load, _, ok := c.capacityLeases.unreported.load("wkr-b"); !ok || load.CPU != 2 {
		t.Fatalf("wkr-b's unreported load after the first move = %+v %v, want 2 CPUs", load, ok)
	}
	res, err = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Moved, ","); got != "sb-2" {
		t.Fatalf("second pass moved %q, want sb-2 (failed %v)", got, res.Failed)
	}
	if got := res.Failed["sb-3"]; got != "not moved: no worker can take it now" || len(res.Failed) != 1 {
		t.Fatalf("second pass failed %v", res.Failed)
	}
	if got := owners(t, c, "sb-1", "sb-2", "sb-3"); got != "sb-1=wkr-b,sb-2=wkr-b,sb-3=source" {
		t.Fatalf("owners %s", got)
	}
}

// A heartbeat stored while a pass picks does not lose load for the pass.
// wkr-b has room for one 2-CPU sandbox. The first pass moves sb-1 there,
// counted in the unreported load until wkr-b's heartbeat shows it. That
// heartbeat comes before the next pass, or while it picks, after its view
// is read. It clears sb-1 from the unreported load, and the view keeps
// wkr-b's older heartbeat, without sb-1. When the view looked the
// unreported load up live, sb-1 then counted nowhere for the rest of the
// pass, and sb-2 was sent to wkr-b too: its recreate move released it on
// the source before wkr-b's admitter could refuse it. Now the view copies
// the unreported load when it reads the members, so sb-2 is not moved
// either way.
func TestEvacuateNodeKeepsLoadAHeartbeatClearsMidPass(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, midPass := range []bool{false, true} {
		name := "heartbeat before the pass"
		if midPass {
			name = "heartbeat after the view is read"
		}
		t.Run(name, func(t *testing.T) {
			c, workers, cleanup := evacuateLoadRig(t, "ldr-beat", 2, map[string]int{"wkr-b": 1}, "sb-1", "sb-2")
			defer cleanup()
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{Max: 1})
			if err != nil || strings.Join(res.Moved, ",") != "sb-1" {
				t.Fatalf("first pass = %+v %v", res, err)
			}
			b, _ := c.gossip.lookupMember("wkr-b")
			snap := c.heartbeatCapacity(b)
			snap.ReservedCPU += 2 // wkr-b's next heartbeat shows sb-1
			mark := c.capacityLeases.unreportedMark()
			beat := func() { c.capacityLeases.setReported("wkr-b", snap, time.Now(), mark) }
			if midPass {
				c.evacuateViewHook = beat
				defer func() { c.evacuateViewHook = nil }()
			} else {
				beat()
			}
			res, err = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Moved) != 0 || res.Failed["sb-2"] != "not moved: no worker can take it now" || len(res.Failed) != 1 {
				t.Fatalf("second pass moved %v, failed %v; want sb-2 not moved (owners %s)", res.Moved, res.Failed, owners(t, c, "sb-1", "sb-2"))
			}
			if got := owners(t, c, "sb-1", "sb-2"); got != "sb-1=wkr-b,sb-2=source" {
				t.Fatalf("owners %s", got)
			}
			if _, _, ok := c.capacityLeases.unreported.load("wkr-b"); ok {
				t.Fatal("the heartbeat did not clear sb-1 from the unreported load")
			}
			if got := strings.Join(workers["wkr-b"].prepared, ","); got != "alpine" {
				t.Fatalf("wkr-b was asked to prepare %q, want sb-1 alone", got)
			}
		})
	}
}

// A pass with nothing to move reads no view of the fleet: about 4 MB at
// 2,000 workers, for a pass whose sandboxes all stay or are held back. It
// still clears where the next pass starts picking, as a pass that went
// through every sandbox does. One sandbox to move is one view.
func TestPickMovesReadsNoFleetWithNothingToMove(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, _, cleanup := evacuateLoadRig(t, "ldr-none", 2, map[string]int{"wkr-b": 1}, "sb-1")
	defer cleanup()
	views := 0
	c.evacuateViewHook = func() { views++ }
	defer func() { c.evacuateViewHook = nil }()
	source, _ := c.gossip.lookupMember(c.nodeID)
	c.setPickFrom(c.nodeID, "sb-0")
	picks, failed := c.pickMoves(c.nodeID, nil, source, defaultEvacuateMoves)
	if views != 0 || picks != nil || failed != nil {
		t.Fatalf("nothing to move: %d views, picks %v, failed %v", views, picks, failed)
	}
	if got := c.pickFrom(c.nodeID); got != "" {
		t.Fatalf("the next pass picks from %q, want the first", got)
	}
	p, _ := c.fsm.get("sb-1")
	picks, failed = c.pickMoves(c.nodeID, []evacuee{{p: p, kind: evacuateRecreate}}, source, defaultEvacuateMoves)
	if views != 1 || len(picks) != 1 || picks[0].target.NodeID != "wkr-b" || len(failed) != 0 {
		t.Fatalf("one to move: %d views, picks %v, failed %v", views, picks, failed)
	}
}

// The KMS second scan (otherKMSKeyTakes) reads the pass's view, with the
// load of the pass's picks, as the first scan does. sb-a, picked first,
// takes all of wkr-b, the only worker that runs Firecracker on Nitro,
// whose KMS key is not the source's. So no worker can take sb-conf now.
// Scanning the fleet without the pass's picks, the second scan would see
// wkr-b with room and say that only workers with another key can take
// sb-conf, which is not so, and would count it as not_moved, not failed.
func TestEvacuateNodeKMSSecondScanCountsThePassPicks(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorker, cleanup := kmsMoveFleet(t, "ldr-kms-view")
	defer cleanup()
	withKeyedDockerWorker(t, c, setWorker, testKMSB)
	spec := models.CreateSandboxRequest{Image: "alpine", CPU: 8, MemoryMB: 128, Runtime: models.RuntimeFirecracker}
	raw, err := encodeCommand(command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-a", Spec: &spec})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Moved, ","); got != "sb-a" {
		t.Fatalf("moved %q, want sb-a (failed %v)", got, res.Failed)
	}
	want := map[string]string{"sb-conf": "not moved: no worker can take it now", "sb-plain": "not moved: no worker can take it now"}
	if !maps.Equal(res.Failed, want) {
		t.Fatalf("failed %v, want %v", res.Failed, want)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-a for wkr-b" {
		t.Fatalf("source calls %q", got)
	}
}

// M14: a snapshot pick whose target passed on the pass's view but fails
// the target's own fresh check (its heartbeat changed after the view was
// read) moves nothing: no worker is asked anything about it, it takes no
// move slot, so the next sandbox still moves in the same pass, and it is a
// failed try, said as one (no "not moved"), counted as failed. Nor does it
// count on its target: wkr-b has room for one 1-CPU sandbox, and sb-b
// still goes there.
func TestEvacuateNodeFreshCheckAfterTheView(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	single := gvisorWorker{mode: CheckpointMovesSingle, cpus: 1}
	g := newGvisorRig(t, "ldr-fresh", CheckpointMovesSingle, map[string]gvisorWorker{"wkr-b": single}, "sb-a")
	defer g.cleanup()
	c := g.c
	spec := models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeGvisor,
		Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}}
	raw, err := encodeCommand(command{Op: opPlace, SandboxID: "sb-b", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-b", Spec: &spec})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	b, _ := c.gossip.lookupMember("wkr-b")
	b.Capacity = gvisorRoom(1)
	hooked := 0
	c.evacuateViewHook = func() {
		hooked++
		seedCapacityHeartbeats(c, []Member{withCheckpointLabel(b, CheckpointMovesSplit)})
	}
	defer func() { c.evacuateViewHook = nil }()
	failedBefore := int64(0)
	if v, ok := decommissionMoves.Get("failed").(*expvar.Int); ok {
		failedBefore = v.Value()
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{Max: 1})
	if err != nil {
		t.Fatal(err)
	}
	if hooked != 1 {
		t.Fatalf("the view was read %d times in one pass", hooked)
	}
	if got := strings.Join(res.Moved, ","); got != "sb-b" {
		t.Fatalf("moved %q, want sb-b: the failed pick took the pass's one slot, or wkr-b's room (failed %v)", got, res.Failed)
	}
	why := res.Failed["sb-a"]
	if !strings.HasPrefix(why, "snapshot move: ") || !strings.Contains(why, "privilege mode split") || len(res.Failed) != 1 {
		t.Fatalf("failed %v, want sb-a's fresh check", res.Failed)
	}
	if v, ok := decommissionMoves.Get("failed").(*expvar.Int); !ok || v.Value()-failedBefore != 1 {
		t.Fatalf("failed counted %v, want 1 more", decommissionMoves.Get("failed"))
	}
	for name, calls := range map[string][]string{"source": g.source.calls, "wkr-b": g.targets["wkr-b"].calls} {
		if strings.Contains(strings.Join(calls, ";"), "sb-a") {
			t.Fatalf("%s was asked about sb-a: %v", name, calls)
		}
	}
	if strings.Contains(strings.Join(g.source.released, ","), "sb-a") {
		t.Fatalf("sb-a was released: %v", g.source.released)
	}
	if got := owners(t, c, "sb-a", "sb-b"); got != "sb-a=source,sb-b=wkr-b" {
		t.Fatalf("owners %s", got)
	}
	if !errors.Is(&noTargetError{}, ErrNoReassignTarget) {
		t.Fatal("noTargetError is not ErrNoReassignTarget")
	}
}

// A change that lands between the view's reads must count a sandbox at
// least once. wkr-b has room for one 2-CPU sandbox and sb-2 must move.
// "a heartbeat": sb-1 went to wkr-b in pass 1 (unreported), and wkr-b's
// heartbeat that shows it is stored between the reads. "a promote": sb-x's
// reservation on wkr-b is promoted between the reads, so its load leaves
// the FSM's reservations for the unreported load. Either way wkr-b is full.
func TestEvacuateViewCountsAChangeBetweenItsReads(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 2, MemoryMB: 128}
	apply := func(t *testing.T, c *Cluster, cmd command) {
		t.Helper()
		raw, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		fut := c.raft.raft.Apply(raw, 2*time.Second)
		if err := fut.Error(); err != nil {
			t.Fatal(err)
		}
		if err, ok := fut.Response().(error); ok && err != nil {
			t.Fatalf("op %v: %v", cmd.Op, err)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, c *Cluster) func()
		ids   []string
	}{
		{"a heartbeat", func(t *testing.T, c *Cluster) func() {
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{Max: 1})
			if err != nil || strings.Join(res.Moved, ",") != "sb-1" {
				t.Fatalf("first pass = %+v %v", res, err)
			}
			b, _ := c.gossip.lookupMember("wkr-b")
			snap := c.heartbeatCapacity(b)
			snap.ReservedCPU += 2 // wkr-b's next heartbeat shows sb-1
			mark := c.capacityLeases.unreportedMark()
			return func() { c.capacityLeases.setReported("wkr-b", snap, time.Now(), mark) }
		}, []string{"sb-1", "sb-2"}},
		{"a promote", func(t *testing.T, c *Cluster) func() {
			apply(t, c, command{Op: opReserve, SandboxID: "sb-x", OwnerNodeID: "wkr-b", OwnerAPIURL: "http://wkr-b", Spec: spec, IncarnationID: "inc-x", ExpiresUnix: time.Now().Unix() + 120})
			return func() {
				apply(t, c, command{Op: opPlace, SandboxID: "sb-x", OwnerNodeID: "wkr-b", OwnerAPIURL: "http://wkr-b", Spec: spec, IncarnationID: "inc-x", ExpectedIncarnationID: "inc-x"})
			}
		}, []string{"sb-2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, cleanup := evacuateLoadRig(t, "ldr-reads", 2, map[string]int{"wkr-b": 1}, tc.ids...)
			defer cleanup()
			c.evacuateViewReadHook = tc.setup(t, c)
			defer func() { c.evacuateViewReadHook = nil }()
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Moved) != 0 || res.Failed["sb-2"] != "not moved: no worker can take it now" {
				t.Fatalf("moved %v, failed %v; want sb-2 not moved (wkr-b is full)", res.Moved, res.Failed)
			}
		})
	}
}

// Counted twice is the safe side, and it costs one pass. wkr-b has room for
// two; sb-1 went there in pass 1, and wkr-b's heartbeat that shows it is
// stored between pass 2's reads: after the copy, which still has sb-1, and
// before the members, whose heartbeat now shows it too. So pass 2 sees
// wkr-b full and holds sb-2 back, and pass 3, with sb-1 counted once,
// moves it.
func TestEvacuateViewCountedTwiceHoldsBackOnePass(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, _, cleanup := evacuateLoadRig(t, "ldr-twice", 2, map[string]int{"wkr-b": 2}, "sb-1", "sb-2")
	defer cleanup()
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{Max: 1})
	if err != nil || strings.Join(res.Moved, ",") != "sb-1" {
		t.Fatalf("first pass = %+v %v", res, err)
	}
	b, _ := c.gossip.lookupMember("wkr-b")
	snap := c.heartbeatCapacity(b)
	snap.ReservedCPU += 2
	mark := c.capacityLeases.unreportedMark()
	c.evacuateViewReadHook = func() { c.capacityLeases.setReported("wkr-b", snap, time.Now(), mark) }
	res, err = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	c.evacuateViewReadHook = nil
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Moved) != 0 || res.Failed["sb-2"] != "not moved: no worker can take it now" {
		t.Fatalf("second pass moved %v, failed %v; want sb-2 held back (sb-1 counted twice)", res.Moved, res.Failed)
	}
	if res, err = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{}); err != nil || strings.Join(res.Moved, ",") != "sb-2" {
		t.Fatalf("third pass = %+v %v; want sb-2 moved", res, err)
	}
	if got := owners(t, c, "sb-1", "sb-2"); got != "sb-1=wkr-b,sb-2=wkr-b" {
		t.Fatalf("owners %s", got)
	}
}

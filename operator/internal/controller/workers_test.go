package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

func serving(name string, sandboxes int32) v1.AerolNode {
	n := *node(name, v1.RoleWorker, "general", "")
	n.Status.State, n.Status.Sandboxes = v1.StateServing, sandboxes
	return n
}

// waiting is a worker whose pod has no machine yet.
func waiting(name string) v1.AerolNode {
	n := *node(name, v1.RoleWorker, "general", "")
	n.Status.State = v1.StatePending
	return n
}

// withWaiting adds a worker with no machine to a zone.
func withWaiting(z *zoneWorkers, name string) *zoneWorkers {
	z.live = append(z.live, waiting(name))
	z.pending++
	z.unplaced = append(z.unplaced, name)
	return z
}

// withFailed marks a zone as holding a worker stopped by its preflight.
func withFailed(z *zoneWorkers) *zoneWorkers {
	z.failed++
	return z
}

// zw builds one zone's workers: serving ones with the given free share,
// the zone's budget of 100 split evenly between them and its load split by
// their sandboxes (evenly when none has any).
func zw(free float64, live ...v1.AerolNode) *zoneWorkers {
	z := &zoneWorkers{live: live}
	if len(live) > 0 {
		z.known = true
		z.budgetCPU, z.budgetMem = 100, 100
		z.freeCPU, z.freeMem = free*100, int(free*100)
		z.room = map[string]workerRoom{}
		var sandboxes int32
		for _, n := range live {
			sandboxes += n.Status.Sandboxes
		}
		size, used := 100/float64(len(live)), (1-free)*100
		for _, n := range live {
			share := 1 / float64(len(live))
			if sandboxes > 0 {
				share = float64(n.Status.Sandboxes) / float64(sandboxes)
			}
			z.room[n.Name] = workerRoom{cpu: size, freeCPU: size - used*share, mem: int(size), freeMem: int(size - used*share)}
		}
	}
	return z
}

// servingN is n serving workers named prefix1..prefixN, each running k.
func servingN(prefix string, n int, k int32) []v1.AerolNode {
	out := make([]v1.AerolNode, n)
	for i := range out {
		out[i] = serving(fmt.Sprintf("%s%d", prefix, i+1), k)
	}
	return out
}

// addedNow marks a zone as having added a worker less than scaleDownDelay
// ago.
func addedNow(z *zoneWorkers) *zoneWorkers {
	z.addedRecently = true
	return z
}

// roomUnknown drops one worker's budget, as for a stale heartbeat.
func roomUnknown(z *zoneWorkers, name string) *zoneWorkers {
	delete(z.room, name)
	return z
}

func TestWantedWorkers(t *testing.T) {
	zones := []string{"a", "b", "c"}
	pool := &v1.WorkerPoolSpec{MinWorkers: 3, MaxWorkers: 9, HeadroomPercent: 15}
	cases := []struct {
		name        string
		zones       map[string]*zoneWorkers
		total       int
		haveMembers bool
		pool        *v1.WorkerPoolSpec
		wantAdd     map[string]int
		wantRemove  string
		wantWhy     string
	}{
		{
			name: "the floor, one per zone", zones: map[string]*zoneWorkers{"a": zw(0), "b": zw(0), "c": zw(0)},
			haveMembers: false, wantAdd: map[string]int{"a": 1, "b": 1, "c": 1},
		},
		{
			name:  "a zone short of room gets one more",
			zones: map[string]*zoneWorkers{"a": zw(0.05, serving("a1", 9)), "b": zw(0.5, serving("b1", 2)), "c": zw(0.5, serving("c1", 2))},
			total: 3, haveMembers: true, wantAdd: map[string]int{"a": 1},
		},
		{
			name:  "one already on its way: wait for it",
			zones: map[string]*zoneWorkers{"a": func() *zoneWorkers { z := zw(0.05, serving("a1", 9)); z.pending = 1; return z }(), "b": zw(0.5, serving("b1", 2)), "c": zw(0.5, serving("c1", 2))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name:  "at the pool's maximum: nothing more",
			zones: map[string]*zoneWorkers{"a": zw(0.05, serving("a1", 9)), "b": zw(0.5, serving("b1", 2)), "c": zw(0.5, serving("c1", 2))},
			total: 3, haveMembers: true, pool: &v1.WorkerPoolSpec{MinWorkers: 3, MaxWorkers: 3, HeadroomPercent: 15}, wantAdd: map[string]int{},
		},
		{
			name: "twice the room and above the floor: the emptiest goes",
			zones: map[string]*zoneWorkers{"a": zw(0.2, serving("a1", 3)), "b": zw(0.9, serving("b1", 5), serving("b2", 1)),
				"c": zw(0.2, serving("c1", 3))},
			total: 4, haveMembers: true, wantAdd: map[string]int{}, wantRemove: "b2", wantWhy: whyScaleDown,
		},
		// Rotation drill, run p3-drills-2: minWorkers = maxWorkers = 3. z-a's
		// replacement failed its preflight; z-b serves; z-c's worker left.
		// The last slot goes to z-c, which has nothing, not to z-a, whose
		// worker can come back in place.
		{
			name:  "the last slot goes to an empty zone before a zone whose worker failed",
			zones: map[string]*zoneWorkers{"a": withFailed(zw(0)), "b": zw(0.5, serving("b1", 2)), "c": zw(0)},
			total: 2, haveMembers: true, pool: &v1.WorkerPoolSpec{MinWorkers: 3, MaxWorkers: 3, HeadroomPercent: 15},
			wantAdd: map[string]int{"c": 1},
		},
		{
			name:  "with room for both, the failed worker's zone still gets one",
			zones: map[string]*zoneWorkers{"a": withFailed(zw(0)), "b": zw(0.5, serving("b1", 2)), "c": zw(0)},
			total: 2, haveMembers: true, wantAdd: map[string]int{"a": 1, "c": 1},
		},
		// The failed worker came back: the replacement made for it never got
		// a machine and holds the pool's last slot.
		{
			name: "a worker with no machine goes once its zone has its workers and room",
			zones: map[string]*zoneWorkers{"a": withWaiting(zw(0.9, serving("a1", 0)), "a2"), "b": zw(0.5, serving("b1", 2)),
				"c": zw(0)},
			total: 3, haveMembers: true, pool: &v1.WorkerPoolSpec{MinWorkers: 3, MaxWorkers: 3, HeadroomPercent: 15},
			wantAdd: map[string]int{}, wantRemove: "a2", wantWhy: whyUnplaced,
		},
		{
			name:  "a worker with no machine in a zone short of room stays",
			zones: map[string]*zoneWorkers{"a": withWaiting(zw(0.05, serving("a1", 9)), "a2"), "b": zw(0.5, serving("b1", 2)), "c": zw(0.5, serving("c1", 2))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name:  "a worker with no machine that is its zone's only one stays",
			zones: map[string]*zoneWorkers{"a": withWaiting(&zoneWorkers{}, "a1"), "b": zw(0.5, serving("b1", 2)), "c": zw(0.5, serving("c1", 2))},
			total: 3, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name:  "without the member list nothing is taken away",
			zones: map[string]*zoneWorkers{"a": withWaiting(zw(0.9, serving("a1", 0)), "a2"), "b": zw(0.5, serving("b1", 2)), "c": zw(0.5, serving("c1", 2))},
			total: 4, haveMembers: false, wantAdd: map[string]int{},
		},
		{
			name: "no scale-down while another zone is short",
			zones: map[string]*zoneWorkers{"a": zw(0.05, serving("a1", 9)), "b": zw(0.9, serving("b1", 5), serving("b2", 1)),
				"c": zw(0.2, serving("c1", 3))},
			total: 4, haveMembers: true, wantAdd: map[string]int{"a": 1},
		},
		// Live, EKS, run fu1: a zone's one worker was full, so it got a
		// second; once that one served, empty, the zone had half its room
		// free. Without it the zone is back to nothing free: it stays.
		{
			name: "a new empty worker next to a full one stays",
			zones: map[string]*zoneWorkers{"a": zw(0.5, serving("a1", 24), serving("a2", 0)), "b": zw(0.2, serving("b1", 19)),
				"c": zw(0.2, serving("c1", 19))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		// The other way: the full worker is emptying (21 of 24 left), the
		// empty one would leave the zone 12.5% free, below the 15% kept.
		{
			name: "an empty worker stays while the rest of its zone is short without it",
			zones: map[string]*zoneWorkers{"a": zw(0.5625, serving("a1", 21), serving("a2", 0)), "b": zw(0.2, serving("b1", 19)),
				"c": zw(0.2, serving("c1", 19))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name: "once the rest of the zone has room, the empty worker goes",
			zones: map[string]*zoneWorkers{"a": zw(0.6, serving("a1", 19), serving("a2", 0)), "b": zw(0.2, serving("b1", 19)),
				"c": zw(0.2, serving("c1", 19))},
			total: 4, haveMembers: true, wantAdd: map[string]int{}, wantRemove: "a2", wantWhy: whyScaleDown,
		},
		{
			name: "a zone that added a worker in the last ten minutes gives none back",
			zones: map[string]*zoneWorkers{"a": zw(0.2, serving("a1", 3)), "b": addedNow(zw(0.9, serving("b1", 5), serving("b2", 1))),
				"c": zw(0.2, serving("c1", 3))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name: "the emptiest worker's size is not known: it is not taken away on a guess",
			zones: map[string]*zoneWorkers{"a": zw(0.2, serving("a1", 3)), "b": roomUnknown(zw(0.9, serving("b1", 5), serving("b2", 1)), "b2"),
				"c": zw(0.2, serving("c1", 3))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name: "the zone with the most room fails the check: the next one may go",
			// b: 56% free, 12% without b2. a: 50% free, 25% without a3.
			zones: map[string]*zoneWorkers{"a": zw(0.5, serving("a1", 10), serving("a2", 10), serving("a3", 0)),
				"b": zw(0.56, serving("b1", 21), serving("b2", 0)), "c": zw(0.2, serving("c1", 3))},
			total: 6, haveMembers: true, wantAdd: map[string]int{}, wantRemove: "a3", wantWhy: whyScaleDown,
		},
		// Review of #1896: a decommission moves sandboxes out of the zone
		// when another has room. a2 runs 3 of a's 17 sandboxes (6.2 of 35
		// used); b and c at 17% free would hold 13.9% after taking them.
		{
			name: "the other zones cannot take its load: it stays",
			zones: map[string]*zoneWorkers{"a": zw(0.65, serving("a1", 14), serving("a2", 3)), "b": zw(0.17, serving("b1", 19)),
				"c": zw(0.17, serving("c1", 19))},
			total: 4, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name: "the other zones can take its load: it goes",
			zones: map[string]*zoneWorkers{"a": zw(0.65, serving("a1", 14), serving("a2", 3)), "b": zw(0.25, serving("b1", 17)),
				"c": zw(0.25, serving("c1", 17))},
			total: 4, haveMembers: true, wantAdd: map[string]int{}, wantRemove: "a2", wantWhy: whyScaleDown,
		},
		// A big zone: one worker of ten leaves 25% free at 16.7%, over the
		// 15% kept, but under twice it: it keeps all ten, so a small rise
		// does not add one straight back.
		{
			name:  "a big zone under twice the room keeps its workers",
			zones: map[string]*zoneWorkers{"a": zw(0.25, servingN("a", 10, 3)...), "b": zw(0.2, serving("b1", 19)), "c": zw(0.2, serving("c1", 19))},
			total: 12, haveMembers: true, wantAdd: map[string]int{},
		},
		{
			name: "no scale-down below the floor",
			zones: map[string]*zoneWorkers{"a": zw(0.9, serving("a1", 0)), "b": zw(0.9, serving("b1", 0)),
				"c": zw(0.9, serving("c1", 0))},
			total: 3, haveMembers: true, wantAdd: map[string]int{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := pool
			if tc.pool != nil {
				p = tc.pool
			}
			got := wantedWorkers(zones, p, tc.zones, tc.total, tc.haveMembers)
			for _, z := range zones {
				if got.add[z] != tc.wantAdd[z] {
					t.Fatalf("add = %v, want %v", got.add, tc.wantAdd)
				}
			}
			if got.remove != tc.wantRemove {
				t.Fatalf("remove = %q, want %q", got.remove, tc.wantRemove)
			}
			if got.why != tc.wantWhy {
				t.Fatalf("why = %q, want %q", got.why, tc.wantWhy)
			}
		})
	}
	if ceilDiv(5, 0) != 5 || ceilDiv(4, 3) != 2 {
		t.Fatal("ceilDiv")
	}
	if (zoneWorkers{}).freeShare() != 0 {
		t.Fatal("empty zone has room")
	}
	if got := zw(0.9, serving("a1", 0)).shareWithout("a1"); got != 0 {
		t.Fatalf("a zone without its only worker has share %v, want 0", got)
	}
	if got := emptiestServing([]v1.AerolNode{waiting("w1")}); got != "" {
		t.Fatalf("emptiest serving of no serving worker = %q, want none", got)
	}
	// With no other zone that has room, the load stays in the zone, which
	// shareWithout judges: othersKeep does not refuse.
	only := map[string]*zoneWorkers{"a": zw(0.6, serving("a1", 19), serving("a2", 0)), "b": {}}
	if !othersKeep([]string{"a", "b"}, only, "a", "a2", 0.15) {
		t.Fatal("othersKeep refused with no other zone to take the load")
	}
}

func TestOldMachines(t *testing.T) {
	now := time.Now()
	cutoff := now.Add(-30 * 24 * time.Hour)
	old, older, young := now.Add(-40*24*time.Hour), now.Add(-50*24*time.Hour), now.Add(-time.Hour)
	starting := serving("a3", 0)
	starting.Status.State = v1.StateJoining
	cases := []struct {
		name   string
		zones  map[string]*zoneWorkers
		adding map[string]int
		born   map[string]time.Time
		want   []string
	}{
		{
			name:  "the oldest machine per zone, past the cutoff only",
			zones: map[string]*zoneWorkers{"a": zw(0.3, serving("a1", 2), serving("a2", 2)), "b": zw(0.3, serving("b1", 2)), "c": zw(0.3, serving("c1", 2))},
			born:  map[string]time.Time{"a1": old, "a2": older, "b1": young, "c1": old},
			want:  []string{"a2", "c1"},
		},
		{
			name: "a zone with one already leaving waits",
			zones: map[string]*zoneWorkers{"a": func() *zoneWorkers { z := zw(0.3, serving("a1", 2)); z.leaving = 1; return z }(),
				"b": zw(0.3, serving("b1", 2)), "c": zw(0.3, serving("c1", 2))},
			born: map[string]time.Time{"a1": old, "b1": old, "c1": young},
			want: []string{"b1"},
		},
		{
			name: "a zone still starting or topped up this pass waits",
			zones: map[string]*zoneWorkers{"a": func() *zoneWorkers { z := zw(0.3, serving("a1", 2), starting); z.pending = 1; return z }(),
				"b": zw(0.3, serving("b1", 2)), "c": zw(0.3, serving("c1", 2))},
			adding: map[string]int{"b": 1},
			born:   map[string]time.Time{"a1": old, "b1": old, "c1": old},
			want:   []string{"c1"},
		},
		{
			name:  "an unreadable machine is never retired",
			zones: map[string]*zoneWorkers{"a": zw(0.3, serving("a1", 2)), "b": zw(0.3, serving("b1", 2)), "c": zw(0.3, serving("c1", 2))},
			born:  map[string]time.Time{"a1": old},
			want:  []string{"a1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := oldMachines([]string{"a", "b", "c"}, tc.zones, tc.adding, tc.born, cutoff)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("retire = %v, want %v", got, tc.want)
			}
		})
	}
	// Only a calm pass retires: a short zone, or no member list, is not.
	pool := &v1.WorkerPoolSpec{MinWorkers: 3, MaxWorkers: 9, HeadroomPercent: 15}
	short := map[string]*zoneWorkers{"a": zw(0.05, serving("a1", 9)), "b": zw(0.3, serving("b1", 2)), "c": zw(0.3, serving("c1", 2))}
	if wantedWorkers([]string{"a", "b", "c"}, pool, short, 3, true).calm {
		t.Fatal("a short zone counted as calm")
	}
	fine := map[string]*zoneWorkers{"a": zw(0.2, serving("a1", 2)), "b": zw(0.2, serving("b1", 2)), "c": zw(0.2, serving("c1", 2))}
	if !wantedWorkers([]string{"a", "b", "c"}, pool, fine, 3, true).calm {
		t.Fatal("a fine pool not calm")
	}
	if wantedWorkers([]string{"a", "b", "c"}, pool, fine, 3, false).calm {
		t.Fatal("no member list counted as calm")
	}
}

// Through a reconcile: workers on machines older than maxMachineAge start
// their decommission, one per zone; young machines stay.
func TestClusterRetiresOldMachines(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.WorkerPools[0].MaxMachineAge = &metav1.Duration{Duration: 30 * 24 * time.Hour}
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	ctx := context.Background()
	age := map[string]time.Duration{"z-a": 40 * 24 * time.Hour, "z-b": time.Hour, "z-c": 31 * 24 * time.Hour}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		n := n
		machine := "m-" + n.Spec.Zone
		if err := cl.Create(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: machine,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age[n.Spec.Zone]))}}); err != nil {
			t.Fatal(err)
		}
		n.Status.State, n.Status.NodeName = v1.StateServing, machine
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: aerolapi.Capacity{
			CPUBudget: 30, ReservedCPU: 24, MemoryBudgetMB: 1000, ReservedMemoryMB: 800}})
	}
	reconcileCluster(t, r)
	leaving := map[string]bool{}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			leaving[n.Spec.Zone] = true
		}
	}
	if !leaving["z-a"] || leaving["z-b"] || !leaving["z-c"] {
		t.Fatalf("decommissioning by zone = %v, want z-a and z-c", leaving)
	}
}

// Workers held by a failed preflight count toward the pool's maximum: a bad
// node image cannot buy machines without end.
func TestClusterCountsFailedWorkersTowardMax(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.WorkerPools[0].MaxWorkers = 4
	r, _, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	ctx := context.Background()
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		n := n
		n.Status.State, n.Status.Reason = v1.StateFailed, "preflight failed: kernel"
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
	reconcileCluster(t, r)
	if got := len(nodesByRole(t, cl)[v1.RoleWorker]); got != 4 {
		t.Fatalf("workers = %d, want 3 failed + 1 new, at the maximum of 4", got)
	}
}

// The rotation drill on EKS (Phase 3, run p3-drills-2), through the
// reconciler: minWorkers = maxWorkers = 3, z-a's worker stopped by its
// preflight, z-c's worker gone. The new worker goes to z-c. Then z-a's
// failed worker comes back while a replacement made for it still has no
// machine: that one is decommissioned, so its slot is free again.
func TestClusterRotationKeepsEveryZoneServed(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.WorkerPools[0].MaxWorkers = 3
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	ctx := context.Background()
	byZone := func() map[string][]v1.AerolNode {
		out := map[string][]v1.AerolNode{}
		for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
			out[n.Spec.Zone] = append(out[n.Spec.Zone], n)
		}
		return out
	}
	set := func(n v1.AerolNode, state, machine string) {
		t.Helper()
		n.Status.State, n.Status.NodeName = state, machine
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
	member := func(name string) aerolapi.Node {
		return aerolapi.Node{NodeID: name, Alive: true, Capacity: aerolapi.Capacity{CPUBudget: 30, MemoryBudgetMB: 1000}}
	}
	zones := byZone()
	set(zones["z-a"][0], v1.StateFailed, "m-a")
	set(zones["z-b"][0], v1.StateServing, "m-b")
	api.members = []aerolapi.Node{member(zones["z-b"][0].Name)}
	gone := zones["z-c"][0]
	if err := cl.Delete(ctx, &gone); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	zones = byZone()
	if len(zones["z-c"]) != 1 || len(zones["z-a"]) != 1 {
		t.Fatalf("workers by zone: z-a %d, z-c %d; want z-c's new worker, nothing more in z-a", len(zones["z-a"]), len(zones["z-c"]))
	}

	// z-a's worker is fixed in place; a replacement made for it before the
	// fix waits for a machine that will not come.
	set(zones["z-a"][0], v1.StateServing, "m-a")
	set(zones["z-c"][0], v1.StateServing, "m-c")
	extra := &v1.AerolNode{}
	if err := r.createNode(ctx, reconcileCluster(t, r), "prod-general-extra", v1.RoleWorker, "general", "z-a"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: testNS, Name: "prod-general-extra"}, extra); err != nil {
		t.Fatal(err)
	}
	set(*extra, v1.StatePending, "")
	api.members = []aerolapi.Node{member(zones["z-a"][0].Name), member(zones["z-b"][0].Name), member(zones["z-c"][0].Name)}
	reconcileCluster(t, r)
	var got v1.AerolNode
	if err := cl.Get(ctx, client.ObjectKey{Namespace: testNS, Name: extra.Name}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Annotations[v1.AnnotationDecommission] != "true" {
		t.Fatalf("the worker with no machine was kept (annotations %v); want it decommissioned", got.Annotations)
	}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		if n.Name != extra.Name && n.Annotations[v1.AnnotationDecommission] == "true" {
			t.Fatalf("serving worker %s decommissioned", n.Name)
		}
	}
}

// The workers of a pool removed from the spec leave through decommission
// (review R6): one that never served at once, the others one per zone at
// a time. The pools still in the spec are left alone.
func TestRemovedWorkerPoolDecommissions(t *testing.T) {
	c := bootstrapped(testCluster())
	mk := func(name, pool, zone, state string) *v1.AerolNode {
		n := node(name, v1.RoleWorker, pool, zone)
		n.Labels = map[string]string{LabelCluster: "prod"}
		n.Status.State = state
		return n
	}
	objs := []client.Object{
		mk("prod-oldpool-a1", "oldpool", "z-a", v1.StateServing),
		mk("prod-oldpool-a2", "oldpool", "z-a", v1.StateServing),
		mk("prod-oldpool-b1", "oldpool", "z-b", v1.StateRestarting),
		mk("prod-oldpool-c1", "oldpool", "z-c", v1.StatePending),
		mk("prod-oldpool-c2", "oldpool", "z-c", v1.StateFailed),
		mk("prod-oldpool-c3", "oldpool", "z-c", v1.StateDead),
		mk("prod-oldpool-c4", "oldpool", "z-c", v1.StateSuspect),
		mk("prod-general-a1", "general", "z-a", v1.StateServing),
	}
	r, _, cl := clusterRig(t, c, objs...)
	decommissioned := func() map[string]bool {
		var list v1.AerolNodeList
		if err := cl.List(context.Background(), &list); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, n := range list.Items {
			if n.Annotations[v1.AnnotationDecommission] == "true" {
				out[n.Name] = true
			}
		}
		return out
	}
	pass := func() {
		t.Helper()
		nodes, err := listNodes(context.Background(), cl, c)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.ensureWorkers(context.Background(), c, nodes, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	got := decommissioned()
	for _, want := range []string{"prod-oldpool-a1", "prod-oldpool-b1", "prod-oldpool-c1", "prod-oldpool-c2"} {
		if !got[want] {
			t.Errorf("%s was not decommissioned", want)
		}
	}
	for _, kept := range []string{"prod-oldpool-a2", "prod-oldpool-c3", "prod-oldpool-c4", "prod-general-a1"} {
		if got[kept] {
			t.Errorf("%s was decommissioned", kept)
		}
	}
	// Its zone's first one still leaving: the second waits.
	pass()
	if decommissioned()["prod-oldpool-a2"] {
		t.Fatal("two serving workers of a removed pool left one zone at once")
	}
	// The first one gone: the second goes.
	var gone v1.AerolNode
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "prod-oldpool-a1"}, &gone); err != nil {
		t.Fatal(err)
	}
	if err := cl.Delete(context.Background(), &gone); err != nil {
		t.Fatal(err)
	}
	pass()
	if !decommissioned()["prod-oldpool-a2"] {
		t.Fatal("the zone's next worker of a removed pool never went")
	}
}

// The scale-out of live run fu1 (EKS, 2026-12-18), through the reconciler:
// each zone's one worker is full, so each zone gets a second. Once those
// serve, still empty, none is decommissioned, ten minutes on or not:
// without it its zone has no room left. Once the sandboxes are gone, the
// scale-in goes ahead, one worker per pass.
func TestClusterKeepsTheWorkersAScaleOutAdded(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	ctx := context.Background()
	full := aerolapi.Capacity{CPUBudget: 24.3, ReservedCPU: 24, MemoryBudgetMB: 60000, ReservedMemoryMB: 24 * 1024}
	empty := aerolapi.Capacity{CPUBudget: 24.3, MemoryBudgetMB: 60000}
	serve := func(n v1.AerolNode, sandboxes int32) {
		t.Helper()
		n.Status.State, n.Status.NodeName, n.Status.Sandboxes = v1.StateServing, "m-"+n.Name, sandboxes
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
	first := nodesByRole(t, cl)[v1.RoleWorker]
	if len(first) != 3 {
		t.Fatalf("floor workers = %d, want 3", len(first))
	}
	isFirst := map[string]bool{}
	for _, n := range first {
		isFirst[n.Name] = true
		serve(n, 24)
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: full})
	}
	reconcileCluster(t, r)
	all := nodesByRole(t, cl)[v1.RoleWorker]
	if len(all) != 6 {
		t.Fatalf("workers = %d, want 3 full + 3 added", len(all))
	}
	// The fake client stores no creation time, so these workers already
	// count as made long ago and the wait after an add holds nothing here;
	// the clock is moved on anyway, so the room alone must keep them.
	r.Now = func() time.Time { return time.Now().Add(time.Hour) }
	for _, n := range all {
		if !isFirst[n.Name] {
			serve(n, 0)
			api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: empty})
		}
	}
	for pass := 0; pass < 3; pass++ {
		reconcileCluster(t, r)
	}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			t.Fatalf("%s decommissioned while its zone has no room without it", n.Name)
		}
	}

	for i := range api.members {
		api.members[i].Capacity = empty
	}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		serve(n, 0)
	}
	reconcileCluster(t, r)
	leaving := 0
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			leaving++
		}
	}
	if leaving != 1 {
		t.Fatalf("decommissioning = %d once every worker is empty, want 1 (one per pass)", leaving)
	}
}

// Live run fu2 (EKS, 2026-12-18), finding F6, through the reconciler. Two
// of three workers are decommissioned. A leaving worker does not count
// toward its zone's floor, so the same pass makes a replacement for each.
// Their pods then end, and their AerolNodes go: nothing new is made, as the
// replacements already hold their zones. The three workers fu2 saw 65 s
// later came from its own fill test: 72 sandboxes left every worker full,
// and a zone short of room gets one more, so one per zone.
func TestClusterDoesNotReplaceADecommissionedWorkerTwice(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.WorkerPools[0].MaxWorkers = 6
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	ctx := context.Background()
	room := aerolapi.Capacity{CPUBudget: 24.3, MemoryBudgetMB: 60000}
	serve := func(n v1.AerolNode) {
		t.Helper()
		n.Status.State, n.Status.NodeName = v1.StateServing, "m-"+n.Name
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: room})
	}
	perZone := func() map[string]int {
		out := map[string]int{}
		for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
			if !ended(n) && n.Annotations[v1.AnnotationDecommission] != "true" {
				out[n.Spec.Zone]++
			}
		}
		return out
	}
	first := nodesByRole(t, cl)[v1.RoleWorker]
	for _, n := range first {
		serve(n)
	}
	leaving := map[string]bool{}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		if n.Spec.Zone == "z-b" {
			continue
		}
		n.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
		if err := cl.Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		leaving[n.Name] = true
	}
	reconcileCluster(t, r)
	workers := nodesByRole(t, cl)[v1.RoleWorker]
	if len(workers) != 5 {
		t.Fatalf("workers = %d, want the 3 first and one replacement for each of the 2 leaving", len(workers))
	}
	for _, n := range workers {
		if !leaving[n.Name] && n.Status.State == "" {
			serve(n)
		}
	}
	// Their pods end: the node controller marks them Removed, then deletes
	// their AerolNodes. Neither step frees a slot the floor fills again.
	for _, n := range workers {
		if leaving[n.Name] {
			n.Status.State, n.Status.Reason = v1.StateRemoved, "its pod ended while it was being decommissioned"
			if err := cl.Status().Update(ctx, &n); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 3 {
		reconcileCluster(t, r)
	}
	if got := len(nodesByRole(t, cl)[v1.RoleWorker]); got != 5 {
		t.Fatalf("workers = %d once the leaving ones ended, want 5: no second replacement", got)
	}
	for _, n := range workers {
		if leaving[n.Name] {
			if err := cl.Delete(ctx, &n); err != nil {
				t.Fatal(err)
			}
		}
	}
	reconcileCluster(t, r)
	if got := perZone(); len(nodesByRole(t, cl)[v1.RoleWorker]) != 3 || got["z-a"] != 1 || got["z-b"] != 1 || got["z-c"] != 1 {
		t.Fatalf("serving workers by zone = %v once the leaving ones are gone, want one each and nothing new", got)
	}
	// fu2's fill: every worker full. Each zone gets one more.
	for i := range api.members {
		api.members[i].Capacity = aerolapi.Capacity{CPUBudget: 24.3, ReservedCPU: 24, MemoryBudgetMB: 60000, ReservedMemoryMB: 24 * 1024}
	}
	reconcileCluster(t, r)
	if got := perZone(); got["z-a"] != 2 || got["z-b"] != 2 || got["z-c"] != 2 {
		t.Fatalf("workers by zone = %v once full, want one more in each", got)
	}
}

// laggingCache is the manager's cache, as a reconcile reads it, and the API
// server behind it. While stale is set, a list of AerolNodes answers it
// instead of the API server's current list: the watch has not brought the
// later changes in yet. conflicts AerolCluster status writes fail as a
// newer version of the object would make them fail.
type laggingCache struct {
	api       client.WithWatch
	cache     client.WithWatch
	stale     []v1.AerolNode
	conflicts int
	// liveLists counts the AerolNode lists read past the cache; liveErr
	// fails them.
	liveLists int
	liveErr   error
}

func newLaggingCache(t *testing.T, objs ...client.Object) *laggingCache {
	t.Helper()
	l := &laggingCache{api: newFakeClient(t, objs...).(client.WithWatch)}
	l.cache = interceptor.NewClient(l.api, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if nodes, ok := list.(*v1.AerolNodeList); ok && l.stale != nil {
				nodes.Items = nil
				for _, n := range l.stale {
					nodes.Items = append(nodes.Items, *n.DeepCopy())
				}
				return nil
			}
			return cl.List(ctx, list, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if _, ok := obj.(*v1.AerolCluster); ok && l.conflicts > 0 {
				l.conflicts--
				return apierrors.NewConflict(schema.GroupResource{Group: "aerolvm.io", Resource: "aerolclusters"}, obj.GetName(),
					errors.New("the object has been modified; please apply your changes to the latest version and try again"))
			}
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	return l
}

// List is the API reader's list: past the cache, always current.
func (l *laggingCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*v1.AerolNodeList); ok {
		l.liveLists++
		if l.liveErr != nil {
			return l.liveErr
		}
	}
	return l.api.List(ctx, list, opts...)
}

func (l *laggingCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return l.api.Get(ctx, key, obj, opts...)
}

// Live run fu2 (EKS, 2026-12-18): the pass that added a worker per zone
// for a full pool lost its status write to a conflict ("the object has been
// modified", 07:12:29), and a failed reconcile is retried within
// milliseconds. If the cache has not shown that pass's new AerolNodes by
// then, the retry still sees every zone full with nothing on its way. It
// must count from the API server before it adds, or it makes each zone's
// worker again under a new name, one more machine bought per zone.
func TestClusterAddsOnceWhileTheCacheLags(t *testing.T) {
	c := bootstrapped(testCluster())
	l := newLaggingCache(t, c)
	api := newFakeAPI()
	r := &ClusterReconciler{Client: l.cache, Reader: l, Scheme: l.api.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	reconcileCluster(t, r) // the servers, the gateways and the floor's three workers
	ctx := context.Background()
	full := aerolapi.Capacity{CPUBudget: 24.3, ReservedCPU: 24, MemoryBudgetMB: 60000, ReservedMemoryMB: 24 * 1024}
	for _, n := range nodesByRole(t, l.api)[v1.RoleWorker] {
		n.Status.State, n.Status.NodeName, n.Status.Sandboxes = v1.StateServing, "m-"+n.Name, 24
		if err := l.api.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: full})
	}
	byZone := func() map[string]int {
		out := map[string]int{}
		for _, n := range nodesByRole(t, l.api)[v1.RoleWorker] {
			out[n.Spec.Zone]++
		}
		return out
	}
	stale, err := listNodes(ctx, l.api, c)
	if err != nil {
		t.Fatal(err)
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}
	l.stale, l.conflicts = stale, 1
	if _, err := r.Reconcile(ctx, req); !apierrors.IsConflict(err) {
		t.Fatalf("reconcile = %v, want the status write's conflict", err)
	}
	if got := byZone(); got["z-a"] != 2 || got["z-b"] != 2 || got["z-c"] != 2 {
		t.Fatalf("workers by zone = %v after the full pass, want one more in each", got)
	}
	reads := l.liveLists
	reconcileCluster(t, r) // the retry, on a cache that still shows none of them
	if got := byZone(); got["z-a"] != 2 || got["z-b"] != 2 || got["z-c"] != 2 {
		t.Fatalf("workers by zone = %v after the retry, want still 2 each: the retry made the new workers again", got)
	}
	if l.liveLists != reads+1 {
		t.Fatalf("lists past the cache in the retry = %d, want 1: it was about to add", l.liveLists-reads)
	}
	// The cache caught up. A pass with nothing to add reads only the cache.
	l.stale = nil
	reads = l.liveLists
	reconcileCluster(t, r)
	if l.liveLists != reads {
		t.Fatalf("a pass with nothing to add listed past the cache %d times, want 0", l.liveLists-reads)
	}
	// The new workers fill up too, so the pool wants more, but the API
	// server cannot be read: the pass fails and adds nothing, as it cannot
	// know what is already on its way.
	for _, n := range nodesByRole(t, l.api)[v1.RoleWorker] {
		if n.Status.State == "" {
			n.Status.State, n.Status.NodeName, n.Status.Sandboxes = v1.StateServing, "m-"+n.Name, 24
			if err := l.api.Status().Update(ctx, &n); err != nil {
				t.Fatal(err)
			}
			api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: full})
		}
	}
	l.liveErr = errors.New("the API server is not answering")
	if _, err := r.Reconcile(ctx, req); err == nil || !strings.Contains(err.Error(), "not answering") {
		t.Fatalf("reconcile = %v, want the failed read", err)
	}
	if got := byZone(); got["z-a"] != 2 || got["z-b"] != 2 || got["z-c"] != 2 {
		t.Fatalf("workers by zone = %v after a failed read, want nothing added", got)
	}
}

// The same retry after a pass that decommissioned a worker for scale-down:
// a cache that has not shown the mark yet, and shows a newer sandbox count
// for it, makes another worker in the zone the emptiest. Planned from the
// cache, the retry marks that one too, two leaving where scale-down takes
// one at a time. It plans again from the API server before it marks.
func TestClusterRemovesOnceWhileTheCacheLags(t *testing.T) {
	c := bootstrapped(testCluster())
	l := newLaggingCache(t, c)
	api := newFakeAPI()
	r := &ClusterReconciler{Client: l.cache, Reader: l, Scheme: l.api.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	reconcileCluster(t, r) // the floor's three workers, one per zone
	ctx := context.Background()
	for _, n := range nodesByRole(t, l.api)[v1.RoleWorker] {
		if n.Spec.Zone != "z-a" {
			continue
		}
		for _, name := range []string{"prod-general-zaone", "prod-general-zatwo"} {
			extra := *n.DeepCopy()
			extra.Name, extra.ResourceVersion, extra.Status = name, "", v1.AerolNodeStatus{}
			if err := l.api.Create(ctx, &extra); err != nil {
				t.Fatal(err)
			}
		}
	}
	sandboxes := map[string]int32{"prod-general-zaone": 0, "prod-general-zatwo": 1}
	room := aerolapi.Capacity{CPUBudget: 24.3, MemoryBudgetMB: 60000}
	for _, n := range nodesByRole(t, l.api)[v1.RoleWorker] {
		n.Status.State, n.Status.NodeName = v1.StateServing, "m-"+n.Name
		n.Status.Sandboxes = 2
		if s, ok := sandboxes[n.Name]; ok {
			n.Status.Sandboxes = s
		}
		if err := l.api.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: room})
	}
	leaving := func() []string {
		var out []string
		for _, n := range nodesByRole(t, l.api)[v1.RoleWorker] {
			if n.Annotations[v1.AnnotationDecommission] == "true" {
				out = append(out, n.Name)
			}
		}
		return out
	}
	stale, err := listNodes(ctx, l.api, c)
	if err != nil {
		t.Fatal(err)
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}
	l.conflicts = 1
	if _, err := r.Reconcile(ctx, req); !apierrors.IsConflict(err) {
		t.Fatalf("reconcile = %v, want the status write's conflict", err)
	}
	if got := leaving(); len(got) != 1 || got[0] != "prod-general-zaone" {
		t.Fatalf("leaving = %v after the scale-down pass, want the emptiest, prod-general-zaone", got)
	}
	for i := range stale {
		if stale[i].Name == "prod-general-zaone" {
			stale[i].Status.Sandboxes = 5 // a newer count, but not the mark
		}
	}
	l.stale = stale
	reads := l.liveLists
	reconcileCluster(t, r) // the retry
	if got := leaving(); len(got) != 1 {
		t.Fatalf("leaving = %v after the retry, want only prod-general-zaone: z-a decommissions one at a time", got)
	}
	if l.liveLists != reads+1 {
		t.Fatalf("lists past the cache in the retry = %d, want 1: it was about to remove", l.liveLists-reads)
	}
}

// A zone that added a worker less than scaleDownDelay ago gives none back
// by scale-down, even with room to spare without it. After the wait it
// does. The wait is timed from the AerolNode's creation.
func TestClusterScaleDownWaitsAfterAnAdd(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	ctx := context.Background()
	made := time.Now()
	var extra v1.AerolNode
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		if n.Spec.Zone == "z-a" {
			extra = *n.DeepCopy()
		}
	}
	extra.Name, extra.ResourceVersion, extra.CreationTimestamp = "prod-general-extra", "", metav1.NewTime(made)
	extra.Status = v1.AerolNodeStatus{}
	if err := cl.Create(ctx, &extra); err != nil {
		t.Fatal(err)
	}
	room := aerolapi.Capacity{CPUBudget: 24.3, MemoryBudgetMB: 60000}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		// Stored timestamps keep whole seconds.
		if n.Name == extra.Name && n.CreationTimestamp.Unix() != made.Unix() {
			t.Fatalf("creation time not kept: %v", n.CreationTimestamp)
		}
		n.Status.State, n.Status.NodeName = v1.StateServing, "m-"+n.Name
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: room})
	}
	// The zones of the workers being decommissioned.
	decommissioned := func() []string {
		var out []string
		for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
			if n.Annotations[v1.AnnotationDecommission] == "true" {
				out = append(out, n.Spec.Zone)
			}
		}
		return out
	}
	r.Now = func() time.Time { return made.Add(scaleDownDelay - time.Minute) }
	reconcileCluster(t, r)
	if got := decommissioned(); len(got) != 0 {
		t.Fatalf("decommissioned %v %s after an add, want none before %s", got, scaleDownDelay-time.Minute, scaleDownDelay)
	}
	r.Now = func() time.Time { return made.Add(scaleDownDelay + time.Minute) }
	reconcileCluster(t, r)
	if got := decommissioned(); len(got) != 1 || got[0] != "z-a" {
		t.Fatalf("decommissioning in zones %v after the wait, want one worker of z-a", got)
	}
}

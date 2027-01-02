package controller

import (
	"context"
	"fmt"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// Workers, no dummy pods (plans/kubernetes-v2-architecture.md §10.4). The
// operator reads AerolVM's own numbers (each worker's free CPU and memory)
// and keeps each pool's headroom in every zone. It adds a worker pod when a
// zone runs short; the pod fits on no machine, so Karpenter or Node Auto
// Provisioning buys one. It removes the emptiest worker, by decommission,
// when a zone has twice the room it needs and keeps the room it needs once
// that worker is gone.

// scaleDownDelay is how long a zone that added a worker gives none back by
// scale-down. Without it the room a new worker brings could be judged
// before the creates that called for it landed: clients told "full" retry
// after a wait (the SDKs honour a Retry-After of up to 30 s), so the new
// worker serves empty for a while. Cluster Autoscaler's
// scale-down-delay-after-add defaults to the same 10 minutes. It is timed
// from the AerolNode's creation, so an operator restart does not reset it;
// the time the machine takes to come up counts toward it, which a pool
// with slow machines should know (scale-down waits for nothing else while
// the worker is still starting, as a starting worker already holds it).
const scaleDownDelay = 10 * time.Minute

// zoneWorkers is one pool's workers in one zone.
type zoneWorkers struct {
	live    []v1.AerolNode // not ended, not decommissioning
	pending int            // made but not serving yet
	leaving int            // decommissioning
	// failed counts workers held by a failed preflight: still on their
	// machine, which can be fixed in place. unplaced names live workers
	// whose pod has no machine yet.
	failed   int
	unplaced []string
	// free and budget are summed over serving workers' heartbeats.
	freeCPU, budgetCPU float64
	freeMem, budgetMem int
	known              bool // some serving worker had a heartbeat
	// room is each such worker's own budget, to judge the zone without it.
	room map[string]workerRoom
	// addedRecently: a live worker here was made less than scaleDownDelay
	// ago.
	addedRecently bool
}

// workerRoom is one serving worker's budget and free room, from its
// heartbeat.
type workerRoom struct {
	cpu, freeCPU float64
	mem, freeMem int
}

func (z zoneWorkers) freeShare() float64 {
	if z.budgetCPU <= 0 || z.budgetMem <= 0 {
		return 0
	}
	return min(z.freeCPU/z.budgetCPU, float64(z.freeMem)/float64(z.budgetMem))
}

// shareWithout is the zone's free share once worker name is gone, were
// what it ran to stay in the zone: its whole budget leaves the zone, its
// load stays. A move goes to another zone when one has room
// (selectRecreationTargetIn's avoidZone), so this is the zone's worst case;
// othersKeep judges the other one. A worker whose budget is not known gives
// 0, so it is never taken away on a guess.
func (z zoneWorkers) shareWithout(name string) float64 {
	w, ok := z.room[name]
	if !ok {
		return 0
	}
	cpu, mem := z.budgetCPU-w.cpu, z.budgetMem-w.mem
	if cpu <= 0 || mem <= 0 {
		return 0
	}
	return min((z.freeCPU-w.cpu)/cpu, float64(z.freeMem-w.mem)/float64(mem))
}

// othersKeep reports whether the pool's other zones, together, still keep
// need once they take worker name's load from zone z. A decommission moves
// each sandbox out of its zone whenever another zone has room, to the
// candidate with the most room there (selectRecreationTargetIn), so a
// scale-down that only judged z could leave another zone short, and that
// zone would add a worker back: one machine out in z, one in elsewhere.
// Zones with no fresh heartbeat take nothing and are left out; with none
// left the load stays in z, which shareWithout judged.
func othersKeep(zoneOrder []string, zones map[string]*zoneWorkers, z, name string, need float64) bool {
	w := zones[z].room[name]
	var freeCPU, budgetCPU float64
	var freeMem, budgetMem int
	for _, o := range zoneOrder {
		ow := zones[o]
		if o == z || ow == nil || !ow.known {
			continue
		}
		freeCPU, budgetCPU = freeCPU+ow.freeCPU, budgetCPU+ow.budgetCPU
		freeMem, budgetMem = freeMem+ow.freeMem, budgetMem+ow.budgetMem
	}
	if budgetCPU <= 0 || budgetMem <= 0 {
		return true
	}
	usedCPU, usedMem := w.cpu-w.freeCPU, w.mem-w.freeMem
	return min((freeCPU-usedCPU)/budgetCPU, float64(freeMem-usedMem)/float64(budgetMem)) >= need
}

// ensureWorkers adds and removes worker pods for every pool. With no member
// list (the control plane did not answer), only the floor is kept.
func (r *ClusterReconciler) ensureWorkers(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode, members []aerolapi.Node, haveMembers bool) error {
	byID := map[string]aerolapi.Node{}
	for _, m := range members {
		byID[m.NodeID] = m
	}
	// The workers' chart settings (#2803): reported, and retired below in
	// roll mode. A read that fails holds no scaling: it only stops this
	// pass's retirements for them.
	wd, werr := r.workerSettings(ctx, c, nodes)
	if werr != nil {
		wd = workerDrift{}
	}
	fresh := false
	for i := range c.Spec.WorkerPools {
		pool := &c.Spec.WorkerPools[i]
		now := r.now()
		zones, total := poolWorkers(c.Spec.Zones, pool.Name, nodes, byID, now)
		want := wantedWorkers(c.Spec.Zones, pool, zones, total, haveMembers)
		if (want.adds() || want.remove != "") && !fresh {
			// A pass that adds counts again from the API server first: the
			// cache can miss the workers this controller made a moment ago.
			// A pass that made some and then lost its status write to a
			// conflict is retried within milliseconds (live, EKS, run fu2,
			// 2026-12-18: one came in the same second as a pass that added
			// a worker per zone), and the AerolNode watch may not have
			// brought them in by then. Counted from the cache, the zones
			// still read short or under their floor with nothing on its way,
			// and the retry makes each worker again: one more machine bought
			// per zone, kept at least scaleDownDelay. Worker names are
			// random, so a second create does not fail AlreadyExists as a
			// server's does. A pass that removes does the same: a retry that
			// cannot see the decommission it just marked takes the zone as
			// having none leaving and, if the emptiest worker changed
			// meanwhile, marks a second one. One read per pass that adds or
			// removes; any other pass reads only the cache.
			live, err := listNodes(ctx, r.apiReader(), c)
			if err != nil {
				return err
			}
			nodes, fresh = live, true
			zones, total = poolWorkers(c.Spec.Zones, pool.Name, nodes, byID, now)
			want = wantedWorkers(c.Spec.Zones, pool, zones, total, haveMembers)
		}
		for _, zone := range c.Spec.Zones {
			for k := 0; k < want.add[zone]; k++ {
				suffix, err := randomToken(nameSuffix)
				if err != nil {
					return err
				}
				if err := r.createNode(ctx, c, WorkerName(c.Name, pool.Name, suffix), v1.RoleWorker, pool.Name, zone); err != nil {
					return err
				}
			}
		}
		if want.remove != "" {
			if err := r.markDecommission(ctx, c, want.remove, want.why); err != nil {
				return err
			}
			continue
		}
		// Retirements, one per zone at a time and only while calm: a
		// worker whose pod runs other chart settings first, when the roll
		// may act (worker_settings.go), else the oldest machine past
		// maxMachineAge. None while the pod templates are not the spec's:
		// a worker made again would get a template the spec does not name.
		if want.calm && !wd.held {
			var cutoff *time.Time
			var births map[string]time.Time
			var age time.Duration
			if pool.MaxMachineAge != nil && pool.MaxMachineAge.Duration > 0 {
				age = pool.MaxMachineAge.Duration
				at := r.Now().Add(-age)
				cutoff, births = &at, r.machineBirths(ctx, zones)
			}
			for _, p := range retirements(c.Spec.Zones, zones, want.add, wd, births, cutoff, age) {
				if p.chart {
					// The record first, so the loop guard holds even if
					// this pass ends after the mark.
					if err := r.writeWorkerRollRecord(ctx, c, workerRollRecord{want: wd.sc.want, at: r.now()}); err != nil {
						return err
					}
				}
				if err := r.markDecommission(ctx, c, p.name, p.why); err != nil {
					return err
				}
			}
		}
	}
	return r.retireRemovedPools(ctx, c, nodes)
}

// poolWorkers counts one pool's workers by zone, with the room their
// heartbeats report, and how many count toward the pool's maximum.
func poolWorkers(zoneOrder []string, pool string, nodes []v1.AerolNode, byID map[string]aerolapi.Node, now time.Time) (map[string]*zoneWorkers, int) {
	zones := map[string]*zoneWorkers{}
	for _, z := range zoneOrder {
		zones[z] = &zoneWorkers{}
	}
	total := 0
	for _, n := range nodes {
		if n.Spec.Role != v1.RoleWorker || n.Spec.Pool != pool {
			continue
		}
		zw := zones[n.Spec.Zone]
		if zw == nil {
			zw = &zoneWorkers{}
			zones[n.Spec.Zone] = zw
		}
		if n.Status.State == v1.StateFailed && n.DeletionTimestamp == nil {
			// A worker held by a failed preflight is no capacity, but
			// its machine is still there: it counts toward the
			// maximum, so a bad node image cannot buy machines
			// without end.
			total++
			zw.failed++
		}
		if ended(n) {
			continue
		}
		total++
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			zw.leaving++
			continue
		}
		zw.live = append(zw.live, n)
		if now.Sub(n.CreationTimestamp.Time) < scaleDownDelay {
			zw.addedRecently = true
		}
		if n.Status.State != v1.StateServing {
			zw.pending++
			if n.Status.NodeName == "" {
				zw.unplaced = append(zw.unplaced, n.Name)
			}
			continue
		}
		if m, ok := byID[n.Name]; ok && !m.CapacityStale && m.Capacity.CPUBudget > 0 {
			zw.known = true
			zw.freeCPU += m.Capacity.FreeCPU()
			zw.budgetCPU += m.Capacity.CPUBudget
			zw.freeMem += m.Capacity.FreeMemoryMB()
			zw.budgetMem += m.Capacity.MemoryBudgetMB
			if zw.room == nil {
				zw.room = map[string]workerRoom{}
			}
			zw.room[n.Name] = workerRoom{cpu: m.Capacity.CPUBudget, freeCPU: m.Capacity.FreeCPU(),
				mem: m.Capacity.MemoryBudgetMB, freeMem: m.Capacity.FreeMemoryMB()}
		}
	}
	return zones, total
}

// whyPoolRemoved is the decommission reason of a worker whose pool left
// the spec.
const whyPoolRemoved = "its worker pool is no longer in the AerolCluster"

// retireRemovedPools decommissions the workers of pools no longer in the
// spec (review R6). The loop above walks the spec's pools only, so nothing
// else ever looks at them: they would keep their machines, identities and
// sandboxes forever. They leave through the usual decommission, which
// moves what it can to the pools that remain:
//
//   - a worker that never served (no pod placed, still joining, or held
//     by a failed preflight) has nothing to move and goes at once;
//   - the others go one per zone at a time, as old machines do, so the
//     moves land on pools with room and are not all at once.
func (r *ClusterReconciler) retireRemovedPools(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	leaving := map[string]bool{}
	var rest []v1.AerolNode
	for _, n := range nodes {
		if n.Spec.Role != v1.RoleWorker || poolOf(c, n.Spec.Pool) != nil || n.DeletionTimestamp != nil {
			continue
		}
		switch n.Status.State {
		case v1.StateRemoved, v1.StateDead, v1.StateSuspect:
			// On their way out already (lost), or back to serving first.
			continue
		}
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			leaving[n.Spec.Zone] = true
			continue
		}
		switch n.Status.State {
		case "", v1.StatePending, v1.StateJoining, v1.StateFailed:
			if err := r.markDecommission(ctx, c, n.Name, whyPoolRemoved); err != nil {
				return err
			}
		default:
			rest = append(rest, n)
		}
	}
	for _, n := range rest {
		if leaving[n.Spec.Zone] {
			continue
		}
		if err := r.markDecommission(ctx, c, n.Name, whyPoolRemoved); err != nil {
			return err
		}
		leaving[n.Spec.Zone] = true
	}
	return nil
}

// machineBirths maps each serving worker to when its machine joined
// Kubernetes. A machine that cannot be read is left out, so it is never
// retired by mistake.
func (r *ClusterReconciler) machineBirths(ctx context.Context, zones map[string]*zoneWorkers) map[string]time.Time {
	born := map[string]time.Time{}
	for _, zw := range zones {
		for _, n := range zw.live {
			if n.Status.State != v1.StateServing || n.Status.NodeName == "" {
				continue
			}
			var node corev1.Node
			if err := r.Get(ctx, client.ObjectKey{Name: n.Status.NodeName}, &node); err != nil {
				continue
			}
			born[n.Name] = node.CreationTimestamp.Time
		}
	}
	return born
}

// oldMachines picks, per zone, the serving worker on the oldest machine
// born before cutoff. A zone with a worker already leaving, still
// starting or being added this pass waits its turn: one retirement per
// zone at a time keeps the zone's room, and the floor adds the
// replacement on the next pass.
func oldMachines(zoneOrder []string, zones map[string]*zoneWorkers, adding map[string]int, born map[string]time.Time, cutoff time.Time) []string {
	var out []string
	for _, z := range zoneOrder {
		zw := zones[z]
		if zw == nil || zw.leaving > 0 || zw.pending > 0 || adding[z] > 0 {
			continue
		}
		pick, oldest := "", cutoff
		for _, n := range zw.live {
			if t, ok := born[n.Name]; ok && n.Status.State == v1.StateServing && t.Before(oldest) {
				pick, oldest = n.Name, t
			}
		}
		if pick != "" {
			out = append(out, pick)
		}
	}
	return out
}

// workerPlan is what one pass changes in a pool.
type workerPlan struct {
	add    map[string]int
	remove string // a worker to decommission
	why    string // why remove goes, for its decommission
	calm   bool   // members known and no zone short: old machines may retire
}

// adds reports whether the plan makes any worker.
func (p workerPlan) adds() bool {
	for _, k := range p.add {
		if k > 0 {
			return true
		}
	}
	return false
}

// Reasons a worker is decommissioned by the scaler.
const (
	whyScaleDown = "scale-down: its zone has twice the room the pool keeps free, and the pool keeps that room without it"
	whyUnplaced  = "never got a machine, and its zone has its workers and room again"
)

// floorOrder is the order the floor fills zones in: zones with no worker
// held by a failed preflight first, spec order kept. When the pool's
// maximum leaves fewer slots than zones need, a zone with nothing at all
// gets one before a zone whose worker failed in place and may come back by
// itself. Found by the rotation drill (Phase 3, run p3-drills-2): with
// minWorkers = maxWorkers = 3, a failed worker's zone took the last slot
// and another zone was left with no worker.
func floorOrder(zoneOrder []string, zones map[string]*zoneWorkers) []string {
	out := make([]string, 0, len(zoneOrder))
	for _, failedFirst := range []bool{false, true} {
		for _, z := range zoneOrder {
			if (zones[z].failed > 0) == failedFirst {
				out = append(out, z)
			}
		}
	}
	return out
}

// wantedWorkers decides one pass for a pool: the floor in every zone; one
// more worker in a zone short of room with nothing already on its way; and
// at most one decommission per pass, only when every zone is fine.
func wantedWorkers(zoneOrder []string, pool *v1.WorkerPoolSpec, zones map[string]*zoneWorkers, total int, haveMembers bool) workerPlan {
	plan := workerPlan{add: map[string]int{}}
	floor := ceilDiv(int(pool.MinWorkers), len(zoneOrder))
	need := float64(pool.HeadroomPercent+pool.ZoneLossReservePercent) / 100
	room := func() bool { return pool.MaxWorkers <= 0 || total < int(pool.MaxWorkers) }
	for _, z := range floorOrder(zoneOrder, zones) {
		zw := zones[z]
		for len(zw.live)+plan.add[z] < floor && room() {
			plan.add[z]++
			total++
		}
	}
	short := false
	for _, z := range zoneOrder {
		zw := zones[z]
		if !haveMembers || zw.pending > 0 || plan.add[z] > 0 || !zw.known {
			continue
		}
		if zw.freeShare() < need {
			short = true
			if room() {
				plan.add[z]++
				total++
			}
		}
	}
	plan.calm = haveMembers && !short
	// A worker whose pod never got a machine, in a zone whose serving
	// workers make its floor with twice the room the pool keeps free: it
	// is not needed, and it holds a slot of the pool's maximum. A failed
	// worker that came back leaves one behind (it was the failed one's
	// replacement), and without a cluster autoscaler it would wait for a
	// machine forever while its slot kept another zone empty.
	if haveMembers {
		for _, z := range zoneOrder {
			zw := zones[z]
			if len(zw.unplaced) == 0 || !zw.known || plan.add[z] > 0 {
				continue
			}
			if len(zw.live)-zw.pending >= floor && zw.freeShare() >= 2*need {
				plan.remove, plan.why = zw.unplaced[0], whyUnplaced
				return plan
			}
		}
	}
	if !plan.calm || need <= 0 {
		return plan
	}
	// Scale down: the zone with the most spare room, if it holds twice
	// what the pool keeps free, stays above its floor, added no worker in
	// the last scaleDownDelay, and the pool still keeps what it keeps free
	// once the zone's emptiest worker is gone, wherever its sandboxes go:
	// staying in the zone (shareWithout) or moving to the others
	// (othersKeep). "Twice the room" stays too: on a big zone it is the
	// gap between a removal and the add it would set off (one worker of
	// ten leaves a zone at 25% free with 16.7%, just over 15%).
	//
	// "Twice the room" alone flapped on small zones (live, EKS, run fu1,
	// 2026-12-18): one full worker per zone, so a zone short of room got a
	// second; the moment that one served, empty, the zone had half its
	// room free, twice the 15% kept, and the new worker was decommissioned
	// 1 to 5 s later, before the creates waiting for it landed. Six new
	// workers went that way in two scale-outs, each costing about a minute
	// of 503s; the other way, taking an empty worker from a zone whose
	// other worker was still full left it short, and one was added back.
	// Judged without the worker, every zone keeps the room the pool keeps
	// with the same sandboxes, so no pass adds one back.
	var best, pick string
	bestShare := 0.0
	for _, z := range zoneOrder {
		zw := zones[z]
		if !zw.known || zw.pending > 0 || zw.leaving > 0 || zw.addedRecently || len(zw.live) <= floor {
			continue
		}
		s := zw.freeShare()
		if s < 2*need || s <= bestShare {
			continue
		}
		name := emptiestServing(zw.live)
		if name == "" || zw.shareWithout(name) < need || !othersKeep(zoneOrder, zones, z, name, need) {
			continue
		}
		best, bestShare, pick = z, s, name
	}
	if best != "" {
		plan.remove, plan.why = pick, whyScaleDown
	}
	return plan
}

// emptiestServing is the serving worker with the fewest sandboxes: the
// fewest to move.
func emptiestServing(live []v1.AerolNode) string {
	cands := append([]v1.AerolNode(nil), live...)
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].Status.Sandboxes < cands[j].Status.Sandboxes })
	for _, n := range cands {
		if n.Status.State == v1.StateServing {
			return n.Name
		}
	}
	return ""
}

func ceilDiv(a, b int) int {
	if b <= 0 {
		return a
	}
	return (a + b - 1) / b
}

// markDecommission starts a worker's decommission (C9); the node controller
// carries it out.
func (r *ClusterReconciler) markDecommission(ctx context.Context, c *v1.AerolCluster, name, why string) error {
	var n v1.AerolNode
	if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: name}, &n); err != nil {
		return client.IgnoreNotFound(err)
	}
	if n.Annotations[v1.AnnotationDecommission] == "true" {
		return nil
	}
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	n.Annotations[v1.AnnotationDecommission] = "true"
	if err := r.Patch(ctx, &n, patch); err != nil {
		return err
	}
	r.event(&n, corev1.EventTypeNormal, "Decommission", fmt.Sprintf("decommission started: %s", why))
	return nil
}

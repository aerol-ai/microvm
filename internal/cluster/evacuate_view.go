package cluster

import (
	"slices"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// evacuateView is the fleet as one decommission pass's target picks read
// it (pickMoves): the members with their capacity, the drained and denied
// nodes, the pending load, and the catalogue's template holders, read
// once for the pass. Before, each pick read all of it again. At 2,000
// workers a pass whose 64 picks found no target copied the member list 64
// times, about 210 MB of garbage a pass (BenchmarkEvacuatePass).
//
// A pick reads the view and changes nothing in it but picked: each pick
// that finds a target adds its sandbox's size and runtime to that target
// (add), so the next pick of the pass sees it. Before, every pick of a
// pass saw each worker as it was when the pass began, so two picks could
// both take a worker with room for one, and the second move then failed
// on the worker's admitter or overfilled it.
//
// The view lives for one pickMoves call. The pass's moves run after all
// of its picks, and a move that lands is counted from then on in the
// FSM's unreported load (pendingLoadByNode) until the target's heartbeat
// shows it. The next pass reads that in a new view, with picked empty, so
// a move is counted once, in this pass or the next, never in both.
//
// A sandbox with sealed secrets can go only to its recipients, so its
// candidates are still read for each pick (recreationCandidates): a few
// lookups, not the fleet. The check after a snapshot pick also stays a
// fresh read of the one target picked (pickSnapshotTarget), so a
// heartbeat that came in after the view was read is still caught.
type evacuateView struct {
	members []Member
	drained map[string]bool
	denied  map[string]bool
	pending pendingLoad
	// holders is each template's catalogue holders, read the first time a
	// pick of the pass needs that template.
	holders map[string]map[string]bool
	// picked is the load of the pass's picks so far, per target.
	picked map[string]*pickedLoad
}

// pickedLoad is the load a pass's picks put on one target: the sizes
// summed, and how many of each runtime, as the FSM's unreported load
// counts a move once it lands (unreportedLoad.record).
type pickedLoad struct {
	req      capacity.Request
	runtimes map[string]int
}

// newEvacuateView reads the fleet for one pass's picks: the FSM's
// reservations, then a copy of the unreported load, then the members.
//
// The unreported load is copied, not looked up live. A peer's heartbeat
// stored during the picks clears that peer's entries in the tracker, while
// the view keeps the member's older snapshot that does not show them: read
// live, that load counted nowhere for the rest of the pass, and a later
// pick could send a second sandbox to a worker with room for one. A
// recreate move releases the source before the target admits it (moveOne),
// so the target's refusal sent the sandbox to handBackRefusedPlacement,
// which re-places it or, with no room anywhere, orphans it.
//
// The order is the opposite of the one pendingLoadByNode asks of a create
// (members first), so that a change between two reads counts a sandbox
// twice, never zero times. A heartbeat stored after the copy shows load
// the copy still has. A promote after the reservations are read is in
// them, and in the copy too when it came before the copy. Counted twice, a
// sandbox may hold a pick back for one pass; counted nowhere, a second
// sandbox went to a full worker. With the members read first, a heartbeat
// stored before the copy wiped load the view's older member did not show;
// with the copy taken first, a promote between the copy and the
// reservations was in neither. Reading the members re-reads this server's
// own admitter, which shows promotes here that the copy also holds.
// EvacuateNode re-read it at the start of the pass (heartbeatCapacity of
// the source), so only promotes here since then count twice.
func (c *Cluster) newEvacuateView() *evacuateView {
	v := &evacuateView{drained: c.fsm.drainedNodesSnapshot(), denied: c.fsm.deniedNodeSet()}
	v.pending = c.pendingLoadByNode(time.Now().Unix())
	v.pending.unreported = v.pending.unreported.frozen()
	if c.evacuateViewReadHook != nil {
		c.evacuateViewReadHook()
	}
	v.members = c.membersWithCapacity()
	return v
}

// candidates is the members p's pick scans: the view's own list, not a
// copy, or, for a sandbox with sealed secrets, its recipients read now.
func (v *evacuateView) candidates(c *Cluster, p Placement) []Member {
	if placementHasSecretHandle(p) {
		return c.recreationCandidates(p)
	}
	return v.members
}

// withTemplate is m with templateID added to its local templates when the
// catalogue names m as a holder: withCatalogueTemplateHolders for one
// member, so a pick does not copy the list to add it. m's own slice is
// never written: the copy gets a new one.
func (v *evacuateView) withTemplate(c *Cluster, m Member, templateID string) Member {
	if templateID == "" || !m.Capacity.LocalTemplateInventoryKnown || !v.holdsTemplate(c, templateID, m.NodeID) {
		return m
	}
	if slices.Contains(m.Capacity.LocalTemplateIDs, templateID) {
		return m
	}
	m.Capacity.LocalTemplateIDs = append(slices.Clone(m.Capacity.LocalTemplateIDs), templateID)
	return m
}

func (v *evacuateView) holdsTemplate(c *Cluster, templateID, nodeID string) bool {
	held, ok := v.holders[templateID]
	if !ok {
		held = map[string]bool{}
		if c != nil && c.fsm != nil {
			for _, id := range c.fsm.artifactCatalogHolders(ArtifactKindTemplate, "", templateID) {
				held[id] = true
			}
		}
		if v.holders == nil {
			v.holders = map[string]map[string]bool{}
		}
		v.holders[templateID] = held
	}
	return held[nodeID]
}

// loadOf is the load a pick adds to nodeID's capacity: pending.of, and,
// in a view, the pass's own picks on it. The runtime map may be shared and
// must not be modified.
func (v *evacuateView) loadOf(pending pendingLoad, nodeID string) (capacity.Request, map[string]int) {
	extra, byRuntime := pending.of(nodeID)
	if v == nil {
		return extra, byRuntime
	}
	pl := v.picked[nodeID]
	if pl == nil {
		return extra, byRuntime
	}
	extra.CPU += pl.req.CPU
	extra.MemoryMB += pl.req.MemoryMB
	extra.DiskGB += pl.req.DiskGB
	extra.GPUs += pl.req.GPUs
	merged := make(map[string]int, len(byRuntime)+len(pl.runtimes))
	for rt, n := range byRuntime {
		merged[rt] = n
	}
	for rt, n := range pl.runtimes {
		merged[rt] += n
	}
	return extra, merged
}

// add counts a pick of spec's sandbox on nodeID for the rest of the pass.
func (v *evacuateView) add(nodeID string, spec *models.CreateSandboxRequest) {
	if v == nil || nodeID == "" {
		return
	}
	req := capacityRequestFromSpec(spec)
	if v.picked == nil {
		v.picked = map[string]*pickedLoad{}
	}
	pl := v.picked[nodeID]
	if pl == nil {
		pl = &pickedLoad{runtimes: map[string]int{}}
		v.picked[nodeID] = pl
	}
	pl.req.CPU += req.CPU
	pl.req.MemoryMB += req.MemoryMB
	pl.req.DiskGB += req.DiskGB
	pl.req.GPUs += req.GPUs
	pl.runtimes[req.Runtime]++
}

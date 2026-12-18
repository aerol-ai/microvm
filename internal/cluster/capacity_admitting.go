package cluster

import "github.com/aerol-ai/microvm/pkg/capacity"

// A worker admits a create when it starts it, so a heartbeat requested
// during the create counts it in the worker's Reserved* totals. This server
// counts the same create on top: as its reservation in flight (the FSM's
// pending claims) until the promote, then as load the heartbeat has not
// shown (the unreported ledger) until a heartbeat requested after the
// promote. So for up to one heartbeat (5 s) the create counted twice, and in
// a burst near full that refused creates the worker had room for (F4, live
// run fu1, 2026-12-18: 60 of 72 and 86 of 96 placed, the rest 503).
//
// The worker now lists the creates it admitted lately (Snapshot.Admitting),
// each with the load it holds. Placement and the leader's admission take
// out of a node's pending load what its stored heartbeat lists: of each
// listed sandbox, at most one claim or one unreported entry on that same
// node, and on each axis at most what the list says the worker holds. Every
// listed entry is in the heartbeat's totals, so what is taken out is still
// counted there, once. A load the list does not cover stays counted twice,
// as before: never less than once.
//
// What a node holds is per sandbox ID: the admitter keeps one reservation
// an ID, and a create of an ID it holds replaces it or leaves it. So a
// listed ID and a claim of the same ID on the same node are one load there,
// even when the list is from an older lifetime of the ID.

// admittingByNode is each member's heartbeat list, nil when no member has
// one (every member of an older build, or no create in the last minute).
// It indexes rather than ranges by value: a Member is 920 bytes, and the
// copies cost a full placement over 2,000 members ~34 µs, against ~3 µs.
func admittingByNode(members []Member) map[string][]capacity.AdmittingReservation {
	var out map[string][]capacity.AdmittingReservation
	for i := range members {
		m := &members[i]
		if m.NodeID == "" || len(m.Capacity.Admitting) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string][]capacity.AdmittingReservation)
		}
		out[m.NodeID] = m.Capacity.Admitting
	}
	return out
}

// listedPart is the part of held that a listed entry says the heartbeat
// already counts: on each axis, the smaller of the two.
func listedPart(held capacity.Request, listed capacity.AdmittingReservation) capacity.Request {
	return capacity.Request{
		CPU:      min(held.CPU, listed.CPU),
		MemoryMB: min(held.MemoryMB, listed.MemoryMB),
		DiskGB:   min(held.DiskGB, listed.DiskGB),
		GPUs:     min(held.GPUs, listed.GPUs),
	}
}

// withoutLoad is load less part, never below zero on an axis.
func withoutLoad(load, part capacity.Request) capacity.Request {
	load.CPU = max(load.CPU-part.CPU, 0)
	load.MemoryMB = max(load.MemoryMB-part.MemoryMB, 0)
	load.DiskGB = max(load.DiskGB-part.DiskGB, 0)
	load.GPUs = max(load.GPUs-part.GPUs, 0)
	return load
}

// subtractAdmittedClaimsLocked takes out of load, a copy of the pending
// claims' totals read under the same lock, each live claim a node's
// heartbeat lists, and returns the IDs it used, by node. A sandbox is a
// claim or an unreported entry, and its listed entry covers one of them:
// the unreported ledger skips the IDs used here (pendingLoad.of). The
// heartbeats' lists are only read. Network-slot counts are left as they
// are: a slot pool's free count comes from another reader than the totals.
//
// It runs under the FSM read lock on every placement, so a node with no
// claim pending (most listed nodes: a create stays listed a minute, its
// claim about a second) costs one map read, and a node with one costs a
// lookup per listed entry and a slice of the few IDs a claim matched.
//
// A list holds each ID once: the worker builds it from a map keyed by ID
// (TestSnapshotListsRecentCreates). A worker that sent an ID twice could
// take out a claim twice; it could as well report lower totals, so the
// list trusts the worker no further than its totals do.
// Caller holds f.mu.
func (f *placementFSM) subtractAdmittedClaimsLocked(load map[string]capacity.Request, admitting map[string][]capacity.AdmittingReservation, now int64) map[string][]string {
	var claimed map[string][]string
	for node, list := range admitting {
		cur, pending := load[node]
		if !pending {
			continue
		}
		var used []string
		for _, r := range list {
			claim, ok := f.pendingReservationClaims[r.ID]
			if ok && claim.OwnerNodeID == node && (claim.ExpiresUnix <= 0 || now <= claim.ExpiresUnix) {
				cur = withoutLoad(cur, listedPart(claim.Request, r))
				used = append(used, r.ID)
			}
		}
		if used == nil {
			continue
		}
		load[node] = cur
		if claimed == nil {
			claimed = make(map[string][]string)
		}
		claimed[node] = used
	}
	return claimed
}

// pendingReservationLoadCovering is pendingReservationLoadByNode less the
// claims each node's heartbeat lists, and the IDs those claims used.
func (f *placementFSM) pendingReservationLoadCovering(now int64, admitting map[string][]capacity.AdmittingReservation) (map[string]capacity.Request, map[string]map[string]int, map[string][]string) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	load, runtimes := f.pendingReservationLoadByNodeLocked(now)
	return load, runtimes, f.subtractAdmittedClaimsLocked(load, admitting, now)
}

// pendingLoadCovering is pendingLoadByNode for members whose heartbeats
// placement then reads: what each one's heartbeat lists is counted there
// only. Same order rule: read members first.
func (c *Cluster) pendingLoadCovering(now int64, members []Member) pendingLoad {
	admitting := admittingByNode(members)
	reserved, runtimes, claimed := c.fsm.pendingReservationLoadCovering(now, admitting)
	load := pendingLoad{reserved: reserved, runtimes: runtimes, admitting: admitting, claimed: claimed}
	if c.capacityLeases != nil {
		load.unreported = c.capacityLeases.unreported
	}
	return load
}

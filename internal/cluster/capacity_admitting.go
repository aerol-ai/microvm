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
func admittingByNode(members []Member) map[string][]capacity.AdmittingReservation {
	var out map[string][]capacity.AdmittingReservation
	for _, m := range members {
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
// heartbeat lists. It returns what is left of each node's list, for the
// unreported ledger: a sandbox is a claim or an unreported entry, and its
// listed entry covers one of them. Network-slot counts are left as they
// are: a slot pool's free count comes from another reader than the totals.
// Caller holds f.mu.
func (f *placementFSM) subtractAdmittedClaimsLocked(load map[string]capacity.Request, admitting map[string][]capacity.AdmittingReservation, now int64) map[string][]capacity.AdmittingReservation {
	if len(admitting) == 0 {
		return nil
	}
	rest := make(map[string][]capacity.AdmittingReservation, len(admitting))
	for node, list := range admitting {
		seen := make(map[string]struct{}, len(list))
		var left []capacity.AdmittingReservation
		for _, r := range list {
			if r.ID == "" {
				continue
			}
			if _, dup := seen[r.ID]; dup {
				continue
			}
			seen[r.ID] = struct{}{}
			claim, ok := f.pendingReservationClaims[r.ID]
			if ok && claim.OwnerNodeID == node && (claim.ExpiresUnix <= 0 || now <= claim.ExpiresUnix) {
				if cur, counted := load[node]; counted {
					load[node] = withoutLoad(cur, listedPart(claim.Request, r))
				}
				continue
			}
			left = append(left, r)
		}
		if len(left) > 0 {
			rest[node] = left
		}
	}
	return rest
}

// pendingReservationLoadCovering is pendingReservationLoadByNode less the
// claims each node's heartbeat lists, and what is left of the lists.
func (f *placementFSM) pendingReservationLoadCovering(now int64, admitting map[string][]capacity.AdmittingReservation) (map[string]capacity.Request, map[string]map[string]int, map[string][]capacity.AdmittingReservation) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	load, runtimes := f.pendingReservationLoadByNodeLocked(now)
	return load, runtimes, f.subtractAdmittedClaimsLocked(load, admitting, now)
}

// pendingLoadCovering is pendingLoadByNode for members whose heartbeats
// placement then reads: what each one's heartbeat lists is counted there
// only. Same order rule: read members first.
func (c *Cluster) pendingLoadCovering(now int64, members []Member) pendingLoad {
	reserved, runtimes, rest := c.fsm.pendingReservationLoadCovering(now, admittingByNode(members))
	load := pendingLoad{reserved: reserved, runtimes: runtimes, admitting: rest}
	if c.capacityLeases != nil {
		load.unreported = c.capacityLeases.unreported
	}
	return load
}

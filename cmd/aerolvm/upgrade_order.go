package main

import (
	"sort"
	"strings"
)

// The order the leader gives a rollout's nodes (§6.2: orderRolloutNodes and
// rolloutTierOf in internal/cluster/rollout.go), for `aerolvm upgrade plan`
// and for the fake cluster the CLI tests talk to. The CLI may not import
// internal/cluster (TestDependencyGuard), so this is a copy.
// TestPlanOrderMatchesTheLeader and TestFakeRolloutWalkMatchesTheLeader run
// it over the cases internal/cluster checks the leader against
// (internal/cluster/testdata/rollout_walk_cases.json), so it cannot drift
// from the leader alone.

const (
	rolloutTierServer  = "server"
	rolloutTierIngress = "ingress"
	rolloutTierWorker  = "worker"
)

// rolloutTier is the tier the leader puts a node in. A Raft server, voter
// or not, is a server. Then a node that cannot own sandboxes but can serve
// the control plane is a server, and one that cannot own sandboxes is
// ingress. Every other node is a worker: a mixed node outside Raft too.
func rolloutTier(role string, raftServer bool) string {
	switch {
	case raftServer:
		return rolloutTierServer
	case !roleHas(role, rolloutTierWorker) && roleHas(role, rolloutTierServer):
		return rolloutTierServer
	case !roleHas(role, rolloutTierWorker):
		return rolloutTierIngress
	}
	return rolloutTierWorker
}

// roleHas says whether a node's role includes kind, as sandboxd reads a
// role: a comma-separated list, where "mixed" counts as every kind, and an
// empty role (an older build gossips none) counts as mixed.
func roleHas(role, kind string) bool {
	role = strings.TrimSpace(role)
	if role == "" {
		return true
	}
	for part := range strings.SplitSeq(role, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case kind, "mixed":
			return true
		}
	}
	return false
}

// rolloutTiers is the order the leader walks the tiers in (tickMoving): an
// upgrade goes servers, ingress, workers, but with one voter it leaves the
// server for last; a rollback goes back from the workers.
func rolloutTiers(rollback, oneVoter bool) []string {
	switch {
	case rollback:
		return []string{rolloutTierWorker, rolloutTierIngress, rolloutTierServer}
	case oneVoter:
		return []string{rolloutTierIngress, rolloutTierWorker, rolloutTierServer}
	}
	return []string{rolloutTierServer, rolloutTierIngress, rolloutTierWorker}
}

// rolloutMember is a node as the order needs it: RaftServer for its tier.
// Voter is for plan to show; the order takes the voter count from Raft.
type rolloutMember struct {
	ID, Role, Version string
	RaftServer, Voter bool
}

// rolloutPlace is a node's place in a rollout: its tier, its order (from
// 1), its worker batch (from 1; 0 for servers and ingress), and whether it
// already runs the target, which makes it done from the start.
type rolloutPlace struct {
	rolloutMember
	Tier  string
	Order int
	Batch int
	Done  bool
}

// rolloutOrder is orderRolloutNodes: in each tier the nodes by ID with the
// leader last, the tiers in rolloutTiers' upgrade order, and the workers in
// batches of batch (batchSize), the first one cut to pauseAfter. Every node
// takes a place and a batch slot, one already on the target or down too:
// the leader orders every member it knows, counts one on the target as
// done, and skips one that is down when staging starts. members must hold
// every Raft server, as the leader adds the ones gossip has dropped, but
// no deleted node. oneVoter says the Raft configuration has one voter, as
// orderRolloutNodes is told: a deleted voter Raft still lists counts.
func rolloutOrder(members []rolloutMember, leader, target, batch string, pauseAfter int, oneVoter bool) []rolloutPlace {
	byTier := map[string][]rolloutMember{}
	for _, m := range members {
		tier := rolloutTier(m.Role, m.RaftServer)
		byTier[tier] = append(byTier[tier], m)
	}
	for _, list := range byTier {
		sort.Slice(list, func(i, j int) bool {
			if (list[i].ID == leader) != (list[j].ID == leader) {
				return list[j].ID == leader
			}
			return list[i].ID < list[j].ID
		})
	}
	size := batchSize(batch, len(byTier[rolloutTierWorker]))
	first := size
	if pauseAfter > 0 && pauseAfter < first {
		first = pauseAfter
	}
	var out []rolloutPlace
	for _, tier := range rolloutTiers(false, oneVoter) {
		batchNo, inBatch := 1, 0
		for _, m := range byTier[tier] {
			p := rolloutPlace{rolloutMember: m, Tier: tier, Order: len(out) + 1, Done: m.Version == target}
			if tier == rolloutTierWorker {
				limit := size
				if batchNo == 1 {
					limit = first
				}
				if inBatch >= limit {
					batchNo, inBatch = batchNo+1, 0
				}
				p.Batch = batchNo
				inBatch++
			}
			out = append(out, p)
		}
	}
	return out
}

// rolloutPausePoint is when --pause-after pauses an upgrade in this order,
// as the leader decides it (progressBlocked, evPause): at its first look
// with pauseAfter workers done, and it looks before each restart. A worker
// already on the target is done from the start, so the pause can come
// before any restart. A down worker is skipped, which is not done. It
// returns the worker batch whose restart the pause follows, 0 for a pause
// before any restart, or -1 when there is no pause: no --pause-after, or
// fewer workers than it ever get done.
func rolloutPausePoint(places []rolloutPlace, down map[string]bool, pauseAfter int) int {
	if pauseAfter <= 0 {
		return -1
	}
	done, last := 0, 0
	restarts := map[int]int{}
	for _, p := range places {
		switch {
		case p.Tier != rolloutTierWorker:
		case p.Done:
			done++
		case !down[p.ID]:
			restarts[p.Batch]++
			last = max(last, p.Batch)
		}
	}
	if done >= pauseAfter {
		return 0
	}
	for b := 1; b <= last; b++ {
		if done += restarts[b]; done >= pauseAfter {
			return b
		}
	}
	return -1
}

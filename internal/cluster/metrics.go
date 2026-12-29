package cluster

import (
	"errors"
	"expvar"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/scaleobs"
)

var (
	raftApplyTotal     = expvar.NewInt("aerolvm_raft_apply_total")
	raftApplyInflight  = expvar.NewInt("aerolvm_raft_apply_inflight")
	raftApplyErrors    = expvar.NewMap("aerolvm_raft_apply_errors_total")
	raftApplyLastNanos = expvar.NewInt("aerolvm_raft_apply_last_nanos")
	raftApplyLatency   = scaleobs.NewDurationBuckets("aerolvm_raft_apply_latency_seconds_bucket")
	// raftApplyWaitLatency is an entry's wait from the leader appending it
	// to this replica's FSM starting it: the commit, and any queue in front
	// of the FSM. raftApplyFSMLatency is the FSM's own time on it. With
	// raftApplyLatency they split a slow apply between the log and the FSM.
	raftApplyWaitLatency  = scaleobs.NewDurationBuckets("aerolvm_raft_apply_wait_latency_seconds_bucket")
	raftApplyFSMLatency   = scaleobs.NewDurationBuckets("aerolvm_raft_apply_fsm_latency_seconds_bucket")
	raftLeaderForward     = expvar.NewInt("aerolvm_raft_leader_forward_total")
	raftLeaderForwardErrs = expvar.NewMap("aerolvm_raft_leader_forward_errors_total")
	raftLeaderForwardLast = expvar.NewInt("aerolvm_raft_leader_forward_last_nanos")
	raftLeaderForwardLat  = scaleobs.NewDurationBuckets("aerolvm_raft_leader_forward_latency_seconds_bucket")

	raftSnapshotTotal       = expvar.NewInt("aerolvm_raft_snapshot_total")
	raftSnapshotErrors      = expvar.NewMap("aerolvm_raft_snapshot_errors_total")
	raftSnapshotLastNanos   = expvar.NewInt("aerolvm_raft_snapshot_last_nanos")
	raftSnapshotLastBytes   = expvar.NewInt("aerolvm_raft_snapshot_last_bytes")
	raftSnapshotPlacements  = expvar.NewInt("aerolvm_raft_snapshot_placements_last")
	raftSnapshotLatency     = scaleobs.NewDurationBuckets("aerolvm_raft_snapshot_latency_seconds_bucket")
	raftSnapshotRestore     = expvar.NewInt("aerolvm_raft_snapshot_restore_total")
	raftSnapshotRestoreErrs = expvar.NewMap("aerolvm_raft_snapshot_restore_errors_total")
	raftSnapshotRestoreLast = expvar.NewInt("aerolvm_raft_snapshot_restore_last_nanos")

	// raftReplicaAdmissionRefused counts joins the leader refused because the
	// raft configuration is already at its replica budget. A non-zero and
	// growing value means surplus server-role nodes are running that the
	// operator has to re-role to worker or ingress.
	raftReplicaAdmissionRefused = expvar.NewInt("aerolvm_raft_replica_admission_refused_total")

	gossipMembersTotal      = expvar.NewInt("aerolvm_gossip_members_total")
	gossipMembersAlive      = expvar.NewInt("aerolvm_gossip_members_alive")
	workerLeasesTotal       = expvar.NewInt("aerolvm_worker_leases_total")
	workerLeasesAlive       = expvar.NewInt("aerolvm_worker_leases_alive")
	workerLeaseLostTotal    = expvar.NewInt("aerolvm_worker_lease_lost_total")
	workerLeaseMaxAgeNanos  = expvar.NewInt("aerolvm_worker_lease_max_age_nanos")
	workerLeaseRefreshNanos = expvar.NewInt("aerolvm_worker_lease_refresh_unix_nanos")
	// capacityLeaseOnDemandFetches counts leases the leader fetched at
	// admission because its sweep had no fresh one for the owner
	// (capacity_lease_ondemand.go). It moves after a leader change onto a
	// server that just started; steady growth means the sweep is not keeping
	// leases alive.
	capacityLeaseOnDemandFetches = expvar.NewInt("aerolvm_capacity_lease_on_demand_fetches_total")
	// raftPipelineStalls counts raft replication pipelines the stall guard
	// closed because one send was blocked past any healthy wait
	// (raft_pipeline_guard.go), per follower: exported as
	// aerolvm_raft_pipeline_stalls_total{key=<follower server id>}. Each one
	// is a follower that would otherwise have stopped receiving the log until
	// the next leader change. Per follower, so the alert can tell one
	// follower stalling again from two followers each stalling once (two
	// restarts in a rolling upgrade). Followers are raft servers only, at
	// most MaxServerTierNodes, so the label set stays small.
	raftPipelineStalls = expvar.NewMap("aerolvm_raft_pipeline_stalls_total")

	ownerForwardTotal        = expvar.NewInt("aerolvm_owner_forward_total")
	ownerForwardErrors       = expvar.NewMap("aerolvm_owner_forward_errors_total")
	ownerForwardLastNanos    = expvar.NewInt("aerolvm_owner_forward_last_nanos")
	ownerForwardLatency      = scaleobs.NewDurationBuckets("aerolvm_owner_forward_latency_seconds_bucket")
	ownerForwardStale421     = expvar.NewInt("aerolvm_owner_forward_stale_421_total")
	ownerForwardTargetMisses = expvar.NewMap("aerolvm_owner_forward_target_misses_total")

	clusterReservationsExpired = expvar.NewInt("aerolvm_cluster_reservations_expired_total")

	// Ownership replays of a local row that opPlace refused because the
	// cluster deleted that lifecycle (deleted_lifecycle.go). The service
	// checks first, so this moves only on a race with a delete.
	clusterOwnershipReplayRefused = expvar.NewInt("aerolvm_cluster_ownership_replay_refused_total")

	// Request routing (pkg/api/clusterroute.Wrap, plan PR #1000 item E3a).
	// route_requests counts per-sandbox calls a client sent to this node;
	// route_lookups counts the control-plane reads the router made, by hop
	// ("edge" = the node the client called, "owner" = the node a forward
	// reached). Summed over the fleet, lookups / requests is the number of
	// control-plane reads one routed call costs. On a worker or ingress node
	// each read is a round trip to the server tier.
	clusterRouteRequests = expvar.NewInt("aerolvm_cluster_route_requests_total")
	clusterRouteLookups  = expvar.NewMap("aerolvm_cluster_route_lookups_total")
	// Owner cache (owner_cache.go). hits: forwards routed from an entry;
	// misses: routed calls that found no usable entry; retries: hits the
	// target turned down ("not here") that the edge routed again; not_owner:
	// forwards with a route-hint token this node turned down (cache- or
	// lookup-routed); entries: entries held.
	ownerCacheHits     = expvar.NewInt("aerolvm_cluster_owner_cache_hits_total")
	ownerCacheMisses   = expvar.NewInt("aerolvm_cluster_owner_cache_misses_total")
	ownerCacheRetries  = expvar.NewInt("aerolvm_cluster_owner_cache_retries_total")
	ownerCacheNotOwner = expvar.NewInt("aerolvm_cluster_owner_cache_not_owner_total")
	ownerCacheEntries  = expvar.NewInt("aerolvm_cluster_owner_cache_entries")
	// ownerLeaseServes counts forwards the owner served from its ownership
	// lease reading without looking the sandbox up (E3b).
	ownerLeaseServes = expvar.NewInt("aerolvm_cluster_owner_lease_serves_total")
	// routeLeaderReroutes counts calls the edge routed once more from the
	// raft leader's copy (leader_lookup.go), by cause (RouteRerouteCause).
	// Each one costs a leader read and, after a "not here", a second
	// forward. A rate that keeps rising means routes are often stale, and
	// the cause says which fix would cut it (#1907): a stale owner cache, a
	// follower whose lookup trails the leader, or deletes that come right
	// after their create.
	routeLeaderReroutes = newRouteRerouteCauses()
	// routeOwnerLeaderReads counts the leader reads an owner made because
	// its own lookup named another node at an older epoch than the edge's
	// route that reached it (pkg/api/clusterroute, leaderNamesSelf). It is
	// the owner-side half of the re-route cost: one leader read each, and
	// no second forward.
	routeOwnerLeaderReads = expvar.NewInt("aerolvm_cluster_route_owner_leader_reads_total")
	// agentNotLeaderTotal counts an agent's leader calls (applies and
	// leader reads, agent_leader.go) that an orchestrator node turned away
	// with "not leader". A few after a leader change are expected; a steady
	// climb means the agent's idea of the leader is wrong (ER16).
	agentNotLeaderTotal = expvar.NewInt("aerolvm_cluster_agent_not_leader_total")
	// capacityPushes / capacityPushRefused count the capacity pushes an
	// orchestrator node stored and refused (capacity_push.go). A refusal
	// is a node that may not own sandboxes, or one this node pulls.
	capacityPushes      = expvar.NewInt("aerolvm_cluster_capacity_pushes_total")
	capacityPushRefused = expvar.NewInt("aerolvm_cluster_capacity_push_refused_total")
	// agentCapacityPushFailures counts a node's pushes to one orchestrator
	// node that got no answer it could use. Rising with no refusals on the
	// orchestrator side: the link or the gateways are the problem.
	agentCapacityPushFailures = expvar.NewInt("aerolvm_cluster_agent_capacity_push_failures_total")
	// edgeReportChanges counts edge state reports a leader took that
	// changed what it holds (edge_state.go), and edgeReportFlips the
	// changes back to the report before the last one. Every gateway sends
	// the same report, so changes stay rare; flips that keep rising mean
	// two data planes under one data-plane CA report at once (#2268).
	// edgeReportRefused counts the reports the cell refused, of every
	// kind (edge_state_link.go).
	edgeReportChanges = expvar.NewInt("aerolvm_cluster_edge_report_changes_total")
	edgeReportFlips   = expvar.NewInt("aerolvm_cluster_edge_report_flips_total")
	edgeReportRefused = expvar.NewInt("aerolvm_cluster_edge_report_refused_total")
	// agentEdgeReportFailures counts a gateway's sends of the edge state
	// report that got no answer it could use (agent_edge_report.go).
	agentEdgeReportFailures = expvar.NewInt("aerolvm_cluster_agent_edge_report_failures_total")
	// routeLeaderReadsLimited counts deletes of an id the edge's lookup did
	// not know that answered from that lookup, with no leader read, because
	// the node's budget for such reads was spent (pkg/api/clusterroute). A
	// steady rate means a client deletes many ids that do not exist.
	routeLeaderReadsLimited = expvar.NewInt("aerolvm_cluster_route_leader_reads_limited_total")

	// Restart catch-up (catch_up.go). catching_up is 1 from New until the
	// FSM applies the leader's read index; a node stuck at 1 cannot reach a
	// leader. rejects counts requests answered 503 instead of a false 404.
	clusterCatchingUp         = expvar.NewInt("aerolvm_cluster_placement_view_catching_up")
	clusterCatchUpLastNanos   = expvar.NewInt("aerolvm_cluster_catch_up_last_nanos")
	clusterNotCaughtUpRejects = expvar.NewInt("aerolvm_cluster_not_caught_up_rejects_total")

	// Failover-recreate observability. Recreate outcome used to live only in
	// logs and the in-memory recreateFailureTracker, so operators had no time
	// series for "how often does failover fire across the fleet, and how often
	// does it fail". recreate_errors feeds the
	// maxRecreateFailuresBeforeReassign escalation, so a rising error rate is
	// the leading indicator of a reassign storm. reassign covers both paths
	// that hand a placement to a new owner: the stuck-placement escalation
	// (owner_watcher.go) and the dead-owner sweep (dead_owner.go).
	clusterFailoverRecreateTotal  = expvar.NewInt("aerolvm_cluster_failover_recreate_total")
	clusterFailoverRecreateErrors = expvar.NewMap("aerolvm_cluster_failover_recreate_errors_total")
	clusterFailoverReassignTotal  = expvar.NewInt("aerolvm_cluster_failover_reassign_total")
	// recreate_waits counts recreate ticks that waited for a sandbox's
	// earlier copy to stop (models.ErrEarlierCopyPresent): not failures,
	// never reassigned, but a count that keeps rising for one sandbox is a
	// copy nothing can confirm gone (a pod on a node nobody can reach).
	clusterFailoverRecreateWaits = expvar.NewInt("aerolvm_cluster_failover_recreate_waits_total")

	schedulerDecisions        = expvar.NewMap("aerolvm_scheduler_decisions_total")
	schedulerCandidateRejects = expvar.NewMap("aerolvm_scheduler_candidate_rejects_total")
	schedulerCandidatesLast   = expvar.NewInt("aerolvm_scheduler_candidates_last")

	placementCacheRefreshTotal = expvar.NewInt("aerolvm_placement_cache_refresh_total")
	placementCacheRefreshErrs  = expvar.NewMap("aerolvm_placement_cache_refresh_errors_total")
	placementCacheLastNanos    = expvar.NewInt("aerolvm_placement_cache_refresh_last_nanos")
	placementCacheLatency      = scaleobs.NewDurationBuckets("aerolvm_placement_cache_refresh_latency_seconds_bucket")
	placementCacheSize         = expvar.NewInt("aerolvm_placement_cache_size")
	placementShardCacheEntries = expvar.NewInt("aerolvm_placement_shard_cache_entries")

	// Soft/enterprise: peer node id not present (or not Alive) in local membership.
	mtlsUnknownPeerTotal        = expvar.NewInt("aerolvm_cluster_mtls_unknown_peer_total")
	clusterMTLSCertNotAfterUnix = expvar.NewInt("aerolvm_cluster_mtls_cert_not_after_unix")
	clusterMTLSCANotAfterUnix   = expvar.NewInt("aerolvm_cluster_mtls_ca_not_after_unix")
)

// patScopeDrift counts live members whose gossiped SB_PAT_SCOPE differs
// from this node's (plans/identity-and-access.md §5.11). Any value above 0
// fires SandboxdPATScopeDrift: an owner under host scope refuses the
// drifting node's forwarded public PAT calls. 0 on a single node.
var patScopeDrift = expvar.NewInt("aerolvm_pat_scope_drift")

func recordClusterTLSExpiry(certExpiry, caExpiry time.Time) {
	if !certExpiry.IsZero() {
		clusterMTLSCertNotAfterUnix.Set(certExpiry.Unix())
	}
	if !caExpiry.IsZero() {
		clusterMTLSCANotAfterUnix.Set(caExpiry.Unix())
	}
}

// RecordMTLSUnknownPeer increments when an inbound mTLS peer id is not an
// Alive gossip member. Soft mode warns via this metric; enterprise rejects.
func RecordMTLSUnknownPeer() {
	mtlsUnknownPeerTotal.Add(1)
}

func beginRaftApply() func(error) {
	raftApplyInflight.Add(1)
	start := time.Now()
	return func(err error) {
		raftApplyInflight.Add(-1)
		elapsed := time.Since(start)
		raftApplyTotal.Add(1)
		raftApplyLastNanos.Set(elapsed.Nanoseconds())
		raftApplyLatency.Observe(elapsed)
		if err != nil {
			scaleobs.Add(raftApplyErrors, classifyClusterMetricError(err), 1)
		}
	}
}

func beginLeaderForwardApply() func(error) {
	start := time.Now()
	return func(err error) {
		elapsed := time.Since(start)
		raftLeaderForward.Add(1)
		raftLeaderForwardLast.Set(elapsed.Nanoseconds())
		raftLeaderForwardLat.Observe(elapsed)
		if err != nil {
			scaleobs.Add(raftLeaderForwardErrs, classifyClusterMetricError(err), 1)
		}
	}
}

func recordSnapshotPersist(elapsed time.Duration, bytes int64, placements int, err error) {
	raftSnapshotTotal.Add(1)
	raftSnapshotLastNanos.Set(elapsed.Nanoseconds())
	raftSnapshotLastBytes.Set(bytes)
	raftSnapshotPlacements.Set(int64(placements))
	raftSnapshotLatency.Observe(elapsed)
	if err != nil {
		scaleobs.Add(raftSnapshotErrors, classifyClusterMetricError(err), 1)
	}
}

func recordSnapshotRestore(elapsed time.Duration, err error) {
	raftSnapshotRestore.Add(1)
	raftSnapshotRestoreLast.Set(elapsed.Nanoseconds())
	if err != nil {
		scaleobs.Add(raftSnapshotRestoreErrs, classifyClusterMetricError(err), 1)
	}
}

func beginOwnerForward() func(error) {
	start := time.Now()
	return func(err error) {
		elapsed := time.Since(start)
		ownerForwardTotal.Add(1)
		ownerForwardLastNanos.Set(elapsed.Nanoseconds())
		ownerForwardLatency.Observe(elapsed)
		if err != nil {
			scaleobs.Add(ownerForwardErrors, classifyClusterMetricError(err), 1)
		}
	}
}

func RecordOwnerForwardStale() {
	ownerForwardStale421.Add(1)
}

func recordOwnerForwardTargetMiss(reason string) {
	scaleobs.Add(ownerForwardTargetMisses, reason, 1)
}

// Route hops for RecordRouteLookup.
const (
	RouteHopEdge  = "edge"
	RouteHopOwner = "owner"
)

// RecordRouteRequest counts one per-sandbox call a client sent to this node.
func RecordRouteRequest() { clusterRouteRequests.Add(1) }

// RecordRouteLookup counts one control-plane read the router made on hop.
func RecordRouteLookup(hop string) { scaleobs.Add(clusterRouteLookups, hop, 1) }

// RecordOwnerCacheHit counts one forward routed from an owner-cache entry.
func RecordOwnerCacheHit() { ownerCacheHits.Add(1) }

// RecordOwnerLeaseServe counts one forward the owner served from its lease
// reading, with no lookup (E3b).
func RecordOwnerLeaseServe() { ownerLeaseServes.Add(1) }

// RouteRerouteCause says why the edge routed a call once more from the
// leader's copy. It is the key of aerolvm_cluster_route_leader_reroutes_total.
type RouteRerouteCause string

const (
	// RerouteCacheNotHere: the node the edge's owner-cache entry named
	// turned the forward down ("not here").
	RerouteCacheNotHere RouteRerouteCause = "cache_not_here"
	// RerouteLookupNotHere: the node the edge's own lookup named turned
	// the forward down.
	RerouteLookupNotHere RouteRerouteCause = "lookup_not_here"
	// RerouteSelfNoRow: the edge's lookup named the edge itself as the
	// owner, and the edge holds no row for the sandbox.
	RerouteSelfNoRow RouteRerouteCause = "self_no_row"
	// RerouteUnknownIDDelete: the edge's lookup did not know the id a
	// delete names.
	RerouteUnknownIDDelete RouteRerouteCause = "unknown_id_delete"
)

// routeRerouteCauses lists every cause, so each key is published at 0 from
// boot: a dashboard sees the series before the first re-route, as it did
// when the counter had no key.
var routeRerouteCauses = []RouteRerouteCause{
	RerouteCacheNotHere, RerouteLookupNotHere, RerouteSelfNoRow, RerouteUnknownIDDelete,
}

func newRouteRerouteCauses() *expvar.Map {
	m := expvar.NewMap("aerolvm_cluster_route_leader_reroutes_total")
	for _, cause := range routeRerouteCauses {
		m.Add(string(cause), 0)
	}
	return m
}

// RecordRouteLeaderReroute counts one call routed again from the leader's
// copy, under its cause.
func RecordRouteLeaderReroute(cause RouteRerouteCause) {
	scaleobs.Add(routeLeaderReroutes, string(cause), 1)
}

// RecordRouteOwnerLeaderRead counts one leader read an owner made because
// its lookup and the edge's route disagreed on the owner.
func RecordRouteOwnerLeaderRead() { routeOwnerLeaderReads.Add(1) }

// RecordRouteLeaderReadLimited counts one delete answered without the leader
// read its unknown id would have cost.
func RecordRouteLeaderReadLimited() { routeLeaderReadsLimited.Add(1) }

// RecordOwnerCacheMiss counts one routed call that found no usable entry.
func RecordOwnerCacheMiss() { ownerCacheMisses.Add(1) }

// RecordOwnerCacheRetry counts one cache-routed call the target turned down
// and the edge routed again: from the leader's copy, or from a fresh lookup
// with SB_CLUSTER_ROUTE_RECHECK off.
func RecordOwnerCacheRetry() { ownerCacheRetries.Add(1) }

// RecordOwnerCacheNotOwner counts one cache-routed forward this node turned
// down because its own lookup does not say it owns the sandbox.
func RecordOwnerCacheNotOwner() { ownerCacheNotOwner.Add(1) }

func recordExpiredReservation() {
	clusterReservationsExpired.Add(1)
}

func recordOwnershipReplayRefused() {
	clusterOwnershipReplayRefused.Add(1)
}

// recordFailoverRecreate counts one attempt to re-materialize an opted-in
// sandbox on a new owner. Successful steady-state watcher no-ops are excluded;
// a placement that genuinely fails four times before escalating contributes
// four attempts and four errors, which is the shape operators want when tuning
// maxRecreateFailuresBeforeReassign.
func recordFailoverRecreate(err error) {
	clusterFailoverRecreateTotal.Add(1)
	if err != nil {
		scaleobs.Add(clusterFailoverRecreateErrors, classifyClusterMetricError(err), 1)
	}
}

// recordFailoverReassign counts one placement handed to a different owner.
// Only the leader's apply wrapper calls this after the FSM reports a changed
// placement, so follower replication and successful no-ops do not overcount.
func recordFailoverReassign() {
	clusterFailoverReassignTotal.Add(1)
}

func recordSchedulerDecision(reason string, candidates int, rejects map[string]int64) {
	scaleobs.Add(schedulerDecisions, reason, 1)
	schedulerCandidatesLast.Set(int64(candidates))
	for reason, count := range rejects {
		scaleobs.Add(schedulerCandidateRejects, reason, count)
	}
}

func recordPlacementCacheRefresh(elapsed time.Duration, size int, shardEntries int, err error) {
	placementCacheRefreshTotal.Add(1)
	placementCacheLastNanos.Set(elapsed.Nanoseconds())
	placementCacheLatency.Observe(elapsed)
	placementCacheSize.Set(int64(size))
	placementShardCacheEntries.Set(int64(shardEntries))
	if err != nil {
		scaleobs.Add(placementCacheRefreshErrs, classifyClusterMetricError(err), 1)
	}
}

func classifyClusterMetricError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrNotLeader) {
		return "not_leader"
	}
	if errors.Is(err, ErrClusterTLS) {
		return "tls"
	}
	if errors.Is(err, ErrNoPlacementTarget) {
		return "no_placement_target"
	}
	if errors.Is(err, ErrReservationConflict) {
		return "reservation_conflict"
	}
	if errors.Is(err, ErrNameConflict) {
		return "name_conflict"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "context deadline exceeded"), strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"):
		return "timeout"
	case strings.Contains(msg, "forwarding loop"):
		return "stale_owner"
	case strings.Contains(msg, "peer api url unknown"), strings.Contains(msg, "url unknown"):
		return "target_unknown"
	case strings.Contains(msg, "encode"):
		return "encode"
	case strings.Contains(msg, "decode"):
		return "decode"
	default:
		return "error"
	}
}

// maxApplyWait bounds what counts as an entry's wait: a replica replaying
// its log at start applies entries appended long ago, which is no wait.
const maxApplyWait = time.Minute

// recordFSMApply records an entry's wait and the FSM's time on it.
func recordFSMApply(appendedAt, start time.Time) {
	if !appendedAt.IsZero() {
		if wait := start.Sub(appendedAt); wait >= 0 && wait < maxApplyWait {
			raftApplyWaitLatency.Observe(wait)
		}
	}
	raftApplyFSMLatency.Observe(time.Since(start))
}

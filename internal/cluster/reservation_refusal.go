package cluster

import (
	"errors"
	"expvar"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The leader's refusals of a reservation, without the worker's name.
//
// A create's reservation names the worker the router picked, and the leader
// re-checks it there (admitReservationCommand). Its refusal reaches the
// caller, a tenant, as the API's error text, through Classify on any surface
// and clustercreate's own answers. That text used to start with "worker
// <node>", which told a tenant the names of the operator's nodes. The owner's
// call: tenants never see node names. So the text says "the chosen worker",
// and the worker, the sandbox and the rule's labels go to the leader's log,
// where an admin can still find the node. A counter by reason (below) shows
// how often each refusal happens, with no node or tenant in its labels.

// Reasons the leader refuses a reservation. They label
// aerolvm_cluster_reservation_refused_total, so the set is fixed.
const (
	reservationRefusedNodeDeleted   = "node_deleted"
	reservationRefusedNodeCordoned  = "node_cordoned"
	reservationRefusedNotAlive      = "not_alive"
	reservationRefusedNoHeartbeat   = "no_heartbeat"
	reservationRefusedPendingCap    = "pending_cap"
	reservationRefusedPlacementRule = "placement_rule"
	reservationRefusedCapacity      = "capacity"
	reservationRefusedNetworkSlots  = "network_slots"
)

// reservationRefused counts the leader's refusals of a reservation, by
// reason.
var reservationRefused = expvar.NewMap("aerolvm_cluster_reservation_refused_total")

// workerRefusal is the leader's refusal of one reservation onto one worker.
// Error() is the tenant's text, which names no worker; Unwrap gives the
// sentinel, so errors.Is, ApplyErrorStatus and Classify see what they saw
// before. The other fields are for the leader's log only.
type workerRefusal struct {
	err       error
	reason    string
	worker    string
	sandboxID string
	labels    map[string]string
}

func (r *workerRefusal) Error() string { return r.err.Error() }
func (r *workerRefusal) Unwrap() error { return r.err }

// refuseOnWorker wraps err, the tenant's text, with what the leader logs
// about reservation r.
func refuseOnWorker(reason string, r reservationCommand, labels map[string]string, err error) error {
	return &workerRefusal{err: err, reason: reason, worker: r.OwnerNodeID, sandboxID: r.SandboxID, labels: labels}
}

// pendingCapLogEverySeconds spaces out the leader's pending-cap log lines.
const pendingCapLogEverySeconds = 15

// reportReservationRefusal counts a refusal admitReservationCommand returns
// and logs the worker it was about: one Info line per refused create, like
// the API's own "capacity rejected" line for the same refusal, except the
// pending cap. That one is create backpressure, which a storm hits many
// times a second, so its lines are at most one per
// pendingCapLogEverySeconds (as the agent's logNoControlPlaneMembers is);
// the counter still counts each. Any other error, or none, is left alone.
func (c *Cluster) reportReservationRefusal(err error) {
	var r *workerRefusal
	if !errors.As(err, &r) {
		return
	}
	reservationRefused.Add(r.reason, 1)
	if c.logger == nil {
		return
	}
	if r.reason == reservationRefusedPendingCap {
		now := time.Now().Unix()
		last := c.lastPendingCapLogUnix.Load()
		if last > 0 && now-last < pendingCapLogEverySeconds {
			return
		}
		if !c.lastPendingCapLogUnix.CompareAndSwap(last, now) {
			return
		}
	}
	c.logger.Info("cluster: leader refused a reservation",
		"reason", r.reason,
		"worker", r.worker,
		"sandbox_id", r.sandboxID,
		"labels", models.FormatLabels(r.labels),
		"error", r.err)
}

// logBoundNodeRefusal logs the node a node-bound create could not be placed
// on, for the two refusals whose text no longer names it: the node holding
// the artifact is gone (ErrArtifactNodeUnavailable), or its default runtime
// is weaker than this deployment's (ErrDefaultRuntimeTooWeak). It runs on
// the node that placed the create, only when placement found no target.
func (c *Cluster) logBoundNodeRefusal(req capacity.Request, r candidateScan, err error) {
	if c == nil || c.logger == nil || req.RequiredNodeID == "" {
		return
	}
	if !errors.Is(err, ErrArtifactNodeUnavailable) && !errors.Is(err, models.ErrDefaultRuntimeTooWeak) {
		return
	}
	c.logger.Info("cluster: no placement for a create bound to one node",
		"node", req.RequiredNodeID,
		"node_default_runtime", r.requiredDefault,
		"floor", req.DefaultRuntimeFloor,
		"labels", models.FormatLabels(req.Labels),
		"error", err)
}

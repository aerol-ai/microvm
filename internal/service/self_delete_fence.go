package service

import (
	"context"
	"errors"
	"expvar"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A node the cell deleted stops its sandboxes and starts none (#2010).
//
// The cluster side decides that the cell deleted this node
// (internal/cluster/self_deleted.go) and closes its SelfDeleted channel.
// From then on, for the rest of the process:
//
//   - every create, start, wake, restart on failure, resume and failover
//     recreate on this node is refused with ErrNodeDeleted (the fence);
//   - every running sandbox is stopped, under its lifecycle lock, as a
//     system action with its own audit record (lifecycle.node_deleted_stop,
//     reason node_deleted). The stop is the manual kind, so no traffic
//     wakes it;
//   - the sweep runs again every selfDeleteSweepEvery, for a stop that
//     failed and for a create that was past the fence when it closed.
//
// Nothing is destroyed. A deny can be wrong, and its 204 means the API
// forgot the sandbox, not that its data may go: the disk and the row stay
// until the machine joins the cluster again (the existing reconcile then
// settles each row, as for any node that was cut off) or is wiped. The
// lifecycle timers (idle, age, after exit) stop too: the fence's stops
// make sandboxes look idle, and a timer would destroy them.
//
// Where a stop cannot keep the files, the node does not stop
// (stopLosesFiles): a confidential sandbox whose disk key lives only in
// its guest, and a pod-mode sandbox, whose stop deletes its pod and the
// pod's files. Those are left running and counted in
// aerolvm_cluster_self_deleted_kept_running.
//
// The fence is not written down. A restart with the old identity is
// refused by the cell again and closes the channel again within about two
// deny polls; until then the sandboxes it stopped stay stopped (a manual
// stop is never started again by the node itself).

// ErrNodeDeleted refuses a create or start on a node the cell deleted.
var ErrNodeDeleted = errors.New("this node was deleted from the cluster (aerolvm delete node), so it runs no sandboxes; join the machine again to use it")

const (
	// statusReasonNodeDeleted is a sandbox stopped because the cell
	// deleted its node.
	statusReasonNodeDeleted = "node_deleted"
	// systemActionNodeDeletedStop is that stop's audit record.
	systemActionNodeDeletedStop = "lifecycle.node_deleted_stop"
	// selfDeleteSweepEvery is how often the sweep runs again after the
	// first one.
	selfDeleteSweepEvery = 30 * time.Second
)

var (
	// selfDeleteStops counts the sweep's stops: stopped, failed.
	selfDeleteStops = expvar.NewMap("aerolvm_cluster_self_deleted_stops_total")
	// selfDeleteKeptRunning is the sandboxes the last sweep left running
	// because a stop would lose their files (stopLosesFiles).
	selfDeleteKeptRunning = expvar.NewInt("aerolvm_cluster_self_deleted_kept_running")
)

// selfDeleteFence is the service's half. The zero value fences nothing.
type selfDeleteFence struct {
	deleted atomic.Bool
	started atomic.Bool
	// kept is the last sweep's kept-running count, for its log line.
	kept atomic.Int64
}

// StartSelfDeleteFence waits for the cluster to say the cell deleted this
// node, then fences it and stops its sandboxes. A no-op outside cluster
// mode, and on a cluster client that cannot be deleted (Noop).
func (s *Service) StartSelfDeleteFence(ctx context.Context) {
	if !s.cfg.EnableCluster {
		return
	}
	n, ok := s.Cluster().(cluster.SelfDeleteNotifier)
	if !ok || !s.selfDelete.started.CompareAndSwap(false, true) {
		return
	}
	deleted := n.SelfDeleted()
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-deleted:
		}
		s.selfDelete.deleted.Store(true)
		s.logger.Error("cluster: this node was deleted; refusing creates and starts, and stopping its sandboxes. Their disks and records are kept")
		s.sweepSelfDeleted(ctx)
		s.startPeriodic(ctx, selfDeleteSweepEvery, selfDeleteSweepEvery, s.sweepSelfDeleted)
	}()
}

// sweepSelfDeleted stops every running sandbox on this node, once the
// fence is up.
func (s *Service) sweepSelfDeleted(ctx context.Context) {
	if !s.selfDelete.deleted.Load() {
		return
	}
	ctx = withAuditSubsystem(ctx, auditSubsystemLifecycle)
	rows, err := s.store.List(ctx)
	if err != nil {
		s.logger.Warn("cluster: deleted node: list sandboxes failed; the next sweep tries again", "error", err)
		return
	}
	var kept int64
	for _, sb := range rows {
		if sb == nil || sb.Status == models.SandboxStatusDestroyed {
			continue
		}
		// A sandbox down and waiting to be started again on failure would
		// only be refused by the fence when its timer fires.
		s.cancelRestartTimer(sb.ID)
		if sb.Status != models.SandboxStatusStarted {
			continue
		}
		if s.stopLosesFiles(sb) {
			kept++
			continue
		}
		done := s.beginSystemActionReason(ctx, sb.ID, systemActionNodeDeletedStop, statusReasonNodeDeleted)
		_, err := s.stopSandboxForReason(ctx, sb.ID, stopModeManual, statusReasonNodeDeleted)
		done(err)
		if err != nil {
			selfDeleteStops.Add("failed", 1)
			s.logger.Warn("cluster: deleted node: stop failed; the next sweep tries again", "sandbox_id", sb.ID, "error", err)
			continue
		}
		selfDeleteStops.Add("stopped", 1)
		s.logger.Info("cluster: deleted node: stopped sandbox", "sandbox_id", sb.ID)
	}
	selfDeleteKeptRunning.Set(kept)
	if s.selfDelete.kept.Swap(kept) != kept && kept > 0 {
		s.logger.Warn("cluster: deleted node: left sandboxes running because a stop would lose their files (confidential sandboxes whose disk key lives only in the guest, and pod-mode sandboxes). Save what they hold, then stop the machine", "sandboxes", kept)
	}
}

// stopLosesFiles reports whether stopping sb would lose its files, so the
// fence leaves it running: a confidential sandbox whose disk key lives
// only in its guest (confidentialStopsOff), and a pod-mode sandbox, whose
// stop deletes its pod with the pod's files (kubepod Driver.Stop).
func (s *Service) stopLosesFiles(sb *models.Sandbox) bool {
	return models.SandboxEngine(sb) == models.ContainerEngineKubepod || s.confidentialStopsOff(sb)
}

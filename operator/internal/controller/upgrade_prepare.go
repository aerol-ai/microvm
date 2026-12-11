package controller

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The upgrade pre-step (plans/firecracker-v1.18-kvm.md §4.3), as the
// operator drives it: before swapAgent restarts a node's agent on a new
// version, the node starts and stops each stopped KVM sandbox whose stop
// did not flush its disks, while the old Firecracker is still there. It
// never holds a swap for good: the run's end, a node or server from before
// the route (404), any other refusal, or a run past its budget lets the
// swap go, and what the node did not reach boots fresh after it (D13).
//
// Before the pull, not after it: a pull pod is deleted once it is done,
// and one the swap does not follow at once is made again on the next pass.
// The run need not be fresh at the swap: a stop the running sandboxd makes
// after it syncs its disks (A3).
//
// No state of its own: the op is the version, so every pass finds the same
// run on the node, running or done, and starts no other. A done run is
// never run again for the rest it left: the budget bounds the wait once.

// upgradePrepareGrace is how long past its budget a run may go before the
// swap stops waiting for it: the sandbox in hand when the budget ends is
// still stopped again.
const upgradePrepareGrace = 2 * time.Minute

// upgradePrepareOp is the pre-step's op for a swap to version: a version
// with a character the op pattern refuses (a build's "+") has it as "-".
func upgradePrepareOp(version string) string {
	op := []byte("swap-" + version)
	for i, b := range op {
		ok := b == '.' || b == '_' || b == '-' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !ok {
			op[i] = '-'
		}
	}
	return string(op[:min(len(op), 64)])
}

// upgradePrepare runs node n's pre-step before its swap to version, and
// reports whether the swap waits for it. A node with nothing to flush
// answers done in its first call, so it costs two admin API calls: the
// read, and the call that starts the run.
func (r *NodeReconciler) upgradePrepare(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod, version string, api AerolAPI) bool {
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if n.Spec.Role == v1.RoleGateway || i < 0 || pod.Spec.Containers[i].Image == ReleaseImage(c.Spec.Images.Registry, "aerolvm", version) {
		// A gateway runs no sandboxes; nothing to swap is nothing to wait for.
		return false
	}
	op := upgradePrepareOp(version)
	// Read first. A run of this op that is running or done is the answer,
	// a done one that left sandboxes too: a POST of its op would start a
	// new run for those (Unfinished), and every pass would hold the swap
	// for one more budget. Asked only when the node has no run of this op
	// (none yet, another op's, or a read that failed).
	st, err := api.UpgradePrepareStatus(ctx, n.Name)
	if err != nil || st.Op != op {
		st, err = api.UpgradePrepare(ctx, n.Name, upgradewire.UpgradePrepareRequest{Op: op})
	}
	switch {
	case aerolapi.IsStatus(err, http.StatusNotFound):
		return false
	case err != nil:
		r.prepareEvent(n, corev1.EventTypeWarning, "UpgradePrepareSkipped",
			fmt.Sprintf("could not ask the node to flush its stopped sandboxes before the agent restarts (%v); restarting it: a stopped sandbox it did not flush starts fresh from its disks", err))
		return false
	case st.State == upgradewire.PrepareDone:
		if st.Found > 0 || st.RunError != "" {
			r.prepareEvent(n, corev1.EventTypeNormal, "UpgradePrepared", "before the agent restarts: "+st.Summary())
		}
		return false
	}
	budget, err := time.ParseDuration(st.Budget)
	if err != nil {
		budget = upgradewire.DefaultUpgradePrepareBudget
	}
	if end := st.StartedAt.Add(budget + upgradePrepareGrace); !r.now().Before(end) {
		r.prepareEvent(n, corev1.EventTypeWarning, "UpgradePrepareSkipped",
			fmt.Sprintf("the node's upgrade pre-step %s still runs %s after its %s budget (%s); restarting the agent, which stops it", st.Op, upgradePrepareGrace, budget, st.Summary()))
		return false
	}
	r.prepareEvent(n, corev1.EventTypeNormal, "UpgradePrepare",
		fmt.Sprintf("starting and stopping %d stopped sandboxes whose disks were not flushed, before the agent restarts (op %s, budget %s)", st.Found, st.Op, budget))
	log.FromContext(ctx).V(1).Info("upgrade pre-step running", "node", n.Name, "op", st.Op, "current", st.Current)
	return true
}

func (r *NodeReconciler) prepareEvent(n *v1.AerolNode, kind, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(n, kind, reason, strings.TrimSpace(msg))
	}
}

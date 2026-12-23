package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Upgrades on Kubernetes (plans/kubernetes-v2-architecture.md §13; C13).
// AerolCluster.spec.version is the one place that sets the version (eng
// review D6). When it moves, the operator starts AerolVM's own rollout with
// source "images": the leader walks the nodes in its order, with its
// pacing, canary pause and finalize, and marks each node's turn. The
// operator is that node's hands: it swaps the node's agent image and the
// leader marks the node done once it reports the new version. Lowering
// spec.version during or after an upgrade is a rollback.

// rolloutActive reports a rollout that is walking or holding nodes.
func rolloutActive(state string) bool {
	switch state {
	case upgradewire.StateStaging, upgradewire.StateRunning, upgradewire.StatePaused, upgradewire.StateRollingBack, upgradewire.StateFinalizing:
		return true
	}
	return false
}

// rolloutVersion is where a rollout takes its nodes: the target, or the
// previous version while it rolls back.
func rolloutVersion(ro *upgradewire.Rollout) string {
	if ro.Direction == upgradewire.DirectionRollback {
		return ro.PreviousVersion
	}
	return ro.TargetVersion
}

// reconcileUpgrade starts, carries out or rolls back the rollout that
// takes the cluster to spec.version.
func (r *ClusterReconciler) reconcileUpgrade(ctx context.Context, c *v1.AerolCluster, api AerolAPI, nodes []v1.AerolNode) error {
	ro, err := api.Rollout(ctx)
	if err != nil {
		return err
	}
	if ro != nil {
		c.Status.Rollout = &v1.RolloutStatus{ID: ro.ID, State: ro.State, Target: rolloutVersion(ro)}
	}
	want := c.Spec.Version
	// A remote cell's rollouts are started and rolled back on the cell's
	// side only; this side follows them whatever spec.version says, or a
	// customer's operator still on the old version would roll back
	// Aerol's upgrade (plan Phase 7 item 1, "one rollout driver", ER19).
	remote := remoteOrchestrator(c) != nil
	if ro != nil && rolloutActive(ro.State) {
		switch {
		case rolloutVersion(ro) == want, remote:
			return r.carryOut(ctx, ro, nodes)
		case ro.Direction == upgradewire.DirectionUpgrade && ro.PreviousVersion == want:
			r.event(c, corev1.EventTypeNormal, "Rollback", fmt.Sprintf("spec.version is back to %s: rolling back", want))
			return api.Rollback(ctx)
		default:
			r.event(c, corev1.EventTypeWarning, "VersionWaits", fmt.Sprintf("spec.version %s waits for the rollout to %s to end", want, rolloutVersion(ro)))
			return nil
		}
	}
	running := c.Status.Version
	if running == "" || running == want {
		return nil
	}
	if ro != nil && ro.State == upgradewire.StateDone && (rolloutVersion(ro) == want || remote) {
		// Done but some node still reports the old version (it joined or
		// was replaced meanwhile): its own pod gets the new image, below.
		return r.carryOut(ctx, ro, nodes)
	}
	if ro != nil && ro.State == upgradewire.StateFinalized && ro.TargetVersion == want {
		// Finalized at want, yet status.version (one version on every node
		// not ended) still says the old one: a node not ended runs it. The
		// leader answers an apply to its finalized rollout's own target
		// with a no-op (rolloutCommandTable in internal/cluster), so the
		// apply here changed nothing and only sent "upgrading from" at
		// every pass. Live run fu2: two decommissioning workers on v0.7.12
		// took 7 minutes to end after the finalize; the operator made 72
		// no-op applies in them, each with an "Upgrade" event.
		r.warnVersionBehind(c, ro, nodes)
		return nil
	}
	if remote {
		r.warnRemoteVersion(c, want)
		return nil
	}
	if r.Pins != nil && pinsDigests(c) {
		if rec := releaseRecord(c, want); rec == nil || !r.Pins.recordUsable(c, rec) {
			// Fail closed (releaseimages.go): no rollout to images the
			// operator has not pinned by digest. Nothing has moved yet.
			r.event(c, corev1.EventTypeWarning, "UpgradeNotStarted", fmt.Sprintf("the upgrade from %s to %s waits until %s's release images are pinned by digest (condition %s)", running, want, want, CondImagesPinned))
			return nil
		}
	}
	if _, err = api.ApplyImages(ctx, want, upgradewire.ApplyRequest{Batch: "1", NodeTimeout: "15m"}); err != nil {
		// Say so where kubectl describe shows it. A leader that refuses (a
		// v0.7.2 one refused every images rollout) otherwise left only an
		// info line in this log, beside an "upgrading" event at each retry.
		r.event(c, corev1.EventTypeWarning, "UpgradeNotStarted", fmt.Sprintf("the upgrade from %s to %s did not start: %v", running, want, err))
		return err
	}
	r.event(c, corev1.EventTypeNormal, "Upgrade", fmt.Sprintf("upgrading from %s to %s", running, want))
	return nil
}

// versionBehindShown caps the nodes a VersionBehind event names: a big
// cluster's event stays short.
const versionBehindShown = 10

// warnVersionBehind names, in one Warning, the nodes that hold
// status.version behind a finalized rollout: nothing more is applied for
// them, so the lag is otherwise silent. Once per rollout and set of nodes,
// not per pass; kept in memory, so an operator restart says it once more.
func (r *ClusterReconciler) warnVersionBehind(c *v1.AerolCluster, ro *upgradewire.Rollout, nodes []v1.AerolNode) {
	var behind []string
	for _, n := range nodes {
		if !ended(n) && n.Status.Version != "" && n.Status.Version != ro.TargetVersion {
			behind = append(behind, n.Name+" ("+n.Status.Version+")")
		}
	}
	if len(behind) == 0 {
		return
	}
	sort.Strings(behind)
	if !r.firstTime(c, ro.ID+"\x00"+strings.Join(behind, ",")) {
		return
	}
	more := ""
	if len(behind) > versionBehindShown {
		more = fmt.Sprintf(" and %d more", len(behind)-versionBehindShown)
		behind = behind[:versionBehindShown]
	}
	r.event(c, corev1.EventTypeWarning, "VersionBehind", fmt.Sprintf("the rollout to %s is finalized; status.version stays %s while these nodes report another version: %s%s",
		ro.TargetVersion, c.Status.Version, strings.Join(behind, ", "), more))
}

// firstTime reports whether key is new for c's last warning: a warning
// is said once per state, not once per pass. Kept in memory, so an
// operator restart says it once more.
func (r *ClusterReconciler) firstTime(c *v1.AerolCluster, key string) bool {
	r.lagMu.Lock()
	defer r.lagMu.Unlock()
	if r.lagWarned[c.UID] == key {
		return false
	}
	if r.lagWarned == nil {
		r.lagWarned = map[types.UID]string{}
	}
	r.lagWarned[c.UID] = key
	return true
}

// carryOut marks each node whose turn the leader marked: the node
// controller swaps its agent image to the version.
func (r *ClusterReconciler) carryOut(ctx context.Context, ro *upgradewire.Rollout, nodes []v1.AerolNode) error {
	version := rolloutVersion(ro)
	byName := map[string]*v1.AerolNode{}
	for i := range nodes {
		byName[nodes[i].Name] = &nodes[i]
	}
	for _, rn := range ro.Nodes {
		n := byName[rn.NodeID]
		if n == nil || !rn.Operator || rn.State != upgradewire.NodeUpgrading {
			continue
		}
		if n.Annotations[AnnotationAgentVersion] == version {
			continue
		}
		patch := client.MergeFrom(n.DeepCopy())
		if n.Annotations == nil {
			n.Annotations = map[string]string{}
		}
		n.Annotations[AnnotationAgentVersion] = version
		if err := r.Patch(ctx, n, patch); err != nil {
			return err
		}
		r.event(n, corev1.EventTypeNormal, "Upgrading", "its turn: agent to "+version)
	}
	return nil
}

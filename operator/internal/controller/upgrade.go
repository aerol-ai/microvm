package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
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

// statusScope is a rollout's scope as status.rollout shows it: "all" for a
// rollout of every node, whose scope the leader leaves empty.
func statusScope(scope string) string {
	if scope == upgradewire.ScopeAll {
		return v1.RolloutScopeAll
	}
	return scope
}

// reconcileUpgrade starts, carries out or rolls back the rollout that
// takes the cluster to spec.version.
func (r *ClusterReconciler) reconcileUpgrade(ctx context.Context, c *v1.AerolCluster, api AerolAPI, nodes []v1.AerolNode) error {
	defer publishRolloutRetries(c)
	ro, err := api.Rollout(ctx)
	if err != nil {
		return err
	}
	if controlOnly(c) && ro != nil && ro.ActiveFSMOpsVersion >= upgradewire.ScopeFSMOpsVersion {
		// The rollout read carries the version too: once the first
		// rollout of every node is finalized, the condition says so now,
		// not at the next upgrade.
		r.scopesSupported(c, ro.ActiveFSMOpsVersion)
	}
	// A remote cell's rollouts are started and rolled back on the cell's
	// side only; this side follows them whatever spec.version says, or a
	// customer's operator still on the old version would roll back
	// Aerol's upgrade (plan Phase 7 item 1, "one rollout driver", ER19).
	remote := remoteOrchestrator(c) != nil
	if remote {
		// Before the servers-only read is dropped below: it carries the
		// cell's record of this operator's release too.
		r.reportOperatorVersion(ctx, c, api, ro)
	}
	if remote && ro != nil && ro.Scope == upgradewire.ScopeServers {
		// Aerol's servers-only rollout: no node of this side is in it,
		// and its target is not this data plane's version. Read as a
		// rollout, it would become the version a new or replaced node
		// here takes (newNodeVersion), past the customer's own window.
		ro = nil
	}
	if ro != nil {
		c.Status.Rollout = &v1.RolloutStatus{ID: ro.ID, State: ro.State, Target: rolloutVersion(ro), Scope: statusScope(ro.Scope)}
	}
	want := c.Spec.Version
	settleRolloutRetry(c, ro)
	restart, err := r.restartAsked(ctx, c, ro, remote)
	if err != nil {
		return err
	}
	if ro != nil && rolloutActive(ro.State) {
		r.releaseHold(c, ro)
		switch {
		case rolloutVersion(ro) == want, remote:
			return r.carryOut(ctx, ro, nodes)
		case ro.Direction == upgradewire.DirectionUpgrade && ro.PreviousVersion == want && ro.Scope != upgradewire.ScopeDataPlane:
			// This operator starts only servers-only or whole rollouts. A
			// data-plane rollout is the fleet manager's, in the customer's
			// window; its previous version is the data plane's, not one
			// spec.version went back to.
			r.event(c, corev1.EventTypeNormal, "Rollback", fmt.Sprintf("spec.version is back to %s: rolling back", want))
			return api.Rollback(ctx)
		default:
			r.event(c, corev1.EventTypeWarning, "VersionWaits", fmt.Sprintf("spec.version %s waits for the rollout to %s to end", want, rolloutVersion(ro)))
			return nil
		}
	}
	// A stopped or failed rollout first, before status.version is read:
	// it keeps the last version every node ran, so mid-rollout it still
	// says the version spec.version goes back to for a rollback.
	plan := endedPlan{}
	if !remote {
		plan = r.planEnded(c, ro, want, restart)
		if plan.kind == endedHold {
			return nil
		}
	}
	r.releaseHold(c, ro)
	if plan.kind == endedRollback {
		// No pins check, as for a rollback during a rollout: the previous
		// version's images are the ones the nodes ran.
		return r.rollBackEnded(ctx, c, api, ro, plan, want)
	}
	running := c.Status.Version
	if plan.kind == endedNone && (running == "" || running == want) {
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
	req := upgradewire.ApplyRequest{Batch: "1", NodeTimeout: "15m"}
	if controlOnly(c) {
		// Aerol's side of a managed cell moves its servers only. The
		// customer's data plane moves in its own window, when Aerol's
		// fleet manager starts the data-plane rollout (plan Phase 7 item
		// 1, R1).
		req.Scope = upgradewire.ScopeServers
		// A trial runs one server: no majority stays up while it restarts,
		// and the leader refuses a rollout of one voter without
		// allow_downtime (buildRollout's needs_allow_downtime), so a trial
		// would never upgrade. The trial took that downtime when it chose
		// one server: creates get 503 while it restarts, and running
		// sandboxes keep running. A paid cell never sends it.
		req.AllowDowntime = trialOf(c) != nil
		// The leader holds no release.json for an images rollout, so this
		// is the only floor it checks the data plane against, and it
		// refuses a servers-only rollout without one. The field is named
		// here: the leader's refusal reaches an event as one line, with
		// no hint. Nothing has moved yet.
		req.UpgradeFromMin = c.Spec.Orchestrator.ControlOnly.UpgradeFromMin
		if req.UpgradeFromMin == "" {
			r.event(c, corev1.EventTypeWarning, "UpgradeNotStarted", fmt.Sprintf("the upgrade from %s to %s waits for spec.orchestrator.controlOnly.upgradeFromMin: %s's upgrade_from_min from its release.json, the oldest release its servers run beside. The leader refuses an upgrade of the servers only without it", running, want, want))
			return nil
		}
		if ok, err := r.serversOnlyReady(ctx, c, api, running, want); !ok {
			return err
		}
	}
	if plan.kind == endedNone {
		// Start a rollout, or answer the live one; never restart one a
		// person stopped or one that failed since this pass read it
		// (#2356). A leader from before the field ignores it, and the
		// plan above already sends that leader nothing for them.
		req.StartOnly = true
		if ro != nil && ro.State == upgradewire.StateRolledBack && ro.TargetVersion == want && ro.Scope == applyScope(c) {
			// spec.version went back, the rollback ended, and a person set
			// spec.version up again: their retry of the rollout.
			req.RetryOf = ro.ID
		}
	}
	if plan.restart {
		if err := r.dropRestart(ctx, c); err != nil {
			return err
		}
	}
	if _, err := api.ApplyImages(ctx, want, req); err != nil {
		if plan.kind == endedNone && aerolapi.IsCode(err, upgradewire.ErrCodeRolloutEnded) {
			// A person stopped the rollout, or it failed, after this pass
			// read it: the next pass reads it and holds it. Not a failed
			// step.
			r.event(c, corev1.EventTypeWarning, "UpgradeNotStarted", fmt.Sprintf("the upgrade from %s to %s did not start: the rollout ended after the operator read it, and the operator does not restart it: %v", running, want, err))
			return nil
		}
		// Say so where kubectl describe shows it. A leader that refuses (a
		// v0.7.2 one refused every images rollout) otherwise left only an
		// info line in this log, beside an "upgrading" event at each retry.
		r.endedNotSent(c, ro, plan, err)
		r.event(c, corev1.EventTypeWarning, "UpgradeNotStarted", fmt.Sprintf("the upgrade from %s to %s did not start: %v", running, want, err))
		return err
	}
	if plan.retry || plan.restart {
		r.endedSent(c, ro, plan)
		return nil
	}
	r.event(c, corev1.EventTypeNormal, "Upgrade", fmt.Sprintf("upgrading from %s to %s", running, want))
	return nil
}

// rollBackEnded sends Rollback for this operator's stopped or failed
// rollout: spec.version went back to where it came from, or a retry or a
// person's restart of a failed rollback.
func (r *ClusterReconciler) rollBackEnded(ctx context.Context, c *v1.AerolCluster, api AerolAPI, ro *upgradewire.Rollout, plan endedPlan, want string) error {
	if plan.restart {
		if err := r.dropRestart(ctx, c); err != nil {
			return err
		}
	}
	if !plan.retry && !plan.restart {
		r.event(c, corev1.EventTypeNormal, "Rollback", fmt.Sprintf("spec.version is back to %s: rolling back %s, which is %s", want, rolloutName(ro), ro.State))
	}
	if err := api.Rollback(ctx); err != nil {
		r.endedNotSent(c, ro, plan, err)
		r.event(c, corev1.EventTypeWarning, "RollbackNotStarted", fmt.Sprintf("the rollback to %s did not start: %v", want, err))
		return err
	}
	if !plan.retry {
		// A rollback in place of the retries: their count is not its.
		c.Status.RolloutRetry = nil
	}
	r.endedSent(c, ro, plan)
	return nil
}

// CondServersOnlyUpgrade says whether a control-only cell's orchestrator
// takes a servers-only rollout: True from upgradewire.ScopeFSMOpsVersion,
// False below it or while the version cannot be read. While it is False
// this operator starts no upgrade.
const CondServersOnlyUpgrade = "ServersOnlyUpgrade"

// serversOnlyReady checks, before a servers-only apply, that the cell's
// active cluster version has scopes, and sets CondServersOnlyUpgrade. It
// never falls back to a rollout of every node: that would move the
// customer's data plane outside its window. A leader with scopes refuses
// a scope below the version, but one from before scopes drops the field
// and moves every node, so the version is read first. Below it, the cell
// takes one rollout of every node in the customer's window, started by
// Aerol's fleet manager; its finalize turns scopes on. A read that fails
// is an error: the step retries it.
func (r *ClusterReconciler) serversOnlyReady(ctx context.Context, c *v1.AerolCluster, api AerolAPI, running, want string) (bool, error) {
	fv, err := api.ActiveFSMOpsVersion(ctx)
	var why string
	switch {
	case err != nil:
		why = "reading the cell's cluster version failed: " + err.Error()
		r.setCondition(c, CondServersOnlyUpgrade, metav1.ConditionFalse, "ClusterVersionUnread", why)
	case fv < upgradewire.ScopeFSMOpsVersion:
		why = fmt.Sprintf("the orchestrator is too old for a servers-only rollout: the cell's cluster version is %d and it needs %d. "+
			"Start one rollout of every node first, in the customer's window (a rollout with no scope); its finalize turns servers-only rollouts on", fv, upgradewire.ScopeFSMOpsVersion)
		r.setCondition(c, CondServersOnlyUpgrade, metav1.ConditionFalse, "ClusterVersionTooOld", why)
	default:
		r.scopesSupported(c, fv)
		return true, nil
	}
	r.event(c, corev1.EventTypeWarning, "UpgradeNotStarted", fmt.Sprintf("the upgrade from %s to %s waits: %s (condition %s)", running, want, why, CondServersOnlyUpgrade))
	return false, err
}

func (r *ClusterReconciler) scopesSupported(c *v1.AerolCluster, fv int) {
	r.setCondition(c, CondServersOnlyUpgrade, metav1.ConditionTrue, "Supported", fmt.Sprintf("the cell's cluster version %d takes servers-only rollouts", fv))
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

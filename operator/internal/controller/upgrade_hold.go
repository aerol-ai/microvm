package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// A person's stop holds, and a failed rollout is retried after a wait that
// grows (issue #2385). Before, the operator sent its apply at every pass
// while status.version was below spec.version. The leader answers an
// apply to a stopped or failed rollout's own target with a restage
// (rolloutCommandTable in internal/cluster), so `aerolvm upgrade stop`
// lasted until the next pass, 30 seconds at most, and a failed rollout was
// restaged at every pass.
//
// Now the operator decides from the rollout it read, for its own rollout:
// one of the scope it starts (every node, or the servers on a control-only
// cell). A rollout of another scope is the leader's to answer, as before,
// and a remote cell sends no apply at all (warnRemoteVersion).
//   - Stopped, to spec.version: nothing is sent, whatever
//     spec.upgrade.retryFailed says. It goes on only when a person names
//     it in AnnotationRestartRollout.
//   - Failed, to spec.version: retried after rolloutRetryWait when
//     spec.upgrade.retryFailed is true (the default), held when false.
//   - Stopped or failed, and spec.version set back to where it came from:
//     a rollback, as during a rollout.
//   - Every other apply sets start_only (#2356): if a person stops a
//     rollout after this pass read it, the leader refuses to restart it.
//
// The decision rests on the operator's own read, not on start_only, so a
// stop holds on a leader from before start_only (v0.7.14) too: the
// operator sends that leader no apply for a stopped rollout.

// AnnotationRestartRollout restarts the operator's own stopped or failed
// rollout to spec.version once. Its value is the rollout's id, as
// status.rollout.id shows it. The operator removes the annotation, then
// sends one apply without start_only (a rollback again, for a failed
// rollback). It removes it first: a restage keeps the rollout's id, so an
// annotation left behind by a remove that failed after the apply would
// restart a later stop of the same rollout. So a restart happens at most
// once; if the apply then fails, a Warning event says to set it again. A
// value that names no rollout the operator can restart is removed too,
// with a Warning that says why.
const AnnotationRestartRollout = "aerolvm.io/restart-rollout"

// CondRolloutHeld is True while the operator holds its own rollout to
// spec.version that a person stopped or that failed: it sends nothing for
// it, and the message names the rollout, what ended it and how to go on.
// False once the rollout moves again. A cluster that never held one has
// no such condition.
const CondRolloutHeld = "RolloutHeld"

// The reasons of CondRolloutHeld.
const (
	heldStopped        = "Stopped"
	heldFailed         = "Failed"
	heldRetryScheduled = "RetryScheduled"
	heldRetried        = "Retried"
	heldRestarted      = "Restarted"
	heldReleased       = "Released"
)

// The wait before the operator retries its failed rollout: rolloutRetryFirst
// after the failure is seen, twice as long for each retry after, never more
// than rolloutRetryMax. There is no cap on the count: a rollout that keeps
// failing is retried every 30 minutes, and SandboxdRolloutRetrying pages
// from the third retry (aerolvm_operator_rollout_retries).
const (
	rolloutRetryFirst = time.Minute
	rolloutRetryMax   = 30 * time.Minute
)

// rolloutRetryWait is the wait before retry n (1, 2, ...).
func rolloutRetryWait(n int32) time.Duration {
	d := rolloutRetryFirst
	for i := int32(1); i < n && d < rolloutRetryMax; i++ {
		d *= 2
	}
	return min(d, rolloutRetryMax)
}

// minutes says a wait of whole minutes in words: "1 minute", "30 minutes".
func minutes(d time.Duration) string {
	if m := int64(d / time.Minute); m != 1 {
		return fmt.Sprintf("%d minutes", m)
	}
	return "1 minute"
}

// retryFailed is spec.upgrade.retryFailed; unset is true.
func retryFailed(c *v1.AerolCluster) bool {
	return c.Spec.Upgrade.RetryFailed == nil || *c.Spec.Upgrade.RetryFailed
}

// applyScope is the scope of the rollouts this operator starts.
func applyScope(c *v1.AerolCluster) string {
	if controlOnly(c) {
		return upgradewire.ScopeServers
	}
	return upgradewire.ScopeAll
}

// endedOwnRollout reports this operator's own rollout that a person
// stopped or that failed: the ones the leader restages on an apply to
// their target. A rollback can fail but not be stopped.
func endedOwnRollout(c *v1.AerolCluster, ro *upgradewire.Rollout) bool {
	return ro != nil && ro.Scope == applyScope(c) && (ro.State == upgradewire.StateStopped || ro.State == upgradewire.StateFailed)
}

// rolloutName names a rollout in a condition or an event.
func rolloutName(ro *upgradewire.Rollout) string {
	if ro.Direction == upgradewire.DirectionRollback {
		return fmt.Sprintf("the rollback of rollout %s to %s", ro.ID, ro.PreviousVersion)
	}
	return fmt.Sprintf("rollout %s to %s", ro.ID, ro.TargetVersion)
}

// endedWhy is what ended a rollout, as the leader recorded it.
func endedWhy(ro *upgradewire.Rollout) string {
	if e := strings.TrimSpace(ro.Error); e != "" {
		return ": " + e
	}
	return ""
}

// restartCommand is the kubectl line that restarts ro.
func restartCommand(c *v1.AerolCluster, ro *upgradewire.Rollout) string {
	return fmt.Sprintf("kubectl -n %s annotate aerolcluster %s %s=%s", c.Namespace, c.Name, AnnotationRestartRollout, ro.ID)
}

// endedKind is what the pass does with an ended rollout.
type endedKind int

const (
	// endedNone: not this operator's ended rollout to spec.version; the
	// pass applies as usual, with start_only.
	endedNone endedKind = iota
	// endedHold: nothing is sent.
	endedHold
	// endedRestage: an apply without start_only. A retry or a person's
	// restart of a rollout to spec.version, or a failed rollback whose
	// target spec.version is again.
	endedRestage
	// endedRollback: Rollback. spec.version went back, or a retry or a
	// person's restart of a failed rollback.
	endedRollback
)

// endedPlan is the pass's plan for an ended rollout. retry and restart say
// why a restage or rollback is sent; neither is set for a spec change.
type endedPlan struct {
	kind    endedKind
	retry   bool
	restart bool
}

// planEnded decides the pass for this operator's own rollout that a person
// stopped or that failed, from the rollout read this pass. restart is the
// rollout id the annotation asks to restart, already checked
// (restartAsked). A hold sets CondRolloutHeld; a retry not yet due records
// when it is due in status.rolloutRetry.
func (r *ClusterReconciler) planEnded(c *v1.AerolCluster, ro *upgradewire.Rollout, want, restart string) endedPlan {
	if !endedOwnRollout(c, ro) {
		return endedPlan{}
	}
	again := endedRestage
	if ro.Direction == upgradewire.DirectionRollback {
		again = endedRollback
	}
	switch {
	case ro.Direction == upgradewire.DirectionUpgrade && ro.PreviousVersion == want:
		// spec.version went back: the rollback the active branch asks for
		// mid-rollout. The leader takes a rollback in both states, and
		// refuses an apply to another target in them; aerolvm upgrade
		// rollback is refused on a cluster the operator upgrades. So
		// without this a held rollout could not be rolled back at all.
		return endedPlan{kind: endedRollback}
	case ro.Direction == upgradewire.DirectionRollback && ro.TargetVersion == want:
		// spec.version went up again after a rollback failed: the apply
		// turns the rollout forward to it (Forward in internal/cluster).
		// A person's spec change, so no start_only.
		return endedPlan{kind: endedRestage}
	case rolloutVersion(ro) != want:
		// Another target: the leader refuses the apply, as before.
		return endedPlan{}
	case restart == ro.ID:
		return endedPlan{kind: again, restart: true}
	case ro.State == upgradewire.StateStopped:
		r.holdRollout(c, corev1.EventTypeNormal, "RolloutStopped", heldStopped, fmt.Sprintf(
			"%s is stopped%s. The operator never restarts a stopped rollout. To go on, run: %s. To roll back, set spec.version to %s.",
			rolloutName(ro), endedWhy(ro), restartCommand(c, ro), ro.PreviousVersion))
		return endedPlan{kind: endedHold}
	case !retryFailed(c):
		r.holdRollout(c, corev1.EventTypeWarning, "RolloutFailed", heldFailed, fmt.Sprintf(
			"%s failed%s. spec.upgrade.retryFailed is false, so the operator does not retry it. To retry it, run: %s.%s",
			rolloutName(ro), endedWhy(ro), restartCommand(c, ro), rollBackHint(ro)))
		return endedPlan{kind: endedHold}
	}
	rt := c.Status.RolloutRetry
	if rt == nil || rt.RolloutID != ro.ID || rt.Target != want {
		rt = &v1.RolloutRetryStatus{RolloutID: ro.ID, Target: want}
		c.Status.RolloutRetry = rt
	}
	now := r.now()
	if rt.NextTry == nil {
		// The first pass that sees this failure: its wait starts now, not
		// at the last retry, which may have run for a long time.
		at := metav1.NewTime(now.Add(rolloutRetryWait(rt.Attempts + 1)).UTC().Truncate(time.Second))
		rt.NextTry = &at
	}
	if now.Before(rt.NextTry.Time) {
		// The message names the wait, not the time it ends: a CRD from
		// before status.rolloutRetry drops the record at each write, so
		// each pass would set a new due time, and a message that changed
		// at every pass would be a Warning event at every pass.
		r.holdRollout(c, corev1.EventTypeWarning, "RolloutRetryScheduled", heldRetryScheduled, fmt.Sprintf(
			"%s failed%s. Retry %d runs %s after the failure; status.rolloutRetry.nextTry says when. Each retry waits twice as long as the one before, up to %s. To retry now, run: %s. To leave it failed, set spec.upgrade.retryFailed to false.%s",
			rolloutName(ro), endedWhy(ro), rt.Attempts+1, minutes(rolloutRetryWait(rt.Attempts+1)), minutes(rolloutRetryMax), restartCommand(c, ro), rollBackHint(ro)))
		return endedPlan{kind: endedHold}
	}
	return endedPlan{kind: again, retry: true}
}

// rollBackHint says how to roll back an upgrade; a rollback has none.
func rollBackHint(ro *upgradewire.Rollout) string {
	if ro.Direction == upgradewire.DirectionRollback {
		return ""
	}
	return " To roll back, set spec.version to " + ro.PreviousVersion + "."
}

// holdRollout sets CondRolloutHeld True with reason and says so in an
// event (event, its own constant, so a support bundle's list can name it)
// when it is new. The condition is the record, so an operator restart
// does not say it again, and a hold that changes nothing says nothing.
func (r *ClusterReconciler) holdRollout(c *v1.AerolCluster, typ, event, reason, msg string) {
	old := meta.FindStatusCondition(c.Status.Conditions, CondRolloutHeld)
	if old == nil || old.Status != metav1.ConditionTrue || old.Reason != reason || old.Message != msg {
		r.event(c, typ, event, msg)
	}
	r.setCondition(c, CondRolloutHeld, metav1.ConditionTrue, reason, msg)
}

// retriesHeld reports a hold with no retry to come: a person's stop, or a
// failure while spec.upgrade.retryFailed is false.
func retriesHeld(c *v1.AerolCluster) bool {
	cond := meta.FindStatusCondition(c.Status.Conditions, CondRolloutHeld)
	return cond != nil && cond.Status == metav1.ConditionTrue && (cond.Reason == heldStopped || cond.Reason == heldFailed)
}

// releaseHold sets CondRolloutHeld False once the rollout it held moves
// on. A cluster that never held one gets no condition.
func (r *ClusterReconciler) releaseHold(c *v1.AerolCluster, ro *upgradewire.Rollout) {
	if !meta.IsStatusConditionTrue(c.Status.Conditions, CondRolloutHeld) {
		return
	}
	msg := "no rollout is held"
	if ro != nil {
		msg = fmt.Sprintf("%s is %s", rolloutName(ro), ro.State)
	}
	r.setCondition(c, CondRolloutHeld, metav1.ConditionFalse, heldReleased, msg)
}

// endedSent records a retry or a person's restart the leader took.
func (r *ClusterReconciler) endedSent(c *v1.AerolCluster, ro *upgradewire.Rollout, plan endedPlan) {
	switch {
	case plan.restart:
		// A person's restart starts the count again.
		c.Status.RolloutRetry = nil
		msg := fmt.Sprintf("the annotation %s restarted %s", AnnotationRestartRollout, rolloutName(ro))
		r.event(c, corev1.EventTypeNormal, "RolloutRestarted", msg)
		r.setCondition(c, CondRolloutHeld, metav1.ConditionFalse, heldRestarted, msg)
	case plan.retry:
		rt := c.Status.RolloutRetry
		rt.Attempts++
		rt.NextTry = nil
		msg := fmt.Sprintf("retry %d of %s sent at %s. If it fails again, retry %d waits %s.",
			rt.Attempts, rolloutName(ro), r.now().UTC().Format(time.RFC3339), rt.Attempts+1, minutes(rolloutRetryWait(rt.Attempts+1)))
		r.event(c, corev1.EventTypeNormal, "RolloutRetry", msg)
		r.setCondition(c, CondRolloutHeld, metav1.ConditionFalse, heldRetried, msg)
	}
}

// endedNotSent says that a person's restart did not go through. The
// annotation is gone already (dropRestart), so a person sets it again.
func (r *ClusterReconciler) endedNotSent(c *v1.AerolCluster, ro *upgradewire.Rollout, plan endedPlan, err error) {
	if plan.restart {
		r.event(c, corev1.EventTypeWarning, "RolloutRestartFailed", fmt.Sprintf(
			"the annotation %s was removed, but the restart of %s did not go through: %v. To try again, run: %s",
			AnnotationRestartRollout, rolloutName(ro), err, restartCommand(c, ro)))
	}
}

// settleRolloutRetry keeps status.rolloutRetry only while it is about the
// rollout read this pass. It goes once that rollout is replaced, done,
// finalized, rolled back, or heads somewhere else (a rollback of it). A
// pass that sees it move again clears NextTry: its next failure starts a
// new wait, even when the status write after the retry was lost.
func settleRolloutRetry(c *v1.AerolCluster, ro *upgradewire.Rollout) {
	rt := c.Status.RolloutRetry
	if rt == nil {
		return
	}
	switch {
	case ro == nil || ro.ID != rt.RolloutID || rolloutVersion(ro) != rt.Target:
		c.Status.RolloutRetry = nil
	case ro.State == upgradewire.StateDone, ro.State == upgradewire.StateFinalizing, ro.State == upgradewire.StateFinalized, ro.State == upgradewire.StateRolledBack:
		c.Status.RolloutRetry = nil
	case ro.State != upgradewire.StateFailed:
		rt.NextTry = nil
	}
}

// publishRolloutRetries sets aerolvm_operator_rollout_retries from
// status.rolloutRetry while the operator retries, and drops the series
// when there is no record or no retry to come. A stop or retryFailed
// false keeps the count in status, for when the retries start again, but
// the series goes: SandboxdRolloutRetrying pages for retries that go on,
// and the runbook's "To hold it" steps must end it.
func publishRolloutRetries(c *v1.AerolCluster) {
	if rt := c.Status.RolloutRetry; rt != nil && !retriesHeld(c) {
		rolloutRetries.WithLabelValues(c.Namespace, c.Name).Set(float64(rt.Attempts))
		return
	}
	rolloutRetries.DeleteLabelValues(c.Namespace, c.Name)
}

// forgetRolloutRetries drops a deleted cluster's series: left behind at 3
// or more, it would page for a cluster that is gone.
func forgetRolloutRetries(name types.NamespacedName) {
	rolloutRetries.DeleteLabelValues(name.Namespace, name.Name)
}

// restartAsked reads AnnotationRestartRollout. It returns the rollout id
// when the annotation names this operator's own stopped or failed rollout
// to spec.version, which the pass then restarts. Any other value is
// removed now, with a Warning that says why. Left in place, it could
// restart a later stop of a rollout with that id.
func (r *ClusterReconciler) restartAsked(ctx context.Context, c *v1.AerolCluster, ro *upgradewire.Rollout, remote bool) (string, error) {
	id, ok := c.Annotations[AnnotationRestartRollout]
	if !ok {
		return "", nil
	}
	var why string
	switch {
	case remote:
		why = "this cell's rollouts are started on the orchestrator's side, and this operator sends none"
	case ro == nil:
		why = "there is no rollout"
	case id != ro.ID:
		why = fmt.Sprintf("it names rollout %q, but the current rollout is %s, which is %s", id, ro.ID, ro.State)
	case ro.Scope != applyScope(c):
		why = fmt.Sprintf("rollout %s moves %s, and this operator starts no rollout of that scope", ro.ID, statusScope(ro.Scope))
	case !endedOwnRollout(c, ro):
		why = fmt.Sprintf("rollout %s is %s, not stopped or failed", ro.ID, ro.State)
	case rolloutVersion(ro) != c.Spec.Version:
		why = fmt.Sprintf("%s does not go to spec.version %s", rolloutName(ro), c.Spec.Version)
	default:
		return id, nil
	}
	if err := r.dropRestart(ctx, c); err != nil {
		return "", err
	}
	r.event(c, corev1.EventTypeWarning, "RolloutRestartRefused", fmt.Sprintf("the annotation %s=%s was removed and nothing was restarted: %s", AnnotationRestartRollout, id, why))
	return "", nil
}

// dropRestart removes AnnotationRestartRollout from the AerolCluster. It
// patches a copy, so the status this pass has built stays in c, then takes
// the copy's resourceVersion, so the pass's status write does not
// conflict with its own patch. The patch carries the resourceVersion read
// at the start of the pass: an annotation a person changed since is not
// removed, and the next pass reads it.
func (r *ClusterReconciler) dropRestart(ctx context.Context, c *v1.AerolCluster) error {
	cp := c.DeepCopy()
	base := cp.DeepCopy()
	delete(cp.Annotations, AnnotationRestartRollout)
	if err := r.Patch(ctx, cp, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return fmt.Errorf("removing the annotation %s: %w", AnnotationRestartRollout, err)
	}
	delete(c.Annotations, AnnotationRestartRollout)
	c.ResourceVersion = cp.ResourceVersion
	return nil
}

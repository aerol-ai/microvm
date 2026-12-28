package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// A worker's decommission (C9; plans/kubernetes-v2-architecture.md §10.5,
// §10.6). The rule: a machine that is going away is the signal to
// decommission its worker first. Every tool we care about cordons first;
// Karpenter, which a worker's do-not-disrupt annotation keeps from
// cordoning, marks the machine's NodeClaim Drifted instead. Each step is
// recorded on the AerolNode and safe to repeat, so an operator restart
// mid-sequence picks up where it stopped (eng review OV-E6):
//
//	cordon in AerolVM -> drain window -> evacuate passes -> deadline stop
//	-> delete the pod -> delete the AerolVM node -> delete the NodeClaim
//
// Deleting the NodeClaim returns the machine when the operator retires it
// by age itself (Karpenter's own expiry is off on worker pools, §10.6).

var nodeClaimGVK = schema.GroupVersionKind{Group: "karpenter.sh", Version: "v1", Kind: "NodeClaim"}

// karpenterNodePoolLabel is on every Node Karpenter launches.
const karpenterNodePoolLabel = "karpenter.sh/nodepool"

// decommissionTriggers starts a decommission when the worker's machine is
// cordoned or its NodeClaim drifted.
func (r *NodeReconciler) decommissionTriggers(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod) (ctrl.Result, bool, error) {
	if pod == nil || pod.Spec.NodeName == "" || n.Annotations[v1.AnnotationDecommission] == "true" {
		return ctrl.Result{}, false, nil
	}
	var node corev1.Node
	if err := r.Get(ctx, types.NamespacedName{Name: pod.Spec.NodeName}, &node); err != nil {
		return ctrl.Result{}, false, client.IgnoreNotFound(err)
	}
	why := ""
	switch {
	case node.Spec.Unschedulable:
		why = "its machine " + node.Name + " was cordoned"
	case r.nodeClaimDrifted(ctx, &node):
		why = "its machine " + node.Name + " drifted (Karpenter)"
	}
	if why == "" {
		return ctrl.Result{}, false, nil
	}
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	n.Annotations[v1.AnnotationDecommission] = "true"
	if err := r.Patch(ctx, n, patch); err != nil {
		return ctrl.Result{}, true, err
	}
	if r.Recorder != nil {
		r.Recorder.Event(n, corev1.EventTypeNormal, "Decommission", "decommission started: "+why)
	}
	return ctrl.Result{Requeue: true}, true, nil
}

// nodeClaimDrifted reports whether node's Karpenter NodeClaim has
// Drifted=True. No Karpenter, no NodeClaim: false.
func (r *NodeReconciler) nodeClaimDrifted(ctx context.Context, node *corev1.Node) bool {
	// Only a machine Karpenter made has a NodeClaim; it labels each one
	// with its NodePool. Others never cost a NodeClaim read, and a cluster
	// without Karpenter never starts a NodeClaim informer.
	if node.Labels[karpenterNodePoolLabel] == "" {
		return false
	}
	nc := r.nodeClaim(ctx, node.Name)
	if nc == nil {
		return false
	}
	conds, _, _ := unstructured.NestedSlice(nc.Object, "status", "conditions")
	for _, raw := range conds {
		cond, _ := raw.(map[string]any)
		if cond["type"] == "Drifted" && cond["status"] == "True" {
			return true
		}
	}
	return false
}

func (r *NodeReconciler) nodeClaim(ctx context.Context, node string) *unstructured.Unstructured {
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(nodeClaimGVK.GroupVersion().WithKind("NodeClaimList"))
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	for i := range list.Items {
		name, _, _ := unstructured.NestedString(list.Items[i].Object, "status", "nodeName")
		if name == node {
			return &list.Items[i]
		}
	}
	return nil
}

// eksManagedDecomCap bounds a whole decommission, drain window and moves
// together, on an EKS managed node group pool (§10.6). A managed node
// group update evicts a cordoned machine's pods for 15 minutes, then stops
// with PodEvictionFailure unless someone forces it. The worker's
// PodDisruptionBudget (#1270) holds the eviction until the decommission
// deletes the pod, so the decommission must end inside those 15 minutes,
// with a minute to spare.
const eksManagedDecomCap = 14 * time.Minute

func eksManaged(p *v1.WorkerPoolSpec) bool { return p != nil && p.Provisioner == "eks-managed" }

// decommissionPool is the pool whose settings time a worker's decommission:
// the spec's, or, for a pool the spec no longer has, the settings the
// status kept for it (keepPoolDecommission). Nil: neither, so the defaults.
func decommissionPool(c *v1.AerolCluster, name string) *v1.WorkerPoolSpec {
	if p := poolOf(c, name); p != nil {
		return p
	}
	for _, k := range c.Status.PoolDecommission {
		if k.Name == name {
			return &v1.WorkerPoolSpec{Name: k.Name, Provisioner: k.Provisioner, Decommission: k.Decommission}
		}
	}
	return nil
}

func drainWindow(p *v1.WorkerPoolSpec) time.Duration {
	d := defaultDrainWindow
	switch {
	case p != nil && p.Decommission.DrainWindow != nil:
		d = p.Decommission.DrainWindow.Duration
	case eksManaged(p):
		// A managed node group evicts after 15 minutes whatever happens;
		// the moves need the rest (§10.6).
		d = eksManagedDrain
	}
	if eksManaged(p) {
		d = min(d, eksManagedDecomCap)
	}
	return d
}

func decomDeadline(p *v1.WorkerPoolSpec) time.Duration {
	d := defaultDecomDeadline
	if p != nil && p.Decommission.Deadline != nil {
		d = p.Decommission.Deadline.Duration
	}
	if eksManaged(p) {
		d = min(d, eksManagedDecomCap)
	}
	return d
}

// CondEvacuateRefused is on a decommissioning worker while the leader
// refuses its evacuate (409) and the decommission waits; its reason says
// what for (#1880). It goes once an evacuate pass answers or the moves end.
const CondEvacuateRefused = "EvacuateRefused"

// CondViewsDisagreed is on a decommissioning worker once a refused evacuate
// showed a gossip disagreement (the leader had it dead, a server alive). Its
// LastTransitionTime is when that disagreement began, which times the hold
// (viewsDisagreed). It outlives a change of the EvacuateRefused reason: a
// not-drained refusal (someone uncordoned the worker) says nothing about the
// views, as the leader checks the drain mark before gossip. When the reason
// was the only record, that refusal ended the hold, and the next dead answer
// deleted a worker a server had seen alive seconds before (#1943). It goes
// with EvacuateRefused, once an evacuate pass answers or the moves end.
const CondViewsDisagreed = "GossipViewsDisagreed"

// EvacuateRefused reasons.
const (
	// refusedNotDrained: alive, and the leader has no cordon for it yet.
	refusedNotDrained = "NotDrained"
	// refusedNotAlive: dead, or gone from gossip after it joined; the wait
	// ends at the deadline.
	refusedNotAlive = "NotAlive"
	// refusedViewsDisagree: the leader sees it dead, a server sees or saw
	// it alive.
	refusedViewsDisagree = "GossipViewsDisagree"
	// The two waits a deadline does not end, once they outlive it. Each
	// keeps its own name past the deadline: a disagreement holds (see
	// viewsDisagreed), a not-drained wait does not.
	refusedNotDrainedPastDeadline    = refusedNotDrained + pastDeadlineSuffix
	refusedViewsDisagreePastDeadline = refusedViewsDisagree + pastDeadlineSuffix
	pastDeadlineSuffix               = "PastDeadline"
)

// movesEnded says whether a worker whose evacuate was refused (409: not
// drained, or not alive in gossip) while it still has a pod has nothing
// more an evacuate could move, and how many sandboxes it leaves. Without
// it the refusal was retried every 15 s for good, past the deadline: a
// worker the scaler removed before it joined (whyUnplaced) kept its
// pending pod, Karpenter gave the pod a machine, the pod could not join
// (joined counts Decommissioning), and evacuate answered "not alive"
// forever. The stuck workers held slots of the pool's maximum, so the
// pool never scaled out again (live, EKS, 2026-12-16).
//
//   - Deleted (`aerolvm delete node`): the read is a 404 with the
//     node_deleted code (aerolapi.IsNodeDeleted). The moves end now with
//     nothing left, ahead of every other answer, the disagreement hold
//     included. The delete wrote the deny record first, then handed what
//     the node owned to the rest of the cluster. Every member refuses the
//     node from then on, and only a fresh join with a new token and key
//     takes the record back, which a decommissioning pod never gets
//     (joined). It cannot come back, and no wait changes what is left.
//     Waiting held two such workers Decommissioning toward their 45-minute
//     deadline as "it may come back", until their pods were deleted by
//     hand (live, EKS, run fu2, 2026-12-18). The answer is never early: a
//     server gives it only once it has applied the deny record, a
//     committed Raft entry. The node delete that ends every decommission
//     below runs the hand-off again, so whatever an earlier delete left
//     half done is handed over before the pod goes. A server from before
//     the code answers a plain 404, read as below.
//   - Never seen in the cluster (LastUpdated zero), and the cluster has
//     nothing of it: a 404, or (a server since #1880) not alive and owning
//     nothing, answered from the drain mark the cordon above wrote. It
//     never joined, so it owns nothing, and the moves end now. Only
//     recordCounters and sawInCluster set LastUpdated, each on an answer
//     that shows the node joined.
//   - Not alive, or a 404 to a worker the operator saw in the cluster:
//     wait, but only until the deadline. The worker may be restarting and
//     come back, and claim back what the failover orphaned. A 404 does not
//     mean "owns nothing" on a server from before #1880: gossip drops a
//     dead node from its members within one refresh (about 5 s), and
//     NodeDetail answered 404 while the FSM still had its sandboxes. A
//     newer server answers that node not alive, with its count. Past the
//     deadline, the rest is what the force delete reassigns or orphans, as
//     at any decommission's deadline; what it leaves is the count the
//     cluster gave, or for a 404 the last count the operator had
//     (lastOwned).
//   - Alive, refused as not drained: wait; the next pass cordons it again.
//   - Alive to the server that answered, dead to the leader (their gossip
//     views disagree), and owning sandboxes: wait, with no deadline. Which
//     view is wrong cannot be told from here, and the cost is not the
//     same: if the leader is the one cut off from a live worker, a delete
//     strands sandboxes still running there; if the answering server is
//     behind, waiting holds one slot of the pool. It is bounded all the
//     same: the leader fails over the sandboxes of a node it sees dead
//     (SB_DEAD_OWNER_GRACE, 30 s by default, plus the restart window of a
//     node that announced a restart). Then the FSM lists nothing for it,
//     and the moves end at the deadline as a dead worker's do, with
//     nothing stranded. Until then the EvacuateRefused condition and a
//     Warning Event say why it waits, and another once it outlives its
//     deadline.
//   - The disagreement holds: once seen, a later answer that has the
//     worker dead is still a disagreement (viewsDisagreed). The operator
//     reads through the API Service, so the next answer may come from a
//     server whose gossip agrees with the leader's; judged per answer, the
//     reason flipped (one Event per flip), and past the deadline the first
//     dead answer ended the moves while another server saw the worker
//     alive (#1887 review). A 404 is the one answer it does not hold: a
//     server from before #1880 answers 404 for a dead worker, so holding
//     it could wait for good once every server sees the worker dead.
func (r *NodeReconciler) movesEnded(ctx context.Context, api AerolAPI, n *v1.AerolNode, d *v1.DecommissionStatus, refusal error, now time.Time) (int, bool) {
	pastDeadline := !now.Before(d.Deadline.Time)
	deadline := d.Deadline.UTC().Format(time.RFC3339)
	// wait holds the moves with no deadline; untilDeadline holds them until
	// it, then they end with left sandboxes still on the node. Either says
	// why only while it holds: an ending clears the condition.
	wait := func(reason, msg string) (int, bool) {
		if pastDeadline {
			reason, msg = reason+pastDeadlineSuffix, "past its deadline "+deadline+": "+msg
		}
		r.evacuateRefused(n, reason, msg)
		return 0, false
	}
	untilDeadline := func(reason, msg string, left int) (int, bool) {
		if !pastDeadline {
			r.evacuateRefused(n, reason, msg+"; waiting until its deadline "+deadline)
		}
		return left, pastDeadline
	}
	node, err := api.GetNode(ctx, n.Name)
	unknown := aerolapi.IsStatus(err, http.StatusNotFound)
	disagree := r.viewsDisagreed(n, d, now)
	switch {
	case aerolapi.IsNodeDeleted(err):
		log.FromContext(ctx).Info("evacuate refused for a node the cluster deleted; its moves end now", "node", n.Name, "refusal", errText(refusal))
		return 0, true
	case n.Status.LastUpdated.IsZero() && (unknown || (err == nil && !node.Alive && node.SandboxesOwned == 0)):
		return 0, true
	case unknown && disagree:
		// Not held (see above), but the reason stays: no flip, no Event.
		return untilDeadline(refusedViewsDisagree, "the server that answered no longer lists it, though a server saw it alive", lastOwned(n, d))
	case unknown:
		return untilDeadline(refusedNotAlive, "the cluster no longer lists it, though it joined: it may come back", lastOwned(n, d))
	case err != nil:
		log.FromContext(ctx).Info("evacuate refused and the node could not be read; retrying", "node", n.Name, "refusal", errText(refusal), "err", err)
		return 0, false
	case node.Alive && !refusedAsNotAlive(refusal):
		return wait(refusedNotDrained, "the leader will not move its sandboxes before it is cordoned; cordoning it again")
	case (node.Alive || disagree) && node.SandboxesOwned > 0:
		return wait(refusedViewsDisagree, fmt.Sprintf("the leader sees it dead and will not move its %d sandboxes, while a server sees or saw it alive. "+
			"It is not deleted while a server sees it alive: the leader may be the one cut off from it. The wait ends when the views agree, "+
			"or once the leader's dead-owner failover has moved what it owns and the deadline %s has passed", node.SandboxesOwned, deadline))
	case node.Alive || disagree:
		return untilDeadline(refusedViewsDisagree, "the leader sees it dead, while a server sees or saw it alive; it owns nothing now", 0)
	default:
		return untilDeadline(refusedNotAlive, fmt.Sprintf("gossip sees it dead with %d sandboxes: it may come back", node.SandboxesOwned), node.SandboxesOwned)
	}
}

// refusedAsNotAlive reports an evacuate the leader refused because its own
// gossip view has the node dead: cluster.ErrNodeNotAlive's text, as the
// operator imports nothing from internal/. The other 409 is
// ErrNodeNotDrained ("cordon the node before evacuating it").
func refusedAsNotAlive(err error) bool {
	var e *aerolapi.Error
	return errors.As(err, &e) && e.Status == http.StatusConflict && strings.Contains(e.Reason, "not alive")
}

// evacuateRefused shows why the decommission waits on a refused evacuate,
// as the EvacuateRefused condition. Its Event goes out when the reason
// changes, not at each 15 s retry: a Warning for the waits no deadline
// ends. Its LastTransitionTime is on the operator's clock (so tests can
// move it). A change into a disagreement sets it to now; any other reason
// change keeps it, as the status stays True. So it is when the refusals
// began, or when the latest disagreement among them began.
//
// The disagreement's start times its hold (viewsDisagreed). Kept from an
// earlier refusal, the hold could be over before it began: a not-drained
// wait past the deadline, or an earlier disagreement, then a disagreement
// more than lostFailoverBound past the deadline, and the next answer that
// had the worker dead ended the moves while a server had seen it alive
// moments before (#1889). Going past the deadline does not start a new
// one: the disagreement is the same. The start is in status, so an
// operator that restarts keeps it.
//
// A start more than lostFailoverBound ahead of this operator's clock
// (written by a clock far ahead, or this one was set far back) becomes
// now: the hold then runs lostFailoverBound from the first pass that saw
// it, however large the skew. A smaller skew keeps the start, and a slow
// clock only makes the hold longer. Rewriting it would store a start
// earlier than the real one, and a later pass on a correct clock (the
// operator moved back, or the clock fixed) would end the hold early
// (#1939 review).
func (r *NodeReconciler) evacuateRefused(n *v1.AerolNode, reason, msg string) {
	now := r.now()
	prev := meta.FindStatusCondition(n.Status.Conditions, CondEvacuateRefused)
	changed := prev == nil || prev.Reason != reason
	wasDisagreement := prev != nil && isDisagreement(prev.Reason)
	meta.SetStatusCondition(&n.Status.Conditions, metav1.Condition{Type: CondEvacuateRefused, Status: metav1.ConditionTrue,
		Reason: reason, Message: msg, ObservedGeneration: n.Generation, LastTransitionTime: metav1.NewTime(now)})
	if c := meta.FindStatusCondition(n.Status.Conditions, CondEvacuateRefused); isDisagreement(reason) {
		if !wasDisagreement || c.LastTransitionTime.After(now.Add(lostFailoverBound)) {
			c.LastTransitionTime = metav1.NewTime(now)
		}
		recordDisagreement(n, c.LastTransitionTime)
	}
	if !changed || r.Recorder == nil {
		return
	}
	typ := corev1.EventTypeNormal
	if reason == refusedViewsDisagree || strings.HasSuffix(reason, pastDeadlineSuffix) {
		typ = corev1.EventTypeWarning
	}
	r.Recorder.Event(n, typ, CondEvacuateRefused, msg)
}

// viewsDisagreed reports a disagreement an earlier answer showed, which
// movesEnded holds to while the worker still owns sandboxes:
// CondViewsDisagreed says it. The hold ends lostFailoverBound past the
// deadline, or past the start of this disagreement if it began after the
// deadline (evacuateRefused keeps that start, #1889). By then the leader,
// which refused the worker as dead, has had its failover, and what the
// worker still owns the failover will not move (a deleting placement with
// no lifetime ID); holding for that would wait for good, as lost() did
// (#1887 review). An answer that has the worker alive still holds it after
// that: that is the alive answer's own wait, not this hold. A refusal for
// another reason after the disagreement does not end the hold (#1943).
func (r *NodeReconciler) viewsDisagreed(n *v1.AerolNode, d *v1.DecommissionStatus, now time.Time) bool {
	start, ok := disagreementStart(n)
	if !ok {
		return false
	}
	from := d.Deadline.Time
	if start.After(from) {
		from = start
	}
	return now.Before(from.Add(lostFailoverBound))
}

// recordDisagreement keeps start, when the latest gossip disagreement
// began, on CondViewsDisagreed. evacuateRefused has already decided start:
// a disagreement after a refusal for another reason starts again at now,
// which only makes the hold longer.
func recordDisagreement(n *v1.AerolNode, start metav1.Time) {
	meta.SetStatusCondition(&n.Status.Conditions, metav1.Condition{Type: CondViewsDisagreed, Status: metav1.ConditionTrue,
		Reason: "ServerSawItAlive", ObservedGeneration: n.Generation, LastTransitionTime: start,
		Message: "the leader saw it dead while a server saw it alive; a dead answer does not end its moves before " +
			start.Add(lostFailoverBound).UTC().Format(time.RFC3339) + ", or that long past its deadline if later"})
	// SetStatusCondition keeps the time an existing condition has while its
	// status stays True; this one's time is the start.
	meta.FindStatusCondition(n.Status.Conditions, CondViewsDisagreed).LastTransitionTime = start
}

// disagreementStart is when the latest gossip disagreement began, if one
// was seen in this decommission. An operator from before #1943 kept it only
// on EvacuateRefused, while that reason was a disagreement: a decommission
// it began goes on with that start until this operator records one.
func disagreementStart(n *v1.AerolNode) (time.Time, bool) {
	if c := meta.FindStatusCondition(n.Status.Conditions, CondViewsDisagreed); c != nil {
		return c.LastTransitionTime.Time, true
	}
	if c := meta.FindStatusCondition(n.Status.Conditions, CondEvacuateRefused); c != nil && isDisagreement(c.Reason) {
		return c.LastTransitionTime.Time, true
	}
	return time.Time{}, false
}

// endRefusals drops the notes of a refused evacuate, once a pass answers or
// the moves end: the refusal's reason and the disagreement's start.
func endRefusals(n *v1.AerolNode) {
	meta.RemoveStatusCondition(&n.Status.Conditions, CondEvacuateRefused)
	meta.RemoveStatusCondition(&n.Status.Conditions, CondViewsDisagreed)
}

// isDisagreement reports an EvacuateRefused reason that says the gossip
// views disagree, before or past the deadline.
func isDisagreement(reason string) bool {
	return reason == refusedViewsDisagree || reason == refusedViewsDisagreePastDeadline
}

// lastOwned is the best count of what a worker the cluster no longer lists
// still owns, for status and events only: a 404 carries no count. It is the
// last owned count the operator read in this decommission, the leader's
// from an evacuate pass or the drain window's own read, both kept in
// d.Remaining; before either, the running count the worker last reported
// (Status.Sandboxes, up to statusEvery old, and running, not owned).
func lastOwned(n *v1.AerolNode, d *v1.DecommissionStatus) int {
	if d.Remaining > 0 || d.Moved > 0 {
		return int(d.Remaining)
	}
	return int(n.Status.Sandboxes)
}

// sawInCluster records that the cluster answered for the node as a
// member, where no node read did: the leader answered an evacuate pass,
// which it refuses (409) for a node its gossip does not see alive. Without
// it, a worker marked before its first observe pass, whose drain window
// read missed it (the answering server's member list lagged its join by up
// to one refresh) and that died after a pass reported its sandboxes, read
// as never joined, and the 404 ended its moves before the deadline
// (#1880). The counters stay as they were: a pass has none of them.
func (r *NodeReconciler) sawInCluster(n *v1.AerolNode) {
	if n.Status.LastUpdated.IsZero() {
		n.Status.LastUpdated = metav1.NewTime(r.now())
	}
}

// showsJoined reports an answer only a node that joined the cluster gets:
// alive in gossip, or owning sandboxes. A server since #1880 also answers,
// not alive and owning nothing, for a node it knows only by a cordon's
// drain mark, which the operator writes before it ever saw the node.
func showsJoined(node aerolapi.Node) bool { return node.Alive || node.SandboxesOwned > 0 }

// decommission carries one worker's decommission one step further.
func (r *NodeReconciler) decommission(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod, api AerolAPI) (ctrl.Result, error) {
	now := r.now()
	pool := decommissionPool(c, n.Spec.Pool)
	d := n.Status.Decommission
	if d == nil {
		d = &v1.DecommissionStatus{
			StartedAt:  metav1.NewTime(now),
			DrainUntil: metav1.NewTime(now.Add(drainWindow(pool))),
			Deadline:   metav1.NewTime(now.Add(decomDeadline(pool))),
		}
		n.Status.Decommission = d
	}
	if pod == nil && d.Remaining == 0 && d.Moved == 0 && n.Status.PodName == "" {
		// Never had a pod: nothing to move.
		r.setState(n, v1.StateRemoved, "decommissioned before it started")
		return ctrl.Result{Requeue: true}, nil
	}
	// The moves are done; only the wait for the audit export is left. An
	// AerolNode CRD from before auditExportWaitUntil (upgradeCRDs off, CRDs
	// not applied) drops the field on every status write: this operator's
	// own note of it keeps the wait going, instead of a new cordon, a new
	// evacuate pass and a new 5 minutes at each reconcile.
	if w, ok := r.auditWaits().get(evacKey(n)); ok && d.AuditExportWaitUntil.IsZero() {
		d.AuditExportWaitUntil = metav1.NewTime(w.until)
	}
	moved := !d.AuditExportWaitUntil.IsZero()
	// A pass started earlier is still running or has an answer: the
	// cordon and the drain window are behind it.
	run := r.evacuations().get(evacKey(n))
	inWindow := run == nil && now.Before(d.DrainUntil.Time) && !d.NodeDeleted && !moved
	// In the drain window the node is read first, and one that reads as
	// cordoned is not cordoned again: each cordon is a Raft entry, and a
	// worker with creates on their way is read every createsInFlightPoll
	// (up to 24 entries over a reservation's 120 s TTL, for nothing). One
	// not cordoned yet is cordoned and read again, so what it owns is
	// still read after the cordon.
	//
	// After the window, a pass the leader refused as not alive is not
	// followed by a cordon either (drainSeen): the leader checks the drain
	// mark before gossip, so that refusal shows the mark stood. Such a
	// worker is passed every 15 s until its deadline, and each pass wrote a
	// cordon for nothing (live, EKS, run fu2: 40 for one worker in 7
	// minutes). The mark is Raft state, so a worker that comes back is
	// still cordoned; only an uncordon takes it away, and then the leader
	// refuses the next pass as not drained, and the pass after it cordons
	// again, as after any other answer.
	var node aerolapi.Node
	var err error
	if inWindow {
		node, err = api.GetNode(ctx, n.Name)
	}
	if !d.NodeDeleted && run == nil && !moved && !r.evacuations().drainSeen(evacKey(n)) && !(inWindow && err == nil && node.Drained) {
		if err := api.Cordon(ctx, n.Name); err != nil && !aerolapi.IsStatus(err, http.StatusNotFound) {
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		}
		if inWindow {
			node, err = api.GetNode(ctx, n.Name)
		}
	}
	if inWindow {
		if err == nil && showsJoined(node) {
			// The operator's record that it saw the node in the cluster,
			// which a worker marked before its first observe pass would
			// otherwise never get (#1880), and what it owns now: lastOwned's
			// count, should the cluster stop listing it.
			r.recordCounters(n, pod, node)
			d.Remaining = int32(node.SandboxesOwned)
		}
		switch {
		case err == nil && node.SandboxesOwned == 0 && node.CreatesInFlight > 0:
			// It owns nothing yet, but creates reserved on it before the
			// cordon are on their way, and each becomes a sandbox it owns:
			// the window is kept, as for one it owns. Taken for empty, it
			// was removed under them, and each create got a 502 after its
			// forward timed out (live, EKS, 2026-12-18: three new workers
			// the scaler removed seconds after they served, five creates).
			// A create takes seconds, so it is looked at again soon: one
			// that failed leaves it empty, and it goes at once.
			r.setState(n, v1.StateDraining, "drain window until "+d.DrainUntil.UTC().Format(time.RFC3339)+"; "+createsOnTheirWay(node.CreatesInFlight))
			return ctrl.Result{RequeueAfter: createsInFlightPoll}, nil
		case (err == nil && node.SandboxesOwned == 0) || aerolapi.IsStatus(err, http.StatusNotFound):
			// Nothing to wait for: it owns nothing, or it never joined
			// (a worker whose pod never got a machine) and so owns
			// nothing either. A 404 from a server older than #1880 may
			// also be a dead worker that still owns sandboxes; the
			// evacuate's 409 then waits for its deadline (movesEnded).
			// A server from before creates_in_flight counts none here;
			// its pass still ends the moves as before.
			d.DrainUntil = metav1.NewTime(now)
		default:
			r.setState(n, v1.StateDraining, "drain window until "+d.DrainUntil.UTC().Format(time.RFC3339))
			return ctrl.Result{RequeueAfter: min(time.Until(d.DrainUntil.Time)+time.Second, time.Minute)}, nil
		}
	}
	if !d.NodeDeleted && !moved {
		r.setState(n, v1.StateDecommissioning, "")
		if run == nil {
			req := aerolapi.EvacuateRequest{DeadlineUnix: d.Deadline.Unix(), StopRemaining: !now.Before(d.Deadline.Time)}
			name := n.Name
			if run = r.evacuations().start(evacKey(n), req, func(ctx context.Context) (aerolapi.EvacuateResult, error) {
				return api.Evacuate(ctx, name, req)
			}); run == nil {
				r.setState(n, v1.StateDecommissioning, fmt.Sprintf("waiting its turn: %d evacuate passes run already", maxEvacuations))
				return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
			}
		}
		if !run.wait(r.evacuateWait()) {
			return ctrl.Result{RequeueAfter: evacuatePoll}, nil
		}
		r.evacuations().forget(evacKey(n))
		before := d.Moved
		res, err := run.res, run.err
		r.evacuations().noteDrain(evacKey(n), refusedAsNotAlive(err))
		switch {
		case aerolapi.IsStatus(err, http.StatusConflict) && pod == nil:
			// Not alive and no pod: the dead-owner failover has it. The
			// refusal is no longer what it waits for; lost() says what is.
			// The note stays while lost() waits (each pass is refused the
			// same way) and goes once lost() removes the node.
			endRefusals(n)
			res, err := r.lost(ctx, n, api)
			if n.Status.State == v1.StateRemoved {
				r.evacuations().noteDrain(evacKey(n), false)
			}
			return res, err
		case aerolapi.IsStatus(err, http.StatusNotFound):
			res.Done = true
		case aerolapi.IsStatus(err, http.StatusConflict):
			left, done := r.movesEnded(ctx, api, n, d, err, now)
			if !done {
				return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
			}
			res.Done, res.Remaining = true, left
		case err != nil:
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		default:
			r.sawInCluster(n)
		}
		endRefusals(n)
		d.Moved += int32(len(res.Moved))
		d.Remaining = int32(res.RemainingMovable + res.Remaining)
		r.progressEvent(n, before, d)
		movedAll := res.RemainingMovable == 0
		// The pass's own request says whether it stopped the rest: the
		// deadline may have passed while it ran.
		if !res.Done && !(movedAll && run.req.StopRemaining) {
			if res.CreatesInFlight > 0 && res.RemainingMovable+res.Remaining == 0 {
				// Nothing left to move, but creates reserved on it before
				// the cordon have not finished: the leader does not say
				// Done until they have (a create admitted after the drain
				// window's read). The deadline still bounds the wait, as
				// does each reservation's TTL.
				r.setState(n, v1.StateDecommissioning, createsOnTheirWay(res.CreatesInFlight)+"; it leaves once none is left")
			}
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		// Done, or the deadline passed with every movable sandbox moved
		// and the rest stopped: the node leaves the cluster (what is left
		// is orphaned, its owners were told), then its pod goes. First its
		// audit export catches up: the pod's disk goes with the pod.
		d.AuditExportWaitUntil = metav1.NewTime(auditExportWaitEnd(pool, d, now))
		r.auditWaits().set(evacKey(n), d.AuditExportWaitUntil.Time, now)
	}
	if !d.NodeDeleted {
		// No pod, no sandboxd left to ship anything: nothing to wait for.
		if pod != nil {
			if res, wait := r.awaitAuditExport(ctx, n, d, api); wait {
				return res, nil
			}
		}
		// The delete also fences the worker (#2010): if its pod still runs
		// a few seconds later, it stops what is left on it and writes those
		// stops' audit records, after the export wait above has ended. Its
		// shutdown drain makes one bounded try to ship them; what that
		// misses goes with the pod's disk. Those sandboxes were already
		// orphaned and their owners told.
		if err := api.DeleteNode(ctx, n.Name, true); err != nil {
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		}
		d.NodeDeleted = true
		r.auditWaits().forget(evacKey(n))
		r.evacuations().noteDrain(evacKey(n), false)
	}
	if pod != nil {
		if err := r.Delete(ctx, pod); err != nil && !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
	}
	if n.Status.NodeName != "" {
		r.retireMachine(ctx, n.Status.NodeName)
	}
	decommissionSeconds.Observe(now.Sub(d.StartedAt.Time).Seconds())
	r.setState(n, v1.StateRemoved, fmt.Sprintf("decommissioned: %d moved", d.Moved))
	return ctrl.Result{Requeue: true}, nil
}

// A worker writes the audit records of what runs on it to its own disk, and
// the pod's disk goes with the pod. The audit export ships them every
// second; while the export backend fails, it falls behind. Before the pod
// goes, the operator waits up to auditExportWait for the export to catch
// up. A broken backend must not hold a decommission: past that, or past
// the EKS eviction window on an eks-managed pool, the pod goes anyway with
// a Warning Event, and the worker's own shutdown makes one last bounded try
// (SB_AUDIT_EXPORT_SHUTDOWN_DRAIN).
const (
	// auditExportWait covers one full retry of a backend that failed and
	// came back: the export's backoff tops out at 5 minutes.
	auditExportWait = 5 * time.Minute
	// auditExportPoll spaces the reads; the export ships every second.
	auditExportPoll = 5 * time.Second
)

// auditExportWaitEnd is when the wait for the audit export gives up:
// auditExportWait after the moves end, and on an eks-managed pool no later
// than the whole decommission's cap.
//
// It is also never past deadline + evacuateRunTimeout + auditExportWait.
// That bound is made of fields every AerolNode CRD keeps, for a CRD that
// drops auditExportWaitUntil: there an operator restart loses its own note
// of the wait, starts the moves again, and would start a new 5 minutes each
// time. It takes nothing from a normal wait: the pass that stops what is
// left starts as the deadline passes and runs at most evacuateRunTimeout,
// so a wait that starts when it ends still gets all of auditExportWait.
// Only a pass already running at the deadline can push that pass later,
// and its wait is then shorter.
func auditExportWaitEnd(pool *v1.WorkerPoolSpec, d *v1.DecommissionStatus, now time.Time) time.Time {
	end := now.Add(auditExportWait)
	if limit := d.Deadline.Add(evacuateRunTimeout + auditExportWait); limit.Before(end) {
		end = limit
	}
	if eksManaged(pool) {
		if limit := d.StartedAt.Add(eksManagedDecomCap); limit.Before(end) {
			end = limit
		}
	}
	return end
}

// createsInFlightPoll is how soon a draining worker that owns nothing but
// has creates on their way to it is looked at again. A create's reservation
// lasts seconds, a cold image pull a minute or two; the window's own poll
// (up to a minute) would hold an empty worker long after a create failed.
const createsInFlightPoll = 5 * time.Second

// createsOnTheirWay is n creates on their way to a node, in words.
func createsOnTheirWay(n int) string {
	if n == 1 {
		return "1 create on its way to it"
	}
	return fmt.Sprintf("%d creates on their way to it", n)
}

// awaitAuditExport reports whether the worker's audit export still has to
// catch up, and when to look again. It does not wait when no export is set
// up (the disk is the only copy either way), when the node does not answer
// with a status (a 404: not running, or a build from before the route), or
// once AuditExportWaitUntil has passed. The Warning Event for giving up is
// written once per decommission, not at each retry of a failing node
// delete that follows.
func (r *NodeReconciler) awaitAuditExport(ctx context.Context, n *v1.AerolNode, d *v1.DecommissionStatus, api AerolAPI) (ctrl.Result, bool) {
	now := r.now()
	over := !now.Before(d.AuditExportWaitUntil.Time)
	if over && r.auditWaits().warned(evacKey(n)) {
		return ctrl.Result{}, false
	}
	st, err := api.AuditExport(ctx, n.Name)
	switch {
	case aerolapi.IsStatus(err, http.StatusNotFound):
		return ctrl.Result{}, false
	case err == nil && (!st.Configured || st.CaughtUp):
		return ctrl.Result{}, false
	}
	if over {
		why := "its audit export could not be read: " + errText(err)
		if err == nil {
			why = fmt.Sprintf("its audit export is still %d bytes behind", st.LagBytes)
		}
		r.auditWaits().warn(evacKey(n), d.AuditExportWaitUntil.Time)
		log.FromContext(ctx).Info("gave up waiting for a worker's audit export; deleting its pod", "node", n.Name, "reason", why)
		if r.Recorder != nil {
			r.Recorder.Event(n, corev1.EventTypeWarning, "AuditExportBehind",
				"stopped waiting for the audit export before deleting the pod: "+why+
					"; records it has not shipped are lost with the pod unless its shutdown ships them")
		}
		return ctrl.Result{}, false
	}
	r.setState(n, v1.StateDecommissioning, "waiting for its audit export to catch up, until "+d.AuditExportWaitUntil.UTC().Format(time.RFC3339))
	return ctrl.Result{RequeueAfter: min(auditExportPoll, d.AuditExportWaitUntil.Sub(now)+time.Second)}, true
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// auditWaitNotes is the operator's own note of each audit export wait: when
// it ends, and whether its Warning Event went out. The AerolNode status
// keeps the end too, where the CRD has the field; this note is what keeps
// the wait, and the single event, where it does not. It is lost with the
// operator process, which costs one more evacuate pass and one more event
// at most: auditExportWaitEnd bounds the wait by the deadline anyway.
type auditWaitNotes struct {
	mu    sync.Mutex
	notes map[string]auditWaitNote
}

type auditWaitNote struct {
	until  time.Time
	warned bool
}

func (r *NodeReconciler) auditWaits() *auditWaitNotes {
	r.auditWaitOnce.Do(func() { r.waits = &auditWaitNotes{notes: map[string]auditWaitNote{}} })
	return r.waits
}

func (a *auditWaitNotes) get(key string) (auditWaitNote, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w, ok := a.notes[key]
	return w, ok
}

// set records a wait at now, the operator's clock, which until comes from
// too. Notes long past their end go then: their AerolNode went away before
// its node was deleted.
func (a *auditWaitNotes) set(key string, until, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	pruneNotes(a.notes, now, evacuateKeep, func(w auditWaitNote) time.Time { return w.until })
	a.notes[key] = auditWaitNote{until: until}
}

// pruneNotes drops from one of the node controller's in-memory note maps
// (auditWaitNotes, the drain notes, deletedReads) each note whose time is
// more than keep before now: its AerolNode went away without the note
// being taken. Each map prunes so when it adds a note.
func pruneNotes[V any](m map[string]V, now time.Time, keep time.Duration, at func(V) time.Time) {
	for k, v := range m {
		if now.Sub(at(v)) > keep {
			delete(m, k)
		}
	}
}

func noteTime(t time.Time) time.Time { return t }

func (a *auditWaitNotes) warned(key string) bool {
	w, ok := a.get(key)
	return ok && w.warned
}

// warn marks the wait's event as written, noting until for a wait this
// process did not start (the status kept it across a restart).
func (a *auditWaitNotes) warn(key string, until time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w, ok := a.notes[key]
	if !ok {
		w.until = until
	}
	w.warned = true
	a.notes[key] = w
}

func (a *auditWaitNotes) forget(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.notes, key)
}

// progressEvent writes at most one Event per 10% of the node's sandboxes
// moved (P10).
func (r *NodeReconciler) progressEvent(n *v1.AerolNode, before int32, d *v1.DecommissionStatus) {
	total := d.Moved + d.Remaining
	if r.Recorder == nil || total == 0 || d.Moved == before {
		return
	}
	if d.Moved*10/total == before*10/total && d.Remaining != 0 {
		return
	}
	r.Recorder.Event(n, corev1.EventTypeNormal, "Decommissioning",
		fmt.Sprintf("%d of %d sandboxes moved, %d left", d.Moved, total, d.Remaining))
}

// retireMachine returns an emptied machine: its Karpenter NodeClaim is
// deleted, so Karpenter takes the empty machine. Without Karpenter the
// pool's own autoscaler does.
func (r *NodeReconciler) retireMachine(ctx context.Context, node string) {
	if nc := r.nodeClaim(ctx, node); nc != nil {
		_ = client.IgnoreNotFound(r.Delete(ctx, nc))
	}
}

// Decommission passes run in the background (review R3). One pass moves up
// to 8 sandboxes, each waiting for its target to pull the image (up to
// 90 s), so a pass can take minutes. A reconcile that waited for it held
// one of the node controller's workers that long, and with the default of
// one worker, every node in the cell. A reconcile now starts the pass,
// waits EvacuateWait for it (most passes answer in well under that), and
// otherwise comes back for the answer every evacuatePoll. The answer is
// handled exactly as before; the AerolNode still records every step.
const (
	defaultEvacuateWait = 2 * time.Second
	evacuatePoll        = 5 * time.Second
	// maxEvacuations bounds the passes running at once, operator-wide: with
	// many machines cordoned at once (a node group upgrade), each pass's
	// moves still land on the one leader.
	maxEvacuations = 16
	// evacuateRunTimeout bounds a pass's goroutine past its HTTP call's own
	// bound (aerolapi.EvacuateTimeout).
	evacuateRunTimeout = aerolapi.EvacuateTimeout + time.Minute
	// evacuateKeep is how long an answer nobody came back for is kept: its
	// AerolNode went away mid-pass.
	evacuateKeep = 30 * time.Minute
)

// evacuations holds the passes in flight and the answers not yet taken.
type evacuations struct {
	mu   sync.Mutex
	runs map[string]*evacRun
	// drained notes, by key, when the leader last refused a pass as not
	// alive, which shows the node's drain mark stood (drainSeen). Only in
	// memory: an operator that restarts cordons once more at most.
	drained map[string]time.Time
}

// evacRun is one pass. res and err are set before done is closed.
type evacRun struct {
	req    aerolapi.EvacuateRequest
	done   chan struct{}
	res    aerolapi.EvacuateResult
	err    error
	doneAt time.Time
}

// evacKey names a node's pass by its object, not only its name: a worker
// name is random, but a node made again under the same name must not take
// an old answer.
func evacKey(n *v1.AerolNode) string { return n.Name + "/" + string(n.UID) }

func (r *NodeReconciler) evacuations() *evacuations {
	r.evacOnce.Do(func() { r.evacs = &evacuations{runs: map[string]*evacRun{}} })
	return r.evacs
}

func (r *NodeReconciler) evacuateWait() time.Duration {
	if r.EvacuateWait > 0 {
		return r.EvacuateWait
	}
	return defaultEvacuateWait
}

// get is key's pass, running or answered; nil when there is none.
func (e *evacuations) get(key string) *evacRun {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runs[key]
}

// start runs pass for key in the background; nil when maxEvacuations
// passes run already.
func (e *evacuations) start(key string, req aerolapi.EvacuateRequest, pass func(context.Context) (aerolapi.EvacuateResult, error)) *evacRun {
	e.mu.Lock()
	defer e.mu.Unlock()
	running := 0
	for k, run := range e.runs {
		select {
		case <-run.done:
			if time.Since(run.doneAt) > evacuateKeep {
				delete(e.runs, k)
			}
		default:
			running++
		}
	}
	if running >= maxEvacuations {
		return nil
	}
	run := &evacRun{req: req, done: make(chan struct{})}
	e.runs[key] = run
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), evacuateRunTimeout)
		defer cancel()
		res, err := pass(ctx)
		e.mu.Lock()
		run.res, run.err, run.doneAt = res, err, time.Now()
		e.mu.Unlock()
		close(run.done)
	}()
	return run
}

// forget drops key's answer once it is taken.
func (e *evacuations) forget(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.runs, key)
}

// noteDrain records whether the leader's answer to key's last pass was a
// refusal as not alive, which shows the drain mark stood: EvacuateNode
// checks the mark first. An answered pass shows it too, but it moved
// sandboxes, and the passes after it keep their cordon as before. Notes
// past evacuateKeep go: their AerolNode went away.
func (e *evacuations) noteDrain(key string, seen bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !seen {
		delete(e.drained, key)
		return
	}
	now := time.Now()
	pruneNotes(e.drained, now, evacuateKeep, noteTime)
	if e.drained == nil {
		e.drained = map[string]time.Time{}
	}
	e.drained[key] = now
}

// drainSeen reports whether the leader's answer to key's last pass showed
// the drain mark, so the next pass need not cordon again.
func (e *evacuations) drainSeen(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.drained[key]
	return ok
}

// wait reports whether the pass answered within d.
func (run *evacRun) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-run.done:
		return true
	case <-t.C:
		return false
	}
}

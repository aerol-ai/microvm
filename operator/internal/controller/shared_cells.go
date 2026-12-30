package controller

import (
	"context"
	"fmt"
	"sync"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// A shared operator (TrialsOnly: one operator for all trial cells, Phase 6
// item 6) holds rights over every namespace. So it runs a cell only while
// the cell is a control-only trial that names nothing outside its own
// namespace, and it lets go of a cell for good when the cell is handed to
// an operator of its own (trial to paid):
//
//   - HandedOff: the cell carries aerolvm.io/operator: namespaced. The
//     shared operator writes nothing to it, its status included, makes no
//     pod for it, issues its pods no join token and does not follow its
//     pods. The cell's own operator runs it as any other cell. The two
//     never write the same cell, so they never fight over a condition.
//   - NotATrial: the cell is not a control-only trial and was not handed
//     off: nothing runs it. The shared operator says so on the cell, once
//     for each generation (so an operator added without the annotation is
//     not fought), and raises aerolvm_operator_cell_without_operator,
//     which the alert AerolVMCellHasNoOperator reads.
//   - OtherNamespace: the cell names an object in another namespace (its
//     gatewayRef). A tenant could otherwise learn, through its own
//     status, whether another tenant's Gateway exists and where it points.
//     Refused as NotATrial is, and the metric is raised too.
//
// Every read a cell's spec points at goes through refNamespace, which on a
// shared operator is always the cell's own namespace: the refusal is the
// message, refNamespace the guarantee.

// The shared operator's reasons on a cell's Refused condition.
const (
	ReasonNotATrial      = "NotATrial"
	ReasonOtherNamespace = "OtherNamespace"
	// ReasonHandedOff is never written: the shared operator writes nothing
	// to a cell handed off. Join refusals and logs name it.
	ReasonHandedOff = "HandedOff"
)

// handedOff reports whether c is handed to an operator of its own.
func handedOff(c *v1.AerolCluster) bool {
	return c.Annotations[v1.AnnotationOperator] == v1.OperatorNamespaced
}

// sharedRefusal says why a shared operator runs no part of c, as a reason
// and a message, or "" when it runs c.
func sharedRefusal(c *v1.AerolCluster) (reason, why string) {
	switch {
	case handedOff(c):
		return ReasonHandedOff, fmt.Sprintf("AerolCluster %s/%s is handed to an operator of its own (%s: %s); that operator runs it",
			c.Namespace, c.Name, v1.AnnotationOperator, v1.OperatorNamespaced)
	case trialOf(c) == nil:
		return ReasonNotATrial, "this operator watches every namespace and runs control-only trial cells only " +
			"(orchestrator.controlOnly.trial): its rights cover every cell in this Kubernetes cluster. Nothing runs this cell now. " +
			"To run it under an operator of its own (trial to paid), set the annotation " + v1.AnnotationOperator + "=" + v1.OperatorNamespaced +
			" on it and install that operator in this namespace: the Trial to paid runbook"
	case c.Spec.Gateways.GatewayRef != nil && c.Spec.Gateways.GatewayRef.Namespace != "" && c.Spec.Gateways.GatewayRef.Namespace != c.Namespace:
		return ReasonOtherNamespace, fmt.Sprintf("spec.gateways.gatewayRef.namespace is %s: this operator runs the trial cells of many tenants, and reads nothing for a cell outside the cell's own namespace (%s). "+
			"Leave the namespace out, or set it to %s", c.Spec.Gateways.GatewayRef.Namespace, c.Namespace, c.Namespace)
	}
	return "", ""
}

// refNamespace is the namespace of an object c's spec names with ns: ns,
// or c's own when ns is empty. A shared operator always takes c's own
// (see above): it never reads another tenant's objects for c, whatever c
// names. Every such read goes through here.
func (r *ClusterReconciler) refNamespace(c *v1.AerolCluster, ns string) string {
	if r.TrialsOnly || ns == "" {
		return c.Namespace
	}
	return ns
}

// sharedGate is a shared operator's first look at c, before any read of
// its pods or Secrets and before any write. done: the pass ends here.
func (r *ClusterReconciler) sharedGate(ctx context.Context, c *v1.AerolCluster) (done bool, err error) {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	reason, why := sharedRefusal(c)
	switch reason {
	case "":
		r.forgetSharedRefusal(key)
		return false, nil
	case ReasonHandedOff:
		// No write, no requeue: what this operator kept for the cell goes,
		// as for a deleted cell, so its metrics stop too. Taking the
		// annotation off is an edit, which brings the next pass.
		r.forgetCell(key)
		r.forgetSharedRefusal(key)
		return true, nil
	}
	r.forgetCell(key)
	for _, other := range []string{ReasonNotATrial, ReasonOtherNamespace} {
		if other != reason {
			cellsWithoutOperator.DeleteLabelValues(key.Namespace, key.Name, other)
		}
	}
	cellsWithoutOperator.WithLabelValues(key.Namespace, key.Name, reason).Set(1)
	// Once for each generation, and not when the cell already says so: an
	// operator of the cell's own that was added without the annotation
	// clears the condition, and this one must not write it back on every
	// status change. No requeue: an edit of the cell brings the next pass.
	cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused)
	said := cond != nil && cond.Status == metav1.ConditionTrue && cond.Reason == reason && cond.Message == why && c.Status.Phase == "Refused"
	if said || !r.refusals.first(key, c.Generation) {
		r.refusals.note(key, c.Generation)
		return true, nil
	}
	r.setCondition(c, CondRefused, metav1.ConditionTrue, reason, why)
	c.Status.Phase = "Refused"
	if err := r.Status().Update(ctx, c); err != nil {
		r.refusals.forget(key)
		return true, err
	}
	return true, nil
}

// forgetCell drops what the cluster controller keeps for a cell in memory,
// and the cell's series: a cell that is gone, refused, or handed off.
func (r *ClusterReconciler) forgetCell(key types.NamespacedName) {
	r.forgetEdge(key)
	r.forgetSubCA(key)
	r.forgetEnrollment(key)
	r.forgetCredential(key)
	r.forgetNextLogin(key)
	forgetRolloutRetries(key)
	r.gauges.forget(key)
	cellLimitsGeneration.DeleteLabelValues(key.Namespace, key.Name)
}

// forgetSharedRefusal drops a shared operator's refusal of a cell: the
// generation it wrote and the metric.
func (r *ClusterReconciler) forgetSharedRefusal(key types.NamespacedName) {
	r.refusals.forget(key)
	for _, reason := range []string{ReasonNotATrial, ReasonOtherNamespace} {
		cellsWithoutOperator.DeleteLabelValues(key.Namespace, key.Name, reason)
	}
}

// refusedCells is the generation of each cell a shared operator last wrote
// its refusal for.
type refusedCells struct {
	mu   sync.Mutex
	gens map[types.NamespacedName]int64
}

// first reports whether no refusal was written for key at gen, and notes
// that one is.
func (s *refusedCells) first(key types.NamespacedName, gen int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, ok := s.gens[key]; ok && g == gen {
		return false
	}
	if s.gens == nil {
		s.gens = map[types.NamespacedName]int64{}
	}
	s.gens[key] = gen
	return true
}

func (s *refusedCells) note(key types.NamespacedName, gen int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gens == nil {
		s.gens = map[types.NamespacedName]int64{}
	}
	s.gens[key] = gen
}

func (s *refusedCells) forget(key types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.gens, key)
}

// podHandedOff reports whether pod o's cell is handed to an operator of
// its own, read from the cache by the pod's cluster label or, for a pod
// without one (a pre-pull pod), its AerolNode's. A cell it cannot read is
// not: the AerolNode's own pass decides then, and writes nothing for a
// cell handed off.
func podHandedOff(ctx context.Context, r client.Reader, o client.Object) bool {
	cell := o.GetLabels()[LabelCluster]
	if cell == "" {
		var n v1.AerolNode
		if err := r.Get(ctx, types.NamespacedName{Namespace: o.GetNamespace(), Name: o.GetLabels()[LabelNode]}, &n); err != nil {
			return false
		}
		cell = n.Spec.Cluster
	}
	var c v1.AerolCluster
	if err := r.Get(ctx, types.NamespacedName{Namespace: o.GetNamespace(), Name: cell}, &c); err != nil {
		return false
	}
	return handedOff(&c)
}

// runsNoPart reports whether a shared operator runs no part of c.
func runsNoPart(c *v1.AerolCluster) bool {
	reason, _ := sharedRefusal(c)
	return reason != ""
}

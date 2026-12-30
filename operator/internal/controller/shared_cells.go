package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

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
//   - NotATrialNamespace: the cell's namespace does not carry
//     aerolvm.io/trial-cell=true. The chart's admission policy refuses the
//     shared operator's writes in such a namespace (templates/operator.yaml,
//     the trial-cells fence): Kubernetes cannot limit its rights to some
//     namespaces, so the API server limits its writes. This refusal is the
//     same rule, read first, so the operator does not try writes that
//     would fail: it writes nothing, not even the refusal, and raises the
//     metric. A hand-off changes the label (Trial to paid), after which
//     the API server refuses the shared operator's writes to that cell.
//   - NoTrialRelease, NoPodTemplates: the cell's namespace names no Helm
//     release (aerolvm.io/trial-release), or that release's pod-templates
//     ConfigMap is not there or is not its (trial_release.go). Nothing is
//     written, the metric is raised, and the operator looks again soon.
//   - NoSecretAccess: the API server refuses the shared operator the
//     Secrets of the cell's namespace: no RoleBinding there gives it the
//     chart's trial Secrets ClusterRole (secret_namespaces.go). It writes
//     nothing, raises the metric, and looks again a minute later: it does
//     not watch RoleBindings.
//
// Every read a cell's spec points at goes through refNamespace, which on a
// shared operator is always the cell's own namespace: the refusal is the
// message, refNamespace the guarantee.

// The shared operator's reasons on a cell's Refused condition.
const (
	ReasonNotATrial      = "NotATrial"
	ReasonOtherNamespace = "OtherNamespace"
	// ReasonNotATrialNamespace is never written either: the API server
	// would refuse the write. The metric and the logs name it.
	ReasonNotATrialNamespace = "NotATrialNamespace"
	// ReasonHandedOff is never written: the shared operator writes nothing
	// to a cell handed off. Join refusals and logs name it.
	ReasonHandedOff = "HandedOff"
	// ReasonNoSecretAccess is not written either: the metric and the logs
	// name it.
	ReasonNoSecretAccess = "NoSecretAccess"
)

// noSecretAccessRetry is how soon a cell refused NoSecretAccess is looked
// at again.
const noSecretAccessRetry = time.Minute

// noTemplatesRetry is how soon a cell refused NoTrialRelease or
// NoPodTemplates is looked at again. Shorter than a minute: a new cell's
// ConfigMap, made in the same install, may reach the cache just after it.
const noTemplatesRetry = 10 * time.Second

// A shared operator reads which namespaces are trial cells' (its cache
// holds only those).
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// TrialCellLabel marks a trial cell's namespace: the shared operator runs
// cells only in a namespace where it is "true", and the API server refuses
// its writes anywhere else (the chart's admission policy).
const TrialCellLabel = "aerolvm.io/trial-cell"

// TrialNamespaceSelector is what a shared operator's cache selects
// Namespaces by: a namespace without the label reads as not found.
func TrialNamespaceSelector() labels.Selector {
	return labels.SelectorFromSet(labels.Set{TrialCellLabel: "true"})
}

// refusedReasons are the refusals that raise
// aerolvm_operator_cell_without_operator.
var refusedReasons = []string{ReasonNotATrial, ReasonOtherNamespace, ReasonNotATrialNamespace, ReasonNoSecretAccess, ReasonNoTrialRelease, ReasonNoPodTemplates}

// inTrialNamespace reports whether ns carries aerolvm.io/trial-cell=true,
// read through r: a shared operator's cache holds only such namespaces,
// so any other reads as not found.
func inTrialNamespace(ctx context.Context, r client.Reader, ns string) (bool, error) {
	var n corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: ns}, &n); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return n.Labels[TrialCellLabel] == "true", nil
}

// sharedRefusalIn is sharedRefusal with c's namespace read too: a cell
// handed off first (nothing is written to it, whatever its namespace
// says), then a namespace without the label, then the rest, and last,
// for a cell that would run, whether r may read the namespace's Secrets.
func sharedRefusalIn(ctx context.Context, r client.Reader, c *v1.AerolCluster) (reason, why string, err error) {
	reason, why = sharedRefusal(c)
	if reason == ReasonHandedOff {
		return reason, why, nil
	}
	ok, err := inTrialNamespace(ctx, r, c.Namespace)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return ReasonNotATrialNamespace, fmt.Sprintf("namespace %s does not carry %s=true: this operator runs trial cells only in namespaces that do, and the API server refuses its writes anywhere else. "+
			"Label the namespace to run the cell here, or, after a hand-off (Trial to paid), run it with an operator of its own", c.Namespace, TrialCellLabel), nil
	}
	if sa, ok := r.(secretAccess); ok && reason == "" {
		if err := sa.secretsIn(ctx, c.Namespace); err != nil {
			if !apierrors.IsForbidden(err) {
				return "", "", err
			}
			return ReasonNoSecretAccess, fmt.Sprintf("this operator may not read Secrets in namespace %s: its Secret rights come from the chart's trial Secrets ClusterRole, "+
				"bound by a RoleBinding in each trial namespace. Add the RoleBinding (One operator for all trial cells, in the Kubernetes runbook); "+
				"the operator looks again each minute", c.Namespace), nil
		}
	}
	if reason == "" {
		// Last: the release's pod templates (trial_release.go). A cell
		// whose namespace names no release, or whose release's
		// ConfigMap is not there, gets no pod and no join token.
		if _, _, err := readPodTemplates(ctx, r, true, "", c.Namespace); err != nil {
			if rs, rwhy, ok := templatesRefusal(err); ok {
				return rs, rwhy, nil
			}
			return "", "", err
		}
	}
	return reason, why, nil
}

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
// its pods or Secrets and before any write. done: the pass ends here, to
// run again after requeue when that is not 0.
func (r *ClusterReconciler) sharedGate(ctx context.Context, c *v1.AerolCluster) (done bool, requeue time.Duration, err error) {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	reason, why, err := sharedRefusalIn(ctx, r.Client, c)
	if err != nil {
		return true, 0, err
	}
	switch reason {
	case "":
		r.forgetSharedRefusal(key)
		return false, 0, nil
	case ReasonHandedOff:
		// No write, no requeue: what this operator kept for the cell goes,
		// as for a deleted cell, so its metrics stop too. Taking the
		// annotation off is an edit, which brings the next pass.
		r.forgetCell(key)
		r.forgetSharedRefusal(key)
		return true, 0, nil
	}
	r.forgetCell(key)
	for _, other := range refusedReasons {
		if other != reason {
			cellsWithoutOperator.DeleteLabelValues(key.Namespace, key.Name, other)
		}
	}
	cellsWithoutOperator.WithLabelValues(key.Namespace, key.Name, reason).Set(1)
	switch reason {
	case ReasonNotATrialNamespace:
		// No write: the API server would refuse it. Labeling the namespace
		// brings the next pass (the controller watches trial namespaces).
		// The namespace's Secrets go from memory too.
		if sa, ok := r.Client.(secretAccess); ok {
			sa.forgetSecretsIn(key.Namespace)
		}
		r.refusals.forget(key)
		log.FromContext(ctx).Info("not running a cell outside a trial namespace", "cell", key.String(), "why", why)
		return true, 0, nil
	case ReasonNoSecretAccess:
		// No write: nothing here is wrong with the cell. A RoleBinding
		// added brings no event (no watch on RoleBindings), so look again.
		r.refusals.forget(key)
		log.FromContext(ctx).Info("not running a cell whose Secrets this operator may not read", "cell", key.String(), "why", why)
		return true, noSecretAccessRetry, nil
	case ReasonNoTrialRelease, ReasonNoPodTemplates:
		// No write: the namespace's label or the release's ConfigMap is
		// missing, not anything in the cell. A label change wakes the
		// cell (the watch on namespaces), but a ConfigMap does not: no
		// watch on Helm's ConfigMaps. So look again soon: a cell
		// installed a moment before its ConfigMap reached the cache
		// starts then.
		r.refusals.forget(key)
		log.FromContext(ctx).Info("not running a cell with no pod templates of its release", "cell", key.String(), "reason", reason, "why", why)
		return true, noTemplatesRetry, nil
	}
	// Once for each generation, and not when the cell already says so: an
	// operator of the cell's own that was added without the annotation
	// clears the condition, and this one must not write it back on every
	// status change. No requeue: an edit of the cell brings the next pass.
	cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused)
	said := cond != nil && cond.Status == metav1.ConditionTrue && cond.Reason == reason && cond.Message == why && c.Status.Phase == "Refused"
	if said || !r.refusals.first(key, c.Generation) {
		r.refusals.note(key, c.Generation)
		return true, 0, nil
	}
	r.setCondition(c, CondRefused, metav1.ConditionTrue, reason, why)
	c.Status.Phase = "Refused"
	if err := r.Status().Update(ctx, c); err != nil {
		r.refusals.forget(key)
		return true, 0, err
	}
	return true, 0, nil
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
	forgetBackup(key)
	r.gauges.forget(key)
	cellLimitsGeneration.DeleteLabelValues(key.Namespace, key.Name)
}

// forgetSharedRefusal drops a shared operator's refusal of a cell: the
// generation it wrote and the metric.
func (r *ClusterReconciler) forgetSharedRefusal(key types.NamespacedName) {
	r.refusals.forget(key)
	for _, reason := range refusedReasons {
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
func runsNoPart(ctx context.Context, r client.Reader, c *v1.AerolCluster) (bool, error) {
	reason, _, err := sharedRefusalIn(ctx, r, c)
	return reason != "", err
}

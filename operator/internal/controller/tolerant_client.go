package controller

import (
	"context"
	"errors"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The read seam (#2833). An AerolCluster or AerolNode the Go types cannot
// read decodes as a stub (v1alpha1's UnmarshalJSON): its metadata, no
// spec. A Get through these wrappers gives the stub's v1.UndecodableError
// instead, so no caller acts on an empty spec. A List keeps stubs, so
// their names stay visible: listNodes refuses a cell with one, and a List
// of AerolClusters is read for names only (namespaceCells). The
// controllers check again where they start, for a stub that came another
// way.

// TolerantClient is c with the read seam on Get.
func TolerantClient(c client.Client) client.Client { return tolerantClient{c} }

// TolerantReader is r with the read seam on Get.
func TolerantReader(r client.Reader) client.Reader { return tolerantReader{r} }

type tolerantClient struct{ client.Client }

func (c tolerantClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	return undecodable(obj)
}

type tolerantReader struct{ client.Reader }

func (r tolerantReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := r.Reader.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	return undecodable(obj)
}

// undecodable is obj's decode error: nil for every other type.
func undecodable(obj client.Object) error {
	if u, ok := obj.(interface{ Undecodable() error }); ok {
		return u.Undecodable()
	}
	return nil
}

// CondSpecReadable is False on an AerolCluster the operator holds: its
// own stored value, or one of its AerolNodes', does not decode.
const CondSpecReadable = "SpecReadable"

// SpecReadableFieldOwner is the server-side apply field manager of the
// condition's write on an AerolCluster that does not decode.
const SpecReadableFieldOwner = "aerolvm-operator-spec-readable"

// unreadableSet is the objects of one kind held now, for the gauge the
// paging alert reads (AerolVMObjectUnreadable). Each reconciler keeps one.
type unreadableSet struct {
	mu    sync.Mutex
	names map[types.NamespacedName]bool
}

// add reports whether key is newly held.
func (s *unreadableSet) add(kind string, key types.NamespacedName) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names == nil {
		s.names = map[types.NamespacedName]bool{}
	}
	added := !s.names[key]
	s.names[key] = true
	undecodableObjects.WithLabelValues(kind).Set(float64(len(s.names)))
	return added
}

func (s *unreadableSet) drop(kind string, key types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.names[key] {
		return
	}
	delete(s.names, key)
	undecodableObjects.WithLabelValues(kind).Set(float64(len(s.names)))
}

// stubNotRunHere reports a stub cell a shared operator does not run: one
// handed to an operator of its own, or outside a trial namespace. Only
// what a stub has is read, its metadata and its namespace; the other
// reasons (sharedRefusal) need its spec. An operator of one cell runs
// every cell it sees.
func stubNotRunHere(ctx context.Context, trialsOnly bool, rd client.Reader, c *v1.AerolCluster) (bool, error) {
	if !trialsOnly {
		return false, nil
	}
	if handedOff(c) {
		return true, nil
	}
	ok, err := inTrialNamespace(ctx, rd, c.Namespace)
	return !ok, err
}

// holdIfRunHere holds c unless it is a cell this (shared) operator does
// not run: such a cell gets no write (the trial fence would refuse it, and
// the pass would retry for good), no count in the gauge (the alert would
// page for another operator's cell) and no Event.
func (r *ClusterReconciler) holdIfRunHere(ctx context.Context, c *v1.AerolCluster, cause error) (ctrl.Result, error) {
	no, err := stubNotRunHere(ctx, r.TrialsOnly, r.Client, c)
	if err != nil {
		return ctrl.Result{}, err
	}
	if no {
		r.unreadableCells.drop("AerolCluster", types.NamespacedName{Namespace: c.Namespace, Name: c.Name})
		return ctrl.Result{}, nil
	}
	return r.holdUnreadable(ctx, c, cause)
}

// holdUnreadable holds a cell whose own stored value does not decode: no
// node made, rolled or removed, no other write but the condition. Other
// cells go on. The condition goes by server-side apply with its own field
// manager, under the stub's resourceVersion: status.conditions is an
// atomic list, so the apply carries the whole list as the stub's status
// holds it, SpecReadable set, and the other conditions stay. If the
// status does not decode either, the Event and the gauge say it alone.
func (r *ClusterReconciler) holdUnreadable(ctx context.Context, c *v1.AerolCluster, cause error) (ctrl.Result, error) {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	newly := r.unreadableCells.add("AerolCluster", key)
	msg := cause.Error() + ". The operator holds this cell: it makes, rolls and removes none of its nodes until the value is fixed. Other cells go on."
	if c.StatusUnread() {
		if newly {
			r.event(c, corev1.EventTypeWarning, "SpecUnreadable", msg)
		}
		return ctrl.Result{}, nil
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondSpecReadable); cond != nil && cond.Status == metav1.ConditionFalse && cond.Message == msg {
		return ctrl.Result{}, nil
	}
	conds := append([]metav1.Condition(nil), c.Status.Conditions...)
	meta.SetStatusCondition(&conds, metav1.Condition{Type: CondSpecReadable, Status: metav1.ConditionFalse, Reason: "Undecodable",
		Message: msg, ObservedGeneration: c.Generation})
	u, err := conditionsApply(c, conds)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := r.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(SpecReadableFieldOwner), client.ForceOwnership); err != nil {
		if apierrors.IsConflict(err) {
			// It changed since the read: the next pass reads it again.
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	r.event(c, corev1.EventTypeWarning, "SpecUnreadable", msg)
	return ctrl.Result{}, nil
}

// conditionsApply is the apply body for conds on c: its name and
// resourceVersion (the precondition), and status.conditions alone.
func conditionsApply(c *v1.AerolCluster, conds []metav1.Condition) (*unstructured.Unstructured, error) {
	list := make([]any, 0, len(conds))
	for i := range conds {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&conds[i])
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": c.Name, "namespace": c.Namespace, "resourceVersion": c.ResourceVersion},
		"status":   map[string]any{"conditions": list},
	}}
	u.SetGroupVersionKind(v1.GroupVersion.WithKind("AerolCluster"))
	return u, nil
}

// holdForNode holds a cell one of whose AerolNodes does not decode:
// listNodes refused it, so no count, scale step or roll of the cell is
// known to be right. The cell itself reads, so the condition goes with its
// status as usual.
func (r *ClusterReconciler) holdForNode(ctx context.Context, key types.NamespacedName, cause *v1.UndecodableError) (ctrl.Result, error) {
	var c v1.AerolCluster
	if err := r.Get(ctx, key, &c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	msg := cause.Error() + ". The operator holds this cell: it makes, rolls and removes none of its nodes until that AerolNode is fixed. Other cells go on."
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondSpecReadable); cond != nil && cond.Status == metav1.ConditionFalse && cond.Message == msg {
		return ctrl.Result{}, nil
	}
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondSpecReadable, Status: metav1.ConditionFalse, Reason: "NodeUndecodable",
		Message: msg, ObservedGeneration: c.Generation})
	if err := r.Status().Update(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	r.event(&c, corev1.EventTypeWarning, "NodeUnreadable", msg)
	return ctrl.Result{}, nil
}

// asNodeUndecodable is err's UndecodableError when it is an AerolNode's.
func asNodeUndecodable(err error) (*v1.UndecodableError, bool) {
	var u *v1.UndecodableError
	if errors.As(err, &u) && u.Kind == "AerolNode" {
		return u, true
	}
	return nil, false
}

// cellNotRunHere reports, on a shared operator, that the cell named
// cluster in ns is not run here: gone, handed off, outside a trial
// namespace, or any other refusal of a cell that reads (runsNoPart).
func (r *NodeReconciler) cellNotRunHere(ctx context.Context, ns, cluster string) (bool, error) {
	if !r.TrialsOnly {
		return false, nil
	}
	var c v1.AerolCluster
	err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: cluster}, &c)
	switch {
	case apierrors.IsNotFound(err):
		return true, nil
	case v1.IsUndecodable(err) || (err == nil && c.Undecodable() != nil):
		return stubNotRunHere(ctx, true, r.Client, &c)
	case err != nil:
		return false, err
	}
	return runsNoPart(ctx, r.Client, &c)
}

// waitForHeldCell is a node's wait while its cell does not decode: this
// controller does not watch AerolClusters, so it looks again in a minute.
// Not on a shared operator for a cell it does not run: no requeue.
func (r *NodeReconciler) waitForHeldCell(ctx context.Context, c *v1.AerolCluster) (ctrl.Result, error) {
	no, err := stubNotRunHere(ctx, r.TrialsOnly, r.Client, c)
	if err != nil || no {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: time.Minute}, nil
}

// holdUnreadableNode holds an AerolNode that does not decode: its pod is
// neither made nor ended by the node controller until it is fixed. Its
// cell holds too (listNodes). On a shared operator, a node of a cell it
// does not run is left alone: no count, no Event. A stub has no spec, so
// its cell is read from its label.
func (r *NodeReconciler) holdUnreadableNode(ctx context.Context, n *v1.AerolNode, cause error) (ctrl.Result, error) {
	key := types.NamespacedName{Namespace: n.Namespace, Name: n.Name}
	if no, err := r.cellNotRunHere(ctx, n.Namespace, n.Labels[LabelCluster]); err != nil {
		return ctrl.Result{}, err
	} else if no {
		r.unreadableNodes.drop("AerolNode", key)
		return ctrl.Result{}, nil
	}
	if r.unreadableNodes.add("AerolNode", key) && r.Recorder != nil {
		r.Recorder.Event(n, corev1.EventTypeWarning, "SpecUnreadable", cause.Error()+". The operator holds this node until the value is fixed.")
	}
	return ctrl.Result{}, nil
}

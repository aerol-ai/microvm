package controller

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// A cell that has had a pass waits behind a cell the operator has not
// looked at yet, on controller-runtime's own queue. Without this, a cell
// once raised by a change kept normal priority on every requeue, and in
// the 1,000-cell kind run half the cells were never looked at while the
// others came round every few seconds.
func TestSharedRequeuesBehindCellsNotYetSeen(t *testing.T) {
	ctx := context.Background()
	r, _, cl := sharedClusterRig(t, trialIn("trial-a"), trialIn("trial-b"), templatesIn(t, "trial-a"), templatesIn(t, "trial-b"))
	for _, o := range apiServerObjects() {
		if err := cl.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	q := priorityqueue.New[reconcile.Request]("aerolcluster-test")
	defer q.ShutDown()
	a := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "trial-a", Name: "prod"}}
	b := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "trial-b", Name: "prod"}}
	low := handler.LowPriority
	// The initial list adds both at low priority; then a change to A (its
	// AerolNode made, say) raises it.
	q.AddWithOpts(priorityqueue.AddOpts{Priority: &low}, a, b)
	q.AddWithOpts(priorityqueue.AddOpts{}, a)
	_ = q.Len() // the queue takes adds in the background; Len waits for them
	got, prio, _ := q.GetWithPriority()
	if got != a {
		t.Fatalf("the queue gave %v; want A first, which changed", got)
	}
	res, err := r.Reconcile(ctx, got)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter == 0 {
		t.Fatalf("A does not come round again: %+v", res)
	}
	// As controller-runtime requeues it, with the wait already over.
	if res.Priority != nil {
		prio = *res.Priority
	}
	q.AddWithOpts(priorityqueue.AddOpts{Priority: &prio}, got)
	q.Done(got)
	_ = q.Len()
	if next, _, _ := q.GetWithPriority(); next != b {
		t.Fatalf("after A's pass the queue gave %v; want B, not looked at yet", next)
	}

	// An operator of one namespace leaves the priority as it was.
	own := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: r.API, Now: time.Now}
	if res, err := own.Reconcile(ctx, a); err != nil || res.Priority != nil {
		t.Fatalf("an operator of one namespace: %+v, %v; want no priority set", res, err)
	}
}

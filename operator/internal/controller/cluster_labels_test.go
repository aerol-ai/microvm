package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Every object the operator makes for a cluster carries its namespace
// beside its name, in the worker namespace too, where a copy has no owner
// reference to say whose it is. Two cells of one name, from two
// namespaces, that share a worker namespace are told apart by it (#2792).
func TestClusterLabelsNameTheClustersNamespace(t *testing.T) {
	c := testCluster()
	if got := clusterLabels(c); got[LabelCluster] != "prod" || got[LabelClusterNamespace] != testNS {
		t.Fatalf("clusterLabels = %v", got)
	}
	r, _, cl := clusterRig(t, c)
	r.WorkerNamespace = testWorkerNS
	reconcileCluster(t, r)

	ctx := context.Background()
	inWorkers := 0
	for _, ns := range []string{testNS, testWorkerNS} {
		for _, list := range []client.ObjectList{&corev1.ConfigMapList{}, &corev1.SecretList{}, &corev1.ServiceList{}} {
			if err := cl.List(ctx, list, client.InNamespace(ns), client.MatchingLabels{LabelCluster: "prod"}); err != nil {
				t.Fatal(err)
			}
			var objs []client.Object
			switch l := list.(type) {
			case *corev1.ConfigMapList:
				for i := range l.Items {
					objs = append(objs, &l.Items[i])
				}
			case *corev1.SecretList:
				for i := range l.Items {
					objs = append(objs, &l.Items[i])
				}
			case *corev1.ServiceList:
				for i := range l.Items {
					objs = append(objs, &l.Items[i])
				}
			}
			for _, o := range objs {
				if got := o.GetLabels()[LabelClusterNamespace]; got != testNS {
					t.Errorf("%T %s/%s: %s = %q, want %q", o, ns, o.GetName(), LabelClusterNamespace, got, testNS)
				}
				if ns == testWorkerNS {
					inWorkers++
				}
			}
		}
	}
	if inWorkers == 0 {
		t.Fatal("the reconcile made nothing in the worker namespace: the test proves nothing")
	}
	// A node pod carries both too.
	pod := stampServer(t, c, "aerolvm-server", false)
	if pod.Labels[LabelCluster] != "prod" || pod.Labels[LabelClusterNamespace] != testNS {
		t.Errorf("node pod labels %v", pod.Labels)
	}
}

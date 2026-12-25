package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

func withSharedRing(c *v1.AerolCluster, on bool) *v1.AerolCluster {
	if on {
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[AnnotationInsecureSharedRing] = "true"
	} else {
		delete(c.Annotations, AnnotationInsecureSharedRing)
	}
	return c
}

func ringRecord(on bool) *bool { return &on }

// The record follows the annotation until the cell starts and is kept
// after (#2199): a change on a started cell is refused, the same value
// again is not, and a cell that started before the record existed records
// the annotation as it is.
func TestSyncSharedRing(t *testing.T) {
	someNode := []v1.AerolNode{*server("prod-server-0", v1.StateServing)}
	for _, tc := range []struct {
		name    string
		c       *v1.AerolCluster
		nodes   []v1.AerolNode
		rec     *bool
		refuse  string
		wantRec *bool
	}{
		{name: "a cell of its own", c: testCluster()},
		{name: "not started, no record, no annotation", c: controlOnlyCluster(), wantRec: ringRecord(false)},
		{name: "not started, no record, the annotation", c: withSharedRing(controlOnlyCluster(), true), wantRec: ringRecord(true)},
		{name: "not started, the annotation dropped before the start", c: controlOnlyCluster(), rec: ringRecord(true), wantRec: ringRecord(false)},
		{name: "not started, the annotation added before the start", c: withSharedRing(controlOnlyCluster(), true), rec: ringRecord(false), wantRec: ringRecord(true)},
		{name: "started, the same annotation again", c: withSharedRing(controlOnlyCluster(), true), nodes: someNode, rec: ringRecord(true), wantRec: ringRecord(true)},
		{name: "started, still no annotation", c: controlOnlyCluster(), nodes: someNode, rec: ringRecord(false), wantRec: ringRecord(false)},
		{name: "started, the annotation added", c: withSharedRing(controlOnlyCluster(), true), nodes: someNode, rec: ringRecord(false),
			refuse: "The cell started with the control ring alone (no annotation)", wantRec: ringRecord(false)},
		{name: "started, the annotation removed", c: controlOnlyCluster(), nodes: someNode, rec: ringRecord(true),
			refuse: `The cell started with one shared key ring (the annotation set to "true")`, wantRec: ringRecord(true)},
		{name: "started by the Bootstrapped condition alone, the annotation added", c: bootstrapped(withSharedRing(controlOnlyCluster(), true)), rec: ringRecord(false),
			refuse: "cannot change on a cell that has started", wantRec: ringRecord(false)},
		{name: "started before the record existed: the annotation as it is", c: withSharedRing(controlOnlyCluster(), true), nodes: someNode, wantRec: ringRecord(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.c.Status.InsecureSharedRing = tc.rec
			got := syncSharedRing(tc.c, tc.nodes)
			if (tc.refuse == "") != (got == "") || !strings.Contains(got, tc.refuse) {
				t.Fatalf("refusal %q, want %q", got, tc.refuse)
			}
			if tc.refuse != "" && (!strings.Contains(got, AnnotationInsecureSharedRing) || !strings.Contains(got, "Nothing was restarted")) {
				t.Fatalf("refusal %q does not name the annotation and say nothing was restarted", got)
			}
			rec := tc.c.Status.InsecureSharedRing
			switch {
			case tc.wantRec == nil && rec != nil:
				t.Fatalf("record %v, want none", *rec)
			case tc.wantRec != nil && (rec == nil || *rec != *tc.wantRec):
				t.Fatalf("record %v, want %v", rec, *tc.wantRec)
			}
		})
	}
}

// A server pod is made with the recorded ring once there is a record, so
// a pod made again after a refused change holds the ring the other
// servers hold; the annotation counts only before the first record.
func TestSharedRingStampFollowsRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		annotation bool
		rec        *bool
		want       string
	}{
		{name: "no record, no annotation", want: "<unset>"},
		{name: "no record, the annotation", annotation: true, want: "true"},
		{name: "recorded shared, the annotation removed", rec: ringRecord(true), want: "true"},
		{name: "recorded control ring, the annotation added", annotation: true, rec: ringRecord(false), want: "<unset>"},
		{name: "recorded shared, the annotation kept", annotation: true, rec: ringRecord(true), want: "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := withSharedRing(controlOnlyCluster(), tc.annotation)
			c.Status.InsecureSharedRing = tc.rec
			pod := stampedServer(t, c, "prod-server-1", "pod-1")
			if got := env(pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)], "SB_CLUSTER_INSECURE_SHARED_RING"); got != tc.want {
				t.Fatalf("SB_CLUSTER_INSECURE_SHARED_RING = %q, want %q", got, tc.want)
			}
		})
	}
}

// The record is kept on a pass refused for another reason too, so a cell
// refused since the operator upgrade still takes its ring at the first
// pass. That other reason wins over a ring change: the AerolCluster names
// one refusal, the one found first.
func TestSharedRingRecordedWhileRefused(t *testing.T) {
	bad := func(c *v1.AerolCluster) *v1.AerolCluster {
		c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"no-port"}
		return c
	}
	c := startedControlOnly(bad(withSharedRing(limitsCell(), true)))
	r, _, cl := clusterRig(t, c, server("prod-server-0", v1.StateServing))
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if cond == nil || cond.Reason != "Unsupported" || got.Status.InsecureSharedRing == nil || !*got.Status.InsecureSharedRing {
		t.Fatalf("refused for a bad endpoint: refused %+v, record %v, want Unsupported and true recorded", cond, got.Status.InsecureSharedRing)
	}

	// The annotation removed while the bad endpoint stays: still the
	// endpoint's refusal, and the record is kept.
	withSharedRing(got, false)
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	cond = meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if cond == nil || cond.Reason != "Unsupported" || !strings.Contains(cond.Message, "no-port") || got.Status.InsecureSharedRing == nil || !*got.Status.InsecureSharedRing {
		t.Fatalf("both wrong: refused %+v, record %v, want the endpoint's refusal and true kept", cond, got.Status.InsecureSharedRing)
	}
}

// The check reads the cell's nodes; when they cannot be listed, the pass
// stops with the API server's error, on a control-only cell that is not a
// trial too, and writes no record.
func TestSharedRingNodesUnlisted(t *testing.T) {
	failNodeLists := func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*v1.AerolNodeList); ok {
			return errAPIAway
		}
		return cl.List(ctx, list, opts...)
	}
	cl := interceptedCellClient(t, interceptor.Funcs{List: failNodeLists}, startedControlOnly(controlOnlyCluster()))
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: newFakeAPI().factory, Now: time.Now}
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); !errors.Is(err, errAPIAway) {
		t.Fatalf("reconcile with the nodes unlisted = %v, want the API server's error", err)
	}
	var got v1.AerolCluster
	if err := cl.Get(context.Background(), key, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.InsecureSharedRing != nil {
		t.Fatalf("a record written with the nodes unread: %v", *got.Status.InsecureSharedRing)
	}
}

// Through the whole reconcile, on a started control-only cell: the record
// is written; the annotation added later is Refused with its own reason
// and ends no pod; put back as it was, the cell goes on with nothing
// restarted; applied again as it is, nothing changes.
func TestSharedRingChangeRefusedThroughReconcile(t *testing.T) {
	ctx := context.Background()
	// A trial: the one control-only cell that runs one server.
	c := startedControlOnly(trialCluster())
	c.Status.Version = c.Spec.Version
	pod := stampedServer(t, c, "prod-server-0", "pod-0")
	r, api, cl := clusterRig(t, c, server("prod-server-0", v1.StateServing), pod)
	api.members = voters("prod-server-0", "prod-server-0")
	rec, ok := r.Recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatalf("recorder %T", r.Recorder)
	}
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	setAnnotation := func(on bool) {
		t.Helper()
		var got v1.AerolCluster
		if err := cl.Get(ctx, key, &got); err != nil {
			t.Fatal(err)
		}
		if err := cl.Update(ctx, withSharedRing(&got, on)); err != nil {
			t.Fatal(err)
		}
	}
	podLeft := func(when string) {
		t.Helper()
		if uid := (&cellRig{cl: cl}).podUID(t, "prod-server-0"); uid != "pod-0" {
			t.Fatalf("%s: the server's pod is %q, want pod-0 left running", when, uid)
		}
		for {
			select {
			case e := <-rec.Events:
				if strings.Contains(e, "CellLimitsRestart") {
					t.Fatalf("%s: a restart event: %q", when, e)
				}
				continue
			default:
			}
			return
		}
	}

	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil {
		t.Fatalf("first pass refused: %+v", cond)
	}
	if got.Status.InsecureSharedRing == nil || *got.Status.InsecureSharedRing {
		t.Fatalf("first pass: record %v, want false", got.Status.InsecureSharedRing)
	}
	podLeft("first pass")

	setAnnotation(true)
	for range 2 {
		got = reconcileCluster(t, r)
		cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
		if cond == nil || cond.Reason != "SharedRingChanged" || !strings.Contains(cond.Message, AnnotationInsecureSharedRing) || got.Status.Phase != "Refused" {
			t.Fatalf("the annotation added: refused %+v, phase %q", cond, got.Status.Phase)
		}
		if got.Status.InsecureSharedRing == nil || *got.Status.InsecureSharedRing {
			t.Fatalf("the annotation added: record %v, want false kept", got.Status.InsecureSharedRing)
		}
		podLeft("the annotation added")
	}

	setAnnotation(false)
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil {
		t.Fatalf("put back: still refused %+v", cond)
	}
	podLeft("put back")

	setAnnotation(false)
	for range 2 {
		got = reconcileCluster(t, r)
		if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil || got.Status.InsecureSharedRing == nil || *got.Status.InsecureSharedRing {
			t.Fatalf("applied again: refused %+v, record %v", cond, got.Status.InsecureSharedRing)
		}
		podLeft("applied again")
	}
	if api.transfers != 0 {
		t.Fatalf("%d leadership transfers", api.transfers)
	}
}

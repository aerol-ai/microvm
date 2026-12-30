package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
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

// reconcileResult runs one pass and returns its result and error, which
// reconcileCluster does not.
func reconcileResult(r *ClusterReconciler) (ctrl.Result, error) {
	return r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}})
}

// A pass that changes the record of a cell that has not started stores it
// and makes nothing else, so no node is made from a record held only in
// memory (#2256); the next pass goes on. A started cell, a record that is
// already stored, and a refused pass go on as before.
func TestSharedRingStoredBeforeTheFirstNode(t *testing.T) {
	ctx := context.Background()
	notStarted := func(annotation bool, rec *bool) *v1.AerolCluster {
		c := withSharedRing(controlOnlyCluster(), annotation)
		c.Status.InsecureSharedRing = rec
		// The control ring's record already stored: only the shared
		// ring's moves here (TestControlRingStoredBeforeTheFirstNode).
		c.Status.ControlRing = custodyFileRec()
		// A spec edit the status has not seen yet: the pass that stores
		// the record must also record that it saw it.
		c.Generation, c.Status.ObservedGeneration = 2, 1
		return c
	}
	// Refused on an earlier pass (a bad link endpoint), and fixed in the
	// edit that also changes the annotation.
	wasRefused := func(c *v1.AerolCluster) *v1.AerolCluster {
		meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondRefused, Status: metav1.ConditionTrue, Reason: "Unsupported", Message: "test"})
		c.Status.Phase = "Refused"
		return c
	}
	badEndpoint := func(c *v1.AerolCluster) *v1.AerolCluster {
		c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"no-port"}
		return c
	}
	for _, tc := range []struct {
		name    string
		c       *v1.AerolCluster
		objs    []client.Object
		stores  bool  // the first pass only stores the record
		refused bool  // the first pass is refused
		wantRec *bool // the record after the first pass
	}{
		{name: "a new cell, no annotation", c: notStarted(false, nil), stores: true, wantRec: ringRecord(false)},
		{name: "a new cell, the annotation", c: notStarted(true, nil), stores: true, wantRec: ringRecord(true)},
		{name: "not started, the annotation added since the record", c: notStarted(true, ringRecord(false)), stores: true, wantRec: ringRecord(true)},
		{name: "not started, the annotation dropped since the record", c: notStarted(false, ringRecord(true)), stores: true, wantRec: ringRecord(false)},
		{name: "not started, the record already stored", c: notStarted(true, ringRecord(true)), wantRec: ringRecord(true)},
		{name: "started, no record yet", c: startedControlOnly(withSharedRing(controlOnlyCluster(), true)),
			objs: []client.Object{server("prod-server-0", v1.StateServing)}, wantRec: ringRecord(true)},
		// Started by its server alone: a restore, or a status that was
		// lost, leaves Bootstrapped unset on a running cell.
		{name: "a server and no Bootstrapped condition, no record yet", c: notStarted(true, nil),
			objs: []client.Object{server("prod-server-0", v1.StateServing)}, wantRec: ringRecord(true)},
		{name: "a refused cell fixed with the annotation changed", c: wasRefused(notStarted(true, ringRecord(false))), stores: true, wantRec: ringRecord(true)},
		{name: "a new cell refused for another reason", c: badEndpoint(notStarted(true, nil)), refused: true, wantRec: ringRecord(true)},
		{name: "a cell of its own", c: testCluster()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, cl := clusterRig(t, tc.c, tc.objs...)
			res, err := reconcileResult(r)
			if err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			var got v1.AerolCluster
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
				t.Fatal(err)
			}
			rec := got.Status.InsecureSharedRing
			if (tc.wantRec == nil) != (rec == nil) || (rec != nil && *rec != *tc.wantRec) {
				t.Fatalf("stored record %v, want %v", rec, tc.wantRec)
			}
			cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
			if (cond != nil) != tc.refused || (tc.refused && got.Status.Phase != "Refused") {
				t.Fatalf("refused %+v, phase %q; want refused %v", cond, got.Status.Phase, tc.refused)
			}
			// Services come before any node in a pass: none made means the
			// pass stopped at the record.
			var svc corev1.Service
			made := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: ServersService("prod")}, &svc) == nil
			servers := len(nodesByRole(t, cl)[v1.RoleServer])
			switch {
			case tc.stores && (made || servers != 0 || res.RequeueAfter != time.Second):
				t.Fatalf("the record's pass made objects (service %v, servers %d) or did not come back in a second (%v)", made, servers, res.RequeueAfter)
			case !tc.stores && !tc.refused && !made:
				t.Fatalf("the pass stopped at the record: no %s", ServersService("prod"))
			}
			if !tc.stores {
				return
			}
			// The record's pass writes the status as a whole pass would:
			// the phase leaves Refused, and the spec it saw is recorded.
			if got.Status.Phase != "Bootstrapping" || got.Status.ObservedGeneration != got.Generation {
				t.Fatalf("the record's pass: phase %q, observed generation %d of %d; want Bootstrapping and %d", got.Status.Phase, got.Status.ObservedGeneration, got.Generation, got.Generation)
			}
			// The next pass goes on: server 0 is made, from the stored record.
			reconcileCluster(t, r)
			if servers := nodesByRole(t, cl)[v1.RoleServer]; len(servers) != 1 {
				t.Fatalf("the pass after the record: servers %v, want server 0", servers)
			}
		})
	}
}

// The window #2256 closes, through the whole reconcile: the first status
// write of a new cell fails, and its annotation is changed before the
// next pass. The record must still name the ring the first server pod is
// made with, and a later change must be refused, not recorded. The test
// plays the node controller: after each pass it makes a missing server
// pod from the AerolCluster as stored, as the node controller reads it.
func TestSharedRingRecordMatchesThePodsAfterAFailedFirstWrite(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	writes := 0
	failFirstStatusWrite := func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
		if _, ok := obj.(*v1.AerolCluster); ok {
			if writes++; writes == 1 {
				return errAPIAway
			}
		}
		return cl.SubResource(sub).Update(ctx, obj, opts...)
	}
	cl := interceptedCellClient(t, interceptor.Funcs{SubResourceUpdate: failFirstStatusWrite}, withSharedRing(controlOnlyCluster(), true))
	api := newFakeAPI()
	api.ready = false
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	stored := func() *v1.AerolCluster {
		t.Helper()
		var c v1.AerolCluster
		if err := cl.Get(ctx, key, &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	nodeController := func() {
		t.Helper()
		for _, n := range nodesByRole(t, cl)[v1.RoleServer] {
			var pod corev1.Pod
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: n.Name}, &pod); err == nil {
				continue
			}
			if err := cl.Create(ctx, stampedServer(t, stored(), n.Name, "pod-"+n.Name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	pass := func() error {
		t.Helper()
		_, err := reconcileResult(r)
		nodeController()
		return err
	}
	setAnnotation := func(on bool) {
		t.Helper()
		if err := cl.Update(ctx, withSharedRing(stored(), on)); err != nil {
			t.Fatal(err)
		}
	}

	if err := pass(); !errors.Is(err, errAPIAway) {
		t.Fatalf("first pass = %v, want the failed status write", err)
	}
	setAnnotation(false)
	for i := 0; i < 3; i++ {
		if err := pass(); err != nil {
			t.Fatalf("pass %d: %v", i+2, err)
		}
	}
	c := stored()
	if c.Status.InsecureSharedRing == nil {
		t.Fatal("no record after four passes")
	}
	var pod corev1.Pod
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-server-0"}, &pod); err != nil {
		t.Fatalf("server 0's pod: %v", err)
	}
	held := env(pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)], "SB_CLUSTER_INSECURE_SHARED_RING") == "true"
	if held != *c.Status.InsecureSharedRing {
		t.Fatalf("server 0's pod holds the shared ring %v, the record says %v", held, *c.Status.InsecureSharedRing)
	}

	// The cell has started: a change now is refused, and the record stays.
	setAnnotation(!held)
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	c = stored()
	cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused)
	if cond == nil || cond.Reason != "SharedRingChanged" || c.Status.InsecureSharedRing == nil || *c.Status.InsecureSharedRing != held {
		t.Fatalf("the annotation changed after the start: refused %+v, record %v; want SharedRingChanged and %v kept", cond, c.Status.InsecureSharedRing, held)
	}
}

// #2256 review P2: the reconciler's AerolNode list comes from the informer
// cache, which can lag the API server by a pass. Server 0 is made in one
// pass; the annotation changes; the next pass's cached list does not have
// server 0 yet, so the cell looks not started and the record would follow
// the annotation. Meanwhile the node controller makes server 0's pod from
// the record as it was. The pass must look past the cache, find server 0
// and wait, writing nothing, so the record keeps naming the ring server 0
// holds and the change is refused once the cache catches up. The second
// row makes the same edit fix nothing else: the cell is refused for
// another reason too, and a refused pass writes its record with its
// condition, so it must wait as well.
func TestSharedRingKeptWhenTheNodeCacheLags(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	for _, tc := range []struct {
		name       string
		edit       func(*v1.AerolCluster)
		wantReason string
	}{
		{name: "the annotation alone", edit: func(*v1.AerolCluster) {}, wantReason: "SharedRingChanged"},
		{name: "the annotation and another refusal", edit: func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"no-port"}
		}, wantReason: "Unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hide := false
			hideNodes := func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*v1.AerolNodeList); ok && hide {
					return nil
				}
				return cl.List(ctx, list, opts...)
			}
			// base is the API server; cl, the reconciler's cached client,
			// misses the AerolNodes while hide is set.
			base := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}, &v1.AerolNode{}).
				WithObjects(withSharedRing(controlOnlyCluster(), true)).Build()
			cl := interceptor.NewClient(base, interceptor.Funcs{List: hideNodes})
			api := newFakeAPI()
			api.ready = false
			r := &ClusterReconciler{Client: cl, Reader: base, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
			stored := func() *v1.AerolCluster {
				t.Helper()
				var c v1.AerolCluster
				if err := base.Get(ctx, key, &c); err != nil {
					t.Fatal(err)
				}
				return &c
			}
			// Pass 1 stores the record, pass 2 makes server 0.
			for i := 0; i < 2; i++ {
				if _, err := reconcileResult(r); err != nil {
					t.Fatalf("pass %d: %v", i+1, err)
				}
			}
			if servers := nodesByRole(t, base)[v1.RoleServer]; len(servers) != 1 {
				t.Fatalf("servers after two passes: %v, want server 0", servers)
			}
			// What the node controller reads when it makes server 0's pod.
			seenByNodeController := stored()
			edited := withSharedRing(stored(), false)
			tc.edit(edited)
			if err := base.Update(ctx, edited); err != nil {
				t.Fatal(err)
			}
			before := stored()

			hide = true
			res, err := reconcileResult(r)
			hide = false
			if err != nil || res.RequeueAfter != time.Second {
				t.Fatalf("the pass with a stale node list = %+v, %v; want to come back in a second", res, err)
			}
			if after := stored(); after.ResourceVersion != before.ResourceVersion {
				t.Fatalf("the pass with a stale node list wrote the cell: record %v, conditions %v", after.Status.InsecureSharedRing, after.Status.Conditions)
			}

			if err := base.Create(ctx, stampedServer(t, seenByNodeController, "prod-server-0", "pod-prod-server-0")); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if _, err := reconcileResult(r); err != nil {
					t.Fatalf("pass %d after the cache caught up: %v", i+1, err)
				}
			}
			var pod corev1.Pod
			if err := base.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-server-0"}, &pod); err != nil {
				t.Fatal(err)
			}
			held := env(pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)], "SB_CLUSTER_INSECURE_SHARED_RING") == "true"
			c := stored()
			if !held || c.Status.InsecureSharedRing == nil || *c.Status.InsecureSharedRing != held {
				t.Fatalf("server 0's pod holds the shared ring %v, the record says %v", held, c.Status.InsecureSharedRing)
			}
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused); cond == nil || cond.Reason != tc.wantReason {
				t.Fatalf("refused %+v, want %s", cond, tc.wantReason)
			}
		})
	}
}

// The look past the cache fails (the API server is away): the pass
// returns the error and writes nothing, so a retried pass looks again
// before the record can move.
func TestSharedRingPastCacheListFails(t *testing.T) {
	ctx := context.Background()
	failNodeLists := func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*v1.AerolNodeList); ok {
			return errAPIAway
		}
		return cl.List(ctx, list, opts...)
	}
	base := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}, &v1.AerolNode{}).
		WithObjects(withSharedRing(controlOnlyCluster(), true)).Build()
	api := newFakeAPI()
	api.ready = false
	r := &ClusterReconciler{Client: base, Reader: interceptor.NewClient(base, interceptor.Funcs{List: failNodeLists}),
		Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	if _, err := reconcileResult(r); !errors.Is(err, errAPIAway) {
		t.Fatalf("reconcile = %v, want the failed list", err)
	}
	var c v1.AerolCluster
	if err := base.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	if c.Status.InsecureSharedRing != nil || len(nodesByRole(t, base)[v1.RoleServer]) != 0 {
		t.Fatalf("the pass wrote the record %v or made a server", c.Status.InsecureSharedRing)
	}
}

// The pass that only stores the record writes the whole status, as the
// pass's last write would: on a new cell with its own edge host zone, the
// EdgeHostZoneRisk condition (#2282) comes with the record, not a pass
// later.
func TestSharedRingRecordPassCarriesTheEdgeZoneCondition(t *testing.T) {
	ctx := context.Background()
	c := withSharedRing(controlOnlyCluster(), true)
	// An edge domain needs role pins (#2268).
	pinControlOnly(c)
	c.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme.aerol.cloud"
	c.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"lb.bank.example.com"}
	r, _, cl := clusterRig(t, c)
	res, err := reconcileResult(r)
	if err != nil || res.RequeueAfter != time.Second {
		t.Fatalf("first pass = %+v, %v; want only the record stored", res, err)
	}
	var got v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	if rec := got.Status.InsecureSharedRing; rec == nil || !*rec {
		t.Fatalf("record %v, want true", rec)
	}
	if refused := meta.FindStatusCondition(got.Status.Conditions, CondRefused); refused != nil {
		t.Fatalf("refused: %s", refused.Message)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondEdgeHostZoneRisk); cond == nil || cond.Reason != "OwnZone" {
		t.Fatalf("the record's pass wrote the edge zone condition %+v, want OwnZone", cond)
	}
}

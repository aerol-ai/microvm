package controller

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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

// ringEnv is a server pod's shared-ring setting.
func ringEnv(v string) corev1.EnvVar { return corev1.EnvVar{Name: envSharedRing, Value: v} }

// ringPod is a server's pod holding the given shared-ring settings.
func ringPod(name string, env ...corev1.EnvVar) *corev1.Pod {
	return limitsPod(name, "uid-"+name, env...)
}

// A pod's ring is read as sandboxd reads its setting: trimmed, empty or
// absent is the control ring, otherwise a bool, the last of a repeated
// name winning. A value from a reference, one that is not a bool, or no
// agent container cannot be read.
func TestPodRing(t *testing.T) {
	fromSecret := corev1.EnvVar{Name: envSharedRing, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k"}}}
	for _, tc := range []struct {
		name   string
		pod    *corev1.Pod
		shared bool
		why    string
	}{
		{name: "absent", pod: ringPod("p")},
		{name: "true", pod: ringPod("p", ringEnv("true")), shared: true},
		{name: "spaces and capitals", pod: ringPod("p", ringEnv("  TRUE \n")), shared: true},
		{name: "1", pod: ringPod("p", ringEnv("1")), shared: true},
		{name: "false", pod: ringPod("p", ringEnv("false"))},
		{name: "0", pod: ringPod("p", ringEnv("0"))},
		{name: "empty", pod: ringPod("p", ringEnv(""))},
		{name: "blank", pod: ringPod("p", ringEnv("   "))},
		{name: "repeated: the last wins", pod: ringPod("p", ringEnv("true"), ringEnv("false"))},
		{name: "repeated: a reference first, a value last", pod: ringPod("p", fromSecret, ringEnv("true")), shared: true},
		{name: "a reference", pod: ringPod("p", fromSecret), why: "valueFrom"},
		{name: "a value last, then a reference", pod: ringPod("p", ringEnv("true"), fromSecret), why: "valueFrom"},
		{name: "not a bool", pod: ringPod("p", ringEnv("yes")), why: `"yes", not true or false`},
		{name: "a long value is cut", pod: ringPod("p", ringEnv(strings.Repeat("é", 30))), why: `"` + strings.Repeat("é", 20) + `…"`},
		{name: "no agent container", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "other", Env: []corev1.EnvVar{ringEnv("true")}}}}},
			why: "no agent container"},
		{name: "set on another container only", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "other", Env: []corev1.EnvVar{ringEnv("true")}}, {Name: AgentContainer}}}}},
		// The operator sets the ring only as a plain value; an envFrom on
		// the agent (a chart's own) does not make its ring unreadable.
		{name: "an envFrom and no setting", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer,
			EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}}}}}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared, why := podRing(tc.pod)
			if shared != tc.shared || (tc.why == "") != (why == "") || !strings.Contains(why, tc.why) {
				t.Fatalf("podRing = %v, %q; want %v, %q", shared, why, tc.shared, tc.why)
			}
		})
	}
}

// Through the reconcile, on a cell that started with no record (one made
// by an operator from before #2247): the record is taken from the server
// pods; the annotation is then held to it (SharedRingChanged) with a
// Warning that says where the record came from; pods that differ, or one
// that cannot be read, are refused as SharedRingMixed with no record; and
// with no server pod the annotation is recorded, as before. No row ends a
// pod.
func TestSharedRingFromPods(t *testing.T) {
	ending := func(p *corev1.Pod) *corev1.Pod {
		now := metav1.Now()
		p.DeletionTimestamp, p.Finalizers = &now, []string{"test/hold"}
		return p
	}
	fromSecret := corev1.EnvVar{Name: envSharedRing, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k"}}}
	s0, s1 := server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing)
	// A gateway AerolNode of this cell, listed with its servers.
	gw := node("prod-gw-0", v1.RoleGateway, "", "z-a")
	gw.Labels = map[string]string{LabelCluster: "prod", LabelComponent: v1.RoleGateway}
	for _, tc := range []struct {
		name       string
		full       bool // a started cell that is not control-only
		annotation bool
		rec        *bool // the record before the pass
		objs       []client.Object
		wantRec    *bool  // the record after the pass
		reason     string // the Refused reason, or ""
		message    []string
		event      bool // a SharedRingFromPods Warning
	}{
		{name: "the pods hold the shared ring, so does the annotation", annotation: true,
			objs: []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name, ringEnv("true"))}, wantRec: ringRecord(true)},
		{name: "the pods hold the control ring, no annotation",
			objs: []client.Object{s0, s1, ringPod(s0.Name), ringPod(s1.Name, ringEnv("false"))}, wantRec: ringRecord(false)},
		{name: "the pods hold the shared ring, the annotation taken off",
			objs:    []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name, ringEnv("true"))},
			wantRec: ringRecord(true), reason: "SharedRingChanged", message: []string{`The cell started with one shared key ring`}, event: true},
		{name: "the pods hold the control ring, the annotation added", annotation: true,
			objs:    []client.Object{s0, ringPod(s0.Name)},
			wantRec: ringRecord(false), reason: "SharedRingChanged", message: []string{"The cell started with the control ring alone"}, event: true},
		{name: "a server with no pod is skipped", annotation: true,
			objs: []client.Object{s0, s1, ringPod(s1.Name, ringEnv("true"))}, wantRec: ringRecord(true)},
		{name: "no server pod: the annotation, as before", annotation: true,
			objs: []client.Object{s0, s1}, wantRec: ringRecord(true)},
		{name: "the pods differ", annotation: true,
			objs:   []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name)},
			reason: "SharedRingMixed", message: []string{"prod-server-0 hold one shared key ring", "prod-server-1 hold the control ring alone", "A new AerolCluster", "kubernetes.md"}},
		{name: "an ending pod counts",
			objs:   []client.Object{s0, s1, ringPod(s0.Name), ending(ringPod(s1.Name, ringEnv("true")))},
			reason: "SharedRingMixed", message: []string{"prod-server-1 hold one shared key ring"}},
		{name: "a dead server's pod counts",
			objs:   []client.Object{s0, server("prod-server-2", v1.StateDead), ringPod(s0.Name), ringPod("prod-server-2", ringEnv("true"))},
			reason: "SharedRingMixed", message: []string{"prod-server-2 hold one shared key ring"}},
		{name: "a pod that cannot be read", annotation: true,
			objs:   []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name, fromSecret)},
			reason: "SharedRingMixed", message: []string{"prod-server-1's ring cannot be read", "valueFrom"}},
		{name: "a gateway's pod does not count",
			objs:    []client.Object{s0, gw, ringPod(s0.Name), ringPod(gw.Name, ringEnv("true"))},
			wantRec: ringRecord(false)},
		{name: "a record already there: the pods are not read",
			rec:     ringRecord(false),
			objs:    []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name)},
			wantRec: ringRecord(false)},
		// The shared ring is a control-only switch: a cell that is not
		// control-only gets no record from its pods, whatever they hold.
		{name: "a cell that is not control-only, its pods agree", full: true,
			objs: []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name, ringEnv("true"))}},
		{name: "a cell that is not control-only, one pod's ring from valueFrom", full: true,
			objs: []client.Object{s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name, fromSecret)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := startedControlOnly(withSharedRing(limitsCell(), tc.annotation))
			if tc.full {
				c = bootstrapped(withSharedRing(testCluster(), tc.annotation))
			}
			c.Status.InsecureSharedRing = tc.rec
			r, _, cl := clusterRig(t, c, tc.objs...)
			rec, ok := r.Recorder.(*record.FakeRecorder)
			if !ok {
				t.Fatalf("recorder %T", r.Recorder)
			}
			uids := podUIDs(t, cl)
			// Twice: a refusal stays the same on the next pass, and a record
			// taken once is kept.
			for pass := 1; pass <= 2; pass++ {
				got := reconcileCluster(t, r)
				if r := got.Status.InsecureSharedRing; (tc.wantRec == nil) != (r == nil) || (r != nil && *r != *tc.wantRec) {
					t.Fatalf("pass %d: record %v, want %v", pass, r, tc.wantRec)
				}
				cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
				switch {
				case tc.reason == "" && cond != nil:
					t.Fatalf("pass %d: refused %+v", pass, cond)
				case tc.reason != "" && (cond == nil || cond.Reason != tc.reason || got.Status.Phase != "Refused"):
					t.Fatalf("pass %d: refused %+v, phase %q; want %s", pass, cond, got.Status.Phase, tc.reason)
				}
				for _, m := range tc.message {
					if !strings.Contains(cond.Message, m) {
						t.Fatalf("pass %d: message %q does not say %q", pass, cond.Message, m)
					}
				}
				if tc.reason != "" && !strings.Contains(cond.Message, "Nothing was restarted") && !strings.Contains(cond.Message, "nothing was restarted") {
					t.Fatalf("pass %d: message %q does not say nothing was restarted", pass, cond.Message)
				}
			}
			var warned []string
			for len(rec.Events) > 0 {
				if e := <-rec.Events; strings.Contains(e, "SharedRingFromPods") {
					warned = append(warned, e)
				}
			}
			if tc.event != (len(warned) == 1) {
				t.Fatalf("SharedRingFromPods events %q; want one: %v", warned, tc.event)
			}
			if tc.event && (!strings.HasPrefix(warned[0], corev1.EventTypeWarning) || !strings.Contains(warned[0], "read from the running server pods") || !strings.Contains(warned[0], AnnotationInsecureSharedRing)) {
				t.Fatalf("event %q: want a Warning naming the pods and the annotation", warned[0])
			}
			for name, uid := range uids {
				if now := podUIDs(t, cl)[name]; now != uid {
					t.Fatalf("pod %s is %q, was %q: nothing may be restarted", name, now, uid)
				}
			}
		})
	}
}

// podUIDs is every pod's UID by name.
func podUIDs(t *testing.T, cl client.Client) map[string]types.UID {
	t.Helper()
	var pods corev1.PodList
	if err := cl.List(context.Background(), &pods); err != nil {
		t.Fatal(err)
	}
	out := map[string]types.UID{}
	for _, p := range pods.Items {
		out[p.Name] = p.UID
	}
	return out
}

// The record from the pods, then the annotation put back to match it: the
// refusal clears and the record stays; nothing was restarted on the way.
func TestSharedRingFromPodsThenAnnotationPutBack(t *testing.T) {
	ctx := context.Background()
	s0 := server("prod-server-0", v1.StateServing)
	r, _, cl := clusterRig(t, startedControlOnly(limitsCell()), s0, ringPod(s0.Name, ringEnv("true")))
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond == nil || cond.Reason != "SharedRingChanged" {
		t.Fatalf("no annotation on shared-ring pods: refused %+v, want SharedRingChanged", cond)
	}
	if err := cl.Update(ctx, withSharedRing(got, true)); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil {
		t.Fatalf("the annotation put back: still refused %+v", cond)
	}
	if rec := got.Status.InsecureSharedRing; rec == nil || !*rec {
		t.Fatalf("record %v, want true kept", rec)
	}
	if uid := podUIDs(t, cl)[s0.Name]; uid != types.UID("uid-"+s0.Name) {
		t.Fatalf("server 0's pod is %q: nothing may be restarted", uid)
	}
}

// Pods that differ on a cell refused for another reason first: that
// refusal is the one named, as for a ring change, and still no ring is
// recorded, not even the annotation. Fixed, the cell is SharedRingMixed.
func TestSharedRingMixedWhileRefused(t *testing.T) {
	ctx := context.Background()
	s0, s1 := server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing)
	c := startedControlOnly(withSharedRing(limitsCell(), true))
	c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"no-port"}
	r, _, cl := clusterRig(t, c, s0, s1, ringPod(s0.Name, ringEnv("true")), ringPod(s1.Name))
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond == nil || cond.Reason != "Unsupported" || !strings.Contains(cond.Message, "no-port") {
		t.Fatalf("refused %+v, want the endpoint's Unsupported", cond)
	}
	if rec := got.Status.InsecureSharedRing; rec != nil {
		t.Fatalf("record %v written while the pods differ", *rec)
	}
	got.Spec.Orchestrator.ControlOnly.LinkEndpoints = nil
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond == nil || cond.Reason != "SharedRingMixed" || got.Status.InsecureSharedRing != nil {
		t.Fatalf("the endpoint fixed: refused %+v, record %v; want SharedRingMixed and no record", cond, got.Status.InsecureSharedRing)
	}
	rec, ok := r.Recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatalf("recorder %T", r.Recorder)
	}
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "SharedRingFromPods") {
			t.Fatalf("a record event while the pods differ: %q", e)
		}
	}
}

// The fill runs before the enterprise check: a cell whose servers hold
// the shared ring, with no annotation and enterprise templates, is
// Unsupported on its first pass and on every one after, with the record
// taken from the pods. Run after the check, its first pass would say
// SharedRingChanged and the next Unsupported.
func TestSharedRingFromPodsBeforeTheEnterpriseCheck(t *testing.T) {
	s0 := server("prod-server-0", v1.StateServing)
	r, _, _ := clusterRig(t, startedControlOnly(limitsCell()), s0, ringPod(s0.Name, ringEnv("true")),
		withEnterprise(t, templates(t), TemplateServer, "true"))
	r.Templates = "aerolvm-pod-templates"
	for pass := 1; pass <= 2; pass++ {
		got := reconcileCluster(t, r)
		cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
		if cond == nil || cond.Reason != "Unsupported" || !strings.Contains(cond.Message, "status.insecureSharedRing") {
			t.Fatalf("pass %d: refused %+v, want Unsupported naming the record", pass, cond)
		}
		if rec := got.Status.InsecureSharedRing; rec == nil || !*rec {
			t.Fatalf("pass %d: record %v, want true from the pods", pass, rec)
		}
	}
}

// With a record, the pods are not read, and the node list is read later
// in the pass, by the trial check or the ring check: a list that fails
// there still stops the pass with its error.
func TestSharedRingRecordedNodesUnlisted(t *testing.T) {
	failNodeLists := func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*v1.AerolNodeList); ok {
			return errAPIAway
		}
		return cl.List(ctx, list, opts...)
	}
	for _, tc := range []struct {
		name string
		c    *v1.AerolCluster
	}{
		{"a trial", trialCluster()},
		{"a cell with more servers", limitsCell()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := startedControlOnly(tc.c)
			c.Status.InsecureSharedRing = ringRecord(false)
			cl := interceptedCellClient(t, interceptor.Funcs{List: failNodeLists}, c)
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: newFakeAPI().factory, Now: time.Now}
			if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); !errors.Is(err, errAPIAway) {
				t.Fatalf("reconcile with the nodes unlisted = %v, want the API server's error", err)
			}
		})
	}
}

// Where this meets #2293's re-list: the cached node list decides
// "started" for both. A cell that the cache shows with no node and no
// Bootstrapped condition, while the API server has server 0 and its pod,
// reads no pod and takes the re-list's wait, writing nothing. Once the
// cache has the node, the next pass reads the pod and records its ring.
func TestSharedRingFromPodsWaitsForALaggingNodeCache(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	for _, tc := range []struct {
		name       string
		annotation bool
		reason     string // the Refused reason once the cache has the node
	}{
		{name: "the pod holds the shared ring, no annotation", reason: "SharedRingChanged"},
		{name: "the pod and the annotation agree", annotation: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s0 := server("prod-server-0", v1.StateServing)
			hide, podReads := false, 0
			funcs := interceptor.Funcs{
				List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, ok := list.(*v1.AerolNodeList); ok && hide {
						return nil
					}
					return cl.List(ctx, list, opts...)
				},
				Get: func(ctx context.Context, cl client.WithWatch, k client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*corev1.Pod); ok {
						podReads++
					}
					return cl.Get(ctx, k, obj, opts...)
				},
			}
			// base is the API server; cl, the reconciler's cached client,
			// misses the AerolNodes while hide is set.
			base := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}, &v1.AerolNode{}).
				WithObjects(withSharedRing(limitsCell(), tc.annotation), s0, ringPod(s0.Name, ringEnv("true"))).Build()
			cl := interceptor.NewClient(base, funcs)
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
			before := stored()

			hide = true
			res, err := reconcileResult(r)
			hide = false
			if err != nil || res.RequeueAfter != time.Second {
				t.Fatalf("the pass with a stale node list = %+v, %v; want to come back in a second", res, err)
			}
			if after := stored(); after.ResourceVersion != before.ResourceVersion || podReads != 0 {
				t.Fatalf("the pass with a stale node list read %d pods or wrote the cell: record %v", podReads, after.Status.InsecureSharedRing)
			}

			if _, err := reconcileResult(r); err != nil {
				t.Fatalf("the pass after the cache caught up: %v", err)
			}
			got := stored()
			if rec := got.Status.InsecureSharedRing; podReads == 0 || rec == nil || !*rec {
				t.Fatalf("the pass after the cache caught up: %d pod reads, record %v; want the pod read and true", podReads, rec)
			}
			cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
			if (tc.reason == "") != (cond == nil) || (cond != nil && cond.Reason != tc.reason) {
				t.Fatalf("refused %+v, want %q", cond, tc.reason)
			}
		})
	}
}

// ac1591b's review probe for #2298 (P3-1): server 0's pod exists in the
// API server but not yet in the reconciler's pod cache. It was made a
// moment ago, from the annotation as it was (true), and the annotation
// has changed since (false). The pod is read again past the cache, so the
// record is the ring that pod holds, and the change is refused. Skipped,
// the record would be the annotation's false, with nothing to refuse.
func TestSharedRingFromPodsPastThePodCache(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	hidePods := func(ctx context.Context, cl client.WithWatch, k client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.Pod); ok {
			return apierrors.NewNotFound(corev1.Resource("pods"), k.Name)
		}
		return cl.Get(ctx, k, obj, opts...)
	}
	for _, tc := range []struct {
		name    string
		reader  func(client.WithWatch) client.Reader // the API server, past the cache
		wantErr error
		wantRec *bool
		reason  string
	}{
		{name: "the API server has the pod", reader: func(base client.WithWatch) client.Reader { return base },
			wantRec: ringRecord(true), reason: "SharedRingChanged"},
		{name: "the API server cannot be read", reader: func(base client.WithWatch) client.Reader {
			return interceptor.NewClient(base, interceptor.Funcs{Get: failPodReads})
		}, wantErr: errAPIAway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s0 := server("prod-server-0", v1.StateServing)
			base := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}, &v1.AerolNode{}).
				WithObjects(startedControlOnly(withSharedRing(limitsCell(), false)), s0, ringPod(s0.Name, ringEnv("true"))).Build()
			cl := interceptor.NewClient(base, interceptor.Funcs{Get: hidePods})
			api := newFakeAPI()
			api.members = voters("prod-server-0", "prod-server-0")
			rec := record.NewFakeRecorder(100)
			r := &ClusterReconciler{Client: cl, Reader: tc.reader(base), Scheme: cl.Scheme(), Recorder: rec, API: api.factory, Now: time.Now}
			_, err := reconcileResult(r)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("reconcile: %v, want %v", err, tc.wantErr)
			}
			var got v1.AerolCluster
			if err := base.Get(ctx, key, &got); err != nil {
				t.Fatal(err)
			}
			if r := got.Status.InsecureSharedRing; (tc.wantRec == nil) != (r == nil) || (r != nil && *r != *tc.wantRec) {
				show := func(b *bool) string {
					if b == nil {
						return "none"
					}
					return strconv.FormatBool(*b)
				}
				t.Fatalf("record %s, want %s: server 0 holds the shared ring", show(r), show(tc.wantRec))
			}
			cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
			if (tc.reason == "") != (cond == nil) || (cond != nil && cond.Reason != tc.reason) {
				t.Fatalf("refused %+v, want %q", cond, tc.reason)
			}
			warned := 0
			for len(rec.Events) > 0 {
				if strings.Contains(<-rec.Events, "SharedRingFromPods") {
					warned++
				}
			}
			if want := tc.reason != ""; want != (warned == 1) {
				t.Fatalf("%d SharedRingFromPods events, want one: %v", warned, want)
			}
		})
	}
}

// A server pod the API server will not give: the pass stops with its
// error and writes no record (the pods it could read may not be all).
// A refusal found first does not skip the read: the record is taken on a
// refused pass too.
func TestSharedRingPodsUnread(t *testing.T) {
	s0 := server("prod-server-0", v1.StateServing)
	failOne := func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.Pod); ok && key.Name == "prod-server-1" {
			return errAPIAway
		}
		return cl.Get(ctx, key, obj, opts...)
	}
	for _, tc := range []struct {
		name  string
		funcs interceptor.Funcs
	}{
		{"every pod read fails", interceptor.Funcs{Get: failPodReads}},
		{"one pod read fails", interceptor.Funcs{Get: failOne}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := startedControlOnly(limitsCell())
			bad.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"no-port"}
			cl := interceptedCellClient(t, tc.funcs, bad, s0, server("prod-server-1", v1.StateServing), ringPod(s0.Name), ringPod("prod-server-1"))
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: newFakeAPI().factory, Now: time.Now}
			key := types.NamespacedName{Namespace: testNS, Name: "prod"}
			if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); !errors.Is(err, errAPIAway) {
				t.Fatalf("reconcile with a pod unread = %v, want the API server's error", err)
			}
			var got v1.AerolCluster
			if err := cl.Get(context.Background(), key, &got); err != nil {
				t.Fatal(err)
			}
			if got.Status.InsecureSharedRing != nil {
				t.Fatalf("a record written with a pod unread: %v", *got.Status.InsecureSharedRing)
			}
		})
	}
}

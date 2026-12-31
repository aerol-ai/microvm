package controller

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The shared operator's rules for the cells it sees (shared_cells.go): the
// hand-off to an operator of the cell's own, the cell no operator runs,
// and the cell that names another namespace.

// writeCounter is a client that notes every write it sends: creates,
// updates, patches, deletes and status writes.
type writeCounter struct {
	client.Client
	writes *[]string
}

func (w writeCounter) note(verb string, obj client.Object) {
	*w.writes = append(*w.writes, fmt.Sprintf("%s %T %s/%s", verb, obj, obj.GetNamespace(), obj.GetName()))
}

func (w writeCounter) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	w.note("create", obj)
	return w.Client.Create(ctx, obj, opts...)
}

func (w writeCounter) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	w.note("update", obj)
	return w.Client.Update(ctx, obj, opts...)
}

func (w writeCounter) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	w.note("patch", obj)
	return w.Client.Patch(ctx, obj, p, opts...)
}

func (w writeCounter) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	w.note("delete", obj)
	return w.Client.Delete(ctx, obj, opts...)
}

func (w writeCounter) DeleteAllOf(ctx context.Context, obj client.Object, opts ...client.DeleteAllOfOption) error {
	w.note("delete all of", obj)
	return w.Client.DeleteAllOf(ctx, obj, opts...)
}

func (w writeCounter) Status() client.SubResourceWriter {
	return statusCounter{SubResourceWriter: w.Client.Status(), w: w}
}

type statusCounter struct {
	client.SubResourceWriter
	w writeCounter
}

func (s statusCounter) Create(ctx context.Context, obj, sub client.Object, opts ...client.SubResourceCreateOption) error {
	s.w.note("status create", obj)
	return s.SubResourceWriter.Create(ctx, obj, sub, opts...)
}

func (s statusCounter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	s.w.note("status update", obj)
	return s.SubResourceWriter.Update(ctx, obj, opts...)
}

func (s statusCounter) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.SubResourcePatchOption) error {
	s.w.note("status patch", obj)
	return s.SubResourceWriter.Patch(ctx, obj, p, opts...)
}

// withoutOperator is aerolvm_operator_cell_without_operator, by
// "namespace/name reason".
func withoutOperator(t *testing.T) map[string]float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 64)
	cellsWithoutOperator.Collect(ch)
	close(ch)
	out := map[string]float64{}
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			t.Fatal(err)
		}
		l := map[string]string{}
		for _, p := range d.GetLabel() {
			l[p.GetName()] = p.GetValue()
		}
		out[l["aerolcluster_namespace"]+"/"+l["aerolcluster"]+" "+l["reason"]] = d.GetGauge().GetValue()
	}
	return out
}

func handedOffIn(ns string) *v1.AerolCluster {
	c := trialIn(ns)
	c.Annotations = map[string]string{v1.AnnotationOperator: v1.OperatorNamespaced}
	return c
}

// A cell handed to an operator of its own (aerolvm.io/operator:
// namespaced) gets no write at all from the shared operator, its status
// included, and no requeue, whether it is still a trial (the hand-off
// starts) or no longer one (it ended). What the operator kept for it goes.
// Any other value of the annotation hands nothing off. Taken off, the
// cell runs here again.
func TestSharedOperatorLetsGoOfAHandedOffCell(t *testing.T) {
	paid := handedOffIn("handoff-b")
	paid.Spec.Servers.Count = 3
	paid.Spec.Orchestrator.ControlOnly.Trial = nil
	for _, c := range []*v1.AerolCluster{handedOffIn("handoff-a"), paid} {
		t.Run(c.Namespace, func(t *testing.T) {
			ctx := context.Background()
			r, _, cl := sharedClusterRig(t, c, templatesIn(t, c.Namespace))
			var writes []string
			r.Client = writeCounter{Client: cl, writes: &writes}
			key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
			r.gauges.set(key, []v1.AerolNode{*serverIn(c.Namespace, "prod-server-0")})
			res, got := reconcileIn(t, r, c.Namespace)
			if len(writes) != 0 || res != (ctrl.Result{}) {
				t.Fatalf("handed off: writes %v, result %+v", writes, res)
			}
			if n := countIn(t, cl, &v1.AerolNodeList{}, c.Namespace); n != 0 {
				t.Fatalf("handed off, yet %d nodes", n)
			}
			if _, ok := r.gauges.cells[key]; ok {
				t.Fatal("the node gauges still count a cell handed off")
			}
			for k := range withoutOperator(t) {
				if strings.HasPrefix(k, c.Namespace+"/") {
					t.Fatalf("a cell handed off counts as one without an operator: %s", k)
				}
			}
			if c.Spec.Orchestrator.ControlOnly.Trial == nil {
				return
			}
			// Another value hands nothing off: the trial runs here.
			got.Annotations[v1.AnnotationOperator] = "shared"
			if err := cl.Update(ctx, got); err != nil {
				t.Fatal(err)
			}
			reconcileIn(t, r, c.Namespace)
			reconcileIn(t, r, c.Namespace)
			if n := countIn(t, cl, &v1.AerolNodeList{}, c.Namespace); n != 1 {
				t.Fatalf("a trial with %s=shared: %d nodes, want server 0", v1.AnnotationOperator, n)
			}
		})
	}
}

// The node controller of a shared operator writes nothing for a node of a
// cell handed off, makes it no pod, and does not follow the cell's pods,
// pre-pull pods included. Pods of a trial it runs it follows; an operator
// of one cell follows every pod.
func TestSharedNodeControllerLetsGoOfAHandedOffCell(t *testing.T) {
	ctx := context.Background()
	c := handedOffIn("handoff-n")
	n := serverIn("handoff-n", "prod-server-0")
	// Two servers of one name: the rig makes a claim for a server only when
	// none of that name is given, so trial-n's own is.
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "trial-n", Name: PVCName("prod-server-0")}}
	g := newNodeRig(t, c, n, templatesIn(t, "handoff-n"), adminSecretIn("handoff-n"), trialIn("trial-n"), serverIn("trial-n", "prod-server-0"), claim)
	g.r.Namespace, g.r.WorkerNamespace, g.r.TrialsOnly = "", "", true
	var writes []string
	plain := g.r.Client
	g.r.Client = writeCounter{Client: plain, writes: &writes}
	res, err := g.r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "handoff-n", Name: n.Name}})
	if err != nil || res.RequeueAfter != time.Minute || len(writes) != 0 || g.pod("handoff-n", n.Name) != nil {
		t.Fatalf("handed off: %+v %v, writes %v, pod %v", res, err, writes, g.pod("handoff-n", n.Name) != nil)
	}
	serverPod := func(ns string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "prod-server-0", Namespace: ns,
			Labels: map[string]string{LabelManagedBy: "aerolvm-operator", LabelNode: "prod-server-0", LabelCluster: "prod"}}}
	}
	prePull := func(ns string) *corev1.Pod {
		return prePullPod(serverPod(ns), "prod-server-0", "prod-server-0-pull-1", nil)
	}
	for _, tc := range []struct {
		name   string
		shared bool
		pod    *corev1.Pod
		follow bool
	}{
		{name: "a handed-off cell's server", shared: true, pod: serverPod("handoff-n")},
		{name: "a handed-off cell's pre-pull", shared: true, pod: prePull("handoff-n")},
		{name: "a trial's server", shared: true, pod: serverPod("trial-n"), follow: true},
		{name: "a trial's pre-pull", shared: true, pod: prePull("trial-n"), follow: true},
		{name: "a pod whose cell is not there", shared: true, pod: serverPod("nobody"), follow: true},
		{name: "an operator of one cell", pod: serverPod("handoff-n"), follow: true},
	} {
		r := &NodeReconciler{Client: plain, TrialsOnly: tc.shared}
		if !tc.shared {
			r.Namespace = "handoff-n"
		}
		if got := len(r.podToAerolNode(ctx, tc.pod)) == 1; got != tc.follow {
			t.Errorf("%s: followed %v, want %v", tc.name, got, tc.follow)
		}
	}
}

// A cell that stops being a trial without the hand-off: nothing runs it.
// The shared operator says so on the cell once for each generation, not at
// every pass and not back over an operator of the cell's own that cleared
// it, and raises aerolvm_operator_cell_without_operator until the cell is
// a trial again, handed off or gone. The cell's node gauges go at the
// first refusal.
func TestSharedOperatorRefusesOnceAndRaisesTheMetric(t *testing.T) {
	ctx := context.Background()
	const ns = "lost-trial"
	c := trialIn(ns)
	c.Spec.Servers.Count = 3
	c.Spec.Orchestrator.ControlOnly.Trial = nil
	c.Generation = 1
	r, _, cl := sharedClusterRig(t, c)
	var writes []string
	r.Client = writeCounter{Client: cl, writes: &writes}
	key := types.NamespacedName{Namespace: ns, Name: "prod"}
	r.gauges.set(key, []v1.AerolNode{*serverIn(ns, "prod-server-0")})
	metric := func() float64 { return withoutOperator(t)[ns+"/prod "+ReasonNotATrial] }
	pass := func(want int, why string) *v1.AerolCluster {
		t.Helper()
		writes = nil
		res, got := reconcileIn(t, r, ns)
		if len(writes) != want || res != (ctrl.Result{}) {
			t.Fatalf("%s: writes %v (want %d), result %+v", why, writes, want, res)
		}
		return got
	}
	got := pass(1, "first refusal")
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond == nil || cond.Reason != ReasonNotATrial || !strings.Contains(cond.Message, v1.AnnotationOperator+"="+v1.OperatorNamespaced) {
		t.Fatalf("refusal = %+v", cond)
	}
	if _, ok := r.gauges.cells[key]; ok || metric() != 1 {
		t.Fatalf("gauges kept %v, metric %v", ok, metric())
	}
	pass(0, "the same generation again")
	// An operator of the cell's own, added without the annotation, clears
	// the condition: no write back.
	meta.RemoveStatusCondition(&got.Status.Conditions, CondRefused)
	got.Status.Phase = "Running"
	if err := cl.Status().Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got = pass(0, "after another operator cleared it"); meta.FindStatusCondition(got.Status.Conditions, CondRefused) != nil || metric() != 1 {
		t.Fatalf("condition written back, or metric %v", metric())
	}
	// A new generation: said once more.
	got.Generation = 2
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	pass(1, "a new generation")
	got = pass(0, "the new generation again")
	// Cleared again, and a new generation: a status write that fails is
	// tried again at the next pass.
	failing := interceptor.Funcs{SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
		return apierrors.NewServiceUnavailable("down")
	}}
	r.Client = writeCounter{Client: interceptor.NewClient(cl.(client.WithWatch), failing), writes: &writes}
	meta.RemoveStatusCondition(&got.Status.Conditions, CondRefused)
	got.Status.Phase = "Running"
	if err := cl.Status().Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got.Generation = 3
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
		t.Fatal("a failed refusal write returned nil")
	}
	r.Client = writeCounter{Client: cl, writes: &writes}
	pass(1, "after a failed write")
	// Handed off: the metric goes, and nothing is written.
	if err := cl.Get(ctx, key, got); err != nil {
		t.Fatal(err)
	}
	got.Annotations = map[string]string{v1.AnnotationOperator: v1.OperatorNamespaced}
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	pass(0, "handed off")
	if _, ok := withoutOperator(t)[ns+"/prod "+ReasonNotATrial]; ok {
		t.Fatal("a cell handed off still counts as one without an operator")
	}
	// Not handed off again, then gone: the metric goes with it.
	got.Annotations = nil
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	// The refusal it wrote still stands on the cell: nothing to write.
	pass(0, "the annotation taken off")
	if metric() != 1 {
		t.Fatalf("metric %v once not handed off again", metric())
	}
	if err := cl.Delete(ctx, got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	if _, ok := withoutOperator(t)[ns+"/prod "+ReasonNotATrial]; ok {
		t.Fatal("a deleted cell still counts as one without an operator")
	}
}

// recordingReader answers every read NotFound and notes its key.
func recordingReader(t *testing.T, keys *[]string) client.Reader {
	t.Helper()
	return interceptor.NewClient(newFakeClient(t).(client.WithWatch), interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
			*keys = append(*keys, fmt.Sprintf("%s %s", obj.GetObjectKind().GroupVersionKind().Kind, key))
			return apierrors.NewNotFound(schema.GroupResource{Resource: "x"}, key.Name)
		},
	})
}

// review of #2656, P2-1: a trial cell that names a Gateway in another
// namespace would make the shared operator read it, and the cell's own
// status would then tell its tenant whether another tenant's Gateway
// exists, and its addresses. The shared operator refuses such a cell
// (OtherNamespace) and reads nothing for it; one in its own namespace, or
// with none named, it runs. An operator of one cell reads the Gateway its
// cell names, as before.
func TestSharedOperatorRefusesAGatewayInAnotherNamespace(t *testing.T) {
	ctx := context.Background()
	withRef := func(ns, refNS string) *v1.AerolCluster {
		c := trialIn(ns)
		c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "edge", Namespace: refNS, ReadAddresses: true}
		return c
	}
	for _, tc := range []struct {
		name       string
		cell       *v1.AerolCluster
		trialsOnly bool
		refused    bool
	}{
		{name: "another tenant's", cell: withRef("tenant-a", "tenant-b"), trialsOnly: true, refused: true},
		{name: "its own, named", cell: withRef("tenant-c", "tenant-c"), trialsOnly: true},
		{name: "its own, not named", cell: withRef("tenant-d", ""), trialsOnly: true},
		{name: "an operator of one cell", cell: withRef("tenant-e", "tenant-b")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _ := sharedClusterRig(t, tc.cell, templatesIn(t, tc.cell.Namespace))
			r.TrialsOnly = tc.trialsOnly
			var reads []string
			r.Reader = recordingReader(t, &reads)
			_, got := reconcileIn(t, r, tc.cell.Namespace)
			cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
			isOther := cond != nil && cond.Reason == ReasonOtherNamespace
			metric := withoutOperator(t)[tc.cell.Namespace+"/prod "+ReasonOtherNamespace]
			if isOther != tc.refused || (metric == 1) != tc.refused {
				t.Fatalf("refused %v (%+v), metric %v; want refused %v", isOther, cond, metric, tc.refused)
			}
			if tc.refused && (!strings.Contains(cond.Message, "tenant-b") || !strings.Contains(cond.Message, "tenant-a") || len(reads) != 0) {
				t.Fatalf("message %q, reads %v", cond.Message, reads)
			}
			if !tc.trialsOnly {
				return
			}
			for _, k := range reads {
				if strings.Contains(k, "tenant-b") {
					t.Fatalf("read in another tenant's namespace: %v", reads)
				}
			}
			if !tc.refused {
				return
			}
			// Fixed: the next pass runs it, and the metric goes.
			got.Spec.Gateways.GatewayRef.Namespace = ""
			if err := r.Update(ctx, got); err != nil {
				t.Fatal(err)
			}
			if _, got = reconcileIn(t, r, tc.cell.Namespace); meta.FindStatusCondition(got.Status.Conditions, CondRefused) != nil && meta.FindStatusCondition(got.Status.Conditions, CondRefused).Reason == ReasonOtherNamespace {
				t.Fatalf("still refused: %+v", got.Status.Conditions)
			}
			if _, ok := withoutOperator(t)[tc.cell.Namespace+"/prod "+ReasonOtherNamespace]; ok {
				t.Fatal("the metric outlived the fix")
			}
		})
	}
}

// Every read a cell's spec points at takes its namespace from
// refNamespace: on a shared operator always the cell's own, even if a
// path is reached before the refusal (refNamespace is the guarantee,
// the OtherNamespace refusal the message). The Gateway read is one: with
// a Gateway of the same name in both namespaces, a shared operator that
// is asked for another tenant's gets its own cell's, and an operator of
// one cell gets the one its cell names. (#2656 review, P3-1: plant N4.)
func TestSharedOperatorReadsNoGatewayInAnotherNamespace(t *testing.T) {
	c := trialIn("tenant-a")
	gateways := []client.Object{
		bankGateway("tenant-a", "edge", gwAddr("IPAddress", "10.0.0.1")),
		bankGateway("tenant-b", "edge", gwAddr("IPAddress", "10.0.0.2")),
	}
	for _, tc := range []struct {
		trialsOnly    bool
		ref, want, ip string
	}{
		{trialsOnly: true, ref: "tenant-b", want: "tenant-a", ip: "10.0.0.1"},
		{trialsOnly: true, ref: "", want: "tenant-a", ip: "10.0.0.1"},
		{ref: "tenant-b", want: "tenant-b", ip: "10.0.0.2"},
		{ref: "", want: "tenant-a", ip: "10.0.0.1"},
	} {
		r := &ClusterReconciler{TrialsOnly: tc.trialsOnly}
		if got := r.refNamespace(c, tc.ref); got != tc.want {
			t.Errorf("shared %v, ref %q: %q, want %q", tc.trialsOnly, tc.ref, got, tc.want)
		}
		ref := &v1.GatewayRef{Name: "edge", Namespace: tc.ref, ReadAddresses: true}
		r.Reader = newFakeClient(t, gateways...)
		ingress, why, known := r.gatewayAddresses(context.Background(), c, ref)
		if !known || why != "" || len(ingress) != 1 || ingress[0].IP != tc.ip {
			t.Errorf("shared %v, ref %q: addresses %v (why %q), want %s, the Gateway in %s", tc.trialsOnly, tc.ref, ingress, why, tc.ip, tc.want)
		}
		// No Gateway there: the one read is in the same namespace, and the
		// message names it.
		var reads []string
		r.Reader = recordingReader(t, &reads)
		_, why, known = r.gatewayAddresses(context.Background(), c, ref)
		if !known || len(reads) != 1 || !strings.HasSuffix(reads[0], " "+tc.want+"/edge") || !strings.Contains(why, tc.want+"/edge") {
			t.Errorf("shared %v, ref %q: read %v, why %q", tc.trialsOnly, tc.ref, reads, why)
		}
	}
}

// A refused cell whose reason changes (NotATrial and OtherNamespace, both
// ways) keeps one series: the old reason's goes, so the alert names the
// reason the cell has now, and a fixed cell leaves none. (#2656 review,
// P3-2: plant N11.)
func TestSharedOperatorSwitchesARefusalsReason(t *testing.T) {
	ctx := context.Background()
	const ns = "switching"
	c := trialIn(ns)
	c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "edge", Namespace: "tenant-b"}
	c.Generation = 1
	trial, count := c.Spec.Orchestrator.ControlOnly.Trial, c.Spec.Servers.Count
	r, _, cl := sharedClusterRig(t, c, templatesIn(t, ns))
	series := func() []string {
		var out []string
		for k := range withoutOperator(t) {
			if strings.HasPrefix(k, ns+"/") {
				out = append(out, k)
			}
		}
		return out
	}
	step := func(why, reason string, edit func(*v1.AerolCluster)) {
		t.Helper()
		var got v1.AerolCluster
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: "prod"}, &got); err != nil {
			t.Fatal(err)
		}
		if edit != nil {
			edit(&got)
			got.Generation++
			if err := cl.Update(ctx, &got); err != nil {
				t.Fatal(err)
			}
		}
		_, after := reconcileIn(t, r, ns)
		want := []string{}
		if reason != "" {
			want = []string{ns + "/prod " + reason}
		}
		if got := series(); !reflect.DeepEqual(append([]string{}, got...), want) {
			t.Fatalf("%s: series %v, want %v", why, got, want)
		}
		cond := meta.FindStatusCondition(after.Status.Conditions, CondRefused)
		if reason != "" && (cond == nil || cond.Reason != reason) {
			t.Fatalf("%s: condition %+v, want %s", why, cond, reason)
		}
	}
	step("a trial that names another namespace", ReasonOtherNamespace, nil)
	step("trial taken off", ReasonNotATrial, func(c *v1.AerolCluster) {
		c.Spec.Orchestrator.ControlOnly.Trial, c.Spec.Servers.Count = nil, 3
	})
	step("a trial again", ReasonOtherNamespace, func(c *v1.AerolCluster) {
		c.Spec.Orchestrator.ControlOnly.Trial, c.Spec.Servers.Count = trial, count
	})
	step("the Gateway in its own namespace", "", func(c *v1.AerolCluster) {
		c.Spec.Gateways.GatewayRef.Namespace = ""
	})
}

// The other side of the hand-off: an operator of the cell's own runs a
// cell that carries the annotation as any other, still a trial or not, and
// clears the refusal the shared operator left on it.
func TestOwnOperatorRunsAHandedOffCell(t *testing.T) {
	refusedBefore := func(c *v1.AerolCluster) *v1.AerolCluster {
		meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondRefused, Status: metav1.ConditionTrue, Reason: ReasonNotATrial, Message: "x"})
		c.Status.Phase = "Refused"
		return c
	}
	paid := handedOffIn("own-b")
	paid.Spec.Servers.Count = 3
	paid.Spec.Orchestrator.ControlOnly.Trial = nil
	for _, c := range []*v1.AerolCluster{refusedBefore(handedOffIn("own-a")), refusedBefore(paid)} {
		t.Run(c.Namespace, func(t *testing.T) {
			r, _, cl := sharedClusterRig(t, c)
			r.TrialsOnly = false
			reconcileIn(t, r, c.Namespace)
			_, got := reconcileIn(t, r, c.Namespace)
			if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil || got.Status.Phase == "Refused" {
				t.Fatalf("its own operator left the refusal: %+v, phase %q", cond, got.Status.Phase)
			}
			if n := countIn(t, cl, &v1.AerolNodeList{}, c.Namespace); n != 1 {
				t.Fatalf("nodes = %d, want server 0", n)
			}
		})
	}
}

// addRecorder is a manager that keeps what is added to it.
type addRecorder struct {
	manager.Manager
	added []manager.Runnable
}

func (m *addRecorder) Add(r manager.Runnable) error {
	m.added = append(m.added, r)
	return m.Manager.Add(r)
}

// --cluster-concurrency reaches the controller controller-runtime runs:
// its MaxConcurrentReconciles, one when unset.
func TestClusterControllerTakesItsConcurrency(t *testing.T) {
	s := testScheme(t)
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range s.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	skip := true
	for _, tc := range []struct{ set, want int }{{set: 0, want: 1}, {set: 8, want: 8}} {
		mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
			Scheme:                 s,
			MapperProvider:         func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil },
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: &skip},
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := &addRecorder{Manager: mgr}
		if err := (&ClusterReconciler{Client: mgr.GetClient(), Scheme: s, MaxConcurrentReconciles: tc.set}).SetupWithManager(rec); err != nil {
			t.Fatal(err)
		}
		got := -1
		for _, run := range rec.added {
			v := reflect.ValueOf(run)
			if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
				continue
			}
			if f := v.Elem().FieldByName("MaxConcurrentReconciles"); f.IsValid() && f.CanInt() {
				got = int(f.Int())
			}
		}
		if got != tc.want {
			t.Fatalf("--cluster-concurrency %d: the controller runs %d at once, want %d", tc.set, got, tc.want)
		}
	}
}

// A cell operator watches the ConfigMaps its cells own, so a backup
// recipients ConfigMap deleted or edited by someone else is written again
// at once (#2667), not at the next resync. A shared operator writes no
// such ConfigMap, and does not watch them.
func TestClusterControllerWatchesItsConfigMaps(t *testing.T) {
	s := testScheme(t)
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range s.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	skip := true
	for _, shared := range []bool{false, true} {
		mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
			Scheme:                 s,
			MapperProvider:         func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil },
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: &skip},
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := &addRecorder{Manager: mgr}
		if err := (&ClusterReconciler{Client: mgr.GetClient(), Scheme: s, TrialsOnly: shared}).SetupWithManager(rec); err != nil {
			t.Fatal(err)
		}
		kinds := watchedKinds(rec.added)
		if !slices.Contains(kinds, "*v1alpha1.AerolCluster") {
			t.Fatalf("the watches read as %q: the test no longer finds them", kinds)
		}
		if got := slices.Contains(kinds, "*v1.ConfigMap"); got == shared {
			t.Fatalf("shared %v: watches ConfigMaps %v (%q)", shared, got, kinds)
		}
	}
}

// watchedKinds are the object types the controllers among runs watch, as
// controller-runtime keeps them until it starts (its sources' Type).
func watchedKinds(runs []manager.Runnable) []string {
	var out []string
	for _, run := range runs {
		v := reflect.ValueOf(run)
		if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
			continue
		}
		w := v.Elem().FieldByName("startWatches")
		if !w.IsValid() || w.Kind() != reflect.Slice {
			continue
		}
		for i := range w.Len() {
			src := w.Index(i)
			for src.Kind() == reflect.Interface || src.Kind() == reflect.Pointer {
				src = src.Elem()
			}
			if src.Kind() != reflect.Struct {
				continue
			}
			typ := src.FieldByName("Type")
			if typ.IsValid() && typ.Kind() == reflect.Interface {
				typ = typ.Elem()
			}
			if typ.IsValid() {
				out = append(out, typ.Type().String())
			}
		}
	}
	return out
}

// A shared operator caches only the pods and ConfigMaps with AerolVM's
// labels (SharedPodSelector, SharedConfigMapSelector): every pod it makes
// and every ConfigMap it makes must carry them, or it would not see its own
// objects. A trial cell's passes make its ConfigMaps and its server's pod
// here; the restore and pre-pull pods, and the rewrap Job's (clusterLabels),
// are checked as made.
func TestSharedCacheSelectsWhatTheOperatorReads(t *testing.T) {
	ctx := context.Background()
	const ns = "cache-a"
	r, _, cl := sharedClusterRig(t, trialIn(ns), templatesIn(t, ns))
	reconcileIn(t, r, ns)
	reconcileIn(t, r, ns)
	for _, o := range apiServerObjects() {
		if err := cl.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	nr := &NodeReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: r.Recorder, API: newFakeAPI().factory,
		TrialsOnly: true, Now: time.Now, JoinURL: testJoinURL, JoinCA: func() ([]byte, error) { return testJoinCA, nil }}
	if _, err := nr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "prod-server-0"}}); err != nil {
		t.Fatal(err)
	}
	var pods corev1.PodList
	if err := cl.List(ctx, &pods, client.InNamespace(ns)); err != nil || len(pods.Items) == 0 {
		t.Fatalf("no pod made: %v", err)
	}
	podLabels := map[string]labels.Set{}
	for _, p := range pods.Items {
		podLabels["pod "+p.Name] = p.Labels
	}
	restore, err := restorePod(restoreTemplate(t), restoreCluster(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	podLabels["restore pod"] = restore.Labels
	podLabels["pre-pull pod"] = prePullPod(&pods.Items[0], "prod-server-0", "prod-server-0-pull-1", nil).Labels
	podLabels["rewrap Job's pod"] = clusterLabels(trialIn(ns))
	for name, l := range podLabels {
		if !SharedPodSelector().Matches(l) {
			t.Errorf("%s: labels %v, which the shared cache leaves out", name, l)
		}
	}
	var cms corev1.ConfigMapList
	if err := cl.List(ctx, &cms, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	for _, cm := range cms.Items {
		if cm.Name == "aerolvm-pod-templates" {
			continue // the chart's: chart_templates_test.go checks its labels
		}
		if !SharedConfigMapSelector().Matches(labels.Set(cm.Labels)) {
			t.Errorf("ConfigMap %s: labels %v, which the shared cache leaves out", cm.Name, cm.Labels)
		}
	}
	// Every ConfigMap the operator makes takes clusterLabels.
	if !SharedConfigMapSelector().Matches(labels.Set(clusterLabels(trialIn(ns)))) {
		t.Fatalf("clusterLabels %v: left out of the shared cache", clusterLabels(trialIn(ns)))
	}
}

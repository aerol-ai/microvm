package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientfeatures "k8s.io/client-go/features"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// badCellJSON is an AerolCluster whose stored spec the Go types cannot
// read (a duration in days, as an older CRD took), with two conditions in
// its status.
func badCellJSON(name string) []byte {
	return []byte(`{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"` + name + `","namespace":"` + testNS +
		`","resourceVersion":"7","uid":"uid-` + name + `","generation":3},"spec":{"version":"v0.8.3","workerPools":[{"name":"general","maxMachineAge":"3d"}]},` +
		`"status":{"phase":"Running","conditions":[` +
		`{"type":"Ready","status":"True","reason":"Up","message":"up","lastTransitionTime":"2026-12-01T00:00:00Z"},` +
		`{"type":"Bootstrapped","status":"True","reason":"Started","message":"started","lastTransitionTime":"2026-12-01T00:00:00Z"}]}}`)
}

// badNodeJSON is an AerolNode of cell prod whose stored status the Go
// types cannot read (an int32 past its range).
func badNodeJSON(name, role string) []byte {
	return []byte(`{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolNode","metadata":{"name":"` + name + `","namespace":"` + testNS +
		`","labels":{"` + LabelCluster + `":"prod"}},"spec":{"cluster":"prod","role":"` + role + `","zone":"z-a"},"status":{"state":"Serving","sandboxes":3000000000}}`)
}

// writeLog counts the writes a client makes, by kind and name, and keeps
// the status applies.
type writeLog struct {
	mu      sync.Mutex
	writes  []string
	applies []map[string]any
	options []client.SubResourceApplyOptions
	// applyErr, when set, is what a status apply returns.
	applyErr error
}

func (w *writeLog) add(op string, obj client.Object) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes = append(w.writes, fmt.Sprintf("%s %T %s", op, obj, obj.GetName()))
}

// served intercepts cl: a Get of an AerolCluster or AerolNode named in
// stubs gets that JSON, as an API server holding it would send it; a List
// of AerolNodes gets nodes added; every write is logged.
func served(cl client.Client, stubs map[string][]byte, nodes map[string][]byte, log *writeLog) client.WithWatch {
	return interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if raw, ok := stubs[key.Name]; ok {
				return json.Unmarshal(raw, obj)
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}
			if l, ok := list.(*v1.AerolNodeList); ok {
				for _, raw := range nodes {
					var n v1.AerolNode
					if err := json.Unmarshal(raw, &n); err != nil {
						return err
					}
					l.Items = append(l.Items, n)
				}
			}
			return nil
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			log.add("create", obj)
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			log.add("update", obj)
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			log.add("patch", obj)
			return c.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			log.add("delete", obj)
			return c.Delete(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			log.add("update/"+sub, obj)
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			log.add("patch/"+sub, obj)
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
		SubResourceApply: func(ctx context.Context, c client.Client, sub string, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
			raw, err := json.Marshal(obj)
			if err != nil {
				return err
			}
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				return err
			}
			o := (&client.SubResourceApplyOptions{}).ApplyOpts(opts)
			log.mu.Lock()
			defer log.mu.Unlock()
			log.applies = append(log.applies, body)
			log.options = append(log.options, *o)
			return log.applyErr
		},
	})
}

// A Get through the read seam gives an object that does not decode as
// its error, never as a stub and never as not found; a List keeps it
// (its name stays visible). The raw client hands the stub out with no
// error: the controllers' own checks are for that.
func TestReadSeamGivesTheErrorNotTheStub(t *testing.T) {
	ctx := context.Background()
	log := &writeLog{}
	cl := served(newFakeClient(t, testCluster()), map[string][]byte{"bad": badCellJSON("bad")}, nil, log)
	for name, r := range map[string]client.Reader{"client": TolerantClient(cl), "reader": TolerantReader(cl)} {
		var c v1.AerolCluster
		err := r.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "bad"}, &c)
		var u *v1.UndecodableError
		if !errors.As(err, &u) || apierrors.IsNotFound(err) || u.Field != "spec.workerPools[0].maxMachineAge" || u.Name != "bad" {
			t.Fatalf("%s: err %v", name, err)
		}
		if err := r.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil || c.Undecodable() != nil {
			t.Fatalf("%s: a good cell: %v", name, err)
		}
		var s corev1.Secret
		if err := r.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "none"}, &s); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: other types: %v", name, err)
		}
	}
	var raw v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "bad"}, &raw); err != nil || raw.Undecodable() == nil {
		t.Fatalf("the raw client: %v %v", err, raw.Undecodable())
	}
}

// listNodes fails closed (Fable's review of #2833, P1): a node that does
// not decode, left out, would read as missing (a gateway or worker added
// for it) or, for a server, as not there in the roll's "every other
// server serves". So the list fails and names it.
func TestListNodesFailsClosedOnANodeStub(t *testing.T) {
	c := testCluster()
	cl := served(newFakeClient(t, c, server("prod-server-0", v1.StateServing)), nil,
		map[string][]byte{"prod-server-1": badNodeJSON("prod-server-1", v1.RoleServer)}, &writeLog{})
	nodes, err := listNodes(context.Background(), cl, c)
	var u *v1.UndecodableError
	if !errors.As(err, &u) || u.Kind != "AerolNode" || u.Name != "prod-server-1" || u.Field != "status.sandboxes" || nodes != nil {
		t.Fatalf("nodes %d, err %v", len(nodes), err)
	}
}

// A cell whose stored value does not decode is held: no write but the
// condition, by server-side apply with its own field manager, under the
// stub's resourceVersion, with the whole conditions list (an atomic list:
// the others stay), one Event, and the gauge. Another cell goes on. Both
// through the read seam and with a stub that came past it (the hard check
// at the top of the reconcile).
func TestClusterHoldsAnUnreadableCellAndOthersGoOn(t *testing.T) {
	for _, seam := range []bool{true, false} {
		t.Run(map[bool]string{true: "through the read seam", false: "a stub past the seam"}[seam], func(t *testing.T) {
			ctx := context.Background()
			log := &writeLog{}
			stubs := map[string][]byte{"bad": badCellJSON("bad")}
			base := newFakeClient(t, testCluster())
			cl := served(base, stubs, nil, log)
			var c client.Client = cl
			if seam {
				c = TolerantClient(cl)
			}
			rec := record.NewFakeRecorder(20)
			api := newFakeAPI()
			api.ready = false
			r := &ClusterReconciler{Client: c, Scheme: base.Scheme(), Recorder: rec, API: api.factory, Now: time.Now}
			bad := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "bad"}}
			res, err := r.Reconcile(ctx, bad)
			if err != nil || !res.IsZero() {
				t.Fatalf("reconcile: %v %+v", err, res)
			}
			if len(log.writes) != 0 {
				t.Fatalf("a held cell was written: %v", log.writes)
			}
			if len(log.applies) != 1 {
				t.Fatalf("%d applies", len(log.applies))
			}
			body, o := log.applies[0], log.options[0]
			md := body["metadata"].(map[string]any)
			if md["name"] != "bad" || md["resourceVersion"] != "7" || body["kind"] != "AerolCluster" || body["spec"] != nil ||
				o.FieldManager != SpecReadableFieldOwner || o.Force == nil || !*o.Force {
				t.Fatalf("apply %v, options %+v", body, o)
			}
			conds := body["status"].(map[string]any)["conditions"].([]any)
			seen := []string{}
			for _, cond := range conds {
				m := cond.(map[string]any)
				seen = append(seen, m["type"].(string))
				if m["type"] == CondSpecReadable && (m["status"] != "False" || m["reason"] != "Undecodable" ||
					!strings.Contains(m["message"].(string), "spec.workerPools[0].maxMachineAge") || m["observedGeneration"] != float64(3)) {
					t.Fatalf("the condition %v", m)
				}
			}
			if strings.Join(seen, ",") != "Ready,Bootstrapped,"+CondSpecReadable {
				t.Fatalf("conditions %v: the others must stay", seen)
			}
			if ev := recordedEvents(rec); len(ev) != 1 || !strings.Contains(ev[0], "SpecUnreadable") {
				t.Fatalf("events %q", ev)
			}
			if got := gaugeOf(undecodableObjects.WithLabelValues("AerolCluster")); got != 1 {
				t.Fatalf("gauge %v", got)
			}
			// Another cell goes on: its first server is made.
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); err != nil {
				t.Fatal(err)
			}
			var s0 v1.AerolNode
			if err := base.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-server-0"}, &s0); err != nil {
				t.Fatalf("the other cell did not go on: %v", err)
			}
			// Gone: no longer counted.
			delete(stubs, "bad")
			if _, err := r.Reconcile(ctx, bad); err != nil {
				t.Fatal(err)
			}
			if got := gaugeOf(undecodableObjects.WithLabelValues("AerolCluster")); got != 0 {
				t.Fatalf("gauge after the cell went: %v", got)
			}
		})
	}
}

// A cell with an AerolNode that does not decode holds (listNodes fails):
// no node made, the condition on the cell, one Event, no error to retry.
func TestClusterHoldsForAnUnreadableNode(t *testing.T) {
	ctx := context.Background()
	log := &writeLog{}
	base := newFakeClient(t, testCluster())
	cl := served(base, nil, map[string][]byte{"prod-server-0": badNodeJSON("prod-server-0", v1.RoleServer)}, log)
	rec := record.NewFakeRecorder(20)
	api := newFakeAPI()
	api.ready = false
	r := &ClusterReconciler{Client: TolerantClient(cl), Scheme: base.Scheme(), Recorder: rec, API: api.factory, Now: time.Now}
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}})
	if err != nil || !res.IsZero() {
		t.Fatalf("reconcile: %v %+v", err, res)
	}
	for _, w := range log.writes {
		if strings.Contains(w, "AerolNode") {
			t.Fatalf("a node was written for a held cell: %v", log.writes)
		}
	}
	var c v1.AerolCluster
	if err := base.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(c.Status.Conditions, CondSpecReadable)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "NodeUndecodable" || !strings.Contains(cond.Message, "AerolNode "+testNS+"/prod-server-0") {
		t.Fatalf("condition %+v", cond)
	}
	if ev := recordedEvents(rec); len(ev) != 1 || !strings.Contains(ev[0], "NodeUnreadable") {
		t.Fatalf("events %q", ev)
	}
}

// The node controller holds an AerolNode that does not decode (no write,
// one Event, the gauge), and a node whose cell does not decode (no write,
// a look again in a minute).
func TestNodeControllerHoldsUnreadable(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	g := newNodeRig(t, c, node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), machine("m1"))
	log := &writeLog{}
	g.r.Client = TolerantClient(served(g.cl, map[string][]byte{"prod-worker-bad": badNodeJSON("prod-worker-bad", v1.RoleWorker)}, nil, log))
	rec := record.NewFakeRecorder(20)
	g.r.Recorder = rec
	res, err := g.r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod-worker-bad"}})
	if err != nil || !res.IsZero() || len(log.writes) != 0 {
		t.Fatalf("a node stub: %+v %v, writes %v", res, err, log.writes)
	}
	if ev := recordedEvents(rec); len(ev) != 1 || !strings.Contains(ev[0], "SpecUnreadable") {
		t.Fatalf("events %q", ev)
	}
	if got := gaugeOf(undecodableObjects.WithLabelValues("AerolNode")); got != 1 {
		t.Fatalf("gauge %v", got)
	}
	// A readable node whose cell does not decode.
	g.r.Client = TolerantClient(served(g.cl, map[string][]byte{"prod": badCellJSON("prod")}, nil, log))
	res, err = g.r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod-general-aaaaa"}})
	if err != nil || res.RequeueAfter != time.Minute || len(log.writes) != 0 {
		t.Fatalf("a node of a held cell: %+v %v, writes %v", res, err, log.writes)
	}
}

// Stamp makes no pod from a stub: it would lack every setting.
func TestStampRefusesAStub(t *testing.T) {
	var c v1.AerolCluster
	if err := json.Unmarshal(badCellJSON("prod"), &c); err != nil {
		t.Fatal(err)
	}
	var n v1.AerolNode
	if err := json.Unmarshal(badNodeJSON("prod-server-0", v1.RoleServer), &n); err != nil {
		t.Fatal(err)
	}
	tpl, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	good := server("prod-server-0", v1.StateServing)
	for name, in := range map[string]StampInput{
		"cell": {Cluster: &c, Node: good, Namespace: testNS, JoinURL: testJoinURL, JoinCA: testJoinCA},
		"node": {Cluster: testCluster(), Node: &n, Namespace: testNS, JoinURL: testJoinURL, JoinCA: testJoinCA},
	} {
		if pod, err := Stamp(tpl, in); !v1.IsUndecodable(err) || pod != nil {
			t.Fatalf("%s stub: %v %v", name, pod, err)
		}
	}
}

// The tolerant decode is JSON's: the CBOR client gates are off, so the
// operator's client reads JSON.
func TestClientReadsJSON(t *testing.T) {
	for _, f := range []clientfeatures.Feature{clientfeatures.ClientsAllowCBOR, clientfeatures.ClientsPreferCBOR} {
		if clientfeatures.FeatureGates().Enabled(f) {
			t.Fatalf("%s is on: a CBOR decode would not run UnmarshalJSON", f)
		}
	}
}

func recordedEvents(rec *record.FakeRecorder) []string {
	var out []string
	for {
		select {
		case e := <-rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// gaugeOf reads a gauge.s value.
func gaugeOf(g interface{ Write(*dto.Metric) error }) float64 {
	var m dto.Metric
	_ = g.Write(&m)
	return m.GetGauge().GetValue()
}

// cellWithStatus is badCellJSON's cell with status as its status.
func cellWithStatus(name string, status []byte) []byte {
	return []byte(`{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"` + name + `","namespace":"` + testNS +
		`","resourceVersion":"8","uid":"uid-` + name + `","generation":3},"spec":{"workerPools":[{"name":"general","maxMachineAge":"3d"}]},"status":` + string(status) + `}`)
}

// A held cell says so once: a pass that finds the condition already there
// writes nothing; a conflict reads again soon, with no Event; a stub
// whose status does not read either gets the Event alone. A cell held for
// a node says so once too.
func TestHoldsSayItOnce(t *testing.T) {
	ctx := context.Background()
	bad := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "bad"}}
	newRig := func(stubs map[string][]byte, nodes map[string][]byte) (*ClusterReconciler, *writeLog, *record.FakeRecorder, client.Client) {
		log := &writeLog{}
		base := newFakeClient(t, testCluster())
		rec := record.NewFakeRecorder(20)
		api := newFakeAPI()
		api.ready = false
		return &ClusterReconciler{Client: TolerantClient(served(base, stubs, nodes, log)), Scheme: base.Scheme(), Recorder: rec, API: api.factory, Now: time.Now}, log, rec, base
	}
	// Said once.
	stubs := map[string][]byte{"bad": badCellJSON("bad")}
	r, log, rec, _ := newRig(stubs, nil)
	if _, err := r.Reconcile(ctx, bad); err != nil || len(log.applies) != 1 {
		t.Fatalf("first pass: %v, %d applies", err, len(log.applies))
	}
	st, err := json.Marshal(log.applies[0]["status"])
	if err != nil {
		t.Fatal(err)
	}
	stubs["bad"] = cellWithStatus("bad", st)
	recordedEvents(rec)
	if _, err := r.Reconcile(ctx, bad); err != nil || len(log.applies) != 1 || len(recordedEvents(rec)) != 0 {
		t.Fatalf("second pass: %v, %d applies", err, len(log.applies))
	}
	// A conflict: read again soon.
	r, log, rec, _ = newRig(map[string][]byte{"bad": badCellJSON("bad")}, nil)
	log.applyErr = apierrors.NewConflict(v1.GroupVersion.WithResource("aerolclusters").GroupResource(), "bad", errors.New("changed"))
	if res, err := r.Reconcile(ctx, bad); err != nil || res.RequeueAfter != time.Second || len(recordedEvents(rec)) != 0 {
		t.Fatalf("conflict: %+v %v", res, err)
	}
	// Any other apply error is returned.
	log.applyErr = errors.New("the API is down")
	if _, err := r.Reconcile(ctx, bad); err == nil {
		t.Fatal("an apply error was dropped")
	}
	// The status does not read either: the Event alone, once.
	r, log, rec, _ = newRig(map[string][]byte{"bad": cellWithStatus("bad", []byte(`{"restore":{"startedAt":"x"}}`))}, nil)
	for range 2 {
		if _, err := r.Reconcile(ctx, bad); err != nil {
			t.Fatal(err)
		}
	}
	if ev := recordedEvents(rec); len(log.applies) != 0 || len(ev) != 1 || !strings.Contains(ev[0], "SpecUnreadable") {
		t.Fatalf("status unread: %d applies, events %q", len(log.applies), ev)
	}
	// Held for a node: said once.
	r, _, rec, base := newRig(nil, map[string][]byte{"prod-server-0": badNodeJSON("prod-server-0", v1.RoleServer)})
	prod := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}
	for range 2 {
		if _, err := r.Reconcile(ctx, prod); err != nil {
			t.Fatal(err)
		}
	}
	if ev := recordedEvents(rec); len(ev) != 1 || !strings.Contains(ev[0], "NodeUnreadable") {
		t.Fatalf("held for a node: events %q", ev)
	}
	// The cell gone meanwhile: nothing to say.
	if err := base.Delete(ctx, testCluster()); err != nil {
		t.Fatal(err)
	}
	u, _ := asNodeUndecodable(&v1.UndecodableError{Kind: "AerolNode", Namespace: testNS, Name: "prod-server-0", Err: errors.New("x")})
	if res, err := r.holdForNode(ctx, prod.NamespacedName, u); err != nil || !res.IsZero() {
		t.Fatalf("a gone cell: %+v %v", res, err)
	}
	if _, ok := asNodeUndecodable(errors.New("other")); ok {
		t.Fatal("another error read as a node's")
	}
}

// badCellAt is a cell the Go types cannot read, in ns, with annotations
// (JSON members, or "").
func badCellAt(name, ns, annotations string) []byte {
	return []byte(`{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"` + name + `","namespace":"` + ns +
		`","resourceVersion":"7","uid":"uid-` + name + `","annotations":{` + annotations + `}},"spec":{"workerPools":[{"name":"general","maxMachineAge":"3d"}]},"status":{}}`)
}

// A shared operator holds only the stub cells it runs (review of #2841,
// P2): a cell handed to an operator of its own, or outside a trial
// namespace, gets no write (the trial fence would refuse it, and the pass
// would retry for good), no count in the gauge (the alert would page for
// another operator's cell), no Event and no requeue.
func TestSharedOperatorHoldsOnlyItsOwnStubs(t *testing.T) {
	ctx := context.Background()
	handed := `"` + v1.AnnotationOperator + `":"` + v1.OperatorNamespaced + `"`
	for _, tc := range []struct {
		name, ns, annotations string
		held                  bool
	}{
		{name: "handed off", ns: testNS, annotations: handed},
		{name: "outside a trial namespace", ns: "not-a-trial"},
		{name: "its own", ns: testNS, held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &writeLog{}
			base := newFakeClient(t, testCluster())
			// The gauge is the whole process's: this test's own count from 0.
			undecodableObjects.WithLabelValues("AerolCluster").Set(0)
			rec := record.NewFakeRecorder(20)
			r := &ClusterReconciler{Client: TolerantClient(served(base, map[string][]byte{"bad": badCellAt("bad", tc.ns, tc.annotations)}, nil, log)),
				Scheme: base.Scheme(), Recorder: rec, API: newFakeAPI().factory, Now: time.Now, TrialsOnly: true}
			res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: tc.ns, Name: "bad"}})
			ev := recordedEvents(rec)
			gauge := gaugeOf(undecodableObjects.WithLabelValues("AerolCluster"))
			if err != nil || !res.IsZero() || len(log.writes) != 0 {
				t.Fatalf("%+v %v, writes %v", res, err, log.writes)
			}
			if tc.held != (len(log.applies) == 1) || tc.held != (len(ev) == 1) || tc.held != (gauge == 1) {
				t.Fatalf("held %v: %d applies, events %q, gauge %v", tc.held, len(log.applies), ev, gauge)
			}
		})
	}
}

// The node controller of a shared operator the same way: a stub node of a
// cell it does not run is left alone (no Event, no count), and a node
// whose stub cell it does not run gets no minute's requeue. A stub node of
// its own cell is held.
func TestSharedOperatorLeavesOtherCellsNodes(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	c.Annotations = map[string]string{v1.AnnotationOperator: v1.OperatorNamespaced}
	g := newNodeRig(t, c, node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), machine("m1"))
	g.r.TrialsOnly = true
	undecodableObjects.WithLabelValues("AerolNode").Set(0)
	rec := record.NewFakeRecorder(20)
	g.r.Recorder = rec
	log := &writeLog{}
	run := func(stubs map[string][]byte, name string) (ctrl.Result, error) {
		g.r.Client = TolerantClient(served(g.cl, stubs, nil, log))
		return g.r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: name}})
	}
	// A stub node of a handed-off cell.
	if res, err := run(map[string][]byte{"prod-worker-bad": badNodeJSON("prod-worker-bad", v1.RoleWorker)}, "prod-worker-bad"); err != nil || !res.IsZero() ||
		len(recordedEvents(rec)) != 0 || gaugeOf(undecodableObjects.WithLabelValues("AerolNode")) != 0 {
		t.Fatalf("a node of a handed-off cell: %+v %v", res, err)
	}
	// A node whose stub cell is outside a trial namespace.
	if res, err := run(map[string][]byte{"prod": badCellAt("prod", "not-a-trial", "")}, "prod-general-aaaaa"); err != nil || !res.IsZero() {
		t.Fatalf("a node of another operator's stub cell: %+v %v", res, err)
	}
	// Its own: a stub node whose cell is a stub in a trial namespace.
	if res, err := run(map[string][]byte{"prod-worker-bad": badNodeJSON("prod-worker-bad", v1.RoleWorker), "prod": badCellAt("prod", testNS, "")}, "prod-worker-bad"); err != nil || !res.IsZero() ||
		len(recordedEvents(rec)) != 1 || gaugeOf(undecodableObjects.WithLabelValues("AerolNode")) != 1 {
		t.Fatalf("its own node: %+v %v", res, err)
	}
	if len(log.writes) != 0 {
		t.Fatalf("writes %v", log.writes)
	}
}

// A held cell, once its value reads again, is not held: SpecReadable goes
// at the pass's status write, and the gauge drops (review of #2841, C2
// and C6). The alert stops with it.
func TestHeldCellClearsWhenFixed(t *testing.T) {
	ctx := context.Background()
	held := testCluster()
	held.Name = "held"
	held.Status.Conditions = []metav1.Condition{{Type: CondSpecReadable, Status: metav1.ConditionFalse, Reason: "Undecodable", Message: "was held",
		LastTransitionTime: metav1.Now()}}
	base := newFakeClient(t, held)
	stubs := map[string][]byte{"held": badCellJSON("held")}
	api := newFakeAPI()
	api.ready = false
	r := &ClusterReconciler{Client: TolerantClient(served(base, stubs, nil, &writeLog{})), Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(20),
		API: api.factory, Now: time.Now}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "held"}}
	if _, err := r.Reconcile(ctx, req); err != nil || gaugeOf(undecodableObjects.WithLabelValues("AerolCluster")) != 1 {
		t.Fatalf("held: %v", err)
	}
	delete(stubs, "held")
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if got := gaugeOf(undecodableObjects.WithLabelValues("AerolCluster")); got != 0 {
		t.Fatalf("gauge after the fix: %v", got)
	}
	var c v1.AerolCluster
	if err := base.Get(ctx, req.NamespacedName, &c); err != nil || meta.FindStatusCondition(c.Status.Conditions, CondSpecReadable) != nil {
		t.Fatalf("SpecReadable after the fix: %+v %v", c.Status.Conditions, err)
	}
}

// A held AerolNode, once it reads again or is gone, is not counted (review
// of #2841, N4 and N5).
func TestHeldNodeClearsWhenFixedOrGone(t *testing.T) {
	ctx := context.Background()
	g := newNodeRig(t, testCluster(), node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), machine("m1"))
	stubs := map[string][]byte{}
	g.r.Client = TolerantClient(served(g.cl, stubs, nil, &writeLog{}))
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod-general-aaaaa"}}
	count := func() float64 { return gaugeOf(undecodableObjects.WithLabelValues("AerolNode")) }
	hold := func() {
		t.Helper()
		stubs["prod-general-aaaaa"] = badNodeJSON("prod-general-aaaaa", v1.RoleWorker)
		if _, err := g.r.Reconcile(ctx, req); err != nil || count() != 1 {
			t.Fatalf("held: %v, gauge %v", err, count())
		}
		delete(stubs, "prod-general-aaaaa")
	}
	hold()
	_, _ = g.r.Reconcile(ctx, req) // fixed: it reads; the pass's own result is not this test's
	if count() != 0 {
		t.Fatalf("gauge after the fix: %v", count())
	}
	hold()
	var n v1.AerolNode
	if err := g.cl.Get(ctx, req.NamespacedName, &n); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Delete(ctx, &n); err != nil {
		t.Fatal(err)
	}
	_, _ = g.r.Reconcile(ctx, req) // gone
	if count() != 0 {
		t.Fatalf("gauge after the delete: %v", count())
	}
}

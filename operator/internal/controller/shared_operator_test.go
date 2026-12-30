package controller

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// One operator for all trial cells (Phase 6 item 6): it watches every
// namespace, reads each cell's objects in that cell's namespace, and runs
// control-only trials only.

// trialIn is the test trial cell, in namespace ns, with a UID of its own.
func trialIn(ns string) *v1.AerolCluster {
	c := trialCluster()
	c.Namespace, c.UID = ns, types.UID("uid-"+ns)
	return c
}

func templatesIn(t *testing.T, ns string) *corev1.ConfigMap {
	cm := templates(t)
	cm.Namespace = ns
	return cm
}

func adminSecretIn(ns string) *corev1.Secret {
	s := adminSecret()
	s.Namespace = ns
	return s
}

func serverIn(ns, name string) *v1.AerolNode {
	n := node(name, v1.RoleServer, "", "z-a")
	n.Namespace = ns
	return n
}

func sharedClusterRig(t *testing.T, objs ...client.Object) (*ClusterReconciler, *fakeAPI, client.Client) {
	t.Helper()
	cl := newFakeClient(t, objs...)
	api := newFakeAPI()
	return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(1000), API: api.factory, Now: time.Now, TrialsOnly: true}, api, cl
}

func reconcileIn(t *testing.T, r *ClusterReconciler, ns string) (ctrl.Result, *v1.AerolCluster) {
	t.Helper()
	key := types.NamespacedName{Namespace: ns, Name: "prod"}
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
	if err != nil {
		t.Fatalf("reconcile %s: %v", key, err)
	}
	var c v1.AerolCluster
	if err := r.Get(context.Background(), key, &c); err != nil {
		t.Fatal(err)
	}
	return res, &c
}

// countIn counts the objects of list's kind in ns.
func countIn(t *testing.T, cl client.Client, list client.ObjectList, ns string) int {
	t.Helper()
	if err := cl.List(context.Background(), list, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	return meta.LenList(list)
}

// A shared operator refuses any cell that is not a control-only trial, by
// name, and makes nothing for it: no node, no Service, no Secret. The same
// cell made a trial runs at the next pass. An operator of one cell (not
// TrialsOnly) runs a non-trial cell as before.
func TestSharedOperatorRefusesNonTrials(t *testing.T) {
	notATrial := func(ns string) *v1.AerolCluster {
		c := trialIn(ns)
		c.Spec.Servers.Count = 3
		c.Spec.Orchestrator.ControlOnly.Trial = nil
		return c
	}
	full := func(ns string) *v1.AerolCluster {
		c := testCluster()
		c.Namespace = ns
		return c
	}
	for _, tc := range []struct {
		name       string
		cell       func(ns string) *v1.AerolCluster
		trialsOnly bool
		refused    bool
	}{
		{name: "a trial", cell: trialIn, trialsOnly: true},
		{name: "control-only, not a trial", cell: notATrial, trialsOnly: true, refused: true},
		{name: "a cell with gateways and workers", cell: full, trialsOnly: true, refused: true},
		{name: "an operator of its own runs a paid cell", cell: notATrial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ns = "trial-a"
			r, _, cl := sharedClusterRig(t, tc.cell(ns), templatesIn(t, ns))
			r.TrialsOnly = tc.trialsOnly
			res, c := reconcileIn(t, r, ns)
			cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused)
			if !tc.refused {
				if cond != nil {
					t.Fatalf("refused: %+v", cond)
				}
				// The first pass of a control-only cell stores its ring
				// record; server 0 comes at the second (#2256).
				reconcileIn(t, r, ns)
				if n := countIn(t, cl, &v1.AerolNodeList{}, ns); n != 1 {
					t.Fatalf("nodes = %d, want server 0", n)
				}
				return
			}
			if cond == nil || cond.Reason != "NotATrial" || !strings.Contains(cond.Message, "control-only trial cells only") || c.Status.Phase != "Refused" {
				t.Fatalf("refusal = %+v, phase %q", cond, c.Status.Phase)
			}
			if res.RequeueAfter != 0 {
				t.Fatalf("a refused cell requeued after %v", res.RequeueAfter)
			}
			if n, s, sec := countIn(t, cl, &v1.AerolNodeList{}, ns), countIn(t, cl, &corev1.ServiceList{}, ns), countIn(t, cl, &corev1.SecretList{}, ns); n+s+sec != 0 {
				t.Fatalf("made for a refused cell: %d nodes, %d Services, %d Secrets", n, s, sec)
			}
			// Made a trial: the next pass runs it.
			c.Spec.Gateways, c.Spec.WorkerPools = v1.GatewaySpec{}, nil
			c.Spec.Orchestrator = trialIn(ns).Spec.Orchestrator
			c.Spec.Servers.Count = 1
			if err := cl.Update(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			if _, c = reconcileIn(t, r, ns); meta.FindStatusCondition(c.Status.Conditions, CondRefused) != nil {
				t.Fatalf("still refused as a trial: %+v", c.Status.Conditions)
			}
			reconcileIn(t, r, ns)
			if n := countIn(t, cl, &v1.AerolNodeList{}, ns); n != 1 {
				t.Fatalf("nodes after it became a trial = %d", n)
			}
		})
	}
}

// Two trial cells with one name, in two namespaces: each gets its own
// server, owned by its own AerolCluster, and the node controller makes
// each pod in its cell's namespace, from that namespace's pod templates
// (cluster.operator.enabled: false still renders them), never the
// operator's own.
func TestSharedOperatorRunsEachCellInItsNamespace(t *testing.T) {
	ctx := context.Background()
	r, _, cl := sharedClusterRig(t, trialIn("trial-a"), trialIn("trial-b"), templatesIn(t, "trial-a"), templatesIn(t, "trial-b"))
	for _, ns := range []string{"trial-a", "trial-b"} {
		reconcileIn(t, r, ns)
		reconcileIn(t, r, ns)
		var n v1.AerolNode
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: "prod-server-0"}, &n); err != nil {
			t.Fatalf("%s: %v", ns, err)
		}
		if len(n.OwnerReferences) != 1 || n.OwnerReferences[0].UID != types.UID("uid-"+ns) {
			t.Fatalf("%s's server owned by %+v", ns, n.OwnerReferences)
		}
	}
	// The node controller, on the same objects: trial-b's pod templates
	// are gone, so it makes no pod there and writes nothing to its node
	// (trial_release.go), and looks again in a minute.
	for _, o := range apiServerObjects() {
		if err := cl.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := cl.Delete(ctx, templatesIn(t, "trial-b")); err != nil {
		t.Fatal(err)
	}
	nr := &NodeReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: newFakeAPI().factory,
		TrialsOnly: true, Now: time.Now, JoinURL: testJoinURL, JoinCA: func() ([]byte, error) { return testJoinCA, nil }}
	podIn := func(ns string) *corev1.Pod {
		var p corev1.Pod
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: "prod-server-0"}, &p); err != nil {
			return nil
		}
		return &p
	}
	reconcileNode := func(ns string) *v1.AerolNode {
		t.Helper()
		key := types.NamespacedName{Namespace: ns, Name: "prod-server-0"}
		res, err := nr.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatalf("node %s: %v", key, err)
		}
		if ns == "trial-b" && podIn(ns) == nil && res.RequeueAfter != time.Minute {
			t.Fatalf("node %s with no pod templates: %+v, want a look again in a minute", key, res)
		}
		var n v1.AerolNode
		if err := cl.Get(ctx, key, &n); err != nil {
			t.Fatal(err)
		}
		return &n
	}
	reconcileNode("trial-a")
	if p := podIn("trial-a"); p == nil || len(p.OwnerReferences) != 1 || p.OwnerReferences[0].Name != "prod-server-0" {
		t.Fatalf("trial-a's server pod = %+v", p)
	}
	var before v1.AerolNode
	if err := cl.Get(ctx, types.NamespacedName{Namespace: "trial-b", Name: "prod-server-0"}, &before); err != nil {
		t.Fatal(err)
	}
	if n := reconcileNode("trial-b"); n.ResourceVersion != before.ResourceVersion || podIn("trial-b") != nil {
		t.Fatalf("trial-b with no pod templates of its own: node written (%s %q), pod %v", n.Status.State, n.Status.Reason, podIn("trial-b") != nil)
	}
	if err := cl.Create(ctx, templatesIn(t, "trial-b")); err != nil {
		t.Fatal(err)
	}
	reconcileNode("trial-b")
	if podIn("trial-b") == nil {
		t.Fatal("no pod for trial-b once its pod templates are there")
	}
	if n := countIn(t, cl, &corev1.PodList{}, testNS); n != 0 {
		t.Fatalf("%d pods in the operator's own namespace", n)
	}
}

// The node controller of a shared operator makes no pod for a cell that
// is not a trial, and looks again in a minute, as it does not watch cells.
func TestSharedNodeControllerSkipsNonTrials(t *testing.T) {
	c := trialIn("trial-a")
	c.Spec.Orchestrator.ControlOnly.Trial = nil
	n := serverIn("trial-a", "prod-server-0")
	g := newNodeRig(t, c, n, templatesIn(t, "trial-a"), adminSecretIn("trial-a"))
	g.r.Namespace, g.r.WorkerNamespace, g.r.TrialsOnly = "", "", true
	res, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "trial-a", Name: n.Name}})
	if err != nil || res.RequeueAfter != time.Minute {
		t.Fatalf("reconcile = %+v %v", res, err)
	}
	if g.pod("trial-a", n.Name) != nil {
		t.Fatal("a pod made for a cell that is not a trial")
	}
}

// A pod, and a pod on a machine that changed, wake the AerolNode in the
// operator's one namespace, or in a shared operator's pod's own: two cells'
// servers of one name on one machine each wake their own.
func TestSharedOperatorMapsPodsToTheirCell(t *testing.T) {
	podOn := func(ns string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "prod-server-0", Namespace: ns,
			Labels: map[string]string{LabelName: "aerolvm", LabelNode: "prod-server-0"}}, Spec: corev1.PodSpec{NodeName: "m1"}}
	}
	cl := newFakeClient(t, podOn("trial-a"), podOn("trial-b"))
	for _, tc := range []struct {
		name, namespace string
		want            []string
	}{
		{name: "shared", want: []string{"trial-a/prod-server-0", "trial-b/prod-server-0"}},
		{name: "one namespace", namespace: testNS, want: []string{testNS + "/prod-server-0", testNS + "/prod-server-0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &NodeReconciler{Client: cl, Namespace: tc.namespace}
			var got []string
			for _, ns := range []string{"trial-a", "trial-b"} {
				for _, req := range r.podToAerolNode(context.Background(), podOn(ns)) {
					got = append(got, req.String())
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("pods map to %v, want %v", got, tc.want)
			}
			var onMachine []string
			for _, req := range r.nodeToAerolNodes(context.Background(), machine("m1")) {
				onMachine = append(onMachine, req.String())
			}
			if strings.Join(onMachine, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("machine m1 maps to %v, want %v", onMachine, tc.want)
			}
		})
	}
	if got := (&NodeReconciler{}).podToAerolNode(context.Background(), &corev1.Pod{}); got != nil {
		t.Fatalf("a pod with no node label maps to %v", got)
	}
}

// T12: a shared operator's join issuer reads a pod's AerolNode in the
// pod's own namespace. A pod of trial A gets a token for A, made by A's
// servers; a pod in a namespace with no cell, or naming a node that only
// another namespace holds, gets none; and a cell that is not a trial gets
// none, nor a cell handed to an operator of its own.
func TestSharedJoinIssuer(t *testing.T) {
	notATrial := trialIn("paid-c")
	notATrial.Spec.Orchestrator.ControlOnly.Trial = nil
	// Still a trial, but handed to an operator of its own: that one
	// serves its pods.
	handed := trialIn("moving-d")
	handed.Annotations = map[string]string{v1.AnnotationOperator: v1.OperatorNamespaced}
	objs := []client.Object{
		bootstrapped(trialIn("trial-a")), bootstrapped(trialIn("trial-b")), bootstrapped(notATrial), bootstrapped(handed),
		adminSecretIn("trial-a"), adminSecretIn("trial-b"), adminSecretIn("paid-c"), adminSecretIn("moving-d"),
		serverIn("trial-a", "prod-server-0"), serverIn("trial-b", "prod-server-0"), serverIn("trial-b", "prod-server-1"), serverIn("paid-c", "prod-server-0"),
		serverIn("moving-d", "prod-server-0"),
		templatesIn(t, "trial-a"), templatesIn(t, "trial-b"), templatesIn(t, "paid-c"), templatesIn(t, "moving-d"),
		joiningPod("prod-server-0", "trial-a", "m1"), joiningPod("prod-server-1", "trial-a", "m1"),
		joiningPod("prod-server-0", "nobody", "m1"), joiningPod("prod-server-0", "paid-c", "m1"), joiningPod("prod-server-0", "moving-d", "m1"),
		// A trial in a namespace without aerolvm.io/trial-cell=true.
		bootstrapped(trialIn("plain-e")), adminSecretIn("plain-e"), serverIn("plain-e", "prod-server-0"), joiningPod("prod-server-0", "plain-e", "m1"),
		plainNamespace("plain-e", ""),
	}
	for _, tc := range []struct {
		name, ns, pod string
		code          int
		want          string
		// marked: the refused pod carries the refusal (its AerolNode's
		// IdentityDenied). A cell this operator does not run gets no
		// write at all (#2670 review).
		marked bool
	}{
		{name: "a pod of trial A", ns: "trial-a", pod: "prod-server-0", code: http.StatusOK},
		{name: "a namespace that holds no cell", ns: "nobody", pod: "prod-server-0", code: http.StatusForbidden, want: "no AerolNode prod-server-0 in namespace nobody", marked: true},
		{name: "a node only trial B holds", ns: "trial-a", pod: "prod-server-1", code: http.StatusForbidden, want: "no AerolNode prod-server-1 in namespace trial-a", marked: true},
		{name: "a trial outside a trial namespace", ns: "plain-e", pod: "prod-server-0", code: http.StatusForbidden, want: "does not carry aerolvm.io/trial-cell=true"},
		{name: "a cell that is not a trial", ns: "paid-c", pod: "prod-server-0", code: http.StatusForbidden, want: "runs control-only trial cells only"},
		{name: "a cell handed to its own operator", ns: "moving-d", pod: "prod-server-0", code: http.StatusForbidden, want: "handed to an operator of its own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := newFakeClient(t, objs...).(client.WithWatch)
			g := &issuerRig{t: t, cl: cl, api: newFakeAPI(), rev: &fakeReviewer{tokens: map[string]authenticationv1.TokenReviewStatus{}}, now: time.Unix(2_000_000_000, 0)}
			g.h = &JoinIssuer{Client: cl, Reader: cl, Reviewer: g.rev, API: g.api.factory, TrialsOnly: true, Now: func() time.Time { return g.now }}
			g.rev.tokens["t"] = podToken(g.pod(tc.ns, tc.pod), "m1")
			code, out := g.ask("t", "")
			if code != tc.code {
				t.Fatalf("got %d %v, want %d", code, out, tc.code)
			}
			if tc.code != http.StatusOK {
				if out["token"] != nil || len(g.api.minted) != 0 || !strings.Contains(out["error"].(string), tc.want) {
					t.Fatalf("refusal %v, minted %v; want %q", out, g.api.minted, tc.want)
				}
				if mark := g.pod(tc.ns, tc.pod).Annotations[AnnotationJoinRefused]; (mark != "") != tc.marked {
					t.Fatalf("refusal mark %q, want one: %v", mark, tc.marked)
				}
				return
			}
			// Made by trial A's servers, for A's node.
			if len(g.api.minted) != 1 || g.api.minted[0] != "server:aerolvm-operator:prod-server-0" {
				t.Fatalf("minted %v", g.api.minted)
			}
			for _, c := range g.api.clients {
				if c.op == "client" && !strings.Contains(c.base, ".trial-a.svc") {
					t.Fatalf("asked %s for trial A's token", c.base)
				}
			}
		})
	}
}

// A steady cell's wait is Resync plus up to a fifth more, drawn at random,
// so cells that started together spread out.
func TestClusterResync(t *testing.T) {
	for _, tc := range []struct {
		name   string
		resync time.Duration
		draw   func(int64) int64
		want   time.Duration
	}{
		{name: "default, lowest draw", draw: func(int64) int64 { return 0 }, want: 30 * time.Second},
		{name: "default, highest draw", draw: func(n int64) int64 { return n - 1 }, want: 36*time.Second - 1},
		{name: "five minutes, middle", resync: 5 * time.Minute, draw: func(n int64) int64 { return n / 2 }, want: 5*time.Minute + 30*time.Second},
		{name: "too short to spread", resync: 4, draw: func(int64) int64 { panic("drew for a wait with no spread") }, want: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &ClusterReconciler{Resync: tc.resync, Jitter: tc.draw}
			if got := r.resync(); got != tc.want {
				t.Fatalf("resync = %v, want %v", got, tc.want)
			}
		})
	}
	r := &ClusterReconciler{}
	for range 200 {
		if got := r.resync(); got < DefaultClusterResync || got >= DefaultClusterResync*6/5 {
			t.Fatalf("a random wait %v outside [30s, 36s)", got)
		}
	}
}

func nodeGauge(t *testing.T, state, role string) float64 {
	t.Helper()
	var m dto.Metric
	if err := nodeStates.WithLabelValues(state, role).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

// The node gauges are the sum over every cell the operator runs, not the
// cell reconciled last; a cell that goes leaves the sum.
func TestCellGaugesSumOverCells(t *testing.T) {
	serving := func(name string) v1.AerolNode {
		n := serverIn("x", name)
		n.Status.State = v1.StateServing
		return *n
	}
	pending := serving("prod-server-2")
	pending.Status.State = v1.StatePending
	meta.SetStatusCondition(&pending.Status.Conditions, metav1.Condition{Type: CondCertificatePending, Status: metav1.ConditionTrue, Reason: "WaitingForIssuer"})
	var g cellGauges
	a, b := types.NamespacedName{Namespace: "trial-a", Name: "prod"}, types.NamespacedName{Namespace: "trial-b", Name: "prod"}
	g.set(a, []v1.AerolNode{serving("prod-server-0")})
	g.set(b, []v1.AerolNode{serving("prod-server-0"), serving("prod-server-1"), pending})
	if got := nodeGauge(t, v1.StateServing, v1.RoleServer); got != 3 {
		t.Fatalf("serving servers = %v, want 3", got)
	}
	var m dto.Metric
	_ = nodeCertsPending.Write(&m)
	if m.GetGauge().GetValue() != 1 {
		t.Fatalf("pending = %v", m.GetGauge().GetValue())
	}
	g.forget(b)
	g.forget(b) // twice: nothing changes
	if got := nodeGauge(t, v1.StateServing, v1.RoleServer); got != 1 {
		t.Fatalf("serving servers after trial-b went = %v, want 1", got)
	}
	if got := nodeGauge(t, v1.StatePending, v1.RoleServer); got != 0 {
		t.Fatalf("a state no node is in any more = %v", got)
	}
	_ = nodeCertsPending.Write(&m)
	if m.GetGauge().GetValue() != 0 {
		t.Fatalf("pending after = %v", m.GetGauge().GetValue())
	}
	g.forget(a)
}

// Several workers (MaxConcurrentReconciles): passes of different cells run
// at once, as controller-runtime runs them (never one cell twice at once).
// Run with -race, this finds state the reconciler shares between cells
// without a lock.
func TestClusterReconcilerCellsAtOnce(t *testing.T) {
	const cells = 8
	var objs []client.Object
	for i := range cells {
		objs = append(objs, trialIn(fmt.Sprintf("trial-%d", i)), templatesIn(t, fmt.Sprintf("trial-%d", i)))
	}
	r, _, cl := sharedClusterRig(t, objs...)
	// Each cell's servers are a fake of their own, as each cell's are
	// apart: the fake is not made for calls from two cells at once.
	var apisMu sync.Mutex
	apis := map[string]*fakeAPI{}
	r.API = func(base string, cred Credentials) AerolAPI {
		apisMu.Lock()
		defer apisMu.Unlock()
		if apis[base] == nil {
			apis[base] = newFakeAPI()
		}
		return apis[base].factory(base, cred)
	}
	var wg sync.WaitGroup
	errs := make(chan error, cells*3)
	for i := range cells {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: fmt.Sprintf("trial-%d", i), Name: "prod"}}
			for range 3 {
				if _, err := r.Reconcile(context.Background(), req); err != nil {
					errs <- fmt.Errorf("%s: %w", req, err)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for i := range cells {
		if n := countIn(t, cl, &v1.AerolNodeList{}, fmt.Sprintf("trial-%d", i)); n != 1 {
			t.Fatalf("trial-%d: %d nodes, want server 0", i, n)
		}
	}
}

// A shared operator's cells can hold nodes of one name: the count of a
// node's refused pull pods is its own, and a node that goes (swept as
// gone, in its cell's namespace) drops only its own.
func TestPullRejectsByNamespace(t *testing.T) {
	a := types.NamespacedName{Namespace: "trial-a", Name: "prod-server-0-pull-0000000a"}
	b := types.NamespacedName{Namespace: "trial-b", Name: "prod-server-0-pull-0000000a"}
	g := newNodeRig(t, trialIn("trial-a"))
	g.r.Namespace, g.r.WorkerNamespace = "", ""
	g.r.rejects.add(a)
	if n := g.r.rejects.add(b); n != 1 {
		t.Fatalf("trial-b's count started at %d", n)
	}
	if err := g.r.sweepGone(context.Background(), types.NamespacedName{Namespace: "trial-a", Name: "prod-server-0"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.r.rejects.m[a]; ok || g.r.rejects.m[b] != 1 {
		t.Fatalf("counts after trial-a's node went: %v", g.r.rejects.m)
	}
}

// One shared operator runs cells of two releases side by side: it is
// upgraded on its own, before the cell waves (plan Phase 6 item 6). Each
// cell's server runs its own cell's version, from its own cell's pod
// templates: the previous release's chart wrote the one, this release's
// the other.
func TestSharedOperatorRunsTwoReleases(t *testing.T) {
	ctx := context.Background()
	prev, cur := trialIn("trial-prev"), trialIn("trial-cur")
	prev.Spec.Version, cur.Spec.Version = "v0.8.0", "v0.8.1"
	prevTpl := templatesIn(t, "trial-prev")
	for role, tpl := range prevTpl.Data {
		marked := strings.Replace(tpl, `t: "1"`, `t: previous`, 1)
		if marked == tpl {
			t.Fatalf("no label to mark in the %s template", role)
		}
		prevTpl.Data[role] = marked
	}
	r, api, cl := sharedClusterRig(t, prev, cur, prevTpl, templatesIn(t, "trial-cur"))
	for _, o := range apiServerObjects() {
		if err := cl.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	nr := &NodeReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory,
		TrialsOnly: true, Now: time.Now, JoinURL: testJoinURL, JoinCA: func() ([]byte, error) { return testJoinCA, nil }}
	for _, tc := range []struct{ ns, version, mark string }{{"trial-prev", "v0.8.0", "previous"}, {"trial-cur", "v0.8.1", "1"}} {
		reconcileIn(t, r, tc.ns)
		_, c := reconcileIn(t, r, tc.ns)
		if c.Status.Phase == "Refused" {
			t.Fatalf("%s refused: %+v", tc.ns, c.Status.Conditions)
		}
		key := types.NamespacedName{Namespace: tc.ns, Name: "prod-server-0"}
		if _, err := nr.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		var p corev1.Pod
		if err := cl.Get(ctx, key, &p); err != nil {
			t.Fatalf("%s: no server pod: %v", tc.ns, err)
		}
		agent := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
		if !strings.HasSuffix(agent.Image, ":"+tc.version) || p.Labels["t"] != tc.mark {
			t.Errorf("%s's server: image %s, template mark %q; want %s from its own templates (%q)", tc.ns, agent.Image, p.Labels["t"], tc.version, tc.mark)
		}
	}
}

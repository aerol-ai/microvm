package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The chart names a release's objects trunc 50 | trimSuffix "-": Helm's
// trimSuffix takes off one "-".
func TestChartName(t *testing.T) {
	long := strings.Repeat("a", 49)
	for _, tc := range []struct{ release, want string }{
		{"trial", "trial"},
		{"trial-", "trial"},
		{"trial--", "trial-"},
		{long + "b", long + "b"},
		{long + "bc", long + "b"},
		{long + "-c", long},
		{long + "--", long},
	} {
		if got := chartName(tc.release); got != tc.want {
			t.Errorf("chartName(%q) = %q, want %q", tc.release, got, tc.want)
		}
	}
	if got := PodTemplatesName("trial-b"); got != "trial-b-pod-templates" {
		t.Errorf("PodTemplatesName = %q", got)
	}
}

// releaseNamespace is ns labeled as a trial cell's of release; with
// release "", it has no release label.
func releaseNamespace(ns, release string) *corev1.Namespace {
	n := trialNamespace(ns)
	if release == "" {
		delete(n.Labels, TrialReleaseLabel)
	} else {
		n.Labels[TrialReleaseLabel] = release
	}
	return n
}

// releaseTemplates is the test templates of release, in ns, under name.
func releaseTemplates(t *testing.T, ns, name, release string) *corev1.ConfigMap {
	cm := templatesIn(t, ns)
	cm.Name = name
	cm.Labels[LabelInstance] = release
	return cm
}

// readPodTemplates: an operator of one cell reads its one name in each
// namespace, as before; a shared one reads the name of the release ns
// names, and only that release's ConfigMap.
func TestReadPodTemplates(t *testing.T) {
	ctx := context.Background()
	const ns = "cell-a"
	for _, tc := range []struct {
		name       string
		trialsOnly bool
		fixed      string
		objs       []client.Object
		wantName   string
		wantReason string // a templatesError's
		wantNotFnd bool
		wantNone   bool // no ConfigMap and no error
	}{
		{name: "own operator, no templates named", wantNone: true},
		{name: "own operator", fixed: "x-pod-templates", objs: []client.Object{releaseTemplates(t, ns, "x-pod-templates", "anything")}, wantName: "x-pod-templates"},
		{name: "own operator, not there", fixed: "x-pod-templates", wantName: "x-pod-templates", wantNotFnd: true},
		{name: "shared, no namespace", trialsOnly: true, wantNone: true},
		{name: "shared", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, "alpha"), releaseTemplates(t, ns, "alpha-pod-templates", "alpha")}, wantName: "alpha-pod-templates"},
		{name: "shared, a long release", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, strings.Repeat("r", 49)+"-tail"), releaseTemplates(t, ns, strings.Repeat("r", 49)+"-pod-templates", strings.Repeat("r", 49)+"-tail")},
			wantName: strings.Repeat("r", 49) + "-pod-templates"},
		{name: "shared, no release label", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, ""), templatesIn(t, ns)}, wantReason: ReasonNoTrialRelease},
		{name: "shared, the release's ConfigMap not there", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, "beta"), releaseTemplates(t, ns, "alpha-pod-templates", "alpha")},
			wantName: "beta-pod-templates", wantReason: ReasonNoPodTemplates},
		{name: "shared, another release's under the name", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, "beta"), releaseTemplates(t, ns, "beta-pod-templates", "alpha")},
			wantName: "beta-pod-templates", wantReason: ReasonNoPodTemplates},
		{name: "shared, the name with no release label", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, "beta"), releaseTemplates(t, ns, "beta-pod-templates", "")},
			wantName: "beta-pod-templates", wantReason: ReasonNoPodTemplates},
		{name: "shared, the release's in another namespace", trialsOnly: true, objs: []client.Object{releaseNamespace(ns, "beta"), releaseTemplates(t, "cell-b", "beta-pod-templates", "beta")},
			wantName: "beta-pod-templates", wantReason: ReasonNoPodTemplates},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := newFakeClient(t, tc.objs...)
			if tc.name == "shared, no namespace" {
				// newFakeClient adds a namespace for each object's: none here.
				var n corev1.Namespace
				if err := cl.Get(ctx, types.NamespacedName{Name: ns}, &n); !apierrors.IsNotFound(err) {
					t.Fatalf("namespace %s is there: %v", ns, err)
				}
			}
			cm, name, err := readPodTemplates(ctx, cl, tc.trialsOnly, tc.fixed, ns)
			reason, why, refused := templatesRefusal(err)
			switch {
			case tc.wantNone:
				if cm != nil || err != nil {
					t.Fatalf("got %v, %v: want none", cm != nil, err)
				}
			case tc.wantNotFnd:
				if cm != nil || !apierrors.IsNotFound(err) || refused {
					t.Fatalf("got %v, %v: want the API's NotFound", cm != nil, err)
				}
			case tc.wantReason != "":
				if cm != nil || !refused || reason != tc.wantReason || why == "" || why != err.Error() {
					t.Fatalf("got %v, %v (%q): want %s", cm != nil, err, reason, tc.wantReason)
				}
				if !strings.Contains(why, ns) || !strings.Contains(why, TrialReleaseLabel) {
					t.Errorf("message %q names neither the namespace nor the label", why)
				}
			default:
				if cm == nil || err != nil || cm.Name != tc.wantName || cm.Namespace != ns {
					t.Fatalf("got %v, %v", cm, err)
				}
			}
			if name != tc.wantName {
				t.Errorf("name %q, want %q", name, tc.wantName)
			}
		})
	}
	// Any other error reading the namespace or the ConfigMap is the API's,
	// not a refusal: the pass fails and is tried again.
	down := errors.New("down")
	for _, kind := range []string{"Namespace", "ConfigMap"} {
		cl := newFakeClientWith(t, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Namespace); ok == (kind == "Namespace") {
				return down
			}
			return c.Get(ctx, key, obj, opts...)
		}}, releaseNamespace(ns, testRelease), templatesIn(t, ns))
		if _, _, err := readPodTemplates(ctx, cl, true, "", ns); !errors.Is(err, down) {
			t.Errorf("%s read fails: %v, want its error", kind, err)
		}
	}
}

// Two cells of two releases, one shared operator: each cell's servers run
// from its own release's templates and as its own release's account,
// read from its namespace's label. Neither takes the other's.
func TestSharedOperatorTakesEachCellsReleaseTemplates(t *testing.T) {
	ctx := context.Background()
	alpha, beta := trialIn("cell-alpha"), trialIn("cell-beta")
	tplA := releaseTemplates(t, "cell-alpha", "alpha-pod-templates", "alpha")
	tplB := releaseTemplates(t, "cell-beta", "beta-pod-templates", "beta")
	for _, tc := range []struct {
		cm      *corev1.ConfigMap
		mark    string
		account string
	}{{tplA, "alpha", "alpha-node"}, {tplB, "beta", "beta-node"}} {
		tpl, err := ParsePodTemplate(tc.cm.Data[TemplateServer])
		if err != nil {
			t.Fatal(err)
		}
		tpl.Labels["t"] = tc.mark
		tpl.Spec.ServiceAccountName = tc.account
		raw, err := yaml.Marshal(tpl)
		if err != nil {
			t.Fatal(err)
		}
		tc.cm.Data[TemplateServer] = string(raw)
	}
	r, api, cl := sharedClusterRig(t, alpha, beta, releaseNamespace("cell-alpha", "alpha"), releaseNamespace("cell-beta", "beta"), tplA, tplB)
	for _, o := range apiServerObjects() {
		if err := cl.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	nr := &NodeReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory,
		TrialsOnly: true, Now: time.Now, JoinURL: testJoinURL, JoinCA: func() ([]byte, error) { return testJoinCA, nil }}
	for _, tc := range []struct{ ns, mark, account string }{{"cell-alpha", "alpha", "alpha-node"}, {"cell-beta", "beta", "beta-node"}} {
		reconcileIn(t, r, tc.ns)
		if _, c := reconcileIn(t, r, tc.ns); c.Status.Phase == "Refused" {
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
		if p.Labels["t"] != tc.mark || p.Spec.ServiceAccountName != tc.account {
			t.Errorf("%s's server: template mark %q, account %q; want %q and %q, its own release's", tc.ns, p.Labels["t"], p.Spec.ServiceAccountName, tc.mark, tc.account)
		}
	}
	if s := seriesOf(withoutOperator(t), "cell-alpha"); len(s) != 0 {
		t.Errorf("series %v for a cell that runs", s)
	}
}

// A shared operator runs no part of a cell without its release's pod
// templates: no release label on its namespace, or that release's
// ConfigMap missing, another release's, or only in another namespace. No
// write to the cell, the metric, a look again in 10 s, the node
// controller and the join-token issuer too. Put right, the cell runs.
func TestSharedOperatorRefusesACellWithoutItsReleasesTemplates(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		labels func(*corev1.Namespace)
		objs   func() []client.Object
		reason string
		fix    func(t *testing.T, cl client.Client, ns string)
	}{
		{name: "no release label", reason: ReasonNoTrialRelease,
			labels: func(n *corev1.Namespace) { delete(n.Labels, TrialReleaseLabel) },
			fix:    func(t *testing.T, cl client.Client, ns string) { relabel(t, cl, ns, testRelease) }},
		{name: "the release names another's ConfigMap", reason: ReasonNoPodTemplates,
			labels: func(n *corev1.Namespace) { n.Labels[TrialReleaseLabel] = "other" },
			fix:    func(t *testing.T, cl client.Client, ns string) { relabel(t, cl, ns, testRelease) }},
		{name: "another release's under the name", reason: ReasonNoPodTemplates,
			objs: func() []client.Object {
				return []client.Object{releaseTemplates(t, "", PodTemplatesName(testRelease), "other")}
			},
			fix: func(t *testing.T, cl client.Client, ns string) {
				var cm corev1.ConfigMap
				if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: PodTemplatesName(testRelease)}, &cm); err != nil {
					t.Fatal(err)
				}
				cm.Labels[LabelInstance] = testRelease
				if err := cl.Update(ctx, &cm); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "the release's only in another namespace", reason: ReasonNoPodTemplates,
			objs: func() []client.Object { return []client.Object{templatesIn(t, "elsewhere")} },
			fix: func(t *testing.T, cl client.Client, ns string) {
				if err := cl.Create(ctx, templatesIn(t, ns)); err != nil {
					t.Fatal(err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns := "refuse-" + strings.ReplaceAll(strings.ReplaceAll(tc.name, " ", "-"), "'", "")
			n := trialNamespace(ns)
			if tc.labels != nil {
				tc.labels(n)
			}
			srv := serverIn(ns, "prod-server-0")
			objs := []client.Object{trialIn(ns), n, srv}
			if tc.objs != nil {
				for _, o := range tc.objs() {
					if o.GetNamespace() == "" {
						o.SetNamespace(ns)
					}
					objs = append(objs, o)
				}
			} else {
				objs = append(objs, templatesIn(t, ns))
			}
			r, api, cl := sharedClusterRig(t, objs...)
			var writes []string
			r.Client = writeCounter{Client: cl, writes: &writes}
			res, got := reconcileIn(t, r, ns)
			if len(writes) != 0 || res.RequeueAfter != noTemplatesRetry || got.Status.Phase != "" || len(got.Status.Conditions) != 0 {
				t.Fatalf("writes %v, result %+v, phase %q, conditions %v: want none, and a look again in %s", writes, res, got.Status.Phase, got.Status.Conditions, noTemplatesRetry)
			}
			if s := seriesOf(withoutOperator(t), ns); s[ns+"/prod "+tc.reason] != 1 || len(s) != 1 {
				t.Fatalf("series %v, want %s alone", s, tc.reason)
			}
			nr := &NodeReconciler{Client: r.Client, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, TrialsOnly: true, Now: time.Now}
			nres, err := nr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: srv.Name}})
			if err != nil || nres.RequeueAfter != time.Minute || len(writes) != 0 {
				t.Fatalf("node: %+v %v, writes %v", nres, err, writes)
			}
			if no, err := runsNoPart(ctx, cl, trialIn(ns)); !no || err != nil {
				t.Fatalf("runsNoPart = %v, %v", no, err)
			}
			tc.fix(t, cl, ns)
			reconcileIn(t, r, ns)
			if s := seriesOf(withoutOperator(t), ns); len(s) != 0 {
				t.Fatalf("put right: series %v", s)
			}
			if len(writes) == 0 {
				t.Fatal("put right: the cell is not run")
			}
		})
	}
	// Any other error reading them fails the pass, tried again.
	const ns = "refuse-api-down"
	down := errors.New("down")
	cl := newFakeClientWith(t, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.ConfigMap); ok {
			return down
		}
		return c.Get(ctx, key, obj, opts...)
	}}, trialIn(ns), trialNamespace(ns))
	if _, _, err := sharedRefusalIn(ctx, cl, trialIn(ns)); !errors.Is(err, down) {
		t.Fatalf("a ConfigMap read that fails: %v, want its error", err)
	}
}

// relabel sets ns's release label to release.
func relabel(t *testing.T, cl client.Client, ns, release string) {
	t.Helper()
	var n corev1.Namespace
	if err := cl.Get(context.Background(), types.NamespacedName{Name: ns}, &n); err != nil {
		t.Fatal(err)
	}
	n.Labels[TrialReleaseLabel] = release
	if err := cl.Update(context.Background(), &n); err != nil {
		t.Fatal(err)
	}
}

// The other readers of the templates take the cell's release's too, and
// say which ConfigMap they wanted when it is not there or not its.
func TestPodTemplatesReadersTakeTheRelease(t *testing.T) {
	ctx := context.Background()
	const ns = "cell-readers"
	c := trialIn(ns)
	r, _, _ := sharedClusterRig(t, c, releaseNamespace(ns, "gamma"))
	if tpl, ok, err := r.serverTemplate(ctx, c); ok || err != nil || tpl.Spec.Containers != nil {
		t.Fatalf("serverTemplate with no ConfigMap of release gamma = %v, %v", ok, err)
	}
	_, why, err := r.rewrapJob(ctx, c, &v1.DataRingSpec{}, 1)
	if err != nil || !strings.Contains(why, "gamma-pod-templates") || !strings.Contains(why, TrialReleaseLabel) {
		t.Fatalf("rewrapJob = %q, %v: want the release's ConfigMap named", why, err)
	}
	nr := &NodeReconciler{Client: r.Client, TrialsOnly: true}
	if _, err := nr.template(ctx, ns, TemplateServer); err == nil || !strings.Contains(err.Error(), "gamma-pod-templates") {
		t.Fatalf("template = %v, want gamma-pod-templates named", err)
	}
	if _, err := nr.template(ctx, "no-such-namespace", TemplateServer); err == nil || !strings.Contains(err.Error(), "no pod templates for namespace no-such-namespace") {
		t.Fatalf("template in no namespace = %v", err)
	}
	// An operator of one cell with no --pod-templates: none, and rewrap
	// says so.
	own := &ClusterReconciler{Client: r.Client}
	if _, why, err := own.rewrapJob(ctx, c, &v1.DataRingSpec{}, 1); err != nil || !strings.Contains(why, "--pod-templates") {
		t.Fatalf("rewrapJob with no templates = %q, %v", why, err)
	}
	// An API error is the API's.
	failing := &ClusterReconciler{Client: interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.ConfigMap); ok {
			return apierrors.NewServiceUnavailable("down")
		}
		return cl.Get(ctx, key, obj, opts...)
	}}), TrialsOnly: true}
	relabel(t, failing.Client, ns, testRelease)
	if _, _, err := failing.rewrapJob(ctx, c, &v1.DataRingSpec{}, 1); !apierrors.IsServiceUnavailable(err) {
		t.Fatalf("rewrapJob with the API down = %v", err)
	}
	// An operator of one cell whose ConfigMap is not there.
	ownMissing := &ClusterReconciler{Client: r.Client, Templates: "x"}
	if _, why, err := ownMissing.rewrapJob(ctx, c, &v1.DataRingSpec{}, 1); err != nil || why != "the pod templates ConfigMap x is not there" {
		t.Fatalf("rewrapJob, own operator, not there = %q, %v", why, err)
	}
}

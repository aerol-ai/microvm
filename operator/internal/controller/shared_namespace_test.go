package controller

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The fence (#2670 review, P2-3): the chart's admission policy refuses the
// shared operator's writes in any namespace not labeled
// aerolvm.io/trial-cell=true, and sharedGate keeps the same rule, read
// first: a cell in such a namespace gets no write, not even its refusal,
// and raises aerolvm_operator_cell_without_operator. A namespace that gains
// the label runs its cell at the next pass; a cell handed off stays handed
// off whatever its namespace says.

// plainNamespace is ns with label (or none when label is "").
func plainNamespace(ns, label string) *corev1.Namespace {
	n := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}
	if label != "" {
		n.Labels = map[string]string{TrialCellLabel: label, TrialReleaseLabel: testRelease}
	}
	return n
}

func TestSharedOperatorRunsNoCellOutsideATrialNamespace(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, label string
		handedOff   bool
		// gone: the namespace is not in the cache, as an unlabeled one
		// never is in a shared operator's.
		gone   bool
		reason string
	}{
		{name: "no label", reason: ReasonNotATrialNamespace},
		{name: "not in the cache", gone: true, reason: ReasonNotATrialNamespace},
		{name: "handed off by label", label: "handed-off", reason: ReasonNotATrialNamespace},
		{name: "a label of another case", label: "True", reason: ReasonNotATrialNamespace},
		{name: "handed off by annotation and label", label: "handed-off", handedOff: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns := "fence-" + strings.ReplaceAll(tc.name, " ", "-")
			c := trialIn(ns)
			if tc.handedOff {
				c = handedOffIn(ns)
			}
			r, _, cl := sharedClusterRig(t, c, plainNamespace(ns, tc.label), templatesIn(t, ns), adminSecretIn(ns))
			if tc.gone {
				if err := cl.Delete(ctx, plainNamespace(ns, "")); err != nil {
					t.Fatal(err)
				}
			}
			var writes []string
			r.Client = writeCounter{Client: cl, writes: &writes}
			res, got := reconcileIn(t, r, ns)
			if len(writes) != 0 || res != (ctrl.Result{}) || got.Status.Phase != "" {
				t.Fatalf("writes %v, result %+v, phase %q: want none", writes, res, got.Status.Phase)
			}
			if n := countIn(t, cl, &v1.AerolNodeList{}, ns); n != 0 {
				t.Fatalf("%d AerolNodes made", n)
			}
			series := withoutOperator(t)
			if tc.reason == "" {
				if len(seriesOf(series, ns)) != 0 {
					t.Fatalf("a cell handed off is named %v", series)
				}
				return
			}
			if series[ns+"/prod "+tc.reason] != 1 || len(seriesOf(series, ns)) != 1 {
				t.Fatalf("series %v, want %s alone", seriesOf(series, ns), tc.reason)
			}
			// The namespace gains the label: its cell runs, and the series
			// goes.
			n := *trialNamespace(ns)
			if tc.gone {
				if err := cl.Create(ctx, &n); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := cl.Get(ctx, types.NamespacedName{Name: ns}, &n); err != nil {
					t.Fatal(err)
				}
				n.Labels = map[string]string{TrialCellLabel: "true", TrialReleaseLabel: testRelease}
				if err := cl.Update(ctx, &n); err != nil {
					t.Fatal(err)
				}
			}
			if reqs := r.namespaceCells(ctx, &n); len(reqs) != 1 || reqs[0].Name != "prod" || reqs[0].Namespace != ns {
				t.Fatalf("namespace %s wakes %v, want its cell", ns, reqs)
			}
			reconcileIn(t, r, ns)
			reconcileIn(t, r, ns)
			if n := countIn(t, cl, &v1.AerolNodeList{}, ns); n != 1 {
				t.Fatalf("labeled: %d AerolNodes, want server 0", n)
			}
			if s := seriesOf(withoutOperator(t), ns); len(s) != 0 {
				t.Fatalf("labeled: series %v left", s)
			}
		})
	}
}

// seriesOf are the series of cells in ns.
func seriesOf(all map[string]float64, ns string) map[string]float64 {
	out := map[string]float64{}
	for k, v := range all {
		if strings.HasPrefix(k, ns+"/") {
			out[k] = v
		}
	}
	return out
}

// A namespace the shared operator cannot read (its cache holds only
// labeled ones, so any error but not-found): the pass fails and is tried
// again; it is never taken for a trial namespace.
func TestSharedGateNamespaceReadFails(t *testing.T) {
	ns := "fence-unreadable"
	r, _, cl := sharedClusterRig(t, trialIn(ns))
	r.Client = namespaceErr{Client: cl}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "prod"}}); err == nil {
		t.Fatal("no error")
	}
	if n := countIn(t, cl, &v1.AerolNodeList{}, ns); n != 0 {
		t.Fatalf("%d AerolNodes made", n)
	}
	if reqs := r.namespaceCells(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "nothing-here"}}); len(reqs) != 0 {
		t.Fatalf("an empty namespace wakes %v", reqs)
	}
	r.Client = listErr{Client: cl}
	if reqs := r.namespaceCells(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); reqs != nil {
		t.Fatalf("a failed list wakes %v", reqs)
	}
}

type namespaceErr struct{ client.Client }

func (n namespaceErr) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Namespace); ok {
		return errNamespaceRead
	}
	return n.Client.Get(ctx, key, obj, opts...)
}

type listErr struct{ client.Client }

func (l listErr) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errNamespaceRead
}

var errNamespaceRead = &namespaceReadError{}

type namespaceReadError struct{}

func (*namespaceReadError) Error() string { return "the API server is away" }

// The node controller keeps the same rule: a shared operator makes no pod
// for a cell outside a trial namespace, and writes nothing.
func TestSharedNodeControllerSkipsAnUnlabeledNamespace(t *testing.T) {
	ns := "fence-node"
	n := serverIn(ns, "prod-server-0")
	g := newNodeRig(t, trialIn(ns), n, plainNamespace(ns, ""), templatesIn(t, ns), adminSecretIn(ns))
	g.r.Namespace, g.r.WorkerNamespace, g.r.TrialsOnly = "", "", true
	var writes []string
	plain := g.r.Client
	g.r.Client = writeCounter{Client: plain, writes: &writes}
	res, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: n.Name}})
	if err != nil || res.RequeueAfter != time.Minute || len(writes) != 0 || g.pod(ns, n.Name) != nil {
		t.Fatalf("%+v %v, writes %v, pod %v", res, err, writes, g.pod(ns, n.Name) != nil)
	}
	g.r.Client = namespaceErr{Client: plain}
	if _, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: n.Name}}); err == nil {
		t.Fatal("an unreadable namespace: no error")
	}
}

// The 403 question (#2670 review, P3-5). A pod made before a hand-off
// asks the shared operator for its join token. The shared operator refuses
// it (403) and writes nothing to it, not even the refusal mark: the cell is
// not its own now, and after the hand-off relabels the namespace the API
// server would refuse the write anyway. Setup stops at a 403
// (nodejoin.askOperator: a refusal is not asked again) and fails. The
// cell's own operator then makes the server pod again, with its own join
// URL and CA, because the pod trusts a CA that is not its own
// (cannotAskForToken). A pod that has joined never asks: its setup finds
// its files.
func TestHandedOffPodRefusedByTheSharedOperatorIsMadeAgain(t *testing.T) {
	ctx := context.Background()
	const sharedURL = "https://trials-operator.aerolvm-trials.svc/v1/join-token"
	c := bootstrapped(trialIn(testNS))
	srv := serverIn(testNS, "prod-server-0")
	g := newNodeRig(t, c, srv, machine("m1"))
	// The shared operator makes the pod.
	g.r.Namespace, g.r.WorkerNamespace, g.r.TrialsOnly, g.r.JoinURL = "", "", true, sharedURL
	g.reconcile(srv.Name)
	p := g.pod(testNS, srv.Name)
	if p == nil || !strings.Contains(strings.Join(p.Spec.InitContainers[containerIndex(p.Spec.InitContainers, SetupContainer)].Command, " "), sharedURL) {
		t.Fatal("the shared operator's pod does not ask it for its token")
	}
	// The hand-off: the annotation, then the pod's setup asks again.
	var cell v1.AerolCluster
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: c.Name}, &cell); err != nil {
		t.Fatal(err)
	}
	cell.Annotations = map[string]string{v1.AnnotationOperator: v1.OperatorNamespaced}
	if err := g.cl.Update(ctx, &cell); err != nil {
		t.Fatal(err)
	}
	// Scheduled on m1. (The fake API server gives no UID; the real one
	// does, and the token names it.)
	p.Spec.NodeName, p.UID = "m1", "uid-shared-made"
	if err := g.cl.Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	h := &JoinIssuer{Client: g.cl, Reader: g.cl, Reviewer: &fakeReviewer{tokens: map[string]authenticationv1.TokenReviewStatus{}}, API: g.api.factory,
		TrialsOnly: true, Now: func() time.Time { return g.now }}
	ig := &issuerRig{t: t, cl: g.cl.(client.WithWatch), api: g.api, rev: h.Reviewer.(*fakeReviewer), now: g.now, h: h}
	ig.rev.tokens["t"] = podToken(g.pod(testNS, srv.Name), "m1")
	if code, out := ig.ask("t", ""); code != http.StatusForbidden || !strings.Contains(out["error"].(string), "handed to an operator of its own") {
		t.Fatalf("the shared operator answered %d %v, want 403", code, out)
	}
	if got := g.pod(testNS, srv.Name); got.Annotations[AnnotationJoinRefused] != "" || got.Annotations[AnnotationJoinIssued] != "" {
		t.Fatalf("the shared operator wrote to a handed-off cell's pod: %v", got.Annotations)
	}
	p = g.pod(testNS, srv.Name)
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: SetupContainer,
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1}}}}
	if err := g.cl.Status().Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	// The shared operator leaves the pod alone.
	if res := g.reconcile(srv.Name); res.RequeueAfter != time.Minute || g.pod(testNS, srv.Name).UID != "uid-shared-made" {
		t.Fatalf("the shared operator: %+v, pod made again", res)
	}
	// The cell's own operator, with its own join URL and CA.
	const ownURL = "https://trial-operator." + testNS + ".svc/v1/join-token"
	own := otherJoinCA(t)
	g.r.Namespace, g.r.WorkerNamespace, g.r.TrialsOnly, g.r.JoinURL = testNS, testNS, false, ownURL
	g.r.JoinCA = func() ([]byte, error) { return own, nil }
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) != nil {
		t.Fatal("the cell's own operator kept a pod that cannot get a token")
	}
	g.reconcile(srv.Name)
	p = g.pod(testNS, srv.Name)
	setup := p.Spec.InitContainers[containerIndex(p.Spec.InitContainers, SetupContainer)]
	if got, _ := base64.StdEncoding.DecodeString(envValue(setup.Env, JoinCAEnv)); string(got) != string(own) || !strings.Contains(strings.Join(setup.Command, " "), ownURL) {
		t.Fatal("the new pod does not ask the cell's own operator")
	}
}

// #2670 review, r3: a shared operator's Secret rights hold only where a
// RoleBinding gives it the trial Secrets ClusterRole. A cell in a trial
// namespace without one is refused NoSecretAccess: no write, the metric,
// and a look again a minute later, by both controllers. A RoleBinding
// added then runs the cell. A namespace that loses its label drops its
// Secrets from memory.
func TestSharedOperatorRunsNoCellWithoutSecretAccess(t *testing.T) {
	ctx := context.Background()
	const ns = "fence-no-binding"
	srv := serverIn(ns, "prod-server-0")
	r, _, cl := sharedClusterRig(t, trialIn(ns), trialNamespace(ns), templatesIn(t, ns), srv)
	api := newSecretsAPI(adminSecretIn(ns))
	api.refuse(ns, true)
	secrets := api.cache(t)
	var writes []string
	r.Client = SecretsByNamespace(writeCounter{Client: cl, writes: &writes}, cl, secrets)
	res, got := reconcileIn(t, r, ns)
	// A minute, as the runbook says: not the constant, so a change of it
	// shows here (#2670 review r3, O3).
	if len(writes) != 0 || res.RequeueAfter != time.Minute || got.Status.Phase != "" {
		t.Fatalf("writes %v, result %+v, phase %q: want none, and a minute's requeue", writes, res, got.Status.Phase)
	}
	if s := seriesOf(withoutOperator(t), ns); s[ns+"/prod "+ReasonNoSecretAccess] != 1 || len(s) != 1 {
		t.Fatalf("series %v, want %s alone", s, ReasonNoSecretAccess)
	}
	nr := &NodeReconciler{Client: r.Client, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), TrialsOnly: true, Now: time.Now}
	nres, err := nr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: srv.Name}})
	if err != nil || nres.RequeueAfter != time.Minute || len(writes) != 0 {
		t.Fatalf("node: %+v %v, writes %v", nres, err, writes)
	}
	// The RoleBinding added: the cell runs at its next pass.
	api.refuse(ns, false)
	reconcileIn(t, r, ns)
	if s := seriesOf(withoutOperator(t), ns); len(s) != 0 || secrets.Namespaces() != 1 {
		t.Fatalf("with a RoleBinding: series %v, %d namespaces read", s, secrets.Namespaces())
	}
	// The label taken off: the namespace's Secrets go from memory.
	var n corev1.Namespace
	if err := cl.Get(ctx, types.NamespacedName{Name: ns}, &n); err != nil {
		t.Fatal(err)
	}
	n.Labels = map[string]string{TrialCellLabel: "handed-off", TrialReleaseLabel: testRelease}
	if err := cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	reconcileIn(t, r, ns)
	if secrets.Namespaces() != 0 {
		t.Fatalf("%d namespaces read after the label went", secrets.Namespaces())
	}
	// Any other error reading the Secrets fails the pass, tried again.
	api.failing[ns] = true
	secrets.wait = 20 * time.Millisecond
	n.Labels = map[string]string{TrialCellLabel: "true", TrialReleaseLabel: testRelease}
	if err := cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "prod"}}); err == nil || apierrors.IsForbidden(err) {
		t.Fatalf("a Secret list that fails: %v, want its error", err)
	}
}

// #2670 review, P3-4: a namespace that gains or loses
// aerolvm.io/trial-cell=true wakes its cells, through the controller's own
// watch (SetupWithManager), not a timed pass: the shared cache holds only
// labeled namespaces, so losing the label reads as a delete and gaining it
// as an add. Here the manager runs on fake informers, and only the
// namespace's events bring the passes.
func TestNamespaceLabelWakesItsCells(t *testing.T) {
	const ns = "fence-wake"
	r, _, cl := sharedClusterRig(t, trialIn(ns), trialNamespace(ns), templatesIn(t, ns), adminSecretIn(ns))
	informers, lock := lockedFakeInformers(cl.Scheme())
	skip := true
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme:                 cl.Scheme(),
		NewCache:               func(*rest.Config, cache.Options) (cache.Cache, error) { return informers, nil },
		NewClient:              func(*rest.Config, client.Options) (client.Client, error) { return cl, nil },
		MapperProvider:         func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return cl.RESTMapper(), nil },
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Controller:             config.Controller{SkipNameValidation: &skip},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.Resync = time.Hour
	if err := r.SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	nsInf, err := informers.GetInformer(ctx, &corev1.Namespace{})
	if err != nil {
		t.Fatal(err)
	}
	ns0 := nsInf.(*lockedInformer)
	// The controller's watch adds its handler once the manager starts it:
	// an event sent before then reaches no one.
	eventually(t, func() bool { return ns0.handlers() > 0 })
	setLabel := func(v string) *corev1.Namespace {
		var n corev1.Namespace
		if err := cl.Get(ctx, types.NamespacedName{Name: ns}, &n); err != nil {
			t.Fatal(err)
		}
		n.Labels = map[string]string{TrialCellLabel: v, TrialReleaseLabel: testRelease}
		if err := cl.Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		return &n
	}
	// Lost: the cache drops the namespace, and the cell's pass refuses it.
	lock(func() { ns0.Delete(setLabel("handed-off")) })
	eventually(t, func() bool { return withoutOperator(t)[ns+"/prod "+ReasonNotATrialNamespace] == 1 })
	// Gained: the namespace comes into the cache, and the cell runs.
	lock(func() { ns0.Add(setLabel("true")) })
	eventually(t, func() bool { return len(seriesOf(withoutOperator(t), ns)) == 0 })
}

// lockedFakeInformers is informertest.FakeInformers with an informer made
// already for every kind in scheme, each behind one lock. The manager
// starts each watch in a goroutine of its own, and FakeInformers makes an
// informer on first ask into a map with no lock, and FakeInformer keeps
// its handlers in a slice with no lock: the race detector catches both.
// lock runs f under that lock, for a test's events.
func lockedFakeInformers(scheme *runtime.Scheme) (*informertest.FakeInformers, func(f func())) {
	mu := &sync.Mutex{}
	byGVK := map[schema.GroupVersionKind]toolscache.SharedIndexInformer{}
	for gvk := range scheme.AllKnownTypes() {
		byGVK[gvk] = &lockedInformer{FakeInformer: controllertest.NewFakeInformer(controllertest.Synced), mu: mu}
	}
	return &informertest.FakeInformers{Scheme: scheme, InformersByGVK: byGVK}, func(f func()) {
		mu.Lock()
		defer mu.Unlock()
		f()
	}
}

// lockedInformer is a FakeInformer whose handlers are added under mu.
type lockedInformer struct {
	*controllertest.FakeInformer
	mu *sync.Mutex
	n  int
}

func (i *lockedInformer) AddEventHandler(h toolscache.ResourceEventHandler) (toolscache.ResourceEventHandlerRegistration, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return i.FakeInformer.AddEventHandler(h)
}

func (i *lockedInformer) AddEventHandlerWithResyncPeriod(h toolscache.ResourceEventHandler, d time.Duration) (toolscache.ResourceEventHandlerRegistration, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return i.FakeInformer.AddEventHandlerWithResyncPeriod(h, d)
}

func (i *lockedInformer) AddEventHandlerWithOptions(h toolscache.ResourceEventHandler, o toolscache.HandlerOptions) (toolscache.ResourceEventHandlerRegistration, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return i.FakeInformer.AddEventHandlerWithOptions(h, o)
}

// handlers is how many handlers were added.
func (i *lockedInformer) handlers() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.n
}

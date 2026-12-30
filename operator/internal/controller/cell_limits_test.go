package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// limitsCell is a control-only cell with no link endpoints, so its
// servers' want is the cell limits alone, which the tests here read. The
// link endpoints join the want through the settings digest (#2199), and
// server_settings_roll_test.go covers that restart.
func limitsCell() *v1.AerolCluster {
	c := controlOnlyCluster()
	c.Spec.Orchestrator.ControlOnly.LinkEndpoints = nil
	return c
}

func trialCluster() *v1.AerolCluster {
	c := limitsCell()
	c.Spec.Servers.Count = 1
	c.Spec.Orchestrator.ControlOnly.Trial = &v1.TrialSpec{MaxSandboxes: 50, MaxWorkers: 2}
	return c
}

// startedControlOnly is a control-only cell that started as one: the
// shape recorded, so refuseShapeChange lets it through.
func startedControlOnly(c *v1.AerolCluster) *v1.AerolCluster {
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondOrchestrator, Status: metav1.ConditionTrue, Reason: shapeControlOnly, Message: "test"})
	return bootstrapped(c)
}

func trialEnv(sandboxes, workers string) []corev1.EnvVar {
	return []corev1.EnvVar{{Name: envClusterTrial, Value: "true"},
		{Name: envClusterMaxSandboxes, Value: sandboxes}, {Name: envClusterMaxWorkers, Value: workers}}
}

// limitsPod is a server's pod as some operator made it, with env on its
// agent.
func limitsPod(name, uid string, env ...corev1.EnvVar) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS, UID: types.UID(uid)},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer, Image: "x", Env: env}}}}
}

// server is a server AerolNode with the labels the operator gives its own.
func server(name, state string) *v1.AerolNode {
	n := node(name, v1.RoleServer, "", "z-a")
	n.Labels = map[string]string{LabelCluster: "prod", LabelComponent: v1.RoleServer}
	n.Status.State = state
	return n
}

func voters(leader string, ids ...string) []aerolapi.Node {
	var out []aerolapi.Node
	for _, id := range ids {
		out = append(out, aerolapi.Node{NodeID: id, Role: "server", Alive: true, Voter: true, Leader: id == leader})
	}
	return out
}

// The trial's rules, with the old count rules kept for every other cell.
func TestRefuseTrial(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    func() *v1.AerolCluster
		edit func(c *v1.AerolCluster)
		want string
	}{
		{"a trial with three servers", trialCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 3 }, "runs one server: set servers.count to 1"},
		{"a trial with five servers", trialCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 5 }, "runs one server"},
		{"a trial with a log disk", trialCluster, func(c *v1.AerolCluster) {
			c.Spec.Servers.LogStorage = &v1.StorageSpec{Size: resource.MustParse("10Gi")}
		}, "takes no servers.logStorage"},
		{"a trial with no sandbox cap", trialCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes = 0 }, "never left without a cap"},
		{"a trial with no worker cap", trialCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.Trial.MaxWorkers = -1 }, "never left without a cap"},
		{"a trial past the file's sandbox bound", trialCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes = 1_000_001 }, "at most 1000000 maxSandboxes and 10000 maxWorkers"},
		{"a trial past the file's worker bound", trialCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.Trial.MaxWorkers = 10_001 }, "at most 1000000 maxSandboxes"},
		{"a trial with no disk", trialCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Storage = v1.StorageSpec{} }, "storage.size is empty"},
		{"one server, no trial", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 1 }, "servers.count 1 is only for orchestrator.controlOnly.trial"},
		{"one server on a cell of its own", testCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 1 }, "servers.count 1 is only for orchestrator.controlOnly.trial"},
		{"one server on a remote cell", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 1 }, "servers.count must be 0"},
		{"two servers", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 2 }, "servers.count must be 3 or 5"},
	} {
		c := tc.c()
		tc.edit(c)
		if got := refuseSpec(c); !strings.Contains(got, tc.want) {
			t.Errorf("%s: refuseSpec = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := refuseSpec(trialCluster()); got != "" {
		t.Errorf("a good trial is refused: %s", got)
	}
	// Trial to paid: the trial dropped and three servers, in one update.
	paid := trialCluster()
	paid.Spec.Orchestrator.ControlOnly.Trial, paid.Spec.Servers.Count = nil, 3
	if got := refuseSpec(paid); got != "" {
		t.Errorf("a trial made paid is refused: %s", got)
	}
}

// A cell with more than one server cannot become a trial (3 to 1): read
// from its AerolNodes, ended ones not counted.
func TestRefuseTrialServers(t *testing.T) {
	ended := server("prod-server-2", v1.StateRemoved)
	for _, tc := range []struct {
		name  string
		c     *v1.AerolCluster
		nodes []*v1.AerolNode
		want  string
	}{
		{"one server", trialCluster(), []*v1.AerolNode{server("prod-server-0", v1.StateServing)}, ""},
		{"no server yet", trialCluster(), nil, ""},
		{"three servers", trialCluster(), []*v1.AerolNode{server("prod-server-0", ""), server("prod-server-1", ""), server("prod-server-2", "")},
			"this cell has 3: servers are never removed"},
		{"one live server and an ended one", trialCluster(), []*v1.AerolNode{server("prod-server-0", ""), ended}, ""},
		{"not a trial", controlOnlyCluster(), []*v1.AerolNode{server("prod-server-0", ""), server("prod-server-1", "")}, ""},
	} {
		var nodes []v1.AerolNode
		for _, n := range tc.nodes {
			nodes = append(nodes, *n)
		}
		if got := refuseTrialServers(tc.c, nodes); (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refuseTrialServers = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Through the reconcile: a paid cell with three servers asked to be a
	// trial is refused, and nothing else runs.
	c := startedControlOnly(controlOnlyCluster())
	c.Spec.Servers.Count = 1
	c.Spec.Orchestrator.ControlOnly.Trial = &v1.TrialSpec{MaxSandboxes: 5, MaxWorkers: 1}
	r, _, _ := clusterRig(t, c, server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing))
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond == nil || !strings.Contains(cond.Message, "this cell has 3") || got.Status.Phase != "Refused" {
		t.Fatalf("3 to 1 = %+v, phase %s", got.Status.Conditions, got.Status.Phase)
	}
}

// A trial server gets the cell's limits; no other server gets them.
func TestTrialServerSettings(t *testing.T) {
	tm, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(c *v1.AerolCluster) *corev1.Pod {
		t.Helper()
		pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"),
			Namespace: testNS, Version: "v0.7.2", PVC: "data-x"})
		if err != nil {
			t.Fatal(err)
		}
		return pod
	}
	if got, want := podCellLimits(stamp(trialCluster())), "SB_CLUSTER_TRIAL=true,SB_CLUSTER_MAX_SANDBOXES=50,SB_CLUSTER_MAX_WORKERS=2"; got != want || wantCellLimits(trialCluster()) != want {
		t.Fatalf("trial server = %q (want %q from the spec %q)", got, want, wantCellLimits(trialCluster()))
	}
	for name, c := range map[string]*v1.AerolCluster{"paid control-only": limitsCell(), "a cell of its own": testCluster()} {
		if got := podCellLimits(stamp(c)); got != "" || wantCellLimits(c) != "" {
			t.Errorf("%s server = %q, want no cell limits", name, got)
		}
	}
	// A server stamped with link endpoints runs the want the spec asks
	// for: an operator upgrade that adds them to the want (#2199) restarts
	// no server that already has them.
	links := controlOnlyCluster()
	if got, want := podCellLimits(stamp(links)), wantCellLimits(links); got != want || !strings.HasPrefix(want, "settings=sha256:") {
		t.Errorf("a server with link endpoints = %q, want %q", got, want)
	}
	// A setting the operator never writes, from a reference, differs from
	// any value.
	ref := limitsPod("p", "u", corev1.EnvVar{Name: envClusterTrial, ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}})
	if got := podCellLimits(ref); got != "SB_CLUSTER_TRIAL=(from a reference)" {
		t.Fatalf("a reference = %q", got)
	}
	if got := podCellLimits(&corev1.Pod{}); got != "" {
		t.Fatalf("a pod with no agent = %q", got)
	}
}

type cellRig struct {
	r   *ClusterReconciler
	api *fakeAPI
	cl  client.Client
	rec *record.FakeRecorder
	c   *v1.AerolCluster
}

func newCellRig(t *testing.T, c *v1.AerolCluster, objs ...client.Object) *cellRig {
	t.Helper()
	r, api, cl := clusterRig(t, bootstrapped(c), objs...)
	return finishCellRig(t, r, api, cl)
}

func finishCellRig(t *testing.T, r *ClusterReconciler, api *fakeAPI, cl client.Client) *cellRig {
	t.Helper()
	rec := record.NewFakeRecorder(20)
	r.Recorder = rec
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	return &cellRig{r: r, api: api, cl: cl, rec: rec, c: &c}
}

// sync runs one pass of syncCellLimits with the rollout read.
func (g *cellRig) sync(t *testing.T) error {
	t.Helper()
	return g.syncWith(t, true)
}

func (g *cellRig) syncWith(t *testing.T, rolloutRead bool) error {
	t.Helper()
	var list v1.AerolNodeList
	if err := g.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return g.r.syncCellLimits(context.Background(), g.c, g.api, list.Items, g.api.members, g.api.membersErr == nil, rolloutRead)
}

func (g *cellRig) cond(t *testing.T) (string, string) {
	t.Helper()
	cond := meta.FindStatusCondition(g.c.Status.Conditions, CondCellLimitsInSync)
	if cond == nil {
		return "", ""
	}
	return string(cond.Status) + "/" + cond.Reason, cond.Message
}

func (g *cellRig) podUID(t *testing.T, name string) string {
	t.Helper()
	var p corev1.Pod
	err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &p)
	if apierrors.IsNotFound(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	if p.DeletionTimestamp != nil {
		return string(p.UID) + " (ending)"
	}
	return string(p.UID)
}

func (g *cellRig) events() []string {
	var out []string
	for {
		select {
		case e := <-g.rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// A trial's one server: a cap change restarts it (the blip), the loop
// guard holds a pod made again that still differs, and a new change of
// the limits tries again.
func TestCellLimitsRollOneServer(t *testing.T) {
	ctx := context.Background()
	g := newCellRig(t, trialCluster(), server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-1", trialEnv("40", "2")...))
	g.api.members = voters("prod-server-0", "prod-server-0")
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if uid := g.podUID(t, "prod-server-0"); uid != "" {
		t.Fatalf("the pod with the old cap is still there: %s", uid)
	}
	want := "SB_CLUSTER_TRIAL=true,SB_CLUSTER_MAX_SANDBOXES=50,SB_CLUSTER_MAX_WORKERS=2"
	if ro := g.c.Status.CellLimitsRoll; ro == nil || ro.Node != "prod-server-0" || ro.PodUID != "pod-1" || ro.Want != want || ro.At.IsZero() {
		t.Fatalf("roll record = %+v", ro)
	}
	if st, msg := g.cond(t); st != "False/Rolling" || !strings.Contains(msg, "creates get 503 until it is back") {
		t.Fatalf("condition = %s %q", st, msg)
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "Warning CellLimitsRestart restarting prod-server-0: it runs SB_CLUSTER_TRIAL=true,SB_CLUSTER_MAX_SANDBOXES=40") {
		t.Fatalf("events = %q", ev)
	}
	if g.api.transfers != 0 {
		t.Fatalf("a one-server cell asked for a leadership transfer (%d): there is no one to hand it to", g.api.transfers)
	}
	// The record was written before the end: the stored cell has it.
	var stored v1.AerolCluster
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &stored); err != nil || stored.Status.CellLimitsRoll == nil || stored.Status.CellLimitsRoll.PodUID != "pod-1" {
		t.Fatalf("stored record = %+v %v", stored.Status.CellLimitsRoll, err)
	}

	// A pass before the pod is made again (its own status write and the
	// AerolNode's both requeue the cell) keeps the record and says the
	// roll is not done. Review of #2155 (P2-1): it cleared the record and
	// said InSync, so the pod below was ended again, at every cycle.
	noPod := func(t *testing.T, podUID string) {
		t.Helper()
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if ro := g.c.Status.CellLimitsRoll; ro == nil || ro.PodUID != podUID {
			t.Fatalf("a pass with no pod: record %+v, want the end of %s", ro, podUID)
		}
		if st, msg := g.cond(t); st != "False/Rolling" || !strings.Contains(msg, "waiting for prod-server-0's pod to be made again") {
			t.Fatalf("a pass with no pod: condition %s %q", st, msg)
		}
	}
	noPod(t, "pod-1")

	// The pod made again still runs the old cap: Stuck, one Warning, and
	// it is not ended again.
	if err := g.cl.Create(ctx, limitsPod("prod-server-0", "pod-2", trialEnv("40", "2")...)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
	}
	if uid := g.podUID(t, "prod-server-0"); uid != "pod-2" {
		t.Fatalf("a remade pod that still differs was ended again: %q", uid)
	}
	if st, msg := g.cond(t); st != "False/Stuck" || !strings.Contains(msg, "made again and still runs") {
		t.Fatalf("condition = %s %q", st, msg)
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "Warning CellLimitsStuck") {
		t.Fatalf("events = %q, want one Stuck warning", ev)
	}

	// The limits change again: a new try. Stored, as a person's edit is:
	// the roll's status write answers with the stored spec.
	g.c.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes = 60
	if err := g.cl.Update(ctx, g.c); err != nil {
		t.Fatal(err)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if uid := g.podUID(t, "prod-server-0"); uid != "" {
		t.Fatalf("new limits did not end the pod: %q", uid)
	}
	if ro := g.c.Status.CellLimitsRoll; ro == nil || ro.PodUID != "pod-2" || !strings.Contains(ro.Want, "MAX_SANDBOXES=60") {
		t.Fatalf("roll record = %+v", ro)
	}
	noPod(t, "pod-2")

	// Made again with the spec's limits: in sync, the record cleared.
	want60 := wantCellLimits(g.c)
	pod := limitsPod("prod-server-0", "pod-3", trialEnv("60", "2")...)
	if err := g.cl.Create(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "True/InSync" || !strings.Contains(msg, want60) || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("condition = %s %q, record %+v", st, msg, g.c.Status.CellLimitsRoll)
	}
}

// An end that never landed (the record names the pod, which still runs and
// is not ending) is tried again; a pod already ending is waited for.
func TestCellLimitsRollRetriesAnEndThatNeverLanded(t *testing.T) {
	ctx := context.Background()
	c := trialCluster()
	c.Status.CellLimitsRoll = &v1.CellLimitsRollStatus{Node: "prod-server-0", PodUID: "pod-1", Want: wantCellLimits(c)}
	g := newCellRig(t, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-1", trialEnv("40", "2")...))
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if uid := g.podUID(t, "prod-server-0"); uid != "" {
		t.Fatalf("the end was not tried again: %q", uid)
	}

	held := limitsPod("prod-server-0", "pod-2", trialEnv("40", "2")...)
	held.Finalizers = []string{"test.aerolvm.io/hold"}
	if err := g.cl.Create(ctx, held); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Delete(ctx, held); err != nil {
		t.Fatal(err)
	}
	g.events()
	before := g.c.Status.CellLimitsRoll.DeepCopy()
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "False/Rolling" || !strings.Contains(msg, "waiting for prod-server-0's pod to end") {
		t.Fatalf("condition = %s %q", st, msg)
	}
	if ev := g.events(); len(ev) != 0 || g.c.Status.CellLimitsRoll.PodUID != before.PodUID {
		t.Fatalf("an ending pod was ended again: events %q, record %+v", ev, g.c.Status.CellLimitsRoll)
	}
}

// The record is stored before the pod is ended: when the store fails, the
// pod stays, so the loop guard never loses an end it made.
func TestCellLimitsRollRecordsBeforeItEnds(t *testing.T) {
	c := bootstrapped(trialCluster())
	cl := newFakeClientWith(t, interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return errors.New("the API server is away")
		},
	}, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-1", trialEnv("40", "2")...))
	api := newFakeAPI()
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), API: api.factory, Now: time.Now}
	g := finishCellRig(t, r, api, cl)
	if err := g.sync(t); err == nil || !strings.Contains(err.Error(), "away") {
		t.Fatalf("sync = %v, want the store's error", err)
	}
	if uid := g.podUID(t, "prod-server-0"); uid != "pod-1" {
		t.Fatalf("the pod was ended with no record stored: %q", uid)
	}
}

// The end names the pod it compared (a UID precondition): a pod made
// again since, with the spec's limits, is never the one ended. The fake
// client checks only resourceVersion preconditions, so the options are
// read here.
func TestCellLimitsRollEndsOnlyThePodItRead(t *testing.T) {
	var got *types.UID
	c := startedControlOnly(trialCluster())
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}).
		WithObjects(c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-1", trialEnv("40", "2")...)).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				var o client.DeleteOptions
				o.ApplyOptions(opts)
				if o.Preconditions != nil {
					got = o.Preconditions.UID
				}
				return cl.Delete(ctx, obj, opts...)
			},
		}).Build()
	api := newFakeAPI()
	g := finishCellRig(t, &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), API: api.factory, Now: time.Now}, api, cl)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != "pod-1" {
		t.Fatalf("the end's UID precondition = %v, want pod-1", got)
	}
}

// interceptedCellClient is the fake client with interceptors, and the
// status subresource the roll writes to.
func interceptedCellClient(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}, &v1.AerolNode{}).
		WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
}

var errAPIAway = errors.New("the API server is away")

func failPodReads(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Pod); ok {
		return errAPIAway
	}
	return cl.Get(ctx, key, obj, opts...)
}

// A pod read or an end the API server refuses is the pass's error, and
// the next pass tries again.
func TestCellLimitsRollAPIErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		funcs interceptor.Funcs
	}{
		{"the pod read", interceptor.Funcs{Get: failPodReads}},
		{"the end", interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
			return errAPIAway
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := interceptedCellClient(t, tc.funcs, startedControlOnly(trialCluster()), server("prod-server-0", v1.StateServing),
				limitsPod("prod-server-0", "pod-1", trialEnv("40", "2")...))
			api := newFakeAPI()
			g := finishCellRig(t, &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), API: api.factory, Now: time.Now}, api, cl)
			if err := g.sync(t); !errors.Is(err, errAPIAway) {
				t.Fatalf("sync = %v, want the API server's error", err)
			}
			if ev := g.events(); len(ev) != 0 {
				t.Fatalf("events %q: nothing was restarted", ev)
			}
		})
	}
}

// Through the reconcile: a trial whose AerolNodes cannot be listed is not
// let through unchecked, and a roll that fails is logged and the rest of
// the pass still runs.
func TestCellLimitsReconcileErrors(t *testing.T) {
	failNodeLists := func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*v1.AerolNodeList); ok {
			return errAPIAway
		}
		return cl.List(ctx, list, opts...)
	}
	cl := interceptedCellClient(t, interceptor.Funcs{List: failNodeLists}, startedControlOnly(trialCluster()))
	api := newFakeAPI()
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); !errors.Is(err, errAPIAway) {
		t.Fatalf("reconcile with the nodes unlisted = %v, want the API server's error", err)
	}

	c := startedControlOnly(trialCluster())
	c.Status.Version = c.Spec.Version
	// With its shared-ring and control ring records: one taken from the
	// pods reads them first, and stops the pass on this error
	// (TestSharedRingPodsUnread, TestControlRingFromPodsReadFails).
	c.Status.InsecureSharedRing = ringRecord(false)
	c.Status.ControlRing = custodyFileRec()
	cl = interceptedCellClient(t, interceptor.Funcs{Get: failPodReads}, c, server("prod-server-0", v1.StateServing))
	api = newFakeAPI()
	api.members = voters("prod-server-0", "prod-server-0")
	r = &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); err != nil {
		t.Fatalf("reconcile with the pods unread = %v: the roll's error is logged, not returned", err)
	}
	var got v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	if meta.FindStatusCondition(got.Status.Conditions, "Ready") == nil {
		t.Fatalf("the pass stopped at the roll: conditions %+v", got.Status.Conditions)
	}
}

// What holds the restart back, each on its own; the condition says which.
func TestCellLimitsRollWaits(t *testing.T) {
	paid := func() *v1.AerolCluster {
		c := limitsCell()
		c.Status.Version = c.Spec.Version
		return c
	}
	// Trial to paid: server 0 still runs the trial's limits.
	objs := func() []client.Object {
		return []client.Object{
			server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
			limitsPod("prod-server-0", "pod-0", trialEnv("50", "2")...), limitsPod("prod-server-1", "pod-1"), limitsPod("prod-server-2", "pod-2"),
		}
	}
	for _, tc := range []struct {
		name string
		edit func(g *cellRig)
		read bool
		want string
	}{
		{"the rollout unread", nil, false, "the leader's rollout could not be read"},
		{"a rollout running", func(g *cellRig) { g.c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StateRunning} }, true, "rollout r1 is " + upgradewire.StateRunning},
		{"a rollout paused", func(g *cellRig) { g.c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StatePaused} }, true, "rollout r1 is"},
		{"an upgrade not started yet", func(g *cellRig) { g.c.Status.Version = "v0.7.1" }, true, "the cell runs v0.7.1 and spec.version asks for v0.7.2"},
		{"a server in maintenance", func(g *cellRig) {
			setNode(t, g, "prod-server-2", func(n *v1.AerolNode) { n.Annotations = map[string]string{v1.AnnotationMaintenance: "true"} })
		}, true, "held for maintenance"},
		{"the members unread", func(g *cellRig) { g.api.membersErr = errors.New("down") }, true, "the members could not be read"},
		{"another server not serving", func(g *cellRig) {
			setNode(t, g, "prod-server-1", func(n *v1.AerolNode) { n.Status.State = v1.StatePending })
		}, true, "prod-server-1 is pending, not serving"},
		{"another server not a voter yet", func(g *cellRig) { g.api.members[2].Voter = false }, true, "prod-server-2 is not a Raft voter yet"},
		{"another server not listed", func(g *cellRig) { g.api.members = g.api.members[:2] }, true, "prod-server-2 is not a Raft voter yet"},
		{"the leadership transfer refused", func(g *cellRig) { g.api.transferErr = errors.New("no quorum") }, true, "handing its leadership to another server failed: no quorum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newCellRig(t, paid(), objs()...)
			g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
			if tc.edit != nil {
				tc.edit(g)
			}
			if err := g.syncWith(t, tc.read); err != nil {
				t.Fatal(err)
			}
			if st, msg := g.cond(t); st != "False/Waiting" || !strings.Contains(msg, tc.want) || !strings.Contains(msg, "1 of 3 servers") {
				t.Fatalf("condition = %s %q, want Waiting: %s", st, msg, tc.want)
			}
			if uid := g.podUID(t, "prod-server-0"); uid != "pod-0" || g.c.Status.CellLimitsRoll != nil {
				t.Fatalf("server 0's pod = %q, record %+v: nothing may end while it waits", uid, g.c.Status.CellLimitsRoll)
			}
		})
	}
}

func setNode(t *testing.T, g *cellRig, name string, edit func(n *v1.AerolNode)) {
	t.Helper()
	ctx := context.Background()
	var n v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &n); err != nil {
		t.Fatal(err)
	}
	// Twice: the plain update answers with the stored status, and the
	// status update with the stored annotations.
	edit(&n)
	if err := g.cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	edit(&n)
	if err := g.cl.Status().Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
}

// Trial to paid on three servers: server 0 leads, hands its leadership to
// another voter, then restarts. A follower that differs goes before the
// leader, with no transfer.
func TestCellLimitsRollThreeServers(t *testing.T) {
	c := limitsCell()
	c.Status.Version = c.Spec.Version
	g := newCellRig(t, c,
		server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
		limitsPod("prod-server-0", "pod-0", trialEnv("50", "2")...), limitsPod("prod-server-1", "pod-1"), limitsPod("prod-server-2", "pod-2"))
	g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if g.api.transfers != 1 || g.podUID(t, "prod-server-0") != "" || g.podUID(t, "prod-server-1") != "pod-1" {
		t.Fatalf("transfers %d, server 0 %q, server 1 %q", g.api.transfers, g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"))
	}
	if st, msg := g.cond(t); st != "False/Rolling" || !strings.Contains(msg, "it runs SB_CLUSTER_TRIAL=true") || !strings.Contains(msg, "asks for no cell limits") || strings.Contains(msg, "503") {
		t.Fatalf("condition = %s %q", st, msg)
	}
	// Made again with none: in sync, and the paid cell carries no
	// condition.
	if err := g.cl.Create(context.Background(), limitsPod("prod-server-0", "pod-0b")); err != nil {
		t.Fatal(err)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("a paid cell in sync = %q, record %+v", st, g.c.Status.CellLimitsRoll)
	}

	// The leader and a follower both differ: the follower first.
	c = limitsCell()
	c.Status.Version = c.Spec.Version
	g = newCellRig(t, c,
		server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
		limitsPod("prod-server-0", "pod-0", trialEnv("50", "2")...), limitsPod("prod-server-1", "pod-1", trialEnv("50", "2")...), limitsPod("prod-server-2", "pod-2"))
	g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if g.api.transfers != 0 || g.podUID(t, "prod-server-1") != "" || g.podUID(t, "prod-server-0") != "pod-0" {
		t.Fatalf("transfers %d, server 0 %q, server 1 %q: the follower goes first", g.api.transfers, g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"))
	}
	if st, msg := g.cond(t); st != "False/Rolling" || !strings.Contains(msg, "prod-server-1") {
		t.Fatalf("condition = %s %q", st, msg)
	}
}

// A transfer that answers with the same leader is not taken for one, and
// neither is one that answers no error and no leader: today's server never
// does (Cluster.TransferLeadership returns a leader or an error), but an
// older one or a proxy answering {} must not get the leader's pod ended
// with the move never confirmed.
func TestCellLimitsRollLeaderStaysLeader(t *testing.T) {
	for name, answer := range map[string]upgradewire.LeaderTransferResponse{
		"the same leader": {Leader: "prod-server-0", Term: 3},
		"no leader":       {},
	} {
		t.Run(name, func(t *testing.T) {
			c := limitsCell()
			c.Status.Version = c.Spec.Version
			g := newCellRig(t, c,
				server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
				limitsPod("prod-server-0", "pod-0", trialEnv("50", "2")...), limitsPod("prod-server-1", "pod-1"), limitsPod("prod-server-2", "pod-2"))
			g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
			if err := g.r.syncCellLimits(context.Background(), g.c, fixedTransfer{g.api, answer}, liveNodes(t, g), g.api.members, true, true); err != nil {
				t.Fatal(err)
			}
			if st, msg := g.cond(t); st != "False/Waiting" || !strings.Contains(msg, "prod-server-0 still leads after the leadership transfer") || g.podUID(t, "prod-server-0") != "pod-0" {
				t.Fatalf("condition = %s %q, pod %q", st, msg, g.podUID(t, "prod-server-0"))
			}
		})
	}
}

// fixedTransfer answers every leadership transfer with answer and no error.
type fixedTransfer struct {
	*fakeAPI
	answer upgradewire.LeaderTransferResponse
}

func (f fixedTransfer) TransferLeadership(context.Context) (upgradewire.LeaderTransferResponse, error) {
	return f.answer, nil
}

func liveNodes(t *testing.T, g *cellRig) []v1.AerolNode {
	t.Helper()
	var list v1.AerolNodeList
	if err := g.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

// Nothing for a cell that is not control-only, and a paid control-only
// cell in sync carries no condition: an old one goes.
func TestCellLimitsRollNoOp(t *testing.T) {
	// A cell of its own whose server has limits from its pod template:
	// left as it is.
	g := newCellRig(t, testCluster(), server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0", trialEnv("40", "2")...))
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" || g.podUID(t, "prod-server-0") != "pod-0" {
		t.Fatalf("a cell of its own: condition %q, pod %q", st, g.podUID(t, "prod-server-0"))
	}
	c := limitsCell()
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondCellLimitsInSync, Status: metav1.ConditionTrue, Reason: "InSync", Message: "old"})
	c.Status.CellLimitsRoll = &v1.CellLimitsRollStatus{Node: "prod-server-0", PodUID: "old"}
	g = newCellRig(t, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0"))
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("a paid cell in sync: condition %q, record %+v", st, g.c.Status.CellLimitsRoll)
	}
	// A server whose pod is still being made gets the spec's limits, but
	// until it exists the cell does not say it is in sync.
	g = newCellRig(t, trialCluster(), server("prod-server-0", v1.StatePending))
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "False/Waiting" || msg != "waiting for prod-server-0's pod to be made" {
		t.Fatalf("no pod yet: condition %s %q", st, msg)
	}
	// A paid cell with no condition says nothing while a pod is made.
	g = newCellRig(t, limitsCell(), server("prod-server-0", v1.StatePending))
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" {
		t.Fatalf("a paid cell's pod being made: condition %q", st)
	}
}

// Through the reconcile: a trial made paid grows to three servers, and
// server 0 restarts without the trial's limits once the other two serve
// as voters. While the rollout cannot be read, nothing restarts.
func TestTrialToPaidThroughReconcile(t *testing.T) {
	ctx := context.Background()
	c := startedControlOnly(trialCluster())
	c.Status.Version = c.Spec.Version
	r, api, cl := clusterRig(t, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0", trialEnv("50", "2")...))
	api.members = voters("prod-server-0", "prod-server-0")
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond == nil || cond.Reason != "InSync" {
		t.Fatalf("a trial in sync = %+v", got.Status.Conditions)
	}

	got.Spec.Orchestrator.ControlOnly.Trial, got.Spec.Servers.Count = nil, 3
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if servers := nodesByRole(t, cl)[v1.RoleServer]; len(servers) != 3 {
		t.Fatalf("servers = %d, want 3", len(servers))
	}
	// Their pods are not made yet: the restart waits for them.
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond == nil || cond.Reason != "Waiting" || cond.Message != "waiting for prod-server-1's pod to be made" {
		t.Fatalf("while servers 1 and 2 start = %+v", cond)
	}
	if uid := (&cellRig{cl: cl}).podUID(t, "prod-server-0"); uid != "pod-0" {
		t.Fatalf("server 0 restarted before the others serve: %q", uid)
	}

	for _, name := range []string{"prod-server-1", "prod-server-2"} {
		var n v1.AerolNode
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &n); err != nil {
			t.Fatal(err)
		}
		n.Status.State = v1.StateServing
		if err := cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		if err := cl.Create(ctx, limitsPod(name, "pod-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
	api.rolloutErr = errors.New("leader away")
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond == nil || !strings.Contains(cond.Message, "rollout could not be read") {
		t.Fatalf("with the rollout unread = %+v", cond)
	}
	api.rolloutErr = nil
	got = reconcileCluster(t, r)
	if uid := (&cellRig{cl: cl}).podUID(t, "prod-server-0"); uid != "" || api.transfers != 1 {
		t.Fatalf("server 0 = %q, transfers %d", uid, api.transfers)
	}
	if ro := got.Status.CellLimitsRoll; ro == nil || ro.Node != "prod-server-0" || ro.Want != "" {
		t.Fatalf("roll record = %+v", ro)
	}
}

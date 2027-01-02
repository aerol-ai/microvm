package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// workerFieldTable is every field each setting on list W compares, written
// out, not read from the list (as serverFieldTable).
var workerFieldTable = map[string][]string{
	"identity":      {"env:SB_IDENTITY_ENABLED", "env:SB_TOKEN_MAX_TTL", "env:SB_IDENTITY_FILE", "vol:identity-file"},
	"cloudIdentity": {"env:SB_IDENTITY_ISSUER_URL", "env:SB_IDENTITY_ISSUER_BUCKET", "env:SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"},
	"audit": {"env:SB_AUDIT_WITNESS_BACKEND", "env:SB_AUDIT_WITNESS_S3_BUCKET", "env:SB_AUDIT_WITNESS_S3_PREFIX", "env:SB_AUDIT_WITNESS_S3_REGION",
		"env:SB_AUDIT_WITNESS_S3_ENDPOINT", "env:SB_AUDIT_WITNESS_S3_PATH_STYLE", "env:SB_AUDIT_EXPORT_BACKEND", "env:SB_AUDIT_EXPORT_S3_BUCKET",
		"env:SB_AUDIT_EXPORT_S3_PREFIX", "env:SB_AUDIT_EXPORT_S3_REGION", "env:SB_AUDIT_EXPORT_S3_ENDPOINT", "env:SB_AUDIT_EXPORT_S3_PATH_STYLE",
		"env:SB_SECRET_AUDIT_EXPORT_URL", "env:SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", "env:AWS_ACCESS_KEY_ID", "env:AWS_SECRET_ACCESS_KEY",
		"env:AWS_CA_BUNDLE", "env:SB_MOVE_CARRIES_AUDIT_RECORDS", "vol:aws-ca", "sa"},
	"cluster.agentSandboxAPI":                    {"env:SB_AGENT_SANDBOX_API", "env:SB_AGENT_SANDBOX_API_NAMESPACES"},
	"worker.blockPrivateByDefault":               {"env:SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT"},
	"worker.egressPrivateRanges":                 {"env:SB_EGRESS_PRIVATE_DEFAULT_CIDRS"},
	"worker.egressDenyFloor":                     {"env:SB_EGRESS_DENY_FLOOR_CIDRS"},
	"cluster.orchestrator.remote.proxy":          {"env:HTTPS_PROXY", "env:NO_PROXY"},
	"cluster.orchestrator.remote.gatewayRootPin": {"env:SB_GATEWAY_ROOT_FILE", "vol:gateway-root"},
	"podMode.networkPolicyEnforced":              {"env:SB_KUBEPOD_EGRESS_ENFORCED"},
	"podMode.egressOperatorFile":                 {"env:SB_EGRESS_OPERATOR_FILE", "vol:egress-operator"},
	"edge.exposeTCP":                             {"env:SB_EXPOSE_TCP", "env:SB_TCP_PUBLIC_URL"},
}

func workerTemplate(t *testing.T) corev1.PodTemplateSpec {
	t.Helper()
	tpl, err := ParsePodTemplate(templates(t).Data[TemplateWorker])
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

// Every field of every setting on list W counts: each one in the table,
// changed alone, is drift on exactly its setting; and every field the list
// names has its row. A worker's want is its template's own fields.
func TestWorkerSettingsEveryFieldCounts(t *testing.T) {
	base := workerTemplate(t)
	c := testCluster()
	n := node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a")
	if len(workerFieldTable) != len(workerChartSettings) {
		t.Fatalf("the table has %d settings, the list %d", len(workerFieldTable), len(workerChartSettings))
	}
	for _, s := range workerChartSettings {
		fields, ok := workerFieldTable[s.values]
		if !ok {
			t.Fatalf("%s: no row in the table", s.values)
		}
		for _, f := range listFields(s) {
			if !slices.Contains(fields, f) {
				t.Errorf("%s: the list compares %s, which the table does not name", s.values, f)
			}
		}
		for _, f := range fields {
			made, now := base.DeepCopy(), base.DeepCopy()
			setField(t, f, made, nil, 1)
			setField(t, f, now, nil, 2)
			pod := &corev1.Pod{Spec: *made.Spec.DeepCopy()}
			d, why := (&roleChart{role: TemplateWorker, tpl: *now, ok: true}).drift(c, n, pod, false)
			if why != "" || !slices.Equal(d.settings, []string{s.values}) {
				t.Errorf("%s, %s changed alone: drift %v %q", s.values, f, d.settings, why)
			}
		}
	}
}

// A range list compares by cover: the pod's list, which the operator
// merges the cluster's own ranges into and aggregates, may hold more and
// wider ranges; a template range it does not cover is drift.
func TestCidrsCovered(t *testing.T) {
	for _, tc := range []struct {
		want, have string
		ok         bool
	}{
		{"10.0.0.0/24", "10.0.0.0/24", true},
		{"10.0.0.0/24, 10.0.1.0/24", "10.0.0.0/23,192.168.0.0/16", true},
		{"10.0.0.0/24", "10.0.0.0/25", false},
		{"10.0.0.0/24", "", false},
		{"", "10.0.0.0/8", true},
		{"fd00::/64", "10.0.0.0/8", false},
		{"fd00::/64", "fd00::/48", true},
		{"not-a-range", "not-a-range,10.0.0.0/8", true},
		{"not-a-range", "10.0.0.0/8", false},
	} {
		if got := cidrsCovered(tc.want, tc.have); got != tc.ok {
			t.Errorf("cidrsCovered(%q, %q) = %v", tc.want, tc.have, got)
		}
	}
}

// setWorkerTemplate edits the worker template in the rig's ConfigMap.
func setWorkerTemplate(t *testing.T, cl client.Client, edit func(*corev1.PodTemplateSpec)) {
	t.Helper()
	var cm corev1.ConfigMap
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "aerolvm-pod-templates"}, &cm); err != nil {
		t.Fatal(err)
	}
	tpl, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil {
		t.Fatal(err)
	}
	edit(&tpl)
	raw, err := yaml.Marshal(tpl)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data[TemplateWorker] = string(raw)
	if err := cl.Update(context.Background(), &cm); err != nil {
		t.Fatal(err)
	}
}

// workerWorld is one zone (z-a) with one serving worker whose pod the node
// controller made, and a cluster reconciler over the same client.
type workerWorld struct {
	*nodeRig
	cr      *ClusterReconciler
	rec     *record.FakeRecorder
	name    string
	members []aerolapi.Node
}

func newWorkerWorld(t *testing.T, mode string, born time.Time, edit func(*corev1.PodTemplateSpec)) *workerWorld {
	t.Helper()
	c := bootstrapped(testCluster())
	c.Spec.Zones = []string{"z-a"}
	c.Spec.WorkerPools[0].MinWorkers = 1
	c.Spec.ChartSettingsRoll.Workers = mode
	short := metav1.Duration{Duration: time.Minute}
	c.Spec.WorkerPools[0].Decommission = v1.DecommissionSpec{DrainWindow: &short}
	n := node("prod-general-wwwww", v1.RoleWorker, "general", "z-a")
	n.Labels = map[string]string{LabelCluster: "prod", LabelComponent: v1.RoleWorker, LabelPool: "general"}
	n.CreationTimestamp = metav1.NewTime(born)
	g := newNodeRig(t, c, n, machine("m1"))
	if edit != nil {
		setWorkerTemplate(t, g.cl, edit)
	}
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	if p == nil {
		t.Fatal("no worker pod")
	}
	g.running(p, "m1", true)
	got := g.node(n.Name)
	got.Status.State, got.Status.NodeName = v1.StateServing, "m1"
	if err := g.cl.Status().Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	rec := record.NewFakeRecorder(50)
	cr := &ClusterReconciler{Client: g.cl, Scheme: g.cl.Scheme(), Recorder: rec, API: g.api.factory, WorkerNamespace: testWorkerNS,
		Templates: "aerolvm-pod-templates", Now: func() time.Time { return g.now }}
	members := []aerolapi.Node{{NodeID: n.Name, Alive: true, Capacity: aerolapi.Capacity{CPUBudget: 30, ReservedCPU: 20, MemoryBudgetMB: 1000, ReservedMemoryMB: 600}}}
	return &workerWorld{nodeRig: g, cr: cr, rec: rec, name: n.Name, members: members}
}

func (w *workerWorld) cluster(t *testing.T) *v1.AerolCluster {
	t.Helper()
	var c v1.AerolCluster
	if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func (w *workerWorld) nodes(t *testing.T) []v1.AerolNode {
	t.Helper()
	var list v1.AerolNodeList
	if err := w.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

// ensure runs ensureWorkers once and returns the cell with the pass's
// conditions.
func (w *workerWorld) ensure(t *testing.T) *v1.AerolCluster {
	t.Helper()
	c := w.cluster(t)
	if err := w.cr.ensureWorkers(context.Background(), c, w.nodes(t), w.members, true); err != nil {
		t.Fatal(err)
	}
	return c
}

func workerCond(c *v1.AerolCluster) string {
	cond := meta.FindStatusCondition(c.Status.Conditions, CondWorkerPodsCurrent)
	if cond == nil {
		return ""
	}
	return string(cond.Status) + "/" + cond.Reason + " " + cond.Message
}

var tokenTTL2h = func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }

// A worker whose pod runs other chart settings: in report mode it is only
// reported; in roll mode it is retired through the worker decommission,
// and that decommission drains it and moves its sandboxes like any other
// (a drain window, evacuate passes, then the pod and the node go).
func TestWorkerSettingsRetireThroughTheDecommission(t *testing.T) {
	ctx := context.Background()
	report := newWorkerWorld(t, v1.ChartSettingsReport, time.Unix(1_900_000_000, 0), nil)
	setWorkerTemplate(t, report.cl, tokenTTL2h)
	c := report.ensure(t)
	if got := workerCond(c); !strings.HasPrefix(got, "False/Drift 1 of 1 workers") || !strings.Contains(got, "identity") {
		t.Fatalf("report: %s", got)
	}
	if report.node(report.name).Annotations[v1.AnnotationDecommission] == "true" {
		t.Fatal("report mode retired a worker")
	}

	w := newWorkerWorld(t, v1.ChartSettingsRoll, time.Unix(1_900_000_000, 0), nil)
	setWorkerTemplate(t, w.cl, tokenTTL2h)
	c = w.ensure(t)
	if got := workerCond(c); !strings.HasPrefix(got, "False/Retiring") {
		t.Fatalf("roll: %s", got)
	}
	if w.node(w.name).Annotations[v1.AnnotationDecommission] != "true" {
		t.Fatal("roll mode did not retire the drifted worker")
	}
	if rec, err := w.cr.workerRollRecord(ctx, c); err != nil || rec.want == "" || !rec.at.Equal(w.now.Truncate(time.Second)) {
		t.Fatalf("record %+v %v", rec, err)
	}
	// The decommission from here is the worker's own (decommission.go).
	w.api.nodes[w.name] = aerolapi.Node{Alive: true, SandboxesOwned: 3}
	w.reconcile(w.name) // the drain window starts
	if got := w.node(w.name); got.Status.State != v1.StateDraining || len(w.api.cordoned) != 1 {
		t.Fatalf("draining = %+v, cordoned %v", got.Status, w.api.cordoned)
	}
	passes := 0
	w.api.evacuate = func(id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		passes++
		if passes == 1 {
			return aerolapi.EvacuateResult{Moved: []string{"a", "b"}, RemainingMovable: 1, Remaining: 1}, nil
		}
		return aerolapi.EvacuateResult{Moved: []string{"c"}, Remaining: 0, Done: true}, nil
	}
	w.now = w.now.Add(2 * time.Minute)
	w.reconcile(w.name)
	if got := w.node(w.name); got.Status.State != v1.StateDecommissioning || got.Status.Decommission.Moved != 2 {
		t.Fatalf("first evacuate pass = %+v", got.Status)
	}
	w.now = w.now.Add(time.Hour)
	w.reconcile(w.name)
	if got := w.node(w.name); got.Status.State != v1.StateRemoved || got.Status.Decommission.Moved != 3 || w.pod(testWorkerNS, w.name) != nil {
		t.Fatalf("after = %+v", got.Status)
	}
}

// A worker made after the last retirement for the same settings that
// still differs stops the roll: Stuck, one Warning, no retirement.
func TestWorkerSettingsStuck(t *testing.T) {
	ctx := context.Background()
	born := time.Unix(1_900_000_000, 0)
	w := newWorkerWorld(t, v1.ChartSettingsRoll, born, nil)
	setWorkerTemplate(t, w.cl, tokenTTL2h)
	c := w.cluster(t)
	wd, err := w.cr.workerSettings(ctx, c, w.nodes(t))
	if err != nil || !wd.act || wd.sc.want == "" {
		t.Fatalf("drift %+v %v", wd, err)
	}
	if err := w.cr.writeWorkerRollRecord(ctx, c, workerRollRecord{want: wd.sc.want, at: born.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// One cell object across the passes, as the pass stores its status
	// each time: the Warning comes once.
	for range 3 {
		if err := w.cr.ensureWorkers(ctx, c, w.nodes(t), w.members, true); err != nil {
			t.Fatal(err)
		}
	}
	if got := workerCond(c); !strings.HasPrefix(got, "False/Stuck") {
		t.Fatalf("condition %s", got)
	}
	if w.node(w.name).Annotations[v1.AnnotationDecommission] == "true" {
		t.Fatal("a stuck roll retired a worker")
	}
	var warnings int
	for len(w.rec.Events) > 0 {
		if strings.Contains(<-w.rec.Events, "WorkerSettingsStuck") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("%d Stuck warnings, want 1", warnings)
	}
}

// What holds the workers' roll: templates that are not the spec's hold
// every retirement, an old machine's too; a rollout or version skew holds
// only the chart's.
func TestWorkerSettingsHolds(t *testing.T) {
	ctx := context.Background()
	born := time.Unix(1_900_000_000, 0)
	for _, tc := range []struct {
		name string
		rig  func(*v1.AerolCluster)
		want string
	}{
		{"templates not current", func(c *v1.AerolCluster) { c.Spec.PodTemplatesDigest = strings.Repeat("0", 64) }, "False/TemplatesNotCurrent"},
		{"rollout", func(c *v1.AerolCluster) {
			c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StateRunning}
		}, "False/Waiting"},
		{"version skew", func(c *v1.AerolCluster) { c.Status.Version = "v0.7.1" }, "False/Waiting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorkerWorld(t, v1.ChartSettingsRoll, born, nil)
			setWorkerTemplate(t, w.cl, tokenTTL2h)
			c := w.cluster(t)
			tc.rig(c)
			if err := w.cr.ensureWorkers(ctx, c, w.nodes(t), w.members, true); err != nil {
				t.Fatal(err)
			}
			if got := workerCond(c); !strings.HasPrefix(got, tc.want) {
				t.Fatalf("condition %s", got)
			}
			if w.node(w.name).Annotations[v1.AnnotationDecommission] == "true" {
				t.Fatal("retired while held")
			}
		})
	}
	// The held templates stop an old machine's retirement too.
	w := newWorkerWorld(t, v1.ChartSettingsReport, born, nil)
	m := machine("m1")
	if err := w.cl.Get(ctx, types.NamespacedName{Name: "m1"}, m); err != nil {
		t.Fatal(err)
	}
	c := w.cluster(t)
	c.Spec.WorkerPools[0].MaxMachineAge = &metav1.Duration{Duration: time.Nanosecond}
	c.Spec.PodTemplatesDigest = strings.Repeat("0", 64)
	if err := w.cr.ensureWorkers(ctx, c, w.nodes(t), w.members, true); err != nil {
		t.Fatal(err)
	}
	if w.node(w.name).Annotations[v1.AnnotationDecommission] == "true" {
		t.Fatal("an old machine was retired while the templates are not the spec's")
	}
	c.Spec.PodTemplatesDigest = ""
	if err := w.cr.ensureWorkers(ctx, c, w.nodes(t), w.members, true); err != nil {
		t.Fatal(err)
	}
	if w.node(w.name).Annotations[v1.AnnotationDecommission] != "true" {
		t.Fatal("the old machine was not retired once the hold ended")
	}
}

// The picker: per zone at most one, a drifted worker before an old one
// (when the roll may act), none in a zone with one leaving, starting or
// being added.
func TestWorkerRetirements(t *testing.T) {
	serving := func(name string) v1.AerolNode {
		n := *node(name, v1.RoleWorker, "general", "z-a")
		n.Status.State = v1.StateServing
		return n
	}
	zones := map[string]*zoneWorkers{
		"z-a": {live: []v1.AerolNode{serving("a-old"), serving("a-drift")}},
		"z-b": {live: []v1.AerolNode{serving("b-old")}},
		"z-c": {live: []v1.AerolNode{serving("c-drift")}, leaving: 1},
		"z-d": {live: []v1.AerolNode{serving("d-drift")}, pending: 1},
		"z-e": {live: []v1.AerolNode{serving("e-drift")}},
	}
	order := []string{"z-a", "z-b", "z-c", "z-d", "z-e"}
	t0 := time.Unix(1_900_000_000, 0)
	born := map[string]time.Time{"a-old": t0, "b-old": t0, "a-drift": t0.Add(time.Hour)}
	cutoff := t0.Add(time.Minute)
	wd := workerDrift{act: true, drifted: map[string][]string{"a-drift": {"identity"}, "c-drift": {"audit"}, "d-drift": {"audit"}, "e-drift": {"audit"}}}
	names := func(rs []retirement) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.name)
		}
		return out
	}
	got := retirements(order, zones, map[string]int{"z-e": 1}, wd, born, &cutoff, time.Hour)
	if !slices.Equal(names(got), []string{"a-drift", "b-old"}) || !got[0].chart || got[1].chart || !strings.Contains(got[0].why, "identity") {
		t.Fatalf("picks %+v", got)
	}
	wd.act = false
	if got := retirements(order, zones, nil, wd, born, &cutoff, time.Hour); !slices.Equal(names(got), []string{"a-old", "b-old"}) {
		t.Fatalf("not acting: picks %v", names(got))
	}
	if got := retirements(order, zones, nil, workerDrift{}, born, nil, 0); len(got) != 0 {
		t.Fatalf("no age and no drift: picks %v", names(got))
	}
}

// Stamp changes none of list W's fields on a worker, whatever its pool
// and the cluster's addresses: the template's own fields are the want
// (workerSettings stamps nothing). A worker made from the chart's
// template, then, shows no drift; and the template's range lists are
// covered by the merged ones.
func TestWorkerSettingsStampKeepsTheList(t *testing.T) {
	all := func(tpl *corev1.PodTemplateSpec) {
		for _, s := range workerChartSettings {
			for _, f := range workerFieldTable[s.values] {
				setField(t, f, tpl, nil, 1)
			}
		}
		setAgentEnv(tpl, "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT", "true")
	}
	w := newWorkerWorld(t, v1.ChartSettingsRoll, time.Unix(1_900_000_000, 0), all)
	c := w.ensure(t)
	if got := workerCond(c); !strings.HasPrefix(got, "True/Current") {
		t.Fatalf("a worker made from the template: %s", got)
	}
}

// The chart's own deny floor reaches every worker through the floor file,
// with no roll; a range in the sandboxes' own range is left out, as the
// API server's addresses are.
func TestEgressFloorCarriesTheChartsFloor(t *testing.T) {
	const name = "prod-general-floor"
	g := newNodeRig(t, bootstrapped(testCluster()), node(name, v1.RoleWorker, "general", "z-a"), machine("m1"))
	setWorkerTemplate(t, g.cl, func(tpl *corev1.PodTemplateSpec) {
		setAgentEnv(tpl, envDenyFloor, "203.0.113.0/24, 10.88.0.0/24")
	})
	r := &ClusterReconciler{Client: g.cl, Scheme: g.cl.Scheme(), WorkerNamespace: testWorkerNS, Templates: "aerolvm-pod-templates", Now: time.Now}
	if err := r.syncEgressFloor(context.Background(), testCluster()); err != nil {
		t.Fatal(err)
	}
	got := floorConfigMap(t, g.cl)
	if !strings.Contains(got, "203.0.113.0/24\n") || strings.Contains(got, "10.88.0.0") || !strings.Contains(got, "10.96.0.1/32") {
		t.Fatalf("floor = %q", got)
	}
}

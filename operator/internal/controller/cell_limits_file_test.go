package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// limitsGenerations is aerolvm_operator_cell_limits_generation, by
// "namespace/name".
func limitsGenerations(t *testing.T) map[string]float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 64)
	cellLimitsGeneration.Collect(ch)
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
		out[l["aerolcluster_namespace"]+"/"+l["aerolcluster"]] = d.GetGauge().GetValue()
	}
	return out
}

func TestReadsLimitsFile(t *testing.T) {
	for v, want := range map[string]bool{
		"v0.8.1": true, "v0.8.2": true, "v0.9.0": true, "v1.0.0": true,
		"v0.8.0": false, "v0.7.12": false,
		// A release candidate of v0.8.1 comes before it, and a build that
		// is not a release (no version) keeps its caps in env.
		"v0.8.1-rc.1": false, "dev": false, "0.8.1": false, "": false,
	} {
		if got := readsLimitsFile(v); got != want {
			t.Errorf("readsLimitsFile(%q) = %v, want %v", v, got, want)
		}
	}
}

// A trial server of a version that reads the file mounts the cell's
// limits file as a directory (kubelet never changes a subPath mount),
// optional, and is pointed at it; its env keeps the caps it starts with.
// An older version, a paid control-only cell and a cell of its own get
// no file.
func TestTrialServerMountsTheLimitsFile(t *testing.T) {
	tm, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(c *v1.AerolCluster, version string) *corev1.Pod {
		t.Helper()
		pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"),
			Namespace: testNS, Version: version, PVC: "data-x"})
		if err != nil {
			t.Fatal(err)
		}
		return pod
	}
	pod := stamp(trialCluster(), "v0.8.1")
	var vol *corev1.Volume
	for i := range pod.Spec.Volumes {
		if pod.Spec.Volumes[i].Name == CellLimitsVolume {
			vol = &pod.Spec.Volumes[i]
		}
	}
	if vol == nil || vol.ConfigMap == nil || vol.ConfigMap.Name != "prod-cell-limits" || vol.ConfigMap.Optional == nil || !*vol.ConfigMap.Optional ||
		len(vol.ConfigMap.Items) != 1 || vol.ConfigMap.Items[0].Key != CellLimitsKey || vol.ConfigMap.Items[0].Path != CellLimitsKey {
		t.Fatalf("the limits volume = %+v", vol)
	}
	agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	mounted := false
	for _, m := range agent.VolumeMounts {
		if m.Name == CellLimitsVolume {
			mounted = m.MountPath == "/etc/aerolvm/cell-limits" && m.ReadOnly && m.SubPath == ""
		}
	}
	if !mounted {
		t.Fatalf("the agent's mounts = %+v", agent.VolumeMounts)
	}
	env := podEnv(pod, []string{envClusterLimitsFile, envClusterMaxSandboxes, envClusterMaxWorkers, envClusterTrial})
	if env[envClusterLimitsFile] != "/etc/aerolvm/cell-limits/limits.json" || env[envClusterMaxSandboxes] != "50" || env[envClusterMaxWorkers] != "2" || env[envClusterTrial] != "true" {
		t.Fatalf("the agent's env = %v", env)
	}
	// What the roll compares for the pod it made: the same.
	n := server("prod-server-0", v1.StateServing)
	if want, have := podWantAndHave(trialCluster(), n, pod); want != have || want != "SB_CLUSTER_TRIAL=true" {
		t.Fatalf("a new pod: want %q, have %q", want, have)
	}

	for name, p := range map[string]*corev1.Pod{
		"a v0.8.0 trial":            stamp(trialCluster(), "v0.8.0"),
		"a paid control-only cell":  stamp(limitsCell(), "v0.8.1"),
		"a cell of its own":         stamp(testCluster(), "v0.8.1"),
		"a trial on a dev build":    stamp(trialCluster(), "dev"),
		"a trial with no agent too": {},
	} {
		if podEnv(p, []string{envClusterLimitsFile})[envClusterLimitsFile] != "" {
			t.Errorf("%s reads a limits file", name)
		}
		for _, v := range p.Spec.Volumes {
			if v.Name == CellLimitsVolume {
				t.Errorf("%s mounts the limits file", name)
			}
		}
	}
	// No agent to mount it in: nothing is added.
	spec := &corev1.PodSpec{Containers: []corev1.Container{{Name: "other"}}}
	if env := addCellLimitsFile(spec, StampInput{Cluster: trialCluster(), Version: "v0.8.1"}); env != nil || len(spec.Volumes) != 0 {
		t.Fatalf("with no agent: env %v, volumes %v", env, spec.Volumes)
	}
}

func limitsConfigMap(t *testing.T, cl client.Client) (*corev1.ConfigMap, bool) {
	t.Helper()
	var cm corev1.ConfigMap
	err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-cell-limits"}, &cm)
	if err != nil {
		if client.IgnoreNotFound(err) == nil {
			return nil, false
		}
		t.Fatal(err)
	}
	return &cm, true
}

// The operator writes the spec's caps into the limits file, with the
// generation at which they changed. An edit of anything else writes
// nothing; a file edited by hand, even to the same caps, is written again;
// a trial made paid gets caps of 0; a cell that never was a trial gets no
// file.
func TestSyncLimitsFile(t *testing.T) {
	ctx := context.Background()
	c := trialCluster()
	c.Generation = 4
	g := newCellRig(t, c)
	key := testNS + "/prod"
	t.Cleanup(func() { cellLimitsGeneration.DeleteLabelValues(testNS, "prod") })
	sync := func() {
		t.Helper()
		if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, g.c); err != nil {
			t.Fatal(err)
		}
		if err := g.r.syncLimitsFile(ctx, g.c); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(f func(c *v1.AerolCluster)) {
		t.Helper()
		f(g.c)
		g.c.Generation++
		if err := g.cl.Update(ctx, g.c); err != nil {
			t.Fatal(err)
		}
	}
	file := func() (string, string) {
		t.Helper()
		cm, ok := limitsConfigMap(t, g.cl)
		if !ok {
			t.Fatal("no limits file")
		}
		return cm.Data[CellLimitsKey], cm.ResourceVersion
	}

	sync()
	cm, ok := limitsConfigMap(t, g.cl)
	if !ok {
		t.Fatal("no limits file written")
	}
	if got := cm.Data[CellLimitsKey]; got != `{"max_sandboxes":50,"max_workers":2,"generation":4}`+"\n" {
		t.Fatalf("file = %q", got)
	}
	if cm.Labels[LabelCluster] != "prod" || len(cm.OwnerReferences) != 1 || cm.OwnerReferences[0].UID != g.c.UID {
		t.Fatalf("labels %v, owners %+v", cm.Labels, cm.OwnerReferences)
	}
	if got := limitsGenerations(t)[key]; got != 4 {
		t.Fatalf("generation gauge = %v, want 4", got)
	}

	// Anything else changes: nothing is written, the generation stays.
	_, rv := file()
	edit(func(c *v1.AerolCluster) { c.Spec.Version = "v0.8.1" })
	sync()
	if body, rv2 := file(); rv2 != rv || !strings.Contains(body, `"generation":4`) {
		t.Fatalf("an edit of the version wrote the file: %q (resourceVersion %s, was %s)", body, rv2, rv)
	}
	if got := limitsGenerations(t)[key]; got != 4 {
		t.Fatalf("generation gauge after an edit of the version = %v, want 4: the file says 4", got)
	}

	// The caps change: the file, with the generation of the change.
	edit(func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes = 60 })
	sync()
	if body, _ := file(); body != `{"max_sandboxes":60,"max_workers":2,"generation":6}`+"\n" {
		t.Fatalf("after a cap change: %q", body)
	}
	if got := limitsGenerations(t)[key]; got != 6 {
		t.Fatalf("generation gauge = %v, want 6", got)
	}

	// Edited by hand: written again, with the cell's generation.
	for _, body := range []string{
		`{"max_sandboxes":60,"max_workers":2}`,                             // the same caps, a field gone
		`{"max_sandboxes":60,"max_workers":2,"generation":6,"x":1}` + "\n", // the same caps, more
		`{"max_sandboxes":500,"max_workers":2,"generation":6}` + "\n",      // other caps
		`not json`,
	} {
		cm, _ := limitsConfigMap(t, g.cl)
		cm.Data[CellLimitsKey] = body
		if err := g.cl.Update(ctx, cm); err != nil {
			t.Fatal(err)
		}
		sync()
		if got, _ := file(); got != `{"max_sandboxes":60,"max_workers":2,"generation":6}`+"\n" {
			t.Fatalf("a file edited to %q is now %q", body, got)
		}
	}

	// Made paid: caps of 0 in the file it has, and no gauge.
	edit(func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.Trial = nil })
	sync()
	if body, _ := file(); body != `{"max_sandboxes":0,"max_workers":0,"generation":7}`+"\n" {
		t.Fatalf("after the trial ends: %q", body)
	}
	if _, ok := limitsGenerations(t)[key]; ok {
		t.Fatal("a paid cell keeps its generation gauge")
	}

	// A cell that never was a trial: no file.
	paid := newCellRig(t, limitsCell())
	if err := paid.r.syncLimitsFile(ctx, paid.c); err != nil {
		t.Fatal(err)
	}
	if _, ok := limitsConfigMap(t, paid.cl); ok {
		t.Fatal("a paid cell got a limits file")
	}
}

// The API's errors come back, and leave the gauge as it was.
func TestSyncLimitsFileErrors(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("api down")
	failGets := interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.ConfigMap); ok {
			return boom
		}
		return cl.Get(ctx, key, obj, opts...)
	}}
	for name, c := range map[string]*v1.AerolCluster{"a trial": trialCluster(), "a paid cell": limitsCell()} {
		cellLimitsGeneration.DeleteLabelValues(testNS, "prod")
		cl := interceptedCellClient(t, failGets, bootstrapped(c))
		r, _, _ := clusterRig(t, c)
		r.Client = cl
		if err := r.syncLimitsFile(ctx, c); !errors.Is(err, boom) {
			t.Errorf("%s: err = %v, want the API's", name, err)
		}
		if _, ok := limitsGenerations(t)[testNS+"/prod"]; ok {
			t.Errorf("%s: a gauge with no file written", name)
		}
	}
}

// A server that reads the file is not restarted for a change of the
// caps: the roll leaves them out of what it compares. A change of the
// trial switch still restarts it, and so does any change for a server
// rolled back to a version that does not read the file.
func TestCellLimitsRollLeavesAFileServerAlone(t *testing.T) {
	fileEnv := func(sandboxes, workers string) []corev1.EnvVar {
		return append(trialEnv(sandboxes, workers), corev1.EnvVar{Name: envClusterLimitsFile, Value: "/etc/aerolvm/cell-limits/limits.json"})
	}
	for _, tc := range []struct {
		name    string
		node    func(n *v1.AerolNode)
		env     []corev1.EnvVar
		restart bool
	}{
		{"caps changed, reads the file", func(*v1.AerolNode) {}, fileEnv("40", "1"), false},
		{"caps changed, runs v0.8.1", func(n *v1.AerolNode) {
			n.Status.Version = "v0.8.1"
			n.Annotations = map[string]string{AnnotationAgentVersion: "v0.8.1"}
		}, fileEnv("40", "1"), false},
		{"caps changed, rolled back to v0.8.0", func(n *v1.AerolNode) { n.Status.Version = "v0.8.0" }, fileEnv("40", "1"), true},
		{"caps changed, ordered back to v0.8.0", func(n *v1.AerolNode) {
			n.Status.Version = "v0.8.1"
			n.Annotations = map[string]string{AnnotationAgentVersion: "v0.8.0"}
		}, fileEnv("40", "1"), true},
		{"caps changed, no file", func(*v1.AerolNode) {}, trialEnv("40", "1"), true},
		{"trial switch off in env", func(*v1.AerolNode) {}, []corev1.EnvVar{{Name: envClusterTrial, Value: "false"},
			{Name: envClusterMaxSandboxes, Value: "50"}, {Name: envClusterMaxWorkers, Value: "2"},
			{Name: envClusterLimitsFile, Value: "/etc/aerolvm/cell-limits/limits.json"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := server("prod-server-0", v1.StateServing)
			tc.node(n)
			g := newCellRig(t, trialCluster(), n, limitsPod("prod-server-0", "pod-1", tc.env...))
			g.api.members = voters("prod-server-0", "prod-server-0")
			if err := g.sync(t); err != nil {
				t.Fatal(err)
			}
			uid := g.podUID(t, "prod-server-0")
			if restarted := uid != "pod-1"; restarted != tc.restart {
				t.Fatalf("pod = %q, restart %v, want %v (events %q)", uid, restarted, tc.restart, g.events())
			}
			if tc.restart {
				return
			}
			if st, msg := g.cond(t); st != "True/InSync" || g.c.Status.CellLimitsRoll != nil {
				t.Fatalf("condition %s %q, record %+v", st, msg, g.c.Status.CellLimitsRoll)
			}
			if ev := g.events(); len(ev) != 0 {
				t.Fatalf("events = %q", ev)
			}
		})
	}
}

// Through the reconcile: a trial whose server reads the file gets the
// new caps in its file, and its pod is the same pod, after a change of
// the caps. A trial made paid then restarts it (the trial switch), and
// the file says no cap meanwhile.
func TestTrialCapsChangeLiveThroughReconcile(t *testing.T) {
	ctx := context.Background()
	c := startedControlOnly(trialCluster())
	c.Spec.Version = "v0.8.1"
	c.Status.Version = c.Spec.Version
	t.Cleanup(func() { cellLimitsGeneration.DeleteLabelValues(testNS, "prod") })
	n := server("prod-server-0", v1.StateServing)
	n.Status.Version = "v0.8.1"
	env := append(trialEnv("50", "2"), corev1.EnvVar{Name: envClusterLimitsFile, Value: "/etc/aerolvm/cell-limits/limits.json"})
	r, api, cl := clusterRig(t, c, n, limitsPod("prod-server-0", "pod-0", env...))
	api.members = voters("prod-server-0", "prod-server-0")
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond == nil || cond.Reason != "InSync" {
		t.Fatalf("a trial in sync = %+v", got.Status.Conditions)
	}
	body := func() string {
		t.Helper()
		cm, ok := limitsConfigMap(t, cl)
		if !ok {
			t.Fatal("no limits file")
		}
		return cm.Data[CellLimitsKey]
	}
	if b := body(); !strings.HasPrefix(b, `{"max_sandboxes":50,"max_workers":2,`) {
		t.Fatalf("file = %q", b)
	}

	for _, caps := range [][2]int32{{80, 3}, {10, 1}} {
		got.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes, got.Spec.Orchestrator.ControlOnly.Trial.MaxWorkers = caps[0], caps[1]
		if err := cl.Update(ctx, got); err != nil {
			t.Fatal(err)
		}
		got = reconcileCluster(t, r)
		if uid := (&cellRig{cl: cl}).podUID(t, "prod-server-0"); uid != "pod-0" {
			t.Fatalf("a cap change to %v restarted the server: %q", caps, uid)
		}
		if b, want := body(), limitsFileBody(limitsFile{MaxSandboxes: caps[0], MaxWorkers: caps[1], Generation: got.Generation}); b != want {
			t.Fatalf("file = %q, want %q", b, want)
		}
		if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond == nil || cond.Reason != "InSync" {
			t.Fatalf("after a cap change = %+v", cond)
		}
	}

	// Trial to paid: the file lets go of the caps at once, and the roll
	// restarts the server for the trial switch.
	got.Spec.Orchestrator.ControlOnly.Trial, got.Spec.Servers.Count = nil, 3
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if b := body(); !strings.HasPrefix(b, `{"max_sandboxes":0,"max_workers":0,`) {
		t.Fatalf("file after the trial = %q", b)
	}
}

// A cell gone, refused or handed off takes its generation series with it.
func TestForgetCellDropsTheLimitsGeneration(t *testing.T) {
	r, _, _ := clusterRig(t, trialCluster())
	cellLimitsGeneration.WithLabelValues(testNS, "prod").Set(3)
	r.forgetCell(types.NamespacedName{Namespace: testNS, Name: "prod"})
	if _, ok := limitsGenerations(t)[testNS+"/prod"]; ok {
		t.Fatal("a forgotten cell keeps its generation series")
	}
}

// The file's bounds are the trial's: at them a trial is taken, past them
// it is refused (TestRefuseTrial), so the operator never writes a file a
// server refuses.
func TestTrialAtTheFileBounds(t *testing.T) {
	c := trialCluster()
	c.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes, c.Spec.Orchestrator.ControlOnly.Trial.MaxWorkers = 1_000_000, 10_000
	if got := refuseSpec(c); got != "" {
		t.Fatalf("a trial at the bounds is refused: %s", got)
	}
}

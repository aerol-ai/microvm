package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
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
	// A trial's gauge carries the generation it wants: with nothing read,
	// the cell's own, so AerolVMCellLimitsBehind fires for servers behind
	// it. A paid cell has no gauge.
	for name, c := range map[string]*v1.AerolCluster{"a trial": trialCluster(), "a paid cell": limitsCell()} {
		cellLimitsGeneration.DeleteLabelValues(testNS, "prod")
		c.Generation = 4
		cl := interceptedCellClient(t, failGets, bootstrapped(c))
		r, _, _ := clusterRig(t, c)
		r.Client = cl
		if err := r.syncLimitsFile(ctx, c); !errors.Is(err, boom) {
			t.Errorf("%s: err = %v, want the API's", name, err)
		}
		gen, ok := limitsGenerations(t)[testNS+"/prod"]
		if trial := trialOf(c) != nil; ok != trial || trial && gen != 4 {
			t.Errorf("%s: gauge %v (%v)", name, gen, ok)
		}
	}
	cellLimitsGeneration.DeleteLabelValues(testNS, "prod")
}

// The file cannot be written (#2696 review, P2-1): RBAC, a quota or a
// webhook refuses the update. The cell says so, though its pods all
// match: CellLimitsInSync False, FileNotWritten, one Warning for the
// whole time, and the gauge carries the generation the file should hold,
// so AerolVMCellLimitsBehind fires for the servers left behind. A write
// that works again puts it back in sync.
func TestLimitsFileNotWritten(t *testing.T) {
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
	first := limitsGenerations(t)[testNS+"/prod"]
	rec := r.Recorder.(*record.FakeRecorder)
	for len(rec.Events) > 0 {
		<-rec.Events
	}

	failing := true
	boom := errors.New(`configmaps "prod-cell-limits" is forbidden`)
	r.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failing {
				return boom
			}
			return cl.Update(ctx, obj, opts...)
		},
	})
	got.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes = 5
	got.Generation++
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		got = reconcileCluster(t, r)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != ReasonFileNotWritten ||
		!strings.Contains(cond.Message, `cannot write ConfigMap prod-cell-limits, the servers' cell limits file: configmaps "prod-cell-limits" is forbidden`) ||
		!strings.Contains(cond.Message, "Check the operator's rights on ConfigMaps") {
		t.Fatalf("after 3 passes that cannot write = %+v", cond)
	}
	if gen := limitsGenerations(t)[testNS+"/prod"]; gen != float64(got.Generation) || gen == first {
		t.Fatalf("gauge %v, want the wanted generation %d (it was %v)", gen, got.Generation, first)
	}
	warned := 0
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "CellLimitsFileNotWritten") {
			warned++
		}
	}
	if warned != 1 {
		t.Fatalf("%d FileNotWritten events in 3 passes, want 1", warned)
	}
	if cm, _ := limitsConfigMap(t, cl); !strings.HasPrefix(cm.Data[CellLimitsKey], `{"max_sandboxes":50,`) {
		t.Fatalf("file = %q", cm.Data[CellLimitsKey])
	}

	failing = false
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond == nil || cond.Reason != "InSync" {
		t.Fatalf("the write works again = %+v", cond)
	}
	if cm, _ := limitsConfigMap(t, cl); cm.Data[CellLimitsKey] != limitsFileBody(limitsFile{MaxSandboxes: 5, MaxWorkers: 2, Generation: got.Generation}) {
		t.Fatalf("file = %q", cm.Data[CellLimitsKey])
	}
	if gen := limitsGenerations(t)[testNS+"/prod"]; gen != float64(got.Generation) {
		t.Fatalf("gauge %v after the write", gen)
	}
}

// While the write keeps failing, CellLimitsInSync keeps the time it went
// False, though syncCellLimits sets it True in between on each pass
// (#2696 review r2, P3-1).
func TestLimitsFileNotWrittenKeepsItsTime(t *testing.T) {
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
	r.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok {
				return errors.New(`configmaps "prod-cell-limits" is forbidden`)
			}
			return cl.Update(ctx, obj, opts...)
		},
	})
	got.Spec.Orchestrator.ControlOnly.Trial.MaxSandboxes = 5
	got.Generation++
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	// The time it went False, an hour back: a pass that moved it would
	// show at once, with no sleep between passes.
	went := metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))
	meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync).LastTransitionTime = went
	if err := cl.Status().Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	for pass := 2; pass <= 3; pass++ {
		got = reconcileCluster(t, r)
		cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync)
		if cond == nil || cond.Reason != ReasonFileNotWritten || !cond.LastTransitionTime.Equal(&went) {
			t.Fatalf("failing pass %d: %+v, want FileNotWritten since %s", pass, cond, went.UTC())
		}
	}
}

// A paid cell's file (0/0) that cannot be written raises no condition and
// no event: a paid server does not read it (#2696 review r2, P3-2).
func TestLimitsFileNotWrittenPaidCellSaysNothing(t *testing.T) {
	c := startedControlOnly(trialCluster())
	c.Spec.Orchestrator.ControlOnly.Trial = nil
	// A paid cell of one server is refused before the file (3 or 5).
	c.Spec.Servers.Count = 3
	c.Spec.Version = "v0.8.1"
	c.Status.Version = c.Spec.Version
	n := server("prod-server-0", v1.StateServing)
	n.Status.Version = "v0.8.1"
	// Left from its trial: the paid cell's file goes to 0/0 (no cap).
	old := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: CellLimitsConfigMap("prod"), Namespace: testNS, Labels: clusterLabels(c)},
		Data: map[string]string{CellLimitsKey: limitsFileBody(limitsFile{MaxSandboxes: 50, MaxWorkers: 2, Generation: 1})}}
	r, api, cl := clusterRig(t, c, n, limitsPod("prod-server-0", "pod-0"), old)
	api.members = voters("prod-server-0", "prod-server-0")
	writes := 0
	r.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && obj.GetName() == CellLimitsConfigMap("prod") {
				writes++
				return errors.New(`configmaps "prod-cell-limits" is forbidden`)
			}
			return cl.Update(ctx, obj, opts...)
		},
	})
	got := reconcileCluster(t, r)
	if writes == 0 {
		t.Fatal("the paid cell's 0/0 file was not written: the test reached nothing")
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync); cond != nil && cond.Reason == ReasonFileNotWritten {
		t.Fatalf("a paid cell says %+v", cond)
	}
	rec := r.Recorder.(*record.FakeRecorder)
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "CellLimitsFileNotWritten") {
			t.Fatalf("a paid cell got %q", e)
		}
	}
}

// A ConfigMap of the file's name without the cell's labels: the
// operator's cache does not hold it, so the read says not there and the
// create finds it. The cell says which, and how to fix it.
func TestLimitsFileNotWrittenNamesAnUnlabelledConfigMap(t *testing.T) {
	c := startedControlOnly(trialCluster())
	t.Cleanup(func() { cellLimitsGeneration.DeleteLabelValues(testNS, "prod") })
	theirs := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: CellLimitsConfigMap("prod"), Namespace: testNS}}
	r, _, cl := clusterRig(t, c, theirs)
	r.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && key.Name == CellLimitsConfigMap("prod") {
				return apierrors.NewNotFound(corev1.Resource("configmaps"), key.Name)
			}
			return cl.Get(ctx, key, obj, opts...)
		},
	})
	err := r.syncLimitsFile(context.Background(), c)
	if !apierrors.IsAlreadyExists(err) {
		t.Fatalf("syncLimitsFile = %v, want AlreadyExists", err)
	}
	r.limitsFileNotWritten(c, err, nil)
	cond := meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync)
	if cond == nil || cond.Reason != ReasonFileNotWritten ||
		!strings.Contains(cond.Message, "A ConfigMap prod-cell-limits is there without the cell's labels, so the operator does not see it: delete it, and the operator writes it again") {
		t.Fatalf("condition = %+v", cond)
	}
	// A roll under way keeps its own reason: it says not in sync already.
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondCellLimitsInSync, Status: metav1.ConditionFalse, Reason: "Rolling", Message: "a roll"})
	r.limitsFileNotWritten(c, err, &metav1.Time{})
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync); cond.Reason != "Rolling" {
		t.Fatalf("a roll's condition became %+v", cond)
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
		// The caps are left out for a file server; its other settings are
		// not (#2696 review, plant O7b).
		{"a server setting changed, reads the file", func(*v1.AerolNode) {},
			append(fileEnv("50", "2"), corev1.EnvVar{Name: envEdgeDomain, Value: "old.example"}), true},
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

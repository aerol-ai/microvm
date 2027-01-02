package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// renderedCell reads a `helm template --show-only templates/cluster.yaml`
// render as the API server stores it: each document goes through YAML to
// JSON, as helm sends it, and is then read back as the typed object. It
// returns the pod-templates ConfigMap and the AerolCluster.
func renderedCell(t *testing.T, path string) (*corev1.ConfigMap, *v1.AerolCluster) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm *corev1.ConfigMap
	var c *v1.AerolCluster
	for _, doc := range strings.Split(string(raw), "\n---") {
		j, err := yaml.YAMLToJSON([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var head struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if string(j) == "null" || json.Unmarshal(j, &head) != nil {
			continue
		}
		switch {
		case head.Kind == "ConfigMap" && strings.HasSuffix(head.Metadata.Name, "-pod-templates"):
			cm = &corev1.ConfigMap{}
			if err := json.Unmarshal(j, cm); err != nil {
				t.Fatal(err)
			}
		case head.Kind == "AerolCluster":
			c = &v1.AerolCluster{}
			if err := json.Unmarshal(j, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	if cm == nil || c == nil {
		t.Fatalf("%s: ConfigMap %v, AerolCluster %v", path, cm != nil, c != nil)
	}
	return cm, c
}

var renderedCells = []string{"AEROLVM_CHART_CLUSTER_REMOTE", "AEROLVM_CHART_CLUSTER_REMOTE_TOKEN", "AEROLVM_CHART_CLUSTER_CONTROLONLY",
	"AEROLVM_CHART_CLUSTER_TRIAL", "AEROLVM_CHART_CLUSTER_LOCAL", "AEROLVM_CHART_CLUSTER_FIXTURE"}

// The chart's spec.podTemplatesDigest is the digest the operator computes
// from the ConfigMap as the API server stores it. A newline or an encoding
// that differed here would hold every cell's rolls for good (#2803).
func TestRenderedPodTemplatesDigest(t *testing.T) {
	for _, env := range renderedCells {
		path := os.Getenv(env)
		if path == "" {
			t.Logf("%s not set: no rendered chart to check", env)
			continue
		}
		cm, c := renderedCell(t, path)
		got := podTemplatesDigest(cm)
		if len(c.Spec.PodTemplatesDigest) != 64 || c.Spec.PodTemplatesDigest != got {
			t.Errorf("%s: the chart's digest %q, the operator's %q", env, c.Spec.PodTemplatesDigest, got)
			continue
		}
		for _, role := range []string{TemplateServer, TemplateGateway, TemplateWorker} {
			// |- in the chart: no newline at the end of any of them,
			// the last block's included.
			if s := cm.Data[role]; s == "" || strings.HasSuffix(s, "\n") {
				t.Errorf("%s: the %s template is empty or ends in a newline", env, role)
			}
		}
		if s := c.Spec.ChartSettingsRoll.Servers; s != v1.ChartSettingsReport && s != v1.ChartSettingsRoll {
			t.Fatalf("%s: chartSettingsRoll.servers %q", env, s)
		}
	}
}

// The chart lists the worker.extraEnv keys each control role takes, and
// only those: not a worker-only key, and on a gateway not
// SB_PLATFORM_VOLUMES_*. The env the role gets agrees with the list.
func TestRenderedExtraEnvKeys(t *testing.T) {
	path := os.Getenv("AEROLVM_CHART_CLUSTER_LOCAL")
	if path == "" {
		t.Skip("AEROLVM_CHART_CLUSTER_LOCAL not set")
	}
	cm, c := renderedCell(t, path)
	if c.Spec.ChartSettingsRoll.Servers != v1.ChartSettingsRoll {
		t.Fatalf("chartSettingsRoll.servers %q, the render sets roll", c.Spec.ChartSettingsRoll.Servers)
	}
	for role, want := range map[string]string{TemplateServer: "SB_CLUSTER_X,SB_LOG_LEVEL,SB_PLATFORM_VOLUMES_A",
		TemplateGateway: "SB_CLUSTER_X,SB_LOG_LEVEL", TemplateWorker: ""} {
		tpl, err := ParsePodTemplate(cm.Data[role])
		if err != nil {
			t.Fatal(err)
		}
		if got := tpl.Annotations[AnnotationExtraEnvKeys]; got != want {
			t.Fatalf("%s: %s %q, want %q", role, AnnotationExtraEnvKeys, got, want)
		}
		if role == TemplateWorker {
			continue
		}
		env := settingFields(chartSetting{env: []string{"SB_CLUSTER_X", "SB_LOG_LEVEL", "SB_PLATFORM_VOLUMES_A", "SB_OTHER"}}, &tpl.Spec, nil)
		var names []string
		for k := range env {
			names = append(names, strings.TrimPrefix(k, "env:"))
		}
		slices.Sort(names)
		if strings.Join(names, ",") != want {
			t.Fatalf("%s: the agent takes %v, the list says %q", role, names, want)
		}
	}
}

// A server made from the chart's own template, judged against it, shows
// no drift and stamps: the comparison on real templates, each shape.
func TestRenderedServerTemplateShowsNoDrift(t *testing.T) {
	for _, env := range []string{"AEROLVM_CHART_CLUSTER_CONTROLONLY", "AEROLVM_CHART_CLUSTER_TRIAL", "AEROLVM_CHART_CLUSTER_LOCAL", "AEROLVM_CHART_CLUSTER_FIXTURE"} {
		path := os.Getenv(env)
		if path == "" {
			t.Logf("%s not set", env)
			continue
		}
		cm, c := renderedCell(t, path)
		tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
		if err != nil {
			t.Fatal(err)
		}
		n := &v1.AerolNode{Spec: v1.AerolNodeSpec{Cluster: c.Name, Role: v1.RoleServer, Zone: c.Spec.Zones[0]}}
		n.Name, n.Namespace = c.Name+"-server-1", "aerolvm-system"
		pod, err := Stamp(*tpl.DeepCopy(), StampInput{Cluster: c, Node: n, Namespace: n.Namespace, Version: c.Spec.Version,
			PVC: PVCName(n.Name), JoinURL: testJoinURL, JoinCA: testJoinCA})
		if err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		sc := &roleChart{tpl: tpl, ok: true}
		if d, why := sc.drift(c, n, pod, false); why != "" || len(d.settings) != 0 {
			drift := d.settings
			t.Fatalf("%s: drift %v %q", env, drift, why)
		}
	}
}

// At the same values, this chart renders every listed server setting as
// the last release did: a chart upgrade alone shows no drift, so it can
// start no roll. Values, not only presence (T-default).
func TestRenderedChartSettingsMatchLastRelease(t *testing.T) {
	path := os.Getenv("AEROLVM_POD_TEMPLATES")
	if path == "" {
		t.Skip("AEROLVM_POD_TEMPLATES not set")
	}
	now := serverTemplateFrom(t, path)
	last := serverTemplateFrom(t, filepath.Join("testdata", "chart-settings", "pod-templates-v0.8.3.yaml"))
	keys := extraEnvKeys(now.Annotations, last.Annotations)
	for _, s := range serverChartSettings {
		a, b := settingFields(s, &last.Spec, keys), settingFields(s, &now.Spec, keys)
		if len(a) != len(b) {
			t.Fatalf("%s: v0.8.3 renders %v, this chart %v", s.values, a, b)
		}
		for k, v := range a {
			if b[k] != v {
				t.Fatalf("%s: v0.8.3 renders %v, this chart %v", s.values, a, b)
			}
		}
	}
}

// serverTemplateFrom is the server template in a file holding the
// pod-templates ConfigMap (scripts/chart-pod-templates.sh).
func serverTemplateFrom(t *testing.T, path string) corev1.PodTemplateSpec {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatal(err)
	}
	tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

// Server pods that older operators made from their own charts, with the
// values this release renders in AEROLVM_CHART_CLUSTER_FIXTURE (T-old-pods).
// From v0.8.0 they show no drift: at the operator upgrade such a cell sees
// nothing to roll. Older ones show only settings their chart did not give
// a server yet, which they run without (why report is the default):
//   - worker.extraEnv: SB_LOG_LEVEL reaches servers from v0.8.0;
//   - worker.defaultRuntime: SB_CONTAINER_RUNTIME from v0.7.14;
//   - edge.exposeTCP: SB_EXPOSE_TCP from v0.8.0.
//
// One value changed shows exactly that setting more.
func TestOldServerPodsShowNoDrift(t *testing.T) {
	path := os.Getenv("AEROLVM_CHART_CLUSTER_FIXTURE")
	if path == "" {
		t.Skip("AEROLVM_CHART_CLUSTER_FIXTURE not set")
	}
	cm, c := renderedCell(t, path)
	tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string][]string{
		"v0.7.7":  {"worker.extraEnv", "worker.defaultRuntime", "edge.exposeTCP"},
		"v0.7.14": {"worker.extraEnv", "edge.exposeTCP"},
		"v0.8.0":  nil,
		"v0.8.3":  nil,
	} {
		raw, err := os.ReadFile(filepath.Join("testdata", "chart-settings", "server-pod-"+version+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var pod corev1.Pod
		if err := json.Unmarshal(raw, &pod); err != nil {
			t.Fatal(err)
		}
		n := &v1.AerolNode{Spec: v1.AerolNodeSpec{Cluster: c.Name, Role: v1.RoleServer, Zone: c.Spec.Zones[0]}}
		n.Name, n.Namespace = pod.Name, pod.Namespace
		sc := &roleChart{tpl: tpl, ok: true}
		d, why := sc.drift(c, n, &pod, false)
		drift, notes := d.settings, d.notes
		if why != "" || !slices.Equal(drift, want) {
			t.Errorf("a %s server pod: drift %v %q, want %v", version, drift, why, want)
			continue
		}
		// v0.7.7's servers have no SB_CONTAINER_RUNTIME at all: said plainly.
		if runtime := slices.Contains(want, "worker.defaultRuntime"); runtime != (len(notes) == 1 && strings.HasPrefix(notes[0], "SB_CONTAINER_RUNTIME missing")) {
			t.Errorf("a %s server pod: notes %q", version, notes)
		}
		bigger := c.DeepCopy()
		bigger.Spec.Servers.Resources.Requests[corev1.ResourceCPU] = resource.MustParse("3")
		more := append([]string{"cluster.servers.resources"}, want...)
		if d, why := (&roleChart{tpl: tpl, ok: true}).drift(bigger, n, &pod, false); why != "" || !slices.Equal(d.settings, more) {
			t.Errorf("a %s server pod, a new CPU request: drift %v %q, want %v", version, d.settings, why, more)
		}
	}
}

// A gateway made from the chart's own template, judged against it, shows
// no drift and stamps: the gateways' comparison on real templates.
func TestRenderedGatewayTemplateShowsNoDrift(t *testing.T) {
	for _, env := range []string{"AEROLVM_CHART_CLUSTER_LOCAL", "AEROLVM_CHART_CLUSTER_FIXTURE", "AEROLVM_CHART_CLUSTER_REMOTE", "AEROLVM_CHART_CLUSTER_REMOTE_TOKEN"} {
		path := os.Getenv(env)
		if path == "" {
			t.Logf("%s not set", env)
			continue
		}
		cm, c := renderedCell(t, path)
		tpl, err := ParsePodTemplate(cm.Data[TemplateGateway])
		if err != nil {
			t.Fatal(err)
		}
		n := &v1.AerolNode{Spec: v1.AerolNodeSpec{Cluster: c.Name, Role: v1.RoleGateway, Zone: c.Spec.Zones[0]}}
		n.Name, n.Namespace = c.Name+"-gateway-abc12", "aerolvm-system"
		pod, err := Stamp(*tpl.DeepCopy(), StampInput{Cluster: c, Node: n, Namespace: n.Namespace, Version: c.Spec.Version,
			JoinURL: testJoinURL, JoinCA: testJoinCA})
		if err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		sc := &roleChart{role: TemplateGateway, tpl: tpl, ok: true}
		if d, why := sc.drift(c, n, pod, false); why != "" || len(d.settings) != 0 {
			t.Fatalf("%s: drift %v %q", env, d.settings, why)
		}
	}
}

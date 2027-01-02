package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

var chartServers = []string{"prod-server-0", "prod-server-1", "prod-server-2"}

// pinnedTemplatesDigest is TestPodTemplatesDigestPinned's value, worked
// out with shasum, not this code.
const pinnedTemplatesDigest = "8cbfcb589501ad7bb919701133384ae651f8580fed161442e02fadb39a1209c8"

// setAgentEnv sets name on the template's agent, in place if it is there.
func setAgentEnv(tpl *corev1.PodTemplateSpec, name, value string) {
	a := &tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
	for i := range a.Env {
		if a.Env[i].Name == name {
			a.Env[i] = corev1.EnvVar{Name: name, Value: value}
			return
		}
	}
	a.Env = append(a.Env, corev1.EnvVar{Name: name, Value: value})
}

func dropAgentEnv(tpl *corev1.PodTemplateSpec, name string) {
	a := &tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
	a.Env = slices.DeleteFunc(a.Env, func(e corev1.EnvVar) bool { return e.Name == name })
}

// serverTemplates is templates(t) with the server template edited.
func serverTemplates(t *testing.T, edits ...func(*corev1.PodTemplateSpec)) *corev1.ConfigMap {
	t.Helper()
	cm := templates(t)
	tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range edits {
		e(&tpl)
	}
	raw, err := yaml.Marshal(tpl)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data[TemplateServer] = string(raw)
	return cm
}

// chartPod is server name's pod as the node controller makes it from cm.
func chartPod(t *testing.T, c *v1.AerolCluster, cm *corev1.ConfigMap, name, uid string) *corev1.Pod {
	t.Helper()
	tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	pod, err := Stamp(tpl, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: server(name, v1.StateServing), Namespace: testNS, Version: c.Spec.Version, PVC: PVCName(name)})
	if err != nil {
		t.Fatal(err)
	}
	// Stamp shares maps with the spec (setResources): a test that edits
	// the pod must not edit the cell.
	pod = pod.DeepCopy()
	pod.Name, pod.Namespace, pod.UID = name, testNS, types.UID(uid)
	return pod
}

// chartRig is a three-server cell whose pods were made from made, while
// the operator reads now; prod-server-0 leads.
func chartRig(t *testing.T, c *v1.AerolCluster, made, now *corev1.ConfigMap, pod func(*corev1.Pod)) *cellRig {
	t.Helper()
	objs := []client.Object{now}
	for i, n := range chartServers {
		p := chartPod(t, c, made, n, fmt.Sprintf("pod-%d", i))
		if pod != nil {
			pod(p)
		}
		objs = append(objs, server(n, v1.StateServing), p)
	}
	g := newCellRig(t, c, objs...)
	g.r.Templates = now.Name
	g.api.members = voters("prod-server-0", chartServers...)
	return g
}

func (g *cellRig) current(t *testing.T) (string, string) {
	t.Helper()
	cond := meta.FindStatusCondition(g.c.Status.Conditions, CondServerPodsCurrent)
	if cond == nil {
		return "", ""
	}
	return string(cond.Status) + "/" + cond.Reason, cond.Message
}

// ended names the servers whose pod is gone.
func (g *cellRig) ended(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, n := range chartServers {
		if g.podUID(t, n) == "" {
			out = append(out, n)
		}
	}
	return out
}

func localChartCell() *v1.AerolCluster {
	c := testCluster()
	c.Spec.Servers.Resources = corev1.ResourceRequirements{Requests: corev1.ResourceList{
		corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("2Gi")}}
	return c
}

func controlOnlyChartCell() *v1.AerolCluster {
	c := settingsCluster(nil)
	c.Spec.Servers.Resources = localChartCell().Spec.Servers.Resources
	return c
}

// chartCase is one setting of serverChartSettings and a change of it.
type chartCase struct {
	values string
	base   func(*corev1.PodTemplateSpec)
	change func(*corev1.PodTemplateSpec)
	spec   func(*v1.AerolCluster)
	local  bool // a cell with its own servers only
	secret string
}

func chartCases() []chartCase {
	env := func(name, value string) func(*corev1.PodTemplateSpec) {
		return func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, name, value) }
	}
	extra := func(value string) func(*corev1.PodTemplateSpec) {
		return func(tpl *corev1.PodTemplateSpec) {
			tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: "SB_LOG_LEVEL"}
			setAgentEnv(tpl, "SB_LOG_LEVEL", value)
		}
	}
	return []chartCase{
		{values: "cluster.servers.resources", spec: func(c *v1.AerolCluster) {
			c.Spec.Servers.Resources.Requests[corev1.ResourceCPU] = resource.MustParse("2")
		}},
		{values: "worker.extraEnv", base: extra("info"), change: extra("debug"), secret: "debug"},
		{values: "cluster.join", base: env(envJoinTrustedProxies, "10.0.0.0/28"), change: env(envJoinTrustedProxies, "10.0.1.0/28"), local: true, secret: "10.0.1.0/28"},
		{values: "identity", base: env("SB_TOKEN_MAX_TTL", "1h"), change: env("SB_TOKEN_MAX_TTL", "2h"), secret: "2h"},
		{values: "cloudIdentity", base: env("SB_IDENTITY_ISSUER_URL", "https://issuer-a.example"), change: env("SB_IDENTITY_ISSUER_URL", "https://issuer-b.example"), secret: "issuer-b"},
		{values: "audit", base: env("SB_AUDIT_EXPORT_S3_BUCKET", "audit-a"), change: func(tpl *corev1.PodTemplateSpec) {
			a := &tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
			a.Env = append(a.Env, corev1.EnvVar{Name: "AWS_ACCESS_KEY_ID", ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "audit-creds-b"}, Key: "AWS_ACCESS_KEY_ID"}}})
		}, secret: "audit-creds-b"},
		{values: "cluster.agentSandboxAPI", base: env("SB_AGENT_SANDBOX_API", "true"), change: env("SB_AGENT_SANDBOX_API_NAMESPACES", "team-a=alice"), secret: "team-a"},
		{values: "worker.defaultRuntime", base: env("SB_CONTAINER_RUNTIME", "gvisor"), change: env("SB_CONTAINER_RUNTIME", "runc"), secret: "runc"},
		{values: "edge.exposeTCP", base: env("SB_EXPOSE_TCP", "false"), change: env("SB_EXPOSE_TCP", "true")},
	}
}

// Every setting on the list has a case below, and each case is a setting
// on the list: a setting added with no test fails here (T-lists).
func TestChartSettingsListHasACaseEach(t *testing.T) {
	var list, cases []string
	for _, s := range serverChartSettings {
		if s.values == "" || slices.Contains(list, s.values) {
			t.Fatalf("setting %+v: no name, or a name twice", s)
		}
		list = append(list, s.values)
	}
	for _, c := range chartCases() {
		cases = append(cases, c.values)
	}
	if !slices.Equal(list, cases) {
		t.Fatalf("list %v, cases %v: each setting needs its case", list, cases)
	}
}

// Each setting's change, on each kind of cell: reported in report mode,
// with nothing ended; in roll mode one follower is ended, the leader
// last, and the event names the chart value, never its new value.
func TestChartSettingsEachSetting(t *testing.T) {
	for _, tc := range chartCases() {
		for _, kind := range []string{"local", "control-only"} {
			if tc.local && kind != "local" {
				continue
			}
			for _, mode := range []string{v1.ChartSettingsReport, v1.ChartSettingsRoll} {
				t.Run(tc.values+"/"+kind+"/"+mode, func(t *testing.T) {
					ctx := context.Background()
					c := localChartCell()
					if kind != "local" {
						c = controlOnlyChartCell()
					}
					c.Spec.ChartSettingsRoll.Servers = mode
					var base, now []func(*corev1.PodTemplateSpec)
					if tc.base != nil {
						base = append(base, tc.base)
					}
					now = append(now, base...)
					if tc.change != nil {
						now = append(now, tc.change)
					}
					g := chartRig(t, c, serverTemplates(t, base...), serverTemplates(t, now...), nil)
					if tc.spec != nil {
						tc.spec(g.c)
						if err := g.cl.Update(ctx, g.c); err != nil {
							t.Fatal(err)
						}
					}
					if err := g.sync(t); err != nil {
						t.Fatal(err)
					}
					st, msg := g.current(t)
					if st != "False/Drift" || !strings.Contains(msg, "3 of 3 servers") || !strings.Contains(msg, tc.values) {
						t.Fatalf("ServerPodsCurrent %s %q", st, msg)
					}
					ev := g.events()
					if mode == v1.ChartSettingsReport {
						if got := g.ended(t); len(got) != 0 || len(ev) != 0 || g.c.Status.CellLimitsRoll != nil {
							t.Fatalf("report mode ended %v, events %q, record %+v", got, ev, g.c.Status.CellLimitsRoll)
						}
						return
					}
					if got := g.ended(t); !slices.Equal(got, []string{"prod-server-1"}) {
						t.Fatalf("roll mode ended %v, want one follower", got)
					}
					if ro := g.c.Status.CellLimitsRoll; ro == nil || ro.Node != "prod-server-1" || !strings.Contains(ro.Want, "chart=sha256:") {
						t.Fatalf("record %+v", ro)
					}
					if len(ev) != 1 || !strings.Contains(ev[0], "CellLimitsRestart") || !strings.Contains(ev[0], "the chart's "+tc.values) ||
						(tc.secret != "" && strings.Contains(ev[0], tc.secret)) {
						t.Fatalf("events %q: one restart naming %s and never its value", ev, tc.values)
					}
				})
			}
		}
	}
}

// What must never start a roll: the image (swapAgent carries it), a chart
// constant, scheduling, an annotation of no setting, a fixed SB_CLUSTER_*
// the chart renders (not an extraEnv key, P1-A), a key the operator sets
// over an extraEnv one; and pods that differ only in form: the env in
// another order, a quantity written another way, a limit a LimitRange
// added, no account named. Each in roll mode, on both kinds of cell.
func TestChartSettingsNoDrift(t *testing.T) {
	cases := []struct {
		name   string
		change func(*corev1.PodTemplateSpec)
		pod    func(*corev1.Pod)
	}{
		{name: "image", change: func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)].Image = "ghcr.io/aerol-ai/aerolvm:v0.9.0"
		}},
		{name: "constant", change: func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_API_PORT", "21213") }},
		{name: "fixed SB_CLUSTER_ setting", change: func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_CLUSTER_OWNER_CACHE", "false") }},
		{name: "scheduling", change: func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.NodeSelector = map[string]string{"pool": "servers"}
		}},
		{name: "annotation", change: func(tpl *corev1.PodTemplateSpec) {
			tpl.Annotations = map[string]string{"sidecar.istio.io/inject": "false"}
		}},
		{name: "env order", pod: func(p *corev1.Pod) {
			a := &p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
			slices.Reverse(a.Env)
		}},
		{name: "quantity form", pod: func(p *corev1.Pod) {
			a := &p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
			a.Resources.Requests[corev1.ResourceMemory] = resource.MustParse("2048Mi")
			a.Resources.Requests[corev1.ResourceCPU] = resource.MustParse("1000m")
		}},
		{name: "a LimitRange's limit", pod: func(p *corev1.Pod) {
			a := &p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
			if a.Resources.Limits == nil {
				a.Resources.Limits = corev1.ResourceList{}
			}
			a.Resources.Limits[corev1.ResourceEphemeralStorage] = resource.MustParse("1Gi")
		}},
		{name: "the default account", pod: func(p *corev1.Pod) { p.Spec.ServiceAccountName = "default" }},
		{name: "an empty value", pod: func(p *corev1.Pod) {
			a := &p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
			a.Env = append(a.Env, corev1.EnvVar{Name: "SB_TOKEN_MAX_TTL"})
		}},
	}
	for _, tc := range cases {
		for _, kind := range []string{"local", "control-only"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				c := localChartCell()
				if kind != "local" {
					c = controlOnlyChartCell()
				}
				c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
				var now []func(*corev1.PodTemplateSpec)
				if tc.change != nil {
					now = append(now, tc.change)
				}
				g := chartRig(t, c, serverTemplates(t), serverTemplates(t, now...), tc.pod)
				for range 3 {
					if err := g.sync(t); err != nil {
						t.Fatal(err)
					}
				}
				if st, msg := g.current(t); st != "True/Current" || !strings.Contains(msg, "3 compared") {
					t.Fatalf("ServerPodsCurrent %s %q", st, msg)
				}
				if got := g.ended(t); len(got) != 0 {
					t.Fatalf("ended %v", got)
				}
				if st, _ := g.cond(t); st != "True/InSync" {
					t.Fatalf("CellLimitsInSync %s", st)
				}
			})
		}
	}
}

// A key the operator sets over the chart's (SB_CLUSTER_LINK_LISTEN on a
// control-only server) is the spec's, not the chart's to compare, even
// when worker.extraEnv names it.
func TestChartSettingsOperatorOwnedExtraEnvKey(t *testing.T) {
	keyed := func(v string) func(*corev1.PodTemplateSpec) {
		return func(tpl *corev1.PodTemplateSpec) {
			tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: "SB_CLUSTER_LINK_LISTEN"}
			setAgentEnv(tpl, "SB_CLUSTER_LINK_LISTEN", v)
		}
	}
	c := controlOnlyChartCell()
	c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
	g := chartRig(t, c, serverTemplates(t, keyed("0.0.0.0:1")), serverTemplates(t, keyed("0.0.0.0:2")), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.current(t); st != "True/Current" || len(g.ended(t)) != 0 {
		t.Fatalf("ServerPodsCurrent %s %q, ended %v", st, msg, g.ended(t))
	}
}

// A worker.extraEnv key taken out of the values is seen: the pod keeps
// the list it was made with.
func TestChartSettingsExtraEnvKeyRemoved(t *testing.T) {
	keyed := func(tpl *corev1.PodTemplateSpec) {
		tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: "SB_LOG_LEVEL"}
		setAgentEnv(tpl, "SB_LOG_LEVEL", "debug")
	}
	g := chartRig(t, localChartCell(), serverTemplates(t, keyed), serverTemplates(t), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.current(t); st != "False/Drift" || !strings.Contains(msg, "worker.extraEnv") {
		t.Fatalf("ServerPodsCurrent %s %q", st, msg)
	}
}

// Report mode, the default, keeps the roll as it was: a control-only
// cell's want, record and condition do not change, and a cell with its
// own servers gets no CellLimitsInSync; a cell set back from roll loses
// the one it had.
func TestChartSettingsReportKeepsTheRoll(t *testing.T) {
	change := func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }

	co := chartRig(t, controlOnlyChartCell(), serverTemplates(t), serverTemplates(t, change), nil)
	if err := co.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := co.cond(t); st != "True/InSync" || strings.Contains(msg, "chart") {
		t.Fatalf("control-only CellLimitsInSync %s %q", st, msg)
	}

	c := localChartCell()
	c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
	g := chartRig(t, c, serverTemplates(t), serverTemplates(t, change), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "False/Rolling" || g.c.Status.CellLimitsRoll == nil {
		t.Fatalf("roll mode: %s, record %+v", st, g.c.Status.CellLimitsRoll)
	}
	g.c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsReport
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("back to report: CellLimitsInSync %q, record %+v", st, g.c.Status.CellLimitsRoll)
	}
	if st, _ := g.current(t); st != "False/Drift" {
		t.Fatalf("back to report: ServerPodsCurrent %s", st)
	}
}

// On a cell with its own servers, the template sets the join settings:
// the spec's part of the roll (control-only only) must not read them as
// drift from its empty want, in either mode.
func TestChartSettingsOwnServersJoinIsNotSpecDrift(t *testing.T) {
	join := func(tpl *corev1.PodTemplateSpec) {
		setAgentEnv(tpl, envJoinTrustedProxies, "10.0.0.0/28")
		setAgentEnv(tpl, envJoinProxyHeader, "required")
	}
	for _, mode := range []string{v1.ChartSettingsReport, v1.ChartSettingsRoll} {
		c := localChartCell()
		c.Spec.ChartSettingsRoll.Servers = mode
		g := chartRig(t, c, serverTemplates(t, join), serverTemplates(t, join), nil)
		for range 3 {
			if err := g.sync(t); err != nil {
				t.Fatal(err)
			}
		}
		if got := g.ended(t); len(got) != 0 {
			t.Fatalf("%s: ended %v", mode, got)
		}
		if st, _ := g.current(t); st != "True/Current" {
			t.Fatalf("%s: ServerPodsCurrent %s", mode, st)
		}
	}
}

// While spec.podTemplatesDigest is set and is not the ConfigMap's, every
// roll holds: the chart's part, and the spec's part too (a trial cap
// change, in report mode). Equal or empty: the roll goes on.
func TestChartSettingsDigestHoldsEveryRoll(t *testing.T) {
	change := func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }
	for _, tc := range []struct {
		name   string
		digest func(*corev1.ConfigMap) string
		held   bool
	}{
		{name: "another digest", digest: func(*corev1.ConfigMap) string { return strings.Repeat("0", 64) }, held: true},
		{name: "the ConfigMap's", digest: podTemplatesDigest},
		{name: "none", digest: func(*corev1.ConfigMap) string { return "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := localChartCell()
			c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
			now := serverTemplates(t, change)
			c.Spec.PodTemplatesDigest = tc.digest(now)
			g := chartRig(t, c, serverTemplates(t), now, nil)
			if err := g.sync(t); err != nil {
				t.Fatal(err)
			}
			got := g.ended(t)
			st, msg := g.cond(t)
			cur, _ := g.current(t)
			if tc.held {
				if len(got) != 0 || st != "False/Waiting" || !strings.Contains(msg, "spec.podTemplatesDigest") || cur != "False/TemplatesNotCurrent" {
					t.Fatalf("held: ended %v, CellLimitsInSync %s %q, ServerPodsCurrent %s", got, st, msg, cur)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("not held: ended %v", got)
			}
		})
	}

	// The spec's part, in report mode: a trial's cap change waits too.
	c := trialCluster()
	c.Spec.PodTemplatesDigest = strings.Repeat("0", 64)
	g := newCellRig(t, c, templates(t), server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-1", trialEnv("40", "2")...))
	g.r.Templates = "aerolvm-pod-templates"
	g.api.members = voters("prod-server-0", "prod-server-0")
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if uid := g.podUID(t, "prod-server-0"); uid != "pod-1" {
		t.Fatalf("a cap change ended the pod while the templates are not the spec's: %q", uid)
	}
	if st, msg := g.cond(t); st != "False/Waiting" || !strings.Contains(msg, "spec.podTemplatesDigest") {
		t.Fatalf("CellLimitsInSync %s %q", st, msg)
	}

	// Held with nothing to roll: not True either, in roll mode.
	c = localChartCell()
	c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
	c.Spec.PodTemplatesDigest = strings.Repeat("0", 64)
	g = chartRig(t, c, serverTemplates(t), serverTemplates(t), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "False/Waiting" {
		t.Fatalf("held and in sync: CellLimitsInSync %s, want Waiting", st)
	}
}

// An old CRD drops both new fields: the cell is then in report mode with
// no digest check, which rolls nothing and holds nothing.
func TestChartSettingsOldCRDFallsBackToReport(t *testing.T) {
	c := localChartCell()
	c.Spec.ChartSettingsRoll = v1.ChartSettingsRollSpec{}
	c.Spec.PodTemplatesDigest = ""
	g := chartRig(t, c, serverTemplates(t), serverTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := g.ended(t); len(got) != 0 {
		t.Fatalf("ended %v", got)
	}
	if st, _ := g.current(t); st != "False/Drift" {
		t.Fatalf("ServerPodsCurrent %s", st)
	}
}

// A server that does not serve goes first: it is down anyway, and a roll
// that picked a serving one would wait for it for ever. For the chart's
// settings and for the spec's (a link endpoints change).
func TestChartSettingsBrokenServerFirst(t *testing.T) {
	broken := func(g *cellRig) {
		t.Helper()
		var n v1.AerolNode
		if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-2"}, &n); err != nil {
			t.Fatal(err)
		}
		n.Status.State = v1.StatePending
		if err := g.cl.Status().Update(context.Background(), &n); err != nil {
			t.Fatal(err)
		}
	}
	c := localChartCell()
	c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
	g := chartRig(t, c, serverTemplates(t), serverTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }), nil)
	broken(g)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := g.ended(t); !slices.Equal(got, []string{"prod-server-2"}) {
		t.Fatalf("chart: ended %v, want the one that does not serve", got)
	}

	co := controlOnlyChartCell()
	g = chartRig(t, co, serverTemplates(t), serverTemplates(t), nil)
	broken(g)
	g.c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"link-b.cell-1.example:443"}
	if err := g.cl.Update(context.Background(), g.c); err != nil {
		t.Fatal(err)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := g.ended(t); !slices.Equal(got, []string{"prod-server-2"}) {
		t.Fatalf("spec: ended %v, want the one that does not serve", got)
	}
}

// A pod made again that still differs (a webhook writes the old value
// back) is not ended again for the same chart: Stuck, one Warning.
func TestChartSettingsStuck(t *testing.T) {
	ctx := context.Background()
	c := localChartCell()
	c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
	made := serverTemplates(t)
	g := chartRig(t, c, made, serverTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := g.ended(t); !slices.Equal(got, []string{"prod-server-1"}) {
		t.Fatalf("ended %v", got)
	}
	g.events()
	if err := g.cl.Create(ctx, chartPod(t, c, made, "prod-server-1", "pod-1b")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
	}
	if got := g.ended(t); len(got) != 0 {
		t.Fatalf("a remade pod that still differs was ended again: %v", got)
	}
	if st, _ := g.cond(t); st != "False/Stuck" {
		t.Fatalf("CellLimitsInSync %s", st)
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "CellLimitsStuck") {
		t.Fatalf("events %q", ev)
	}
}

// No template to compare with: nothing reads as drift, nothing ends, and
// the condition says why.
func TestChartSettingsNoTemplates(t *testing.T) {
	for _, tc := range []struct {
		name string
		rig  func(g *cellRig)
		want string
	}{
		{name: "no templates flag", rig: func(g *cellRig) { g.r.Templates = "" }, want: "reads no pod templates"},
		{name: "no ConfigMap", rig: func(g *cellRig) { g.r.Templates = "missing" }, want: "could not be read"},
		{name: "does not parse", rig: func(g *cellRig) {
			var cm corev1.ConfigMap
			if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "aerolvm-pod-templates"}, &cm); err != nil {
				t.Fatal(err)
			}
			cm.Data[TemplateServer] = "spec: {containers: [{name: x}]}"
			if err := g.cl.Update(context.Background(), &cm); err != nil {
				t.Fatal(err)
			}
		}, want: "does not parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := localChartCell()
			c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
			g := chartRig(t, c, serverTemplates(t), serverTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }), nil)
			tc.rig(g)
			if err := g.sync(t); err != nil {
				t.Fatal(err)
			}
			if st, msg := g.current(t); st != "Unknown/TemplatesNotRead" || !strings.Contains(msg, tc.want) {
				t.Fatalf("ServerPodsCurrent %s %q", st, msg)
			}
			if got := g.ended(t); len(got) != 0 {
				t.Fatalf("ended %v", got)
			}
		})
	}
}

// A server held for maintenance is not compared.
func TestChartSettingsSkipsMaintenance(t *testing.T) {
	c := localChartCell()
	g := chartRig(t, c, serverTemplates(t), serverTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }),
		func(p *corev1.Pod) { p.Labels[v1.AnnotationMaintenance] = "true" })
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.current(t); st != "True/Current" || !strings.Contains(msg, "0 compared") {
		t.Fatalf("ServerPodsCurrent %s %q", st, msg)
	}
}

// No listed field depends on what makes one pod differ from another made
// from the same template: bootstrap, the join CA, the log claim, the
// version. Otherwise the comparison (which stamps with its own inputs)
// would read those as drift.
func TestChartSettingsStampInputs(t *testing.T) {
	c := localChartCell()
	cm := serverTemplates(t, func(tpl *corev1.PodTemplateSpec) {
		tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: "SB_LOG_LEVEL"}
		for name, v := range map[string]string{"SB_LOG_LEVEL": "debug", envJoinTrustedProxies: "10.0.0.0/28", "SB_TOKEN_MAX_TTL": "1h",
			"SB_IDENTITY_ISSUER_URL": "https://issuer.example", "SB_AUDIT_EXPORT_S3_BUCKET": "audit", "SB_AGENT_SANDBOX_API": "true",
			"SB_CONTAINER_RUNTIME": "gvisor", "SB_EXPOSE_TCP": "true"} {
			setAgentEnv(tpl, name, v)
		}
		tpl.Spec.Volumes = append(tpl.Spec.Volumes, corev1.Volume{Name: "identity-file", VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "ids"}}}})
	})
	tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(in StampInput) *corev1.Pod {
		in.Cluster, in.Node, in.Namespace, in.PVC = c, server("prod-server-0", v1.StateServing), testNS, PVCName("prod-server-0")
		if in.JoinURL == "" && !in.Bootstrap {
			in.JoinURL, in.JoinCA = testJoinURL, testJoinCA
		}
		p, err := Stamp(*tpl.DeepCopy(), in)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ref := stamp(StampInput{Version: "v0.7.2"})
	keys := extraEnvKeys(tpl.Annotations)
	for _, in := range []StampInput{{Version: "v0.8.3"}, {Version: "v0.7.2", Bootstrap: true}, {Version: "v0.7.2", JoinCA: []byte("another CA"), JoinURL: "https://join.other.example"},
		{Version: "v0.7.2", LogPVC: "log-prod-server-0"}} {
		p := stamp(in)
		for _, s := range serverChartSettings {
			if a, b := settingFields(s, &ref.Spec, keys), settingFields(s, &p.Spec, keys); fmt.Sprint(a) != fmt.Sprint(b) {
				t.Fatalf("%s depends on %+v: %v vs %v", s.values, in, a, b)
			}
		}
	}
}

// The digest is pinned: the chart computes the same from the same strings
// (aerolvm.podTemplatesDigest), and a change of its form would hold every
// cell's rolls. Worked out apart: printf 'server:%s\ngateway:%s\nworker:%s\n'
// with each sha256 of "a\n", "b\n", "c\n", then sha256 of that.
func TestPodTemplatesDigestPinned(t *testing.T) {
	cm := &corev1.ConfigMap{Data: map[string]string{TemplateServer: "a\n", TemplateGateway: "b\n", TemplateWorker: "c\n"}}
	if got := podTemplatesDigest(cm); got != pinnedTemplatesDigest {
		t.Fatalf("digest %s, want %s", got, pinnedTemplatesDigest)
	}
	cm.Data[TemplateServer] = "a\n\n"
	if podTemplatesDigest(cm) == pinnedTemplatesDigest {
		t.Fatal("one more newline did not change the digest")
	}
}

// The normalized forms of each kind of field.
func TestSettingFieldsForms(t *testing.T) {
	spec := &corev1.PodSpec{ServiceAccountName: "", Containers: []corev1.Container{{Name: AgentContainer, Env: []corev1.EnvVar{
		{Name: "A", Value: "1"}, {Name: "A", Value: "2"},
		{Name: "B", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k"}}},
		{Name: "C", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "m"}, Key: "k"}}},
		{Name: "D", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}},
		{Name: "E", ValueFrom: &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{ContainerName: "agent", Resource: "limits.cpu"}}},
		{Name: "F", ValueFrom: &corev1.EnvVarSource{}},
		{Name: "G", Value: "x"}, {Name: "G", Value: ""},
	}}}, Volumes: []corev1.Volume{
		{Name: "v1", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "s"}}},
		{Name: "v2", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "c"}}},
		{Name: "v3", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/p"}}},
		{Name: "v4", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "v5", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{}}},
		{Name: "v6", VolumeSource: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{}}},
	}}
	got := settingFields(chartSetting{env: []string{"A", "B", "C", "D", "E", "F", "G"}, volumes: []string{"v1", "v2", "v3", "v4", "v5", "v6"}, account: true}, spec, nil)
	want := map[string]string{"env:A": "2", "env:B": "secret:s/k", "env:C": "configmap:m/k", "env:D": "field:status.podIP",
		"env:E": "resource:agent/limits.cpu", "env:F": "(from a reference)", "vol:v1": "secret:s", "vol:v2": "pvc:c",
		"vol:v3": "hostPath:/p", "vol:v4": "emptyDir", "vol:v5": "projected", "vol:v6": "other", "sa": "default"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("fields\n got %v\nwant %v", got, want)
	}
	if got := settingFields(chartSetting{env: []string{"A"}}, &corev1.PodSpec{}, nil); len(got) != 0 {
		t.Fatalf("no agent: %v", got)
	}
	if got := extraEnvKeys(map[string]string{AnnotationExtraEnvKeys: "B, A,,B"}, nil, map[string]string{AnnotationExtraEnvKeys: "C"}); !slices.Equal(got, []string{"A", "B", "C"}) {
		t.Fatalf("keys %v", got)
	}
	if got := limitsWords("SB_CLUSTER_TRIAL=true,chart=sha256:ab"); got != "SB_CLUSTER_TRIAL=true,the chart's settings sha256:ab" {
		t.Fatalf("words %q", got)
	}
	if got := limitsWords("chart=differs"); got != "other chart settings" {
		t.Fatalf("words %q", got)
	}
	logged := &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: RaftLogVolume}, {Name: RaftLogVolume,
		VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "log-prod-server-0"}}}}}}
	if got := podClaim(logged, RaftLogVolume); got != "log-prod-server-0" {
		t.Fatalf("claim %q", got)
	}
	if got := podClaim(&corev1.Pod{}, RaftLogVolume); got != "" {
		t.Fatalf("no claim %q", got)
	}
}

// A pod that would not stamp is not compared, and says why.
func TestChartSettingsStampFails(t *testing.T) {
	tpl, err := ParsePodTemplate(serverTemplates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	sc := &roleChart{ok: true, tpl: tpl}
	c := localChartCell()
	n := server("prod-server-0", v1.StateServing)
	n.Spec.Role = "nope"
	if _, why := sc.drift(c, n, &corev1.Pod{}, false); !strings.Contains(why, "would not stamp") {
		t.Fatalf("a node of no role stamped: %q", why)
	}
	g := chartRig(t, c, serverTemplates(t), serverTemplates(t), nil)
	g.r.reportServerChart(g.c, &roleChart{ok: true}, 3, 2, nil, "prod-server-2: a pod made now would not stamp")
	if st, msg := g.current(t); st != "Unknown/TemplatesNotRead" || !strings.Contains(msg, "would not stamp") {
		t.Fatalf("ServerPodsCurrent %s %q", st, msg)
	}
	g.r.reportServerChart(g.c, &roleChart{ok: true}, 0, 0, nil, "")
	if st, _ := g.current(t); st != "" {
		t.Fatalf("no servers: %s", st)
	}
}

// A server whose pod has no SB_CONTAINER_RUNTIME at all (made before the
// chart gave servers one) is named with what that means, in plain words;
// one that has another value is not.
func TestChartSettingsMissingVariableIsSaid(t *testing.T) {
	runtime := func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_CONTAINER_RUNTIME", "gvisor") }
	g := chartRig(t, localChartCell(), serverTemplates(t), serverTemplates(t, runtime), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.current(t); st != "False/Drift" || !strings.Contains(msg, "SB_CONTAINER_RUNTIME missing: a create that names no runtime") {
		t.Fatalf("ServerPodsCurrent %s %q", st, msg)
	}
	g = chartRig(t, localChartCell(), serverTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_CONTAINER_RUNTIME", "runc") }), serverTemplates(t, runtime), nil)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.current(t); st != "False/Drift" || strings.Contains(msg, "missing") {
		t.Fatalf("another value: ServerPodsCurrent %s %q", st, msg)
	}
}

// serverFieldTable is every field each setting on list S compares, written
// out here on purpose, not read from the list: a field dropped from the
// list is still here, changes alone, and fails TestChartSettingsEveryFieldCounts
// (review of #2821, P3-1). "env:NAME", "vol:NAME", "sa" (the account),
// "res:requests.cpu" (the role's spec resources), "extraEnv" (a key the
// chart lists).
var serverFieldTable = map[string][]string{
	"cluster.servers.resources": {"res:requests.cpu", "res:requests.memory", "res:limits.cpu", "res:limits.memory"},
	"worker.extraEnv":           {"extraEnv"},
	"cluster.join":              {"env:SB_CLUSTER_JOIN_TRUSTED_PROXIES", "env:SB_CLUSTER_JOIN_PROXY_HEADER"},
	"identity":                  {"env:SB_IDENTITY_ENABLED", "env:SB_TOKEN_MAX_TTL", "env:SB_IDENTITY_FILE", "vol:identity-file"},
	"cloudIdentity":             {"env:SB_IDENTITY_ISSUER_URL", "env:SB_IDENTITY_ISSUER_BUCKET", "env:SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"},
	"audit": {"env:SB_AUDIT_WITNESS_BACKEND", "env:SB_AUDIT_WITNESS_S3_BUCKET", "env:SB_AUDIT_WITNESS_S3_PREFIX", "env:SB_AUDIT_WITNESS_S3_REGION",
		"env:SB_AUDIT_WITNESS_S3_ENDPOINT", "env:SB_AUDIT_WITNESS_S3_PATH_STYLE", "env:SB_AUDIT_EXPORT_BACKEND", "env:SB_AUDIT_EXPORT_S3_BUCKET",
		"env:SB_AUDIT_EXPORT_S3_PREFIX", "env:SB_AUDIT_EXPORT_S3_REGION", "env:SB_AUDIT_EXPORT_S3_ENDPOINT", "env:SB_AUDIT_EXPORT_S3_PATH_STYLE",
		"env:SB_SECRET_AUDIT_EXPORT_URL", "env:SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", "env:AWS_ACCESS_KEY_ID", "env:AWS_SECRET_ACCESS_KEY",
		"env:AWS_CA_BUNDLE", "env:SB_MOVE_CARRIES_AUDIT_RECORDS", "vol:aws-ca", "sa"},
	"cluster.agentSandboxAPI": {"env:SB_AGENT_SANDBOX_API", "env:SB_AGENT_SANDBOX_API_NAMESPACES"},
	"worker.defaultRuntime":   {"env:SB_CONTAINER_RUNTIME"},
	"edge.exposeTCP":          {"env:SB_EXPOSE_TCP", "env:SB_TCP_PUBLIC_URL"},
}

// listFields are the fields setting s names, in the table's form.
func listFields(s chartSetting) []string {
	var out []string
	for _, e := range s.env {
		out = append(out, "env:"+e)
	}
	for _, v := range s.volumes {
		out = append(out, "vol:"+v)
	}
	if s.account {
		out = append(out, "sa")
	}
	if s.resources {
		out = append(out, "res:requests.cpu", "res:requests.memory", "res:limits.cpu", "res:limits.memory")
	}
	for _, name := range s.containers {
		out = append(out, "ctr:"+name+"/requests.cpu", "ctr:"+name+"/requests.memory", "ctr:"+name+"/limits.cpu", "ctr:"+name+"/limits.memory")
	}
	if s.extraEnv {
		out = append(out, "extraEnv")
	}
	return out
}

// setField sets one table field to value v (1 or 2) in a template, or in
// the spec resources res points at.
func setField(t *testing.T, field string, tpl *corev1.PodTemplateSpec, res *corev1.ResourceRequirements, v int) {
	t.Helper()
	kind, name, _ := strings.Cut(field, ":")
	switch kind {
	case "env":
		setAgentEnv(tpl, name, fmt.Sprintf("10.%d.0.0/24", v))
	case "extraEnv":
		tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: "SB_LOG_LEVEL"}
		setAgentEnv(tpl, "SB_LOG_LEVEL", fmt.Sprint(v))
	case "vol":
		tpl.Spec.Volumes = append(tpl.Spec.Volumes, corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: fmt.Sprint("cm-", v)}}}})
	case "sa":
		tpl.Spec.ServiceAccountName = fmt.Sprint("account-", v)
	case "ctr":
		container, rest, _ := strings.Cut(name, "/")
		i := containerIndex(tpl.Spec.Containers, container)
		if i < 0 {
			t.Fatalf("field %q: no container %s", field, container)
		}
		setField(t, "res:"+rest, tpl, &tpl.Spec.Containers[i].Resources, v)
	case "res":
		which, rname, _ := strings.Cut(name, ".")
		list := &res.Requests
		if which == "limits" {
			list = &res.Limits
		}
		if *list == nil {
			*list = corev1.ResourceList{}
		}
		(*list)[corev1.ResourceName(rname)] = resource.MustParse(fmt.Sprint(v))
	default:
		t.Fatalf("field %q", field)
	}
}

// Every field of every setting on list S counts: each one in the table,
// changed alone, is drift on its setting and no other; and every field the
// list names has its row, so a field added to the list needs one (review
// of #2821, P3-1).
func TestChartSettingsEveryFieldCounts(t *testing.T) {
	base, err := ParsePodTemplate(serverTemplates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	n := server("prod-server-0", v1.StateServing)
	if len(serverFieldTable) != len(serverChartSettings) {
		t.Fatalf("the table has %d settings, the list %d", len(serverFieldTable), len(serverChartSettings))
	}
	for _, s := range serverChartSettings {
		fields, ok := serverFieldTable[s.values]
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
			c0, c1 := localChartCell(), localChartCell()
			setField(t, f, made, &c0.Spec.Servers.Resources, 1)
			setField(t, f, now, &c1.Spec.Servers.Resources, 2)
			pod, err := Stamp(*made, StampInput{Cluster: c0, Node: n, Namespace: testNS, Version: c0.Spec.Version, PVC: PVCName(n.Name),
				JoinURL: testJoinURL, JoinCA: testJoinCA})
			if err != nil {
				t.Fatal(err)
			}
			d, why := (&roleChart{tpl: *now, ok: true}).drift(c1, n, pod, false)
			if why != "" || !slices.Equal(d.settings, []string{s.values}) {
				t.Errorf("%s, %s changed alone: drift %v %q", s.values, f, d.settings, why)
			}
		}
	}
}

// A key the operator sets from the spec is the spec's to roll, not the
// chart's, even when worker.extraEnv lists it: a pod made under the old
// spec value really differs from one made now, and still no chart setting
// drifts (review of #2821, P3-2: ownedByOperator).
func TestChartSettingsOperatorSetKeyFromAnOldSpec(t *testing.T) {
	keyed := func(tpl *corev1.PodTemplateSpec) {
		tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: envLinkEndpoints}
		setAgentEnv(tpl, envLinkEndpoints, "from-the-values.example:443")
	}
	cm := serverTemplates(t, keyed)
	tpl, err := ParsePodTemplate(cm.Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	old := controlOnlyChartCell()
	old.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"link-a.cell-1.example:443"}
	pod := chartPod(t, old, cm, "prod-server-1", "pod-1")
	now := controlOnlyChartCell()
	now.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"link-b.cell-1.example:443"}
	if podEnv(pod, []string{envLinkEndpoints})[envLinkEndpoints] != "link-a.cell-1.example:443" {
		t.Fatalf("the pod was not made with the old spec's value: %v", podEnv(pod, []string{envLinkEndpoints}))
	}
	d, why := (&roleChart{tpl: tpl, ok: true}).drift(now, server("prod-server-1", v1.StateServing), pod, false)
	if why != "" || len(d.settings) != 0 {
		t.Fatalf("an operator-set key read as the chart's: drift %v %q", d.settings, why)
	}
}

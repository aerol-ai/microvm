package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

var chartGateways = []string{"prod-gateway-a", "prod-gateway-b", "prod-gateway-c"}

// gatewayTemplates is templates(t) with the gateway template edited; it
// has an edge container, as the chart's with edge.enabled.
func gatewayTemplates(t *testing.T, edits ...func(*corev1.PodTemplateSpec)) *corev1.ConfigMap {
	t.Helper()
	cm := templates(t)
	tpl, err := ParsePodTemplate(cm.Data[TemplateGateway])
	if err != nil {
		t.Fatal(err)
	}
	tpl.Spec.Containers = append(tpl.Spec.Containers, corev1.Container{Name: "edge", Image: "ghcr.io/aerol-ai/aerolvm-edge:v0.7.1",
		Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m")}}})
	setAgentEnv(&tpl, "SB_ENABLE_CADDY", "true")
	for _, e := range edits {
		e(&tpl)
	}
	raw, err := yaml.Marshal(tpl)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data[TemplateGateway] = string(raw)
	return cm
}

func gatewayNode(name, state string, born time.Time) *v1.AerolNode {
	n := node(name, v1.RoleGateway, "", "z-a")
	n.Labels = map[string]string{LabelCluster: "prod", LabelComponent: v1.RoleGateway}
	n.Status.State = state
	n.CreationTimestamp = metav1.NewTime(born)
	return n
}

// gatewayPod is gateway name's pod as the node controller makes it from cm.
func gatewayPod(t *testing.T, c *v1.AerolCluster, cm *corev1.ConfigMap, name, uid string) *corev1.Pod {
	t.Helper()
	tpl, err := ParsePodTemplate(cm.Data[TemplateGateway])
	if err != nil {
		t.Fatal(err)
	}
	pod, err := Stamp(tpl, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: gatewayNode(name, v1.StateServing, time.Time{}), Namespace: testNS, Version: c.Spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	pod = pod.DeepCopy()
	pod.Name, pod.Namespace, pod.UID = name, testNS, types.UID(uid)
	return pod
}

var gatewayBorn = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// settingsGatewayRig is a cell with three serving gateways made from made, the
// operator reading now, the clock at gatewayBorn plus a week.
func settingsGatewayRig(t *testing.T, c *v1.AerolCluster, made, now *corev1.ConfigMap) *cellRig {
	t.Helper()
	objs := []client.Object{now}
	for i, n := range chartGateways {
		objs = append(objs, gatewayNode(n, v1.StateServing, gatewayBorn), gatewayPod(t, c, made, n, fmt.Sprintf("gw-%d", i)))
	}
	g := newCellRig(t, c, objs...)
	g.r.Templates = now.Name
	clock := gatewayBorn.Add(7 * 24 * time.Hour)
	g.r.Now = func() time.Time { return clock }
	return g
}

func (g *cellRig) gatewayNodes(t *testing.T) []v1.AerolNode {
	t.Helper()
	var list v1.AerolNodeList
	if err := g.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	var out []v1.AerolNode
	for _, n := range list.Items {
		if n.Spec.Role == v1.RoleGateway {
			out = append(out, n)
		}
	}
	return out
}

func (g *cellRig) syncGateways(t *testing.T) {
	t.Helper()
	var list v1.AerolNodeList
	if err := g.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	if err := g.r.syncGatewaySettings(context.Background(), g.c, list.Items, true); err != nil {
		t.Fatal(err)
	}
}

func (g *cellRig) gatewayCond(t *testing.T) (string, string) {
	t.Helper()
	cond := meta.FindStatusCondition(g.c.Status.Conditions, CondGatewayPodsCurrent)
	if cond == nil {
		return "", ""
	}
	return string(cond.Status) + "/" + cond.Reason, cond.Message
}

// marked names the gateways with annotation key set.
func (g *cellRig) marked(t *testing.T, key string) []string {
	t.Helper()
	var out []string
	for _, n := range g.gatewayNodes(t) {
		if n.Annotations[key] != "" {
			out = append(out, n.Name)
		}
	}
	return out
}

func gatewayCases() []chartCase {
	env := func(name, value string) func(*corev1.PodTemplateSpec) {
		return func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, name, value) }
	}
	return []chartCase{
		{values: "cluster.gateways.resources, edge.resources", change: func(tpl *corev1.PodTemplateSpec) {
			e := &tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, "edge")]
			e.Resources.Limits[corev1.ResourceCPU] = resource.MustParse("1")
		}},
		{values: "edge.enabled", change: env("SB_ENABLE_CADDY", "false")},
		{values: "edge.domain, edge.exposeTCP, edge.existingTLSSecret", base: env("SB_DOMAIN", "a.example"), change: env("SB_DOMAIN", "b.example"), secret: "b.example"},
		{values: "worker.extraEnv", base: func(tpl *corev1.PodTemplateSpec) {
			tpl.Annotations = map[string]string{AnnotationExtraEnvKeys: "SB_LOG_LEVEL"}
			setAgentEnv(tpl, "SB_LOG_LEVEL", "info")
		}, change: env("SB_LOG_LEVEL", "debug"), secret: "debug"},
		{values: "identity", base: env("SB_TOKEN_MAX_TTL", "1h"), change: env("SB_TOKEN_MAX_TTL", "2h")},
		{values: "cloudIdentity", change: env("SB_IDENTITY_ISSUER_URL", "https://issuer-b.example"), secret: "issuer-b"},
		{values: "audit", change: env("SB_AUDIT_EXPORT_S3_BUCKET", "audit-b"), secret: "audit-b"},
		{values: "cluster.agentSandboxAPI", change: env("SB_AGENT_SANDBOX_API", "true")},
		{values: "cluster.orchestrator.remote.proxy", change: env("HTTPS_PROXY", "http://proxy-b.example:3128"), secret: "proxy-b"},
		{values: "cluster.orchestrator.remote.gatewayRootPin", change: env("SB_GATEWAY_ROOT_FILE", "/etc/aerolvm/gateway-root/roots")},
		{values: "worker.defaultRuntime", base: env("SB_CONTAINER_RUNTIME", "gvisor"), change: env("SB_CONTAINER_RUNTIME", "runc"), secret: "runc"},
	}
}

// Every setting on list G has a case below (T-lists).
func TestGatewaySettingsListHasACaseEach(t *testing.T) {
	var list, cases []string
	for _, s := range gatewayChartSettings {
		list = append(list, s.values)
	}
	for _, c := range gatewayCases() {
		cases = append(cases, c.values)
	}
	if !slices.Equal(list, cases) {
		t.Fatalf("list %v, cases %v: each setting needs its case", list, cases)
	}
}

// Each setting's change: reported in report mode with nothing marked; in
// roll mode one gateway is marked to be replaced, the record written and
// the event naming the value, never its new value. The edge on or off is
// structural: reported, never replaced for.
func TestGatewaySettingsEachSetting(t *testing.T) {
	for _, tc := range gatewayCases() {
		for _, mode := range []string{v1.ChartSettingsReport, v1.ChartSettingsRoll} {
			t.Run(tc.values+"/"+mode, func(t *testing.T) {
				c := testCluster()
				c.Spec.ChartSettingsRoll.Gateways = mode
				var base, now []func(*corev1.PodTemplateSpec)
				if tc.base != nil {
					base = append(base, tc.base)
				}
				now = append(append(now, base...), tc.change)
				g := settingsGatewayRig(t, c, gatewayTemplates(t, base...), gatewayTemplates(t, now...))
				g.syncGateways(t)
				st, msg := g.gatewayCond(t)
				got, ev := g.marked(t, AnnotationReplace), g.events()
				structural := tc.values == "edge.enabled"
				// Report: the gateways and settings that differ; a
				// replace: the gateway replaced and its settings.
				if !strings.Contains(msg, tc.values) || ((mode == v1.ChartSettingsReport || structural) && !strings.Contains(msg, "3 of 3 gateways")) {
					t.Fatalf("GatewayPodsCurrent %s %q", st, msg)
				}
				switch {
				case mode == v1.ChartSettingsReport || structural:
					if len(got) != 0 || len(ev) != 0 || st != "False/Drift" {
						t.Fatalf("marked %v, events %q, condition %s", got, ev, st)
					}
					if structural && !strings.Contains(msg, "reaches new gateways only") {
						t.Fatalf("structural not said: %q", msg)
					}
				default:
					if len(got) != 1 || st != "False/Replacing" || len(ev) != 1 || !strings.Contains(ev[0], "GatewaySettingsReplace") ||
						(tc.secret != "" && strings.Contains(ev[0], tc.secret)) {
						t.Fatalf("marked %v, condition %s, events %q", got, st, ev)
					}
					rec, err := g.r.gatewayRollRecord(context.Background(), g.c)
					if err != nil || rec.node != got[0] || rec.want == "" || !rec.at.Equal(g.r.now().Truncate(time.Second)) {
						t.Fatalf("record %+v %v", rec, err)
					}
				}
			})
		}
	}
}

// What never starts a replace: the image, a constant; and no gateways at
// all removes the condition.
func TestGatewaySettingsNoDrift(t *testing.T) {
	for name, change := range map[string]func(*corev1.PodTemplateSpec){
		"image":    func(tpl *corev1.PodTemplateSpec) { tpl.Spec.Containers[0].Image = "ghcr.io/aerol-ai/aerolvm:v0.9.0" },
		"constant": func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_API_PORT", "21213") },
	} {
		c := testCluster()
		c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
		g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, change))
		g.syncGateways(t)
		if st, msg := g.gatewayCond(t); st != "True/Current" || !strings.Contains(msg, "3 compared") || len(g.marked(t, AnnotationReplace)) != 0 {
			t.Fatalf("%s: %s %q", name, st, msg)
		}
	}
	g := newCellRig(t, testCluster())
	meta.SetStatusCondition(&g.c.Status.Conditions, metav1.Condition{Type: CondGatewayPodsCurrent, Status: metav1.ConditionTrue, Reason: "Current", Message: "x"})
	if err := g.r.syncGatewaySettings(context.Background(), g.c, nil, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.gatewayCond(t); st != "" {
		t.Fatalf("no gateways: %s", st)
	}
}

// Make before break: the marked gateway is not live, so ensureGateways
// makes a new one first and never takes the marked one as a surplus; the
// marked one goes only once the new one serves, and then no third is made.
func TestGatewayReplaceMakesTheNewOneFirst(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	made, now := gatewayTemplates(t), gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") })
	g := settingsGatewayRig(t, c, made, now)
	g.syncGateways(t)
	old := g.marked(t, AnnotationReplace)
	if len(old) != 1 {
		t.Fatalf("marked %v", old)
	}
	markedAt := g.r.now()
	// The replacement takes ten minutes to serve: the cap must count from
	// then, not from the mark.
	moved := markedAt.Add(10 * time.Minute)
	g.r.Now = func() time.Time { return moved }
	for range 2 {
		if err := g.r.ensureGateways(ctx, g.c, g.gatewayNodes(t)); err != nil {
			t.Fatal(err)
		}
	}
	gws := g.gatewayNodes(t)
	if len(gws) != 4 || len(g.marked(t, v1.AnnotationDecommission)) != 0 {
		t.Fatalf("after ensureGateways: %d gateways, leaving %v", len(gws), g.marked(t, v1.AnnotationDecommission))
	}
	var fresh string
	for _, n := range gws {
		if !slices.Contains(chartGateways, n.Name) {
			fresh = n.Name
		}
	}
	// Not serving yet: the old one stays.
	g.syncGateways(t)
	if st, msg := g.gatewayCond(t); st != "False/Replacing" || !strings.Contains(msg, "waiting for "+fresh+" to serve") || len(g.marked(t, v1.AnnotationDecommission)) != 0 {
		t.Fatalf("replacement not serving: %s %q", st, msg)
	}
	var n v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: fresh}, &n); err != nil {
		t.Fatal(err)
	}
	n.Status.State = v1.StateServing
	if err := g.cl.Status().Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Create(ctx, gatewayPod(t, c, now, fresh, "gw-new")); err != nil {
		t.Fatal(err)
	}
	// It serves: the old one waits gatewaySettle (60 s) first, for load
	// balancers to send to the new one.
	g.syncGateways(t)
	servedAt := g.r.now()
	if st, msg := g.gatewayCond(t); st != "False/Replacing" || !strings.Contains(msg, "after 1m0s for load balancers") || len(g.marked(t, v1.AnnotationDecommission)) != 0 {
		t.Fatalf("settling: %s %q, leaving %v", st, msg, g.marked(t, v1.AnnotationDecommission))
	}
	later := servedAt.Add(30 * time.Second)
	g.r.Now = func() time.Time { return later }
	g.syncGateways(t)
	if len(g.marked(t, v1.AnnotationDecommission)) != 0 {
		t.Fatal("the old gateway went before the settle time")
	}
	later = servedAt.Add(61 * time.Second)
	g.syncGateways(t)
	if got := g.marked(t, v1.AnnotationDecommission); !slices.Equal(got, old) {
		t.Fatalf("leaving %v, want the replaced %v", got, old)
	}
	// The cap counts from when the replacement served, not from the mark;
	// the loop guard counts from the mark.
	if rec, err := g.r.gatewayRollRecord(ctx, g.c); err != nil || !rec.at.Equal(servedAt) || !rec.serving.Equal(servedAt) || !rec.marked.Equal(markedAt) || servedAt.Equal(markedAt) {
		t.Fatalf("record %+v %v, want at and serving %s, marked %s", rec, err, servedAt, markedAt)
	}
	if err := g.r.ensureGateways(ctx, g.c, g.gatewayNodes(t)); err != nil {
		t.Fatal(err)
	}
	if got := len(g.gatewayNodes(t)); got != 4 {
		t.Fatalf("%d gateways after the old one leaves: no third replacement, want 4 until it is removed", got)
	}
}

// At most one replace per gatewayReplaceEvery, from the record; under 1 h
// counts as 1 h.
func TestGatewayReplaceCap(t *testing.T) {
	ctx := context.Background()
	change := func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }
	for _, tc := range []struct {
		name  string
		since time.Duration
		every *metav1.Duration
		acts  bool
	}{
		{name: "an hour ago", since: time.Hour},
		{name: "73 hours ago", since: 73 * time.Hour, acts: true},
		{name: "30 minutes ago, every 10 minutes (1 h)", since: 30 * time.Minute, every: &metav1.Duration{Duration: 10 * time.Minute}},
		{name: "2 hours ago, every 10 minutes (1 h)", since: 2 * time.Hour, every: &metav1.Duration{Duration: 10 * time.Minute}, acts: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
			c.Spec.ChartSettingsRoll.GatewayReplaceEvery = tc.every
			g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, change))
			if err := g.r.writeGatewayRollRecord(ctx, g.c, gatewayRollRecord{node: "prod-gateway-x", at: g.r.now().Add(-tc.since), want: "chart=sha256:other"}); err != nil {
				t.Fatal(err)
			}
			g.syncGateways(t)
			st, msg := g.gatewayCond(t)
			if acts := len(g.marked(t, AnnotationReplace)) == 1; acts != tc.acts {
				t.Fatalf("replaced %v, want %v: %s %q", acts, tc.acts, st, msg)
			}
			if !tc.acts && (st != "False/Waiting" || !strings.Contains(msg, "at most one replace per")) {
				t.Fatalf("condition %s %q", st, msg)
			}
		})
	}
}

// A gateway made after the last replace for the same settings that still
// differs is not replaced again for them: Stuck, one Warning.
func TestGatewayReplaceStuck(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	made := gatewayTemplates(t)
	g := settingsGatewayRig(t, c, made, gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }))
	g.syncGateways(t)
	rec, err := g.r.gatewayRollRecord(ctx, g.c)
	if err != nil || rec.node == "" {
		t.Fatalf("record %+v %v", rec, err)
	}
	// The replaced one is gone; its replacement, made after, still runs the
	// old value (a webhook wrote it back).
	var old v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: rec.node}, &old); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Delete(ctx, &old); err != nil {
		t.Fatal(err)
	}
	fresh := gatewayNode("prod-gateway-d", v1.StateServing, rec.at.Add(time.Minute))
	if err := g.cl.Create(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	fresh.Status.State = v1.StateServing
	if err := g.cl.Status().Update(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Create(ctx, gatewayPod(t, c, made, "prod-gateway-d", "gw-d")); err != nil {
		t.Fatal(err)
	}
	later := rec.at.Add(100 * time.Hour)
	g.r.Now = func() time.Time { return later }
	g.events()
	for range 3 {
		g.syncGateways(t)
	}
	if st, _ := g.gatewayCond(t); st != "False/Stuck" || len(g.marked(t, AnnotationReplace)) != 0 {
		t.Fatalf("condition %s, marked %v", st, g.marked(t, AnnotationReplace))
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "GatewaySettingsStuck") {
		t.Fatalf("events %q", ev)
	}
}

// What holds a replace: the templates not the spec's, a rollout, version
// skew, a gateway leaving, one not serving, fewer gateways than the cell
// keeps. A drifted gateway that does not serve is replaced first.
func TestGatewayReplaceHolds(t *testing.T) {
	ctx := context.Background()
	change := func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }
	setState := func(g *cellRig, name, state string) {
		var n v1.AerolNode
		if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &n); err != nil {
			t.Fatal(err)
		}
		n.Status.State = state
		if err := g.cl.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
	annotate := func(g *cellRig, name, key string) {
		var n v1.AerolNode
		if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &n); err != nil {
			t.Fatal(err)
		}
		n.Annotations = map[string]string{key: "true"}
		if err := g.cl.Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, want string
		rig        func(*cellRig)
	}{
		{name: "templates not current", want: "TemplatesNotCurrent", rig: func(g *cellRig) { g.c.Spec.PodTemplatesDigest = strings.Repeat("0", 64) }},
		{name: "rollout", want: "rollout r1 is " + upgradewire.StateRunning, rig: func(g *cellRig) {
			g.c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StateRunning}
		}},
		{name: "version skew", want: "spec.version asks for", rig: func(g *cellRig) { g.c.Status.Version = "v0.7.1" }},
		{name: "a gateway leaving", want: "a gateway is leaving", rig: func(g *cellRig) { annotate(g, "prod-gateway-a", v1.AnnotationDecommission) }},
		{name: "fewer than kept", want: "keeps 4", rig: func(g *cellRig) { g.c.Spec.Gateways.MinReplicas = 4 }},
		{name: "two not serving", want: "not serving", rig: func(g *cellRig) {
			setState(g, "prod-gateway-b", v1.StatePending)
			setState(g, "prod-gateway-c", v1.StatePending)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
			g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, change))
			tc.rig(g)
			g.syncGateways(t)
			if st, msg := g.gatewayCond(t); !strings.Contains(st+msg, tc.want) || len(g.marked(t, AnnotationReplace)) != 0 {
				t.Fatalf("%s %q, marked %v", st, msg, g.marked(t, AnnotationReplace))
			}
		})
	}
	c := testCluster()
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, change))
	setState(g, "prod-gateway-c", v1.StatePending)
	g.syncGateways(t)
	if got := g.marked(t, AnnotationReplace); !slices.Equal(got, []string{"prod-gateway-c"}) {
		t.Fatalf("marked %v, want the one that does not serve", got)
	}
}

// A replace under way finishes in report mode too; its record is written
// again from the mark if it was lost.
func TestGatewayReplaceFinishesAndRebuildsItsRecord(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	// A settle time of 0: the old one goes in the pass that sees its
	// replacement serve.
	c.Spec.ChartSettingsRoll.GatewaySettle = &metav1.Duration{}
	g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t))
	var n v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-gateway-a"}, &n); err != nil {
		t.Fatal(err)
	}
	at := gatewayBorn.Add(24 * time.Hour)
	n.Annotations = map[string]string{AnnotationReplace: at.Format(time.RFC3339)}
	if err := g.cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	// Only two live: its replacement is not made yet.
	g.syncGateways(t)
	if st, msg := g.gatewayCond(t); st != "False/Replacing" || !strings.Contains(msg, "to be made") {
		t.Fatalf("%s %q", st, msg)
	}
	rec, err := g.r.gatewayRollRecord(ctx, g.c)
	if err != nil || rec.node != "prod-gateway-a" || !rec.at.Equal(at) {
		t.Fatalf("record %+v %v", rec, err)
	}
	fresh := gatewayNode("prod-gateway-d", v1.StateServing, at.Add(time.Minute))
	if err := g.cl.Create(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	fresh.Status.State = v1.StateServing
	if err := g.cl.Status().Update(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	g.syncGateways(t)
	if got := g.marked(t, v1.AnnotationDecommission); !slices.Equal(got, []string{"prod-gateway-a"}) {
		t.Fatalf("leaving %v", got)
	}
}

// The cap's setting and the record's errors.
func TestGatewayReplaceEvery(t *testing.T) {
	c := testCluster()
	if got := gatewayReplaceEvery(c); got != DefaultGatewayReplaceEvery {
		t.Fatalf("unset: %s", got)
	}
	c.Spec.ChartSettingsRoll.GatewayReplaceEvery = &metav1.Duration{Duration: 5 * time.Hour}
	if got := gatewayReplaceEvery(c); got != 5*time.Hour {
		t.Fatalf("5h: %s", got)
	}
	c.Spec.ChartSettingsRoll.GatewayReplaceEvery = &metav1.Duration{Duration: time.Minute}
	if got := gatewayReplaceEvery(c); got != time.Hour {
		t.Fatalf("1m: %s", got)
	}
	if got := GatewayRollConfigMap("prod"); got != "prod-gateway-roll" {
		t.Fatalf("name %q", got)
	}
}

// The smaller paths: words for one role or many, a gateway that lacks
// SB_CONTAINER_RUNTIME said plainly, no template to read, a mark with no
// readable time, and a record that is already the mark's.
func TestGatewaySettingsSmallPaths(t *testing.T) {
	ctx := context.Background()
	for role, want := range map[string][2]string{TemplateServer: {"server", "servers"}, "": {"server", "servers"}, TemplateGateway: {"gateway", "gateways"}} {
		sc := &roleChart{role: role}
		if got := [2]string{sc.noun(false), sc.noun(true)}; got != want {
			t.Fatalf("%q: %v", role, got)
		}
	}

	c := testCluster()
	g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_CONTAINER_RUNTIME", "gvisor") }))
	g.syncGateways(t)
	if st, msg := g.gatewayCond(t); st != "False/Drift" || !strings.Contains(msg, "SB_CONTAINER_RUNTIME missing") {
		t.Fatalf("%s %q", st, msg)
	}
	g.r.Templates = ""
	g.syncGateways(t)
	if st, _ := g.gatewayCond(t); st != "Unknown/TemplatesNotRead" {
		t.Fatalf("no templates: %s", st)
	}

	g = settingsGatewayRig(t, testCluster(), gatewayTemplates(t), gatewayTemplates(t))
	var n v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-gateway-a"}, &n); err != nil {
		t.Fatal(err)
	}
	n.Annotations = map[string]string{AnnotationReplace: "not a time"}
	if err := g.cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	g.syncGateways(t)
	rec, err := g.r.gatewayRollRecord(ctx, g.c)
	if err != nil || rec.node != "prod-gateway-a" || !rec.at.Equal(g.r.now()) {
		t.Fatalf("record %+v %v", rec, err)
	}
	// The record is the mark's now: a second pass leaves it.
	later := g.r.now().Add(time.Hour)
	g.r.Now = func() time.Time { return later }
	g.syncGateways(t)
	if again, _ := g.r.gatewayRollRecord(ctx, g.c); !again.at.Equal(rec.at) {
		t.Fatalf("record rewritten: %+v", again)
	}
}

// gatewayFieldTable is every field each setting on list G compares,
// written out, not read from the list (as serverFieldTable). The account
// is in two settings: a change of it alone is drift on both.
var gatewayFieldTable = map[string][]string{
	"cluster.gateways.resources, edge.resources": {"res:requests.cpu", "res:requests.memory", "res:limits.cpu", "res:limits.memory",
		"ctr:edge/requests.cpu", "ctr:edge/requests.memory", "ctr:edge/limits.cpu", "ctr:edge/limits.memory"},
	"edge.enabled": {"env:SB_ENABLE_CADDY"},
	"edge.domain, edge.exposeTCP, edge.existingTLSSecret": {"env:SB_DOMAIN", "env:SB_PUBLIC_HOST", "env:SB_INGRESS_ADVERTISE_HOST",
		"env:SB_EXPOSE_TCP", "env:SB_TCP_PUBLIC_URL", "vol:edge-tls", "vol:edge-cert"},
	"worker.extraEnv": {"extraEnv"},
	"identity":        {"env:SB_IDENTITY_ENABLED", "env:SB_TOKEN_MAX_TTL", "env:SB_IDENTITY_FILE", "vol:identity-file"},
	"cloudIdentity":   {"env:SB_IDENTITY_ISSUER_URL", "env:SB_IDENTITY_ISSUER_BUCKET", "env:SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"},
	"audit": {"env:SB_AUDIT_WITNESS_BACKEND", "env:SB_AUDIT_WITNESS_S3_BUCKET", "env:SB_AUDIT_WITNESS_S3_PREFIX", "env:SB_AUDIT_WITNESS_S3_REGION",
		"env:SB_AUDIT_WITNESS_S3_ENDPOINT", "env:SB_AUDIT_WITNESS_S3_PATH_STYLE", "env:SB_AUDIT_EXPORT_BACKEND", "env:SB_AUDIT_EXPORT_S3_BUCKET",
		"env:SB_AUDIT_EXPORT_S3_PREFIX", "env:SB_AUDIT_EXPORT_S3_REGION", "env:SB_AUDIT_EXPORT_S3_ENDPOINT", "env:SB_AUDIT_EXPORT_S3_PATH_STYLE",
		"env:SB_SECRET_AUDIT_EXPORT_URL", "env:SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", "env:AWS_ACCESS_KEY_ID", "env:AWS_SECRET_ACCESS_KEY",
		"env:AWS_CA_BUNDLE", "env:SB_MOVE_CARRIES_AUDIT_RECORDS", "vol:aws-ca", "sa"},
	"cluster.agentSandboxAPI":                    {"env:SB_AGENT_SANDBOX_API", "env:SB_AGENT_SANDBOX_API_NAMESPACES", "vol:agent-sandbox-tls", "sa"},
	"cluster.orchestrator.remote.proxy":          {"env:HTTPS_PROXY", "env:NO_PROXY"},
	"cluster.orchestrator.remote.gatewayRootPin": {"env:SB_GATEWAY_ROOT_FILE", "vol:gateway-root"},
	"worker.defaultRuntime":                      {"env:SB_CONTAINER_RUNTIME"},
}

// Every field of every setting on list G counts: each one in the table,
// changed alone, is drift on exactly the settings the table lists it in;
// and every field the list names has its row.
func TestGatewaySettingsEveryFieldCounts(t *testing.T) {
	base, err := ParsePodTemplate(gatewayTemplates(t).Data[TemplateGateway])
	if err != nil {
		t.Fatal(err)
	}
	n := gatewayNode("prod-gateway-a", v1.StateServing, gatewayBorn)
	if len(gatewayFieldTable) != len(gatewayChartSettings) {
		t.Fatalf("the table has %d settings, the list %d", len(gatewayFieldTable), len(gatewayChartSettings))
	}
	for _, s := range gatewayChartSettings {
		fields, ok := gatewayFieldTable[s.values]
		if !ok {
			t.Fatalf("%s: no row in the table", s.values)
		}
		for _, f := range listFields(s) {
			if !slices.Contains(fields, f) {
				t.Errorf("%s: the list compares %s, which the table does not name", s.values, f)
			}
		}
		for _, f := range fields {
			var want []string
			for _, o := range gatewayChartSettings {
				if slices.Contains(gatewayFieldTable[o.values], f) {
					want = append(want, o.values)
				}
			}
			made, now := base.DeepCopy(), base.DeepCopy()
			c0, c1 := testCluster(), testCluster()
			setField(t, f, made, &c0.Spec.Gateways.Resources, 1)
			setField(t, f, now, &c1.Spec.Gateways.Resources, 2)
			pod, err := Stamp(*made, StampInput{Cluster: c0, Node: n, Namespace: testNS, Version: c0.Spec.Version, JoinURL: testJoinURL, JoinCA: testJoinCA})
			if err != nil {
				t.Fatal(err)
			}
			d, why := (&roleChart{role: TemplateGateway, tpl: *now, ok: true}).drift(c1, n, pod, false)
			if why != "" || !slices.Equal(d.settings, want) {
				t.Errorf("%s, %s changed alone: drift %v %q, want %v", s.values, f, d.settings, why, want)
			}
		}
	}
}

// With no record (deleted after a replace), the cap counts from the newest
// gateway's start, which a replace would have made (review of #2824, P3-1).
func TestGatewayReplaceCapWithoutARecord(t *testing.T) {
	ctx := context.Background()
	change := func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }
	for _, tc := range []struct {
		name  string
		since time.Duration
		acts  bool
	}{{"a gateway an hour old", time.Hour, false}, {"every gateway older than the cap", 73 * time.Hour, true}} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
			made, now := gatewayTemplates(t), gatewayTemplates(t, change)
			clock := gatewayBorn.Add(7 * 24 * time.Hour)
			objs := []client.Object{now}
			for i, name := range chartGateways {
				born := gatewayBorn
				if name == "prod-gateway-c" {
					born = clock.Add(-tc.since)
				}
				objs = append(objs, gatewayNode(name, v1.StateServing, born), gatewayPod(t, c, made, name, fmt.Sprintf("gw-%d", i)))
			}
			g := newCellRig(t, c, objs...)
			g.r.Templates = now.Name
			g.r.Now = func() time.Time { return clock }
			var n v1.AerolNode
			if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-gateway-c"}, &n); err != nil || !n.CreationTimestamp.Time.Equal(clock.Add(-tc.since)) {
				t.Fatalf("the rig did not keep the birth time: %v %v", n.CreationTimestamp, err)
			}
			g.syncGateways(t)
			st, msg := g.gatewayCond(t)
			if acts := len(g.marked(t, AnnotationReplace)) == 1; acts != tc.acts {
				t.Fatalf("replaced %v, want %v: %s %q", acts, tc.acts, st, msg)
			}
		})
	}
}

// A pass that read the record before another pass wrote it gets a conflict
// on its own write, and marks no gateway: no double mark (review of #2824,
// P3-4).
func TestGatewayReplaceRecordConflictMarksNothing(t *testing.T) {
	c := testCluster()
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }))
	conflict := func(obj client.Object) error {
		if _, ok := obj.(*corev1.ConfigMap); ok {
			return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, obj.GetName(), errors.New("written by another pass"))
		}
		return nil
	}
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := conflict(obj); err != nil {
				return err
			}
			return cl.Create(ctx, obj, opts...)
		},
	})
	var list v1.AerolNodeList
	if err := g.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	if err := g.r.syncGatewaySettings(context.Background(), g.c, list.Items, true); !apierrors.IsConflict(err) {
		t.Fatalf("err %v, want the record's conflict", err)
	}
	if got := g.marked(t, AnnotationReplace); len(got) != 0 {
		t.Fatalf("marked %v after a conflict", got)
	}
}

// The settle time's default and setting.
func TestGatewaySettle(t *testing.T) {
	c := testCluster()
	if got := gatewaySettle(c); got != DefaultGatewaySettle {
		t.Fatalf("unset: %s", got)
	}
	c.Spec.ChartSettingsRoll.GatewaySettle = &metav1.Duration{Duration: 2 * time.Minute}
	if got := gatewaySettle(c); got != 2*time.Minute {
		t.Fatalf("2m: %s", got)
	}
}

// The whole flow, in order, with a replacement that still runs the old
// value (a webhook writes it back): mark, make, serve, settle, finish;
// then the replacement, made after the mark, still differs, so the roll
// is Stuck, with one Warning, and replaces nothing more (review of #2824:
// the guard counted from the replacement's Serving, after its birth, and
// never fired; the roll only waited the cap, then replaced again).
func TestGatewayReplaceFullFlowEndsStuck(t *testing.T) { gatewayFullFlowToStuck(t, false) }

// The same, with the record lost after the mark: it is rebuilt from the
// mark, and keeps the mark's time, so the guard still fires (review of
// #2824, H8).
func TestGatewayReplaceLostRecordFullFlowEndsStuck(t *testing.T) { gatewayFullFlowToStuck(t, true) }

// gatewayFullFlowToStuck runs the flow; lose deletes the record right
// after the mark.
func gatewayFullFlowToStuck(t *testing.T, lose bool) {
	t.Helper()
	ctx := context.Background()
	c := testCluster()
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	made := gatewayTemplates(t)
	g := settingsGatewayRig(t, c, made, gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }))
	g.events()
	markedAt := g.r.now()
	clock := markedAt
	g.r.Now = func() time.Time { return clock }
	g.syncGateways(t) // mark
	old := g.marked(t, AnnotationReplace)
	if len(old) != 1 {
		t.Fatalf("marked %v", old)
	}
	if lose {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: GatewayRollConfigMap(g.c.Name), Namespace: g.c.Namespace}}
		if err := g.cl.Delete(ctx, cm); err != nil {
			t.Fatal(err)
		}
	}
	// Make: ensureGateways makes the replacement; its pod, as a webhook
	// leaves it, still runs the old value.
	clock = markedAt.Add(time.Minute)
	if err := g.r.ensureGateways(ctx, g.c, g.gatewayNodes(t)); err != nil {
		t.Fatal(err)
	}
	var fresh v1.AerolNode
	for _, n := range g.gatewayNodes(t) {
		if !slices.Contains(chartGateways, n.Name) {
			fresh = n
		}
	}
	if fresh.Name == "" {
		t.Fatal("no replacement made")
	}
	// The fake client keeps no birth time: the API server's would be now.
	if err := g.cl.Delete(ctx, &fresh); err != nil {
		t.Fatal(err)
	}
	reborn := gatewayNode(fresh.Name, v1.StateServing, clock)
	if err := g.cl.Create(ctx, reborn); err != nil {
		t.Fatal(err)
	}
	if got := g.nodeBorn(t, fresh.Name); !got.Equal(clock) {
		t.Skipf("the fake client does not keep a birth time (%s): the guard needs one", got)
	}
	reborn.Status.State = v1.StateServing
	if err := g.cl.Status().Update(ctx, reborn); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Create(ctx, gatewayPod(t, c, made, fresh.Name, "gw-new")); err != nil {
		t.Fatal(err)
	}
	// Serve, then settle (60 s), then finish.
	clock = markedAt.Add(10 * time.Minute)
	servedAt := clock
	g.syncGateways(t)
	clock = servedAt.Add(61 * time.Second)
	g.syncGateways(t)
	if got := g.marked(t, v1.AnnotationDecommission); !slices.Equal(got, old) {
		t.Fatalf("leaving %v, want %v", got, old)
	}
	// retireGateway removes the old one.
	var gone v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: old[0]}, &gone); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Delete(ctx, &gone); err != nil {
		t.Fatal(err)
	}
	// The cap counts from the serving; the loop guard from the mark.
	if rec, err := g.r.gatewayRollRecord(ctx, g.c); err != nil || !rec.at.Equal(servedAt) || !rec.marked.Equal(markedAt) {
		t.Fatalf("record %+v %v, want at %s, marked %s", rec, err, servedAt, markedAt)
	}
	// The next passes: the replacement, made after the mark, still
	// differs, so Stuck (before the cap is even read), with one Warning.
	clock = servedAt.Add(2 * time.Minute)
	g.events()
	for range 3 {
		g.syncGateways(t)
	}
	if st, msg := g.gatewayCond(t); st != "False/Stuck" || !strings.Contains(msg, fresh.Name) {
		t.Fatalf("condition %s %q", st, msg)
	}
	if got := g.marked(t, AnnotationReplace); len(got) != 0 {
		t.Fatalf("a Stuck roll marked %v", got)
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "GatewaySettingsStuck") {
		t.Fatalf("events %q", ev)
	}
}

func (g *cellRig) nodeBorn(t *testing.T, name string) time.Time {
	t.Helper()
	var n v1.AerolNode
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &n); err != nil {
		t.Fatal(err)
	}
	return n.CreationTimestamp.Time
}

// An existing record read at a version another pass has moved past: the
// write over it conflicts, and no gateway is marked (review of #2824,
// P3-1: the old unconditional write would mark a second gateway here).
func TestGatewayReplaceStaleRecordMarksNothing(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }))
	if err := g.r.writeGatewayRollRecord(ctx, g.c, gatewayRollRecord{node: "prod-gateway-x", at: gatewayBorn, marked: gatewayBorn, want: "chart=sha256:other"}); err != nil {
		t.Fatal(err)
	}
	// Another pass writes the record after this one read it: this pass
	// holds a version from before. Only after the first read (the one the
	// pass decides on): a write that reads the record again, as
	// CreateOrUpdate does, sees the other pass's version and would go
	// through, and mark (review of #2824, H1).
	var stale string
	reads := 0
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := cl.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if cm, ok := obj.(*corev1.ConfigMap); ok && key.Name == GatewayRollConfigMap("prod") {
				reads++
				if reads > 1 {
					return nil
				}
				stale = cm.ResourceVersion
				cm.Data[gatewayRollAt] = gatewayBorn.Format(time.RFC3339)
				// The other pass's write lands now.
				other := cm.DeepCopy()
				other.Data[gatewayRollWant] = "chart=sha256:another"
				if err := cl.Update(ctx, other); err != nil {
					return err
				}
			}
			return nil
		},
	})
	var list v1.AerolNodeList
	if err := g.cl.List(ctx, &list); err != nil {
		t.Fatal(err)
	}
	if err := g.r.syncGatewaySettings(ctx, g.c, list.Items, true); !apierrors.IsConflict(err) || reads == 0 {
		t.Fatalf("err %v after %d reads, want a conflict over version %s", err, reads, stale)
	}
	if got := g.marked(t, AnnotationReplace); len(got) != 0 {
		t.Fatalf("marked %v over a stale record", got)
	}
}

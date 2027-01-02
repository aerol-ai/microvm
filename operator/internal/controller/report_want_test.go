package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// In report mode no want is made: no key is read (and no key Secret
// made), a drifted pod leaves the want empty, and the record a replace
// finishing in report mode writes carries no want. A want made there,
// with no key, would be an unkeyed digest of the compared values, and the
// finish writes it to the gateway roll ConfigMap (review of #2831, K1).
func TestReportModeMakesNoWant(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	// Report mode (the default), a settle time of 0, and gateways that
	// run other values than the chart's.
	c.Spec.ChartSettingsRoll.GatewaySettle = &metav1.Duration{}
	g := settingsGatewayRig(t, c, gatewayTemplates(t), gatewayTemplates(t, func(tpl *corev1.PodTemplateSpec) { setAgentEnv(tpl, "SB_TOKEN_MAX_TTL", "2h") }))
	for _, role := range []string{TemplateServer, TemplateGateway, TemplateWorker} {
		if sc := g.r.readRoleChart(ctx, g.c, role); sc.key != nil || sc.roll {
			t.Fatalf("%s in report mode: key %v, roll %v", role, sc.key, sc.roll)
		}
	}
	// A replace under way: it finishes in report mode.
	var n v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-gateway-a"}, &n); err != nil {
		t.Fatal(err)
	}
	at := gatewayBorn.Add(24 * time.Hour)
	n.Annotations = map[string]string{AnnotationReplace: at.Format(time.RFC3339)}
	if err := g.cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	g.syncGateways(t)
	if st, msg := g.gatewayCond(t); !strings.Contains(msg, "prod-gateway") || st == "True/Current" {
		t.Fatalf("the gateways do not differ: %s %q", st, msg)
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
		t.Fatalf("the replace did not finish: leaving %v", got)
	}
	rec, err := g.r.gatewayRollRecord(ctx, g.c)
	if err != nil || rec.node != "prod-gateway-a" || rec.want != "" {
		t.Fatalf("record %+v %v: a want in report mode", rec, err)
	}
	// The drift itself in report mode: the want stays empty.
	sc := g.r.readRoleChart(ctx, g.c, TemplateGateway)
	var pod corev1.Pod
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-gateway-b"}, &pod); err != nil {
		t.Fatal(err)
	}
	var b v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-gateway-b"}, &b); err != nil {
		t.Fatal(err)
	}
	if d, why := sc.drift(g.c, &b, &pod, false); why != "" || len(d.settings) == 0 || sc.want != "" {
		t.Fatalf("drift %v %q, want %q", d.settings, why, sc.want)
	}
	var s corev1.Secret
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: SettingsKeySecret(g.c.Name)}, &s); !apierrors.IsNotFound(err) {
		t.Fatalf("report mode made the key's Secret: %v", err)
	}
}

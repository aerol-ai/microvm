package controller

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// EdgeHostZoneRisk (#2207) through the whole reconcile: True with
// SharedCloudZone while a shared cloud zone is taken on the opt-in, with
// OwnZone while only a customer's own zone is, and gone once the cell
// lists neither. The message names the zones, never the deny list.
func TestEdgeHostZoneRiskCondition(t *testing.T) {
	ctx := context.Background()
	c := pinControlOnly(startedControlOnly(limitsCell()))
	co := c.Spec.Orchestrator.ControlOnly
	co.EdgeDomain = "acme.aerol.cloud"
	co.EdgeDeny = []string{"44.200.0.0/16", "aerol-edge-1.elb.us-east-1.amazonaws.com"}
	co.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com", "lb.bank.example.com"}
	co.AllowSharedCloudZone = true
	r, _, cl := clusterRig(t, c)
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	edit := func(f func(co *v1.ControlOnlySpec)) {
		t.Helper()
		var got v1.AerolCluster
		if err := cl.Get(ctx, key, &got); err != nil {
			t.Fatal(err)
		}
		f(got.Spec.Orchestrator.ControlOnly)
		if err := cl.Update(ctx, &got); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		name   string
		edit   func(co *v1.ControlOnlySpec)
		reason string
		has    []string
		hasNot []string
	}{
		{name: "a shared cloud zone and the customer's own", reason: "SharedCloudZone",
			has:    []string{"elb.us-east-1.amazonaws.com", "allowSharedCloudZone", "edgeDeny is the only guard", "lb.bank.example.com", "point a name somewhere else"},
			hasNot: []string{"44.200.0.0/16", "aerol-edge-1"}},
		{name: "the shared zone alone", edit: func(co *v1.ControlOnlySpec) { co.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com"} }, reason: "SharedCloudZone",
			has: []string{"elb.us-east-1.amazonaws.com"}, hasNot: []string{"lb.bank.example.com", "point a name"}},
		// The CRD takes any case and a trailing dot, and so do the
		// servers: the condition must see the zone they see (review P3-1
		// on #2282).
		{name: "the shared zone in upper case", edit: func(co *v1.ControlOnlySpec) { co.EdgeHostZones = []string{"ELB.US-EAST-1.AMAZONAWS.COM"} }, reason: "SharedCloudZone",
			has: []string{"elb.us-east-1.amazonaws.com,", "allowSharedCloudZone"}, hasNot: []string{"ELB.", "point a name"}},
		{name: "the shared zone with a trailing dot", edit: func(co *v1.ControlOnlySpec) { co.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com."} }, reason: "SharedCloudZone",
			has: []string{"elb.us-east-1.amazonaws.com,", "allowSharedCloudZone"}, hasNot: []string{"amazonaws.com.", "point a name"}},
		{name: "the customer's own zone with a trailing dot", edit: func(co *v1.ControlOnlySpec) {
			co.EdgeHostZones, co.AllowSharedCloudZone = []string{"edge.example.com."}, false
		}, reason: "OwnZone", has: []string{"edge.example.com:"}, hasNot: []string{"example.com.", "allowSharedCloudZone"}},
		{name: "the customer's own zone in mixed case", edit: func(co *v1.ControlOnlySpec) { co.EdgeHostZones = []string{"LB.Bank.Example.COM"} },
			reason: "OwnZone", has: []string{"lb.bank.example.com:"}, hasNot: []string{"LB.Bank"}},
		{name: "the customer's own zone alone", edit: func(co *v1.ControlOnlySpec) {
			co.EdgeHostZones, co.AllowSharedCloudZone = []string{"lb.bank.example.com"}, false
		}, reason: "OwnZone", has: []string{"lb.bank.example.com", "point the name somewhere else"}, hasNot: []string{"elb.us-east-1", "allowSharedCloudZone"}},
		{name: "no zones", edit: func(co *v1.ControlOnlySpec) { co.EdgeHostZones = nil }},
	} {
		if step.edit != nil {
			edit(step.edit)
		}
		got := reconcileCluster(t, r)
		if refused := meta.FindStatusCondition(got.Status.Conditions, CondRefused); refused != nil {
			t.Fatalf("%s: refused: %s", step.name, refused.Message)
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, CondEdgeHostZoneRisk)
		if step.reason == "" {
			if cond != nil {
				t.Fatalf("%s: condition %+v, want none", step.name, cond)
			}
			continue
		}
		if cond == nil || cond.Status != "True" || cond.Reason != step.reason || cond.ObservedGeneration != got.Generation {
			t.Fatalf("%s: condition %+v, want True/%s on generation %d", step.name, cond, step.reason, got.Generation)
		}
		for _, s := range step.has {
			if !strings.Contains(cond.Message, s) {
				t.Fatalf("%s: message %q does not name %q", step.name, cond.Message, s)
			}
		}
		for _, s := range step.hasNot {
			if strings.Contains(cond.Message, s) {
				t.Fatalf("%s: message %q names %q", step.name, cond.Message, s)
			}
		}
	}
}

// A cell that is not control-only never carries the condition, and a
// spec refused on its zones keeps the condition it had: the refusal says
// what is wrong.
func TestEdgeHostZoneRiskOnlyOnControlOnly(t *testing.T) {
	r := &ClusterReconciler{}
	c := testCluster()
	r.syncEdgeHostZoneRisk(c)
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeHostZoneRisk); cond != nil {
		t.Fatalf("a cell of its own: %+v", cond)
	}

	cc := pinControlOnly(startedControlOnly(limitsCell()))
	cc.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme.aerol.cloud"
	cc.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"lb.bank.example.com"}
	rr, _, cl := clusterRig(t, cc)
	if got := reconcileCluster(t, rr); meta.FindStatusCondition(got.Status.Conditions, CondEdgeHostZoneRisk) == nil {
		t.Fatal("own zone: no condition")
	}
	var got v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	got.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com"}
	if err := cl.Update(context.Background(), &got); err != nil {
		t.Fatal(err)
	}
	after := reconcileCluster(t, rr)
	refused := meta.FindStatusCondition(after.Status.Conditions, CondRefused)
	if refused == nil || !strings.Contains(refused.Message, "allowSharedCloudZone") {
		t.Fatalf("a shared zone with no opt-in: refused %+v", refused)
	}
	if cond := meta.FindStatusCondition(after.Status.Conditions, CondEdgeHostZoneRisk); cond == nil || cond.Reason != "OwnZone" {
		t.Fatalf("refused: condition %+v, want the OwnZone one kept", cond)
	}
}

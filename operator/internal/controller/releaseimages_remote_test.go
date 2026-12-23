package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/tools/record"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Release pinning in a remote cell (BYOC M1): its workers' pods are made
// here, so they run by digest too, at the version the cell runs
// (newNodeVersion), not this side's spec.version. The pins come before the
// enrollment credential, whose absence ends the pass early.
func TestRemoteCellPinsTheVersionItsNewNodesTake(t *testing.T) {
	c := bootstrapped(remoteCluster())
	c.Spec.Version = "v0.7.1"
	c.Status.Version = "v0.7.2"
	c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StateFinalized, Target: "v0.7.2"}
	(&ClusterReconciler{}).recordShape(c) // it started remote: no shape change
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	pins := &ImagePins{Resolver: res}

	// Not pinned yet: a new worker waits for v0.7.2's digests.
	fresh := node("prod-general-hhhhh", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, fresh, machine("m1"), enrollSecret("avm_enroll"))
	g.r.Pins = pins
	g.reconcile(fresh.Name)
	if p := g.pod(testWorkerNS, fresh.Name); p != nil {
		t.Fatalf("a pod was made before v0.7.2 was pinned: %s", p.Spec.Containers[1].Image)
	}
	if st := g.node(fresh.Name).Status; st.State != v1.StatePending || !strings.Contains(st.Reason, "pin v0.7.2's release images") {
		t.Fatalf("node = %s: %s", st.State, st.Reason)
	}

	// No enrollment credential on the cluster side yet: the pass ends early,
	// after it pinned.
	res.tag(testRegistry, "v0.7.2", "")
	r, api, _ := clusterRig(t, c)
	r.Pins = pins
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondOrchestratorReachable); cond == nil || cond.Reason != "NoEnrollmentCredential" {
		t.Fatalf("not the early end: %+v", got.Status.Conditions)
	}
	if len(api.clients) != 0 {
		t.Fatalf("the API was called with no credential: %+v", api.clients)
	}
	want := pinnedRecord("v0.7.2", "")
	if rec := releaseRecord(got, "v0.7.2"); rec == nil || fmt.Sprint(*rec) != fmt.Sprint(want) {
		t.Fatalf("v0.7.2 not pinned in a remote cell: %+v", got.Status.ReleaseImages)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondImagesPinned) {
		t.Fatalf("conditions = %+v", got.Status.Conditions)
	}

	// Pinned: the worker runs the cell's version, by digest.
	g2 := newNodeRig(t, got, fresh, machine("m1"), enrollSecret("avm_enroll"))
	g2.r.Pins = pins
	g2.reconcile(fresh.Name)
	p := g2.pod(testWorkerNS, fresh.Name)
	if p == nil {
		st := g2.node(fresh.Name).Status
		t.Fatalf("no pod once v0.7.2 was pinned: %s: %s", st.State, st.Reason)
	}
	if img := testRegistry + "/aerolvm:v0.7.2@" + want.Digests["aerolvm"]; p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image != img {
		t.Fatalf("agent image = %s, want %s", p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image, img)
	}
}

// In a remote cell the orchestrator's side starts upgrades, so a
// spec.version ahead gets M1's warning, not the pin gate's "waits until
// pinned": that gate holds only an upgrade this operator would start.
func TestRemoteCellUpgradeIsNotHeldByThePinGate(t *testing.T) {
	ctx := context.Background()
	c := bootstrapped(remoteCluster())
	c.Spec.Version = "v0.7.3"
	c.Status.Version = "v0.7.2"
	gw := node("prod-gateway-0", v1.RoleGateway, "", "z-a")
	r, api, _ := clusterRig(t, c, gw)
	rec := record.NewFakeRecorder(10)
	r.Recorder = rec
	r.Pins = &ImagePins{Resolver: &fakeResolver{}} // v0.7.3 has no record
	if err := r.reconcileUpgrade(ctx, c, api, []v1.AerolNode{*gw}); err != nil {
		t.Fatal(err)
	}
	if len(api.applied) != 0 {
		t.Fatalf("a remote cell started an upgrade: %v", api.applied)
	}
	ev := drainEvents(rec)
	if !strings.Contains(ev, "UpgradeIsRemote") || strings.Contains(ev, "pinned by digest") {
		t.Fatalf("events:\n%s", ev)
	}
}

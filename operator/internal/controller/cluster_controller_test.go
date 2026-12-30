package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

func clusterRig(t *testing.T, c *v1.AerolCluster, objs ...client.Object) (*ClusterReconciler, *fakeAPI, client.Client) {
	t.Helper()
	cl := newFakeClient(t, append([]client.Object{c}, objs...)...)
	api := newFakeAPI()
	return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}, api, cl
}

func reconcileCluster(t *testing.T, r *ClusterReconciler) *v1.AerolCluster {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	var c v1.AerolCluster
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func nodesByRole(t *testing.T, cl client.Client) map[string][]v1.AerolNode {
	t.Helper()
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	out := map[string][]v1.AerolNode{}
	for _, n := range list.Items {
		out[n.Spec.Role] = append(out[n.Spec.Role], n)
	}
	for _, v := range out {
		sort.Slice(v, func(i, j int) bool { return v[i].Name < v[j].Name })
	}
	return out
}

// A new cluster: server 0 alone until it leads, then the rest.
func TestClusterBootstrapThenEverything(t *testing.T) {
	r, api, cl := clusterRig(t, testCluster())
	api.ready = false
	c := reconcileCluster(t, r)
	nodes := nodesByRole(t, cl)
	if len(nodes[v1.RoleServer]) != 1 || nodes[v1.RoleServer][0].Name != "prod-server-0" || len(nodes[v1.RoleGateway]) != 0 {
		t.Fatalf("before bootstrap: %v", nodes)
	}
	if c.Status.Phase != "Bootstrapping" || meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) {
		t.Fatalf("status = %+v", c.Status)
	}
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-admin"}, &s); err != nil || len(s.Data["token"]) != 40 {
		t.Fatalf("admin secret = %v %v", s.Data, err)
	}
	tok := string(s.Data["token"])
	for _, name := range []string{"prod-servers", "prod-api", "prod-gateway"} {
		var svc corev1.Service
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &svc); err != nil {
			t.Fatalf("service %s: %v", name, err)
		}
		if name == "prod-servers" && (!svc.Spec.PublishNotReadyAddresses || svc.Spec.ClusterIP != corev1.ClusterIPNone) {
			t.Fatalf("headless = %+v", svc.Spec)
		}
		if name == "prod-gateway" && (svc.Spec.Type != corev1.ServiceTypeLoadBalancer || svc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal) {
			t.Fatalf("gateway service = %+v", svc.Spec)
		}
	}

	// Adopt fails once: retried, nothing else made.
	api.ready, api.adoptErr = true, errors.New("not leader yet")
	reconcileCluster(t, r)
	api.adoptErr = nil
	c = reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) || api.adopted != 2 {
		t.Fatalf("bootstrapped = %v, adopted %d", c.Status.Conditions, api.adopted)
	}
	c = reconcileCluster(t, r)
	nodes = nodesByRole(t, cl)
	zones := func(ns []v1.AerolNode) string {
		var z []string
		for _, n := range ns {
			z = append(z, n.Spec.Zone)
		}
		sort.Strings(z)
		return strings.Join(z, ",")
	}
	if len(nodes[v1.RoleServer]) != 3 || zones(nodes[v1.RoleServer]) != "z-a,z-b,z-c" {
		t.Fatalf("servers = %v", nodes[v1.RoleServer])
	}
	if len(nodes[v1.RoleGateway]) != 3 || zones(nodes[v1.RoleGateway]) != "z-a,z-b,z-c" {
		t.Fatalf("gateways = %v", nodes[v1.RoleGateway])
	}
	if len(nodes[v1.RoleWorker]) != 3 || zones(nodes[v1.RoleWorker]) != "z-a,z-b,z-c" {
		t.Fatalf("workers = %v", nodes[v1.RoleWorker])
	}
	var pvcs corev1.PersistentVolumeClaimList
	if err := cl.List(context.Background(), &pvcs); err != nil || len(pvcs.Items) != 3 {
		t.Fatalf("pvcs = %d %v", len(pvcs.Items), err)
	}
	// The token is made once.
	reconcileCluster(t, r)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-admin"}, &s); err != nil || string(s.Data["token"]) != tok {
		t.Fatal("admin token changed")
	}
	if c.Status.Servers.Desired != 3 {
		t.Fatalf("server tier = %+v", c.Status.Servers)
	}
}

func TestRefuseSpec(t *testing.T) {
	for _, tc := range []struct {
		edit func(c *v1.AerolCluster)
		want string
	}{
		{func(c *v1.AerolCluster) { c.Spec.Security.ExternalCA = &v1.ExternalCASpec{} }, "externalCA"},
		{func(c *v1.AerolCluster) { c.Spec.Zones = nil }, "zones"},
		{func(c *v1.AerolCluster) { c.Spec.Servers.Count = 4 }, "3 or 5"},
		{func(c *v1.AerolCluster) { c.Spec.WorkerPools = append(c.Spec.WorkerPools, c.Spec.WorkerPools[0]) }, "twice"},
		{func(c *v1.AerolCluster) { c.Spec.WorkerPools[0].MinWorkers = 20 }, "above maxWorkers"},
		// Ki where MiB belongs: m8i.xlarge's 14389248Ki from kubectl.
		{func(c *v1.AerolCluster) {
			c.Spec.WorkerPools[0].Machine = v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 14389248}
		}, "machine.allocatableMemoryMiB (14389248) is more than memoryGiB (16 GiB, 16384 MiB)"},
		{func(c *v1.AerolCluster) {
			c.Spec.WorkerPools[0].Machine = v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 16385}
		}, "(16385) is more than memoryGiB"},
		// No default sandboxd can start with: the pool would crash-loop.
		{func(c *v1.AerolCluster) { c.Spec.WorkerPools[0].Runtimes = []string{"firecracker", "wasm"} }, "worker pool " + testCluster().Spec.WorkerPools[0].Name + ": runtimes [firecracker wasm] has none a create can get by default"},
		{func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas, c.Spec.Gateways.MaxReplicas = 6, 4 }, "maxReplicas (4) is below the 6 gateways"},
		{func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas, c.Spec.Gateways.MaxReplicas = 1, 2 }, "maxReplicas (2) is below the 3 gateways"},
		{func(c *v1.AerolCluster) { c.Spec.Federation = &v1.FederationSpec{} }, "idKeySecret.name is empty"},
		{fed(map[string]string{"0": "https://a.example.com"}), "0 is not a cell number"},
		{fed(map[string]string{"256": "https://a.example.com"}), "256 is not a cell number"},
		{fed(map[string]string{"two": "https://a.example.com"}), "two is not a cell number"},
		{fed(map[string]string{"3": "https://a.example.com"}), "3 is this cell"},
		{fed(map[string]string{"2": "ftp://a.example.com"}), "2 is not an http(s) address"},
		{fed(map[string]string{"2": "https://"}), "2 is not an http(s) address"},
	} {
		c := testCluster()
		tc.edit(c)
		if got := refuseSpec(c); !strings.Contains(got, tc.want) {
			t.Fatalf("refuseSpec = %q, want %q", got, tc.want)
		}
	}
	if got := refuseSpec(federated(testCluster())); got != "" {
		t.Fatalf("a good federation is refused: %s", got)
	}
	capped := testCluster()
	capped.Spec.Gateways.MaxReplicas = 3
	if got := refuseSpec(capped); got != "" {
		t.Fatalf("maxReplicas equal to the gateways kept is refused: %s", got)
	}
	whole := testCluster()
	whole.Spec.WorkerPools[0].Machine = v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 16384}
	if got := refuseSpec(whole); got != "" {
		t.Fatalf("allocatableMemoryMiB equal to memoryGiB is refused: %s", got)
	}
	c := testCluster()
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{}
	r, _, _ := clusterRig(t, c)
	got := reconcileCluster(t, r)
	if got.Status.Phase != "Refused" || !meta.IsStatusConditionTrue(got.Status.Conditions, CondRefused) {
		t.Fatalf("refused status = %+v", got.Status)
	}
}

func bootstrapped(c *v1.AerolCluster) *v1.AerolCluster {
	meta.SetStatusCondition(&c.Status.Conditions, metavCond(CondBootstrapped))
	return c
}

// A Gateway API Gateway in front: a plain Service, no load balancer.
func TestGatewayServiceBehindGatewayRef(t *testing.T) {
	c := testCluster()
	c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw"}
	r, api, cl := clusterRig(t, bootstrapped(c))
	api.membersErr = errors.New("down")
	reconcileCluster(t, r)
	var svc corev1.Service
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-gateway"}, &svc); err != nil || svc.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Fatalf("gateway service = %+v %v", svc.Spec, err)
	}
}

// The gateway Service's ports follow the edge: Caddy's 443 with it,
// sandboxd's API port without it (nothing listens on 443 then). Port 80 is
// never one: the edge serves no plain HTTP, and a Service an older operator
// made with 80 loses it on the next reconcile.
func TestGatewayServicePorts(t *testing.T) {
	names := func(svc corev1.Service) string {
		var out []string
		for _, p := range svc.Spec.Ports {
			out = append(out, fmt.Sprintf("%s:%d", p.Name, p.Port))
		}
		return strings.Join(out, ",")
	}
	for _, tc := range []struct {
		name, domain, want string
	}{
		{name: "no edge", want: "api:21212,ssh:2220"},
		{name: "edge", domain: "sandboxes.bank.example", want: "https:443,ssh:2220"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.Edge.Domain = tc.domain
			r, api, cl := clusterRig(t, bootstrapped(c))
			api.membersErr = errors.New("down")
			reconcileCluster(t, r)
			var svc corev1.Service
			if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-gateway"}, &svc); err != nil {
				t.Fatal(err)
			}
			if got := names(svc); got != tc.want {
				t.Fatalf("ports = %s, want %s", got, tc.want)
			}
			// An older operator's Service: the next reconcile drops 80.
			svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{Name: "http", Port: 80, TargetPort: intstr.FromInt32(80), Protocol: corev1.ProtocolTCP})
			if err := cl.Update(context.Background(), &svc); err != nil {
				t.Fatal(err)
			}
			reconcileCluster(t, r)
			if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-gateway"}, &svc); err != nil {
				t.Fatal(err)
			}
			if got := names(svc); got != tc.want {
				t.Fatalf("after a Service with port 80: ports = %s, want %s", got, tc.want)
			}
		})
	}
}

// The gateways' load balancer has NodePorts unless the AerolCluster turns
// them off (#2684): a load balancer that sends traffic straight to the
// gateway pods never uses them, and they would be open on every machine.
// The field is a LoadBalancer's only, so a ClusterIP Service behind a
// Gateway, or a NodePort Service, never carries it (the API server refuses
// it there). Unset again, the Service is back to the Kubernetes default.
func TestGatewayServiceLoadBalancerNodePorts(t *testing.T) {
	off, on := false, true
	show := func(b *bool) string {
		if b == nil {
			return "unset"
		}
		return strconv.FormatBool(*b)
	}
	for _, tc := range []struct {
		name string
		set  *bool
		typ  corev1.ServiceType
		ref  bool
		want *bool
	}{
		{name: "unset", want: nil},
		{name: "off", set: &off, want: &off},
		{name: "on", set: &on, want: &on},
		{name: "off, behind a Gateway", set: &off, ref: true, want: nil},
		{name: "off, a NodePort Service", set: &off, typ: corev1.ServiceTypeNodePort, want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.Gateways.Service.Type = tc.typ
			c.Spec.Gateways.Service.AllocateLoadBalancerNodePorts = tc.set
			if tc.ref {
				c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw"}
			}
			r, api, cl := clusterRig(t, bootstrapped(c))
			api.membersErr = errors.New("down")
			reconcileCluster(t, r)
			var svc corev1.Service
			if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-gateway"}, &svc); err != nil {
				t.Fatal(err)
			}
			if got := svc.Spec.AllocateLoadBalancerNodePorts; show(got) != show(tc.want) {
				t.Fatalf("allocateLoadBalancerNodePorts = %s, want %s", show(got), show(tc.want))
			}
		})
	}

	// One cell, changed in steps: each reconcile updates the Service the
	// last one made. Unset again, the field goes; a LoadBalancer that
	// becomes a ClusterIP behind a Gateway drops it too, or the API server
	// would refuse the update.
	c := testCluster()
	c.Spec.Gateways.Service.AllocateLoadBalancerNodePorts = &off
	r, api, cl := clusterRig(t, bootstrapped(c))
	api.membersErr = errors.New("down")
	reconcileCluster(t, r)
	for _, step := range []struct {
		name   string
		change func(*v1.AerolCluster)
		want   *bool
	}{
		{name: "unset again", change: func(c *v1.AerolCluster) { c.Spec.Gateways.Service.AllocateLoadBalancerNodePorts = nil }},
		{name: "off again", change: func(c *v1.AerolCluster) { c.Spec.Gateways.Service.AllocateLoadBalancerNodePorts = &off }, want: &off},
		{name: "then behind a Gateway", change: func(c *v1.AerolCluster) { c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw"} }},
	} {
		var live v1.AerolCluster
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &live); err != nil {
			t.Fatal(err)
		}
		step.change(&live)
		if err := cl.Update(context.Background(), &live); err != nil {
			t.Fatal(err)
		}
		reconcileCluster(t, r)
		var svc corev1.Service
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-gateway"}, &svc); err != nil {
			t.Fatal(err)
		}
		if got := svc.Spec.AllocateLoadBalancerNodePorts; show(got) != show(step.want) {
			t.Fatalf("%s: allocateLoadBalancerNodePorts = %s, want %s", step.name, show(got), show(step.want))
		}
	}
}

// The same on a live cluster, where the API server gives each port a
// NodePort and stores allocateLoadBalancerNodePorts true for unset. Set
// false, the operator's update leaves every nodePort empty, which is what
// frees them, and a later pass writes nothing. Unset again, the API server
// gives new ones, and the next pass keeps them, writing nothing either.
func TestGatewayServiceFreesLiveNodePorts(t *testing.T) {
	checkLiveNodePorts(t, testCluster(), "prod-gateway", func(c *v1.AerolCluster, v *bool) { c.Spec.Gateways.Service.AllocateLoadBalancerNodePorts = v })
}

// A control-only cell's link Service takes the same field
// (orchestrator.controlOnly.linkService), the same way.
func TestLinkServiceFreesLiveNodePorts(t *testing.T) {
	checkLiveNodePorts(t, startedControlOnly(controlOnlyCluster()), LinkService("prod"), func(c *v1.AerolCluster, v *bool) {
		c.Spec.Orchestrator.ControlOnly.LinkService.AllocateLoadBalancerNodePorts = v
	})
}

func checkLiveNodePorts(t *testing.T, c *v1.AerolCluster, name string, set func(*v1.AerolCluster, *bool)) {
	t.Helper()
	ctx := context.Background()
	r, api, cl := clusterRig(t, bootstrapped(c))
	api.membersErr = errors.New("down")
	reconcileCluster(t, r)
	key := types.NamespacedName{Namespace: testNS, Name: name}
	get := func() *corev1.Service {
		t.Helper()
		var svc corev1.Service
		if err := cl.Get(ctx, key, &svc); err != nil {
			t.Fatal(err)
		}
		return &svc
	}
	// What the API server stores for a LoadBalancer made with the default.
	allocate := func(base int32) {
		t.Helper()
		svc := get()
		svc.Spec.AllocateLoadBalancerNodePorts = ptr(true)
		for i := range svc.Spec.Ports {
			svc.Spec.Ports[i].NodePort = base + int32(i)
		}
		if err := cl.Update(ctx, svc); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(v *bool) {
		t.Helper()
		var live v1.AerolCluster
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &live); err != nil {
			t.Fatal(err)
		}
		set(&live, v)
		if err := cl.Update(ctx, &live); err != nil {
			t.Fatal(err)
		}
	}
	nodePorts := func(svc *corev1.Service) []int32 {
		var out []int32
		for _, p := range svc.Spec.Ports {
			out = append(out, p.NodePort)
		}
		return out
	}
	steady := func(when string) {
		t.Helper()
		before := get()
		reconcileCluster(t, r)
		if after := get(); after.ResourceVersion != before.ResourceVersion {
			t.Fatalf("%s: a pass that changed nothing wrote %s again: %+v", when, name, after.Spec)
		}
	}

	allocate(31000)
	steady("unset, as the API server stored it")

	edit(ptr(false))
	reconcileCluster(t, r)
	svc := get()
	if svc.Spec.AllocateLoadBalancerNodePorts == nil || *svc.Spec.AllocateLoadBalancerNodePorts {
		t.Fatalf("off: allocateLoadBalancerNodePorts %v, want false", svc.Spec.AllocateLoadBalancerNodePorts)
	}
	for _, p := range nodePorts(svc) {
		if p != 0 {
			t.Fatalf("off: node ports %v, want none: the update must leave them empty to free them", nodePorts(svc))
		}
	}
	steady("off")

	edit(nil)
	reconcileCluster(t, r)
	if svc = get(); svc.Spec.AllocateLoadBalancerNodePorts != nil {
		t.Fatalf("unset again: allocateLoadBalancerNodePorts %v, want unset", *svc.Spec.AllocateLoadBalancerNodePorts)
	}
	allocate(32000)
	steady("unset again, new ports")
	if got := nodePorts(get()); got[0] != 32000 {
		t.Fatalf("unset again: node ports %v, want the new ones kept", got)
	}
}

// A leader that refuses the rollout: the AerolCluster gets a Warning with
// its reason, and no "upgrading" event, until the rollout starts.
func TestClusterUpgradeNotStartedSaysWhy(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r) // makes the nodes
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		list.Items[i].Status.State, list.Items[i].Status.Version = v1.StateServing, "v0.7.1"
		if err := cl.Status().Update(context.Background(), &list.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
	events := r.Recorder.(*record.FakeRecorder).Events
	drain := func() []string {
		var out []string
		for {
			select {
			case e := <-events:
				out = append(out, e)
			default:
				return out
			}
		}
	}
	drain()
	api.applyErr = errors.New("aerolvm: 400 bad_request: files has no sandboxd for linux/arm64")
	reconcileCluster(t, r)
	got := strings.Join(drain(), "\n")
	if !strings.Contains(got, "Warning UpgradeNotStarted the upgrade from v0.7.1 to v0.7.2 did not start: aerolvm: 400 bad_request: files has no sandboxd") {
		t.Fatalf("events after a refusal:\n%s", got)
	}
	if strings.Contains(got, "Normal Upgrade ") {
		t.Fatalf("an upgrading event for an upgrade that did not start:\n%s", got)
	}
	api.applyErr = nil
	reconcileCluster(t, r)
	if got := strings.Join(drain(), "\n"); !strings.Contains(got, "Normal Upgrade upgrading from v0.7.1 to v0.7.2") || strings.Contains(got, "UpgradeNotStarted") {
		t.Fatalf("events once the rollout starts:\n%s", got)
	}
}

// Upgrades: spec.version moves, the operator starts the images rollout,
// marks each node's turn, and rolls back when the version goes back.
func TestClusterUpgradeFlow(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r) // makes the nodes
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		list.Items[i].Status.State, list.Items[i].Status.Version = v1.StateServing, "v0.7.1"
		if err := cl.Status().Update(context.Background(), &list.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
	reconcileCluster(t, r) // status.version = v0.7.1, spec v0.7.2: apply
	if strings.Join(api.applied, ",") != "v0.7.2" {
		t.Fatalf("applied = %v", api.applied)
	}

	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: "v0.7.2", PreviousVersion: "v0.7.1", Nodes: []upgradewire.RolloutNode{
			{NodeID: "prod-server-1", State: upgradewire.NodeUpgrading, Operator: true},
			{NodeID: "prod-server-2", State: upgradewire.NodeStaged, Operator: true},
		}}
	got := reconcileCluster(t, r)
	if got.Status.Phase != "Upgrading" || got.Status.Rollout.ID != "r1" {
		t.Fatalf("status = %+v", got.Status)
	}
	var s1, s2 v1.AerolNode
	_ = cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-1"}, &s1)
	_ = cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-2"}, &s2)
	if s1.Annotations[AnnotationAgentVersion] != "v0.7.2" || s2.Annotations[AnnotationAgentVersion] != "" {
		t.Fatalf("turns: s1 %q s2 %q", s1.Annotations[AnnotationAgentVersion], s2.Annotations[AnnotationAgentVersion])
	}
	if len(api.applied) != 1 {
		t.Fatal("applied again during the rollout")
	}

	// A third version waits; the previous one rolls back.
	got.Spec.Version = "v0.8.0"
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if api.rolledBack != 0 || len(api.applied) != 1 {
		t.Fatal("a third version did something mid-rollout")
	}
	got = reconcileCluster(t, r)
	got.Spec.Version = "v0.7.1"
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if api.rolledBack != 1 {
		t.Fatal("no rollback")
	}
	// Rolling back: nodes upgrading go to the previous version.
	api.rollout.Direction, api.rollout.State = upgradewire.DirectionRollback, upgradewire.StateRollingBack
	api.rollout.Nodes[1].State = upgradewire.NodeUpgrading
	reconcileCluster(t, r)
	_ = cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-2"}, &s2)
	if s2.Annotations[AnnotationAgentVersion] != "v0.7.1" {
		t.Fatalf("rollback turn: %q", s2.Annotations[AnnotationAgentVersion])
	}
	api.rolloutErr = errors.New("leader down")
	reconcileCluster(t, r) // a failed read is retried, not fatal
}

// Live run fu2: the rollout to spec.version finalized while two
// decommissioning workers still reported the old version, so status.version
// kept it until their pods ended 7 minutes later. Each pass applied again,
// a no-op on the leader, and said "upgrading from" (72 applies). A
// finalized rollout to spec.version is not applied again; once spec.version
// moves on, the next upgrade starts as before.
func TestClusterFinalizedRolloutIsNotAppliedAgain(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r) // makes the nodes
	events := r.Recorder.(*record.FakeRecorder).Events
	drain := func() string {
		var out []string
		for {
			select {
			case e := <-events:
				out = append(out, e)
			default:
				return strings.Join(out, "\n")
			}
		}
	}
	setNodes := func(set func(n *v1.AerolNode)) {
		t.Helper()
		var list v1.AerolNodeList
		if err := cl.List(context.Background(), &list); err != nil {
			t.Fatal(err)
		}
		for i := range list.Items {
			set(&list.Items[i])
			if err := cl.Status().Update(context.Background(), &list.Items[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	setNodes(func(n *v1.AerolNode) { n.Status.State, n.Status.Version = v1.StateServing, "v0.7.1" })
	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: "v0.7.2", PreviousVersion: "v0.7.1"}
	if got := reconcileCluster(t, r); got.Status.Version != "v0.7.1" {
		t.Fatalf("status.version = %q, want v0.7.1", got.Status.Version)
	}
	lagging := nodesByRole(t, cl)[v1.RoleWorker][0].Name
	setNodes(func(n *v1.AerolNode) {
		if n.Name != lagging {
			n.Status.Version = "v0.7.2"
		}
	})
	drain()
	for range 3 {
		reconcileCluster(t, r)
	}
	if len(api.applied) != 0 {
		t.Fatalf("applied %v to a rollout finalized at that version", api.applied)
	}
	// The lag is not silent: one Warning names the node behind, not one a
	// pass.
	ev := drain()
	if strings.Contains(ev, "Upgrade") || strings.Count(ev, "Warning VersionBehind") != 1 ||
		!strings.Contains(ev, "status.version stays v0.7.1 while these nodes report another version: "+lagging+" (v0.7.1)") {
		t.Fatalf("events after the finalize:\n%s", ev)
	}

	// The lagging worker ends: status.version catches up, still no apply.
	setNodes(func(n *v1.AerolNode) {
		if n.Name == lagging {
			n.Status.State = v1.StateRemoved
		}
	})
	reconcileCluster(t, r)
	if got := reconcileCluster(t, r); got.Status.Version != "v0.7.2" || len(api.applied) != 0 {
		t.Fatalf("status.version = %q, applied %v", got.Status.Version, api.applied)
	}

	// A newer spec.version after the finalize starts its own rollout.
	got := reconcileCluster(t, r)
	got.Spec.Version = "v0.7.3"
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	drain()
	reconcileCluster(t, r)
	if strings.Join(api.applied, ",") != "v0.7.3" {
		t.Fatalf("applied = %v, want v0.7.3", api.applied)
	}
	if ev := drain(); !strings.Contains(ev, "Normal Upgrade upgrading from v0.7.2 to v0.7.3") {
		t.Fatalf("events for the next upgrade:\n%s", ev)
	}
}

// VersionBehind: once per rollout and set of nodes behind it, naming at
// most versionBehindShown of them; ended nodes and nodes that report no
// version are not behind.
func TestWarnVersionBehindOnceAndShort(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Status.Version = "v0.7.1"
	r, _, _ := clusterRig(t, c)
	events := r.Recorder.(*record.FakeRecorder).Events
	drain := func() []string {
		var out []string
		for {
			select {
			case e := <-events:
				out = append(out, e)
			default:
				return out
			}
		}
	}
	ro := &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.7.2"}
	var nodes []v1.AerolNode
	for i := range 12 {
		var n v1.AerolNode
		n.Name, n.Status.Version = fmt.Sprintf("prod-general-n%02d", i), "v0.7.1"
		nodes = append(nodes, n)
	}
	var upgraded, removed, silent v1.AerolNode
	upgraded.Name, upgraded.Status.Version = "prod-server-0", "v0.7.2"
	removed.Name, removed.Status.Version, removed.Status.State = "prod-general-gone", "v0.7.0", v1.StateRemoved
	silent.Name = "prod-general-new"
	nodes = append(nodes, upgraded, removed, silent)
	r.warnVersionBehind(c, ro, nodes)
	r.warnVersionBehind(c, ro, nodes)
	got := drain()
	if len(got) != 1 || !strings.Contains(got[0], "Warning VersionBehind the rollout to v0.7.2 is finalized; status.version stays v0.7.1") ||
		!strings.Contains(got[0], "prod-general-n09 (v0.7.1) and 2 more") || strings.Contains(got[0], "prod-general-n10") ||
		strings.Contains(got[0], "prod-general-gone") || strings.Contains(got[0], "prod-general-new") || strings.Contains(got[0], "prod-server-0") {
		t.Fatalf("events = %q, want one VersionBehind naming n00-n09 and 2 more", got)
	}
	// One of them catches up: the set changed, so it is said again.
	nodes[0].Status.Version = "v0.7.2"
	r.warnVersionBehind(c, ro, nodes)
	if got := drain(); len(got) != 1 || strings.Contains(got[0], "prod-general-n00") || !strings.Contains(got[0], "and 1 more") {
		t.Fatalf("events = %q, want one more without n00", got)
	}
	// None behind: nothing to say.
	r.warnVersionBehind(c, ro, []v1.AerolNode{upgraded})
	if got := drain(); len(got) != 0 {
		t.Fatalf("events = %q, want none", got)
	}
}

// Workers follow AerolVM's numbers: a short zone gets one more.
func TestClusterAddsWorkerWhereRoomIsShort(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	nodes := nodesByRole(t, cl)
	for _, n := range nodes[v1.RoleWorker] {
		n := n
		n.Status.State = v1.StateServing
		if err := cl.Status().Update(context.Background(), &n); err != nil {
			t.Fatal(err)
		}
		free := 0.5
		if n.Spec.Zone == "z-a" {
			free = 0.02
		}
		api.members = append(api.members, aerolapi.Node{NodeID: n.Name, Alive: true, Capacity: aerolapi.Capacity{
			CPUBudget: 30, ReservedCPU: 30 * (1 - free), MemoryBudgetMB: 1000, ReservedMemoryMB: int(1000 * (1 - free))}})
	}
	reconcileCluster(t, r)
	byZone := map[string]int{}
	for _, n := range nodesByRole(t, cl)[v1.RoleWorker] {
		byZone[n.Spec.Zone]++
	}
	if byZone["z-a"] != 2 || byZone["z-b"] != 1 || byZone["z-c"] != 1 {
		t.Fatalf("workers by zone = %v", byZone)
	}
}

func TestClusterNotFoundAndHelpers(t *testing.T) {
	r, _, _ := clusterRig(t, testCluster())
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "nope"}}); err != nil {
		t.Fatal(err)
	}
	if leastZone([]string{"a", "b"}, map[string]int{"a": 2, "b": 1}) != "b" {
		t.Fatal("leastZone")
	}
	if !rolloutActive(upgradewire.StatePaused) || rolloutActive(upgradewire.StateDone) {
		t.Fatal("rolloutActive")
	}
	if apiURL(testCluster()) != "http://prod-api.aerolvm-system.svc:21212" {
		t.Fatal(apiURL(testCluster()))
	}
}

// The sandbox-link certificate reaches the worker namespace, its
// certificate and key only (C25): no other key (a DNS token) follows it.
func TestClusterCopiesEdgeCertificate(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: "sbx.example.com", TLSSecret: "aerolvm-edge-tls"}
	src := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "aerolvm-edge-tls", Namespace: testNS},
		Data: map[string][]byte{"tls.crt": []byte("CERT"), "tls.key": []byte("KEY"), "dns-token": []byte("secret")}}
	r, api, cl := clusterRig(t, c)
	r.WorkerNamespace = testWorkerNS
	api.membersErr = errors.New("down")
	reconcileCluster(t, r) // not issued yet: nothing to copy, no error
	if err := cl.Create(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	var dst corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testWorkerNS, Name: "aerolvm-edge-tls"}, &dst); err != nil {
		t.Fatal(err)
	}
	if len(dst.Data) != 2 || string(dst.Data["tls.key"]) != "KEY" || dst.Type != corev1.SecretTypeTLS {
		t.Fatalf("copy = %v (%s)", dst.Data, dst.Type)
	}
}

// The create policy's ConfigMap reaches the worker namespace, its policy
// key only, and follows a change.
func TestClusterCopiesCreatePolicy(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Security.CreatePolicy = &corev1.LocalObjectReference{Name: "prod-create-policy"}
	r, api, cl := clusterRig(t, c)
	r.WorkerNamespace = testWorkerNS
	api.membersErr = errors.New("down")
	reconcileCluster(t, r) // not made yet: nothing to copy, no error
	ctx := context.Background()
	src := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "prod-create-policy", Namespace: testNS},
		Data: map[string]string{CreatePolicyKey: "version: 1\nruntimes: [gvisor]\n", "notes": "not copied"}}
	if err := cl.Create(ctx, src); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	var dst corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testWorkerNS, Name: "prod-create-policy"}, &dst); err != nil {
		t.Fatal(err)
	}
	if len(dst.Data) != 1 || dst.Data[CreatePolicyKey] != "version: 1\nruntimes: [gvisor]\n" {
		t.Fatalf("copy = %v", dst.Data)
	}
	src.Data[CreatePolicyKey] = "version: 1\nruntimes: [gvisor]\nallow_gpu: false\n"
	if err := cl.Update(ctx, src); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testWorkerNS, Name: "prod-create-policy"}, &dst); err != nil || !strings.Contains(dst.Data[CreatePolicyKey], "allow_gpu") {
		t.Fatalf("after a change: %v %v", dst.Data, err)
	}
}

// federated makes testCluster (cell 3) one of three cells.
func federated(c *v1.AerolCluster) *v1.AerolCluster {
	c.Spec.Federation = &v1.FederationSpec{
		IDKeySecret: corev1.LocalObjectReference{Name: "prod-federation"},
		Cells:       map[string]string{"2": "https://cell2.example.com", "1": "http://10.0.0.1:8080"},
	}
	return c
}

func fed(cells map[string]string) func(c *v1.AerolCluster) {
	return func(c *v1.AerolCluster) {
		federated(c).Spec.Federation.Cells = cells
	}
}

// Worker pods read the federation's key from a copy in their namespace.
func TestClusterCopiesFederationKey(t *testing.T) {
	c := federated(bootstrapped(testCluster()))
	r, api, cl := clusterRig(t, c)
	r.WorkerNamespace = testWorkerNS
	api.membersErr = errors.New("down")
	reconcileCluster(t, r) // not made yet: nothing to copy, no error
	ctx := context.Background()
	src := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "prod-federation", Namespace: testNS},
		Data: map[string][]byte{FederationKeyKey: []byte("a-key"), "notes": []byte("not copied")}}
	if err := cl.Create(ctx, src); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	var dst corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testWorkerNS, Name: "prod-federation"}, &dst); err != nil {
		t.Fatal(err)
	}
	if len(dst.Data) != 1 || string(dst.Data[FederationKeyKey]) != "a-key" {
		t.Fatalf("copy = %v", dst.Data)
	}
}

// Lowering minReplicas retires the surplus gateways (review R7), keeping
// one in every zone and taking the ones not serving first; a retired
// gateway is not counted, so it is not replaced.
func TestGatewayScaleDown(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Gateways.MinReplicas, c.Spec.Gateways.MaxReplicas = 3, 3
	var objs []client.Object
	var nodes []v1.AerolNode
	states := []string{v1.StateServing, v1.StateServing, v1.StateServing, v1.StateServing, v1.StateJoining, v1.StateServing}
	for i := 0; i < 6; i++ {
		// z-a holds three, z-b two, z-c one.
		zone := []string{"z-a", "z-a", "z-a", "z-b", "z-b", "z-c"}[i]
		n := node(fmt.Sprintf("prod-gateway-%d", i), v1.RoleGateway, "", zone)
		n.Labels = map[string]string{LabelCluster: "prod"}
		n.Status.State = states[i]
		nodes = append(nodes, *n)
		objs = append(objs, n)
	}
	r, _, cl := clusterRig(t, c, objs...)
	for range 2 {
		if err := r.ensureGateways(context.Background(), c, nodes); err != nil {
			t.Fatal(err)
		}
		var err error
		if nodes, err = listNodes(context.Background(), cl, c); err != nil {
			t.Fatal(err)
		}
	}
	kept := map[string]int{}
	var retired []string
	for _, n := range nodesByRole(t, cl)[v1.RoleGateway] {
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			retired = append(retired, n.Name)
			continue
		}
		kept[n.Spec.Zone]++
	}
	sort.Strings(retired)
	// The joining one in z-b, then two of z-a's three.
	if strings.Join(retired, ",") != "prod-gateway-1,prod-gateway-2,prod-gateway-4" {
		t.Fatalf("retired %v", retired)
	}
	if kept["z-a"] != 1 || kept["z-b"] != 1 || kept["z-c"] != 1 {
		t.Fatalf("kept per zone %v", kept)
	}
}

// surplusGateway's order: out of the spec's zones, then not serving, then
// the fullest zone, then the last name.
func TestSurplusGateway(t *testing.T) {
	gw := func(name, zone, state string) v1.AerolNode {
		n := node(name, v1.RoleGateway, "", zone)
		n.Status.State = state
		return *n
	}
	zones := []string{"z-a", "z-b"}
	for _, tc := range []struct {
		live []v1.AerolNode
		want string
	}{
		{[]v1.AerolNode{gw("g1", "z-a", v1.StateServing), gw("g2", "z-old", v1.StateServing), gw("g3", "z-a", v1.StateJoining)}, "g2"},
		{[]v1.AerolNode{gw("g1", "z-a", v1.StateServing), gw("g3", "z-b", v1.StateJoining), gw("g2", "z-a", v1.StateServing)}, "g3"},
		{[]v1.AerolNode{gw("g1", "z-b", v1.StateServing), gw("g2", "z-a", v1.StateServing), gw("g3", "z-a", v1.StateServing)}, "g3"},
		{[]v1.AerolNode{gw("g9", "z-a", v1.StateServing), gw("g2", "z-b", v1.StateServing)}, "g9"},
	} {
		per := map[string]int{}
		for _, n := range tc.live {
			per[n.Spec.Zone]++
		}
		if got := tc.live[surplusGateway(zones, per, tc.live)].Name; got != tc.want {
			t.Errorf("picked %s, want %s", got, tc.want)
		}
	}
}

// keepPoolDecommission keeps a pool's settings from the spec, keeps a
// removed pool's while a worker of it is left, and drops it after.
func TestKeepPoolDecommission(t *testing.T) {
	dur := func(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }
	c := testCluster()
	c.Spec.WorkerPools[0].Decommission.Deadline = dur(20 * time.Minute)
	eks := *c.Spec.WorkerPools[0].DeepCopy()
	eks.Name, eks.Provisioner = "eks", "eks-managed"
	c.Spec.WorkerPools = append(c.Spec.WorkerPools, eks)
	w := func(name, pool string) v1.AerolNode { return *node(name, v1.RoleWorker, pool, "z-a") }
	nodes := []v1.AerolNode{w("prod-general-a1", "general"), w("prod-eks-a1", "eks"), *node("prod-gateway-a1", v1.RoleGateway, "", "z-a")}

	keepPoolDecommission(c, nodes)
	names := func() string {
		var out []string
		for _, k := range c.Status.PoolDecommission {
			out = append(out, k.Name+"/"+k.Provisioner)
		}
		return strings.Join(out, " ")
	}
	if got := names(); got != "eks/eks-managed general/" {
		t.Fatalf("with both pools in the spec: %q", got)
	}
	if d := c.Status.PoolDecommission[1].Decommission.Deadline; d == nil || d.Duration != 20*time.Minute {
		t.Fatalf("general's deadline = %v, want 20m", d)
	}

	// Removed from the spec, a worker of it left: kept. The spec's own
	// pool follows an edit.
	c.Spec.WorkerPools = c.Spec.WorkerPools[:1]
	c.Spec.WorkerPools[0].Decommission.Deadline = dur(30 * time.Minute)
	keepPoolDecommission(c, nodes)
	if got := names(); got != "eks/eks-managed general/" {
		t.Fatalf("after removing eks: %q", got)
	}
	if d := c.Status.PoolDecommission[1].Decommission.Deadline; d == nil || d.Duration != 30*time.Minute {
		t.Fatalf("general's deadline after an edit = %v, want 30m", d)
	}

	// Its last worker gone: dropped.
	keepPoolDecommission(c, nodes[:1])
	if got := names(); got != "general/" {
		t.Fatalf("after the last eks worker left: %q", got)
	}
	// No pools at all: nothing kept.
	c.Spec.WorkerPools = nil
	keepPoolDecommission(c, nil)
	if c.Status.PoolDecommission != nil {
		t.Fatalf("no pools: %+v", c.Status.PoolDecommission)
	}
}

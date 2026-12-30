package controller

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

type nodeRig struct {
	t   *testing.T
	r   *NodeReconciler
	api *fakeAPI
	cl  client.Client
	now time.Time
}

func newNodeRig(t *testing.T, c *v1.AerolCluster, objs ...client.Object) *nodeRig {
	t.Helper()
	all := append([]client.Object{c, adminSecret(), templates(t)}, objs...)
	// A server's data claim, as the cluster controller makes it before the
	// server's AerolNode (ensurePVC), unless the test brings its own.
	claims := map[string]bool{}
	apiServer := false
	for _, o := range objs {
		if pvc, ok := o.(*corev1.PersistentVolumeClaim); ok {
			claims[pvc.Name] = true
		}
		if svc, ok := o.(*corev1.Service); ok && svc.Namespace == "default" && svc.Name == "kubernetes" {
			apiServer = true
		}
	}
	// The API server's Service and addresses, which every cluster has: a
	// worker is not made without them on its deny floor (review R4).
	if !apiServer {
		all = append(all, apiServerObjects()...)
	}
	for _, o := range objs {
		if n, ok := o.(*v1.AerolNode); ok && n.Spec.Role == v1.RoleServer && !claims[PVCName(n.Name)] {
			all = append(all, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: c.Namespace, Name: PVCName(n.Name)}})
		}
	}
	cl := newFakeClient(t, all...)
	api := newFakeAPI()
	g := &nodeRig{t: t, api: api, cl: cl, now: time.Unix(2_000_000_000, 0)}
	g.r = &NodeReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(200), API: api.factory,
		Namespace: testNS, WorkerNamespace: testWorkerNS, Templates: "aerolvm-pod-templates", Now: func() time.Time { return g.now },
		JoinURL: testJoinURL, JoinCA: func() ([]byte, error) { return testJoinCA, nil }}
	return g
}

func (g *nodeRig) reconcile(name string) ctrl.Result {
	g.t.Helper()
	res, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: name}})
	if err != nil {
		g.t.Fatalf("reconcile %s: %v", name, err)
	}
	return res
}

func (g *nodeRig) node(name string) *v1.AerolNode {
	g.t.Helper()
	var n v1.AerolNode
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &n); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		g.t.Fatal(err)
	}
	return &n
}

func (g *nodeRig) pod(ns, name string) *corev1.Pod {
	g.t.Helper()
	var p corev1.Pod
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, &p); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		g.t.Fatal(err)
	}
	return &p
}

// running makes p scheduled on machine with the agent ready (or not).
func (g *nodeRig) running(p *corev1.Pod, machine string, ready bool) {
	g.t.Helper()
	p.Spec.NodeName = machine
	if err := g.cl.Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
	p.Status.Phase = corev1.PodRunning
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: AgentContainer, Ready: ready, Image: p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image, ImageID: "sha256:old"}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

func machine(name string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{LabelZone: "z-a"}}}
}

func TestNodeServerZeroBootstrapsThenServes(t *testing.T) {
	g := newNodeRig(t, testCluster(), node("prod-server-0", v1.RoleServer, "", "z-a"), machine("m1"))
	g.reconcile("prod-server-0")
	p := g.pod(testNS, "prod-server-0")
	if p == nil || !strings.Contains(p.Spec.InitContainers[0].Command[2], "sandboxd init --files-only") {
		t.Fatalf("server-0 pod = %+v", p)
	}
	if len(p.OwnerReferences) != 1 || p.OwnerReferences[0].Name != "prod-server-0" {
		t.Fatalf("owner = %+v", p.OwnerReferences)
	}
	if len(g.api.minted) != 0 {
		t.Fatal("server 0 of a new cluster minted a join token")
	}
	if n := g.node("prod-server-0"); n.Status.State != v1.StatePending {
		t.Fatalf("state %s", n.Status.State)
	}
	// Scheduled, agent not ready: joining.
	g.running(p, "m1", false)
	g.reconcile("prod-server-0")
	if n := g.node("prod-server-0"); n.Status.State != v1.StateJoining {
		t.Fatalf("state %s", n.Status.State)
	}
	// Ready, but not a member yet: still joining.
	p = g.pod(testNS, "prod-server-0")
	g.running(p, "m1", true)
	g.reconcile("prod-server-0")
	if n := g.node("prod-server-0"); n.Status.State != v1.StateJoining {
		t.Fatalf("state %s", n.Status.State)
	}
	g.api.nodes["prod-server-0"] = aerolapi.Node{Alive: true, Version: "v0.7.2", SandboxesRunning: 0,
		Capacity: aerolapi.Capacity{CPUBudget: 4, ReservedCPU: 1, MemoryBudgetMB: 4096, ReservedMemoryMB: 1024}}
	g.reconcile("prod-server-0")
	n := g.node("prod-server-0")
	if n.Status.State != v1.StateServing || n.Status.Version != "v0.7.2" || n.Status.FreeCPU != "3.0" || n.Status.FreeMemory != "3072Mi" {
		t.Fatalf("serving status = %+v", n.Status)
	}
	// Gossip loses it: suspect. It restarts: restarting.
	g.now = g.now.Add(2 * time.Minute)
	g.api.nodes["prod-server-0"] = aerolapi.Node{Alive: false}
	g.reconcile("prod-server-0")
	if n := g.node("prod-server-0"); n.Status.State != v1.StateSuspect {
		t.Fatalf("state %s", n.Status.State)
	}
	g.api.nodes["prod-server-0"] = aerolapi.Node{Alive: true, Restarting: true}
	g.reconcile("prod-server-0")
	if n := g.node("prod-server-0"); n.Status.State != v1.StateRestarting {
		t.Fatalf("state %s", n.Status.State)
	}
}

// A worker's pod is made at once, with no token made for it: its setup asks
// the operator once it runs on a machine (§15.2). A join Secret an older
// operator made is deleted once the node serves.
func TestNodeWorkerJoinsThroughTheOperator(t *testing.T) {
	c := bootstrapped(testCluster())
	g := newNodeRig(t, c, node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), machine("m1"))
	g.api.mintErr = errors.New("leader down")

	// The operator started without its join URL: no pod that could not join.
	g.r.JoinURL = ""
	g.reconcile("prod-general-aaaaa")
	if n := g.node("prod-general-aaaaa"); n.Status.State != v1.StatePending || !strings.Contains(n.Status.Reason, "--join-url") || g.pod(testWorkerNS, "prod-general-aaaaa") != nil {
		t.Fatalf("no join URL: %+v", n.Status)
	}
	g.r.JoinURL = testJoinURL
	g.r.JoinCA = func() ([]byte, error) { return []byte("not a certificate"), nil }
	g.reconcile("prod-general-aaaaa")
	if n := g.node("prod-general-aaaaa"); n.Status.State != v1.StatePending || !strings.Contains(n.Status.Reason, "operator's CA") || g.pod(testWorkerNS, "prod-general-aaaaa") != nil {
		t.Fatalf("no CA: %+v", n.Status)
	}
	g.r.JoinCA = func() ([]byte, error) { return testJoinCA, nil }

	g.reconcile("prod-general-aaaaa")
	p := g.pod(testWorkerNS, "prod-general-aaaaa")
	if p == nil || len(p.OwnerReferences) != 0 {
		t.Fatalf("worker pod = %+v (no owner reference across namespaces)", p)
	}
	checkJoinsFromOperator(t, p, "worker")
	if len(g.api.minted) != 0 {
		t.Fatalf("a token made before the pod asked: %v", g.api.minted)
	}
	var s corev1.Secret
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testWorkerNS, Name: JoinSecret(p.Name)}, &s); !apierrors.IsNotFound(err) {
		t.Fatalf("a join Secret: %v", err)
	}
	// One an older operator made, before the upgrade.
	s = corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testWorkerNS, Name: JoinSecret(p.Name)}}
	if err := g.cl.Create(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	g.running(p, "m1", true)
	g.api.nodes["prod-general-aaaaa"] = aerolapi.Node{Alive: true, SandboxesRunning: 4}
	g.reconcile("prod-general-aaaaa")
	if n := g.node("prod-general-aaaaa"); n.Status.State != v1.StateServing || n.Status.Sandboxes != 4 {
		t.Fatalf("status = %+v", n.Status)
	}
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testWorkerNS, Name: JoinSecret(p.Name)}, &s); !apierrors.IsNotFound(err) {
		t.Fatalf("the old join secret after serving: %v", err)
	}
	// Spent once: later passes over a serving node send no delete at all
	// (at 2,000 nodes that is a delete per node per pass).
	deletes := 0
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				deletes++
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	g.reconcile("prod-general-aaaaa")
	if deletes != 0 {
		t.Fatalf("%d Secret deletes on a pass after the token was spent", deletes)
	}
	g.r.Client = g.cl
	// Cordoned in AerolVM: draining.
	g.api.nodes["prod-general-aaaaa"] = aerolapi.Node{Alive: true, Drained: true}
	g.reconcile("prod-general-aaaaa")
	if n := g.node("prod-general-aaaaa"); n.Status.State != v1.StateDraining {
		t.Fatalf("state %s", n.Status.State)
	}
}

// A worker whose setup keeps failing is ended and replaced; a server
// stays Failed for a person.
func TestNodeSetupFailing(t *testing.T) {
	c := bootstrapped(testCluster())
	g := newNodeRig(t, c, node("prod-general-bbbbb", v1.RoleWorker, "general", "z-a"), node("prod-server-1", v1.RoleServer, "", "z-b"), machine("m1"))
	g.reconcile("prod-general-bbbbb")
	g.reconcile("prod-server-1")
	for _, ref := range []types.NamespacedName{{Namespace: testWorkerNS, Name: "prod-general-bbbbb"}, {Namespace: testNS, Name: "prod-server-1"}} {
		p := g.pod(ref.Namespace, ref.Name)
		p.Spec.NodeName = "m1"
		if err := g.cl.Update(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: SetupContainer,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "join refused"}}}}
		if err := g.cl.Status().Update(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	g.now = time.Now().Add(10 * time.Minute)
	g.reconcile("prod-general-bbbbb")
	if n := g.node("prod-general-bbbbb"); n.Status.State != v1.StateFailed || g.pod(testWorkerNS, "prod-general-bbbbb") != nil {
		t.Fatalf("worker: %+v", n.Status)
	}
	g.reconcile("prod-server-1")
	if n := g.node("prod-server-1"); n.Status.State != v1.StateFailed || g.pod(testNS, "prod-server-1") == nil {
		t.Fatalf("server: %+v", n.Status)
	}
}

// TestSetupFailingNamesAnyInitContainer: past failAfter, any init
// container in a crash loop is named (split mode's split-folders,
// spill-root and workerd as well as the setup container), with its last
// exit; a main
// container's crash loop is not setup, but its image pull is.
func TestSetupFailingNamesAnyInitContainer(t *testing.T) {
	created := time.Now()
	crash := func(name string, exit int32, msg string) corev1.ContainerStatus {
		cs := corev1.ContainerStatus{Name: name, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
			Reason: "CrashLoopBackOff", Message: "back-off 5m0s restarting failed container=" + name}}}
		if exit != 0 {
			cs.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{ExitCode: exit, Message: msg}
		}
		return cs
	}
	for _, tc := range []struct {
		name       string
		after      time.Duration
		init, main []corev1.ContainerStatus
		want       string
	}{
		{"the setup container", 10 * time.Minute, []corev1.ContainerStatus{crash(SetupContainer, 2, "")}, nil,
			"setup: CrashLoopBackOff (exit 2) back-off 5m0s restarting failed container=setup"},
		{"split-folders", 10 * time.Minute, []corev1.ContainerStatus{{Name: PreflightContainer,
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}}, crash("split-folders", 1, "")}, nil,
			"split-folders: CrashLoopBackOff (exit 1) back-off 5m0s restarting failed container=split-folders"},
		{"workerd, with the last line it left", 10 * time.Minute,
			[]corev1.ContainerStatus{crash("workerd", 1, "copying\ninstall: cannot stat '/usr/local/bin/workerd': No such file or directory\n")}, nil,
			"workerd: CrashLoopBackOff (exit 1: install: cannot stat '/usr/local/bin/workerd': No such file or directory) back-off 5m0s restarting failed container=workerd"},
		// spill-root's refusal (#2273), as sandboxd spill-root prints it.
		{"spill-root, refusing a link", 10 * time.Minute,
			[]corev1.ContainerStatus{crash("spill-root", 1, "spill-root: /var/lib/sandboxd/audit/wasm-spill is a link; sandboxd makes a folder there: remove the link, and check what wrote it\n")}, nil,
			"spill-root: CrashLoopBackOff (exit 1: spill-root: /var/lib/sandboxd/audit/wasm-spill is a link; sandboxd makes a folder there: remove the link, and check what wrote it) back-off 5m0s restarting failed container=spill-root"},
		{"not yet failAfter", time.Minute, []corev1.ContainerStatus{crash("split-folders", 1, "")}, nil, ""},
		{"an init container that runs", 10 * time.Minute, []corev1.ContainerStatus{{Name: "workerd",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}, nil, ""},
		{"the agent's own crash loop", 10 * time.Minute, nil, []corev1.ContainerStatus{crash(AgentContainer, 1, "")}, ""},
		{"the agent's image", 10 * time.Minute, nil, []corev1.ContainerStatus{{Name: AgentContainer,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "not found"}}}},
			"agent: ImagePullBackOff not found"},
	} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(created)},
			Status: corev1.PodStatus{InitContainerStatuses: tc.init, ContainerStatuses: tc.main}}
		if got := setupFailing(pod, created.Add(tc.after)); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

// Its turn in the rollout: the agent (and edge) image swaps in place.
func TestNodeSwapsAgentOnItsTurn(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-ccccc", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	g.running(p, "m1", true)
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	cur := g.node(n.Name)
	cur.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.3"}
	if err := g.cl.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	// First the new images onto the machine (prepull.go), the agent
	// untouched meanwhile.
	g.reconcile(n.Name)
	if p = g.pod(testWorkerNS, n.Name); p.Spec.Containers[1].Image != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped before the new image was on the machine")
	}
	g.pulled(testWorkerNS, n.Name)
	g.reconcile(n.Name)
	p = g.pod(testWorkerNS, n.Name)
	if p.Spec.Containers[1].Image != "registry.example/aerol/aerolvm:v0.7.3" || p.Spec.Containers[2].Image != "registry.example/aerol/aerolvm-edge:v0.7.3" {
		t.Fatalf("images %s %s", p.Spec.Containers[1].Image, p.Spec.Containers[2].Image)
	}
	if p.Spec.Containers[0].Image != "registry.example/aerol/aerolvm-runtime:v0.7.2" {
		t.Fatal("the runtime container's image changed in place: every sandbox would end")
	}
	if got := g.node(n.Name); got.Status.AgentImageID != "sha256:old" {
		t.Fatalf("old image id not kept: %+v", got.Status)
	}
	// Again: already swapped, nothing to do.
	g.reconcile(n.Name)
}

// Maintenance mode (C22): the server's pod is made again holding its
// volume, and back as a server when the annotation goes.
func TestNodeServerMaintenance(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-server-2", v1.RoleServer, "", "z-c")
	g := newNodeRig(t, c, n)
	g.reconcile(n.Name)
	if g.pod(testNS, n.Name) == nil {
		t.Fatal("no pod")
	}
	set := func(on bool) {
		cur := g.node(n.Name)
		cur.Annotations = map[string]string{}
		if on {
			cur.Annotations[v1.AnnotationMaintenance] = "true"
		}
		if err := g.cl.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}
	set(true)
	g.reconcile(n.Name) // deletes the server pod
	if g.pod(testNS, n.Name) != nil || g.node(n.Name).Status.State != v1.StateMaintenance {
		t.Fatal("server pod not replaced for maintenance")
	}
	g.reconcile(n.Name) // makes the held pod
	p := g.pod(testNS, n.Name)
	if p == nil || p.Labels[v1.AnnotationMaintenance] != "true" || len(p.Spec.InitContainers) != 0 {
		t.Fatalf("held pod = %+v", p)
	}
	g.reconcile(n.Name)
	if g.node(n.Name).Status.State != v1.StateMaintenance {
		t.Fatal("not held")
	}
	set(false)
	g.reconcile(n.Name)
	if g.pod(testNS, n.Name) != nil {
		t.Fatal("held pod kept after maintenance")
	}
	g.reconcile(n.Name)
	if p := g.pod(testNS, n.Name); p == nil || p.Labels[v1.AnnotationMaintenance] == "true" {
		t.Fatal("server not back")
	}
}

// A worker's machine is gone (its Node deleted): the leader hears it, and
// once failover is done the node leaves and the AerolNode goes.
func TestNodeMachineGoneThenRemoved(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-ddddd", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	g.running(p, "m-gone", true)
	before := testutilCounter(workerPodsLost)
	g.reconcile(n.Name)
	if len(g.api.gone) != 1 || g.node(n.Name).Status.State != v1.StateSuspect || testutilCounter(workerPodsLost) != before+1 {
		t.Fatalf("gone %v state %s", g.api.gone, g.node(n.Name).Status.State)
	}
	// The pod goes with its Node.
	if err := g.cl.Delete(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	g.reconcile(n.Name) // partition: still alive in gossip, nothing removed
	if len(g.api.deleted) != 0 {
		t.Fatal("deleted a live node")
	}
	g.api.nodes[n.Name] = aerolapi.Node{Alive: false, SandboxesOwned: 3}
	g.reconcile(n.Name)
	if g.node(n.Name).Status.State != v1.StateDead {
		t.Fatalf("state %s", g.node(n.Name).Status.State)
	}
	g.api.nodes[n.Name] = aerolapi.Node{Alive: false}
	g.reconcile(n.Name)
	if len(g.api.deleted) != 1 || g.node(n.Name).Status.State != v1.StateRemoved {
		t.Fatalf("deleted %v state %s", g.api.deleted, g.node(n.Name).Status.State)
	}
	g.reconcile(n.Name)
	if g.node(n.Name) != nil {
		t.Fatal("removed AerolNode kept")
	}
}

// TestNodeLostLinkIsNoEvidence (#2012 item 2): the operator calls gone and
// delete only on what Kubernetes shows, never on the cluster's view alone.
// A worker whose pod runs on a Node that still exists, which the cell lists
// not alive and still owning sandboxes (its link is lost), is left alone:
// no gone, no delete. Both pass a held brake, so this keeps the brake's
// hold on such a node until a person or a death the cell proves frees it.
func TestNodeLostLinkIsNoEvidence(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-lllll", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.reconcile(n.Name)
	g.running(g.pod(testWorkerNS, n.Name), "m1", true)
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{Alive: false, SandboxesOwned: 3}
	g.api.mu.Unlock()
	for range 3 {
		g.reconcile(n.Name)
	}
	g.api.mu.Lock()
	defer g.api.mu.Unlock()
	if len(g.api.gone) != 0 || len(g.api.deleted) != 0 {
		t.Fatalf("a lost link alone: gone %v, deleted %v", g.api.gone, g.api.deleted)
	}
}

// A lost worker that gossip sees dead, but whose sandboxes the failover
// never all moves (a deleting placement with no lifetime ID cannot take the
// exact delete), is not Dead for good: lostFailoverBound after lost() first
// saw it so, it leaves the cluster anyway, unforced. Alive again in between
// starts the bound over (#1887 review).
func TestLostWorkerTheFailoverDoesNotEmpty(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-ooooo", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	g.running(p, "m1", true)
	answer := func(node aerolapi.Node) {
		g.api.mu.Lock()
		defer g.api.mu.Unlock()
		g.api.nodes[n.Name] = node
	}
	deleted := func() []bool {
		g.api.mu.Lock()
		defer g.api.mu.Unlock()
		return append([]bool(nil), g.api.deleteForced...)
	}
	answer(aerolapi.Node{Alive: true, SandboxesOwned: 2})
	g.reconcile(n.Name)
	lostBefore := testutilCounter(workerPodsLost)
	if err := g.cl.Delete(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	dead := aerolapi.Node{SandboxesOwned: 2}
	// waits checks one pass that must keep waiting, with the bound counted
	// from since.
	waits := func(at string, since time.Time) {
		t.Helper()
		g.reconcile(n.Name)
		got := g.node(n.Name)
		if got == nil || len(deleted()) != 0 || got.Status.State != v1.StateDead {
			t.Fatalf("%s: deleted %v, AerolNode %v", at, deleted(), got != nil)
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, CondAwaitingFailover)
		if cond == nil || !cond.LastTransitionTime.Time.Equal(since) {
			t.Fatalf("%s: condition %+v, want one since %s", at, cond, since)
		}
	}
	answer(dead)
	first := g.now
	waits("first seen dead", first)
	g.now = first.Add(lostFailoverBound - time.Second)
	waits("just inside the bound", first)

	answer(aerolapi.Node{Alive: true, SandboxesOwned: 2}) // a partition: it was alive all along
	g.reconcile(n.Name)
	if got := g.node(n.Name); meta.FindStatusCondition(got.Status.Conditions, CondAwaitingFailover) != nil || len(deleted()) != 0 {
		t.Fatalf("alive again: deleted %v, conditions %+v", deleted(), got.Status.Conditions)
	}
	answer(dead)
	g.now = g.now.Add(time.Second)
	again := g.now
	waits("dead again", again)
	g.now = again.Add(lostFailoverBound - time.Second)
	waits("past the first bound, inside the second", again)

	g.events()
	g.now = again.Add(lostFailoverBound)
	g.reconcile(n.Name)
	got := g.node(n.Name)
	if d := deleted(); len(d) != 1 || d[0] || got == nil || got.Status.State != v1.StateRemoved {
		t.Fatalf("at the bound: deleted (forced) %v, AerolNode %v", d, got != nil)
	}
	if ev := g.events(); !strings.Contains(ev, "Warning FailoverIncomplete") || !strings.Contains(ev, "still owns 2 sandboxes") {
		t.Fatalf("events = %q, want the FailoverIncomplete Warning", ev)
	}
	g.reconcile(n.Name)
	if g.node(n.Name) != nil {
		t.Fatal("removed AerolNode kept")
	}
	// Its pod was deleted without a decommission: lost() counts it, once,
	// across every pass above.
	if d := testutilCounter(workerPodsLost) - lostBefore; d != 1 {
		t.Fatalf("lost workers counted %v times, want 1", d)
	}
}

// The machine is cordoned: the worker decommissions, waits its drain
// window, moves what it can, and leaves.
func TestNodeDecommission(t *testing.T) {
	c := bootstrapped(testCluster())
	short := metav1.Duration{Duration: time.Minute}
	c.Spec.WorkerPools[0].Decommission = v1.DecommissionSpec{DrainWindow: &short}
	n := node("prod-general-eeeee", v1.RoleWorker, "general", "z-a")
	m := machine("m1")
	g := newNodeRig(t, c, n, m)
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	g.running(p, "m1", true)
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true, SandboxesOwned: 4}
	m.Spec.Unschedulable = true
	if err := g.cl.Update(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name) // trigger
	if g.node(n.Name).Annotations[v1.AnnotationDecommission] != "true" {
		t.Fatal("a cordoned machine did not start a decommission")
	}
	g.reconcile(n.Name) // drain window
	got := g.node(n.Name)
	if got.Status.State != v1.StateDraining || got.Status.Decommission == nil || len(g.api.cordoned) != 1 {
		t.Fatalf("draining = %+v cordoned %v", got.Status, g.api.cordoned)
	}
	passes := 0
	g.api.evacuate = func(id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		passes++
		if passes == 1 {
			return aerolapi.EvacuateResult{Moved: []string{"a", "b"}, RemainingMovable: 1, Remaining: 1}, nil
		}
		return aerolapi.EvacuateResult{Moved: []string{"c"}, Remaining: 1, Stopped: 1, Done: !req.StopRemaining && false || req.StopRemaining}, nil
	}
	g.now = g.now.Add(2 * time.Minute)
	g.reconcile(n.Name)
	if got := g.node(n.Name); got.Status.State != v1.StateDecommissioning || got.Status.Decommission.Moved != 2 || got.Status.Decommission.Remaining != 2 {
		t.Fatalf("pass 1 = %+v", got.Status)
	}
	g.now = g.now.Add(time.Hour) // past the deadline: stop the rest
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) != nil {
		t.Fatal("pod kept after the decommission ended")
	}
	got = g.node(n.Name)
	if got.Status.State != v1.StateRemoved || !got.Status.Decommission.NodeDeleted || got.Status.Decommission.Moved != 3 || len(g.api.deleted) != 1 {
		t.Fatalf("after = %+v deleted %v", got.Status, g.api.deleted)
	}
}

// A worker whose pod never got a machine, decommissioned by the scaler (it
// is not needed once its zone serves again): it never joined, so it owns
// nothing and does not sit out the drain window. The leader answers its
// evacuate 409 "not alive", as gossip never heard of it; that used to be
// retried every 15 s for good while the pod stayed. Karpenter then gave
// the pod a machine, the pod could not join (joined counts Decommissioning),
// and the stuck workers held the pool's maximum: no scale-out ever again
// (live, EKS, 2026-12-16).
func TestDecommissionOfAWorkerThatNeverJoined(t *testing.T) {
	for _, tc := range []struct {
		name string
		// gotMachine: Karpenter gave the pod a machine after the
		// decommission began; its join is refused, so it is never ready.
		gotMachine bool
		// drainMark: the server answers the node read from the drain mark
		// the decommission's cordon wrote (since #1880, a node the FSM
		// holds a trace of is not a 404), not alive and owning nothing.
		drainMark bool
	}{
		{name: "its pod never got a machine"},
		{name: "its pod got a machine but could not join", gotMachine: true},
		{name: "a server answers it from the cordon's drain mark", gotMachine: true, drainMark: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			long := metav1.Duration{Duration: time.Hour}
			c.Spec.WorkerPools[0].Decommission = v1.DecommissionSpec{DrainWindow: &long}
			n := node("prod-general-ggggg", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			g.api.evacuateLikeTheServer()
			g.reconcile(n.Name) // its pod, which no machine takes
			if g.pod(testWorkerNS, n.Name) == nil {
				t.Fatal("no pod")
			}
			got := g.node(n.Name)
			got.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
			if err := g.cl.Update(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			if tc.gotMachine {
				g.running(g.pod(testWorkerNS, n.Name), "m1", false)
			}
			if tc.drainMark {
				g.api.mu.Lock()
				g.api.nodes[n.Name] = aerolapi.Node{NodeID: n.Name, Drained: true}
				g.api.mu.Unlock()
			}
			g.reconcile(n.Name)
			if g.pod(testWorkerNS, n.Name) != nil {
				t.Fatal("pod kept: the decommission is still waiting on a worker that owns nothing")
			}
			if got := g.node(n.Name); got.Status.State != v1.StateRemoved {
				t.Fatalf("state = %s (%s), want Removed in one pass", got.Status.State, got.Status.Reason)
			}
		})
	}
}

// A decommissioning worker that joined, and that the leader will not
// evacuate while its pod is still there (409). Dead in gossip, it may be
// restarting, so the decommission waits, but only until its deadline: past
// it, the force delete reassigns or orphans what it still owns, as at any
// deadline. The same holds once gossip has dropped it and the cluster
// answers 404: on a real server that comes within one member refresh
// (about 5 s) of its death, while the FSM still has its sandboxes (review
// of #1877). Alive, the 409 is "not drained": a live worker's sandboxes
// are never left behind for that, deadline or not.
func TestDecommissionOfAWorkerTheLeaderWillNotEvacuate(t *testing.T) {
	for _, tc := range []struct {
		name string
		node aerolapi.Node
		// forgotten: the cluster answers 404 for the node.
		forgotten      bool
		reason         string
		goneAtDeadline bool
		wantRemaining  int32
		// waiting is the EvacuateRefused reason before the deadline, and
		// past the one after it, for a wait the deadline does not end.
		waiting, past string
	}{
		{name: "dead in gossip", node: aerolapi.Node{SandboxesOwned: 2}, reason: "cluster: the node is not alive", goneAtDeadline: true, wantRemaining: 2, waiting: refusedNotAlive},
		{name: "dropped from gossip: 404", forgotten: true, reason: "cluster: the node is not alive", goneAtDeadline: true, wantRemaining: 4, waiting: refusedNotAlive},
		{name: "alive, not drained", node: aerolapi.Node{Alive: true, SandboxesOwned: 2}, reason: "cluster: node is not drained", waiting: refusedNotDrained, past: refusedNotDrainedPastDeadline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-hhhhh", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.mu.Lock()
			g.api.nodes[n.Name] = tc.node
			if tc.forgotten {
				delete(g.api.nodes, n.Name)
			}
			g.api.mu.Unlock()
			g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: tc.reason}
			}
			deleted := func() int {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				return len(g.api.deleted)
			}
			for range 2 {
				g.reconcile(n.Name)
			}
			if deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil {
				t.Fatalf("before the deadline: node deleted %d times, pod kept %v", deleted(), g.pod(testWorkerNS, n.Name) != nil)
			}
			if cond := meta.FindStatusCondition(g.node(n.Name).Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != tc.waiting {
				t.Fatalf("before the deadline: condition %+v, want reason %s", cond, tc.waiting)
			}
			g.now = g.now.Add(defaultDecomDeadline)
			g.reconcile(n.Name)
			got := g.node(n.Name)
			if !tc.goneAtDeadline {
				if deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil || got.Status.State == v1.StateRemoved {
					t.Fatalf("a live worker was removed: deleted %d, state %s (%s)", deleted(), got.Status.State, got.Status.Reason)
				}
				if cond := meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != tc.past {
					t.Fatalf("past the deadline: condition %+v, want reason %s", cond, tc.past)
				}
				return
			}
			if deleted() != 1 || g.pod(testWorkerNS, n.Name) != nil || got.Status.State != v1.StateRemoved {
				t.Fatalf("past the deadline: deleted %d, pod kept %v, state %s (%s)", deleted(), g.pod(testWorkerNS, n.Name) != nil, got.Status.State, got.Status.Reason)
			}
			if d := got.Status.Decommission; d == nil || !d.NodeDeleted || d.Remaining != tc.wantRemaining {
				t.Fatalf("decommission %+v, want the node deleted with %d sandboxes left", got.Status.Decommission, tc.wantRemaining)
			}
		})
	}
}

// Live run fu2 (EKS, 2026-12-18), finding F6: a worker that never came
// back healthy after its upgrade turn was decommissioned, gossip seeing it
// dead with 0 sandboxes; its pod was then force-deleted, the leader
// answered its evacuate 409 "not alive", and lost() removed it with "its
// pod ended; replaced". Nothing was made for it then: a leaving worker
// holds no place in its zone's floor, so its replacement, if the zone
// needed one, came when its decommission started. The word sent the reader
// looking for a second replacement.
//
// lost() also counted it in workerPodsLost, which pages
// AerolVMWorkerPodLost, at every pass: decommission() sets it
// Decommissioning again before each hand-over, so lost()'s first-visit
// test never held. One that owned nothing is a planned removal and is not
// counted; one that still owned sandboxes lost them and is counted once,
// however many passes the failover takes.
func TestDecommissioningWorkerWhosePodEnds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		owned    int
		wantLost float64
	}{
		{name: "owned nothing: a planned removal", owned: 0, wantLost: 0},
		{name: "still owned sandboxes: a loss, counted once", owned: 4, wantLost: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-fu2aa", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			g.reconcile(n.Name)
			g.running(g.pod(testWorkerNS, n.Name), "m1", true)
			answer := func(node aerolapi.Node) {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				g.api.nodes[n.Name] = node
			}
			answer(aerolapi.Node{Alive: true, SandboxesOwned: tc.owned, SandboxesRunning: tc.owned})
			g.reconcile(n.Name) // it serves: the operator has seen it in the cluster
			g.api.evacuateLikeTheServer()
			answer(aerolapi.Node{NodeID: n.Name, SandboxesOwned: tc.owned}) // gossip sees it dead
			got := g.node(n.Name)
			got.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
			if err := g.cl.Update(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			lostBefore := testutilCounter(workerPodsLost)
			g.reconcile(n.Name) // the decommission starts; its pod is still there
			g.now = g.now.Add(defaultDrainWindow + time.Second)
			g.reconcile(n.Name)
			g.endPodPhase(g.pod(testWorkerNS, n.Name), corev1.PodFailed, "")
			g.reconcile(n.Name) // the ended pod goes; the decommission goes on without it
			if g.pod(testWorkerNS, n.Name) != nil {
				t.Fatal("the ended pod was kept")
			}
			g.events()
			// One that owns sandboxes waits for the failover, a pass at a
			// time, each pass handed to lost() again by decommission();
			// once the failover has moved them (pass 4), it leaves.
			removedAt := -1
			for i := range 8 {
				if tc.owned > 0 && i == 4 {
					answer(aerolapi.Node{NodeID: n.Name})
				}
				g.reconcile(n.Name)
				if got = g.node(n.Name); got != nil && got.Status.State == v1.StateRemoved {
					removedAt = i
					break
				}
			}
			if removedAt < 0 || (tc.owned > 0 && removedAt < 4) {
				t.Fatalf("removed at pass %d, want it removed, and not before the failover moved its %d sandboxes", removedAt, tc.owned)
			}
			if d := testutilCounter(workerPodsLost) - lostBefore; d != tc.wantLost {
				t.Fatalf("workerPodsLost went up by %v, want %v", d, tc.wantLost)
			}
			if got.Status.Reason != "its pod ended while it was being decommissioned" {
				t.Fatalf("AerolNode = %+v, want Removed: its pod ended while it was being decommissioned", got)
			}
			if lost := meta.FindStatusCondition(got.Status.Conditions, CondPodLost) != nil; lost != (tc.wantLost > 0) {
				t.Fatalf("PodLost condition %v, want %v", lost, tc.wantLost > 0)
			}
			if ev := g.events(); strings.Contains(ev, "replaced") {
				t.Fatalf("events = %q, want none that says it was replaced", ev)
			}
		})
	}
}

// A worker the scaler marks within seconds of its join, before any observe
// pass, so LastUpdated is still zero; a sandbox lands on it; it dies, and a
// server from before #1880 answers 404 for it while evacuate answers 409.
// The operator saw it in the cluster all the same, in its decommission's
// own reads, so it must not read the 404 as "never joined": nothing is
// deleted before the deadline (#1880). What is left at the deadline is the
// last owned count the operator read, not the running count.
func TestDecommissionOfAWorkerMarkedBeforeItsFirstObserve(t *testing.T) {
	for _, tc := range []struct {
		name string
		// drainRead is what the drain window's read answers; nil is a 404
		// (the answering server's member list has not caught up with the
		// join yet).
		drainRead *aerolapi.Node
		// firstPass answers the first evacuate pass, while the worker is
		// still alive to the leader; nil: every pass is refused, as the
		// worker is dead by then.
		firstPass *aerolapi.EvacuateResult
		left      int32
	}{
		{name: "the drain window read it alive", drainRead: &aerolapi.Node{Alive: true, SandboxesOwned: 3, SandboxesRunning: 1}, left: 3},
		{name: "a newer server read it dead, with sandboxes", drainRead: &aerolapi.Node{SandboxesOwned: 2, SandboxesRunning: 2}, left: 2},
		{name: "the drain read missed it, an evacuate pass reported it", firstPass: &aerolapi.EvacuateResult{Remaining: 2}, left: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-kkkkk", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			g.reconcile(n.Name) // its pod
			g.running(g.pod(testWorkerNS, n.Name), "m1", true)
			got := g.node(n.Name)
			got.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
			if err := g.cl.Update(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			if !g.node(n.Name).Status.LastUpdated.IsZero() {
				t.Fatal("observe ran before the mark")
			}
			g.api.mu.Lock()
			if tc.drainRead != nil {
				g.api.nodes[n.Name] = *tc.drainRead
			}
			g.api.mu.Unlock()
			dead := func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
			}
			var passes atomic.Int32
			g.api.evacuate = func(id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				if passes.Add(1) == 1 && tc.firstPass != nil {
					return *tc.firstPass, nil // it dies after this pass
				}
				return dead(id, req)
			}
			g.reconcile(n.Name) // cordon, drain window (and, on a 404, the first pass)
			// It dies; the server answering is from before #1880.
			g.api.mu.Lock()
			delete(g.api.nodes, n.Name)
			g.api.mu.Unlock()
			g.now = g.now.Add(defaultDrainWindow + time.Second)
			deleted := func() int {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				return len(g.api.deleted)
			}
			for range 2 {
				g.reconcile(n.Name)
			}
			if deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil {
				t.Fatalf("before the deadline: node deleted %d times, pod kept %v, AerolNode kept %v", deleted(), g.pod(testWorkerNS, n.Name) != nil, g.node(n.Name) != nil)
			}
			if cond := meta.FindStatusCondition(g.node(n.Name).Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != refusedNotAlive {
				t.Fatalf("condition %+v, want %s", cond, refusedNotAlive)
			}
			g.now = g.now.Add(defaultDecomDeadline)
			g.reconcile(n.Name)
			got = g.node(n.Name)
			if deleted() != 1 || got.Status.State != v1.StateRemoved {
				t.Fatalf("past the deadline: deleted %d, state %s (%s)", deleted(), got.Status.State, got.Status.Reason)
			}
			if d := got.Status.Decommission; d.Remaining != tc.left {
				t.Fatalf("remaining %d, want %d, the last owned count read", d.Remaining, tc.left)
			}
			if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
				t.Fatal("the condition outlived the wait")
			}
		})
	}
}

// The leader's gossip has the worker dead (409 "not alive") while the
// server answering the node read sees it alive with sandboxes. Nothing is
// deleted while a server sees it alive, deadline or not (the leader may be
// the one cut off from a live worker), but the wait is never silent: a
// condition and one Warning Event say why, and another once it outlives the
// deadline. It ends once the leader's own failover has moved what the
// worker owned: then nothing is stranded by the delete (#1880).
func TestDecommissionWhileGossipViewsDisagree(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-lllll", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true, SandboxesOwned: 2}
	g.api.mu.Unlock()
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
	}
	g.events()
	deleted := func() int {
		g.api.mu.Lock()
		defer g.api.mu.Unlock()
		return len(g.api.deleted)
	}
	reason := func() string {
		cond := meta.FindStatusCondition(g.node(n.Name).Status.Conditions, CondEvacuateRefused)
		if cond == nil {
			return ""
		}
		return cond.Reason
	}
	for range 3 {
		g.reconcile(n.Name)
	}
	if deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil {
		t.Fatalf("deleted %d while a server sees it alive", deleted())
	}
	if got := reason(); got != refusedViewsDisagree {
		t.Fatalf("condition reason %q, want %s", got, refusedViewsDisagree)
	}
	if ev := g.events(); strings.Count(ev, "Warning "+CondEvacuateRefused) != 1 || !strings.Contains(ev, "a server sees or saw it alive") {
		t.Fatalf("events over 3 passes = %q, want one Warning", ev)
	}

	g.now = g.now.Add(defaultDecomDeadline)
	for range 2 {
		g.reconcile(n.Name)
	}
	if deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil {
		t.Fatal("deleted past the deadline while a server sees it alive with sandboxes")
	}
	if got := reason(); got != refusedViewsDisagreePastDeadline {
		t.Fatalf("condition reason %q, want %s", got, refusedViewsDisagreePastDeadline)
	}
	if ev := g.events(); strings.Count(ev, "Warning "+CondEvacuateRefused+" past its deadline") != 1 {
		t.Fatalf("events past the deadline = %q, want one Warning", ev)
	}

	// The leader's dead-owner failover moved what it owned.
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	g.api.mu.Unlock()
	g.reconcile(n.Name)
	got := g.node(n.Name)
	if deleted() != 1 || got.Status.State != v1.StateRemoved || got.Status.Decommission.Remaining != 0 {
		t.Fatalf("after the failover: deleted %d, state %s, decommission %+v", deleted(), got.Status.State, got.Status.Decommission)
	}
	if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
		t.Fatal("the condition outlived the wait")
	}
}

// The views disagree on a worker that already owns nothing: nothing can be
// stranded, so it waits only for the deadline, like a dead worker. When the
// views agree first, the evacuate answers and the condition goes.
func TestDecommissionWhileGossipViewsDisagreeOnAnEmptyWorker(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-mmmmm", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	g.api.mu.Unlock()
	var agree atomic.Bool
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		if !agree.Load() {
			return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
		}
		return aerolapi.EvacuateResult{Done: true}, nil
	}
	g.reconcile(n.Name)
	if cond := meta.FindStatusCondition(g.node(n.Name).Status.Conditions, CondEvacuateRefused); cond == nil ||
		cond.Reason != refusedViewsDisagree || !strings.Contains(cond.Message, "owns nothing now") {
		t.Fatalf("condition %+v", cond)
	}
	if len(g.api.deleted) != 0 {
		t.Fatal("deleted before the deadline")
	}
	agree.Store(true)
	g.reconcile(n.Name)
	got := g.node(n.Name)
	if got.Status.State != v1.StateRemoved || meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
		t.Fatalf("state %s, conditions %+v", got.Status.State, got.Status.Conditions)
	}
}

// The operator reads through the API Service, so while the leader refuses
// a worker as dead, one server may answer it alive and the next dead, or
// not list it. Once a disagreement is seen it holds: the reason does not
// flip (one Warning before the deadline, one past it), and a dead answer
// past the deadline does not end the moves while the worker owns
// sandboxes. They end once an answer shows it owns nothing, or
// lostFailoverBound past the deadline, when the leader's failover has had
// its time (#1887 review).
func TestDecommissionWhileServersAnswerAliveAndDead(t *testing.T) {
	alive := &aerolapi.Node{Alive: true, SandboxesOwned: 2}
	dead := &aerolapi.Node{SandboxesOwned: 2}
	for _, tc := range []struct {
		name string
		// after is how long past the deadline the last answer comes.
		after time.Duration
		last  *aerolapi.Node
		left  int32
	}{
		{name: "an answer shows it owns nothing", after: time.Minute, last: &aerolapi.Node{}, left: 0},
		{name: "the failover bound passes", after: lostFailoverBound, last: dead, left: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-qqqqq", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
			}
			deleted := func() int {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				return len(g.api.deleted)
			}
			// pass answers GetNode with node (nil: a 404), runs one
			// reconcile, and checks it kept waiting with reason.
			pass := func(node *aerolapi.Node, reason string) {
				t.Helper()
				g.api.mu.Lock()
				if node == nil {
					delete(g.api.nodes, n.Name)
				} else {
					g.api.nodes[n.Name] = *node
				}
				g.api.mu.Unlock()
				g.reconcile(n.Name)
				got := g.node(n.Name)
				if got == nil || deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil {
					t.Fatalf("answer %+v: deleted %d while a server saw it alive", node, deleted())
				}
				if cond := meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != reason {
					t.Fatalf("answer %+v: condition %+v, want reason %s", node, cond, reason)
				}
			}
			g.events()
			for _, a := range []*aerolapi.Node{alive, dead, nil, dead, alive, dead} {
				pass(a, refusedViewsDisagree)
			}
			if ev := g.events(); strings.Count(ev, CondEvacuateRefused) != 1 || strings.Count(ev, "Warning "+CondEvacuateRefused) != 1 {
				t.Fatalf("events before the deadline = %q, want one Warning", ev)
			}
			deadline := g.node(n.Name).Status.Decommission.Deadline.Time
			g.now = deadline.Add(time.Second)
			for _, a := range []*aerolapi.Node{dead, alive, dead, dead} {
				pass(a, refusedViewsDisagreePastDeadline)
			}
			if ev := g.events(); strings.Count(ev, CondEvacuateRefused) != 1 || strings.Count(ev, "Warning "+CondEvacuateRefused+" past its deadline") != 1 {
				t.Fatalf("events past the deadline = %q, want one Warning", ev)
			}
			g.now = deadline.Add(tc.after - time.Second)
			pass(dead, refusedViewsDisagreePastDeadline)
			g.now = deadline.Add(tc.after)
			g.api.mu.Lock()
			g.api.nodes[n.Name] = *tc.last
			g.api.mu.Unlock()
			g.reconcile(n.Name)
			got := g.node(n.Name)
			if got == nil || deleted() != 1 || got.Status.State != v1.StateRemoved || got.Status.Decommission.Remaining != tc.left {
				t.Fatalf("at the end: deleted %d, AerolNode %+v", deleted(), got)
			}
			if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
				t.Fatal("the condition outlived the wait")
			}
		})
	}
}

// Refusals that begin past the deadline (passes still moving sandboxes
// until then) get the whole failover bound from their start, not from the
// deadline: the leader has seen the worker dead only since then.
func TestDecommissionHoldsADisagreementThatBeganPastTheDeadline(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-rrrrr", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	var refuse atomic.Bool
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		if refuse.Load() {
			return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
		}
		return aerolapi.EvacuateResult{RemainingMovable: 1, Remaining: 1}, nil
	}
	g.reconcile(n.Name)
	deadline := g.node(n.Name).Status.Decommission.Deadline.Time
	answer := func(node aerolapi.Node) {
		g.api.mu.Lock()
		defer g.api.mu.Unlock()
		g.api.nodes[n.Name] = node
	}
	began := deadline.Add(time.Hour)
	g.now = began
	refuse.Store(true)
	answer(aerolapi.Node{Alive: true, SandboxesOwned: 2})
	g.reconcile(n.Name)
	answer(aerolapi.Node{SandboxesOwned: 2})
	g.now = began.Add(lostFailoverBound - time.Second)
	g.reconcile(n.Name)
	got := g.node(n.Name)
	if len(g.api.deleted) != 0 || got.Status.State == v1.StateRemoved {
		t.Fatalf("a dead answer inside the bound from the refusals' start ended the moves: deleted %v", g.api.deleted)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != refusedViewsDisagreePastDeadline {
		t.Fatalf("condition %+v, want reason %s", cond, refusedViewsDisagreePastDeadline)
	}
	g.now = began.Add(lostFailoverBound)
	g.reconcile(n.Name)
	if got := g.node(n.Name); len(g.api.deleted) != 1 || got.Status.State != v1.StateRemoved {
		t.Fatalf("at the bound: deleted %v, state %s", g.api.deleted, got.Status.State)
	}
}

// The webhook's twin: deleting an AerolNode cleans up its worker pod and
// token in the worker namespace, which owner references cannot reach.
func TestNodeCleanupAcrossNamespaces(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-fffff", v1.RoleWorker, "general", "z-a")
	n.Finalizers = []string{"test/hold"}
	g := newNodeRig(t, c, n)
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) == nil {
		t.Fatal("no pod")
	}
	if err := g.cl.Delete(context.Background(), g.node(n.Name)); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) != nil {
		t.Fatal("worker pod left behind")
	}
}

// A worker AerolNode deleted outright (no finalizer held it): its pod and
// join Secret in the worker namespace, where no owner reference reaches,
// go with it. Pods of nodes that still exist are left alone, even while
// the cache has not seen them yet.
func TestNodeSweepsAGoneWorker(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-hhhhh", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n)
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) == nil {
		t.Fatal("no pod")
	}
	// A join Secret an operator before §15.2 made goes with the node too.
	s := corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testWorkerNS, Name: JoinSecret(n.Name)}}
	if err := g.cl.Create(context.Background(), &s); err != nil {
		t.Fatal(err)
	}

	// The cache does not have the node yet; the API server does.
	behind := newFakeClient(t)
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*v1.AerolNode); ok {
				return behind.Get(ctx, key, obj, opts...)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	g.r.Reader = g.cl
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) == nil {
		t.Fatal("a live node's pod was swept on a stale cache")
	}
	g.r.Client, g.r.Reader = g.cl, nil

	if err := g.cl.Delete(context.Background(), g.node(n.Name)); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) != nil {
		t.Fatal("worker pod left behind")
	}
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testWorkerNS, Name: JoinSecret(n.Name)}, &s); !apierrors.IsNotFound(err) {
		t.Fatalf("join secret left behind: %v", err)
	}
	g.reconcile(n.Name) // nothing left: a no-op

	// A pod by that name that is not this node's is not touched.
	other := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "prod-general-iiiii", Namespace: testWorkerNS}}
	if err := g.cl.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	g.reconcile("prod-general-iiiii")
	if g.pod(testWorkerNS, "prod-general-iiiii") == nil {
		t.Fatal("swept a pod the operator did not make")
	}
	// One namespace: owner references do it.
	g.r.WorkerNamespace = testNS
	if err := g.r.sweepGone(context.Background(), types.NamespacedName{Namespace: testNS, Name: "x"}); err != nil {
		t.Fatal(err)
	}
}

func TestDecommissionDefaultsAndDrift(t *testing.T) {
	if drainWindow(nil) != defaultDrainWindow || drainWindow(&v1.WorkerPoolSpec{Provisioner: "eks-managed"}) != eksManagedDrain {
		t.Fatal("drain window defaults")
	}
	if decomDeadline(nil) != defaultDecomDeadline {
		t.Fatal("deadline default")
	}
	c := bootstrapped(testCluster())
	n := node("prod-general-ggggg", v1.RoleWorker, "general", "z-a")
	m7 := machine("m7")
	m7.Labels[karpenterNodePoolLabel] = "general"
	g := newNodeRig(t, c, n, m7)
	nc := &unstructured.Unstructured{}
	nc.SetGroupVersionKind(nodeClaimGVK)
	nc.SetName("nc-1")
	_ = unstructured.SetNestedField(nc.Object, "m7", "status", "nodeName")
	_ = unstructured.SetNestedSlice(nc.Object, []any{map[string]any{"type": "Drifted", "status": "True"}}, "status", "conditions")
	if err := g.cl.Create(context.Background(), nc); err != nil {
		t.Skipf("the fake client cannot hold a NodeClaim: %v", err)
	}
	m8 := machine("m8")
	m8.Labels[karpenterNodePoolLabel] = "general"
	if !g.r.nodeClaimDrifted(context.Background(), m7) || g.r.nodeClaimDrifted(context.Background(), m8) {
		t.Fatal("drift not read")
	}
	// A machine Karpenter did not make (no NodePool label) has no NodeClaim:
	// it is not read, even when one names it.
	reads := 0
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*unstructured.UnstructuredList); ok {
				reads++
			}
			return c.List(ctx, list, opts...)
		},
	})
	if g.r.nodeClaimDrifted(context.Background(), machine("m7")) || reads != 0 {
		t.Fatalf("an unlabeled machine read NodeClaims (%d reads)", reads)
	}
	g.r.Client = g.cl
	g.r.retireMachine(context.Background(), "m7")
	if g.r.nodeClaim(context.Background(), "m7") != nil {
		t.Fatal("NodeClaim not deleted")
	}
}

// A worker whose machine fails the preflight (P10) stays out of service with
// the check's own reason, keeps its pod (and so its machine), and serves
// once a retry passes.
func TestNodePreflightFailed(t *testing.T) {
	c := bootstrapped(testCluster())
	g := newNodeRig(t, c, node("prod-general-ccccc", v1.RoleWorker, "general", "z-a"), machine("m1"))
	g.reconcile("prod-general-ccccc")
	p := g.pod(testWorkerNS, "prod-general-ccccc")
	p.Spec.NodeName = "m1"
	if err := g.cl.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	why := "preflight failed: br_netfilter: the br_netfilter kernel module is not loaded (fix: load it)"
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: PreflightContainer,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1,
			Message: "CHECK  STATUS  DETAIL\nbr_netfilter  fail  not loaded\n" + why + "\n"}}}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.reconcile("prod-general-ccccc")
	if n := g.node("prod-general-ccccc"); n.Status.State != v1.StateFailed || n.Status.Reason != why {
		t.Fatalf("status = %s %q, want Failed %q", n.Status.State, n.Status.Reason, why)
	}
	if g.pod(testWorkerNS, "prod-general-ccccc") == nil {
		t.Fatal("the pod holding the bad machine was deleted")
	}
	// The machine is fixed: the kubelet's retry passes and the agent runs.
	p = g.pod(testWorkerNS, "prod-general-ccccc")
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: PreflightContainer,
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.running(p, "m1", true)
	g.api.nodes["prod-general-ccccc"] = aerolapi.Node{Alive: true, Version: "v0.7.2"}
	g.reconcile("prod-general-ccccc")
	if n := g.node("prod-general-ccccc"); n.Status.State != v1.StateServing {
		t.Fatalf("after the fix: %s %q", n.Status.State, n.Status.Reason)
	}
}

func TestPreflightFailedReason(t *testing.T) {
	term := func(code int32, msg string) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{ExitCode: code, Message: msg}
	}
	long := strings.Repeat("x", 2000)
	cases := []struct {
		name string
		cs   corev1.ContainerStatus
		want string
	}{
		{name: "failed now", cs: corev1.ContainerStatus{Name: PreflightContainer, State: corev1.ContainerState{Terminated: term(1, "a\nlast line\n")}}, want: "last line"},
		{name: "no message", cs: corev1.ContainerStatus{Name: PreflightContainer, State: corev1.ContainerState{Terminated: term(2, "")}}, want: "preflight failed (exit 2)"},
		{name: "passed", cs: corev1.ContainerStatus{Name: PreflightContainer, State: corev1.ContainerState{Terminated: term(0, "")}}},
		{name: "running again after a failure", cs: corev1.ContainerStatus{Name: PreflightContainer,
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}, LastTerminationState: corev1.ContainerState{Terminated: term(1, "old")}}},
		{name: "not started", cs: corev1.ContainerStatus{Name: PreflightContainer}},
		{name: "another container", cs: corev1.ContainerStatus{Name: SetupContainer, State: corev1.ContainerState{Terminated: term(1, "x")}}},
		{name: "kept short", cs: corev1.ContainerStatus{Name: PreflightContainer, State: corev1.ContainerState{Terminated: term(1, long)}}, want: long[:1024]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{tc.cs}}}
			if got := preflightFailed(pod); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Without a leader no join token can be made, and none is needed to make a
// pod: a server made again keeps its identity on its disk, and any pod
// that needs a token asks the operator once it runs, until a leader is back.
// The maintenance pod, how a cluster that lost quorum is repaired, never asks.
func TestNodeServersComeBackWithoutQuorum(t *testing.T) {
	c := bootstrapped(testCluster())
	srv, wrk := node("prod-server-1", v1.RoleServer, "", "z-b"), node("prod-general-eeeee", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, srv, wrk, machine("m1"))
	g.api.mintErr = errors.New("no leader")
	g.reconcile(srv.Name)
	g.reconcile(wrk.Name)
	for _, p := range []*corev1.Pod{g.pod(testNS, srv.Name), g.pod(testWorkerNS, wrk.Name)} {
		if p == nil {
			t.Fatal("a pod was not made without a leader")
		}
	}
	checkJoinsFromOperator(t, g.pod(testNS, srv.Name), "server")
	if len(g.api.minted) != 0 {
		t.Fatalf("tokens made for pods that did not ask: %v", g.api.minted)
	}
}

// A server pod an older operator made without a token, whose disk held no
// identity, waits for a join Secret no operator makes now. It is made
// again, to ask the operator; a server pod whose setup works is left alone.
func TestNodeRemakesAServerPodWaitingForAJoinSecret(t *testing.T) {
	c := bootstrapped(testCluster())
	srv := node("prod-server-1", v1.RoleServer, "", "z-b")
	g := newNodeRig(t, c, srv, machine("m1"))
	g.reconcile(srv.Name)
	p := g.pod(testNS, srv.Name)
	// As the older operator stamped it: an optional join Secret volume.
	p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: JoinVolume, VolumeSource: corev1.VolumeSource{
		Secret: &corev1.SecretVolumeSource{SecretName: JoinSecret(srv.Name), Optional: ptr(true)}}})
	p.Spec.NodeName = "m1"
	if err := g.cl.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) == nil {
		t.Fatal("a server pod whose setup did not fail was ended")
	}
	p = g.pod(testNS, srv.Name)
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: SetupContainer,
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 2}},
		State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) != nil {
		t.Fatal("the server pod waiting for a join Secret was not made again")
	}
	g.reconcile(srv.Name)
	checkJoinsFromOperator(t, g.pod(testNS, srv.Name), "server")
}

// A server pod stamped with the operator's CA before it was renewed cannot
// trust the operator's answer: once its setup fails it is made again with
// the current CA. One stamped with the current CA is left to retry.
func TestNodeRemakesAServerPodWithAnOldCA(t *testing.T) {
	c := bootstrapped(testCluster())
	srv := node("prod-server-2", v1.RoleServer, "", "z-c")
	g := newNodeRig(t, c, srv, machine("m1"))
	g.reconcile(srv.Name)
	failSetup := func() {
		t.Helper()
		p := g.pod(testNS, srv.Name)
		p.Spec.NodeName = "m1"
		if err := g.cl.Update(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		p = g.pod(testNS, srv.Name)
		p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: SetupContainer,
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1}}}}
		if err := g.cl.Status().Update(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	failSetup()
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) == nil {
		t.Fatal("a server pod with the current CA was made again")
	}
	// The CA is renewed (another certificate in ca.crt).
	renewed := otherJoinCA(t)
	g.r.JoinCA = func() ([]byte, error) { return renewed, nil }
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) != nil {
		t.Fatal("a server pod that trusts the old CA was not made again")
	}
	g.reconcile(srv.Name)
	p := g.pod(testNS, srv.Name)
	setup := p.Spec.InitContainers[containerIndex(p.Spec.InitContainers, SetupContainer)]
	if got, _ := base64.StdEncoding.DecodeString(envValue(setup.Env, JoinCAEnv)); string(got) != string(renewed) {
		t.Fatal("the new pod does not trust the renewed CA")
	}
	// The CA cannot be read for a moment: nothing is made again for it.
	failSetup()
	g.r.JoinCA = func() ([]byte, error) { return nil, errors.New("gone") }
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) == nil {
		t.Fatal("a server pod was made again on an unreadable CA")
	}
}

func TestNodeMaintenanceWithoutQuorum(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-server-2", v1.RoleServer, "", "z-c")
	n.Annotations = map[string]string{v1.AnnotationMaintenance: "true"}
	g := newNodeRig(t, c, n)
	g.api.mintErr = errors.New("no leader")
	g.reconcile(n.Name)
	p := g.pod(testNS, n.Name)
	if p == nil || p.Labels[v1.AnnotationMaintenance] != "true" || len(p.Spec.InitContainers) != 0 {
		t.Fatalf("held pod without a leader = %+v", p)
	}
}

// A pod made again during an upgrade keeps the version last ordered for its
// node, so the image swap that follows never moves it back down; a node
// with no turn yet takes spec.version.
func TestNodePodMadeAgainKeepsItsVersion(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2
	held := node("prod-general-fffff", v1.RoleWorker, "general", "z-a")
	held.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.1"}
	fresh := node("prod-general-ggggg", v1.RoleWorker, "general", "z-b")
	g := newNodeRig(t, c, held, fresh, machine("m1"))
	g.reconcile(held.Name)
	g.reconcile(fresh.Name)
	image := func(name string) string {
		p := g.pod(testWorkerNS, name)
		return p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image
	}
	if got := image(held.Name); got != "registry.example/aerol/aerolvm:v0.7.1" {
		t.Fatalf("pod made before its turn runs %s", got)
	}
	if got := image(fresh.Name); got != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatalf("a new node runs %s", got)
	}
	p := g.pod(testWorkerNS, held.Name)
	g.running(p, "m1", false)
	g.reconcile(held.Name) // swapAgent with the same version: no patch back
	if got := image(held.Name); got != "registry.example/aerol/aerolvm:v0.7.1" || g.node(held.Name).Status.State == v1.StateRestarting {
		t.Fatalf("swapped to %s, state %s", got, g.node(held.Name).Status.State)
	}
}

// A pod the scheduler cannot place says why on its AerolNode, so `kubectl
// get aerolnodes` shows "Insufficient cpu" instead of a bare Pending.
func TestNodePendingSaysWhy(t *testing.T) {
	c := bootstrapped(testCluster())
	g := newNodeRig(t, c, node("prod-general-jjjjj", v1.RoleWorker, "general", "z-a"))
	g.reconcile("prod-general-jjjjj") // makes the pod
	g.reconcile("prod-general-jjjjj")
	if n := g.node("prod-general-jjjjj"); n.Status.State != v1.StatePending || n.Status.Reason != "waiting for a machine" {
		t.Fatalf("before the scheduler says anything: %+v", n.Status)
	}
	p := g.pod(testWorkerNS, "prod-general-jjjjj")
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: corev1.PodReasonUnschedulable,
		Message: "0/6 nodes are available: 1 Insufficient cpu, 5 node(s) didn't match Pod's node affinity/selector."}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.reconcile("prod-general-jjjjj")
	if n := g.node("prod-general-jjjjj"); n.Status.State != v1.StatePending || !strings.Contains(n.Status.Reason, "Insufficient cpu") {
		t.Fatalf("unschedulable pod: %+v", n.Status)
	}
	long := &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse,
		Reason: corev1.PodReasonUnschedulable, Message: strings.Repeat("x", 500)}}}}
	if got := waitingForMachine(long); len(got) > 300 || !strings.HasSuffix(got, "...") {
		t.Fatalf("a long message is not cut: %d chars", len(got))
	}
}

// endPodPhase marks p ended (Failed or Succeeded) with reason, as the
// kubelet leaves an evicted or shut-down pod.
func (g *nodeRig) endPodPhase(p *corev1.Pod, phase corev1.PodPhase, reason string) {
	g.t.Helper()
	p.Status.Phase, p.Status.Reason = phase, reason
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: AgentContainer, Ready: false,
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 137, Reason: "Error"}}}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

// A pod that ended for good (evicted, or stopped by a machine's shutdown)
// is never ready again. It must not hold its node's slot as Joining
// forever (review R2): a gateway or worker is lost and replaced, a server
// gets a new pod with the same name and volume, and a decommission goes on
// without it.
func TestTerminalPodRetires(t *testing.T) {
	for _, tc := range []struct {
		name, node, role, pool string
		phase                  corev1.PodPhase
		reason                 string
		decommission           bool
	}{
		{name: "evicted worker", node: "prod-general-term1", role: v1.RoleWorker, pool: "general", phase: corev1.PodFailed, reason: "Evicted"},
		{name: "worker stopped by its machine's shutdown", node: "prod-general-term2", role: v1.RoleWorker, pool: "general", phase: corev1.PodFailed, reason: "Terminated"},
		{name: "completed gateway", node: "prod-gateway-term3", role: v1.RoleGateway, phase: corev1.PodSucceeded},
		{name: "evicted server", node: "prod-server-1", role: v1.RoleServer, phase: corev1.PodFailed, reason: "Evicted"},
		{name: "evicted decommissioning worker", node: "prod-general-term4", role: v1.RoleWorker, pool: "general", phase: corev1.PodFailed, reason: "Evicted", decommission: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := node(tc.node, tc.role, tc.pool, "z-a")
			g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
			ns := g.r.podNamespace(n)
			g.reconcile(tc.node)
			p := g.pod(ns, tc.node)
			if p == nil {
				t.Fatal("no pod")
			}
			g.running(p, "m1", true)
			g.api.nodes[tc.node] = aerolapi.Node{Alive: true}
			g.reconcile(tc.node)
			if tc.decommission {
				// The leader refuses to evacuate a node gossip sees dead
				// (ErrNodeNotAlive): only the dead-owner failover can.
				g.api.evacuate = func(id string, _ aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
					if n, _ := g.api.GetNode(context.Background(), id); !n.Alive {
						return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "node is not alive"}
					}
					return aerolapi.EvacuateResult{RemainingMovable: 1}, nil
				}
				got := g.node(tc.node)
				got.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
				if err := g.cl.Update(context.Background(), got); err != nil {
					t.Fatal(err)
				}
			}
			lostBefore := testutilCounter(workerPodsLost)
			g.endPodPhase(g.pod(ns, tc.node), tc.phase, tc.reason)
			g.reconcile(tc.node)
			if g.pod(ns, tc.node) != nil {
				t.Fatal("an ended pod was kept")
			}
			// Its machine's gossip sees it gone.
			g.api.nodes[tc.node] = aerolapi.Node{Alive: false}
			got := g.node(tc.node)
			switch {
			case tc.role == v1.RoleServer:
				if got.Status.State != v1.StateRestarting || !strings.Contains(got.Status.Reason, "pod ended: Failed (Evicted)") {
					t.Fatalf("server state %s (%s)", got.Status.State, got.Status.Reason)
				}
				g.reconcile(tc.node)
				again := g.pod(ns, tc.node)
				if again == nil {
					t.Fatal("the server got no new pod")
				}
				if !podMounts(again, PVCName(tc.node)) {
					t.Fatal("the server's new pod lost its volume")
				}
				if len(g.api.deleted) != 0 || len(g.api.gone) != 0 {
					t.Fatalf("a server with its disk left the cluster: deleted %v gone %v", g.api.deleted, g.api.gone)
				}
				return
			case tc.decommission:
				for range 3 {
					g.reconcile(tc.node)
				}
				if got := g.node(tc.node); got != nil && got.Status.State != v1.StateRemoved {
					t.Fatalf("the decommission stopped at %s (%s)", got.Status.State, got.Status.Reason)
				}
				return
			}
			if got.Status.State != v1.StateSuspect {
				t.Fatalf("state %s (%s)", got.Status.State, got.Status.Reason)
			}
			for range 3 {
				g.reconcile(tc.node)
			}
			if got := g.node(tc.node); got != nil {
				t.Fatalf("the node was not removed for a replacement: %s (%s)", got.Status.State, got.Status.Reason)
			}
			if len(g.api.deleted) != 1 {
				t.Fatalf("left the cluster %v times", g.api.deleted)
			}
			want := 0.0
			if tc.role == v1.RoleWorker {
				want = 1
			}
			if d := testutilCounter(workerPodsLost) - lostBefore; d != want {
				t.Fatalf("lost workers counted %v times, want %v", d, want)
			}
		})
	}
}

// An agent that is not ready in a running pod is a restart, not an end:
// the pod stays.
func TestUnreadyRunningPodIsNotRetired(t *testing.T) {
	n := node("prod-general-unready", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	g.reconcile(n.Name)
	g.running(g.pod(testWorkerNS, n.Name), "m1", false)
	for range 3 {
		g.reconcile(n.Name)
	}
	if g.pod(testWorkerNS, n.Name) == nil {
		t.Fatal("a running pod whose agent is not ready yet was deleted")
	}
	if got := g.node(n.Name); got.Status.State != v1.StateJoining {
		t.Fatalf("state %s", got.Status.State)
	}
}

// notReadySince makes p's agent not ready, with the pod's Ready condition
// false since at, as the kubelet reports it.
func (g *nodeRig) notReadySince(p *corev1.Pod, at time.Time) {
	g.t.Helper()
	g.running(p, p.Spec.NodeName, false)
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(at)}}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

// servingThenDeleted makes a node of role serve, then has the cluster
// delete it (`aerolvm delete node`: gossip and the FSM drop it, and a
// server answers its read with node_deleted unless oldServer).
func servingThenDeleted(t *testing.T, name, role, pool string, oldServer bool) *nodeRig {
	t.Helper()
	n := node(name, role, pool, "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	ns := g.r.podNamespace(n)
	g.reconcile(name)
	g.running(g.pod(ns, name), "m1", true)
	g.api.nodes[name] = aerolapi.Node{Alive: true}
	g.reconcile(name)
	if got := g.node(name); got.Status.State != v1.StateServing {
		t.Fatalf("not serving before the delete: %s (%s)", got.Status.State, got.Status.Reason)
	}
	g.api.mu.Lock()
	delete(g.api.nodes, name)
	if !oldServer {
		g.api.denied = map[string]bool{name: true}
	}
	g.api.mu.Unlock()
	return g
}

// A gateway or worker the cluster deleted (`aerolvm delete node`) while it
// was not decommissioning never serves again: every member refuses it.
// Its agent then fails /ready, which needs the servers, so observe never
// read the node, and the AerolNode stayed Restarting or Joining for good,
// holding its slot of the pool. Now a node whose pod has not been ready for
// a while is read (at most once a minute, each read bounded by
// deletedReadTimeout), and one the cluster answers deleted is retired: it
// leaves the cluster again (a repeat delete, which reruns the hand-off),
// and the AerolNode is removed, its pod with it, so the pool can replace
// it. It is not counted as a lost worker: a node delete is planned. A
// server from before the code answers a plain 404: today's Restarting. A
// server is never retired: it keeps its name and its disk.
func TestObserveRetiresANodeTheClusterDeleted(t *testing.T) {
	for _, tc := range []struct {
		name, node, role, pool string
		// ready: its agent stays ready after the delete; otherwise its pod
		// has not been ready for notReadyFor.
		ready       bool
		notReadyFor time.Duration
		oldServer   bool
		wantRetired bool
		// wantReads are the node reads of the first pass after the delete.
		wantReads int
	}{
		{name: "a worker stuck not ready", node: "prod-general-del01", role: v1.RoleWorker, pool: "general", notReadyFor: 3 * time.Minute, wantRetired: true, wantReads: 1},
		{name: "a gateway whose agent stays ready", node: "prod-gateway-del02", role: v1.RoleGateway, ready: true, wantRetired: true, wantReads: 1},
		{name: "a worker not ready for a short while is not read", node: "prod-general-del03", role: v1.RoleWorker, pool: "general", notReadyFor: 30 * time.Second},
		{name: "a server from before the code: a plain 404", node: "prod-general-del04", role: v1.RoleWorker, pool: "general", notReadyFor: 3 * time.Minute, oldServer: true, wantReads: 1},
		{name: "a ready server is not retired", node: "prod-server-1", role: v1.RoleServer, ready: true, wantReads: 1},
		{name: "a server stuck not ready is not read or retired", node: "prod-server-2", role: v1.RoleServer, notReadyFor: 3 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := servingThenDeleted(t, tc.node, tc.role, tc.pool, tc.oldServer)
			ns := g.r.podNamespace(node(tc.node, tc.role, tc.pool, "z-a"))
			if !tc.ready {
				g.notReadySince(g.pod(ns, tc.node), g.now.Add(-tc.notReadyFor))
			}
			reads := func() int {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				return g.api.nodeReads
			}
			before, lostBefore := reads(), testutilCounter(workerPodsLost)
			g.reconcile(tc.node)
			if got := reads() - before; got != tc.wantReads {
				t.Fatalf("%d node reads, want %d", got, tc.wantReads)
			}
			if !tc.ready && tc.wantReads > 0 {
				// The not-ready read has its own short bound.
				if dl := g.api.nodeDeadline; dl.IsZero() || time.Until(dl) > deletedReadTimeout {
					t.Fatalf("the not-ready read's deadline is %v away, want at most %v", time.Until(dl), deletedReadTimeout)
				}
			}
			if d := testutilCounter(workerPodsLost) - lostBefore; d != 0 {
				t.Fatalf("lost workers counted %v times for a node delete", d)
			}
			got := g.node(tc.node)
			if !tc.wantRetired {
				if g.pod(ns, tc.node) == nil || got.Status.State == v1.StateRemoved || len(g.api.deleted) != 0 {
					t.Fatalf("retired: pod kept %v, state %s, deletes %v", g.pod(ns, tc.node) != nil, got.Status.State, g.api.deleted)
				}
				if !tc.ready && got.Status.State != v1.StateRestarting {
					t.Fatalf("state %s, want Restarting as before", got.Status.State)
				}
				if tc.oldServer {
					// At most one read a minute while it stays not ready.
					g.reconcile(tc.node)
					if got := reads() - before; got != 1 {
						t.Fatalf("%d node reads in two passes within a minute, want 1", got)
					}
					g.now = g.now.Add(time.Minute + time.Second)
					g.reconcile(tc.node)
					if got := reads() - before; got != 2 {
						t.Fatalf("%d node reads a minute later, want 2", got)
					}
				}
				return
			}
			if got.Status.State != v1.StateRemoved {
				t.Fatalf("state %s (%s): a node the cluster deleted still holds its slot", got.Status.State, got.Status.Reason)
			}
			if len(g.api.deleted) != 1 || g.api.deleteForced[0] {
				t.Fatalf("node deletes %v (forced %v), want one, not forced", g.api.deleted, g.api.deleteForced)
			}
			pod := g.pod(ns, tc.node)
			g.reconcile(tc.node) // Removed: the AerolNode goes
			if g.node(tc.node) != nil {
				t.Fatal("the AerolNode was not removed for a replacement")
			}
			if ns == testNS {
				// A gateway's pod shares the AerolNode's namespace: its
				// owner reference has the garbage collector take it.
				if pod == nil || !metav1.IsControlledBy(pod, got) {
					t.Fatal("the gateway's pod is not owned by its AerolNode")
				}
				return
			}
			g.reconcile(tc.node) // gone: the worker namespace's sweep
			if g.pod(ns, tc.node) != nil {
				t.Fatal("the worker's pod outlived its AerolNode")
			}
		})
	}
}

// A repeat delete that fails (a leader change, a server out of reach)
// changes nothing: the pod and the AerolNode stay, and the next read, a
// minute later, retires the node.
func TestRetireDeletedRetriesAFailedDelete(t *testing.T) {
	g := servingThenDeleted(t, "prod-general-del05", v1.RoleWorker, "general", false)
	name := "prod-general-del05"
	g.api.mu.Lock()
	g.api.deleteErr = &aerolapi.Error{Status: http.StatusServiceUnavailable, Reason: "no leader"}
	g.api.mu.Unlock()
	g.notReadySince(g.pod(testWorkerNS, name), g.now.Add(-3*time.Minute))
	g.reconcile(name)
	if g.pod(testWorkerNS, name) == nil || g.node(name).Status.State == v1.StateRemoved {
		t.Fatal("a failed delete still retired the node")
	}
	g.api.mu.Lock()
	g.api.deleteErr = nil
	g.api.mu.Unlock()
	g.now = g.now.Add(time.Minute + time.Second)
	g.reconcile(name)
	if g.node(name).Status.State != v1.StateRemoved || len(g.api.deleted) != 2 {
		t.Fatalf("not retired on the next read: deletes %v", g.api.deleted)
	}
}

// The AerolNode is marked Removed before its pod goes. Should that status
// write fail (a conflict), the pod is still there: the next pass reads the
// node again and retires it, and lost() never takes it for a pod that
// ended without a decommission, which would count a lost worker and page.
func TestRetireDeletedSurvivesAFailedStatusWrite(t *testing.T) {
	name := "prod-general-del06"
	g := servingThenDeleted(t, name, v1.RoleWorker, "general", false)
	g.notReadySince(g.pod(testWorkerNS, name), g.now.Add(-3*time.Minute))
	conflicts := 1
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if _, ok := obj.(*v1.AerolNode); ok && conflicts > 0 {
				conflicts--
				return apierrors.NewConflict(schema.GroupResource{Resource: "aerolnodes"}, obj.GetName(), errors.New("changed"))
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	lostBefore := testutilCounter(workerPodsLost)
	if _, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: name}}); err == nil {
		t.Fatal("the status write did not fail")
	}
	if g.pod(testWorkerNS, name) == nil {
		t.Fatal("the pod went before the AerolNode was marked Removed")
	}
	g.reconcile(name)
	if got := g.node(name); got.Status.State != v1.StateRemoved {
		t.Fatalf("state %s (%s) after the retry", got.Status.State, got.Status.Reason)
	}
	if d := testutilCounter(workerPodsLost) - lostBefore; d != 0 {
		t.Fatalf("lost workers counted %v times", d)
	}
}

// The in-memory notes behind the two cuts: when each not-ready node was
// last read (deletedReads), and which nodes the leader last refused as not
// alive (noteDrain). Old notes go, so AerolNodes that went away leave none.
func TestDeletedReadsAndDrainNotes(t *testing.T) {
	t0 := time.Unix(2_000_000_000, 0)
	var d deletedReads
	for _, tc := range []struct {
		name string
		key  string
		at   time.Time
		want bool
	}{
		{name: "first read", key: "a/1", at: t0, want: true},
		{name: "within a minute", key: "a/1", at: t0.Add(59 * time.Second)},
		{name: "another node", key: "b/2", at: t0.Add(59 * time.Second), want: true},
		{name: "a minute later", key: "a/1", at: t0.Add(time.Minute), want: true},
	} {
		if got := d.due(tc.key, tc.at); got != tc.want {
			t.Fatalf("%s: due %v, want %v", tc.name, got, tc.want)
		}
	}
	d.due("c/3", t0.Add(12*time.Minute))
	if _, ok := d.m["b/2"]; ok || len(d.m) != 1 {
		t.Fatalf("notes %v: the old ones stayed", d.m)
	}
	d.forget("c/3")
	if len(d.m) != 0 {
		t.Fatalf("notes %v after forget", d.m)
	}

	var e evacuations
	e.noteDrain("a/1", true)
	if !e.drainSeen("a/1") || e.drainSeen("b/2") {
		t.Fatal("drain notes wrong")
	}
	e.drained["old/9"] = time.Now().Add(-evacuateKeep - time.Minute)
	e.noteDrain("b/2", true)
	if e.drainSeen("old/9") || !e.drainSeen("b/2") {
		t.Fatal("an old drain note stayed")
	}
	e.noteDrain("a/1", false)
	if e.drainSeen("a/1") {
		t.Fatal("a refusal as not drained kept the note")
	}
}

func podMounts(p *corev1.Pod, claim string) bool {
	for _, v := range p.Spec.Volumes {
		if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == claim {
			return true
		}
	}
	return false
}

// decommissioning returns a serving worker on m1 whose decommission is
// past its drain window, so its next pass evacuates.
func decommissioning(t *testing.T, g *nodeRig, name string) {
	t.Helper()
	g.reconcile(name)
	g.running(g.pod(testWorkerNS, name), "m1", true)
	g.api.mu.Lock()
	g.api.nodes[name] = aerolapi.Node{Alive: true, SandboxesOwned: 4, SandboxesRunning: 4}
	g.api.mu.Unlock()
	g.reconcile(name) // it serves: the operator has seen it in the cluster
	n := g.node(name)
	if n.Status.State != v1.StateServing || n.Status.LastUpdated.IsZero() {
		t.Fatalf("worker not serving before its decommission: %s (%s)", n.Status.State, n.Status.Reason)
	}
	n.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
	if err := g.cl.Update(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	g.reconcile(name) // the drain window starts
	g.now = g.now.Add(defaultDrainWindow + time.Second)
}

// One slow evacuate pass must not hold the node controller (review R3): a
// pass can take minutes, and a reconcile that waited for it held a worker
// that long. Now the reconcile comes back for the answer, starts no second
// pass and makes no second cordon meanwhile, and another node's reconcile
// runs while the pass is still out.
func TestSlowEvacuateDoesNotBlockAnotherNode(t *testing.T) {
	c := bootstrapped(testCluster())
	slow := node("prod-general-slow1", v1.RoleWorker, "general", "z-a")
	other := node("prod-general-other", v1.RoleWorker, "general", "z-b")
	g := newNodeRig(t, c, slow, other, machine("m1"))
	g.r.EvacuateWait = 20 * time.Millisecond
	decommissioning(t, g, slow.Name)
	release := make(chan struct{})
	var mu sync.Mutex
	passes := 0
	g.api.evacuate = func(id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		mu.Lock()
		passes++
		mu.Unlock()
		<-release
		return aerolapi.EvacuateResult{Moved: []string{"a", "b"}, RemainingMovable: 2}, nil
	}
	cordons := len(g.api.cordoned)
	start := time.Now()
	res := g.reconcile(slow.Name)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the reconcile waited %s for a pass still running", d)
	}
	if res.RequeueAfter != evacuatePoll {
		t.Fatalf("requeue %v, want %v", res.RequeueAfter, evacuatePoll)
	}
	if got := g.node(slow.Name); got.Status.State != v1.StateDecommissioning {
		t.Fatalf("state %s", got.Status.State)
	}
	// Another node is reconciled meanwhile.
	g.reconcile(other.Name)
	if g.pod(testWorkerNS, other.Name) == nil {
		t.Fatal("another node got no pod while a pass ran")
	}
	// Coming back while the pass runs: no second pass, no second cordon.
	g.reconcile(slow.Name)
	g.api.mu.Lock()
	cordoned := len(g.api.cordoned)
	g.api.mu.Unlock()
	mu.Lock()
	n := passes
	mu.Unlock()
	if n != 1 || cordoned != cordons+1 {
		t.Fatalf("passes %d, cordons %d (want 1, %d)", n, cordoned, cordons+1)
	}
	close(release)
	run := g.r.evacuations().get(evacKey(g.node(slow.Name)))
	if run == nil || !run.wait(5*time.Second) {
		t.Fatal("the pass never ended")
	}
	g.reconcile(slow.Name)
	got := g.node(slow.Name)
	if d := got.Status.Decommission; d == nil || d.Moved != 2 || d.Remaining != 2 {
		t.Fatalf("the pass's answer was not taken: %+v", got.Status.Decommission)
	}
	if g.r.evacuations().get(evacKey(got)) != nil {
		t.Fatal("a taken answer was kept")
	}
}

// A pass that started before the deadline did not stop the rest, even when
// its answer comes after the deadline: the node is not deleted on it, and
// the next pass stops the rest.
func TestEvacuateAnswerAfterTheDeadline(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-late1", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.r.EvacuateWait = 20 * time.Millisecond
	decommissioning(t, g, n.Name)
	release := make(chan struct{})
	var mu sync.Mutex
	var reqs []aerolapi.EvacuateRequest
	g.api.evacuate = func(id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		mu.Lock()
		reqs = append(reqs, req)
		mu.Unlock()
		if !req.StopRemaining {
			<-release
			return aerolapi.EvacuateResult{Moved: []string{"a"}, Remaining: 2}, nil
		}
		return aerolapi.EvacuateResult{Stopped: 2, Done: true}, nil
	}
	g.reconcile(n.Name) // the pass starts, before the deadline
	g.now = g.now.Add(defaultDecomDeadline)
	close(release)
	run := g.r.evacuations().get(evacKey(g.node(n.Name)))
	if run == nil || !run.wait(5*time.Second) {
		t.Fatal("the pass never ended")
	}
	g.reconcile(n.Name) // its answer, after the deadline
	g.api.mu.Lock()
	deleted := len(g.api.deleted)
	g.api.mu.Unlock()
	if deleted != 0 {
		t.Fatal("the node was deleted on a pass that stopped nothing")
	}
	g.reconcile(n.Name) // the next pass stops the rest
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 2 || !reqs[1].StopRemaining {
		t.Fatalf("passes %+v", reqs)
	}
	if got := g.node(n.Name); got.Status.State != v1.StateRemoved {
		t.Fatalf("state %s (%s)", got.Status.State, got.Status.Reason)
	}
}

// The contract the server's half of the m1d-2 fix relies on (a sandbox
// that cannot move is not counted as movable, and past the deadline one
// whose last move fails stops with the rest). Before the deadline, a pass
// that leaves only sandboxes that stay keeps the decommission going: they
// stop at the deadline. Past it, a pass that still counts a movable
// sandbox keeps it going too, and the first pass that stopped the rest
// with nothing movable left ends it, though they are still placed (Done is
// false): the node is deleted and they are orphaned.
func TestDecommissionEndsAtTheDeadlineWhenNothingLeftCanMove(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-stuck", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	var mu sync.Mutex
	movable := 0
	var reqs []aerolapi.EvacuateRequest
	failed := map[string]string{
		"sb-a": "not moved: worker refuses to move it: a sandbox from the warm pool moves by recreate only",
		"sb-b": "not moved: no other worker can restore its memory",
	}
	g.api.evacuate = func(_ string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		mu.Lock()
		defer mu.Unlock()
		reqs = append(reqs, req)
		if !req.StopRemaining {
			return aerolapi.EvacuateResult{Failed: failed, Remaining: 2}, nil
		}
		return aerolapi.EvacuateResult{Failed: failed, RemainingMovable: movable, Remaining: 3 - movable, Stopped: 3 - movable}, nil
	}
	deleted := func() int {
		g.api.mu.Lock()
		defer g.api.mu.Unlock()
		return len(g.api.deleted)
	}
	for _, step := range []struct {
		name        string
		pastIt      bool
		movable     int
		wantDeleted int
	}{
		{"before the deadline: they wait for it", false, 0, 0},
		{"past it, a movable sandbox left", true, 1, 0},
		{"past it, nothing movable left", true, 0, 1},
	} {
		mu.Lock()
		movable = step.movable
		mu.Unlock()
		if step.pastIt && g.now.Before(g.node(n.Name).Status.Decommission.Deadline.Time) {
			g.now = g.now.Add(defaultDecomDeadline)
		}
		g.reconcile(n.Name)
		if got := deleted(); got != step.wantDeleted {
			t.Fatalf("%s: node deleted %d times, want %d", step.name, got, step.wantDeleted)
		}
	}
	if got := g.node(n.Name); got.Status.State != v1.StateRemoved || !got.Status.Decommission.NodeDeleted {
		t.Fatalf("state %s (%s), decommission %+v", got.Status.State, got.Status.Reason, got.Status.Decommission)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 3 || reqs[0].StopRemaining || !reqs[1].StopRemaining || !reqs[2].StopRemaining {
		t.Fatalf("passes %+v", reqs)
	}
}

// At most maxEvacuations passes run at once; a node over that waits its
// turn, and an answer nobody came back for is dropped in time.
func TestEvacuationsCap(t *testing.T) {
	e := &evacuations{runs: map[string]*evacRun{}}
	release := make(chan struct{})
	block := func(context.Context) (aerolapi.EvacuateResult, error) {
		<-release
		return aerolapi.EvacuateResult{Done: true}, nil
	}
	for i := range maxEvacuations {
		if e.start(fmt.Sprint("n", i), aerolapi.EvacuateRequest{}, block) == nil {
			t.Fatalf("pass %d refused", i)
		}
	}
	if e.start("over", aerolapi.EvacuateRequest{}, block) != nil {
		t.Fatal("a pass past the cap started")
	}
	close(release)
	for i := range maxEvacuations {
		if !e.get(fmt.Sprint("n", i)).wait(5 * time.Second) {
			t.Fatal("a pass never ended")
		}
	}
	if e.start("over", aerolapi.EvacuateRequest{}, block) == nil {
		t.Fatal("finished passes still count against the cap")
	}
	// An answer older than evacuateKeep goes on the next start.
	e.mu.Lock()
	e.runs["n0"].doneAt = time.Now().Add(-evacuateKeep - time.Minute)
	e.mu.Unlock()
	e.start("another", aerolapi.EvacuateRequest{}, block)
	if e.get("n0") != nil {
		t.Fatal("an old answer nobody came back for was kept")
	}
	if e.get("n1") == nil {
		t.Fatal("a recent answer was dropped")
	}
}

// The node controller runs DefaultNodeConcurrency reconciles at once
// unless told otherwise; controller-runtime's own default is one.
func TestNodeConcurrency(t *testing.T) {
	if got := (&NodeReconciler{}).concurrency(); got != DefaultNodeConcurrency || got < 2 {
		t.Fatalf("default %d", got)
	}
	if got := (&NodeReconciler{MaxConcurrentReconciles: 3}).concurrency(); got != 3 {
		t.Fatalf("set %d", got)
	}
}

// With maxEvacuations passes out, a node waits its turn and says so.
func TestDecommissionWaitsItsTurn(t *testing.T) {
	n := node("prod-general-turn1", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	decommissioning(t, g, n.Name)
	release := make(chan struct{})
	defer close(release)
	for i := range maxEvacuations {
		g.r.evacuations().start(fmt.Sprint("busy", i), aerolapi.EvacuateRequest{}, func(context.Context) (aerolapi.EvacuateResult, error) {
			<-release
			return aerolapi.EvacuateResult{}, nil
		})
	}
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		t.Error("a pass past the cap started")
		return aerolapi.EvacuateResult{}, nil
	}
	if res := g.reconcile(n.Name); res.RequeueAfter != 10*time.Second {
		t.Fatalf("requeue %v", res.RequeueAfter)
	}
	if got := g.node(n.Name); !strings.Contains(got.Status.Reason, "waiting its turn") {
		t.Fatalf("reason %q", got.Status.Reason)
	}
}

// A gateway marked for retirement (a scale-down) loses its pod, waits for
// gossip to see it gone, leaves the cluster and is removed (review R7).
func TestRetireGateway(t *testing.T) {
	n := node("prod-gateway-retire", v1.RoleGateway, "", "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	g.reconcile(n.Name)
	g.running(g.pod(testNS, n.Name), "m1", true)
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	g.reconcile(n.Name)
	got := g.node(n.Name)
	got.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
	if err := g.cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	if g.pod(testNS, n.Name) != nil {
		t.Fatal("a retired gateway kept its pod")
	}
	if got := g.node(n.Name); got.Status.State != v1.StateDecommissioning {
		t.Fatalf("state %s", got.Status.State)
	}
	g.reconcile(n.Name) // gossip still sees it
	if len(g.api.deleted) != 0 {
		t.Fatal("a gateway gossip still sees left the cluster")
	}
	g.api.nodes[n.Name] = aerolapi.Node{Alive: false}
	g.reconcile(n.Name)
	if got := g.node(n.Name); got.Status.State != v1.StateRemoved || len(g.api.deleted) != 1 {
		t.Fatalf("state %s, deleted %v", got.Status.State, g.api.deleted)
	}
	g.reconcile(n.Name)
	if g.node(n.Name) != nil {
		t.Fatal("the retired gateway's AerolNode was kept")
	}
}

// An EKS managed node group evicts for 15 minutes, then gives up with
// PodEvictionFailure (§10.6). With the worker PodDisruptionBudget (#1270)
// holding the eviction, a decommission on such a pool must end first: its
// deadline and drain window are at most 14 minutes, whatever is set; other
// pools keep theirs.
func TestEKSManagedDecommissionFitsTheEvictionWindow(t *testing.T) {
	dur := func(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }
	pool := func(provisioner string, drain, deadline *metav1.Duration) *v1.WorkerPoolSpec {
		return &v1.WorkerPoolSpec{Provisioner: provisioner, Decommission: v1.DecommissionSpec{DrainWindow: drain, Deadline: deadline}}
	}
	for _, tc := range []struct {
		name            string
		pool            *v1.WorkerPoolSpec
		drain, deadline time.Duration
	}{
		{"eks-managed defaults", pool("eks-managed", nil, nil), 5 * time.Minute, 14 * time.Minute},
		{"eks-managed, a longer deadline set", pool("eks-managed", nil, dur(30*time.Minute)), 5 * time.Minute, 14 * time.Minute},
		{"eks-managed, a shorter deadline set", pool("eks-managed", nil, dur(10*time.Minute)), 5 * time.Minute, 10 * time.Minute},
		{"eks-managed, a drain window past the cap", pool("eks-managed", dur(20*time.Minute), nil), 14 * time.Minute, 14 * time.Minute},
		{"karpenter keeps its defaults", pool("karpenter", nil, nil), defaultDrainWindow, defaultDecomDeadline},
		{"none keeps what is set", pool("none", dur(20*time.Minute), dur(time.Hour)), 20 * time.Minute, time.Hour},
	} {
		if d := drainWindow(tc.pool); d != tc.drain {
			t.Errorf("%s: drain window %s, want %s", tc.name, d, tc.drain)
		}
		if d := decomDeadline(tc.pool); d != tc.deadline {
			t.Errorf("%s: deadline %s, want %s", tc.name, d, tc.deadline)
		}
	}
	// A decommission that starts on such a pool records the capped
	// deadline.
	c := bootstrapped(testCluster())
	c.Spec.WorkerPools[0].Provisioner = "eks-managed"
	c.Spec.WorkerPools[0].Decommission.Deadline = dur(time.Hour)
	n := node("prod-general-eks01", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	d := g.node(n.Name).Status.Decommission
	if d == nil || d.Deadline.Sub(d.StartedAt.Time) != 14*time.Minute || d.DrainUntil.Sub(d.StartedAt.Time) != 5*time.Minute {
		t.Fatalf("decommission = %+v", d)
	}
}

// A worker pool removed from the spec keeps its decommission settings
// through the status (keepPoolDecommission). Found live: a removed
// eks-managed pool's worker took the defaults, a 45-minute deadline, past
// the node group's 15-minute eviction window.
func TestRemovedEKSPoolKeepsItsCap(t *testing.T) {
	dur := func(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }
	c := bootstrapped(testCluster())
	eks := *c.Spec.WorkerPools[0].DeepCopy()
	eks.Name, eks.Provisioner = "eks", "eks-managed"
	eks.Decommission = v1.DecommissionSpec{DrainWindow: dur(20 * time.Minute), Deadline: dur(time.Hour)}
	c.Spec.WorkerPools = append(c.Spec.WorkerPools, eks)
	n := node("prod-eks-a1", v1.RoleWorker, "eks", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.reconcile(n.Name) // its pod, made while the pool is in the spec
	g.running(g.pod(testWorkerNS, n.Name), "m1", true)

	// A cluster pass with the pool, then the pool leaves the spec and the
	// next pass keeps its settings: a worker of it is left.
	var cur v1.AerolCluster
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, &cur); err != nil {
		t.Fatal(err)
	}
	nodes := []v1.AerolNode{*g.node(n.Name)}
	keepPoolDecommission(&cur, nodes)
	cur.Spec.WorkerPools = cur.Spec.WorkerPools[:1]
	keepPoolDecommission(&cur, nodes)
	status := cur.Status
	if err := g.cl.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	cur.Status = status
	if err := g.cl.Status().Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}

	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true, SandboxesOwned: 4}
	g.api.mu.Unlock()
	w := g.node(n.Name)
	w.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
	if err := g.cl.Update(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	d := g.node(n.Name).Status.Decommission
	if d == nil || d.Deadline.Sub(d.StartedAt.Time) != 14*time.Minute || d.DrainUntil.Sub(d.StartedAt.Time) != 14*time.Minute {
		t.Fatalf("removed eks-managed pool: decommission = %+v, want a 14m deadline and drain window", d)
	}
}

func TestDecommissionPool(t *testing.T) {
	dur := func(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }
	c := testCluster()
	c.Status.PoolDecommission = []v1.PoolDecommission{
		{Name: "general", Provisioner: "eks-managed"},
		{Name: "gone", Provisioner: "eks-managed", Decommission: v1.DecommissionSpec{Deadline: dur(time.Hour)}},
	}
	if p := decommissionPool(c, "general"); p != &c.Spec.WorkerPools[0] {
		t.Errorf("a pool in the spec: %+v, want the spec's", p)
	}
	if p := decommissionPool(c, "gone"); p == nil || p.Name != "gone" || decomDeadline(p) != 14*time.Minute || drainWindow(p) != 5*time.Minute {
		t.Errorf("a removed pool: %+v, want its kept settings with the eks-managed cap", p)
	}
	if p := decommissionPool(c, "never"); p != nil || decomDeadline(p) != defaultDecomDeadline || drainWindow(p) != defaultDrainWindow {
		t.Errorf("a pool known nowhere: %+v, want the defaults", p)
	}
}

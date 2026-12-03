package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// pullPods is node's pull pods in ns.
func (g *nodeRig) pullPods(ns, node string) []corev1.Pod {
	g.t.Helper()
	var pods corev1.PodList
	if err := g.cl.List(context.Background(), &pods, client.InNamespace(ns), client.MatchingLabels{LabelPrePull: node}); err != nil {
		g.t.Fatal(err)
	}
	return pods.Items
}

// pullState sets every container of node's one pull pod to st.
func (g *nodeRig) pullState(ns, node string, phase corev1.PodPhase, st corev1.ContainerState) {
	g.t.Helper()
	pods := g.pullPods(ns, node)
	if len(pods) != 1 {
		g.t.Fatalf("%d pull pods for %s, want 1", len(pods), node)
	}
	p := &pods[0]
	p.Status.Phase = phase
	p.Status.ContainerStatuses = nil
	for _, c := range p.Spec.Containers {
		p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{Name: c.Name, Image: c.Image, State: st})
	}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

// pulled ends node's pull pod with its images on the machine.
func (g *nodeRig) pulled(ns, node string) {
	g.pullState(ns, node, corev1.PodSucceeded, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, Reason: "Completed"}})
}

func (g *nodeRig) events() string {
	var b strings.Builder
	ch := g.r.Recorder.(*record.FakeRecorder).Events
	for {
		select {
		case e := <-ch:
			b.WriteString(e + "\n")
		default:
			return b.String()
		}
	}
}

// swapRig is a worker serving v0.7.2 on machine m1, its turn to go to
// v0.7.3 marked.
func swapRig(t *testing.T) (*nodeRig, *v1.AerolNode) {
	t.Helper()
	c := bootstrapped(testCluster())
	n := node("prod-general-ppppp", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	p.Spec.Tolerations = []corev1.Toleration{{Key: "aerolvm.io/workers", Operator: corev1.TolerationOpExists}}
	p.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}}
	g.running(p, "m1", true)
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	cur := g.node(n.Name)
	cur.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.3"}
	if err := g.cl.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	_ = g.events()
	return g, n
}

func agentImage(g *nodeRig, name string) string {
	p := g.pod(testWorkerNS, name)
	return p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image
}

// The pull pod: on the worker's own machine, with the images the swap
// runs and a command that only prints a version, the worker's pull
// secrets and tolerations, nothing else: Pod Security restricted passes
// it, so a pod-mode worker namespace admits it.
func TestPrePullPodShape(t *testing.T) {
	g, n := swapRig(t)
	if res := g.reconcile(n.Name); res.RequeueAfter == 0 || res.RequeueAfter > prePullPoll {
		t.Fatalf("waiting on the pull: requeue %v", res.RequeueAfter)
	}
	pods := g.pullPods(testWorkerNS, n.Name)
	if len(pods) != 1 {
		t.Fatalf("%d pull pods", len(pods))
	}
	p := pods[0]
	s := p.Spec
	if s.NodeName != "m1" || s.RestartPolicy != corev1.RestartPolicyNever || *s.AutomountServiceAccountToken || *s.EnableServiceLinks ||
		s.ActiveDeadlineSeconds == nil || len(s.ImagePullSecrets) != 1 || s.ImagePullSecrets[0].Name != "regcred" ||
		len(s.Tolerations) != 1 || s.Tolerations[0].Key != "aerolvm.io/workers" || s.ServiceAccountName != "" {
		t.Fatalf("pull pod spec %+v", s)
	}
	if p.Labels[LabelNode] != n.Name || p.Labels[LabelPrePull] != n.Name || p.Labels[LabelName] != "" {
		t.Fatalf("labels %v: the node's watch wakes it, nothing takes it for the node's pod", p.Labels)
	}
	want := map[string]string{
		"aerolvm": "registry.example/aerol/aerolvm:v0.7.3 /usr/local/bin/sandboxd --version",
		"edge":    "registry.example/aerol/aerolvm-edge:v0.7.3 /usr/bin/caddy version",
	}
	if len(s.Containers) != len(want) {
		t.Fatalf("containers %+v", s.Containers)
	}
	for _, c := range s.Containers {
		if got := c.Image + " " + strings.Join(c.Command, " "); got != want[c.Name] {
			t.Errorf("%s: %s, want %s", c.Name, got, want[c.Name])
		}
	}
	if bad := restrictedPodViolations(&p); len(bad) > 0 {
		t.Fatalf("the pull pod breaks Pod Security restricted: %v", bad)
	}
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped before the pull")
	}
	if ev := g.events(); !strings.Contains(ev, "PrePull pulling registry.example/aerol/aerolvm:v0.7.3, registry.example/aerol/aerolvm-edge:v0.7.3 on m1") {
		t.Fatalf("events:\n%s", ev)
	}
	// Again while it pulls: the same pod, no second one.
	g.reconcile(n.Name)
	if len(g.pullPods(testWorkerNS, n.Name)) != 1 {
		t.Fatal("a second pull pod")
	}
	// Pulled (running counts too: its image is on the machine): the swap
	// goes ahead and the pull pod goes.
	g.pullState(testWorkerNS, n.Name, corev1.PodRunning, corev1.ContainerState{Running: &corev1.ContainerStateRunning{}})
	g.reconcile(n.Name)
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.3" || len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatalf("after the pull: agent %s, pull pods %d", agentImage(g, n.Name), len(g.pullPods(testWorkerNS, n.Name)))
	}
	// Swapped: nothing more to pull.
	g.reconcile(n.Name)
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatal("a pull pod after the swap")
	}
}

// A pull the kubelet keeps failing holds the swap, the agent running the
// old version, and says why; a pull pod that ended without the image is
// made again.
func TestPrePullFailureHoldsTheSwap(t *testing.T) {
	g, n := swapRig(t)
	g.reconcile(n.Name)
	g.pullState(testWorkerNS, n.Name, corev1.PodPending, corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "manifest unknown"}})
	_ = g.events()
	g.reconcile(n.Name)
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped while the pull fails")
	}
	if ev := g.events(); !strings.Contains(ev, "PrePullFailing") || !strings.Contains(ev, "ImagePullBackOff manifest unknown") {
		t.Fatalf("events:\n%s", ev)
	}
	g.pullState(testWorkerNS, n.Name, corev1.PodFailed, corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}})
	g.reconcile(n.Name) // the ended pod goes
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatal("a failed pull pod kept")
	}
	g.reconcile(n.Name) // a new one
	if pods := g.pullPods(testWorkerNS, n.Name); len(pods) != 1 || pods[0].Status.Phase == corev1.PodFailed {
		t.Fatalf("pull pods %d after a failed one", len(pods))
	}
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped without the image")
	}
}

// A pull pod of a version the rollout left behind goes when the next one
// is made, and every pull pod goes with its node.
func TestPrePullSweeps(t *testing.T) {
	g, n := swapRig(t)
	stale := prePullPod(g.pod(testWorkerNS, n.Name), n.Name, n.Name+"-pull-old", []pullTarget{{name: "aerolvm", image: "registry.example/aerol/aerolvm:v0.7.1"}})
	other := stale.DeepCopy()
	other.Name, other.Labels = "someone-elses", map[string]string{LabelPrePull: n.Name}
	for _, p := range []*corev1.Pod{stale, other} {
		if err := g.cl.Create(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	g.reconcile(n.Name)
	var names []string
	for _, p := range g.pullPods(testWorkerNS, n.Name) {
		names = append(names, p.Name)
	}
	if len(names) != 2 || g.pod(testWorkerNS, stale.Name) != nil || g.pod(testWorkerNS, "someone-elses") == nil {
		t.Fatalf("pull pods after a new pull %v: the stale one goes, a pod the operator did not make stays", names)
	}
	if err := g.r.cleanup(context.Background(), g.node(n.Name)); err != nil {
		t.Fatal(err)
	}
	for _, p := range g.pullPods(testWorkerNS, n.Name) {
		if p.Labels[LabelManagedBy] == "aerolvm-operator" {
			t.Fatalf("pull pod %s left after the node went", p.Name)
		}
	}
}

// Nothing to pull: the version it runs, a pod on no machine yet (its own
// start pulls), or no agent at all.
func TestPrePullNothingToPull(t *testing.T) {
	c := testCluster()
	n := node("prod-general-qqqqq", v1.RoleWorker, "general", "z-a")
	r := &NodeReconciler{}
	for name, pod := range map[string]*corev1.Pod{
		"the same version": {Spec: corev1.PodSpec{NodeName: "m1", Containers: []corev1.Container{{Name: AgentContainer, Image: "registry.example/aerol/aerolvm:v0.7.3"}}}},
		"no machine yet":   {Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer, Image: "registry.example/aerol/aerolvm:v0.7.2"}}}},
		"no agent":         {Spec: corev1.PodSpec{NodeName: "m1"}},
	} {
		if ready, err := r.prePull(context.Background(), c, n, pod, "v0.7.3"); !ready || err != nil {
			t.Errorf("%s: ready %v, %v", name, ready, err)
		}
	}
	// The edge already at the version: only the agent's image.
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: AgentContainer, Image: "registry.example/aerol/aerolvm:v0.7.2"}, {Name: "edge", Image: "registry.example/aerol/aerolvm-edge:v0.7.3"}}}}
	if ts := prePullTargets(c, pod, "v0.7.3"); len(ts) != 1 || ts[0].name != "aerolvm" {
		t.Fatalf("targets %+v", ts)
	}
}

func TestPullDone(t *testing.T) {
	run := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	end := corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1}}
	creating := corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}
	backoff := corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ErrImagePull", Message: "denied"}}
	pod := func(sts ...corev1.ContainerState) *corev1.Pod {
		p := &corev1.Pod{}
		for i, s := range sts {
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{Name: string(rune('a' + i)), State: s})
		}
		return p
	}
	for _, tc := range []struct {
		name string
		p    *corev1.Pod
		want int
		done bool
		why  string
	}{
		{"no status yet", pod(), 1, false, ""},
		{"one of two", pod(run), 2, false, ""},
		{"ran", pod(run, end), 2, true, ""},
		{"still creating", pod(run, creating), 2, false, ""},
		{"a pull failing", pod(run, backoff), 2, false, "b: ErrImagePull denied"},
	} {
		done, why := pullDone(tc.p, tc.want)
		if done != tc.done || why != tc.why {
			t.Errorf("%s: %v %q, want %v %q", tc.name, done, why, tc.done, tc.why)
		}
	}
	if isPullFailure("CrashLoopBackOff") || !isPullFailure("InvalidImageName") {
		t.Fatal("isPullFailure")
	}
}

// restrictedPodViolations is what Pod Security restricted refuses in p,
// for the fields the pull pod sets.
func restrictedPodViolations(p *corev1.Pod) []string {
	var bad []string
	sc := p.Spec.SecurityContext
	if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		bad = append(bad, "pod securityContext")
	}
	if p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC || len(p.Spec.Volumes) > 0 {
		bad = append(bad, "host or volumes")
	}
	for _, c := range p.Spec.Containers {
		s := c.SecurityContext
		if s == nil || s.AllowPrivilegeEscalation == nil || *s.AllowPrivilegeEscalation || s.Capabilities == nil ||
			len(s.Capabilities.Drop) != 1 || s.Capabilities.Drop[0] != "ALL" || len(s.Capabilities.Add) > 0 || (s.Privileged != nil && *s.Privileged) {
			bad = append(bad, c.Name)
		}
	}
	return bad
}

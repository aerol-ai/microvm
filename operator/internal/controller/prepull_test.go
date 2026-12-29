package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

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

// pullState sets every container of node's one pull pod to st. made is
// whether the kubelet made the containers: they then have a container ID
// and an image ID, as the kubelet writes them.
func (g *nodeRig) pullState(ns, node string, phase corev1.PodPhase, st corev1.ContainerState, made bool) {
	g.t.Helper()
	pods := g.pullPods(ns, node)
	if len(pods) != 1 {
		g.t.Fatalf("%d pull pods for %s, want 1", len(pods), node)
	}
	p := &pods[0]
	p.Status.Phase = phase
	p.Status.ContainerStatuses = nil
	for _, c := range p.Spec.Containers {
		cs := corev1.ContainerStatus{Name: c.Name, Image: c.Image, State: st}
		if made {
			cs.ContainerID, cs.ImageID = "containerd://"+c.Name, "sha256:"+c.Name
		}
		p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, cs)
	}
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

// pulled ends node's pull pod with its images on the machine.
func (g *nodeRig) pulled(ns, node string) {
	g.pullState(ns, node, corev1.PodSucceeded, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, Reason: "Completed"}}, true)
}

// refuse has the kubelet refuse node's one pull pod at admission, as it
// does on a full machine: Failed, a reason, no container status.
func (g *nodeRig) refuse(ns, node string) {
	g.t.Helper()
	pods := g.pullPods(ns, node)
	if len(pods) != 1 {
		g.t.Fatalf("%d pull pods for %s, want 1", len(pods), node)
	}
	p := &pods[0]
	p.Status.Phase, p.Status.Reason = corev1.PodFailed, "OutOfpods"
	p.Status.Message = "Pod was rejected: Node didn't have enough resource: pods, requested: 1, used: 110, capacity: 110"
	if err := g.cl.Status().Update(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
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
	// It goes with the node's pod, whichever way that goes.
	owner := g.pod(testWorkerNS, n.Name)
	if refs := p.OwnerReferences; len(refs) != 1 || refs[0].Kind != "Pod" || refs[0].Name != owner.Name || refs[0].UID != owner.UID ||
		(refs[0].Controller != nil && *refs[0].Controller) {
		t.Fatalf("owner references %+v, want the node's pod %s", refs, owner.Name)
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
	g.pullState(testWorkerNS, n.Name, corev1.PodRunning, corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}, true)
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
	g.pullState(testWorkerNS, n.Name, corev1.PodPending, corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "manifest unknown"}}, false)
	_ = g.events()
	g.reconcile(n.Name)
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped while the pull fails")
	}
	if ev := g.events(); !strings.Contains(ev, "PrePullFailing") || !strings.Contains(ev, "ImagePullBackOff manifest unknown") {
		t.Fatalf("events:\n%s", ev)
	}
	// The pod's deadline ends it with the status the kubelet really writes
	// there (kind v1.37.0, an image that never pulled): every container
	// Terminated, ContainerStatusUnknown, exit 137, and no container or
	// image ID. Ended is not pulled: no swap, a new pod tries again.
	g.pullState(testWorkerNS, n.Name, corev1.PodFailed, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
		ExitCode: 137, Reason: "ContainerStatusUnknown", Message: "The container could not be located when the pod was terminated"}}, false)
	g.reconcile(n.Name) // the ended pod goes
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped after the pull pod's deadline, without the image")
	}
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatal("a failed pull pod kept")
	}
	if ev := g.events(); !strings.Contains(ev, "PrePullFailing") || strings.Contains(ev, "PrePullSkipped") {
		t.Fatalf("events:\n%s", ev)
	}
	g.reconcile(n.Name) // a new one
	if pods := g.pullPods(testWorkerNS, n.Name); len(pods) != 1 || pods[0].Status.Phase == corev1.PodFailed {
		t.Fatalf("pull pods %d after a failed one", len(pods))
	}
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped without the image")
	}
	// However often it fails so: a pull that cannot be done holds the
	// swap, unlike a pull pod the kubelet refuses.
	for i := 0; i < prePullMaxRejects+1; i++ {
		g.pullState(testWorkerNS, n.Name, corev1.PodFailed, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 137, Reason: "ContainerStatusUnknown"}}, false)
		g.reconcile(n.Name)
		g.reconcile(n.Name)
	}
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatal("swapped after repeated deadlines")
	}
}

// The kubelet refuses the pull pod at admission (a full machine), then has
// room: the next pull pod pulls, and the swap waits for it.
func TestPrePullRefusedThenRoom(t *testing.T) {
	g, n := swapRig(t)
	g.reconcile(n.Name)
	g.refuse(testWorkerNS, n.Name)
	g.reconcile(n.Name)
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" || len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatalf("after one refusal: agent %s, pull pods %d", agentImage(g, n.Name), len(g.pullPods(testWorkerNS, n.Name)))
	}
	if ev := g.events(); !strings.Contains(ev, "PrePullRefused") || !strings.Contains(ev, "OutOfpods") || !strings.Contains(ev, "(1 of 3)") {
		t.Fatalf("events:\n%s", ev)
	}
	g.reconcile(n.Name) // a new pull pod, which the machine has room for
	g.pulled(testWorkerNS, n.Name)
	g.reconcile(n.Name)
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.3" || len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatalf("after the pull: agent %s, pull pods %d", agentImage(g, n.Name), len(g.pullPods(testWorkerNS, n.Name)))
	}
	if ev := g.events(); strings.Contains(ev, "PrePullSkipped") {
		t.Fatalf("skipped a pull that worked:\n%s", ev)
	}
	if len(g.r.rejects.m) != 0 {
		t.Fatalf("refusals kept after the pull: %v", g.r.rejects.m)
	}
}

// The kubelet refuses every pull pod (a machine that stays full): after
// prePullMaxRejects tries the swap goes ahead without one, as it did before
// the pre-pull, and says so. Before this, the operator made and lost pull
// pods until the leader failed the node.
func TestPrePullRefusedSwapsWithoutIt(t *testing.T) {
	g, n := swapRig(t)
	for i := 1; i <= prePullMaxRejects; i++ {
		g.reconcile(n.Name)
		g.refuse(testWorkerNS, n.Name)
		g.reconcile(n.Name)
		swapped := agentImage(g, n.Name) == "registry.example/aerol/aerolvm:v0.7.3"
		if swapped != (i == prePullMaxRejects) {
			t.Fatalf("refusal %d: swapped %v", i, swapped)
		}
	}
	ev := g.events()
	if !strings.Contains(ev, "(2 of 3)") || !strings.Contains(ev, "PrePullSkipped the kubelet on m1 refused the pull pod 3 times (OutOfpods)") {
		t.Fatalf("events:\n%s", ev)
	}
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 || len(g.r.rejects.m) != 0 {
		t.Fatalf("after the swap: pull pods %d, refusals %v", len(g.pullPods(testWorkerNS, n.Name)), g.r.rejects.m)
	}
	g.reconcile(n.Name)
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatal("a pull pod after the swap")
	}
}

// A refused pod counts once: a pass that finds it gone (its delete already
// landed) counts nothing.
func TestPrePullRefusalCountsOnce(t *testing.T) {
	g, n := swapRig(t)
	g.reconcile(n.Name)
	g.refuse(testWorkerNS, n.Name)
	stale := g.pullPods(testWorkerNS, n.Name)[0]
	g.reconcile(n.Name)
	if deleted, err := g.r.deletePull(context.Background(), &stale); deleted || err != nil {
		t.Fatalf("deleting a pod already gone: %v %v", deleted, err)
	}
	if got := g.r.rejects.m; len(got) != 1 || got[types.NamespacedName{Namespace: testWorkerNS, Name: prePullName(n.Name, prePullTargets(testCluster(), g.pod(testWorkerNS, n.Name), "v0.7.3"))}] != 1 {
		t.Fatalf("refusals %v", got)
	}
}

// deletePull deletes only the pod it read, by its UID: a stale copy never
// deletes a later pod of the same name (the API server answers Conflict),
// and a pod gone already is not this call's delete.
func TestDeletePullOnlyThatPod(t *testing.T) {
	var sent *types.UID
	var answer error
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(_ context.Context, _ client.WithWatch, _ client.Object, opts ...client.DeleteOption) error {
			do := &client.DeleteOptions{}
			do.ApplyOptions(opts)
			sent = nil
			if do.Preconditions != nil {
				sent = do.Preconditions.UID
			}
			return answer
		}}).Build()
	r := &NodeReconciler{Client: cl}
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "w-pull-1", Namespace: testWorkerNS, UID: "u1"}}
	gr := schema.GroupResource{Resource: "pods"}
	for _, tc := range []struct {
		name    string
		answer  error
		deleted bool
		err     bool
	}{
		{"deleted", nil, true, false},
		{"a later pod of the name", apierrors.NewConflict(gr, p.Name, errors.New("uid mismatch")), false, false},
		{"gone already", apierrors.NewNotFound(gr, p.Name), false, false},
		{"the API failing", errors.New("connection refused"), false, true},
	} {
		answer = tc.answer
		deleted, err := r.deletePull(context.Background(), p)
		if deleted != tc.deleted || (err != nil) != tc.err || sent == nil || *sent != "u1" {
			t.Errorf("%s: deleted %v, err %v, uid precondition %v", tc.name, deleted, err, sent)
		}
	}
	answer = nil
	if _, err := r.deletePull(context.Background(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: testWorkerNS}}); err != nil || sent != nil {
		t.Fatalf("a pod with no UID: %v, precondition %v", err, sent)
	}
}

// A rollback while the pull runs: the version goes back to the one the
// node runs, so there is nothing to pull, and the pull pod goes now.
func TestPrePullRollbackRemovesThePull(t *testing.T) {
	g, n := swapRig(t)
	g.reconcile(n.Name)
	if len(g.pullPods(testWorkerNS, n.Name)) != 1 {
		t.Fatal("no pull pod")
	}
	cur := g.node(n.Name)
	cur.Annotations[AnnotationAgentVersion] = "v0.7.2"
	if err := g.cl.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatal("the pull pod outlived the rollback")
	}
	if agentImage(g, n.Name) != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatalf("agent %s", agentImage(g, n.Name))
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
	g.r.rejects.add(types.NamespacedName{Namespace: testWorkerNS, Name: n.Name + "-pull-0000000a"})
	g.r.rejects.add(types.NamespacedName{Namespace: testWorkerNS, Name: "another-node-pull-0000000a"})
	if err := g.r.cleanup(context.Background(), g.node(n.Name)); err != nil {
		t.Fatal(err)
	}
	if len(g.r.rejects.m) != 1 || g.r.rejects.m[types.NamespacedName{Namespace: testWorkerNS, Name: "another-node-pull-0000000a"}] != 1 {
		t.Fatalf("refusal counts after the node went: %v", g.r.rejects.m)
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
	r := &NodeReconciler{Client: newFakeClient(t)}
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
	made := func(st corev1.ContainerState) corev1.ContainerStatus {
		return corev1.ContainerStatus{ContainerID: "containerd://x", ImageID: "sha256:x", State: st}
	}
	run := made(corev1.ContainerState{Running: &corev1.ContainerStateRunning{}})
	end := made(corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1}})
	imageOnly := corev1.ContainerStatus{ImageID: "sha256:x", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}}
	// What the kubelet writes at the pod's deadline for a container it
	// never made (kind v1.37.0).
	unknown := corev1.ContainerStatus{State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
		ExitCode: 137, Reason: "ContainerStatusUnknown", Message: "The container could not be located when the pod was terminated"}}}
	creating := corev1.ContainerStatus{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}
	backoff := corev1.ContainerStatus{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ErrImagePull", Message: "denied"}}}
	pod := func(sts ...corev1.ContainerStatus) *corev1.Pod {
		p := &corev1.Pod{}
		for i, s := range sts {
			s.Name = string(rune('a' + i))
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, s)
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
		{"an image ID alone", pod(imageOnly), 1, true, ""},
		{"ended at the deadline, never made", pod(run, unknown), 2, false, ""},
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
	for _, tc := range []struct {
		name string
		p    corev1.PodStatus
		want bool
	}{
		{"refused at admission", corev1.PodStatus{Phase: corev1.PodFailed, Reason: "OutOfmemory"}, true},
		{"its deadline before any status", corev1.PodStatus{Phase: corev1.PodFailed, Reason: "DeadlineExceeded"}, false},
		{"its deadline", corev1.PodStatus{Phase: corev1.PodFailed, Reason: "DeadlineExceeded", ContainerStatuses: []corev1.ContainerStatus{unknown}}, false},
		{"pending", corev1.PodStatus{Phase: corev1.PodPending}, false},
	} {
		if got := kubeletRefused(&corev1.Pod{Status: tc.p}); got != tc.want {
			t.Errorf("kubeletRefused %s: %v", tc.name, got)
		}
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

package controller

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

var errAPIDown = errors.New("the API server is down")

// rewrapState is a started remote cell with a rewrap in rw's state, its
// Secrets and templates, and the Job's pod ending with msg (job nil: no
// Job).
func rewrapState(t *testing.T, rw *v1.DataRingRewrapStatus, job *batchv1.Job, msg string) []client.Object {
	t.Helper()
	c := bootstrapped(remoteCluster())
	c.Status.DataRing = &v1.DataRingStatus{Kind: ringWrapped, Fingerprint: ringFingerprint(1), WrappingKey: "awskms alias/customer-data-ring", Rewrap: rw}
	objs := []client.Object{c, workerTemplates(t)}
	for _, s := range dataRingSecrets() {
		objs = append(objs, s)
	}
	if job != nil {
		job.UID = types.UID("uid-" + job.Name)
		objs = append(objs, job, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: job.Name + "-x", Namespace: job.Namespace, Labels: map[string]string{LabelRewrapJob: job.Name},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID, Controller: ptr(true)}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: rewrapContainer,
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: msg}}}}},
		})
	}
	return objs
}

func doneJob(gen int64, ok bool) *batchv1.Job {
	j := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: RewrapJobName("prod", gen), Namespace: testWorkerNS}}
	if ok {
		j.Status.Succeeded = 1
	} else {
		j.Status.Failed = 1
	}
	return j
}

// TestRewrapAPIErrors: an API error at any step comes back to the
// reconcile, to be tried again, and no step after it runs.
func TestRewrapAPIErrors(t *testing.T) {
	ctx := context.Background()
	newFile := string(rewrapRingFile(1, "alias/customer-data-ring", "v2:"))
	running := func() *v1.DataRingRewrapStatus {
		return &v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapRunning, Job: RewrapJobName("prod", 1)}
	}
	is := func(verb string, want any) func(string, runtime.Object) bool {
		return func(v string, o runtime.Object) bool {
			if v != verb {
				return false
			}
			switch want.(type) {
			case *corev1.ConfigMap:
				_, ok := o.(*corev1.ConfigMap)
				return ok
			case *batchv1.Job:
				_, ok := o.(*batchv1.Job)
				return ok
			case *corev1.PodList:
				_, ok := o.(*corev1.PodList)
				return ok
			case *v1.AerolCluster:
				_, ok := o.(*v1.AerolCluster)
				return ok
			case *corev1.Secret:
				s, ok := o.(*corev1.Secret)
				return ok && (s.Name == "" || s.Name == "data-ring-wrapped")
			}
			return false
		}
	}
	for _, tc := range []struct {
		name string
		rw   *v1.DataRingRewrapStatus
		job  *batchv1.Job
		msg  string
		gen  int64
		fail func(string, runtime.Object) bool
	}{
		{"reading the templates", nil, nil, "", 1, is("get", &corev1.ConfigMap{})},
		{"making the Job", nil, nil, "", 1, is("create", &batchv1.Job{})},
		{"reading a Job already there", nil, &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: RewrapJobName("prod", 1), Namespace: testWorkerNS}}, "", 1, is("get", &batchv1.Job{})},
		{"reading the running Job", running(), nil, "", 1, is("get", &batchv1.Job{})},
		{"reading a failed Job's pod", running(), doneJob(1, false), "boom", 1, is("list", &corev1.PodList{})},
		{"reading a finished Job's pod", running(), doneJob(1, true), newFile, 1, is("list", &corev1.PodList{})},
		{"recording Writing", running(), doneJob(1, true), newFile, 1, is("status", &v1.AerolCluster{})},
		{"reading the Secret to write it", running(), doneJob(1, true), newFile, 1, is("get", &corev1.Secret{})},
		{"recording a lost Job", running(), nil, "", 1, is("status", &v1.AerolCluster{})},
		{"recording the end of a write", &v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapWriting, Job: RewrapJobName("prod", 1),
			Wrapping: wire(t, wrappedRing(1, "awskms", "")).Wrapping}, nil, "", 1, is("status", &v1.AerolCluster{})},
		{"listing the nodes to count", &v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapSucceeded, Wrapping: "w"}, nil, "", 1, is("list", &corev1.PodList{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := newFakeClient(t, rewrapState(t, tc.rw, tc.job, tc.msg)...)
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), WorkerNamespace: testWorkerNS, Templates: "aerolvm-pod-templates"}
			var c v1.AerolCluster
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
				t.Fatal(err)
			}
			c.Spec.Orchestrator.Remote.DataRing.RewrapGeneration = tc.gen
			src, err := r.readDataRing(ctx, &c)
			if err != nil {
				t.Fatal(err)
			}
			if c.Status.DataRing.Rewrap != nil {
				c.Status.DataRing.Rewrap.SourceResourceVersion = src.resourceVersion
			}
			// Now the API server goes down for the step under test.
			r.Client = &switchClient{Client: cl, fail: tc.fail}
			if err := r.syncRewrap(ctx, &c, src); !errors.Is(err, errAPIDown) {
				t.Fatalf("err = %v, want the API's", err)
			}
		})
	}
}

// switchClient is a client whose calls fail as fail picks.
type switchClient struct {
	client.Client
	fail func(string, runtime.Object) bool
}

func (s *switchClient) Get(ctx context.Context, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
	if s.fail("get", o) {
		return errAPIDown
	}
	return s.Client.Get(ctx, key, o, opts...)
}

func (s *switchClient) List(ctx context.Context, l client.ObjectList, opts ...client.ListOption) error {
	if s.fail("list", l) {
		return errAPIDown
	}
	return s.Client.List(ctx, l, opts...)
}

func (s *switchClient) Create(ctx context.Context, o client.Object, opts ...client.CreateOption) error {
	if s.fail("create", o) {
		return errAPIDown
	}
	return s.Client.Create(ctx, o, opts...)
}

func (s *switchClient) Status() client.SubResourceWriter {
	return &switchStatus{SubResourceWriter: s.Client.Status(), fail: s.fail}
}

type switchStatus struct {
	client.SubResourceWriter
	fail func(string, runtime.Object) bool
}

func (s *switchStatus) Update(ctx context.Context, o client.Object, opts ...client.SubResourceUpdateOption) error {
	if s.fail("status", o) {
		return errAPIDown
	}
	return s.SubResourceWriter.Update(ctx, o, opts...)
}

// TestRewrapEdges: the paths the end-to-end tests do not take.
func TestRewrapEdges(t *testing.T) {
	ctx := context.Background()

	// No templates: the rewrap fails and says why; nothing is made.
	r, cl, _ := rewrapRig(t)
	r.Templates = ""
	raiseRewrap(t, cl, 1)
	if rw := reconcileCluster(t, r).Status.DataRing.Rewrap; rw.Phase != rewrapFailed || rw.Job != "" || !strings.Contains(rw.Message, "no pod templates") {
		t.Fatalf("no templates = %+v", rw)
	}

	// A worker template that does not parse, or has no agent.
	var c v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	r.Templates = "aerolvm-pod-templates"
	for _, tc := range []struct{ tpl, want string }{
		{"spec: [", "the worker template"},
		{"spec:\n  containers:\n  - name: other\n    image: x\n", `no "agent" container`},
	} {
		var cm corev1.ConfigMap
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "aerolvm-pod-templates"}, &cm); err != nil {
			t.Fatal(err)
		}
		cm.Data[TemplateWorker] = tc.tpl
		if err := cl.Update(ctx, &cm); err != nil {
			t.Fatal(err)
		}
		if _, why, err := r.rewrapJob(ctx, &c, c.Spec.Orchestrator.Remote.DataRing, 9); err != nil || !strings.Contains(why, tc.want) {
			t.Fatalf("template %q: %q %v", tc.tpl, why, err)
		}
	}

	// One namespace for everything: the Job is owned by reference, and
	// the cell's pull policy is the Job's.
	r2, cl2, _ := rewrapRig(t)
	r2.WorkerNamespace = ""
	if err := cl2.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Images.PullPolicy = corev1.PullAlways
	j, why, err := r2.rewrapJob(ctx, &c, c.Spec.Orchestrator.Remote.DataRing, 7)
	if err != nil || why != "" || j.Namespace != testNS || !metav1.IsControlledBy(j, &c) || j.Annotations[AnnotationCopiedFrom] != "" ||
		j.Spec.Template.Spec.Containers[0].ImagePullPolicy != corev1.PullAlways {
		t.Fatalf("one namespace: %+v %q %v", j, why, err)
	}

	// A long log is cut short in status; a pod with no ended container
	// gives no file.
	r3, cl3, _ := rewrapRig(t)
	raiseRewrap(t, cl3, 1)
	reconcileCluster(t, r3)
	endJob(t, cl3, 1, false, strings.Repeat("x", 3*rewrapMessageCap))
	if rw := reconcileCluster(t, r3).Status.DataRing.Rewrap; len(rw.Message) > rewrapMessageCap+3 || !strings.HasSuffix(rw.Message, "...") {
		t.Fatalf("message %d bytes", len(rw.Message))
	}
	raiseRewrap(t, cl3, 2)
	reconcileCluster(t, r3)
	job := rewrapJobOf(t, cl3, 2)
	job.Status.Succeeded = 1
	if err := cl3.Status().Update(ctx, job); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if err := cl3.Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: job.Name + "-" + name, Namespace: testWorkerNS, Labels: job.Spec.Template.Labels}}); err != nil {
			t.Fatal(err)
		}
	}
	if rw := reconcileCluster(t, r3).Status.DataRing.Rewrap; rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "wrote no file") {
		t.Fatalf("no file = %+v", rw)
	}

	// The default probe: a pod it cannot reach is not counted.
	r4, cl4, _ := rewrapRig(t)
	if err := cl4.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	r4.PodWrapping = nil
	if err := cl4.Create(ctx, dataPod("prod-w-a", testWorkerNS, v1.RoleWorker, "not an ip")); err != nil {
		t.Fatal(err)
	}
	if err := r4.countRewrapped(ctx, &c, v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapSucceeded, Wrapping: "w"}); err != nil {
		t.Fatal(err)
	}
	if rw := c.Status.DataRing.Rewrap; rw == nil || rw.PodsUpdated != 0 || rw.PodsTotal != 1 {
		t.Fatalf("unreachable pod = %+v", rw)
	}

	// A server that is gone: the GET fails, no dial past this machine.
	srv := httptest.NewServer(nil)
	url := srv.URL
	srv.Close()
	if _, err := fetchWrapping(ctx, srv.Client(), url+"/health"); err == nil {
		t.Fatal("a closed server answered")
	}
}

// A count that runs past countDeadline ends on time, and a pod not reached
// counts as not on the new file.
func TestRewrapCountDeadline(t *testing.T) {
	ctx := context.Background()
	defer func(d time.Duration) { countDeadline = d }(countDeadline)
	countDeadline = 50 * time.Millisecond
	r, cl, _ := rewrapRig(t)
	var c v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"prod-w-a", "prod-w-b", "prod-w-c"} {
		if err := cl.Create(ctx, dataPod(name, testWorkerNS, v1.RoleWorker, "10.0.0.1")); err != nil {
			t.Fatal(err)
		}
	}
	// A pod that never answers: the probe waits for its context.
	r.PodWrapping = func(ctx context.Context, p *corev1.Pod) (string, error) {
		<-ctx.Done()
		return "w", ctx.Err()
	}
	start := time.Now()
	if err := r.countRewrapped(ctx, &c, v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapSucceeded, Wrapping: "w"}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the count took %s", took)
	}
	if rw := c.Status.DataRing.Rewrap; rw == nil || rw.PodsUpdated != 0 || rw.PodsTotal != 3 {
		t.Fatalf("count past the deadline = %+v", rw)
	}
}

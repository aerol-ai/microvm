package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/ringwire"
)

// ringFile is wrappedRing with its key named: a rewrap onto another AWS
// KMS key changes the wrapping key, as onto a new Vault version.
func rewrapRingFile(first byte, keyRef, tag string) []byte {
	check := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{first}, 16))
	wrapped := base64.StdEncoding.EncodeToString([]byte(tag + "ciphertext"))
	return []byte(fmt.Sprintf(`{"format":1,"provider":"awskms","key_ref":%q,"wrapped":%q,"check":%q}`, keyRef, wrapped, check))
}

func wire(t *testing.T, raw []byte) ringwire.Identity {
	t.Helper()
	id, err := ringwire.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// workerTemplates is the chart's templates with the workers' service
// account, which holds the key store identity.
func workerTemplates(t *testing.T) *corev1.ConfigMap {
	t.Helper()
	cm := templates(t)
	tpl, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil {
		t.Fatal(err)
	}
	tpl.Spec.ServiceAccountName = "aerolvm-node"
	tpl.Spec.NodeSelector = map[string]string{"aerolvm.io/pool": "general"}
	raw, err := yaml.Marshal(tpl)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data[TemplateWorker] = string(raw)
	return cm
}

// rewrapRig is startedRemote with the pod templates, and a fake GET
// /health per pod.
func rewrapRig(t *testing.T) (*ClusterReconciler, client.Client, map[string]string) {
	t.Helper()
	r, cl := startedRemote(t)
	if err := cl.Create(context.Background(), workerTemplates(t)); err != nil {
		t.Fatal(err)
	}
	r.Templates = "aerolvm-pod-templates"
	// The key the Job wraps under, which its file names (checkRewrapped):
	// another key than the ring's own, so the wrapping key moves, as a new
	// Vault version moves it.
	setKeyStoreKey(t, cl, "alias/new-data-ring")
	health := map[string]string{}
	r.PodWrapping = func(_ context.Context, p *corev1.Pod) (string, error) {
		if w, ok := health[p.Name]; ok {
			return w, nil
		}
		return "", fmt.Errorf("%s does not answer", p.Name)
	}
	return r, cl, health
}

// setKeyStoreKey names key in the customer's key-store Secret.
func setKeyStoreKey(t *testing.T, cl client.Client, key string) {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "key-store"}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data["SB_SECRET_AWS_KMS_KEY_ID"] = []byte(key)
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
}

func raiseRewrap(t *testing.T, cl client.Client, gen int64) {
	t.Helper()
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Orchestrator.Remote.DataRing.RewrapGeneration = gen
	if err := cl.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
}

func rewrapJobOf(t *testing.T, cl client.Client, gen int64) *batchv1.Job {
	t.Helper()
	var j batchv1.Job
	err := cl.Get(context.Background(), types.NamespacedName{Namespace: testWorkerNS, Name: RewrapJobName("prod", gen)}, &j)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return &j
}

// endJob is Kubernetes running the Job: its pod ends with msg as its
// termination message.
func endJob(t *testing.T, cl client.Client, gen int64, ok bool, msg string) {
	t.Helper()
	ctx := context.Background()
	j := rewrapJobOf(t, cl, gen)
	if j == nil {
		t.Fatalf("no rewrap Job for generation %d", gen)
	}
	// The fake API server gives no UID; the Job controller's pod names it.
	if j.UID == "" {
		j.UID = types.UID("uid-" + j.Name)
		if err := cl.Update(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	code := int32(0)
	if ok {
		j.Status.Succeeded = 1
	} else {
		j.Status.Failed, code = 1, 1
		j.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}}
	}
	// A Job's status is a subresource, as on a real API server.
	if err := cl.Status().Update(ctx, j); err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: j.Name + "-x", Namespace: j.Namespace, Labels: j.Spec.Template.Labels,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: j.Name, UID: j.UID, Controller: ptr(true)}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: rewrapContainer,
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: code, Message: msg}}}}},
	}
	if err := cl.Create(ctx, pod); err != nil {
		t.Fatal(err)
	}
}

func customerRing(t *testing.T, cl client.Client) *corev1.Secret {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "data-ring-wrapped"}, &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

func nodeRingKey(t *testing.T, cl client.Client, ns, key string) string {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: NodeDataRingSecret("prod")}, &s); err != nil {
		t.Fatal(err)
	}
	return string(s.Data[key])
}

func dataPod(name, ns, role, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{LabelCluster: "prod", LabelComponent: role}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
	}
}

// TestRewrapHappyPath (review P2-2, items 2-4): raising rewrapGeneration
// runs one Job; its file, the same ring, goes to the customer's Secret
// with the old one kept as wrapped.prev, then to the node Secrets;
// status counts the nodes on it. The ring's fingerprint stays, and only
// the wrapping key moves.
func TestRewrapHappyPath(t *testing.T) {
	ctx := context.Background()
	r, cl, health := rewrapRig(t)
	old := string(wrappedRing(1, "awskms", ""))
	fp := ringFingerprint(1)

	raiseRewrap(t, cl, 1)
	got := reconcileCluster(t, r)
	j := rewrapJobOf(t, cl, 1)
	rw := got.Status.DataRing.Rewrap
	if j == nil || rw == nil || rw.Phase != rewrapRunning || rw.Job != j.Name || rw.SourceResourceVersion != customerRing(t, cl).ResourceVersion {
		t.Fatalf("no Job, or not recorded: %+v", rw)
	}
	// A second pass while it runs makes no second Job and changes nothing.
	if got = reconcileCluster(t, r); got.Status.DataRing.Rewrap.Phase != rewrapRunning {
		t.Fatalf("a running rewrap moved: %+v", got.Status.DataRing.Rewrap)
	}

	newFile := rewrapRingFile(1, "alias/new-data-ring", "v2:")
	endJob(t, cl, 1, true, string(newFile))
	got = reconcileCluster(t, r)
	rw = got.Status.DataRing.Rewrap
	if rw.Phase != rewrapSucceeded || rw.WrappingKey != "awskms alias/new-data-ring" || rw.Wrapping != wire(t, newFile).Wrapping {
		t.Fatalf("rewrap = %+v", rw)
	}
	if got.Status.DataRing.Fingerprint != fp || got.Status.DataRing.WrappingKey != "awskms alias/new-data-ring" {
		t.Fatalf("status identity = %+v", got.Status.DataRing)
	}
	s := customerRing(t, cl)
	if string(s.Data[WrappedDataRingKey]) != string(newFile) || string(s.Data[WrappedDataRingPrevKey]) != old {
		t.Fatalf("customer Secret = %q / %q", s.Data[WrappedDataRingKey], s.Data[WrappedDataRingPrevKey])
	}
	if rewrapJobOf(t, cl, 1) != nil {
		t.Fatal("the Job read is left behind")
	}

	// The next pass gives the nodes the new file and the old one; the
	// condition stays True.
	for _, p := range []*corev1.Pod{dataPod("prod-gateway-a", testNS, v1.RoleGateway, "10.0.0.1"), dataPod("prod-w-a", testWorkerNS, v1.RoleWorker, "10.0.1.1"),
		dataPod("prod-w-b", testWorkerNS, v1.RoleWorker, "10.0.1.2"), dataPod("prod-w-c", testWorkerNS, v1.RoleWorker, "")} {
		if err := cl.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	health["prod-gateway-a"], health["prod-w-a"] = rw.Wrapping, rw.Wrapping
	health["prod-w-b"] = wire(t, []byte(old)).Wrapping
	got = reconcileCluster(t, r)
	for _, ns := range []string{testNS, testWorkerNS} {
		if nodeRingKey(t, cl, ns, WrappedDataRingKey) != string(newFile) || nodeRingKey(t, cl, ns, WrappedDataRingPrevKey) != old {
			t.Fatalf("node Secret in %s lacks the rewrap", ns)
		}
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) {
		t.Fatalf("condition after the rewrap: %+v", meta.FindStatusCondition(got.Status.Conditions, CondDataRing))
	}
	if rw = got.Status.DataRing.Rewrap; rw.PodsUpdated != 2 || rw.PodsTotal != 4 {
		t.Fatalf("pods = %d of %d, want 2 of 4", rw.PodsUpdated, rw.PodsTotal)
	}
	// The rest catch up; then counting stops.
	health["prod-w-b"] = rw.Wrapping
	cur := dataPod("prod-w-c", testWorkerNS, v1.RoleWorker, "")
	if err := cl.Get(ctx, client.ObjectKeyFromObject(cur), cur); err != nil {
		t.Fatal(err)
	}
	cur.Status.PodIP = "10.0.1.3"
	if err := cl.Status().Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	health["prod-w-c"] = rw.Wrapping
	if rw = reconcileCluster(t, r).Status.DataRing.Rewrap; rw.PodsUpdated != 4 || rw.PodsTotal != 4 {
		t.Fatalf("pods = %d of %d, want 4 of 4", rw.PodsUpdated, rw.PodsTotal)
	}
	r.PodWrapping = func(context.Context, *corev1.Pod) (string, error) {
		t.Fatal("counted again after every pod had it")
		return "", nil
	}
	reconcileCluster(t, r)
}

// TestRewrapJobFails (item 6): a failed Job leaves the Secret as it was,
// and says why.
func TestRewrapJobFails(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	before := customerRing(t, cl)
	raiseRewrap(t, cl, 1)
	reconcileCluster(t, r)
	endJob(t, cl, 1, false, "rewrap: AccessDeniedException: not allowed to use the key")
	got := reconcileCluster(t, r)
	rw := got.Status.DataRing.Rewrap
	if rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "untouched") || !strings.Contains(rw.Message, "AccessDeniedException") {
		t.Fatalf("failed Job = %+v", rw)
	}
	if after := customerRing(t, cl); after.ResourceVersion != before.ResourceVersion || len(after.Data[WrappedDataRingPrevKey]) != 0 {
		t.Fatal("a failed Job's rewrap touched the Secret")
	}
	if rewrapJobOf(t, cl, 1) != nil || got.Status.DataRing.WrappingKey != "awskms alias/customer-data-ring" {
		t.Fatal("a failed Job is left behind, or the wrapping moved")
	}
	// A new generation runs again.
	raiseRewrap(t, cl, 2)
	if rw = reconcileCluster(t, r).Status.DataRing.Rewrap; rw.Generation != 2 || rw.Phase != rewrapRunning || rewrapJobOf(t, cl, 2) == nil {
		t.Fatalf("generation 2 = %+v", rw)
	}
}

// TestRewrapRefusesAnotherFile (item 6): the Job's file is taken only as
// the cell's own ring, with the same keys, from the cell's key store.
func TestRewrapRefusesAnotherFile(t *testing.T) {
	src := dataRingSource{wire: wire(t, wrappedRing(1, "awskms", "")), keyStore: map[string][]byte{"SB_SECRET_AWS_KMS_KEY_ID": []byte(" alias/new\n")}}
	d := &v1.DataRingSpec{KeyStoreSecret: corev1.LocalObjectReference{Name: "key-store"}}
	staged := []byte(`{"format":2,"provider":"awskms","key_ref":"alias/k","wrapped":"YQ==","check":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16)) +
		`","ring":[{"id":0,"state":"current","wrapped":"YQ==","check":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16)) +
		`"},{"id":1,"state":"decrypt","wrapped":"Yg==","check":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16)) + `"}]}`)
	for _, tc := range []struct {
		name, raw, want string
	}{
		{"same ring", string(rewrapRingFile(1, "alias/new", "v2:")), ""},
		{"nothing", "  ", "wrote no file"},
		{"not a ring", "panic: key store down", "not a wrapped server-key ring"},
		{"another ring", string(wrappedRing(2, "awskms", "")), "another ring"},
		{"other keys", string(staged), "staged, promoted or retired"},
		{"another provider", string(wrappedRing(1, "vault", "vault:v2:")), "wrapped by vault"},
		// #1966 review R3-P3-5: a file under a key the key store does not
		// name (a worker's own KMS key) is not the Job's.
		{"another key", string(rewrapRingFile(1, "alias/not-yours", "junk:")), "names the key alias/not-yours, and secret key-store names alias/new"},
		{"no key named", string(rewrapRingFile(1, "", "v2:")), "names the key (nothing named)"},
	} {
		_, why := checkRewrapped([]byte(tc.raw), src, d)
		if (tc.want == "") != (why == "") || !strings.Contains(why, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, why, tc.want)
		}
	}

	// End to end: refused, the Secret untouched.
	r, cl, _ := rewrapRig(t)
	before := customerRing(t, cl)
	raiseRewrap(t, cl, 1)
	reconcileCluster(t, r)
	endJob(t, cl, 1, true, string(wrappedRing(2, "awskms", "")))
	rw := reconcileCluster(t, r).Status.DataRing.Rewrap
	if rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "another ring") {
		t.Fatalf("another ring's file = %+v", rw)
	}
	if customerRing(t, cl).ResourceVersion != before.ResourceVersion || nodeRing(t, cl, testWorkerNS) != string(wrappedRing(1, "awskms", "")) {
		t.Fatal("a refused file reached a Secret")
	}
}

// TestRewrapSourceMoved (item 6): the new file goes only over the version
// the Job read. A Secret changed in between is not overwritten.
func TestRewrapSourceMoved(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	raiseRewrap(t, cl, 1)
	reconcileCluster(t, r)
	s := customerRing(t, cl)
	s.Data["note"] = []byte("changed by someone")
	if err := cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	endJob(t, cl, 1, true, string(rewrapRingFile(1, "alias/new-data-ring", "v2:")))
	rw := reconcileCluster(t, r).Status.DataRing.Rewrap
	if rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "changed while the rewrap ran") {
		t.Fatalf("moved source = %+v", rw)
	}
	if after := customerRing(t, cl); string(after.Data[WrappedDataRingKey]) != string(wrappedRing(1, "awskms", "")) || len(after.Data[WrappedDataRingPrevKey]) != 0 {
		t.Fatal("the new file went over a Secret that moved")
	}
}

// The API server's own check, for a write that races the read: a conflict
// is the same refusal.
func TestRewrapWriteConflict(t *testing.T) {
	ctx := context.Background()
	c := remoteCluster()
	bootstrapped(c)
	raw := wrappedRing(1, "awskms", "")
	c.Status.DataRing = &v1.DataRingStatus{Kind: ringWrapped, Fingerprint: ringFingerprint(1), WrappingKey: "awskms alias/customer-data-ring",
		Rewrap: &v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapRunning, Job: RewrapJobName("prod", 1)}}
	objs := []client.Object{c}
	for _, s := range dataRingSecrets() {
		objs = append(objs, s)
	}
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objs...).WithStatusSubresource(&v1.AerolCluster{}).
		WithInterceptorFuncs(interceptor.Funcs{Update: func(ctx context.Context, w client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			if s, ok := o.(*corev1.Secret); ok && s.Name == "data-ring-wrapped" {
				return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, s.Name, fmt.Errorf("the object has been modified"))
			}
			return w.Update(ctx, o, opts...)
		}}).Build()
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), WorkerNamespace: testWorkerNS}
	var cur v1.AerolCluster
	if err := cl.Get(ctx, client.ObjectKeyFromObject(c), &cur); err != nil {
		t.Fatal(err)
	}
	s := customerRing(t, cl)
	cur.Status.DataRing.Rewrap.SourceResourceVersion = s.ResourceVersion
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: RewrapJobName("prod", 1), Namespace: testWorkerNS, Labels: clusterLabels(&cur)},
		Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRewrapJob: RewrapJobName("prod", 1)}}}}}
	if err := cl.Create(ctx, job); err != nil {
		t.Fatal(err)
	}
	endJob(t, cl, 1, true, string(rewrapRingFile(1, "alias/new-data-ring", "v2:")))
	src := dataRingSource{wire: wire(t, raw), resourceVersion: s.ResourceVersion, keyStore: map[string][]byte{"SB_SECRET_AWS_KMS_KEY_ID": []byte("alias/new-data-ring")}}
	if err := r.finishRewrap(ctx, &cur, cur.Spec.Orchestrator.Remote.DataRing, src, *cur.Status.DataRing.Rewrap); err != nil {
		t.Fatal(err)
	}
	if rw := cur.Status.DataRing.Rewrap; rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "changed while the rewrap ran") {
		t.Fatalf("conflict = %+v", rw)
	}
	if cur.Status.DataRing.WrappingKey != "awskms alias/customer-data-ring" {
		t.Fatal("the wrapping moved on a write the API server refused")
	}
}

// TestRewrapReverted (item 4, item 6): once the cell runs on the rewrap,
// a Secret put back to the old wrapping (a GitOps tool reverting the
// operator's write) raises the condition and never reaches the nodes.
func TestRewrapReverted(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	newFile := rewrapRingFile(1, "alias/new-data-ring", "v2:")
	raiseRewrap(t, cl, 1)
	reconcileCluster(t, r)
	endJob(t, cl, 1, true, string(newFile))
	reconcileCluster(t, r)
	reconcileCluster(t, r)

	s := customerRing(t, cl)
	s.Data = map[string][]byte{WrappedDataRingKey: wrappedRing(1, "awskms", "")}
	if err := cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "WrappingChanged" ||
		!strings.Contains(cond.Message, "awskms alias/new-data-ring") || !strings.Contains(cond.Message, "rewrapGeneration") {
		t.Fatalf("reverted Secret: %+v", cond)
	}
	for _, ns := range []string{testNS, testWorkerNS} {
		if nodeRingKey(t, cl, ns, WrappedDataRingKey) != string(newFile) {
			t.Fatalf("the reverted file reached the nodes in %s", ns)
		}
	}
	if got.Status.DataRing.WrappingKey != "awskms alias/new-data-ring" {
		t.Fatalf("status moved back: %+v", got.Status.DataRing)
	}
	// Put back: True again.
	s = customerRing(t, cl)
	s.Data = map[string][]byte{WrappedDataRingKey: newFile}
	if err := cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got = reconcileCluster(t, r); !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) {
		t.Fatalf("put back: %+v", meta.FindStatusCondition(got.Status.Conditions, CondDataRing))
	}
}

// A pass that stopped after the write and before saying so: the next one
// takes the Secret's new file as the rewrap's own, not as a change.
func TestRewrapWritingRecovers(t *testing.T) {
	ctx := context.Background()
	r, cl, _ := rewrapRig(t)
	newFile := rewrapRingFile(1, "alias/new-data-ring", "v2:")
	var c v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Status.DataRing.Rewrap = &v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapWriting, Job: RewrapJobName("prod", 1),
		WrappingKey: "awskms alias/new-data-ring", Wrapping: wire(t, newFile).Wrapping}
	if err := cl.Status().Update(ctx, &c); err != nil {
		t.Fatal(err)
	}
	s := customerRing(t, cl)
	s.Data[WrappedDataRingPrevKey], s.Data[WrappedDataRingKey] = s.Data[WrappedDataRingKey], newFile
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	got := reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) || got.Status.DataRing.Rewrap.Phase != rewrapSucceeded ||
		got.Status.DataRing.WrappingKey != "awskms alias/new-data-ring" || nodeRing(t, cl, testWorkerNS) != string(newFile) {
		t.Fatalf("recovery = %+v %+v", got.Status.DataRing, got.Status.Conditions)
	}
	// Writing, the Secret not written, and the Job gone: failed, untouched.
	c = *got
	c.Status.DataRing.Rewrap = &v1.DataRingRewrapStatus{Generation: 2, Phase: rewrapWriting, Job: RewrapJobName("prod", 2), WrappingKey: "x", Wrapping: "y"}
	if err := cl.Status().Update(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if rw := reconcileCluster(t, r).Status.DataRing.Rewrap; rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "is gone") {
		t.Fatalf("a lost Job = %+v", rw)
	}
}

// The previous wrapping reaches the nodes only when it is the same ring:
// anything else under wrapped.prev is dropped.
func TestRewrapPrevOnlySameRing(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	for _, tc := range []struct {
		name, prev string
		kept       bool
	}{
		{"the same ring", string(rewrapRingFile(1, "alias/old-key", "v1:")), true},
		{"another ring", string(wrappedRing(2, "awskms", "")), false},
		{"not a ring", "nope", false},
	} {
		s := customerRing(t, cl)
		s.Data[WrappedDataRingPrevKey] = []byte(tc.prev)
		if err := cl.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		reconcileCluster(t, r)
		for _, ns := range []string{testNS, testWorkerNS} {
			if got := nodeRingKey(t, cl, ns, WrappedDataRingPrevKey); (got == tc.prev) != tc.kept || (!tc.kept && got != "") {
				t.Fatalf("%s: node Secret in %s has wrapped.prev %q", tc.name, ns, got)
			}
		}
	}
}

// TestRewrapJobSpec (item 2): the Job runs sandboxd's image under the
// workers' service account, with no Kubernetes API token, reads the node
// Secret read-only, and hands back only its termination message.
func TestRewrapJobSpec(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	raiseRewrap(t, cl, 3)
	reconcileCluster(t, r)
	j := rewrapJobOf(t, cl, 3)
	if j == nil {
		t.Fatal("no Job")
	}
	p := j.Spec.Template.Spec
	ctr := p.Containers[0]
	switch {
	case p.ServiceAccountName != "aerolvm-node" || p.AutomountServiceAccountToken == nil || *p.AutomountServiceAccountToken:
		t.Fatalf("identity: sa %q automount %v", p.ServiceAccountName, p.AutomountServiceAccountToken)
	case p.RestartPolicy != corev1.RestartPolicyNever || *j.Spec.BackoffLimit != 0 || *j.Spec.ActiveDeadlineSeconds != rewrapDeadline:
		t.Fatal("the Job may run more than once, or for ever")
	case len(ctr.Args) != 0 || strings.Join(ctr.Command, " ") != "sandboxd key rewrap --out "+terminationLog:
		t.Fatalf("command %v", ctr.Command)
	case ctr.TerminationMessagePolicy != corev1.TerminationMessageFallbackToLogsOnError || ctr.TerminationMessagePath != terminationLog:
		t.Fatal("termination message")
	case ctr.SecurityContext == nil || ctr.SecurityContext.Privileged == nil || *ctr.SecurityContext.Privileged || !*ctr.SecurityContext.ReadOnlyRootFilesystem:
		t.Fatalf("security %+v", ctr.SecurityContext)
	case ctr.Image != ReleaseImage("registry.example/aerol", "aerolvm", "v0.7.2", "") || p.NodeSelector["aerolvm.io/pool"] != "general":
		t.Fatalf("image %q, selector %v", ctr.Image, p.NodeSelector)
	case j.Annotations[AnnotationCopiedFrom] != testNS+"/prod" || j.Labels[LabelComponent] != componentRewrap || j.Spec.Template.Labels[LabelRewrapJob] != j.Name:
		t.Fatalf("ownership %v %v", j.Annotations, j.Labels)
	}
	if len(ctr.VolumeMounts) != 1 || !ctr.VolumeMounts[0].ReadOnly || len(p.Volumes) != 1 || p.Volumes[0].Secret == nil ||
		p.Volumes[0].Secret.SecretName != NodeDataRingSecret("prod") || len(p.Volumes[0].Secret.Items) != 1 || p.Volumes[0].Secret.Items[0].Key != WrappedDataRingKey {
		t.Fatalf("mounts %+v %+v", ctr.VolumeMounts, p.Volumes)
	}
	// Never root, whatever user the worker agent runs as, and under the
	// runtime's seccomp profile (#1966 review R3-P3-7). The Secret's files
	// then open to that user: others may read them when the pod has no
	// fsGroup, the volume being mounted in this one container alone.
	sc := ctr.SecurityContext
	if sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.RunAsUser == nil || *sc.RunAsUser != rewrapUser || sc.RunAsGroup == nil || *sc.RunAsGroup != rewrapUser ||
		sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Fatalf("security %+v", sc)
	}
	if mode := *p.Volumes[0].Secret.DefaultMode; p.SecurityContext != nil && p.SecurityContext.FSGroup != nil {
		if mode != 0o400 {
			t.Fatalf("mode %o with fsGroup", mode)
		}
	} else if mode != 0o404 {
		t.Fatalf("mode %o for user %d with no fsGroup", mode, rewrapUser)
	}
	if len(ctr.EnvFrom) != 1 || ctr.EnvFrom[0].SecretRef.Name != NodeKeyStoreSecret("prod") || !hasEnv(ctr.Env, "SB_CREDENTIAL_KEY_CUSTODY") || hasEnv(ctr.Env, "SB_SECRET_VAULT_TOKEN_FILE") {
		t.Fatalf("env %+v %+v", ctr.EnvFrom, ctr.Env)
	}

	// Vault: the token too, read-only, nothing else.
	d := &v1.DataRingSpec{VaultTokenSecret: &corev1.LocalObjectReference{Name: "t"}}
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	vj, why, err := r.rewrapJob(context.Background(), &c, d, 4)
	if err != nil || why != "" {
		t.Fatal(why, err)
	}
	if items := vj.Spec.Template.Spec.Volumes[0].Secret.Items; len(items) != 2 || items[1].Key != nodeVaultTokenKey || !hasEnv(vj.Spec.Template.Spec.Containers[0].Env, "SB_SECRET_VAULT_TOKEN_FILE") {
		t.Fatalf("vault items %+v", items)
	}
	if hasEnv(vj.Spec.Template.Spec.Containers[0].Env, "SB_SECRET_VAULT_CACERT") {
		t.Fatal("a rewrap with no CA Secret is told a CA file")
	}
	// And a Vault CA: the Job trusts the Vault by it, read in place.
	dca := &v1.DataRingSpec{VaultTokenSecret: d.VaultTokenSecret, VaultCASecret: &corev1.LocalObjectReference{Name: "ca"}}
	cj, why, err := r.rewrapJob(context.Background(), &c, dca, 4)
	if err != nil || why != "" {
		t.Fatal(why, err)
	}
	items := cj.Spec.Template.Spec.Volumes[0].Secret.Items
	var caFile string
	for _, e := range cj.Spec.Template.Spec.Containers[0].Env {
		if e.Name == "SB_SECRET_VAULT_CACERT" {
			caFile = e.Value
		}
	}
	if len(items) != 3 || items[2].Key != nodeVaultCAKey || caFile != dataRingDir+"/"+nodeVaultCAKey {
		t.Fatalf("vault CA items %+v, SB_SECRET_VAULT_CACERT %q", items, caFile)
	}

	// A cell that pins its release images: the Job runs the workers'
	// image by the same digest, never the tag alone.
	c.Status.ReleaseImages = []v1.ReleaseImages{{Version: "v0.7.2", Registry: "registry.example/aerol", Digests: map[string]string{"aerolvm": "sha256:abc"}}}
	pj, why, err := r.rewrapJob(context.Background(), &c, d, 4)
	if err != nil || why != "" {
		t.Fatal(why, err)
	}
	if got := pj.Spec.Template.Spec.Containers[0].Image; got != ReleaseImage("registry.example/aerol", "aerolvm", "v0.7.2", "sha256:abc") {
		t.Fatalf("pinned image %q", got)
	}

	// No templates: refused, said.
	r.Templates = ""
	if _, why, _ := r.rewrapJob(context.Background(), &c, d, 5); !strings.Contains(why, "no pod templates") {
		t.Fatalf("no templates: %q", why)
	}
	r.Templates = "missing"
	if _, why, _ := r.rewrapJob(context.Background(), &c, d, 5); !strings.Contains(why, "is not there") {
		t.Fatalf("missing templates: %q", why)
	}
}

// A Job of the rewrap's name that is not this cell's is never used.
func TestRewrapForeignJob(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: RewrapJobName("prod", 1), Namespace: testWorkerNS}}
	if err := cl.Create(context.Background(), foreign); err != nil {
		t.Fatal(err)
	}
	raiseRewrap(t, cl, 1)
	rw := reconcileCluster(t, r).Status.DataRing.Rewrap
	if rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "not this cell's") {
		t.Fatalf("foreign Job = %+v", rw)
	}
	if j := rewrapJobOf(t, cl, 1); j == nil {
		t.Fatal("the operator removed someone else's Job")
	}
}

// fetchWrapping reads GET /health; a pod that fails is not counted.
func TestFetchWrapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "data_ring_wrapping": "abc"})
		case "/bad/health":
			_, _ = w.Write([]byte("{"))
		default:
			http.Error(w, "no", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	if got, err := fetchWrapping(ctx, srv.Client(), srv.URL+"/health"); err != nil || got != "abc" {
		t.Fatalf("health = %q %v", got, err)
	}
	for _, path := range []string{"/down", "/bad/health"} {
		if _, err := fetchWrapping(ctx, srv.Client(), srv.URL+path); err == nil {
			t.Fatalf("%s: no error", path)
		}
	}
	if _, err := fetchWrapping(ctx, srv.Client(), "http://\x00/"); err == nil {
		t.Fatal("bad URL: no error")
	}
	// An address no URL can hold: the request fails before any dial.
	if _, err := podWrapping(ctx, &corev1.Pod{Status: corev1.PodStatus{PodIP: "not an ip"}}); err == nil {
		t.Fatal("a pod with no usable address answered")
	}
}

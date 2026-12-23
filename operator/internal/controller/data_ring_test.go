package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// nodeRing is the wrapped ring the operator gives the nodes in ns.
func nodeRing(t *testing.T, cl client.Client, ns string) string {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: NodeDataRingSecret("prod")}, &s); err != nil {
		t.Fatalf("%s/%s: %v", ns, NodeDataRingSecret("prod"), err)
	}
	return string(s.Data[WrappedDataRingKey])
}

func setWrapped(t *testing.T, cl client.Client, raw []byte) {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "data-ring-wrapped"}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data[WrappedDataRingKey] = raw
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
}

// startedRemote is a remote cell that has started on wrappedRing(1): its
// nodes hold it in the operator's Secrets, and status records it.
func startedRemote(t *testing.T) (*ClusterReconciler, client.Client) {
	t.Helper()
	objs := []client.Object{enrollSecret("enroll-tok")}
	for _, s := range dataRingSecrets() {
		objs = append(objs, s)
	}
	r, _, cl := clusterRig(t, remoteCluster(), objs...)
	r.WorkerNamespace = testWorkerNS
	got := reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondBootstrapped) || got.Status.DataRing == nil || got.Status.DataRing.Fingerprint != ringFingerprint(1) {
		t.Fatalf("the cell did not start on ring 1: %+v %+v", got.Status.DataRing, got.Status.Conditions)
	}
	return r, cl
}

// TestDataRingChangesAfterStart (review P2-1): once the cell started, the
// nodes get no other ring. A Secret re-made (a different ring) or put
// back to an older one is refused with a condition and never reaches the
// operator's Secrets; the same ring wrapped again goes through; a new
// ring goes through only with the annotation naming it.
func TestDataRingChangesAfterStart(t *testing.T) {
	ctx := context.Background()
	r, cl := startedRemote(t)
	ring1 := string(wrappedRing(1, "awskms", ""))

	// A ring made again: refused, and the cell goes on with ring 1.
	setWrapped(t, cl, wrappedRing(2, "awskms", ""))
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "RingChanged" ||
		!strings.Contains(cond.Message, ringFingerprint(1)) || !strings.Contains(cond.Message, AnnotationAcceptDataRing+`: "`+ringFingerprint(2)+`"`) {
		t.Fatalf("changed ring: %+v", cond)
	}
	for _, ns := range []string{testNS, testWorkerNS} {
		if nodeRing(t, cl, ns) != ring1 {
			t.Fatalf("the nodes in %s got the changed ring", ns)
		}
	}
	if got.Status.DataRing.Fingerprint != ringFingerprint(1) {
		t.Fatalf("status moved to the changed ring: %+v", got.Status.DataRing)
	}

	// The annotation naming another ring does not let this one in.
	got.Annotations = map[string]string{AnnotationAcceptDataRing: ringFingerprint(3)}
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got = reconcileCluster(t, r); nodeRing(t, cl, testNS) != ring1 {
		t.Fatal("an annotation for another ring let ring 2 in")
	}

	// The same ring, wrapped again: goes through, the fingerprint stays.
	setWrapped(t, cl, wrappedRing(1, "awskms", "rewrapped:"))
	got = reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) || nodeRing(t, cl, testWorkerNS) != string(wrappedRing(1, "awskms", "rewrapped:")) ||
		got.Status.DataRing.Fingerprint != ringFingerprint(1) {
		t.Fatalf("a rewrap of the same ring: %+v %+v", got.Status.DataRing, got.Status.Conditions)
	}

	// A deliberate move to ring 2: the annotation names it.
	setWrapped(t, cl, wrappedRing(2, "awskms", ""))
	got.Annotations = map[string]string{AnnotationAcceptDataRing: ringFingerprint(2)}
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if got.Status.DataRing.Fingerprint != ringFingerprint(2) || nodeRing(t, cl, testWorkerNS) != string(wrappedRing(2, "awskms", "")) ||
		!meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) {
		t.Fatalf("an accepted ring: %+v", got.Status.DataRing)
	}
}

// TestDataRingKindChangesAfterStart is the reviewer's probe (Phase 4a
// review P2-1), kept as a regression test: a started remote cell cannot
// move between the lab's plain ring and a wrapped one.
func TestDataRingKindChangesAfterStart(t *testing.T) {
	ctx := context.Background()
	started := func(c *v1.AerolCluster, ringReason string) *v1.AerolCluster {
		bootstrapped(c)
		meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondOrchestrator, Status: metav1.ConditionTrue, Reason: shapeRemote, Message: "x"})
		meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondDataRing, Status: metav1.ConditionTrue, Reason: ringReason, Message: "x"})
		return c
	}
	for _, tc := range []struct {
		name     string
		c        *v1.AerolCluster
		wasRing  string
		wantRing string
		accept   bool
	}{
		{"insecure lab ring -> wrapped", started(remoteCluster(), "Insecure"), "Insecure", "Wrapped", false},
		{"wrapped -> insecure lab ring", started(labDataRing(remoteCluster()), "Wrapped"), "Wrapped", "Insecure", false},
		// Never, not even with the annotation.
		{"wrapped -> insecure lab ring, annotated", started(labDataRing(remoteCluster()), "Wrapped"), "Wrapped", "Insecure", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, cl := clusterRig(t, tc.c, enrollSecret("enroll-tok"))
			r.WorkerNamespace = testWorkerNS
			for _, s := range dataRingSecrets() {
				if err := cl.Create(ctx, s); err != nil {
					t.Fatal(err)
				}
			}
			if tc.accept {
				got := reconcileCluster(t, r)
				var s corev1.Secret
				if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: DataRingSecret("prod")}, &s); err == nil {
					t.Fatal("a refused lab ring was made")
				}
				got.Annotations[AnnotationAcceptDataRing] = "anything"
				if err := cl.Update(ctx, got); err != nil {
					t.Fatal(err)
				}
			}
			got := reconcileCluster(t, r)
			cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
			if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "RingChanged" {
				t.Fatalf("a started remote cell moved to the %s ring: %+v", tc.wantRing, cond)
			}
			// The record the condition held is kept in the status, as it
			// was: the refusal set the condition False.
			if got.Status.DataRing == nil || *got.Status.DataRing != (v1.DataRingStatus{Kind: tc.wasRing}) {
				t.Fatalf("status.dataRing = %+v, want the %s record kept", got.Status.DataRing, tc.wasRing)
			}
			var s corev1.Secret
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testWorkerNS, Name: NodeDataRingSecret("prod")}, &s); err == nil {
				t.Fatal("the nodes got the refused ring")
			}
		})
	}
}

// TestLabRingNotMadeAgain: a lab cell's ring Secret gone after the start
// is named, never made again (a new ring would open nothing the nodes
// sealed), and the nodes keep theirs.
func TestLabRingNotMadeAgain(t *testing.T) {
	ctx := context.Background()
	r, _, cl := clusterRig(t, labDataRing(remoteCluster()), enrollSecret("enroll-tok"))
	got := reconcileCluster(t, r)
	if got.Status.DataRing == nil {
		t.Fatal("no lab ring recorded")
	}
	var s corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: DataRingSecret("prod")}, &s); err != nil {
		t.Fatal(err)
	}
	if err := cl.Delete(ctx, &s); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing); cond == nil || cond.Reason != "RingMissing" {
		t.Fatalf("lab ring gone: %+v", cond)
	}
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: DataRingSecret("prod")}, &s); err == nil {
		t.Fatal("the lab ring was made again")
	}
	var node corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: NodeDataRingSecret("prod")}, &node); err != nil || len(node.Data[DataRingKey]) == 0 {
		t.Fatalf("the nodes lost their ring: %v", err)
	}
}

func TestCheckRingChange(t *testing.T) {
	rec := func(kind, fp string) *v1.AerolCluster {
		c := remoteCluster()
		c.Status.DataRing = &v1.DataRingStatus{Kind: kind, Fingerprint: fp}
		return c
	}
	cond := func(kind string) *v1.AerolCluster {
		c := remoteCluster()
		meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondDataRing, Status: metav1.ConditionTrue, Reason: kind, Message: "x"})
		return c
	}
	accept := func(c *v1.AerolCluster, fp string) *v1.AerolCluster {
		c.Annotations = map[string]string{AnnotationAcceptDataRing: fp}
		return c
	}
	wrapped := func(fp string) v1.DataRingStatus { return v1.DataRingStatus{Kind: ringWrapped, Fingerprint: fp} }
	lab := v1.DataRingStatus{Kind: ringInsecure, Fingerprint: "lab"}
	for _, tc := range []struct {
		name    string
		c       *v1.AerolCluster
		cur     v1.DataRingStatus
		started bool
		refused bool
	}{
		{"nothing recorded", remoteCluster(), wrapped("a"), true, false},
		{"same ring", rec(ringWrapped, "a"), wrapped("a"), true, false},
		{"another ring before the start", rec(ringWrapped, "a"), wrapped("b"), false, false},
		{"another ring after it", rec(ringWrapped, "a"), wrapped("b"), true, true},
		{"another ring, annotated", accept(rec(ringWrapped, "a"), "b"), wrapped("b"), true, false},
		{"another ring, annotated for a third", accept(rec(ringWrapped, "a"), "c"), wrapped("b"), true, true},
		{"wrapped to the lab ring before the start", rec(ringWrapped, "a"), lab, false, false},
		{"wrapped to the lab ring", rec(ringWrapped, "a"), lab, true, true},
		{"wrapped to the lab ring, annotated", accept(rec(ringWrapped, "a"), "lab"), lab, true, true},
		{"lab to wrapped", rec(ringInsecure, "lab"), wrapped("b"), true, true},
		{"lab to wrapped, annotated", accept(rec(ringInsecure, "lab"), "b"), wrapped("b"), true, false},
		{"recorded by the condition only, same kind", cond(ringWrapped), wrapped("a"), true, false},
		{"recorded by the condition only, other kind", cond(ringInsecure), wrapped("a"), true, true},
	} {
		f := checkRingChange(tc.c, tc.cur, tc.started)
		if (f != nil) != tc.refused {
			t.Errorf("%s: refusal = %v, want refused %v", tc.name, f, tc.refused)
		}
	}
	if words := checkRingChange(cond(ringInsecure), wrapped("b"), true).Error(); !strings.Contains(words, "lab's plain data ring (fingerprint not recorded)") {
		t.Errorf("message = %q", words)
	}
}

// TestWriteNodeSecretRefusesOthers (review P3-4): the operator writes its
// own Secrets only. One of the same name that is not its own, in the
// cell's namespace (no owner reference) or the worker namespace (no
// copied-from annotation), is refused, never overwritten.
func TestWriteNodeSecretRefusesOthers(t *testing.T) {
	ctx := context.Background()
	theirs := func(ns string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: NodeDataRingSecret("prod"), Namespace: ns, Labels: map[string]string{LabelCluster: "prod"}},
			Data: map[string][]byte{"theirs": []byte("x")}}
	}
	for _, ns := range []string{testNS, testWorkerNS} {
		c := remoteCluster()
		r, _, cl := clusterRig(t, c, theirs(ns))
		r.WorkerNamespace = testWorkerNS
		err := r.writeNodeSecret(ctx, c, ns, NodeDataRingSecret("prod"), map[string][]byte{"ours": []byte("y")})
		if f, ok := isRefusal(err); !ok || f.reason != "SecretNotOurs" {
			t.Fatalf("%s: err = %v", ns, err)
		}
		var s corev1.Secret
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeDataRingSecret("prod")}, &s); err != nil || string(s.Data["theirs"]) != "x" {
			t.Fatalf("%s: their Secret was overwritten: %v", ns, s.Data)
		}
	}
	// Its own: written, and written again.
	c := remoteCluster()
	r, _, cl := clusterRig(t, c)
	for _, ns := range []string{testNS, testWorkerNS} {
		for _, v := range []string{"1", "2"} {
			if err := r.writeNodeSecret(ctx, c, ns, NodeDataRingSecret("prod"), map[string][]byte{"v": []byte(v)}); err != nil {
				t.Fatalf("%s: %v", ns, err)
			}
		}
		var s corev1.Secret
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeDataRingSecret("prod")}, &s); err != nil || string(s.Data["v"]) != "2" {
			t.Fatalf("%s: %v %v", ns, s.Data, err)
		}
		if ns == testNS && !metav1.IsControlledBy(&s, c) {
			t.Fatal("no owner reference in the cell's namespace")
		}
		if ns == testWorkerNS && (len(s.OwnerReferences) != 0 || s.Annotations[AnnotationCopiedFrom] != testNS+"/prod") {
			t.Fatalf("worker namespace copy = %+v", s.ObjectMeta)
		}
	}
}

// The provider rule on the spec (review P2-3).
func TestDataRingProviderSpec(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*v1.DataRingSpec)
		want string
	}{
		{"default", func(*v1.DataRingSpec) {}, ""},
		{"vault", func(d *v1.DataRingSpec) { d.Provider = "vault" }, ""},
		{"vault with a token", func(d *v1.DataRingSpec) {
			d.Provider = "vault"
			d.VaultTokenSecret = &corev1.LocalObjectReference{Name: "tok"}
		}, ""},
		{"pkcs11", func(d *v1.DataRingSpec) { d.Provider = "pkcs11" }, "pkcs11 is not supported by the operator yet"},
		{"unknown", func(d *v1.DataRingSpec) { d.Provider = "gcpkms" }, `"gcpkms" is not awskms or vault`},
		{"token without vault", func(d *v1.DataRingSpec) { d.VaultTokenSecret = &corev1.LocalObjectReference{Name: "tok"} }, "for provider vault only"},
		{"token without a name", func(d *v1.DataRingSpec) {
			d.Provider = "vault"
			d.VaultTokenSecret = &corev1.LocalObjectReference{}
		}, "vaultTokenSecret.name is empty"},
		{"token in the operator's Secret", func(d *v1.DataRingSpec) {
			d.Provider = "vault"
			d.VaultTokenSecret = &corev1.LocalObjectReference{Name: NodeDataRingSecret("prod")}
		}, "a Secret the operator makes"},
		{"settings in the operator's Secret", func(d *v1.DataRingSpec) { d.KeyStoreSecret.Name = NodeKeyStoreSecret("prod") }, "a Secret the operator makes"},
	} {
		c := remoteCluster()
		tc.edit(c.Spec.Orchestrator.Remote.DataRing)
		if got := refuseSpec(c); (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refuseSpec = %q, want %q", tc.name, got, tc.want)
		}
	}
}

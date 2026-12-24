package controller

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/ringwire"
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
		!strings.Contains(cond.Message, ringFingerprint(1)) || !strings.Contains(cond.Message, AnnotationAcceptDataRing+`: "`+acceptFor(t, got.Status.DataRing, wrappedRing(2, "awskms", ""))+`"`) {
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

	// The annotation naming another ring does not let this one in, nor
	// does the fingerprint alone.
	got.Annotations = map[string]string{AnnotationAcceptDataRing: acceptFor(t, got.Status.DataRing, wrappedRing(3, "awskms", ""))}
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got = reconcileCluster(t, r); nodeRing(t, cl, testNS) != ring1 {
		t.Fatal("an annotation for another ring let ring 2 in")
	}
	got.Annotations = map[string]string{AnnotationAcceptDataRing: ringFingerprint(2)}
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
	got.Annotations = map[string]string{AnnotationAcceptDataRing: acceptFor(t, got.Status.DataRing, wrappedRing(2, "awskms", ""))}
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
			if d := got.Status.DataRing; d == nil || d.Kind != tc.wasRing || d.Fingerprint != "" || len(d.Keys) != 0 {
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

// TestDecideRing is the state model of a started remote cell's data ring
// (#1955 review R2-P2-1), one record and one ring at a time: a stage, a
// promote, a retire and a rewrap go through; a copy from before any of
// them, another ring, a lost record and a record with no key list do not,
// unless the annotation names the ring exactly, once.
func TestDecideRing(t *testing.T) {
	st := func(raw []byte) v1.DataRingStatus {
		t.Helper()
		id, err := ringwire.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ringStatus(ringWrapped, id)
	}
	one := st(wrappedRing(1, "awskms", ""))
	staged := st(ringFile("", testKey{0, "current", 1}, testKey{1, "decrypt", 2}))
	promoted := st(ringFile("", testKey{0, "decrypt", 1}, testKey{1, "current", 2}))
	retired := st(ringFile("", testKey{0, "retired", 1}, testKey{1, "current", 2}))
	rewrapped := st(ringFile("vault:v2:", testKey{0, "decrypt", 1}, testKey{1, "current", 2}))
	rewrapped.WrappingKey = "vault transit/k [vault:v2]"
	other := st(wrappedRing(9, "awskms", ""))
	lab := labRingStatus(bytes.Repeat([]byte{5}, 32))
	legacy := &v1.DataRingStatus{Kind: ringWrapped, Fingerprint: one.Fingerprint}
	badKeys := promoted
	badKeys.Keys = []v1.DataRingKey{{ID: 0, State: "current", Check: "not hex"}}
	used := promoted
	used.AcceptedOverride = acceptName(&promoted, one)
	// The rewrap Job's own file (Phase 4a.1): status says it is writing
	// that wrapping.
	writing := promoted
	writing.Rewrap = &v1.DataRingRewrapStatus{Generation: 1, Phase: rewrapWriting, WrappingKey: rewrapped.WrappingKey}
	elsewhere := st(ringFile("vault:v3:", testKey{0, "decrypt", 1}, testKey{1, "current", 2}))
	elsewhere.WrappingKey = "vault transit/k [vault:v3]"
	ptr := func(s v1.DataRingStatus) *v1.DataRingStatus { return &s }
	annotated := func(v string) *v1.AerolCluster {
		c := remoteCluster()
		c.Annotations = map[string]string{AnnotationAcceptDataRing: v}
		return c
	}
	for _, tc := range []struct {
		name    string
		c       *v1.AerolCluster
		rec     *v1.DataRingStatus
		cur     v1.DataRingStatus
		started bool
		reason  string // the refusal's, or "" when it goes through
		keys    int    // the record's keys after
		current int64
		event   string
	}{
		{"before the start, nothing recorded", remoteCluster(), nil, promoted, false, "", 2, 1, ""},
		{"before the start, another ring", remoteCluster(), ptr(one), other, false, "", 1, 0, "DataRingReplaced"},
		{"the same ring", remoteCluster(), ptr(promoted), promoted, true, "", 2, 1, ""},
		{"stage", remoteCluster(), ptr(one), staged, true, "", 2, 0, "DataRingRotated"},
		{"promote", remoteCluster(), ptr(staged), promoted, true, "", 2, 1, "DataRingRotated"},
		{"retire", remoteCluster(), ptr(promoted), retired, true, "", 2, 1, "DataRingKeyRetired"},
		{"rewrap: the same keys, the wrapping the rewrap Job wrote", remoteCluster(), ptr(writing), rewrapped, true, "", 2, 1, "DataRingRewrapped"},
		{"the same keys, a wrapping no rewrap wrote", remoteCluster(), ptr(promoted), rewrapped, true, "WrappingChanged", 0, 0, ""},
		{"the same keys, a wrapping no rewrap wrote, named", annotated(acceptName(&promoted, rewrapped)), ptr(promoted), rewrapped, true, "", 2, 1, "DataRingOverride"},
		{"the same keys, a wrapping no rewrap wrote, named over another record", annotated(acceptName(&staged, rewrapped)), ptr(promoted), rewrapped, true, "WrappingChanged", 0, 0, ""},
		{"the same keys, not the wrapping the rewrap writes", remoteCluster(), ptr(writing), elsewhere, true, "WrappingChanged", 0, 0, ""},
		{"revert to before the rotation", remoteCluster(), ptr(promoted), one, true, "RingChanged", 0, 0, ""},
		{"revert to before the retire", remoteCluster(), ptr(retired), promoted, true, "RingChanged", 0, 0, ""},
		{"revert, the fingerprint alone named", annotated(one.Fingerprint), ptr(promoted), one, true, "RingChanged", 0, 0, ""},
		{"revert, named exactly", annotated(acceptName(&promoted, one)), ptr(promoted), one, true, "", 1, 0, "DataRingOverride"},
		{"revert, named for the same move from another record", annotated(acceptName(&staged, one)), ptr(promoted), one, true, "RingChanged", 0, 0, ""},
		{"revert, named by an override used already", annotated(acceptName(&promoted, one)), ptr(used), one, true, "RingChanged", 0, 0, ""},
		{"revert, named again after an override was used", annotated(acceptName(&used, one)), ptr(used), one, true, "", 1, 0, "DataRingOverride"},
		{"another ring", remoteCluster(), ptr(one), other, true, "RingChanged", 0, 0, ""},
		{"another ring, named", annotated(acceptName(&one, other)), ptr(one), other, true, "", 1, 0, "DataRingOverride"},
		{"no record after the start", remoteCluster(), nil, one, true, "RingUnknown", 0, 0, ""},
		{"no record after the start, named", annotated(acceptName(nil, one)), nil, one, true, "", 1, 0, "DataRingOverride"},
		{"a legacy record with no key list", remoteCluster(), legacy, one, true, "RingUnknown", 0, 0, ""},
		{"a record whose keys do not read", remoteCluster(), &badKeys, promoted, true, "RingUnknown", 0, 0, ""},
		{"wrapped to the lab ring", remoteCluster(), ptr(one), lab, true, "RingChanged", 0, 0, ""},
		{"wrapped to the lab ring, named", annotated(acceptName(&one, lab)), ptr(one), lab, true, "RingChanged", 0, 0, ""},
		{"the lab ring to wrapped", remoteCluster(), ptr(lab), one, true, "RingChanged", 0, 0, ""},
		{"the lab ring to wrapped, named", annotated(acceptName(&lab, one)), ptr(lab), one, true, "", 1, 0, "DataRingOverride"},
	} {
		next, events, f := decideRing(tc.c, tc.rec, tc.cur, tc.started)
		if tc.reason != "" {
			if f == nil || f.reason != tc.reason {
				t.Errorf("%s: refusal %v, want %s", tc.name, f, tc.reason)
			}
			continue
		}
		if f != nil || len(next.Keys) != tc.keys || next.CurrentKey != tc.current {
			t.Errorf("%s: %+v, %v", tc.name, next, f)
			continue
		}
		var reasons []string
		for _, e := range events {
			reasons = append(reasons, e.reason)
		}
		if (tc.event == "") != (len(events) == 0) || (tc.event != "" && !slices.Contains(reasons, tc.event)) {
			t.Errorf("%s: events %v, want %q", tc.name, reasons, tc.event)
		}
	}

	// The record keeps the ring's own name and the keys that left.
	next, _, _ := decideRing(remoteCluster(), ptr(promoted), st(ringFile("", testKey{1, "current", 2})), true)
	if next.Fingerprint != one.Fingerprint || len(next.Keys) != 2 || next.Keys[0].State != "retired" {
		t.Fatalf("a retire by leaving key 0 out: %+v", next)
	}
	// An override is recorded once used, and kept with or without its
	// annotation (#1966 review R3-P3-1): it is what makes every later
	// value differ from it.
	v := acceptName(&promoted, one)
	next, _, _ = decideRing(annotated(v), ptr(promoted), one, true)
	if next.AcceptedOverride != v {
		t.Fatalf("override not recorded: %+v", next)
	}
	if next, _, _ = decideRing(remoteCluster(), &next, one, true); next.AcceptedOverride != v {
		t.Fatalf("override dropped with its annotation: %+v", next)
	}
	// Back at promoted by a later step, the used value still lets nothing
	// in, and the next value differs from it.
	back := promoted
	back.AcceptedOverride = v
	if _, _, f := decideRing(annotated(v), &back, one, true); f == nil || f.reason != "RingChanged" {
		t.Fatalf("a used value, back at the state it moved from: %v", f)
	}
	if acceptName(&back, one) == v || acceptName(&staged, one) == v || acceptName(nil, one) == v {
		t.Fatal("two moves share one value")
	}
	// The refusal says what to set.
	_, _, f := decideRing(annotated(v), ptr(used), one, true)
	if f == nil || !strings.Contains(f.why, AnnotationAcceptDataRing+`: "`+acceptName(&used, one)+`"`) ||
		!strings.Contains(f.why, "goes back from key 1 to key 0") {
		t.Fatalf("refusal = %v", f)
	}
	// WrappingChanged names its ways out, and not rewrapGeneration as one
	// (#1966 review R3-P3-6): a rewrap rewraps the nodes' file, not this.
	_, _, f = decideRing(remoteCluster(), ptr(promoted), rewrapped, true)
	if f == nil || !strings.Contains(f.why, "Put back the file the operator wrote") || !strings.Contains(f.why, "Vault transit rotate") ||
		!strings.Contains(f.why, AnnotationAcceptDataRing+`: "`+acceptName(&promoted, rewrapped)+`"`) || strings.Contains(f.why, "or raise rewrapGeneration") {
		t.Fatalf("WrappingChanged = %v", f)
	}
	if _, _, f := decideRing(remoteCluster(), &v1.DataRingStatus{Kind: ringInsecure}, one, true); f == nil || !strings.Contains(f.why, "lab's plain data ring (fingerprint not recorded)") {
		t.Fatalf("message = %v", f)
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

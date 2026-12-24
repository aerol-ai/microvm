package controller

// Regression tests from the #1966 review round 3 probes: an older state of
// the data ring never reaches the node Secrets, by wrapped.prev, a used
// override, a stale read of the cell, or a restore without status; the
// rewrap Job's answer is the Job's own; and WrappingChanged has a way out
// that works.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/ringwire"
)

// taggedKey is one key of taggedRing: its live wrapping under tag (such as
// "vault:v1:"), the way `sandboxd key rotate` leaves each key under the
// version it was wrapped with.
type taggedKey struct {
	id    uint32
	state string
	check byte
	tag   string
}

func taggedRing(provider, keyRef string, keys ...taggedKey) []byte {
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	var entries []string
	top := ""
	for _, k := range keys {
		check := b64(bytes.Repeat([]byte{k.check}, 16))
		if k.state == ringwire.StateRetired {
			entries = append(entries, fmt.Sprintf(`{"id":%d,"state":"retired","check":%q}`, k.id, check))
			continue
		}
		w := b64([]byte(fmt.Sprintf("%sciphertext-%d", k.tag, k.id)))
		entries = append(entries, fmt.Sprintf(`{"id":%d,"state":%q,"wrapped":%q,"check":%q}`, k.id, k.state, w, check))
		if k.state == ringwire.StateCurrent {
			top = fmt.Sprintf(`"wrapped":%q,"check":%q`, w, check)
		}
	}
	return []byte(fmt.Sprintf(`{"format":2,"provider":%q,"key_ref":%q,%s,"ring":[%s]}`, provider, keyRef, top, strings.Join(entries, ",")))
}

// takeStep puts raw in the customer's Secret, and fails unless the cell
// lets it through.
func takeStep(t *testing.T, r *ClusterReconciler, cl client.Client, raw []byte) *v1.AerolCluster {
	t.Helper()
	setWrapped(t, cl, raw)
	got := reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) {
		t.Fatalf("a step was refused: %+v", meta.FindStatusCondition(got.Status.Conditions, CondDataRing))
	}
	return got
}

// TestDataRingPrevOnlyAnotherWrapping (R3-P2-1, the operator's half):
// wrapped.prev reaches the node Secrets only while it holds the same keys
// as `wrapped`. A rotation step written to `wrapped` alone (kubectl edit,
// a patch, a three-way apply) leaves prev at the state before it, and a
// pod that started from that would seal with a key that is not current.
func TestDataRingPrevOnlyAnotherWrapping(t *testing.T) {
	r, cl, _ := rewrapRig(t)
	raiseRewrap(t, cl, 1)
	reconcileCluster(t, r)
	ref := "alias/new-data-ring"
	rewrapped := taggedRing("awskms", ref, taggedKey{0, "current", 1, "v2:"})
	endJob(t, cl, 1, true, string(rewrapped))
	if rw := reconcileCluster(t, r).Status.DataRing.Rewrap; rw == nil || rw.Phase != rewrapSucceeded {
		t.Fatalf("rewrap %+v", rw)
	}
	reconcileCluster(t, r)
	// Right after the rewrap, prev is the same keys: passed on.
	for _, ns := range []string{testNS, testWorkerNS} {
		if prev := nodeRingKey(t, cl, ns, WrappedDataRingPrevKey); prev == "" || wire(t, []byte(prev)).Shape != wire(t, rewrapped).Shape {
			t.Fatalf("node Secret in %s: prev %q", ns, prev)
		}
	}
	staged := taggedRing("awskms", ref, taggedKey{0, "current", 1, "v2:"}, taggedKey{1, "decrypt", 7, "v2:"})
	promoted := taggedRing("awskms", ref, taggedKey{0, "decrypt", 1, "v2:"}, taggedKey{1, "current", 7, "v2:"})
	for _, step := range [][]byte{staged, promoted} {
		s := customerRing(t, cl)
		s.Data[WrappedDataRingKey] = step // prev stays as it was
		if err := cl.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if got := reconcileCluster(t, r); !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) {
			t.Fatalf("a step was refused: %+v", meta.FindStatusCondition(got.Status.Conditions, CondDataRing))
		}
		for _, ns := range []string{testNS, testWorkerNS} {
			if nodeRingKey(t, cl, ns, WrappedDataRingKey) != string(step) {
				t.Fatalf("node Secret in %s is not at the step", ns)
			}
			if prev := nodeRingKey(t, cl, ns, WrappedDataRingPrevKey); prev != "" {
				t.Fatalf("node Secret in %s carries wrapped.prev at an older state (key %d current, %d keys) next to `wrapped` at key %d",
					ns, wire(t, []byte(prev)).Current, len(wire(t, []byte(prev)).Keys), wire(t, step).Current)
			}
		}
	}
}

// TestDataRingOverrideReplay (R3-P3-1): an override value, used, taken
// off, then put back with the same old Secret (a GitOps revert of both
// commits) after the ring moved on, lets nothing in.
func TestDataRingOverrideReplay(t *testing.T) {
	r, cl := startedRemote(t)
	// The ring forked (key 1 made twice): taken on purpose, then the
	// annotation taken off.
	takeStep(t, r, cl, ringStaged)
	setWrapped(t, cl, ringFork)
	got := reconcileCluster(t, r)
	if meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) {
		t.Fatal("the fork went through with no override")
	}
	accept := acceptFor(t, got.Status.DataRing, ringFork)
	annotateAccept(t, cl, accept)
	if got := reconcileCluster(t, r); !meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) || got.Status.DataRing.AcceptedOverride != accept {
		t.Fatalf("the override did not let the fork in: %+v", meta.FindStatusCondition(got.Status.Conditions, CondDataRing))
	}
	annotateAccept(t, cl, "")
	if got := reconcileCluster(t, r); got.Status.DataRing.AcceptedOverride != accept {
		t.Fatalf("the used value was dropped with its annotation: %+v", got.Status.DataRing)
	}
	// The ring moves on: key 2 staged, promoted; keys 0 and 1 retired.
	takeStep(t, r, cl, ringFile("", testKey{0, "decrypt", 1}, testKey{1, "current", 8}, testKey{2, "decrypt", 9}))
	takeStep(t, r, cl, ringFile("", testKey{0, "decrypt", 1}, testKey{1, "decrypt", 8}, testKey{2, "current", 9}))
	moved := ringFile("", testKey{0, "retired", 1}, testKey{1, "retired", 8}, testKey{2, "current", 9})
	takeStep(t, r, cl, moved)
	// The revert of both.
	setWrapped(t, cl, ringFork)
	annotateAccept(t, cl, accept)
	got = reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
	if nodeRing(t, cl, testNS) != string(moved) || cond == nil || cond.Reason != "RingChanged" ||
		!strings.Contains(cond.Message, acceptFor(t, got.Status.DataRing, ringFork)) {
		t.Fatalf("a used value put back let the old ring in: %+v", cond)
	}
}

// TestDataRingStaleReadKeepsNodeSecrets (R3-P3-2): a pass on a read of the
// cell from before the operator's own last status write, with the
// Secret put back to that same older copy, writes no node Secret. The
// record and the Secret agree, so no status write would stop it.
func TestDataRingStaleReadKeepsNodeSecrets(t *testing.T) {
	ctx := context.Background()
	r, cl := startedRemote(t)
	stale := getCluster(t, cl) // at ringPre
	takeStep(t, r, cl, ringStaged)
	takeStep(t, r, cl, ringPromoted)
	takeStep(t, r, cl, ringRetired)
	setWrapped(t, cl, ringPre)
	nodes, err := listNodes(ctx, cl, stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.syncDataRing(ctx, stale, nodes); !apierrors.IsConflict(err) {
		t.Fatalf("a stale read: err = %v, want a conflict", err)
	}
	for _, ns := range []string{testNS, testWorkerNS} {
		if nodeRing(t, cl, ns) != string(ringRetired) {
			t.Fatalf("a stale read wrote the pre-rotation copy over the node Secret in %s", ns)
		}
	}
	// The pass again, on a fresh read: refused.
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing); cond == nil || cond.Reason != "RingChanged" || nodeRing(t, cl, testWorkerNS) != string(ringRetired) {
		t.Fatalf("fresh read: %+v", cond)
	}
	// A read that is not stale still writes, with no status write.
	setWrapped(t, cl, ringRetired)
	fresh := getCluster(t, cl)
	if err := r.syncDataRing(ctx, fresh, nodes); err != nil {
		t.Fatalf("a fresh read: %v", err)
	}
	// The read of the cell past the cache fails: no node Secret is
	// written.
	r.Reader = clusterReadFails{cl}
	setWrapped(t, cl, ringPre)
	before := nodeRing(t, cl, testWorkerNS)
	setWrapped(t, cl, ringRetired)
	if err := r.syncDataRing(ctx, getCluster(t, cl), nodes); !errors.Is(err, errAPIDown) {
		t.Fatalf("a failed read: %v", err)
	}
	if nodeRing(t, cl, testWorkerNS) != before {
		t.Fatal("a pass whose read failed wrote a node Secret")
	}
}

// clusterReadFails is an API server that does not answer a read of the
// cell, and answers the rest.
type clusterReadFails struct{ client.Reader }

func (c clusterReadFails) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1.AerolCluster); ok {
		return errAPIDown
	}
	return c.Reader.Get(ctx, key, obj, opts...)
}

// nodeSecretReadFails is a client whose read of the node data ring Secret
// fails.
type nodeSecretReadFails struct{ client.Client }

func (c nodeSecretReadFails) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok && key.Name == NodeDataRingSecret("prod") {
		return errAPIDown
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// TestNodeRingRecordReads: the node Secret's ring as a record, nil when it
// does not read; an API error comes back, and no ring goes through.
func TestNodeRingRecordReads(t *testing.T) {
	lab := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	for _, tc := range []struct {
		name string
		data map[string][]byte
		kind string
	}{
		{"wrapped", map[string][]byte{WrappedDataRingKey: ringPromoted}, ringWrapped},
		{"wrapped, not a ring", map[string][]byte{WrappedDataRingKey: []byte("junk")}, ""},
		{"the lab's key", map[string][]byte{DataRingKey: []byte(lab)}, ringInsecure},
		{"the lab's key, not base64", map[string][]byte{DataRingKey: []byte("!!")}, ""},
		{"the lab's key, short", map[string][]byte{DataRingKey: []byte(base64.StdEncoding.EncodeToString([]byte("short")))}, ""},
		{"nothing", nil, ""},
	} {
		st := nodeRingStatus(tc.data)
		if (st == nil) != (tc.kind == "") || (st != nil && (st.Kind != tc.kind || len(st.Keys) == 0)) {
			t.Errorf("%s: %+v", tc.name, st)
		}
	}
	ctx := context.Background()
	r, cl := startedRemote(t)
	loseDataRingRecord(t, cl)
	r.Client = nodeSecretReadFails{cl}
	c := getCluster(t, cl)
	nodes, err := listNodes(ctx, cl, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.syncDataRing(ctx, c, nodes); !errors.Is(err, errAPIDown) {
		t.Fatalf("err = %v, want the API's", err)
	}
}

// TestDataRingRestoreWithoutStatus (R3-P3-3): a restore of the cell
// without its status (Velero's default) that the operator reconciles
// before the AerolNodes are back rebuilds the record from the node
// Secrets, the cell's namespace's or else the worker namespace's (which
// outlives a cell deleted and made again), and refuses another ring. A
// node Secret it cannot read as the cell's refuses every ring until an
// admin names one. A new cell, with none, takes its first ring.
func TestDataRingRestoreWithoutStatus(t *testing.T) {
	ctx := context.Background()
	restore := func(t *testing.T, cl client.Client, dropCellCopy, foreignWorkerCopy bool) {
		t.Helper()
		c := getCluster(t, cl)
		nodes, err := listNodes(ctx, cl, c)
		if err != nil {
			t.Fatal(err)
		}
		for i := range nodes {
			if err := cl.Delete(ctx, &nodes[i]); err != nil {
				t.Fatal(err)
			}
		}
		c.Status = v1.AerolClusterStatus{}
		if err := cl.Status().Update(ctx, c); err != nil {
			t.Fatal(err)
		}
		var s corev1.Secret
		if dropCellCopy {
			if err := cl.Get(ctx, client.ObjectKey{Namespace: testNS, Name: NodeDataRingSecret("prod")}, &s); err != nil {
				t.Fatal(err)
			}
			if err := cl.Delete(ctx, &s); err != nil {
				t.Fatal(err)
			}
		}
		if foreignWorkerCopy {
			if err := cl.Get(ctx, client.ObjectKey{Namespace: testWorkerNS, Name: NodeDataRingSecret("prod")}, &s); err != nil {
				t.Fatal(err)
			}
			delete(s.Annotations, AnnotationCopiedFrom)
			if err := cl.Update(ctx, &s); err != nil {
				t.Fatal(err)
			}
		}
	}
	other := wrappedRing(2, "awskms", "")
	for _, tc := range []struct {
		name                            string
		dropCellCopy, foreignWorkerCopy bool
		reason                          string
	}{
		{"the cell's copy", false, false, "RingChanged"},
		{"the worker namespace's copy (the cell made again)", true, false, "RingChanged"},
		{"no copy the operator can read as the cell's", true, true, "RingUnknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cl := startedRemote(t)
			takeStep(t, r, cl, ringStaged)
			takeStep(t, r, cl, ringPromoted)
			restore(t, cl, tc.dropCellCopy, tc.foreignWorkerCopy)
			drainEvents(r.Recorder)
			setWrapped(t, cl, other)
			got := reconcileCluster(t, r)
			cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
			if cond == nil || cond.Reason != tc.reason {
				t.Fatalf("condition %+v, want %s", cond, tc.reason)
			}
			if nodeRing(t, cl, testWorkerNS) == string(other) || (got.Status.DataRing != nil && got.Status.DataRing.Fingerprint == ringFingerprint(2)) {
				t.Fatalf("another ring went to the nodes, or is the record: %+v", got.Status.DataRing)
			}
			if events := drainEvents(r.Recorder); tc.reason == "RingChanged" && !strings.Contains(events, "DataRingRecordRebuilt") {
				t.Fatalf("events %q", events)
			}
			// The ring the nodes hold, or a later state of it, still goes
			// through.
			if tc.reason == "RingChanged" {
				takeStep(t, r, cl, ringRetired)
			}
		})
	}
	// A new cell has nothing left from before: its first ring goes in.
	_, cl := startedRemote(t)
	if got := getCluster(t, cl); got.Status.DataRing == nil || got.Status.DataRing.Fingerprint != ringFingerprint(1) || nodeRing(t, cl, testWorkerNS) != string(ringPre) {
		t.Fatalf("a new cell: %+v", got.Status.DataRing)
	}
}

// TestRewrapReadsOnlyTheJobsPod (R3-P3-5): the Job's answer is read from
// a pod the Job controls, never from one that only wears its label, and
// a file under a key the key store does not name is refused.
func TestRewrapReadsOnlyTheJobsPod(t *testing.T) {
	ctx := context.Background()
	r, cl, _ := rewrapRig(t)
	before := customerRing(t, cl)
	raiseRewrap(t, cl, 1)
	reconcileCluster(t, r)
	j := rewrapJobOf(t, cl, 1)
	j.Status.Succeeded = 1
	if err := cl.Status().Update(ctx, j); err != nil {
		t.Fatal(err)
	}
	good := string(rewrapRingFile(1, "alias/new-data-ring", "v2:"))
	for i, owner := range [][]metav1.OwnerReference{
		nil, // the label alone
		{{APIVersion: "batch/v1", Kind: "Job", Name: j.Name, UID: "someone-else", Controller: ptr(true)}},
		{{APIVersion: "batch/v1", Kind: "Job", Name: j.Name, UID: j.UID, Controller: ptr(false)}},
	} {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("not-the-job-%d", i), Namespace: testWorkerNS, Labels: map[string]string{LabelRewrapJob: j.Name}, OwnerReferences: owner},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: rewrapContainer,
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: good}}}}},
		}
		if err := cl.Create(ctx, pod); err != nil {
			t.Fatal(err)
		}
	}
	rw := reconcileCluster(t, r).Status.DataRing.Rewrap
	if rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "wrote no file") {
		t.Fatalf("a pod that is not the Job's was read: %+v", rw)
	}
	if after := customerRing(t, cl); after.ResourceVersion != before.ResourceVersion {
		t.Fatal("a pod that is not the Job's wrote the customer's Secret")
	}

	// The Job's own pod, with a file under a key the key store does not
	// name: refused, the Secret untouched.
	raiseRewrap(t, cl, 2)
	reconcileCluster(t, r)
	endJob(t, cl, 2, true, string(rewrapRingFile(1, "alias/not-yours", "junk:")))
	rw = reconcileCluster(t, r).Status.DataRing.Rewrap
	if rw.Phase != rewrapFailed || !strings.Contains(rw.Message, "names the key alias/not-yours, and secret key-store names alias/new-data-ring") {
		t.Fatalf("a file under another key = %+v", rw)
	}
	if after := customerRing(t, cl); after.ResourceVersion != before.ResourceVersion || nodeRing(t, cl, testWorkerNS) != string(wrappedRing(1, "awskms", "")) {
		t.Fatal("a file under another key reached a Secret")
	}
}

// TestKeyStoreRef: the key the key-store settings name, as sandboxd's
// KeyStoreRef writes it into key_ref.
func TestKeyStoreRef(t *testing.T) {
	for _, tc := range []struct {
		provider string
		settings map[string]string
		want     string
	}{
		{providerAWSKMS, map[string]string{"SB_SECRET_AWS_KMS_KEY_ID": " alias/k \n"}, "alias/k"},
		{providerAWSKMS, nil, ""},
		{providerVault, map[string]string{"SB_SECRET_VAULT_KEY_NAME": "data-ring"}, "transit/data-ring"},
		{providerVault, map[string]string{"SB_SECRET_VAULT_TRANSIT_MOUNT": "/bank-transit/", "SB_SECRET_VAULT_KEY_NAME": "k"}, "bank-transit/k"},
		{"pkcs11", map[string]string{"SB_SECRET_AWS_KMS_KEY_ID": "alias/k"}, ""},
	} {
		in := map[string][]byte{}
		for k, v := range tc.settings {
			in[k] = []byte(v)
		}
		if got := keyStoreRef(tc.provider, in); got != tc.want {
			t.Errorf("%s %v: %q, want %q", tc.provider, tc.settings, got, tc.want)
		}
	}
}

// vaultCell is startedRemote with a Vault-wrapped ring: key 0 under
// transit version 1.
func vaultCell(t *testing.T) (*ClusterReconciler, client.Client) {
	t.Helper()
	start := taggedRing("vault", "transit/data-ring", taggedKey{0, "current", 1, "vault:v1:"})
	c := remoteCluster()
	c.Spec.Orchestrator.Remote.DataRing.Provider = "vault"
	objs := []client.Object{enrollSecret("enroll-tok"),
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "data-ring-wrapped", Namespace: testNS}, Data: map[string][]byte{WrappedDataRingKey: start}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "key-store", Namespace: testNS}, Data: map[string][]byte{
			"SB_SECRET_PROVIDER": []byte("vault"), "SB_SECRET_VAULT_ADDR": []byte("https://vault.bank.example:8200"), "SB_SECRET_VAULT_KEY_NAME": []byte("data-ring"),
		}},
	}
	r, _, cl := clusterRig(t, c, objs...)
	r.WorkerNamespace = testWorkerNS
	got := reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondBootstrapped) || got.Status.DataRing == nil || got.Status.DataRing.WrappingKey != "vault transit/data-ring [vault:v1]" {
		t.Fatalf("the Vault cell did not start: %+v %+v", got.Status.DataRing, got.Status.Conditions)
	}
	return r, cl
}

// TestDataRingVaultStageAfterRotate (#1993, was R3-P3-5/6): after a Vault
// transit rotate, `sandboxd key rotate --stage` wraps the new key under the
// newer version, which moves the wrapping key. The step adds a key under a
// newer version of the same transit key and keeps key 0 under v1, so it
// goes through with no annotation, and the event says the ring was
// rotated. The promote and the retire that follow need none either. The
// older file put back after that (key 1's stage again, key 0 back from
// retired) is refused, and so is a file with key 1 moved to another
// version: neither reaches the nodes.
func TestDataRingVaultStageAfterRotate(t *testing.T) {
	r, cl := vaultCell(t)
	staged := taggedRing("vault", "transit/data-ring", taggedKey{0, "current", 1, "vault:v1:"}, taggedKey{1, "decrypt", 7, "vault:v2:"})
	drainEvents(r.Recorder)
	got := takeStep(t, r, cl, staged)
	events := drainEvents(r.Recorder)
	if nodeRing(t, cl, testWorkerNS) != string(staged) || got.Status.DataRing.WrappingKey != "vault transit/data-ring [vault:v1 vault:v2]" ||
		got.Status.DataRing.AcceptedOverride != "" || !strings.Contains(events, "DataRingRotated") || strings.Contains(events, "DataRingOverride") {
		t.Fatalf("the stage: %+v %q", got.Status.DataRing, events)
	}
	if k := got.Status.DataRing.Keys; len(k) != 2 || k[0].Version != "vault:v1" || k[1].Version != "vault:v2" {
		t.Fatalf("the record's versions: %+v", k)
	}
	takeStep(t, r, cl, taggedRing("vault", "transit/data-ring", taggedKey{0, "decrypt", 1, "vault:v1:"}, taggedKey{1, "current", 7, "vault:v2:"}))
	retired := taggedRing("vault", "transit/data-ring", taggedKey{0, "retired", 1, ""}, taggedKey{1, "current", 7, "vault:v2:"})
	takeStep(t, r, cl, retired)
	for _, back := range [][]byte{
		staged,
		taggedRing("vault", "transit/data-ring", taggedKey{0, "retired", 1, ""}, taggedKey{1, "current", 7, "vault:v1:"}),
	} {
		setWrapped(t, cl, back)
		got = reconcileCluster(t, r)
		if meta.IsStatusConditionTrue(got.Status.Conditions, CondDataRing) || nodeRing(t, cl, testWorkerNS) != string(retired) {
			t.Fatalf("an older file reached the nodes: %+v", meta.FindStatusCondition(got.Status.Conditions, CondDataRing))
		}
	}
}

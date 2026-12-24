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

// The rings of a rotation of the cell's data ring, from wrappedRing(1):
// key 0 (check 1), then key 1 (check 7) staged, promoted, key 0 retired.
var (
	ringPre      = wrappedRing(1, "awskms", "")
	ringStaged   = ringFile("", testKey{0, "current", 1}, testKey{1, "decrypt", 7})
	ringPromoted = ringFile("", testKey{0, "decrypt", 1}, testKey{1, "current", 7})
	ringRetired  = ringFile("", testKey{0, "retired", 1}, testKey{1, "current", 7})
	ringRewrap   = ringFile("rewrapped:", testKey{0, "decrypt", 1}, testKey{1, "current", 7})
	ringFork     = ringFile("", testKey{0, "decrypt", 1}, testKey{1, "current", 8})
)

// loseDataRingRecord is a restore of the cell without its data ring
// record: no status.dataRing, no DataRing condition.
func loseDataRingRecord(t *testing.T, cl client.Client) {
	t.Helper()
	c := getCluster(t, cl)
	c.Status.DataRing = nil
	meta.RemoveStatusCondition(&c.Status.Conditions, CondDataRing)
	if err := cl.Status().Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

func getCluster(t *testing.T, cl client.Client) *v1.AerolCluster {
	t.Helper()
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func annotateAccept(t *testing.T, cl client.Client, v string) {
	t.Helper()
	c := getCluster(t, cl)
	if v == "" {
		delete(c.Annotations, AnnotationAcceptDataRing)
	} else {
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[AnnotationAcceptDataRing] = v
	}
	if err := cl.Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

// TestDataRingStateModel (#1955 review R2-P2-1): a started remote cell
// takes every step of a rotation of its data ring and a rewrap, and
// refuses a copy from before any of them, with a condition and an event,
// whatever the state of its record: kept, lost, or from before the key
// list. An admin may let a refused ring in by naming it exactly, once.
func TestDataRingStateModel(t *testing.T) {
	type step struct {
		do     func(t *testing.T, cl client.Client)
		nodes  []byte // the ring the nodes hold after
		reason string // the DataRing condition's reason after
		event  string // an event this step raises
	}
	set := func(raw []byte) func(*testing.T, client.Client) {
		return func(t *testing.T, cl client.Client) { setWrapped(t, cl, raw) }
	}
	both := func(fs ...func(*testing.T, client.Client)) func(*testing.T, client.Client) {
		return func(t *testing.T, cl client.Client) {
			for _, f := range fs {
				f(t, cl)
			}
		}
	}
	lose := func(t *testing.T, cl client.Client) { loseDataRingRecord(t, cl) }
	loseIn := func(namespaces ...string) func(*testing.T, client.Client) {
		return func(t *testing.T, cl client.Client) {
			for _, ns := range namespaces {
				var s corev1.Secret
				if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: NodeDataRingSecret("prod")}, &s); err != nil {
					t.Fatal(err)
				}
				if err := cl.Delete(context.Background(), &s); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// Both copies: the worker namespace's is read too (#1966 review
	// R3-P3-3).
	loseNodeSecret := loseIn(testNS, testWorkerNS)
	// workerCopyNotOurs takes the operator's mark off the worker
	// namespace's copy.
	workerCopyNotOurs := func(t *testing.T, cl client.Client) {
		var s corev1.Secret
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testWorkerNS, Name: NodeDataRingSecret("prod")}, &s); err != nil {
			t.Fatal(err)
		}
		delete(s.Annotations, AnnotationCopiedFrom)
		if err := cl.Update(context.Background(), &s); err != nil {
			t.Fatal(err)
		}
	}
	// nodeSecret puts raw in the nodes' Secret in the cell's namespace,
	// as the operator's own or not.
	nodeSecret := func(raw []byte, ours bool) func(*testing.T, client.Client) {
		return func(t *testing.T, cl client.Client) {
			var s corev1.Secret
			if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: NodeDataRingSecret("prod")}, &s); err != nil {
				t.Fatal(err)
			}
			s.Data[WrappedDataRingKey] = raw
			if !ours {
				s.OwnerReferences = nil
			}
			if err := cl.Update(context.Background(), &s); err != nil {
				t.Fatal(err)
			}
		}
	}
	legacy := func(t *testing.T, cl client.Client) {
		c := getCluster(t, cl)
		c.Status.DataRing.Keys, c.Status.DataRing.CurrentKey = nil, 0
		if err := cl.Status().Update(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	// accept names the move to raw from the record the cell holds now, as
	// the refusal does; replay puts back the value accept set last.
	var used string
	accept := func(raw []byte) func(*testing.T, client.Client) {
		return func(t *testing.T, cl client.Client) {
			used = acceptFor(t, getCluster(t, cl).Status.DataRing, raw)
			annotateAccept(t, cl, used)
		}
	}
	replay := func(t *testing.T, cl client.Client) { annotateAccept(t, cl, used) }
	unannotate := func(t *testing.T, cl client.Client) { annotateAccept(t, cl, "") }
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"stage, promote, retire", []step{
			{set(ringStaged), ringStaged, "Wrapped", "DataRingRotated"},
			{set(ringPromoted), ringPromoted, "Wrapped", "DataRingRotated"},
			{set(ringRetired), ringRetired, "Wrapped", "DataRingKeyRetired"},
		}},
		{"rewrap: the same keys, new ciphertext", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", "DataRingRotated"},
			{set(ringRewrap), ringRewrap, "Wrapped", ""},
		}},
		{"revert to the copy from before the rotation", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{set(ringPre), ringPromoted, "RingChanged", "DataRingRefused"},
			{set(ringStaged), ringPromoted, "RingChanged", "DataRingRefused"},
			// Put back: the condition clears.
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
		}},
		{"revert to the copy from before the retire", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{set(ringRetired), ringRetired, "Wrapped", ""},
			{set(ringPromoted), ringRetired, "RingChanged", "DataRingRefused"},
		}},
		{"a fork: key 1 another key", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{set(ringFork), ringPromoted, "RingChanged", "DataRingRefused"},
		}},
		{"a lost record is rebuilt from the nodes' Secret", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{both(lose, set(ringPre)), ringPromoted, "RingChanged", "DataRingRecordRebuilt"},
			{set(ringRetired), ringRetired, "Wrapped", "DataRingKeyRetired"},
		}},
		{"a lost record and no nodes' Secret: nothing until an admin names the ring", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{both(lose, loseNodeSecret), nil, "RingUnknown", "DataRingRefused"},
			{accept(ringPromoted), ringPromoted, "Wrapped", "DataRingOverride"},
		}},
		{"a legacy record with no key list is rebuilt", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{both(legacy, set(ringPre)), ringPromoted, "RingChanged", "DataRingRecordRebuilt"},
		}},
		{"a legacy record the nodes' Secret does not confirm", []step{
			{both(legacy, loseNodeSecret, set(ringPromoted)), nil, "RingUnknown", "DataRingRefused"},
		}},
		{"a legacy record the nodes' Secret contradicts", []step{
			{both(legacy, nodeSecret(wrappedRing(9, "awskms", ""), true), set(ringPromoted)), nil, "RingUnknown", "DataRingRefused"},
		}},
		{"a lost record and a nodes' Secret that is not the operator's", []step{
			{both(lose, nodeSecret(ringPre, false), workerCopyNotOurs, set(ringPromoted)), nil, "RingUnknown", "DataRingRefused"},
		}},
		{"a lost record is rebuilt from the worker namespace's copy (the cell made again)", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{both(lose, loseIn(testNS), set(ringPre)), nil, "RingChanged", "DataRingRecordRebuilt"},
			{set(ringRetired), ringRetired, "Wrapped", "DataRingKeyRetired"},
		}},
		{"the override is used once", []step{
			{set(ringPromoted), ringPromoted, "Wrapped", ""},
			{set(ringPre), ringPromoted, "RingChanged", ""},
			{accept(ringPre), ringPre, "Wrapped", "DataRingOverride"},
			// The cell moves on, back to the very state the override
			// moved from, and the annotation stays in Git.
			{set(ringPromoted), ringPromoted, "Wrapped", "DataRingRotated"},
			{set(ringPre), ringPromoted, "RingChanged", "DataRingRefused"},
			// Taken off and put back (a GitOps revert of both): still
			// nothing (#1966 review R3-P3-1).
			{unannotate, ringPromoted, "RingChanged", ""},
			{replay, ringPromoted, "RingChanged", ""},
			// The same move again on purpose: the value its refusal names.
			{accept(ringPre), ringPre, "Wrapped", "DataRingOverride"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cl := startedRemote(t)
			drainEvents(r.Recorder)
			for i, s := range tc.steps {
				s.do(t, cl)
				got := reconcileCluster(t, r)
				events := drainEvents(r.Recorder)
				cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
				if cond == nil || cond.Reason != s.reason || (cond.Status == metav1.ConditionTrue) != (s.reason == "Wrapped") {
					t.Fatalf("step %d: condition %+v, want %s", i, cond, s.reason)
				}
				if s.nodes != nil {
					for _, ns := range []string{testNS, testWorkerNS} {
						if nodeRing(t, cl, ns) != string(s.nodes) {
							t.Fatalf("step %d: the nodes in %s hold %s", i, ns, nodeRing(t, cl, ns))
						}
					}
				}
				want := " " + s.event + " "
				if s.event == "DataRingRefused" {
					want += s.reason + ": " // the refusal's own reason leads the message
				}
				if s.event != "" && !strings.Contains(events, want) {
					t.Fatalf("step %d: events %q, want %q", i, events, want)
				}
				if s.reason == "Wrapped" && (got.Status.DataRing == nil || got.Status.DataRing.Fingerprint != ringFingerprint(1) || len(got.Status.DataRing.Keys) == 0) {
					t.Fatalf("step %d: status.dataRing %+v", i, got.Status.DataRing)
				}
			}
		})
	}
}

// TestDataRingRevertToPreRotationCopyIsCaught was the reviewer's probe
// (#1955 review R2-P2-1), kept as a regression test: after a supported
// rotation of a remote cell's data ring (stage + promote, the new file put
// in the customer's Secret), a GitOps revert of that Secret to the copy
// from before the rotation must not reach the nodes. The copy lacks key
// 1, which sealed everything since the promote, and makes key 0 current
// again, though it has the same fingerprint.
func TestDataRingRevertToPreRotationCopyIsCaught(t *testing.T) {
	r, cl := startedRemote(t)
	pre := wrappedRing(1, "awskms", "")
	rotated := ringFile("", testKey{0, "decrypt", 1}, testKey{1, "current", 7})

	setWrapped(t, cl, rotated)
	got := reconcileCluster(t, r)
	if nodeRing(t, cl, testWorkerNS) != string(rotated) || got.Status.DataRing.Fingerprint != ringFingerprint(1) {
		t.Fatalf("the rotated ring did not go through: %+v %+v", got.Status.DataRing, got.Status.Conditions)
	}

	setWrapped(t, cl, pre)
	got = reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing)
	reached := nodeRing(t, cl, testNS) == string(pre) || nodeRing(t, cl, testWorkerNS) == string(pre)
	if reached || cond == nil || cond.Status != metav1.ConditionFalse {
		t.Errorf("a revert to the pre-rotation copy (key 1 missing, key 0 current again) reached the nodes=%t; condition=%+v; status=%+v",
			reached, cond, got.Status.DataRing)
	}
}

package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/restorewire"
)

// While a restore runs, a server's pod is made only on a certificate
// whose CA is the backup's: the issuer may sign server 0's certificate
// again before its first start (an expired backup certificate, new DNS
// names), and one that signs with another CA would start the cell under
// another cluster ID. Such a pod is held, and the restore fails once,
// with its event.
func TestRestoreHoldsAServerOnAnotherCA(t *testing.T) {
	k := newCertKit(t)
	other := newCertKit(t)
	// What the issuer writes when it signs again: a new certificate on the
	// same kind of key, its CA as ca.crt.
	resigned, resignedKey := k.leaf(k.server, k.ca, k.caKey)
	swapped, swappedKey := other.leaf(k.server, other.ca, other.caKey)
	sameCA := map[string][]byte{"ca.crt": k.caPEM, "tls.crt": resigned, "tls.key": resignedKey}
	otherCA := map[string][]byte{"ca.crt": other.caPEM, "tls.crt": swapped, "tls.key": swappedKey}
	noCert := map[string][]byte{"ca.crt": []byte("junk"), "tls.crt": resigned, "tls.key": resignedKey}
	// A bundle of two CAs: sandboxd takes the cell's ID from the first
	// (internal/cluster externalCAClusterID), so only the first is compared.
	backupFirst := map[string][]byte{"ca.crt": append(append([]byte{}, k.caPEM...), other.caPEM...), "tls.crt": resigned, "tls.key": resignedKey}
	backupSecond := map[string][]byte{"ca.crt": append(append([]byte{}, other.caPEM...), k.caPEM...), "tls.crt": resigned, "tls.key": resignedKey}
	for _, tc := range []struct {
		name  string
		node  string
		phase string // status.restore.phase
		data  map[string][]byte
		// owned: the Secret is the one the restore wrote (writeServer0Cert),
		// with the AerolCluster as its owner. The restore no longer compares
		// its key with nodeCertSecret's, so the CA hold is what checks it.
		owned bool
		held  bool
		// failed: this pass fails the restore, with the event.
		failed bool
	}{
		{name: "re-signed by the backup's CA", node: k.server, phase: v1.RestorePhaseSecretWritten, data: sameCA},
		{name: "a swapped issuer", node: k.server, phase: v1.RestorePhaseSecretWritten, data: otherCA, held: true, failed: true},
		{name: "the restore's own Secret, re-signed by the backup's CA", node: k.server, phase: v1.RestorePhaseSecretWritten, data: sameCA, owned: true},
		{name: "the restore's own Secret, re-signed by another CA", node: k.server, phase: v1.RestorePhaseSecretWritten, data: otherCA, owned: true, held: true, failed: true},
		{name: "a ca.crt with no certificate", node: k.server, phase: v1.RestorePhaseSecretWritten, data: noCert, held: true, failed: true},
		{name: "a bundle with the backup's CA first", node: k.server, phase: v1.RestorePhaseSecretWritten, data: backupFirst},
		{name: "a bundle with the backup's CA second", node: k.server, phase: v1.RestorePhaseSecretWritten, data: backupSecond, held: true, failed: true},
		// The servers after server 0 too.
		{name: "a new server on a swapped issuer", node: ServerName("prod", 1), phase: v1.RestorePhaseGrowing, data: otherCA, held: true, failed: true},
		{name: "a new server on the backup's CA", node: ServerName("prod", 1), phase: v1.RestorePhaseGrowing, data: sameCA},
		// Failed already: still held, and failed only once.
		{name: "a swapped issuer after the restore failed", node: k.server, phase: v1.RestorePhaseFailed, data: otherCA, held: true},
		// The restore is over: a CA change is the cell's own business.
		{name: "a swapped issuer once the restore is done", node: k.server, phase: v1.RestorePhaseDone, data: otherCA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := externalRestoreCluster(k.hash)
			c.Status.Restore = &v1.RestoreStatus{ID: "r1", Phase: tc.phase}
			if tc.phase == v1.RestorePhaseFailed {
				c.Status.Restore.Reason = restorewire.ClusterID
			}
			g := newNodeRig(t, c, node(tc.node, v1.RoleServer, "", "z-a"), machine("m1"))
			g.reconcile(tc.node)
			g.issue(testNS, tc.node, "tls.crt", "tls.key", "ca.crt")
			if tc.owned {
				ownSecret(t, g.cl, NodeCert(tc.node))
			}
			setSecretData(t, g.cl, NodeCert(tc.node), tc.data)
			drained(g)
			g.reconcile(tc.node)
			pod := g.pod(testNS, tc.node)
			if tc.held != (pod == nil) {
				t.Fatalf("held = %v, want %v", pod == nil, tc.held)
			}
			n := g.node(tc.node)
			if tc.held && !strings.Contains(n.Status.Reason, "held by the restore") {
				t.Fatalf("node reason = %q", n.Status.Reason)
			}
			var got v1.AerolCluster
			if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
				t.Fatal(err)
			}
			events := drained(g)
			if !tc.failed {
				if got.Status.Restore.Phase != tc.phase || len(events) != 0 {
					t.Fatalf("restore = %+v, events %q", got.Status.Restore, events)
				}
				return
			}
			cond := meta.FindStatusCondition(got.Status.Conditions, CondRestore)
			if st := got.Status.Restore; st.Phase != v1.RestorePhaseFailed || st.Reason != restorewire.ClusterID || st.FinishedAt == nil ||
				cond == nil || cond.Reason != restorewire.ClusterID || !strings.Contains(cond.Message, "not the backup's restoreFrom.clusterID "+k.hash) {
				t.Fatalf("restore = %+v, condition %+v", st, cond)
			}
			if len(events) != 1 || !strings.HasPrefix(events[0], "Warning RestoreClusterIDMismatch ClusterIDMismatch: the issuer signed "+tc.node+"'s certificate") {
				t.Fatalf("events = %q", events)
			}
			// The next pass holds it still, with no second event.
			g.reconcile(tc.node)
			if g.pod(testNS, tc.node) != nil || len(drained(g)) != 0 {
				t.Fatal("made or failed again on the next pass")
			}
		})
	}
}

// The restore's failure is written on the cluster status the node
// controller read: a write of the cluster controller's in between makes
// it fail, so that write is never lost, and no pod is made.
func TestRestoreCAHoldWriteConflict(t *testing.T) {
	k, other := newCertKit(t), newCertKit(t)
	swapped, swappedKey := other.leaf(k.server, other.ca, other.caKey)
	c := externalRestoreCluster(k.hash)
	c.Status.Restore = &v1.RestoreStatus{ID: "r1", Phase: v1.RestorePhaseSecretWritten}
	g := newNodeRig(t, c, node(k.server, v1.RoleServer, "", "z-a"), machine("m1"))
	g.reconcile(k.server)
	g.issue(testNS, k.server, "tls.crt", "tls.key", "ca.crt")
	setSecretData(t, g.cl, NodeCert(k.server), map[string][]byte{"ca.crt": other.caPEM, "tls.crt": swapped, "tls.key": swappedKey})
	g.r.Client = interceptor.NewClient(g.cl.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if _, ok := obj.(*v1.AerolCluster); ok {
				// The cluster controller writes first.
				var now v1.AerolCluster
				if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), &now); err != nil {
					return err
				}
				meta.SetStatusCondition(&now.Status.Conditions, metav1.Condition{Type: "Other", Status: metav1.ConditionTrue, Reason: "ClusterController", Message: "x"})
				if err := cl.Status().Update(ctx, &now); err != nil {
					return err
				}
			}
			return cl.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	if _, err := g.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: k.server}}); !apierrors.IsConflict(err) {
		t.Fatalf("err = %v, want a conflict", err)
	}
	g.r.Client = g.cl
	if g.pod(testNS, k.server) != nil {
		t.Fatal("pod made")
	}
	var got v1.AerolCluster
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	if meta.FindStatusCondition(got.Status.Conditions, "Other") == nil || got.Status.Restore.Phase != v1.RestorePhaseSecretWritten {
		t.Fatalf("the cluster controller's write was lost: %+v, %+v", got.Status.Conditions, got.Status.Restore)
	}
}

// ownSecret makes the AerolCluster an owner of the Secret, as
// writeServer0Cert does, and checks the restore reads it as its own.
func ownSecret(t *testing.T, cl client.Client, name string) {
	t.Helper()
	ctx := context.Background()
	var c v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	var s corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &s); err != nil {
		t.Fatal(err)
	}
	if err := controllerutil.SetOwnerReference(&c, &s, cl.Scheme()); err != nil {
		t.Fatal(err)
	}
	if err := cl.Update(ctx, &s); err != nil {
		t.Fatal(err)
	}
	if !ownedBy(&s, &c) {
		t.Fatalf("Secret %s is not the restore's own: %+v", name, s.OwnerReferences)
	}
}

func setSecretData(t *testing.T, cl client.Client, name string, data map[string][]byte) {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data = data
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
}

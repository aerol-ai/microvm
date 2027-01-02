package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// renewedRoot is p's root signed again (on key, which is p's root key for
// a renewal), ending at notAfter.
func (p *subCAPKI) renewedRoot(notAfter time.Time, key *ecdsa.PrivateKey) *x509.Certificate {
	return signCert(p.t, &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: p.root.Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &key.PublicKey, key)
}

// shortRootPKI is a sub-CA far from its end under a root that ends within
// anchorRenewBefore.
func shortRootPKI(t *testing.T) *subCAPKI {
	p := &subCAPKI{t: t, rootKey: newECKey(t), subKey: newECKey(t)}
	p.root = signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	p.sub = signCert(t, subCATmpl(2, 200*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	return p
}

func anchorGauge(t *testing.T, c *v1.AerolCluster) float64 {
	t.Helper()
	var m dto.Metric
	if err := cellAnchorNotAfter.WithLabelValues(c.Namespace, c.Name).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

func hasEvent(evs []string, words ...string) bool {
	for _, e := range evs {
		ok := true
		for _, w := range words {
			ok = ok && strings.Contains(e, w)
		}
		if ok {
			return true
		}
	}
	return false
}

// A renewal that carries the customer's root renewed on its own key moves
// the cell's anchor with the sub-CA, in one Update: tls.crt's tail and
// ca.crt, a record in status.trustAnchor and an event, and the metric.
// One on another key is refused with an event, and the sub-CA goes in
// with the root it had.
func TestCellTakesTheCustomersRenewedRoot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		other bool
	}{{"renewed on its own key", false}, {"another key", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p := newSubCAPKI(t, 30*24*time.Hour)
			c := cellCluster()
			// A server's certificate, so the proof covers a server's own
			// chain under the new copy as well as the sub-CA.
			r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret(), nodeCertSecret(t, "prod-server-0", p.sub, p.subKey))
			r.reconcileSubCARenewal(ctx, c, api)
			key := p.rootKey
			if tc.other {
				key = newECKey(t)
			}
			renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), key)
			issued := p.renew(nil)
			api.subCA.Certificate = certPEM(issued, renewed)
			subCAEvents(r)
			r.reconcileSubCARenewal(ctx, c, api)
			s := readSecret(t, cl, subCASecretName)
			chain, err := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
			if err != nil || !chain[0].Equal(issued) {
				t.Fatalf("tls.crt: %v", err)
			}
			evs := subCAEvents(r)
			if tc.other {
				if !chain[len(chain)-1].Equal(p.root) || string(s.Data["ca.crt"]) != certPEM(p.root) || c.Status.TrustAnchor != nil {
					t.Fatal("a root on another key moved the anchor")
				}
				if !hasEvent(evs, "TrustAnchorRefused", "on another key") {
					t.Fatalf("events = %v", evs)
				}
				return
			}
			if len(chain) != 2 || !chain[1].Equal(renewed) || string(s.Data["ca.crt"]) != certPEM(renewed) {
				t.Fatalf("tls.crt holds %d, ca.crt moved %v", len(chain), string(s.Data["ca.crt"]) == certPEM(renewed))
			}
			st := c.Status.TrustAnchor
			if st == nil || st.Source != "renewal/"+api.subCA.ID || !st.NotAfter.Time.Equal(renewed.NotAfter) ||
				st.PreviousNotAfter == nil || !st.PreviousNotAfter.Time.Equal(p.root.NotAfter) || st.Key != subcawire.KeyHash(renewed.RawSubjectPublicKeyInfo) || len(st.SHA256) != 64 {
				t.Fatalf("status.trustAnchor = %+v", st)
			}
			if !hasEvent(evs, "TrustAnchorMoved", "renewal/") || anchorGauge(t, c) != float64(renewed.NotAfter.Unix()) {
				t.Fatalf("events = %v, gauge %v", evs, anchorGauge(t, c))
			}
		})
	}
}

// A root with less than anchorRenewBefore left opens a renewal though the
// sub-CA is far from its end, and says why.
func TestCellAsksForARenewalWhenItsRootEnds(t *testing.T) {
	ctx := context.Background()
	p := shortRootPKI(t)
	c := cellCluster()
	r, api, _ := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	r.reconcileSubCARenewal(ctx, c, api)
	if got := strings.Join(api.subCACalls, ","); got != "read,request" {
		t.Fatalf("calls %s", got)
	}
	if evs := subCAEvents(r); !hasEvent(evs, "SubCARenewalRequested", "copy of the customer's root") {
		t.Fatalf("events = %v", evs)
	}
	if anchorGauge(t, c) != float64(p.root.NotAfter.Unix()) {
		t.Fatalf("gauge %v", anchorGauge(t, c))
	}
}

// A person's anchor.pem: a renewed copy on the same key moves the anchor
// with a record naming the Secret; another key is refused with an event;
// an older copy or the same one does nothing.
func TestCellTakesAPersonsAnchor(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := cellCluster()
	mailbox := func(root *x509.Certificate) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: enrollwire.SubCAIssueSecret(c.Name), Namespace: testNS},
			Data: map[string][]byte{anchorPEMKey: []byte(certPEM(root))}}
	}
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret(), mailbox(renewed))
	r.reconcileSubCARenewal(ctx, c, api)
	s := readSecret(t, cl, subCASecretName)
	chain, _ := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
	if len(chain) != 2 || !chain[0].Equal(p.sub) || !chain[1].Equal(renewed) || string(s.Data["ca.crt"]) != certPEM(renewed) {
		t.Fatal("the person's root did not move the anchor")
	}
	if st := c.Status.TrustAnchor; st == nil || !strings.HasPrefix(st.Source, "person: Secret "+enrollwire.SubCAIssueSecret(c.Name)+" rv ") || !strings.Contains(st.Source, ", manager ") {
		t.Fatalf("status.trustAnchor = %+v", st)
	}
	// Again: it is in, so nothing more.
	c.Status.TrustAnchor = nil
	r.reconcileSubCARenewal(ctx, c, api)
	if c.Status.TrustAnchor != nil {
		t.Fatal("the same root moved again")
	}

	for name, make := range map[string]func(p *subCAPKI) *x509.Certificate{
		"another key": func(p *subCAPKI) *x509.Certificate {
			return p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), newECKey(t))
		},
		"an older one": func(p *subCAPKI) *x509.Certificate {
			return p.renewedRoot(p.root.NotAfter.Add(-24*time.Hour), p.rootKey)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newSubCAPKI(t, 200*24*time.Hour)
			root := make(p)
			c := cellCluster()
			r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret(), mailbox(root))
			r.reconcileSubCARenewal(ctx, c, api)
			if s := readSecret(t, cl, subCASecretName); string(s.Data["ca.crt"]) != certPEM(p.root) || c.Status.TrustAnchor != nil {
				t.Fatal("the anchor moved")
			}
			if evs := subCAEvents(r); (name == "another key") != hasEvent(evs, "TrustAnchorRefused", "on another key") {
				t.Fatalf("events = %v", evs)
			}
		})
	}
}

// A refused anchor.pem and a renewal that waits hold at once. Each is told
// once, however many passes: the root's states keep slots of their own
// (anchorEvent), so the two do not take turns in subCAEvent's one slot.
func TestRefusedAnchorAndAWaitingRenewalAreEachToldOnce(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := cellCluster()
	other := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), newECKey(t))
	mailbox := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: enrollwire.SubCAIssueSecret(c.Name), Namespace: testNS},
		Data: map[string][]byte{anchorPEMKey: []byte(certPEM(other))}}
	r, api, _ := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret(), mailbox)
	api.subCA = p.pending()
	for range 4 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	evs := subCAEvents(r)
	if len(evs) != 2 || !hasEvent(evs, "TrustAnchorRefused", "on another key") || !hasEvent(evs, "SubCARenewalWaits") {
		t.Fatalf("events = %v", evs)
	}
}

// A server certificate with an older copy of the anchor is issued again,
// at most nodeReissueAtOnce at a time, counting the ones issuing already.
func TestReissueForTheAnchorIsPaced(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	c := cellCluster()
	objs := []client.Object{}
	for i := range 25 {
		node := fmt.Sprintf("prod-server-%d", i)
		objs = append(objs, nodeCertSecret(t, node, p.root, p.rootKey), nodeCertObject(node))
	}
	// cert-manager's Certificate has a status subresource (as the sub-CA's
	// re-issue test builds it).
	rig := func(objs ...client.Object) *ClusterReconciler {
		withStatus := &unstructured.Unstructured{}
		withStatus.SetGroupVersionKind(certificateGVK)
		cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(withStatus).WithObjects(append([]client.Object{c}, objs...)...).Build()
		return &ClusterReconciler{Client: cl, Recorder: record.NewFakeRecorder(100), Now: time.Now}
	}
	r := rig(objs...)
	r.reissueNodeCerts(ctx, c, p.sub, renewed)
	if n := reissuedCount(r); n != nodeReissueAtOnce {
		t.Fatalf("asked %d, want %d", n, nodeReissueAtOnce)
	}

	// With nodeReissueAtOnce already issuing, none.
	objs = objs[:0]
	for i := range 3 {
		node := fmt.Sprintf("prod-server-%d", i)
		objs = append(objs, nodeCertSecret(t, node, p.root, p.rootKey), nodeCertObject(node))
	}
	for i := range nodeReissueAtOnce {
		u := nodeCertObject(fmt.Sprintf("busy-%d", i), map[string]any{"type": "Issuing", "status": "True"})
		u.SetLabels(map[string]string{LabelCluster: c.Name})
		objs = append(objs, u)
	}
	r = rig(objs...)
	r.reissueNodeCerts(ctx, c, p.sub, renewed)
	if n := reissuedCount(r); n != 0 {
		t.Fatalf("asked %d while %d were issuing", n, nodeReissueAtOnce)
	}
	// A certificate with the anchor's current copy is not asked.
	r = rig(nodeCertSecret(t, "prod-server-0", renewed, p.rootKey), nodeCertObject("prod-server-0"))
	r.reissueNodeCerts(ctx, c, p.sub, renewed)
	if n := reissuedCount(r); n != 0 {
		t.Fatalf("asked %d with the current copy", n)
	}
}

// A CRD that drops status.trustAnchor is said, as #2811's field is: the
// condition TrustAnchorStored False (FieldDropped), one Warning, and a
// retry each minute. The condition stays through the passes that send no
// record; a write that keeps one clears it.
func TestTrustAnchorDroppedByAnOldCRD(t *testing.T) {
	ctx := context.Background()
	c := cellCluster()
	base := newFakeClient(t, c)
	dropping := true
	cl := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if ac, ok := obj.(*v1.AerolCluster); ok && dropping {
				ac.Status.TrustAnchor = nil
			}
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	rec := record.NewFakeRecorder(10)
	r := &ClusterReconciler{Client: cl, Scheme: base.Scheme(), Recorder: rec, Now: time.Now}
	var cur v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, &cur); err != nil {
		t.Fatal(err)
	}
	pass := ctrl.Result{RequeueAfter: 30 * time.Second}
	for range 2 {
		cur.Status.TrustAnchor = &v1.TrustAnchorStatus{NotAfter: metav1.Now(), SHA256: "x", Key: "k", MovedAt: metav1.Now(), Source: "renewal/x"}
		if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res.RequeueAfter != time.Minute {
			t.Fatalf("a dropped record: %+v, %v", res, err)
		}
	}
	cond := meta.FindStatusCondition(cur.Status.Conditions, CondTrustAnchorStored)
	if cond == nil || cond.Reason != "FieldDropped" || !strings.Contains(cond.Message, "status.trustAnchor") {
		t.Fatalf("condition = %+v", cond)
	}
	if n := len(rec.Events); n != 1 {
		t.Fatalf("%d events, want one Warning", n)
	}
	// The passes after it send no record (the status read back has none):
	// the condition stays, with no second Warning, until a write keeps one.
	for range 2 {
		if cur.Status.TrustAnchor != nil {
			t.Fatal("the dropped record is back")
		}
		if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res != pass {
			t.Fatalf("a pass without a record: %+v, %v", res, err)
		}
		if cond := meta.FindStatusCondition(cur.Status.Conditions, CondTrustAnchorStored); cond == nil || cond.Status != metav1.ConditionFalse {
			t.Fatalf("a pass without a record took the condition away: %+v", cond)
		}
	}
	if n := len(rec.Events); n != 1 {
		t.Fatalf("%d events, want one Warning", n)
	}
	dropping = false
	cur.Status.TrustAnchor = &v1.TrustAnchorStatus{NotAfter: metav1.Now(), SHA256: "x", Key: "k", MovedAt: metav1.Now(), Source: "renewal/x"}
	if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res != pass || meta.FindStatusCondition(cur.Status.Conditions, CondTrustAnchorStored) != nil {
		t.Fatalf("a kept record: %+v, %v", res, err)
	}
}

// The helpers' edges.
func TestTrustAnchorHelpers(t *testing.T) {
	p := newSubCAPKI(t, 200*24*time.Hour)
	if a, err := issuerAnchor(&corev1.Secret{Data: map[string][]byte{corev1.TLSCertKey: []byte(certPEM(p.sub, p.root))}}); err != nil || !a.Equal(p.root) {
		t.Fatalf("no ca.crt: the tail of tls.crt: %v", err)
	}
	for _, s := range []*corev1.Secret{
		{Data: map[string][]byte{"ca.crt": []byte("junk")}},
		{Data: map[string][]byte{corev1.TLSCertKey: []byte("junk")}},
	} {
		if _, err := issuerAnchor(s); err == nil {
			t.Fatal("junk: want an error")
		}
	}
	if a, err := appendedAnchor(nil, []*x509.Certificate{p.sub, p.root}, time.Now()); a != nil || err != nil {
		t.Fatal("no current anchor: nothing")
	}
	if a, err := appendedAnchor(p.root, []*x509.Certificate{p.sub, p.sub}, time.Now()); a != nil || err != nil {
		t.Fatal("an intermediate, not a root: nothing")
	}
	older := p.renewedRoot(p.root.NotAfter.Add(-time.Hour), p.rootKey)
	if a, err := appendedAnchor(p.root, []*x509.Certificate{p.sub, older}, time.Now()); a != nil || err != nil {
		t.Fatal("an older copy: nothing")
	}
	wider := signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(78), Subject: p.root.Subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: p.root.NotAfter.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	if _, err := appendedAnchor(p.root, []*x509.Certificate{p.sub, wider}, time.Now()); err == nil {
		t.Fatal("a wider copy: want a refusal")
	}
	if olderAnchorCopy(&corev1.Secret{}, nil) {
		t.Fatal("no anchor: no older copy")
	}
	fields := func(raw string) *metav1.FieldsV1 {
		f := &metav1.FieldsV1{}
		f.SetRawString(raw)
		return f
	}
	m := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{
		{Manager: "other", FieldsV1: fields(`{"f:data":{"f:csr.pem":{}}}`)},
		{Manager: "kubectl-edit", FieldsV1: fields(`{"f:data":{"f:anchor.pem":{}}}`)},
	}}}
	if got := anchorPEMManager(m); got != "kubectl-edit" {
		t.Fatalf("manager = %q", got)
	}
	if got := anchorPEMManager(&corev1.Secret{}); got != "unknown" {
		t.Fatalf("no manager = %q", got)
	}
}

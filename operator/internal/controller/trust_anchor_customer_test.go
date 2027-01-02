package controller

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// customerRootRig is a customer's cluster c with objs, whose node
// Certificates have a status (a re-issue sets their Issuing condition).
func customerRootRig(t *testing.T, c *v1.AerolCluster, objs ...client.Object) (*ClusterReconciler, *fakeAPI, client.Client) {
	t.Helper()
	withStatus := &unstructured.Unstructured{}
	withStatus.SetGroupVersionKind(certificateGVK)
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&v1.AerolCluster{}, withStatus).
		WithObjects(append([]client.Object{c}, objs...)...).Build()
	api := newFakeAPI()
	return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}, api, cl
}

// rootCopyNode is node's certificate Secret on the customer's side, whose
// ca.crt holds ca (as the customer's issuer wrote it). Its tls.crt is
// signed under ca's first certificate when that is on the root's key (the
// issuer's CA, as cert-manager writes it beside the leaf), else under the
// root.
func rootCopyNode(t *testing.T, p *subCAPKI, c *v1.AerolCluster, node string, ca ...*x509.Certificate) *corev1.Secret {
	t.Helper()
	issuer := p.root
	if ca[0].IsCA && string(ca[0].RawSubjectPublicKeyInfo) == string(p.root.RawSubjectPublicKeyInfo) {
		issuer = ca[0]
	}
	s := nodeCertSecret(t, node, issuer, p.rootKey)
	s.Labels[LabelCluster] = c.Name
	s.Data["ca.crt"] = []byte(certPEM(ca...))
	return s
}

func rootGauge(t *testing.T, c *v1.AerolCluster) float64 {
	t.Helper()
	var m dto.Metric
	if err := cellRootNotAfter.WithLabelValues(c.Namespace, c.Name).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

func sha(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// The customer's copies of its root come from its own Secrets: the chain
// Secret (a token cell) and each node Secret's ca.crt. The newest on the
// enrolled key that is a renewal of the oldest wins; a certificate with
// the root's name on another key is another root; one with another name
// is not a copy.
func TestCustomerRootCopies(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	other := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), newECKey(t))

	t.Run("a cell enrolled with a credential", func(t *testing.T) {
		c := customerCluster(p)
		r, _, _ := customerRootRig(t, c)
		if rc, err := r.customerRootCopies(ctx, c); err != nil || rc != nil {
			t.Fatalf("no node Secret: %+v, %v; want nothing", rc, err)
		}
		r, _, _ = customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), rootCopyNode(t, p, c, "gw-1", renewed, p.sub))
		rc, err := r.customerRootCopies(ctx, c)
		if err != nil || rc == nil || !rc.oldest.Equal(p.root) || !rc.newest.Equal(renewed) || rc.source != "node-secret "+NodeCert("gw-1") || rc.other != "" {
			t.Fatalf("copies = %+v, %v", rc, err)
		}
		r, _, _ = customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), rootCopyNode(t, p, c, "gw-1", other))
		if rc, err := r.customerRootCopies(ctx, c); err != nil || rc.other != NodeCert("gw-1") {
			t.Fatalf("a root on another key: %+v, %v", rc, err)
		}
	})

	t.Run("a cell enrolled with a token: the chain Secret", func(t *testing.T) {
		c := customerCluster(p)
		dpKey := newECKey(t)
		dp := signCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(50), Subject: p.sub.Subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}, p.root, &dpKey.PublicKey, p.rootKey)
		c.Spec.Orchestrator.Remote.DataPlaneCASecret = &corev1.LocalObjectReference{Name: "dp-chain"}
		c.Spec.Security.ExternalCA.RolePins.DataPlane = []string{subcawire.KeyHash(dp.RawSubjectPublicKeyInfo)}
		chain := func(root *x509.Certificate) *corev1.Secret {
			return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "dp-chain", Namespace: testNS}, Data: map[string][]byte{CABundleKey: []byte(certPEM(dp, root))}}
		}
		r, _, _ := customerRootRig(t, c, chain(renewed), rootCopyNode(t, p, c, "gw-0", p.root))
		rc, err := r.customerRootCopies(ctx, c)
		if err != nil || rc == nil || !rc.oldest.Equal(p.root) || !rc.newest.Equal(renewed) || rc.source != "chain-secret" {
			t.Fatalf("the chain Secret renewed: %+v, %v", rc, err)
		}
		r, _, _ = customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root))
		if rc, err := r.customerRootCopies(ctx, c); err != nil || rc != nil {
			t.Fatalf("no chain Secret to read: %+v, %v; want nothing", rc, err)
		}
	})
}

// A node Secret with a renewed copy moves everything this operator keeps:
// status.trustAnchor and an event (once), the gauge and the condition, the
// node certificates still on the old copy asked again, the worker CA
// ConfigMaps, and the stored sub-CA chain's tail.
func TestCustomerMovesItsRoot(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	subChain := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret(c.Name), Namespace: testNS},
		Data: map[string][]byte{SubCAKeyCertificate: []byte(certPEM(p.sub, p.root))}}
	workerCA := func(ns string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: WorkerCAConfigMap(c.Name), Namespace: ns,
			Annotations: map[string]string{AnnotationCAHash: caHash(p.root)}}, Data: map[string]string{workerCAKey: certPEM(p.root)}}
	}
	r, _, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), nodeCertObject("gw-0"),
		rootCopyNode(t, p, c, "gw-1", renewed), nodeCertObject("gw-1"), subChain, workerCA(testNS), workerCA("sandboxes"))
	r.SandboxNamespace = "sandboxes"
	if err := r.moveCustomerRoot(ctx, c); err != nil {
		t.Fatal(err)
	}
	st := c.Status.TrustAnchor
	if st == nil || st.Source != "node-secret "+NodeCert("gw-1") || !st.NotAfter.Time.Equal(renewed.NotAfter) || st.SHA256 != sha(renewed) ||
		st.PreviousNotAfter == nil || !st.PreviousNotAfter.Time.Equal(p.root.NotAfter) {
		t.Fatalf("status.trustAnchor = %+v", st)
	}
	if evs := subCAEvents(r); !hasEvent(evs, "TrustAnchorMoved", "node-secret") {
		t.Fatalf("events = %v", evs)
	}
	if rootGauge(t, c) != float64(renewed.NotAfter.Unix()) {
		t.Fatalf("gauge %v", rootGauge(t, c))
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondRootCopies); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v", cond)
	}
	if st, _ := issuing(t, cl, "gw-0"); st != "True" {
		t.Fatal("the node certificate on the old copy was not asked again")
	}
	if st, _ := issuing(t, cl, "gw-1"); st == "True" {
		t.Fatal("the node certificate on the renewed copy was asked again")
	}
	tail, _ := subcawire.ParseChain(string(readSecret(t, cl, OrchestratorSubCASecret(c.Name)).Data[SubCAKeyCertificate]))
	if len(tail) != 2 || !tail[0].Equal(p.sub) || !tail[1].Equal(renewed) {
		t.Fatal("the stored sub-CA chain still ends in the old copy")
	}
	for _, ns := range []string{testNS, "sandboxes"} {
		var cm corev1.ConfigMap
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: WorkerCAConfigMap(c.Name)}, &cm); err != nil || cm.Data[workerCAKey] != certPEM(renewed) {
			t.Fatalf("the worker CA in %s: %v", ns, err)
		}
	}
	// Again: nothing more is recorded or told.
	if err := r.moveCustomerRoot(ctx, c); err != nil {
		t.Fatal(err)
	}
	if evs := subCAEvents(r); hasEvent(evs, "TrustAnchorMoved") {
		t.Fatalf("the same move was told again: %v", evs)
	}
}

// noteAppendedRoot and settleAppendedRoot patch the AerolCluster's
// annotations in the middle of a pass. The status the pass has built so
// far (here the move record, the RootCopies condition and a field an
// earlier step set) stays in c, and the pass-end status write sends it
// with no conflict: the patch's resourceVersion comes back, and nothing
// else does.
func TestCustomerAnnotationPatchKeepsThePassStatus(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, _, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), rootCopyNode(t, p, c, "gw-1", renewed))
	if err := r.Get(ctx, client.ObjectKeyFromObject(c), c); err != nil {
		t.Fatal(err)
	}
	if err := r.moveCustomerRoot(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Status.Version = "v-this-pass" // set by an earlier step of the pass
	kept := func(when string) {
		t.Helper()
		if c.Status.TrustAnchor == nil || c.Status.TrustAnchor.SHA256 != sha(renewed) ||
			meta.FindStatusCondition(c.Status.Conditions, CondRootCopies) == nil || c.Status.Version != "v-this-pass" {
			t.Fatalf("%s: the pass's status is gone: %+v", when, c.Status)
		}
	}
	if err := r.noteAppendedRoot(ctx, c, "rid", renewed, certPEM(p.sub, renewed)); err != nil {
		t.Fatal(err)
	}
	kept("after noteAppendedRoot")
	rec := p.pending()
	rec.Current = certPEM(p.sub, p.root) // the renewal installed, the old copy kept
	if err := r.settleAppendedRoot(ctx, c, rec); err != nil {
		t.Fatal(err)
	}
	kept("after settleAppendedRoot")
	if c.Annotations[annotationRootRefused] != sha(renewed) || c.Annotations[annotationRootAppended] != "" {
		t.Fatalf("annotations = %v", c.Annotations)
	}
	if err := r.Status().Update(ctx, c); err != nil {
		t.Fatalf("the pass-end status write: %v", err)
	}
	var stored v1.AerolCluster
	if err := cl.Get(ctx, client.ObjectKeyFromObject(c), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.TrustAnchor == nil || stored.Status.Version != "v-this-pass" || stored.Annotations[annotationRootRefused] != sha(renewed) {
		t.Fatalf("stored: status %+v, annotations %v", stored.Status, stored.Annotations)
	}
}

// A remote cell's workers run in the worker namespace, with their node
// Certificates and Secrets there. Their copies of the root count (here the
// renewed copy is only in a worker's Secret), and a worker still on the
// old copy is asked again in its own namespace, as a gateway is in the
// cell's.
func TestCustomerMovesItsRootInTheWorkerNamespace(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	const workers = "workers"
	inWorkers := func(o client.Object) client.Object { o.SetNamespace(workers); return o }
	r, _, cl := customerRootRig(t, c,
		rootCopyNode(t, p, c, "gw-0", p.root), nodeCertObject("gw-0"),
		inWorkers(rootCopyNode(t, p, c, "wk-0", renewed)), inWorkers(nodeCertObject("wk-0")),
		inWorkers(rootCopyNode(t, p, c, "wk-1", p.root)), inWorkers(nodeCertObject("wk-1")))
	r.WorkerNamespace = workers
	if err := r.moveCustomerRoot(ctx, c); err != nil {
		t.Fatal(err)
	}
	if st := c.Status.TrustAnchor; st == nil || st.SHA256 != sha(renewed) || st.Source != "node-secret "+NodeCert("wk-0") {
		t.Fatalf("status.trustAnchor = %+v; want the worker's renewed copy", st)
	}
	issuingIn := func(ns, node string) string {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(certificateGVK)
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeCert(node)}, u); err != nil {
			t.Fatal(err)
		}
		st, _, _ := crCondition(u, "Issuing")
		return st
	}
	if issuingIn(testNS, "gw-0") != "True" || issuingIn(workers, "wk-1") != "True" {
		t.Fatal("a node on the old copy was not asked again in its own namespace")
	}
	if issuingIn(workers, "wk-0") == "True" {
		t.Fatal("the worker on the renewed copy was asked again")
	}
	if evs := subCAEvents(r); !hasEvent(evs, "SubCANodeCertsReissued", NodeCert("wk-1")) {
		t.Fatalf("events = %v", evs)
	}
}

// A root with its name on another key is another cell: nothing moves, and
// a RootKeyChanged Warning says so, once. A root near its end is a
// RootRenewSoon Warning, once, and the condition False.
func TestCustomerRootWarnings(t *testing.T) {
	ctx := context.Background()
	t.Run("another key", func(t *testing.T) {
		p := newSubCAPKI(t, 200*24*time.Hour)
		c := customerCluster(p)
		other := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), newECKey(t))
		r, _, _ := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), rootCopyNode(t, p, c, "gw-1", other))
		for range 2 {
			if err := r.moveCustomerRoot(ctx, c); err != nil {
				t.Fatal(err)
			}
		}
		if evs := subCAEvents(r); len(evs) != 1 || !hasEvent(evs, "RootKeyChanged", NodeCert("gw-1")) {
			t.Fatalf("events = %v", evs)
		}
		if c.Status.TrustAnchor != nil {
			t.Fatal("a root on another key moved the record")
		}
	})
	t.Run("near its end", func(t *testing.T) {
		p := shortRootPKI(t)
		c := customerCluster(p)
		r, _, _ := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root))
		for range 2 {
			if err := r.moveCustomerRoot(ctx, c); err != nil {
				t.Fatal(err)
			}
		}
		if evs := subCAEvents(r); len(evs) != 1 || !hasEvent(evs, "RootRenewSoon") {
			t.Fatalf("events = %v", evs)
		}
		if cond := meta.FindStatusCondition(c.Status.Conditions, CondRootCopies); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "RenewSoon" {
			t.Fatalf("condition = %+v", cond)
		}
	})
}

// A renewal the cell opened only for its copy of the root (the sub-CA far
// from its end) waits while the customer has no newer root: signed now, it
// would bring the cell nothing. With a newer root it is signed, and the
// root goes with it, appended to the certificate. Near the sub-CA's own
// end it is signed either way.
func TestCustomerHoldsOrSignsARootRenewal(t *testing.T) {
	ctx := context.Background()
	sign := func(t *testing.T, r *ClusterReconciler, cl client.Client, c *v1.AerolCluster, api *fakeAPI, p *subCAPKI) {
		t.Helper()
		s := readSecret(t, cl, SubCARenewalSecret(c.Name))
		s.Data[subCAKeySigned] = []byte(certPEM(p.renew(nil)))
		if err := cl.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		dropSubCAFetch(r)
		r.reconcileSubCARenewal(ctx, c, api)
	}

	t.Run("held: no newer root", func(t *testing.T) {
		p := newSubCAPKI(t, 200*24*time.Hour)
		c := customerCluster(p)
		r, api, _ := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root))
		api.subCA = p.pending()
		for range 2 {
			dropSubCAFetch(r)
			r.reconcileSubCARenewal(ctx, c, api)
		}
		if evs := subCAEvents(r); !hasEvent(evs, "SubCARenewalHeld") || hasEvent(evs, "SubCARenewalNeedsSigning") {
			t.Fatalf("events = %v", evs)
		}
		if strings.Contains(strings.Join(api.subCACalls, ","), "sign") {
			t.Fatal("a held renewal was signed")
		}
	})

	t.Run("signed with the newer root", func(t *testing.T) {
		p := newSubCAPKI(t, 200*24*time.Hour)
		c := customerCluster(p)
		renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
		r, api, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", renewed))
		api.subCA = p.pending()
		r.reconcileSubCARenewal(ctx, c, api)
		sign(t, r, cl, c, api, p)
		issued, err := subcawire.ParseChain(api.subCA.Certificate)
		if err != nil || api.subCA.State() != subcawire.StateSigned || !issued[len(issued)-1].Equal(renewed) || len(issued) != 2 {
			t.Fatalf("the signed certificate does not end in the renewed root: %v, %d certificates", err, len(issued))
		}
		var cur v1.AerolCluster
		if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, &cur); err != nil || cur.Annotations[annotationRootAppended] != api.subCA.ID+" "+sha(renewed)+" "+sha(issued[0]) {
			t.Fatalf("the root handed in is not recorded: %v, %v", err, cur.Annotations)
		}
	})

	t.Run("the sub-CA near its end: signed with no newer root", func(t *testing.T) {
		p := newSubCAPKI(t, 30*24*time.Hour)
		c := customerCluster(p)
		r, api, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root))
		api.subCA = p.pending()
		r.reconcileSubCARenewal(ctx, c, api)
		sign(t, r, cl, c, api, p)
		if api.subCA.State() != subcawire.StateSigned {
			t.Fatalf("not signed: %v", subCAEvents(r))
		}
		if issued, _ := subcawire.ParseChain(api.subCA.Certificate); len(issued) != 1 {
			t.Fatal("a root was handed in that is not newer than the cell's")
		}
	})
}

// A root the cell did not take is not handed in again (the coordinator's
// rule for part 4b): the next renewal the cell opens still runs the old
// copy, so the root is marked refused, with one Warning, and the renewal
// for the root alone waits. A root renewed again (another SHA-256) is
// handed in.
func TestCustomerDoesNotHandInARefusedRootAgain(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, api, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", renewed))
	api.subCA = p.pending()
	r.reconcileSubCARenewal(ctx, c, api)
	s := readSecret(t, cl, SubCARenewalSecret(c.Name))
	// Shorter than a year, so the next renewal's certificate ends later.
	installed := p.renew(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(300 * 24 * time.Hour) })
	s.Data[subCAKeySigned] = []byte(certPEM(installed))
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA.State() != subcawire.StateSigned {
		t.Fatalf("not signed: %v", subCAEvents(r))
	}
	first := api.subCA.ID
	// The cell installs the sub-CA but refuses the root, and later opens a
	// renewal for its copy again: its current chain starts with the
	// sub-CA signed with the root, and still ends in p.root.
	api.subCA.InstalledAt = time.Now().UnixNano()
	next := newSubCAPKI(t, 200*24*time.Hour)
	next.rootKey, next.root, next.subKey = p.rootKey, p.root, p.subKey
	next.sub = installed
	api.subCA = next.pending()
	if api.subCA.ID == first {
		t.Fatal("the test needs a second renewal")
	}
	subCAEvents(r)
	for range 2 {
		dropSubCAFetch(r)
		r.reconcileSubCARenewal(ctx, c, api)
	}
	var cur v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, &cur); err != nil ||
		cur.Annotations[annotationRootRefused] != sha(renewed) || cur.Annotations[annotationRootAppended] != "" {
		t.Fatalf("the refused root is not recorded: %v, %v", err, cur.Annotations)
	}
	evs := subCAEvents(r)
	// The renewal waits, and says the cell refused the newest root: "renew
	// on the same key" alone would send the customer to renew a root that
	// is renewed already.
	if n := strings.Count(strings.Join(evs, "\n"), "RootRefusedByCell"); n != 1 || !hasEvent(evs, "SubCARenewalHeld", "The cell refused root "+sha(renewed)) {
		t.Fatalf("events = %v; want one RootRefusedByCell and the renewal held, naming the refused root", evs)
	}
	if strings.Count(strings.Join(api.subCACalls, ","), "sign") != 1 {
		t.Fatal("the refused root was handed in again")
	}

	// A root renewed again: another SHA-256, handed in.
	again := signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: p.root.Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: renewed.NotAfter.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	node := readSecret(t, cl, NodeCert("gw-0"))
	node.Data["ca.crt"] = []byte(certPEM(again))
	if err := cl.Update(ctx, node); err != nil {
		t.Fatal(err)
	}
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	s = readSecret(t, cl, SubCARenewalSecret(c.Name))
	s.Data[subCAKeySigned] = []byte(certPEM(next.renew(nil)))
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	issued, err := subcawire.ParseChain(api.subCA.Certificate)
	if err != nil || api.subCA.State() != subcawire.StateSigned || !issued[len(issued)-1].Equal(again) {
		t.Fatalf("the root renewed again was not handed in: %v, %v", err, subCAEvents(r))
	}
}

// A root handed in with a renewal the cell never installed (it opened
// another first, or that one ran out) is stranded, not refused: the cell
// never had it. Its next renewal runs a sub-CA other than the one signed
// with the root, so nothing is marked refused and no Warning is sent; the
// renewal is not held, and the root goes with it.
func TestCustomerStrandedRootIsNotRefused(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, api, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", renewed))
	signAs := func(q *subCAPKI) {
		t.Helper()
		s := readSecret(t, cl, SubCARenewalSecret(c.Name))
		s.Data[subCAKeySigned] = []byte(certPEM(q.renew(nil)))
		if err := cl.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		dropSubCAFetch(r)
		r.reconcileSubCARenewal(ctx, c, api)
	}
	api.subCA = p.pending()
	r.reconcileSubCARenewal(ctx, c, api)
	signAs(p)
	if api.subCA.State() != subcawire.StateSigned {
		t.Fatalf("not signed: %v", subCAEvents(r))
	}
	// The cell never installs it: its next renewal still runs a sub-CA
	// that is not the one signed with the root.
	next := newSubCAPKI(t, 200*24*time.Hour)
	next.rootKey, next.root, next.subKey = p.rootKey, p.root, p.subKey
	next.sub = signCert(t, subCATmpl(8, 190*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	api.subCA = next.pending()
	subCAEvents(r)
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	var cur v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, &cur); err != nil ||
		cur.Annotations[annotationRootRefused] != "" || cur.Annotations[annotationRootAppended] != "" {
		t.Fatalf("a stranded root was marked refused, or kept as handed in: %v, %v", err, cur.Annotations)
	}
	if evs := subCAEvents(r); hasEvent(evs, "RootRefusedByCell") || hasEvent(evs, "SubCARenewalHeld") {
		t.Fatalf("events = %v; want no refusal and no hold", evs)
	}
	signAs(next)
	issued, err := subcawire.ParseChain(api.subCA.Certificate)
	if err != nil || api.subCA.State() != subcawire.StateSigned || !issued[len(issued)-1].Equal(renewed) {
		t.Fatalf("the stranded root did not go with the next renewal: %v, %v", err, subCAEvents(r))
	}
}

// K1, design 8.3 "warn instead": a cell enrolled with a credential whose
// root is not self-signed (an intermediate under the customer's corporate
// root). Its copies are still followed: the gauge reads the newest, and
// one RootNotSelfSigned Warning says the cell takes a renewed copy only by
// hand. With a renewal open, the newer copy is not appended (the cell
// takes only a self-signed root over the wire), and the renewal says so.
func TestCustomerRootNotSelfSigned(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	corpKey := newECKey(t)
	corp := signCert(t, &x509.Certificate{SerialNumber: big.NewInt(500), Subject: pkix.Name{CommonName: "corp root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, &corpKey.PublicKey, corpKey)
	anchor := func(serial int64, end time.Time) *x509.Certificate {
		return signCert(t, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: p.root.Subject,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: end,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, corp, &p.rootKey.PublicKey, corpKey)
	}
	a1, a2 := anchor(501, p.root.NotAfter), anchor(502, p.root.NotAfter.Add(365*24*time.Hour))
	c := customerCluster(p)
	r, _, _ := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", a1), rootCopyNode(t, p, c, "gw-1", a2))
	for range 2 {
		if err := r.moveCustomerRoot(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if rootGauge(t, c) != float64(a2.NotAfter.Unix()) {
		t.Fatalf("gauge %v; want the newest copy's end", rootGauge(t, c))
	}
	evs := subCAEvents(r)
	if n := strings.Count(strings.Join(evs, "\n"), "RootNotSelfSigned"); n != 1 || !hasEvent(evs, "RootNotSelfSigned", "SHA-256 "+sha(a1)) {
		t.Fatalf("events = %v; want one RootNotSelfSigned for the enrolled root", evs)
	}
	rec := p.pending()
	rec.Current = certPEM(p.sub, a1)
	if got := r.rootToAppend(ctx, c, rec); got != nil {
		t.Fatal("a root that is not self-signed was appended")
	}
	if evs := subCAEvents(r); !hasEvent(evs, "RootNotSelfSigned", "renewal "+short(rec.ID)) {
		t.Fatalf("events = %v; want the renewal's RootNotSelfSigned", evs)
	}
}

// K2: the root handed in is always the customer's own, on the key of the
// cell's copy. A cell whose current chain ends in a root with the same
// name on another key gets none.
func TestCustomerAppendsNoRootForACellOnAnotherKey(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, _, _ := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", renewed))
	rec := p.pending()
	rec.Current = certPEM(p.sub, p.renewedRoot(p.root.NotAfter.Add(-24*time.Hour), newECKey(t)))
	if got := r.rootToAppend(ctx, c, rec); got != nil {
		t.Fatalf("a root was chosen for a cell whose root is on another key: %v", got.Subject)
	}
}

// K9: a copy on the root's key that fails CheckAnchorCopy against the
// oldest (here wider key usages, and a later end) is never the newest: it
// moves nothing, and never reaches the worker CA ConfigMap.
func TestCustomerIgnoresAWiderCopy(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	wider := signCert(t, &x509.Certificate{SerialNumber: big.NewInt(78), Subject: p.root.Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: p.root.NotAfter.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	workerCA := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: WorkerCAConfigMap(c.Name), Namespace: testNS,
		Annotations: map[string]string{AnnotationCAHash: caHash(p.root)}}, Data: map[string]string{workerCAKey: certPEM(p.root)}}
	r, _, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), rootCopyNode(t, p, c, "gw-1", wider), workerCA)
	r.SandboxNamespace = "sandboxes"
	rc, err := r.customerRootCopies(ctx, c)
	if err != nil || rc == nil || !rc.newest.Equal(p.root) {
		t.Fatalf("copies = %+v, %v; want the oldest, not the wider copy, as the newest", rc, err)
	}
	if err := r.moveCustomerRoot(ctx, c); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: WorkerCAConfigMap(c.Name)}, &cm); err != nil || cm.Data[workerCAKey] != certPEM(p.root) {
		t.Fatalf("the worker CA moved to the wider copy: %v", err)
	}
	if c.Status.TrustAnchor != nil || hasEvent(subCAEvents(r), "TrustAnchorMoved") {
		t.Fatal("a wider copy was recorded as a move")
	}
}

// A node certificate still on the old copy after one ask is behind: its
// issuer's CA Secret did not move. It is told, not asked again, until a
// day has passed.
func TestCustomerReissueBehind(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := customerCluster(p)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, _, cl := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root), nodeCertObject("gw-0"))
	base := time.Now()
	at := func(d time.Duration) { r.Now = func() time.Time { return base.Add(d) } }
	clearIssuing := func() {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(certificateGVK)
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: NodeCert("gw-0")}, u); err != nil {
			t.Fatal(err)
		}
		_ = unstructured.SetNestedSlice(u.Object, []any{}, "status", "conditions")
		if err := cl.Status().Update(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	r.reissueNodeCerts(ctx, c, nil, renewed)
	if st, _ := issuing(t, cl, "gw-0"); st != "True" {
		t.Fatal("not asked")
	}
	// cert-manager issued it again from a CA Secret that still holds the
	// old copy: the Secret did not move.
	clearIssuing()
	at(2 * time.Hour)
	r.reissueNodeCerts(ctx, c, nil, renewed)
	if st, _ := issuing(t, cl, "gw-0"); st == "True" {
		t.Fatal("asked again within a day")
	}
	if evs := subCAEvents(r); !hasEvent(evs, "RootReissueBehind", NodeCert("gw-0")) {
		t.Fatalf("events = %v", evs)
	}
	at(25 * time.Hour)
	r.reissueNodeCerts(ctx, c, nil, renewed)
	if st, _ := issuing(t, cl, "gw-0"); st != "True" {
		t.Fatal("not asked again after a day")
	}
}

// The worker CA never goes back to an older copy of the same CA: a worker
// whose certificate is not issued again yet publishes the old copy.
func TestWorkerCAKeepsTheNewerCopy(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	cl := newFakeClient(t)
	if err := publishWorkerCA(ctx, cl, cl, "sandboxes", "", "prod", []byte(certPEM(renewed)), caHash(renewed)); err != nil {
		t.Fatal(err)
	}
	changed, err := putWorkerCA(ctx, cl, cl, "sandboxes", "prod", []byte(certPEM(p.root)), caHash(p.root))
	if err != nil || changed {
		t.Fatalf("an older copy replaced a newer one: %v, %v", changed, err)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: "sandboxes", Name: WorkerCAConfigMap("prod")}, &cm); err != nil || cm.Data[workerCAKey] != certPEM(renewed) {
		t.Fatalf("the worker CA: %v", err)
	}
	// Another CA (not a copy) still replaces it.
	other := newSubCAPKI(t, time.Hour).root
	if changed, err := putWorkerCA(ctx, cl, cl, "sandboxes", "prod", []byte(certPEM(other)), caHash(other)); err != nil || !changed {
		t.Fatalf("another CA: %v, %v", changed, err)
	}
}

// postSubCA reads the renewal first: one signed since the pass read it is
// not posted to.
func TestPostSubCAReadsTheRenewalFirst(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := customerCluster(p)
	r, api, _ := customerRootRig(t, c, rootCopyNode(t, p, c, "gw-0", p.root))
	api.subCA = p.pending()
	seen := *api.subCA
	api.subCA.Certificate = certPEM(p.renew(nil))
	if err := r.postSubCA(ctx, c, api, &seen, certPEM(p.renew(nil)), "test"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(api.subCACalls, ","), "sign") {
		t.Fatal("posted to a renewal signed since")
	}
}

// withRoot ends a chain in the root: a copy on its key at the end is
// replaced, not kept beside it.
func TestWithRoot(t *testing.T) {
	p := newSubCAPKI(t, 200*24*time.Hour)
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	for _, tc := range []struct {
		name string
		in   string
	}{{"the sub-CA alone", certPEM(p.sub)}, {"an old copy at the end", certPEM(p.sub, p.root)}} {
		got, err := subcawire.ParseChain(withRoot(tc.in, renewed))
		if err != nil || len(got) != 2 || !got[0].Equal(p.sub) || !got[1].Equal(renewed) {
			t.Fatalf("%s: %v, %d certificates", tc.name, err, len(got))
		}
	}
	if got := withRoot("junk", renewed); got != "junk" {
		t.Fatal("junk is not passed through")
	}
}

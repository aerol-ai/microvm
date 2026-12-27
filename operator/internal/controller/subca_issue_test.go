package controller

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

var issueSecret = enrollwire.SubCAIssueSecret("prod")

// maybeSecret reads a Secret, nil when it is not there.
func maybeSecret(t *testing.T, cl client.Client, name string) *corev1.Secret {
	t.Helper()
	var s corev1.Secret
	err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

// publishedCSR is the CSR in the first-issue Secret, parsed.
func publishedCSR(t *testing.T, cl client.Client) (string, *x509.CertificateRequest) {
	t.Helper()
	m := maybeSecret(t, cl, issueSecret)
	if m == nil {
		t.Fatal("no first-issue Secret")
	}
	raw := string(m.Data[enrollwire.SubCAIssueCSRKey])
	csr, err := subcawire.ParseCSR(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, csr
}

// keyOf is the key in Secret name.
func keyOf(t *testing.T, cl client.Client, name string) crypto.Signer {
	t.Helper()
	s := maybeSecret(t, cl, name)
	if s == nil {
		t.Fatalf("no Secret %s", name)
	}
	return mustKey(t, s.Data[corev1.TLSPrivateKeyKey])
}

func onKey(key crypto.Signer, csr *x509.CertificateRequest) bool {
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(csr.PublicKey)
}

// signFirst has p's root sign csr as asked (enrolltest.Limits(), edited),
// and is the sign-back the enrollment service writes.
func signFirst(t *testing.T, p *enrolltest.PKI, csr string, edit func(*x509.Certificate)) enrollwire.SignBack {
	t.Helper()
	p.CSR = csr
	return p.SignBack(t, edit)
}

// handBack is the enrollment service's hand-back: it sets c's role pins
// to the sub-CA's key (the published CSR's) and the data-plane CA, then
// writes the sign-back (handBackUnpinned).
func handBack(t *testing.T, cl client.Client, c *v1.AerolCluster, back enrollwire.SignBack) {
	t.Helper()
	c.Spec.Security.ExternalCA.RolePins = pinsOf(t, cl, back)
	handBackUnpinned(t, cl, back)
}

// pinsOf is the role pins of the published CSR's key and back's
// data-plane CA, as CheckSubCA gives them.
func pinsOf(t *testing.T, cl client.Client, back enrollwire.SignBack) *v1.RolePinsSpec {
	t.Helper()
	_, csr := publishedCSR(t, cl)
	pins := &v1.RolePinsSpec{Orchestrator: []string{subcawire.KeyHash(csr.RawSubjectPublicKeyInfo)}}
	if dp, err := subcawire.ParseChain(back.DataPlaneCA); err == nil {
		pins.DataPlane = []string{subcawire.KeyHash(dp[0].RawSubjectPublicKeyInfo)}
	}
	return pins
}

// handBackUnpinned writes a sign-back into the first-issue Secret, as the
// enrollment service does: a merge of its three keys.
func handBackUnpinned(t *testing.T, cl client.Client, back enrollwire.SignBack) {
	t.Helper()
	m := maybeSecret(t, cl, issueSecret)
	for k, v := range enrollwire.SubCAIssueData(back) {
		m.Data[k] = v
	}
	if err := cl.Update(context.Background(), m); err != nil {
		t.Fatal(err)
	}
}

// extIDs is the extensions a CSR asks for, by id.
func extIDs(csr *x509.CertificateRequest) []string {
	var out []string
	for _, e := range csr.Extensions {
		out = append(out, e.Id.String())
	}
	slices.Sort(out)
	return out
}

// The first issue, end to end: a key in the Issuer's Secret, a CSR that
// asks for exactly what CheckCSR wants, published once; nothing more on
// later passes; then the sign-back checked and installed beside the key.
func TestFirstSubCAIssue(t *testing.T) {
	ctx := context.Background()
	c := cellCluster()
	r, _, cl := clusterRig(t, c, caIssuer(subCASecretName))
	r.reconcileFirstSubCA(ctx, c)

	s := maybeSecret(t, cl, subCASecretName)
	if s == nil || len(s.OwnerReferences) != 0 || len(s.Data[corev1.TLSCertKey]) != 0 {
		t.Fatalf("the Issuer's Secret: %+v", s)
	}
	key := keyOf(t, cl, subCASecretName)
	if ec, ok := key.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P256() {
		t.Fatalf("the key is a %T, want ECDSA P-256", key)
	}
	raw, csr := publishedCSR(t, cl)
	if !onKey(key, csr) {
		t.Fatal("the CSR is not on the Secret's key")
	}
	if _, err := enrollwire.CheckCSR(raw); err != nil {
		t.Fatalf("CheckCSR: %v", err)
	}
	asked, err := csrAsked(csr)
	if err != nil {
		t.Fatal(err)
	}
	if !asked.IsCA || !asked.BasicConstraintsValid || !asked.MaxPathLenZero || asked.MaxPathLen != 0 ||
		asked.KeyUsage != enrollwire.SubCAKeyUsage || !slices.Equal(asked.ExtKeyUsage, enrollwire.SubCAExtKeyUsage) {
		t.Fatalf("the CSR asks: CA %v, path length %d (zero %v), key usage %v, extended %v", asked.IsCA, asked.MaxPathLen, asked.MaxPathLenZero, asked.KeyUsage, asked.ExtKeyUsage)
	}
	// Basic constraints, key usage and extended key usage: no name limits,
	// no names, nothing else.
	if got := extIDs(csr); !slices.Equal(got, []string{"2.5.29.15", "2.5.29.19", "2.5.29.37"}) || len(csr.DNSNames)+len(csr.URIs)+len(csr.IPAddresses) != 0 {
		t.Fatalf("the CSR's extensions: %v", got)
	}
	if !slices.Equal(csr.Subject.Organization, []string{enrollwire.SubCAOrganization}) || csr.Subject.CommonName != "orchestrator sub-CA "+testNS {
		t.Fatalf("the CSR names %q", csr.Subject)
	}
	m := maybeSecret(t, cl, issueSecret)
	if m.Labels[enrollwire.SubCAIssueLabel] != "true" || !metav1.IsControlledBy(m, c) || len(m.Data) != 1 {
		t.Fatalf("the first-issue Secret: labels %v, owners %v, %d keys", m.Labels, m.OwnerReferences, len(m.Data))
	}
	if ev := subCAEvents(r); len(ev) != 2 || !strings.Contains(ev[0], "SubCAIssueKeyMade") || !strings.Contains(ev[1], "SubCAIssueCSRPublished") {
		t.Fatalf("events = %v", ev)
	}

	// More passes: the same key, the same CSR, nothing told again.
	keyPEM := string(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSPrivateKeyKey])
	for range 3 {
		r.reconcileFirstSubCA(ctx, c)
	}
	if got := string(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSPrivateKeyKey]); got != keyPEM {
		t.Fatal("a later pass changed the key")
	}
	if again, _ := publishedCSR(t, cl); again != raw {
		t.Fatal("a later pass wrote another CSR")
	}
	if ev := subCAEvents(r); len(ev) != 0 {
		t.Fatalf("later passes told %v", ev)
	}

	// The sign-back: installed beside the key, the root last.
	p := enrolltest.NewPKI(t)
	back := signFirst(t, p, raw, nil)
	handBack(t, cl, c, back)
	r.reconcileFirstSubCA(ctx, c)
	s = maybeSecret(t, cl, subCASecretName)
	chain, err := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
	if err != nil || len(chain) != 2 || !chain[1].Equal(p.Root) || !samePublicKey(key, chain[0]) {
		t.Fatalf("tls.crt: %d certificates, %v", len(chain), err)
	}
	if string(s.Data["ca.crt"]) != enrolltest.PEM(p.Root) || string(s.Data[corev1.TLSPrivateKeyKey]) != keyPEM {
		t.Fatal("ca.crt is not the root, or the key changed")
	}
	if gaugeValue(t, c) != float64(chain[0].NotAfter.Unix()) {
		t.Fatalf("gauge = %v", gaugeValue(t, c))
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "Normal SubCAIssued") {
		t.Fatalf("install events = %v", ev)
	}
	// Past the first issue: nothing more, whatever the Secret beside it.
	rv := s.ResourceVersion
	r.reconcileFirstSubCA(ctx, c)
	if s = maybeSecret(t, cl, subCASecretName); s.ResourceVersion != rv || len(subCAEvents(r)) != 0 {
		t.Fatal("a pass after the install wrote or told something")
	}
}

// A key already in the Issuer's Secret is the key: never replaced, and the
// CSR is on it. A Secret with an empty tls.key gets one, and keeps the
// rest. One with a certificate is past the first issue.
func TestFirstSubCAIssueKeepsTheKey(t *testing.T) {
	ctx := context.Background()
	theirs := newECKey(t)
	for _, tc := range []struct {
		name    string
		data    map[string][]byte
		sameKey bool // the key bytes stay as they were
		csr     bool // a CSR is published
		event   string
	}{
		{name: "a key there", data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, theirs)}, sameKey: true, csr: true, event: "SubCAIssueCSRPublished"},
		{name: "an empty key", data: map[string][]byte{corev1.TLSPrivateKeyKey: []byte(" \n"), corev1.TLSCertKey: nil, "note": []byte("keep")}, csr: true, event: "SubCAIssueKeyMade"},
		{name: "a key that is not one", data: map[string][]byte{corev1.TLSPrivateKeyKey: []byte("junk")}, sameKey: true, event: "SubCAIssueRefused"},
		{name: "a certificate there", data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, theirs), corev1.TLSCertKey: []byte(certPEM(newSubCAPKI(t, time.Hour).sub))}, sameKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			was := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS, Labels: map[string]string{"by": "fleet"}}, Data: tc.data}
			r, _, cl := clusterRig(t, c, caIssuer(subCASecretName), was)
			r.reconcileFirstSubCA(ctx, c)
			s := maybeSecret(t, cl, subCASecretName)
			if same := bytes.Equal(s.Data[corev1.TLSPrivateKeyKey], tc.data[corev1.TLSPrivateKeyKey]); same != tc.sameKey {
				t.Fatalf("key kept = %v, want %v", same, tc.sameKey)
			}
			if s.Labels["by"] != "fleet" || (tc.data["note"] != nil && string(s.Data["note"]) != "keep") {
				t.Fatal("the rest of the Secret changed")
			}
			m := maybeSecret(t, cl, issueSecret)
			if (m != nil) != tc.csr {
				t.Fatalf("CSR published = %v, want %v", m != nil, tc.csr)
			}
			if tc.csr {
				if _, csr := publishedCSR(t, cl); !onKey(keyOf(t, cl, subCASecretName), csr) {
					t.Fatal("the CSR is not on the Secret's key")
				}
			}
			ev := strings.Join(subCAEvents(r), "\n")
			if tc.event == "" && ev != "" || !strings.Contains(ev, tc.event) {
				t.Fatalf("events %q, want %s", ev, tc.event)
			}
		})
	}
}

// twoAtOnce has another operator's pass run, whole, just before this
// one's first write of a Secret: the race a second replica or a requeue
// makes.
func twoAtOnce(t *testing.T, c *v1.AerolCluster, objs ...client.Object) (first *ClusterReconciler, cl client.Client) {
	t.Helper()
	base := newFakeClient(t, append([]client.Object{c}, objs...)...)
	second := &ClusterReconciler{Client: base, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
	ran := false
	before := func(obj client.Object) {
		if _, ok := obj.(*corev1.Secret); ok && !ran {
			ran = true
			second.reconcileFirstSubCA(context.Background(), c.DeepCopy())
		}
	}
	wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			before(obj)
			return cl.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			before(obj)
			return cl.Update(ctx, obj, opts...)
		},
	})
	first = &ClusterReconciler{Client: wrapped, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
	t.Cleanup(func() {
		if !ran {
			t.Error("the second pass never ran")
		}
	})
	return first, base
}

// One key, however the passes fall: two at once (the loser takes the
// winner's key), or a pass that stops between the key and the CSR.
func TestFirstSubCAIssueMakesOneKey(t *testing.T) {
	ctx := context.Background()
	for name, objs := range map[string][]client.Object{
		"no Secret yet":   nil,
		"an empty Secret": {&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}}},
	} {
		t.Run("two at once, "+name, func(t *testing.T) {
			c := cellCluster()
			r, cl := twoAtOnce(t, c, append(objs, caIssuer(subCASecretName))...)
			r.reconcileFirstSubCA(ctx, c)
			key := keyOf(t, cl, subCASecretName)
			raw, csr := publishedCSR(t, cl)
			if !onKey(key, csr) {
				t.Fatal("the CSR is not on the Secret's key")
			}
			// The loser goes on with the winner's key.
			r.reconcileFirstSubCA(ctx, c)
			if again, _ := publishedCSR(t, cl); again != raw || !onKey(keyOf(t, cl, subCASecretName), csr) {
				t.Fatal("the loser made another key or CSR")
			}
		})
	}

	// The other pass has written its key and not yet its CSR. The loser
	// must publish its CSR on that key, not on the key it made: that one
	// is in no Secret.
	t.Run("the other pass wrote only its key", func(t *testing.T) {
		c := cellCluster()
		base := newFakeClient(t, c, caIssuer(subCASecretName))
		theirs := newECKey(t)
		wrote := false
		cl := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if obj.GetName() == subCASecretName && !wrote {
					wrote = true
					s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, theirs)}}
					if err := cl.Create(ctx, s); err != nil {
						t.Fatal(err)
					}
				}
				return cl.Create(ctx, obj, opts...)
			},
		})
		r := &ClusterReconciler{Client: cl, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
		if err := r.issueSubCA(ctx, c); err != nil {
			t.Fatal(err)
		}
		if !wrote {
			t.Fatal("the other pass never wrote")
		}
		if !keyOf(t, base, subCASecretName).Public().(*ecdsa.PublicKey).Equal(theirs.Public()) {
			t.Fatal("the other pass's key was replaced")
		}
		if _, csr := publishedCSR(t, base); !onKey(theirs, csr) {
			t.Fatal("the CSR is on the loser's own key, which is in no Secret")
		}
		if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCAIssueCSRPublished") {
			t.Fatalf("events %v; want only SubCAIssueCSRPublished: the loser made no key", ev)
		}
	})

	t.Run("stopped before the CSR", func(t *testing.T) {
		c := cellCluster()
		base := newFakeClient(t, c, caIssuer(subCASecretName))
		stops := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if obj.GetName() == issueSecret {
					return errors.New("the operator stopped")
				}
				return cl.Create(ctx, obj, opts...)
			},
		})
		r := &ClusterReconciler{Client: stops, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
		r.reconcileFirstSubCA(ctx, c)
		if maybeSecret(t, base, issueSecret) != nil {
			t.Fatal("the CSR went out")
		}
		key := keyOf(t, base, subCASecretName)
		// A new operator, with no memory of the last.
		r = &ClusterReconciler{Client: base, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
		r.reconcileFirstSubCA(ctx, c)
		if _, csr := publishedCSR(t, base); !onKey(key, csr) || !onKey(keyOf(t, base, subCASecretName), csr) {
			t.Fatal("after the restart the CSR is not on the first key")
		}
	})
}

// With no cert-manager in the cluster the key and CSR are still made: in
// SubCAKeySecret, which no Issuer names yet, and with no call to any
// cert-manager kind but the Issuer read that found none.
func TestFirstSubCAIssueWithNoCertManager(t *testing.T) {
	ctx := context.Background()
	c := cellCluster()
	var other []string
	noCM := func(gvk schema.GroupVersionKind, what string) error {
		if gvk.Group != "cert-manager.io" {
			return nil
		}
		if what != "get "+issuerGVK.Kind {
			other = append(other, what+" "+gvk.Kind)
		}
		return &meta.NoKindMatchError{GroupKind: gvk.GroupKind(), SearchedVersions: []string{gvk.Version}}
	}
	gvkOf := func(obj client.Object) schema.GroupVersionKind {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			return u.GroupVersionKind()
		}
		return schema.GroupVersionKind{}
	}
	cl := newFakeClientWith(t, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := noCM(gvkOf(obj), "get "+gvkOf(obj).Kind); err != nil {
				return err
			}
			return cl.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := noCM(gvkOf(obj), "create"); err != nil {
				return err
			}
			return cl.Create(ctx, obj, opts...)
		},
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if u, ok := list.(*unstructured.UnstructuredList); ok {
				if err := noCM(u.GroupVersionKind(), "list"); err != nil {
					return err
				}
			}
			return cl.List(ctx, list, opts...)
		},
	}, c)
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
	r.reconcileFirstSubCA(ctx, c)
	key := keyOf(t, cl, SubCAKeySecret("prod"))
	raw, csr := publishedCSR(t, cl)
	if !onKey(key, csr) {
		t.Fatal("the CSR is not on the key")
	}
	if _, err := enrollwire.CheckCSR(raw); err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("called cert-manager: %v", other)
	}
	if ev := strings.Join(subCAEvents(r), "\n"); !strings.Contains(ev, "cert-manager is not installed") || !strings.Contains(ev, "must name "+SubCAKeySecret("prod")) {
		t.Fatalf("events = %q", ev)
	}
}

// When the first issue does not run, or stops and says why. Nothing is
// made in any row.
func TestFirstSubCAIssueStops(t *testing.T) {
	ctx := context.Background()
	other := newECKey(t)
	shape, err := firstSubCAShape(cellCluster())
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := subCACSR(shape, other)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(data map[string][]byte, ours bool) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: issueSecret, Namespace: testNS}, Data: data}
		if ours {
			s.OwnerReferences = []metav1.OwnerReference{{APIVersion: v1.GroupVersion.String(), Kind: "AerolCluster", Name: "prod", UID: "cell-uid", Controller: ptrTo(true)}}
		}
		return s
	}
	keySecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, newECKey(t))}}
	forbidden := interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if u, ok := obj.(*unstructured.Unstructured); ok && u.GroupVersionKind() == issuerGVK {
			return apierrors.NewForbidden(schema.GroupResource{Group: "cert-manager.io", Resource: "issuers"}, key.Name, errors.New("no"))
		}
		return cl.Get(ctx, key, obj, opts...)
	}}
	for _, tc := range []struct {
		name      string
		cluster   func(*v1.AerolCluster) *v1.AerolCluster
		objs      []client.Object
		funcs     *interceptor.Funcs
		event     string // "" when nothing is told
		keepIssue bool   // the first-issue Secret is there and stays as it was
	}{
		{name: "a ClusterIssuer", cluster: func(c *v1.AerolCluster) *v1.AerolCluster {
			c.Spec.Security.ExternalCA.IssuerRef.Kind = "ClusterIssuer"
			return c
		}, event: "SubCAIssueByHand"},
		{name: "an Issuer it may not read", objs: []client.Object{caIssuer(subCASecretName)}, funcs: &forbidden, event: "SubCAIssueByHand"},
		{name: "not a CA issuer", objs: []client.Object{caIssuer("")}, event: "SubCAIssueByHand"},
		{name: "no Issuer yet"},
		{name: "started", cluster: func(c *v1.AerolCluster) *v1.AerolCluster { return startedControlOnly(c) }, objs: []client.Object{caIssuer(subCASecretName)}},
		{name: "a restore", cluster: func(c *v1.AerolCluster) *v1.AerolCluster {
			c.Spec.Servers.RestoreFrom = &v1.RestoreSpec{ID: "r1"}
			return c
		}, objs: []client.Object{caIssuer(subCASecretName)}},
		{name: "no external CA", cluster: func(c *v1.AerolCluster) *v1.AerolCluster {
			c.Spec.Security.ExternalCA = nil
			return c
		}, objs: []client.Object{caIssuer(subCASecretName)}},
		{name: "a cell with its own data plane", cluster: func(c *v1.AerolCluster) *v1.AerolCluster {
			c.Spec.Orchestrator = nil
			return c
		}, objs: []client.Object{caIssuer(subCASecretName)}},
		{name: "a first-issue Secret not the cell's", objs: []client.Object{caIssuer(subCASecretName), issue(map[string][]byte{"x": nil}, false)}, event: "SubCAIssueRefused", keepIssue: true},
		// The key went missing with a CSR out: no second key.
		{name: "a CSR out and no key", objs: []client.Object{caIssuer(subCASecretName), issue(map[string][]byte{enrollwire.SubCAIssueCSRKey: []byte(otherCSR)}, true)}, event: "no second key", keepIssue: true},
		{name: "a CSR out on another key", objs: []client.Object{caIssuer(subCASecretName), keySecret, issue(map[string][]byte{enrollwire.SubCAIssueCSRKey: []byte(otherCSR)}, true)}, event: "it is not on the key in Secret " + subCASecretName, keepIssue: true},
		{name: "a CSR out that CheckCSR refuses", objs: []client.Object{caIssuer(subCASecretName), keySecret, issue(map[string][]byte{enrollwire.SubCAIssueCSRKey: []byte("junk")}, true)}, event: "delete Secret " + issueSecret, keepIssue: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			if tc.cluster != nil {
				c = tc.cluster(c)
			}
			r, _, cl := clusterRig(t, c, tc.objs...)
			if tc.funcs != nil {
				r.Reader = newFakeClientWith(t, *tc.funcs, tc.objs...)
			}
			before := maybeSecret(t, cl, issueSecret)
			keyBefore := maybeSecret(t, cl, subCASecretName)
			for range 2 {
				r.reconcileFirstSubCA(ctx, c)
			}
			ev := subCAEvents(r)
			if tc.event == "" && len(ev) != 0 || tc.event != "" && (len(ev) != 1 || !strings.Contains(ev[0], tc.event)) {
				t.Fatalf("events %v, want one with %q", ev, tc.event)
			}
			after := maybeSecret(t, cl, issueSecret)
			if tc.keepIssue != (after != nil) || after != nil && after.ResourceVersion != before.ResourceVersion {
				t.Fatalf("the first-issue Secret: %+v", after)
			}
			if k := maybeSecret(t, cl, subCASecretName); (keyBefore == nil) != (k == nil) || k != nil && k.ResourceVersion != keyBefore.ResourceVersion {
				t.Fatal("the Issuer's Secret was written")
			}
		})
	}
}

// shapeWith is firstSubCAShape edited: a first CSR that is wrong in one way.
func shapeWith(t *testing.T, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := enrolltest.Limits()
	tmpl.SerialNumber, tmpl.Subject = big.NewInt(1), pkix.Name{Organization: []string{enrollwire.SubCAOrganization}, CommonName: "cell"}
	tmpl.NotBefore, tmpl.NotAfter = time.Unix(0, 0), time.Unix(1, 0)
	edit(tmpl)
	return enrolltest.Sign(t, tmpl, nil, pub, priv)
}

// A CSR CheckCSR refuses is never published, whatever made it: the check
// runs on the CSR itself, before the write.
func TestFirstSubCAIssueChecksTheCSRFirst(t *testing.T) {
	ctx := context.Background()
	for name, edit := range map[string]func(*x509.Certificate){
		"no basic constraints": func(c *x509.Certificate) { c.BasicConstraintsValid, c.IsCA, c.MaxPathLenZero = false, false, false },
		"no path length":       func(c *x509.Certificate) { c.MaxPathLenZero = false },
		"path length 1":        func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false },
		"name limits":          func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"aerolvm-cluster-node"} },
		"code signing":         func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) },
		"another organization": func(c *x509.Certificate) { c.Subject.Organization = []string{"Someone"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := cellCluster()
			r, _, cl := clusterRig(t, c)
			if err := r.publishFirstCSR(ctx, c, nil, newECKey(t), subCASecretName, shapeWith(t, edit)); err != nil {
				t.Fatal(err)
			}
			if maybeSecret(t, cl, issueSecret) != nil {
				t.Fatal("a CSR CheckCSR refuses was published")
			}
			if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "Warning SubCAIssueRefused the orchestrator sub-CA's CSR was not published: ") {
				t.Fatalf("events = %v", ev)
			}
		})
	}
}

// What the install refuses, and what it waits for. Nothing is installed
// in a refused row; the event names the reason.
func TestFirstSubCAIssueInstallChecks(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// back makes the sign-back for the published CSR raw; csrKey, when
		// set, is the key the published CSR is made on instead of the
		// Secret's.
		back    func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack
		csrKey  crypto.Signer
		want    string // in the event; "" installs
		waits   bool   // nothing yet, and no event
		warning bool   // installed, with a Warning
	}{
		{name: "as asked", back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			return signFirst(t, p, raw, nil)
		}},
		{name: "path length 1", back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			return signFirst(t, p, raw, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false })
		}, want: "compared with what the CSR asked for"},
		{name: "no path length, as cert-manager's CA issuer signs", back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			return signFirst(t, p, raw, func(c *x509.Certificate) { c.MaxPathLenZero = false })
		}, warning: true},
		{name: "on the CSR's key, not the Secret's", csrKey: newECKey(t), back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			return signFirst(t, p, raw, nil)
		},
			want: "the certificate is not on the key in Secret " + subCASecretName},
		{name: "on another key than the CSR's", back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			back := signFirst(t, p, raw, nil)
			other := signFirst(t, p, enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{Organization: []string{enrollwire.SubCAOrganization}, CommonName: "orchestrator sub-CA " + testNS}, enrolltest.Limits()), nil)
			back.Certificate = other.Certificate
			return back
		}, want: "not on the CSR's key"},
		{name: "not PEM", back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			back := signFirst(t, p, raw, nil)
			back.Certificate = "junk"
			return back
		}, want: "sub-CA: certificate"},
		{name: "a moment ahead", back: func(t *testing.T, p *enrolltest.PKI, raw string) enrollwire.SignBack {
			return signFirst(t, p, raw, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(subcawire.ClockSkew / 2) })
		}, waits: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			key := newECKey(t)
			objs := []client.Object{caIssuer(subCASecretName), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, key)}}}
			r, _, cl := clusterRig(t, c, objs...)
			if tc.csrKey != nil {
				shape, err := firstSubCAShape(c)
				if err != nil {
					t.Fatal(err)
				}
				if err := r.publishFirstCSR(ctx, c, nil, tc.csrKey, subCASecretName, shape); err != nil {
					t.Fatal(err)
				}
			}
			r.reconcileFirstSubCA(ctx, c)
			subCAEvents(r)
			raw, _ := publishedCSR(t, cl)
			handBack(t, cl, c, tc.back(t, enrolltest.NewPKI(t), raw))
			r.reconcileFirstSubCA(ctx, c)
			ev := subCAEvents(r)
			installed := len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) > 0
			switch {
			case tc.waits:
				if installed || len(ev) != 0 {
					t.Fatalf("installed %v, events %v; want a wait", installed, ev)
				}
				r.Now = func() time.Time { return time.Now().Add(subcawire.ClockSkew) }
				r.reconcileFirstSubCA(ctx, c)
				if len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) == 0 {
					t.Fatal("not installed once it started")
				}
			case tc.want != "":
				if installed || len(ev) != 1 || !strings.Contains(ev[0], "Warning SubCAIssueRefused") || !strings.Contains(ev[0], tc.want) {
					t.Fatalf("installed %v, events %v; want %q", installed, ev, tc.want)
				}
			default:
				typ := "Normal SubCAIssued"
				if tc.warning {
					typ = "Warning SubCAIssued"
				}
				if !installed || len(ev) != 1 || !strings.Contains(ev[0], typ) {
					t.Fatalf("installed %v, events %v; want %s", installed, ev, typ)
				}
			}
		})
	}
}

// The first issue and the renewal build their CSRs the same way: a
// renewal of the sub-CA signed as the first CSR asked asks for exactly
// what that CSR asked, byte for byte with a key whose signatures have no
// randomness, and so passes CheckCSR too. The renewal's own rule holds.
func TestFirstSubCAIssueAndRenewalShareTheBuilder(t *testing.T) {
	ctx := context.Background()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := cellCluster()
	r, _, cl := clusterRig(t, c, caIssuer(subCASecretName),
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, ed)}})
	r.reconcileFirstSubCA(ctx, c)
	first, _ := publishedCSR(t, cl)
	handBack(t, cl, c, signFirst(t, enrolltest.NewPKI(t), first, nil))
	r.reconcileFirstSubCA(ctx, c)
	chain, err := subcawire.ParseChain(string(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]))
	if err != nil {
		t.Fatal(err)
	}
	renewal, err := renewalCSR(chain[0], ed)
	if err != nil {
		t.Fatal(err)
	}
	if renewal != first {
		t.Fatal("the renewal's CSR of the first-issued sub-CA is not the first CSR")
	}
	csr, err := enrollwire.CheckCSR(renewal)
	if err != nil {
		t.Fatalf("CheckCSR on the renewal: %v", err)
	}
	if err := subcawire.CheckRequest(csr, chain[0]); err != nil {
		t.Fatalf("the renewal's rule: %v", err)
	}
}

// The pass runs the first issue before its first server: a control-only
// cell with an external CA has its key and CSR after its first passes,
// and server 0 waits for its certificate.
func TestFirstSubCAIssueInThePass(t *testing.T) {
	c := cellCluster()
	r, api, cl := clusterRig(t, c, caIssuer(subCASecretName))
	// Server 0 does not answer: it cannot start before the sub-CA signs
	// its certificate.
	api.ready = false
	for range 2 {
		reconcileCluster(t, r)
	}
	if maybeSecret(t, cl, subCASecretName) == nil || maybeSecret(t, cl, issueSecret) == nil {
		t.Fatal("no key or CSR after the cell's first passes")
	}
	if nodes := nodesByRole(t, cl); len(nodes[v1.RoleServer]) != 1 {
		t.Fatalf("servers = %v", nodes[v1.RoleServer])
	}

	// The enrollment service sets the role pins, then hands back. The
	// passes between run with pins that name a sub-CA not yet installed:
	// nothing in them waits for the sub-CA or checks it against the pins,
	// and the pins reach the nodes' file. The next pass installs.
	ctx := context.Background()
	raw, _ := publishedCSR(t, cl)
	back := signFirst(t, enrolltest.NewPKI(t), raw, nil)
	cur := reconcileCluster(t, r)
	cur.Spec.Security.ExternalCA.RolePins = pinsOf(t, cl, back)
	if err := cl.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		reconcileCluster(t, r)
	}
	if len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) != 0 {
		t.Fatal("installed with no sign-back")
	}
	var pins corev1.ConfigMap
	if err := cl.Get(ctx, client.ObjectKey{Namespace: testNS, Name: CAPinsConfigMap("prod")}, &pins); err != nil ||
		!strings.Contains(pins.Data[CAPinsKey], cur.Spec.Security.ExternalCA.RolePins.Orchestrator[0]) {
		t.Fatalf("the pins file: %v %q", err, pins.Data[CAPinsKey])
	}
	if why := refuseSpec(cur); why != "" {
		t.Fatalf("the cell with its pins set is refused: %s", why)
	}
	if nodes := nodesByRole(t, cl); len(nodes[v1.RoleServer]) == 0 {
		t.Fatal("no server with the pins set")
	}
	handBackUnpinned(t, cl, back)
	reconcileCluster(t, r)
	if len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) == 0 {
		t.Fatal("not installed in the pass after the hand-back")
	}
}

// failingSigner signs nothing.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the key cannot sign")
}

// TestFirstSubCAIssueErrors: an API error stops the step with nothing half
// written, and the next pass goes on from what is there.
func TestFirstSubCAIssueErrors(t *testing.T) {
	ctx := context.Background()
	down := errors.New("the API server is down")
	getFails := func(match func(client.Object, string) bool) interceptor.Funcs {
		return interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if match(obj, key.Name) {
				return down
			}
			return cl.Get(ctx, key, obj, opts...)
		}}
	}
	secretNamed := func(name string) func(client.Object, string) bool {
		return func(obj client.Object, n string) bool {
			_, ok := obj.(*corev1.Secret)
			return ok && n == name
		}
	}
	writeFails := func(name string, err error) interceptor.Funcs {
		return interceptor.Funcs{
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if obj.GetName() == name {
					return err
				}
				return cl.Create(ctx, obj, opts...)
			},
			Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if obj.GetName() == name {
					return err
				}
				return cl.Update(ctx, obj, opts...)
			},
		}
	}
	empty := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}}
	// A race lost to a pass that made the Secret with no key in it yet.
	lostToEmpty := interceptor.Funcs{Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetName() == subCASecretName {
			if err := cl.Create(ctx, empty.DeepCopy()); err != nil {
				return err
			}
		}
		return cl.Create(ctx, obj, opts...)
	}}
	// A race lost, and the read after it fails.
	reads := 0
	lostThenDown := interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && key.Name == subCASecretName {
				if reads++; reads > 1 {
					return down
				}
			}
			return cl.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if obj.GetName() == subCASecretName {
				return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, obj.GetName())
			}
			return cl.Create(ctx, obj, opts...)
		},
	}
	for _, tc := range []struct {
		name  string
		objs  []client.Object
		funcs interceptor.Funcs
		want  func(error) bool
		key   bool // a key is in the Secret after the failed pass
	}{
		{name: "reading the Issuer", funcs: getFails(func(obj client.Object, _ string) bool {
			u, ok := obj.(*unstructured.Unstructured)
			return ok && u.GroupVersionKind() == issuerGVK
		})},
		{name: "reading the key's Secret", funcs: getFails(secretNamed(subCASecretName))},
		{name: "reading the first-issue Secret", funcs: getFails(secretNamed(issueSecret))},
		{name: "writing the key", funcs: writeFails(subCASecretName, down)},
		{name: "writing the key over an empty Secret", objs: []client.Object{empty.DeepCopy()}, funcs: writeFails(subCASecretName, down)},
		{name: "a race lost to a Secret with no key yet", funcs: lostToEmpty, want: apierrors.IsAlreadyExists},
		{name: "reading again after a race lost", funcs: lostThenDown},
		{name: "writing the CSR", funcs: writeFails(issueSecret, down), key: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			base := newFakeClient(t, append([]client.Object{c, caIssuer(subCASecretName)}, tc.objs...)...)
			r := &ClusterReconciler{Client: interceptor.NewClient(base.(client.WithWatch), tc.funcs), Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
			err := r.issueSubCA(ctx, c)
			want := tc.want
			if want == nil {
				want = func(err error) bool { return errors.Is(err, down) }
			}
			if !want(err) {
				t.Fatalf("err = %v", err)
			}
			if maybeSecret(t, base, issueSecret) != nil {
				t.Fatal("a CSR went out")
			}
			s := maybeSecret(t, base, subCASecretName)
			if has := s != nil && len(s.Data[corev1.TLSPrivateKeyKey]) > 0; has != tc.key {
				t.Fatalf("a key there: %v, want %v", has, tc.key)
			}
			// The key made is told; nothing else is.
			if ev := subCAEvents(r); len(ev) != map[bool]int{false: 0, true: 1}[tc.key] || tc.key && !strings.Contains(ev[0], "SubCAIssueKeyMade") {
				t.Fatalf("events %v", ev)
			}
			// The next pass, with the API back, finishes the step.
			r = &ClusterReconciler{Client: base, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
			if err := r.issueSubCA(ctx, c); err != nil {
				t.Fatal(err)
			}
			if _, csr := publishedCSR(t, base); !onKey(keyOf(t, base, subCASecretName), csr) {
				t.Fatal("the CSR is not on the Secret's key")
			}
		})
	}

	t.Run("a key that cannot sign", func(t *testing.T) {
		c := cellCluster()
		r, _, cl := clusterRig(t, c, caIssuer(subCASecretName))
		shape, err := firstSubCAShape(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.publishFirstCSR(ctx, c, nil, failingSigner{newECKey(t)}, subCASecretName, shape); err == nil || !strings.Contains(err.Error(), "the key cannot sign") {
			t.Fatalf("err = %v", err)
		}
		if maybeSecret(t, cl, issueSecret) != nil {
			t.Fatal("a CSR went out")
		}
	})

	t.Run("writing the sub-CA", func(t *testing.T) {
		c := cellCluster()
		key := newECKey(t)
		base := newFakeClient(t, c, caIssuer(subCASecretName), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, key)}})
		r := &ClusterReconciler{Client: base, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
		if err := r.issueSubCA(ctx, c); err != nil {
			t.Fatal(err)
		}
		raw, _ := publishedCSR(t, base)
		handBack(t, base, c, signFirst(t, enrolltest.NewPKI(t), raw, nil))
		subCAEvents(r)
		r.Client = interceptor.NewClient(base.(client.WithWatch), writeFails(subCASecretName, down))
		if err := r.issueSubCA(ctx, c); !errors.Is(err, down) {
			t.Fatalf("err = %v", err)
		}
		if len(maybeSecret(t, base, subCASecretName).Data[corev1.TLSCertKey]) != 0 || len(subCAEvents(r)) != 0 {
			t.Fatal("installed, or told, with the write failed")
		}
		r.Client = base
		if err := r.issueSubCA(ctx, c); err != nil {
			t.Fatal(err)
		}
		if len(maybeSecret(t, base, subCASecretName).Data[corev1.TLSCertKey]) == 0 {
			t.Fatal("not installed once the API was back")
		}
	})

	// The key in the Secret changes between the read and the install's
	// write (a person put another key back): the write fails on the
	// Secret's version, and no sub-CA is installed beside a key it is not
	// on.
	t.Run("the key changes before the install's write", func(t *testing.T) {
		c := cellCluster()
		key := newECKey(t)
		base := newFakeClient(t, c, caIssuer(subCASecretName), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{corev1.TLSPrivateKeyKey: pkcs8PEM(t, key)}})
		r := &ClusterReconciler{Client: base, Scheme: base.Scheme(), Recorder: record.NewFakeRecorder(100), Now: time.Now}
		if err := r.issueSubCA(ctx, c); err != nil {
			t.Fatal(err)
		}
		raw, _ := publishedCSR(t, base)
		handBack(t, base, c, signFirst(t, enrolltest.NewPKI(t), raw, nil))
		subCAEvents(r)
		other := pkcs8PEM(t, newECKey(t))
		r.Client = interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if obj.GetName() == subCASecretName {
				s := maybeSecret(t, cl, subCASecretName)
				s.Data[corev1.TLSPrivateKeyKey] = other
				if err := cl.Update(ctx, s); err != nil {
					t.Fatal(err)
				}
			}
			return cl.Update(ctx, obj, opts...)
		}})
		if err := r.issueSubCA(ctx, c); !apierrors.IsConflict(err) {
			t.Fatalf("err = %v, want a conflict", err)
		}
		s := maybeSecret(t, base, subCASecretName)
		if len(s.Data[corev1.TLSCertKey]) != 0 || !bytes.Equal(s.Data[corev1.TLSPrivateKeyKey], other) || len(subCAEvents(r)) != 0 {
			t.Fatal("installed beside a key the sub-CA is not on, or the key put back was lost")
		}
	})
}

// The sub-CA is installed only once the cell's role pins name both its
// CAs: the sub-CA under orchestrator and the data-plane CA under
// dataPlane. Any sign-back under any root passes CheckSubCA; with no pins
// a node runs no role check, so a sign-back whose CAs no one pinned must
// never become the servers' CA. One event names the pins it waits for.
func TestFirstSubCAIssueWaitsForThePins(t *testing.T) {
	ctx := context.Background()
	other := func(b byte) string { return "sha256:" + strings.Repeat(string(b), 64) }
	for _, tc := range []struct {
		name string
		pins func(want *v1.RolePinsSpec) *v1.RolePinsSpec
		ok   bool
	}{
		{name: "no pins", pins: func(*v1.RolePinsSpec) *v1.RolePinsSpec { return nil }},
		{name: "pins that name other CAs", pins: func(*v1.RolePinsSpec) *v1.RolePinsSpec {
			return &v1.RolePinsSpec{Orchestrator: []string{other('a')}, DataPlane: []string{other('b')}}
		}},
		{name: "the sub-CA pinned, not the data-plane CA", pins: func(w *v1.RolePinsSpec) *v1.RolePinsSpec {
			return &v1.RolePinsSpec{Orchestrator: w.Orchestrator, DataPlane: []string{other('b')}}
		}},
		{name: "the data-plane CA pinned, not the sub-CA", pins: func(w *v1.RolePinsSpec) *v1.RolePinsSpec {
			return &v1.RolePinsSpec{Orchestrator: []string{other('a')}, DataPlane: w.DataPlane}
		}},
		{name: "each on the other's list", pins: func(w *v1.RolePinsSpec) *v1.RolePinsSpec {
			return &v1.RolePinsSpec{Orchestrator: w.DataPlane, DataPlane: w.Orchestrator}
		}},
		{name: "both pinned, among others", pins: func(w *v1.RolePinsSpec) *v1.RolePinsSpec {
			return &v1.RolePinsSpec{Orchestrator: []string{other('a'), w.Orchestrator[0]}, DataPlane: []string{w.DataPlane[0], other('b')}}
		}, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			r, _, cl := clusterRig(t, c, caIssuer(subCASecretName))
			r.reconcileFirstSubCA(ctx, c)
			subCAEvents(r)
			raw, _ := publishedCSR(t, cl)
			back := signFirst(t, enrolltest.NewPKI(t), raw, nil) // a root nothing else names
			want := pinsOf(t, cl, back)
			c.Spec.Security.ExternalCA.RolePins = tc.pins(want)
			handBackUnpinned(t, cl, back)
			for range 2 {
				r.reconcileFirstSubCA(ctx, c)
			}
			ev := subCAEvents(r)
			installed := len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) > 0
			if tc.ok {
				if !installed || len(ev) != 1 || !strings.Contains(ev[0], "Normal SubCAIssued") {
					t.Fatalf("installed %v, events %v; want installed", installed, ev)
				}
				return
			}
			if installed || len(ev) != 1 || !strings.Contains(ev[0], "Warning SubCAIssueWaits") ||
				!strings.Contains(ev[0], want.Orchestrator[0]+" under orchestrator") || !strings.Contains(ev[0], want.DataPlane[0]+" under dataPlane") {
				t.Fatalf("installed %v, events %v; want one wait naming both pins", installed, ev)
			}
			// The enrollment service sets the pins: the next pass installs.
			c.Spec.Security.ExternalCA.RolePins = want
			r.reconcileFirstSubCA(ctx, c)
			if len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) == 0 {
				t.Fatal("not installed once the pins name both CAs")
			}
		})
	}

	// A second sign-back, under another root and another data-plane CA,
	// while the cell still waits: it gets a wait of its own, naming its
	// own pins, so the person sees what the cell waits for now (#2316).
	// The pins then set are the second's, and it is the one installed.
	t.Run("a second sign-back with other pins", func(t *testing.T) {
		c := cellCluster()
		r, _, cl := clusterRig(t, c, caIssuer(subCASecretName))
		r.reconcileFirstSubCA(ctx, c)
		subCAEvents(r)
		raw, _ := publishedCSR(t, cl)
		var root *x509.Certificate
		for i, name := range []string{"first", "second"} {
			p := enrolltest.NewPKI(t)
			back := signFirst(t, p, raw, nil)
			want := pinsOf(t, cl, back)
			handBackUnpinned(t, cl, back)
			for range 2 {
				r.reconcileFirstSubCA(ctx, c)
			}
			ev := subCAEvents(r)
			if len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) > 0 || len(ev) != 1 ||
				!strings.Contains(ev[0], "Warning SubCAIssueWaits") || !strings.Contains(ev[0], want.DataPlane[0]+" under dataPlane") {
				t.Fatalf("the %s sign-back (%d): events %v; want one wait naming %s", name, i, ev, want.DataPlane[0])
			}
			c.Spec.Security.ExternalCA.RolePins, root = want, p.Root
		}
		r.reconcileFirstSubCA(ctx, c)
		if got := string(maybeSecret(t, cl, subCASecretName).Data["ca.crt"]); got != enrolltest.PEM(root) {
			t.Fatal("the second sign-back is not the one installed under its pins")
		}
	})
}

// Through an intermediate: tls.crt is the sub-CA, the intermediate, then
// the root; ca.crt is the root, the chain's anchor, never the CA just
// above the sub-CA.
func TestFirstSubCAIssueThroughAnIntermediate(t *testing.T) {
	ctx := context.Background()
	c := cellCluster()
	r, _, cl := clusterRig(t, c, caIssuer(subCASecretName))
	r.reconcileFirstSubCA(ctx, c)
	subCAEvents(r)
	raw, csr := publishedCSR(t, cl)
	p := enrolltest.NewPKI(t)
	ikey := enrolltest.Key(t)
	now := time.Now()
	mid := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "customer issuing CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, p.Root, ikey.Public(), p.RootKey)
	tmpl := enrolltest.Limits()
	tmpl.SerialNumber, tmpl.Subject = big.NewInt(10), csr.Subject
	tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), now.Add(365*24*time.Hour)
	sub := enrolltest.Sign(t, tmpl, mid, csr.PublicKey, ikey)
	back := enrollwire.SignBack{Certificate: enrolltest.PEM(sub), Chain: enrolltest.PEM(mid, p.Root), DataPlaneCA: enrolltest.PEM(p.DataPlane)}
	if _, err := enrollwire.CheckSubCA(raw, back, now); err != nil {
		t.Fatalf("setup: %v", err)
	}
	handBack(t, cl, c, back)
	r.reconcileFirstSubCA(ctx, c)
	s := maybeSecret(t, cl, subCASecretName)
	if got, want := string(s.Data[corev1.TLSCertKey]), enrolltest.PEM(sub, mid, p.Root); got != want {
		t.Fatalf("tls.crt is not the sub-CA, the intermediate, then the root")
	}
	if string(s.Data["ca.crt"]) != enrolltest.PEM(p.Root) {
		t.Fatal("ca.crt is not the root")
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCAIssued") {
		t.Fatalf("events %v", ev)
	}
}

// Each sign-back refused gets its own event: the same one again tells
// nothing, another one tells again.
func TestFirstSubCAIssueRefusesEachSignBack(t *testing.T) {
	ctx := context.Background()
	c := cellCluster()
	r, _, cl := clusterRig(t, c, caIssuer(subCASecretName))
	r.reconcileFirstSubCA(ctx, c)
	subCAEvents(r)
	raw, _ := publishedCSR(t, cl)
	wide := func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }
	for i, step := range []struct {
		back   enrollwire.SignBack
		events int
	}{
		{signFirst(t, enrolltest.NewPKI(t), raw, wide), 1},
		{enrollwire.SignBack{}, 0}, // the same again: set below
		{signFirst(t, enrolltest.NewPKI(t), raw, wide), 1},
	} {
		if i == 1 {
			r.reconcileFirstSubCA(ctx, c)
		} else {
			handBack(t, cl, c, step.back)
			r.reconcileFirstSubCA(ctx, c)
		}
		ev := subCAEvents(r)
		if len(ev) != step.events || (step.events == 1 && !strings.Contains(ev[0], "Warning SubCAIssueRefused")) {
			t.Fatalf("step %d: events %v, want %d refusal", i, ev, step.events)
		}
	}
	if len(maybeSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]) != 0 {
		t.Fatal("a refused sign-back was installed")
	}
}

// TestFirstSubCAIssueIntoItsOwnSecret: a first-issue Secret of the cell's
// with no CSR in it (made empty, or by hand with the owner set) gets the
// CSR, and keeps its other keys.
func TestFirstSubCAIssueIntoItsOwnSecret(t *testing.T) {
	ctx := context.Background()
	for name, data := range map[string]map[string][]byte{"no data": nil, "a note": {"note": []byte("kept")}} {
		t.Run(name, func(t *testing.T) {
			c := cellCluster()
			m := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: issueSecret, Namespace: testNS,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: v1.GroupVersion.String(), Kind: "AerolCluster", Name: "prod", UID: "cell-uid", Controller: ptrTo(true)}}}, Data: data}
			r, _, cl := clusterRig(t, c, caIssuer(subCASecretName), m)
			r.reconcileFirstSubCA(ctx, c)
			_, csr := publishedCSR(t, cl)
			if !onKey(keyOf(t, cl, subCASecretName), csr) {
				t.Fatal("the CSR is not on the Secret's key")
			}
			if got := maybeSecret(t, cl, issueSecret).Data; len(got) != len(data)+1 || (data != nil && string(got["note"]) != "kept") {
				t.Fatalf("data = %v", got)
			}
		})
	}
}

func TestSubCACommonName(t *testing.T) {
	c := cellCluster()
	if got := subCACommonName(c); got != "orchestrator sub-CA "+testNS {
		t.Fatalf("got %q", got)
	}
	// "orchestrator sub-CA " is 20 bytes: a 44-byte namespace makes a
	// 64-byte name, the most a common name holds; 45 is one too many.
	at := strings.Repeat("n", 44)
	c.Namespace = at
	if got := subCACommonName(c); got != "orchestrator sub-CA "+at || len(got) != subCAIssueCN {
		t.Fatalf("got %q (%d bytes), want the whole name at %d", got, len(got), subCAIssueCN)
	}
	over := strings.Repeat("n", 45)
	c.Namespace = over
	if got := subCACommonName(c); got != over {
		t.Fatalf("got %q, want the namespace alone past %d bytes", got, subCAIssueCN)
	}
	long := strings.Repeat("n", 63)
	c.Namespace = long
	if got := subCACommonName(c); got != long {
		t.Fatalf("got %q, want the namespace alone", got)
	}
	shape, err := firstSubCAShape(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enrollwire.CheckCSR(mustCSR(t, shape)); err != nil {
		t.Fatalf("the CSR with a long namespace: %v", err)
	}
}

func mustCSR(t *testing.T, shape *x509.Certificate) string {
	t.Helper()
	csr, err := subCACSR(shape, newECKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

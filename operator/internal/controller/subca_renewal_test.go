package controller

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// subCAPKI is the customer's root and the orchestrator sub-CA it signed,
// path length 0. The sub-CA has a name limit, which BYOC's never has (a
// node certificate does not verify under one: internal/cluster
// TestNodeCertUnderSubCANameLimits), so a renewal that drops it is tested.
type subCAPKI struct {
	t       *testing.T
	rootKey *ecdsa.PrivateKey
	root    *x509.Certificate
	subKey  *ecdsa.PrivateKey
	sub     *x509.Certificate
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func signCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func subCATmpl(serial int64, life time.Duration, edit func(*x509.Certificate)) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "aerol orchestrator"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:            x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomains: []string{"aerolvm-cluster-node"},
	}
	if edit != nil {
		edit(tmpl)
	}
	return tmpl
}

func newSubCAPKI(t *testing.T, life time.Duration) *subCAPKI {
	p := &subCAPKI{t: t, rootKey: newECKey(t), subKey: newECKey(t)}
	p.root = signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	p.sub = signCert(t, subCATmpl(2, life, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	return p
}

func certPEM(certs ...*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

func (p *subCAPKI) keyPEM() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(p.subKey)
	if err != nil {
		p.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// renew is a new sub-CA certificate on the same key, edited first.
func (p *subCAPKI) renew(edit func(*x509.Certificate)) *x509.Certificate {
	return signCert(p.t, subCATmpl(3, 365*24*time.Hour, edit), p.root, &p.subKey.PublicKey, p.rootKey)
}

// noPathLen is a renewal with no path length, as cert-manager's CA issuer
// signs one: wider than the current sub-CA.
func (p *subCAPKI) noPathLen() string {
	return certPEM(p.renew(func(c *x509.Certificate) { c.MaxPathLenZero = false }))
}

// pending is the cell's open renewal of the sub-CA.
func (p *subCAPKI) pending() *subcawire.Renewal {
	csr, err := renewalCSR(p.sub, p.subKey)
	if err != nil {
		p.t.Fatal(err)
	}
	parsed, err := subcawire.ParseCSR(csr)
	if err != nil {
		p.t.Fatal(err)
	}
	return &subcawire.Renewal{ID: subcawire.RenewalID(parsed, p.sub), CSR: csr, Current: certPEM(p.sub, p.root), RequestedAt: 1}
}

// subCAEvents is the events r sent since the last call, one per entry.
func subCAEvents(r *ClusterReconciler) []string {
	if s := drainEvents(r.Recorder); s != "" {
		return strings.Split(s, "\n")
	}
	return nil
}

// dropSubCAFetch forgets the renewals r read, so its next pass reads again.
func dropSubCAFetch(r *ClusterReconciler) {
	r.subCAMu.Lock()
	defer r.subCAMu.Unlock()
	for _, m := range r.subCAMem {
		m.fetched = nil
	}
}

// reissuedCount is how many node Certificates r remembers asking.
func reissuedCount(r *ClusterReconciler) int {
	r.subCAMu.Lock()
	defer r.subCAMu.Unlock()
	n := 0
	for _, m := range r.subCAMem {
		n += len(m.reissued)
	}
	return n
}

func gaugeValue(t *testing.T, c *v1.AerolCluster) float64 {
	t.Helper()
	var m dto.Metric
	if err := subCANotAfter.WithLabelValues(c.Namespace, c.Name).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

// --- the cell's half ---

const subCAIssuerName, subCASecretName = "orchestrator-ca", "orchestrator-ca-key"

func cellCluster() *v1.AerolCluster {
	c := controlOnlyCluster()
	c.UID = "cell-uid"
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Kind: "Issuer", Name: subCAIssuerName}}
	return c
}

func caIssuer(secret string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}}}
	if secret != "" {
		u.Object["spec"] = map[string]any{"ca": map[string]any{"secretName": secret}}
	}
	u.SetGroupVersionKind(issuerGVK)
	u.SetNamespace(testNS)
	u.SetName(subCAIssuerName)
	return u
}

func (p *subCAPKI) caSecret() *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: subCASecretName, Namespace: testNS}, Data: map[string][]byte{
		corev1.TLSCertKey: []byte(certPEM(p.sub, p.root)), corev1.TLSPrivateKeyKey: p.keyPEM(), "ca.crt": []byte(certPEM(p.root)),
	}}
}

func readSecret(t *testing.T, cl client.Client, name string) *corev1.Secret {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

// The cell renews its own sub-CA, end to end: nothing while it has more
// than 60 days; a CSR on the same key with the same limits; a wait, told
// once; the signed certificate in the Issuer's Secret with the key and the
// rest of the chain kept; then nothing again.
func TestCellRenewsItsSubCA(t *testing.T) {
	ctx := context.Background()
	far := newSubCAPKI(t, 200*24*time.Hour)
	c := cellCluster()
	r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), far.caSecret())
	for range 3 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	if got := strings.Join(api.subCACalls, ","); got != "read" || gaugeValue(t, c) != float64(far.sub.NotAfter.Unix()) {
		t.Fatalf("200 days left: calls %s, gauge %v", got, gaugeValue(t, c))
	}
	r.Now = func() time.Time { return time.Now().Add(subCARead) }
	r.reconcileSubCARenewal(ctx, c, api)
	if got := strings.Join(api.subCACalls, ","); got != "read,read" || len(subCAEvents(r)) != 0 {
		t.Fatalf("200 days left, %s on: calls %s", subCARead, got)
	}

	p := newSubCAPKI(t, 30*24*time.Hour)
	r, api, cl = clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	r.reconcileSubCARenewal(ctx, c, api)
	if got := strings.Join(api.subCACalls, ","); got != "read,request" || api.subCA == nil {
		t.Fatalf("30 days left: calls %s", got)
	}
	csr, err := subcawire.ParseCSR(api.subCA.CSR)
	if err != nil {
		t.Fatal(err)
	}
	if err := subcawire.CheckRequest(csr, p.sub); err != nil {
		t.Fatalf("the CSR: %v", err)
	}
	var limits int
	for _, ext := range csr.Extensions {
		for _, id := range subCACopiedExtensions {
			if ext.Id.Equal(id) {
				limits++
			}
		}
	}
	if limits != 3 || string(csr.RawSubject) != string(p.sub.RawSubject) {
		t.Fatalf("the CSR asks for %d of the sub-CA's 3 limits, subject %q", limits, csr.Subject)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalRequested") {
		t.Fatalf("events = %v", ev)
	}

	// Pending: told once, however many passes.
	for range 3 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalWaits") {
		t.Fatalf("pending events = %v", ev)
	}
	if n := strings.Count(strings.Join(api.subCACalls, ","), "request"); n != 1 {
		t.Fatalf("%d requests", n)
	}

	issued := p.renew(nil)
	api.subCA.Certificate = certPEM(issued)
	// Near its end, the cell reads the renewal at most every
	// subCAReadNear: a pass within it still sees it pending.
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA.State() != subcawire.StateSigned {
		t.Fatal("installed before the cell read the renewal again")
	}
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	s := readSecret(t, cl, subCASecretName)
	chain, err := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
	if err != nil || len(chain) != 2 || !chain[0].Equal(issued) || !chain[1].Equal(p.root) {
		t.Fatalf("tls.crt = %d certs %v", len(chain), err)
	}
	if string(s.Data[corev1.TLSPrivateKeyKey]) != string(p.keyPEM()) && !samePublicKey(mustKey(t, s.Data[corev1.TLSPrivateKeyKey]), issued) {
		t.Fatal("the key changed")
	}
	if api.subCA.State() != subcawire.StateInstalled || gaugeValue(t, c) != float64(issued.NotAfter.Unix()) {
		t.Fatalf("after install: %s, gauge %v", api.subCA.State(), gaugeValue(t, c))
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewed") {
		t.Fatalf("install events = %v", ev)
	}
	calls := len(api.subCACalls)
	r.reconcileSubCARenewal(ctx, c, api)
	if len(api.subCACalls) != calls {
		t.Fatalf("a pass after the install called %v", api.subCACalls[calls:])
	}
}

func mustKey(t *testing.T, raw []byte) crypto.Signer {
	t.Helper()
	k, err := parsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// What the cell does with a signed renewal it would not install, or need
// not.
func TestCellInstallChecks(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		cert      func(p *subCAPKI) string
		secret    func(p *subCAPKI, s *corev1.Secret)
		installed bool
		changed   bool
		event     string
	}{
		{name: "no path length: a person installs it", cert: func(p *subCAPKI) string { return p.noPathLen() },
			event: "SubCARenewalRefused"},
		{name: "another name limit", cert: func(p *subCAPKI) string {
			return certPEM(p.renew(func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }))
		}, event: "SubCARenewalRefused"},
		{name: "the key in the Secret is another one", cert: func(p *subCAPKI) string { return certPEM(p.renew(nil)) },
			secret: func(_ *subCAPKI, s *corev1.Secret) {
				other := &subCAPKI{t: t, subKey: newECKey(t)}
				s.Data[corev1.TLSPrivateKeyKey] = other.keyPEM()
			}, event: "SubCARenewalRefused"},
		{name: "put in at an earlier pass", cert: func(p *subCAPKI) string { return certPEM(p.renew(nil)) },
			secret: func(p *subCAPKI, s *corev1.Secret) {
				issued, _ := subcawire.ParseChain(string(s.Data["signed"]))
				s.Data[corev1.TLSCertKey] = []byte(certPEM(issued[0], p.root))
			}, installed: true},
		// Signed by a clock a moment ahead: installed at a later pass, once
		// it has started, so no server is signed onto a CA not valid yet.
		{name: "starts in two minutes", cert: func(p *subCAPKI) string {
			return certPEM(p.renew(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(2 * time.Minute) }))
		}},
		{name: "a person renewed by hand: overtaken", cert: func(p *subCAPKI) string { return certPEM(p.renew(nil)) },
			secret: func(p *subCAPKI, s *corev1.Secret) {
				later := signCert(t, subCATmpl(7, 2*365*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
				s.Data[corev1.TLSCertKey] = []byte(certPEM(later, p.root))
			}, installed: true, event: "SubCARenewalOvertaken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newSubCAPKI(t, 30*24*time.Hour)
			c := cellCluster()
			rec := p.pending()
			rec.Certificate = tc.cert(p)
			s := p.caSecret()
			s.Data["signed"] = []byte(rec.Certificate)
			if tc.secret != nil {
				tc.secret(p, s)
			}
			delete(s.Data, "signed")
			before := string(s.Data[corev1.TLSCertKey])
			r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), s)
			api.subCA = rec
			r.reconcileSubCARenewal(ctx, c, api)
			if got := api.subCA.State() == subcawire.StateInstalled; got != tc.installed {
				t.Fatalf("installed = %v, calls %v", got, api.subCACalls)
			}
			if after := string(readSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]); (after != before) != tc.changed {
				t.Fatalf("the Secret changed: %v", after != before)
			}
			ev := subCAEvents(r)
			if tc.event == "" && len(ev) != 0 || tc.event != "" && (len(ev) != 1 || !strings.Contains(ev[0], tc.event)) {
				t.Fatalf("events = %v, want %s", ev, tc.event)
			}
		})
	}
}

// An open renewal and the certificate in the Issuer's Secret. The record's
// own current: installed. Its signed certificate (put in at an earlier
// pass): "installed" is said, nothing is asked. One a person made by hand
// on the same key, ending before the signed one: the signed one still goes
// in over it, near its end or far (ac1591b's probe on #2135), and a
// pending one waits for its signature. One on another key or from another
// CA (the CA moved): a new request, which replaces the record, once the
// sub-CA nears its end.
func TestCellRenewalForAnotherCertificate(t *testing.T) {
	ctx := context.Background()
	newKey := newECKey(t)
	type secretFn = func(p *subCAPKI, issued *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey)
	onKey := func(life time.Duration) secretFn {
		return func(p *subCAPKI, _ *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
			return signCert(t, subCATmpl(5, life, nil), p.root, &p.subKey.PublicKey, p.rootKey), nil
		}
	}
	otherKey := func(life time.Duration) secretFn {
		return func(p *subCAPKI, _ *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
			return signCert(t, subCATmpl(5, life, nil), p.root, &newKey.PublicKey, p.rootKey), newKey
		}
	}
	// Another root with the same name: only its key (the authority key
	// ID) tells it apart.
	otherCA := func(p *subCAPKI, _ *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
		other := newSubCAPKI(t, time.Hour)
		return signCert(t, subCATmpl(5, 20*24*time.Hour, nil), other.root, &p.subKey.PublicKey, other.rootKey), nil
	}
	for _, tc := range []struct {
		name     string
		signed   bool
		secret   secretFn
		keeps    bool
		calls    string
		state    string
		renewed  bool // the record is a new one, for the Secret's certificate
		installs bool // the signed certificate is in the Secret after
		event    string
	}{
		{name: "the record's current: installed", signed: true,
			calls: "read,installed", state: subcawire.StateInstalled, installs: true, event: "SubCARenewed"},
		{name: "its signed certificate: installed said, nothing asked", signed: true,
			secret: func(p *subCAPKI, issued *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) { return issued, nil },
			calls:  "read,installed", state: subcawire.StateInstalled, installs: true},
		{name: "made by hand on the key, near its end: the signed one goes in", signed: true, secret: onKey(20 * 24 * time.Hour),
			calls: "read,installed", state: subcawire.StateInstalled, installs: true, event: "SubCARenewed"},
		{name: "made by hand on the key, far from its end: the signed one goes in", signed: true, secret: onKey(200 * 24 * time.Hour),
			calls: "read,installed", state: subcawire.StateInstalled, installs: true, event: "SubCARenewed"},
		{name: "made by hand on the key while pending: waits", secret: onKey(20 * 24 * time.Hour),
			calls: "read", state: subcawire.StatePending, event: "SubCARenewalWaits"},
		{name: "another key: asked again, on that key", signed: true, secret: otherKey(20 * 24 * time.Hour),
			calls: "read,request", state: subcawire.StatePending, renewed: true, event: "SubCARenewalRequested"},
		{name: "another key while pending: asked again", secret: otherKey(20 * 24 * time.Hour),
			calls: "read,request", state: subcawire.StatePending, renewed: true, event: "SubCARenewalRequested"},
		{name: "another CA on the key: asked again", signed: true, secret: otherCA,
			calls: "read,request", state: subcawire.StatePending, renewed: true, event: "SubCARenewalRequested"},
		{name: "another key far from its end: told, not asked", signed: true, secret: otherKey(200 * 24 * time.Hour),
			calls: "read", state: subcawire.StateSigned, event: "SubCARenewalMoved"},
		{name: "another key, a server on an older build: kept", signed: true, keeps: true, secret: otherKey(20 * 24 * time.Hour),
			calls: "read,request", state: subcawire.StateSigned, event: "SubCARenewalByHand"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newSubCAPKI(t, 30*24*time.Hour)
			c := cellCluster()
			issued := p.renew(nil)
			rec := p.pending()
			if tc.signed {
				rec.Certificate = certPEM(issued)
			}
			s := p.caSecret()
			inSecret := p.sub
			if tc.secret != nil {
				var key *ecdsa.PrivateKey
				inSecret, key = tc.secret(p, issued)
				s.Data[corev1.TLSCertKey] = []byte(certPEM(inSecret, p.root))
				if key != nil {
					s.Data[corev1.TLSPrivateKeyKey] = (&subCAPKI{t: t, subKey: key}).keyPEM()
				}
			}
			r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), s)
			api.subCA, api.subCAKeeps = rec, tc.keeps
			r.reconcileSubCARenewal(ctx, c, api)
			if got := strings.Join(api.subCACalls, ","); got != tc.calls || api.subCA.State() != tc.state {
				t.Fatalf("calls %s, %s; want %s, %s", got, api.subCA.State(), tc.calls, tc.state)
			}
			if (api.subCA.ID != rec.ID) != tc.renewed {
				t.Fatalf("a new renewal: %v", api.subCA.ID != rec.ID)
			}
			if tc.renewed {
				current, err := subcawire.ParseChain(api.subCA.Current)
				if err != nil || !current[0].Equal(inSecret) {
					t.Fatalf("the new renewal is for %v (%v), not the Secret's certificate", current, err)
				}
				csr, err := subcawire.ParseCSR(api.subCA.CSR)
				if err != nil || subcawire.CheckRequest(csr, inSecret) != nil {
					t.Fatalf("the CSR is not on the Secret's key: %v", err)
				}
			}
			after := readSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]
			if tc.installs {
				// The signed certificate first, the rest of the chain kept.
				got, err := subcawire.ParseChain(string(after))
				if err != nil || len(got) != 2 || !got[0].Equal(issued) || !got[1].Equal(p.root) {
					t.Fatalf("the Secret does not hold the signed certificate and the root (%v)", err)
				}
			} else if string(after) != string(s.Data[corev1.TLSCertKey]) {
				t.Fatal("the Secret changed")
			}
			ev := subCAEvents(r)
			if tc.event == "" && len(ev) != 0 || tc.event != "" && (len(ev) != 1 || !strings.Contains(ev[0], tc.event)) {
				t.Fatalf("events = %v, want %s", ev, tc.event)
			}
			// Told once.
			r.reconcileSubCARenewal(ctx, c, api)
			for _, e := range subCAEvents(r) {
				if tc.event != "" && strings.Contains(e, tc.event) {
					t.Fatalf("told again: %v", e)
				}
			}
		})
	}
}

// The operator stops between putting the signed certificate in the
// Secret and saying "installed". Started again, with nothing in memory, it
// says "installed" and asks for no new renewal: the Secret's certificate is
// the renewal's own, not another CA's.
func TestCellInstallAfterARestart(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := cellCluster()
	issued := p.renew(nil)
	rec := p.pending()
	rec.Certificate = certPEM(issued)
	r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	api.subCA = rec
	api.subCAInstalledErr = errors.New("the operator stopped")
	r.reconcileSubCARenewal(ctx, c, api)
	chain, err := subcawire.ParseChain(string(readSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]))
	if err != nil || !chain[0].Equal(issued) || api.subCA.State() != subcawire.StateSigned {
		t.Fatalf("before the stop: the Secret holds the new certificate %v, the record %s", err == nil && chain[0].Equal(issued), api.subCA.State())
	}

	api.subCAInstalledErr, api.subCACalls = nil, nil
	restarted := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	for range 2 {
		restarted.reconcileSubCARenewal(ctx, c, api)
	}
	if got := strings.Join(api.subCACalls, ","); got != "read,installed" || api.subCA.ID != rec.ID || api.subCA.State() != subcawire.StateInstalled {
		t.Fatalf("after the restart: calls %s, record %s %s", got, short(api.subCA.ID), api.subCA.State())
	}
	if ev := subCAEvents(restarted); len(ev) != 0 {
		t.Fatalf("events = %v", ev)
	}
}

// What the cell cannot renew, it says once, and it never fails the pass.
func TestCellSubCAByHandAndQuiet(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	badKey := p.caSecret()
	badKey.Data[corev1.TLSPrivateKeyKey] = []byte("junk")
	badCrt := p.caSecret()
	badCrt.Data[corev1.TLSCertKey] = []byte("junk")
	for _, tc := range []struct {
		name    string
		cluster func(*v1.AerolCluster)
		objs    []client.Object
		apiErr  error
		event   string
		calls   string
	}{
		{name: "a ClusterIssuer", cluster: func(c *v1.AerolCluster) { c.Spec.Security.ExternalCA.IssuerRef.Kind = "ClusterIssuer" }, event: "SubCARenewalByHand"},
		{name: "not a CA issuer", objs: []client.Object{caIssuer("")}, event: "SubCARenewalByHand"},
		{name: "no Issuer", objs: nil},
		{name: "no Secret", objs: []client.Object{caIssuer(subCASecretName)}},
		{name: "a broken tls.crt", objs: []client.Object{caIssuer(subCASecretName), badCrt}, event: "SubCARenewalRefused"},
		{name: "a broken tls.key", objs: []client.Object{caIssuer(subCASecretName), badKey}, event: "SubCARenewalRefused", calls: "read"},
		{name: "a cell from before the routes", objs: []client.Object{caIssuer(subCASecretName), p.caSecret()}, apiErr: &aerolapi.Error{Status: http.StatusNotFound}, calls: "read"},
		{name: "a cell below the version", objs: []client.Object{caIssuer(subCASecretName), p.caSecret()},
			apiErr: &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeClusterVersion}, calls: "read"},
		{name: "the cell refuses", objs: []client.Object{caIssuer(subCASecretName), p.caSecret()},
			apiErr: &aerolapi.Error{Status: http.StatusUnprocessableEntity, Code: subcawire.ErrCodeRefused}, calls: "read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			if tc.cluster != nil {
				tc.cluster(c)
			}
			r, api, _ := clusterRig(t, c, tc.objs...)
			api.subCAErr = tc.apiErr
			for range 2 {
				r.reconcileSubCARenewal(ctx, c, api)
			}
			ev := subCAEvents(r)
			if tc.event == "" && len(ev) != 0 || tc.event != "" && (len(ev) != 1 || !strings.Contains(ev[0], tc.event)) {
				t.Fatalf("events = %v, want one %s", ev, tc.event)
			}
			if got := strings.Join(api.subCACalls, ","); tc.calls != "" && !strings.HasPrefix(got, tc.calls) || tc.calls == "" && got != "" {
				t.Fatalf("calls = %s", got)
			}
		})
	}
	// The cell refusing the request is told; the request is not.
	c := cellCluster()
	r, api, _ := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	api.subCAErr = nil
	r.reconcileSubCARenewal(ctx, c, &refusingAPI{fakeAPI: api})
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalRefused") {
		t.Fatalf("a refused request: %v", ev)
	}
}

// refusingAPI refuses every renewal request with sub_ca_refused.
type refusingAPI struct{ *fakeAPI }

func (a *refusingAPI) RequestSubCARenewal(context.Context, subcawire.RequestBody) (subcawire.Renewal, error) {
	return subcawire.Renewal{}, &aerolapi.Error{Status: http.StatusUnprocessableEntity, Code: subcawire.ErrCodeRefused, Reason: "no"}
}

// A deleted cluster, or one being deleted, drops its sub-CA date: left
// behind, it would page at 30 days for a cell that is gone.
func TestSubCAGaugeGoesWithTheCluster(t *testing.T) {
	present := func() bool {
		ch := make(chan prometheus.Metric, 64)
		subCANotAfter.Collect(ch)
		close(ch)
		for m := range ch {
			var d dto.Metric
			if err := m.Write(&d); err != nil {
				t.Fatal(err)
			}
			for _, l := range d.GetLabel() {
				if l.GetName() == "aerolcluster" && l.GetValue() == "prod" {
					return true
				}
			}
		}
		return false
	}
	prodName := types.NamespacedName{Namespace: testNS, Name: "prod"}
	subCANotAfter.WithLabelValues(testNS, "prod").Set(1)
	r, _, _ := clusterRig(t, cellCluster())
	if err := r.Client.Delete(context.Background(), cellCluster()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: prodName}); err != nil || present() {
		t.Fatalf("a deleted cluster kept its date (%v)", err)
	}
	subCANotAfter.WithLabelValues(testNS, "prod").Set(1)
	now := metav1.Now()
	dying := bootstrapped(cellCluster())
	dying.DeletionTimestamp, dying.Finalizers = &now, []string{"test"}
	r, _, _ = clusterRig(t, dying)
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: prodName}); err != nil || present() {
		t.Fatalf("a cluster being deleted kept its date (%v)", err)
	}
}

// The renewal's memory of a cluster goes with it, a cluster made again
// under the same name starts with none, and a node Certificate asked more
// than subCAReissue ago is dropped at the next pass.
func TestSubCAMemoryGoesWithTheCluster(t *testing.T) {
	ctx := context.Background()
	prodName := types.NamespacedName{Namespace: testNS, Name: "prod"}
	fill := func(r *ClusterReconciler, c *v1.AerolCluster) {
		r.subCAEvent(c, "k", corev1.EventTypeNormal, "R", "m")
		r.rememberSubCA(c, &subcawire.Renewal{ID: "a"})
		r.subCAMu.Lock()
		r.subCAMemoryLocked(c).reissued = map[string]time.Time{"prod-server-0": r.now()}
		r.subCAMu.Unlock()
	}

	// Deleted: Reconcile sees it gone, or being deleted.
	c := cellCluster()
	r, _, _ := clusterRig(t, c)
	fill(r, c)
	if err := r.Client.Delete(ctx, cellCluster()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: prodName}); err != nil || len(r.subCAMem) != 0 {
		t.Fatalf("a deleted cluster kept its memory: %v %v", r.subCAMem, err)
	}
	now := metav1.Now()
	dying := bootstrapped(cellCluster())
	dying.DeletionTimestamp, dying.Finalizers = &now, []string{"test"}
	r, _, _ = clusterRig(t, dying)
	fill(r, dying)
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: prodName}); err != nil || len(r.subCAMem) != 0 {
		t.Fatalf("a cluster being deleted kept its memory: %v %v", r.subCAMem, err)
	}

	// Made again under the same name: the old memory does not count.
	r, _, _ = clusterRig(t, c)
	fill(r, c)
	again := c.DeepCopy()
	again.UID = c.UID + "-again"
	r.subCAEvent(again, "k", corev1.EventTypeNormal, "R", "m")
	if ev := subCAEvents(r); len(ev) != 2 {
		t.Fatalf("the cluster made again was not told: %v", ev)
	}
	r.subCAMu.Lock()
	m := r.subCAMem[prodName]
	r.subCAMu.Unlock()
	if m.uid != again.UID || m.fetched != nil || m.reissued != nil {
		t.Fatalf("the cluster made again got the old memory: %+v", m)
	}

	// A node asked long ago (it left) is dropped at the next pass; one
	// asked within subCAReissue stays.
	p := newSubCAPKI(t, 30*24*time.Hour)
	r, _, _ = clusterRig(t, c)
	r.subCAMu.Lock()
	r.subCAMemoryLocked(c).reissued = map[string]time.Time{"gone": r.now().Add(-subCAReissue), "recent": r.now().Add(-time.Minute)}
	r.subCAMu.Unlock()
	r.reissueNodeCerts(ctx, c, p.sub, nil)
	r.subCAMu.Lock()
	left := r.subCAMemoryLocked(c).reissued
	r.subCAMu.Unlock()
	if _, ok := left["gone"]; ok || len(left) != 1 {
		t.Fatalf("after a pass the memory holds %v", left)
	}
}

// nodeCertSecret is node's certificate Secret as cert-manager's CA issuer
// writes it: the leaf, then the CA that signed it.
func nodeCertSecret(t *testing.T, node string, ca *x509.Certificate, caKey crypto.Signer) *corev1.Secret {
	k := newECKey(t)
	leaf := signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: node}, DNSNames: []string{"aerolvm-cluster-node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}, ca, &k.PublicKey, caKey)
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: NodeCert(node), Namespace: testNS,
		Labels: map[string]string{LabelName: "aerolvm", LabelCluster: "prod", LabelNode: node, LabelManagedBy: "aerolvm-operator"}},
		Data: map[string][]byte{corev1.TLSCertKey: []byte(certPEM(leaf, ca))}}
}

func nodeCertObject(node string, conds ...any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}, "status": map[string]any{"conditions": conds}}}
	u.SetGroupVersionKind(certificateGVK)
	u.SetNamespace(testNS)
	u.SetName(NodeCert(node))
	u.SetGeneration(4)
	return u
}

func issuing(t *testing.T, cl client.Client, node string) (status, reason string) {
	t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(certificateGVK)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: NodeCert(node)}, u); err != nil {
		t.Fatal(err)
	}
	status, reason, _ = crCondition(u, "Issuing")
	return status, reason
}

// Once the sub-CA is renewed, each server certificate that still carries
// the old copy is signed again: the nodes check the chain a peer sends,
// so the old copy would fail the server when it runs out. One already
// issuing, one on the new copy, one whose Certificate is gone, and one of
// another cluster are left alone; a failed one is asked again an hour on.
func TestCellReissuesNodeCertsOnTheOldCopy(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	issued := p.renew(nil)
	issuerSecret := p.caSecret()
	issuerSecret.Data[corev1.TLSCertKey] = []byte(certPEM(issued, p.root))
	other := nodeCertSecret(t, "other-server-0", p.sub, p.subKey)
	other.Labels[LabelCluster] = "other"
	c := cellCluster()
	// cert-manager's Certificate has a status subresource: an update of the
	// whole object leaves the status as it was.
	withStatus := &unstructured.Unstructured{}
	withStatus.SetGroupVersionKind(certificateGVK)
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(withStatus).WithObjects(c, caIssuer(subCASecretName), issuerSecret,
		nodeCertSecret(t, "prod-server-0", p.sub, p.subKey), nodeCertObject("prod-server-0", cond("Ready", "True", "Ready")),
		nodeCertSecret(t, "prod-server-1", p.sub, p.subKey), nodeCertObject("prod-server-1", cond("Issuing", "True", "Renewing")),
		nodeCertSecret(t, "prod-server-2", issued, p.subKey), nodeCertObject("prod-server-2"),
		nodeCertSecret(t, "prod-server-3", p.sub, p.subKey),
		other, nodeCertObject("other-server-0")).Build()
	api := newFakeAPI()
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
	r.reconcileSubCARenewal(ctx, c, api)
	if st, reason := issuing(t, cl, "prod-server-0"); st != "True" || reason != "ManuallyTriggered" {
		t.Fatalf("prod-server-0: Issuing %s %s", st, reason)
	}
	if st, reason := issuing(t, cl, "prod-server-1"); reason != "Renewing" {
		t.Fatalf("prod-server-1 was asked again: %s %s", st, reason)
	}
	for _, n := range []string{"prod-server-2", "other-server-0"} {
		if st, _ := issuing(t, cl, n); st != "" {
			t.Fatalf("%s was asked", n)
		}
	}
	ev := subCAEvents(r)
	if len(ev) != 1 || !strings.Contains(ev[0], "SubCANodeCertsReissued") || !strings.Contains(ev[0], "prod-server-0-cert") || strings.Contains(ev[0], "prod-server-1") {
		t.Fatalf("events = %v", ev)
	}

	// cert-manager failed it: asked again only an hour on.
	u := nodeCertObject("prod-server-0", cond("Issuing", "False", "Failed"))
	cur := &unstructured.Unstructured{}
	cur.SetGroupVersionKind(certificateGVK)
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: u.GetName()}, cur); err != nil {
		t.Fatal(err)
	}
	u.SetResourceVersion(cur.GetResourceVersion())
	if err := cl.Status().Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	r.reconcileSubCARenewal(ctx, c, api)
	if st, _ := issuing(t, cl, "prod-server-0"); st != "False" || len(subCAEvents(r)) != 0 {
		t.Fatal("asked again within the hour")
	}
	r.Now = func() time.Time { return time.Now().Add(subCAReissue) }
	r.reconcileSubCARenewal(ctx, c, api)
	if st, _ := issuing(t, cl, "prod-server-0"); st != "True" {
		t.Fatal("not asked again an hour on")
	}
}

// What the re-issue cannot do, it logs; the renewal goes on.
func TestReissueFailures(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	issued := p.renew(nil)
	c := cellCluster()
	listErr := errors.New("list refused")
	r := &ClusterReconciler{Client: newFakeClientWith(t, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error { return listErr },
	}), Recorder: record.NewFakeRecorder(10), Now: time.Now}
	r.reissueNodeCerts(ctx, c, issued, nil)
	// The same list refused: no date for the gauge, and the customer's
	// side signs nothing, with no root to check against.
	if _, ok := r.nodeSubCAEnds(ctx, c); ok {
		t.Fatal("a date from a refused list")
	}
	api := newFakeAPI()
	api.subCA = p.pending()
	if err := r.signRemoteSubCA(ctx, customerCluster(p), api); !errors.Is(err, listErr) {
		t.Fatalf("the customer's side with a refused list = %v", err)
	}
	cl := newFakeClientWith(t, interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return errors.New("status refused")
		},
	}, nodeCertSecret(t, "prod-server-0", p.sub, p.subKey), nodeCertObject("prod-server-0"))
	r = &ClusterReconciler{Client: cl, Recorder: record.NewFakeRecorder(10), Now: time.Now}
	r.reissueNodeCerts(ctx, c, issued, nil)
	if len(subCAEvents(r)) != 0 || reissuedCount(r) != 0 {
		t.Fatal("a refused status update counted as asked")
	}
	getErr := newFakeClientWith(t, interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return errors.New("get refused")
		},
	})
	r = &ClusterReconciler{Client: getErr, Now: time.Now}
	if ok, err := r.reissue(ctx, c, c.Namespace, "x"); ok || err == nil {
		t.Fatal("a refused read")
	}
}

func TestParsePrivateKey(t *testing.T) {
	p := newSubCAPKI(t, time.Hour)
	ec, err := x509.MarshalECPrivateKey(p.subKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"PKCS#8", p.keyPEM(), true},
		{"SEC 1", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec}), true},
		{"not PEM", []byte("x"), false},
		{"not a key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), false},
	} {
		if _, err := parsePrivateKey(tc.raw); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if short("abc") != "abc" {
		t.Fatal("short")
	}
}

// --- the customer's half ---

func customerCluster(p *subCAPKI) *v1.AerolCluster {
	c := remoteCluster()
	c.UID = "customer-uid"
	c.Annotations = nil
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{
		IssuerRef: v1.IssuerRef{Kind: "Issuer", Name: "bank-nodes"},
		RolePins:  &v1.RolePinsSpec{Orchestrator: []string{subcawire.KeyHash(p.sub.RawSubjectPublicKeyInfo)}, DataPlane: []string{"sha256:" + strings.Repeat("0", 64)}},
	}
	return c
}

// customerNode is a gateway's certificate Secret on the customer's side:
// its issuer wrote ca as ca.crt, the trust the operator checks the cell's
// certificates against.
func customerNode(t *testing.T, p *subCAPKI, c *v1.AerolCluster, ca ...*x509.Certificate) *corev1.Secret {
	s := nodeCertSecret(t, c.Name+"-gateway-0", p.root, p.rootKey)
	s.Labels[LabelCluster] = c.Name
	if len(ca) == 0 {
		ca = []*x509.Certificate{p.root}
	}
	s.Data["ca.crt"] = []byte(certPEM(ca...))
	return s
}

// customerRig is a customer's cluster whose gateway trusts p's root.
func customerRig(t *testing.T, p *subCAPKI, c *v1.AerolCluster, objs ...client.Object) (*ClusterReconciler, *fakeAPI, client.Client) {
	return clusterRig(t, c, append(objs, customerNode(t, p, c))...)
}

// With no sub-CA issuer, a person signs: the CSR and the current
// certificate in the Secret, a Warning told once, then the certificate
// the person put there, checked and handed in.
func TestCustomerSignsByHand(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := customerCluster(p)
	r, api, cl := customerRig(t, p, c)
	api.subCA = p.pending()
	for range 2 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	s := readSecret(t, cl, SubCARenewalSecret(c.Name))
	if string(s.Data[subCAKeyID]) != api.subCA.ID || string(s.Data[subCAKeyCSR]) != api.subCA.CSR || string(s.Data[subCAKeyCurrent]) != api.subCA.Current {
		t.Fatalf("the Secret = %v", s.Data)
	}
	// Option A: the person is told to sign with no name limits.
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalNeedsSigning") || !strings.Contains(ev[0], "subCAIssuerRef is not set") || !strings.Contains(ev[0], "and no name limits") {
		t.Fatalf("events = %v", ev)
	}
	if got := strings.Join(api.subCACalls, ","); got != "read" {
		t.Fatalf("calls = %s: one read in %s", got, subCARead)
	}
	if gaugeValue(t, c) != float64(p.sub.NotAfter.Unix()) {
		t.Fatal("the gauge does not show the current sub-CA")
	}

	// A certificate that is too wide is refused, told once per content.
	s.Data[subCAKeySigned] = []byte(p.noPathLen())
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalRefused") || !strings.Contains(ev[0], "longer path") {
		t.Fatalf("too wide: %v", ev)
	}
	if api.subCA.State() != subcawire.StatePending {
		t.Fatal("a too-wide certificate was handed in")
	}

	good := certPEM(p.renew(nil))
	s = readSecret(t, cl, SubCARenewalSecret(c.Name))
	s.Data[subCAKeySigned] = []byte(good)
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA.State() != subcawire.StateSigned || api.subCA.Certificate != good {
		t.Fatalf("after signing: %+v", api.subCA)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalSigned") {
		t.Fatalf("signed events = %v", ev)
	}
	calls := len(api.subCACalls)
	r.reconcileSubCARenewal(ctx, c, api)
	if len(api.subCACalls) != calls {
		t.Fatalf("a signed renewal called %v", api.subCACalls[calls:])
	}

	// The next renewal reuses the Secret: its CSR, no certificate.
	next := newSubCAPKI(t, 30*24*time.Hour)
	next.rootKey, next.root, next.subKey = p.rootKey, p.root, p.subKey
	next.sub = signCert(t, subCATmpl(8, 20*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	api.subCA = next.pending()
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	s = readSecret(t, cl, SubCARenewalSecret(c.Name))
	if string(s.Data[subCAKeyID]) != api.subCA.ID || len(s.Data[subCAKeySigned]) != 0 {
		t.Fatalf("the next renewal's Secret = %v", s.Data)
	}
}

func certificateRequests(t *testing.T, cl client.Client) []unstructured.Unstructured {
	t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(certificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
	if err := cl.List(context.Background(), list, client.InNamespace(testNS)); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func setCR(t *testing.T, cl client.Client, cr *unstructured.Unstructured, conds []any, cert string) {
	t.Helper()
	_ = unstructured.SetNestedSlice(cr.Object, conds, "status", "conditions")
	if cert != "" {
		_ = unstructured.SetNestedField(cr.Object, base64.StdEncoding.EncodeToString([]byte(cert)), "status", "certificate")
	}
	if err := cl.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
}

func cond(typ, status, reason string) map[string]any {
	return map[string]any{"type": typ, "status": status, "reason": reason, "message": typ + " " + reason}
}

// With a sub-CA issuer: one CertificateRequest per CSR; an approval wait
// told once; a ready certificate checked and handed in.
func TestCustomerSignsThroughTheIssuer(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := customerCluster(p)
	c.Spec.Orchestrator.Remote.SubCAIssuerRef = &v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-root"}
	r, api, cl := customerRig(t, p, c)
	api.subCA = p.pending()
	for range 3 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	crs := certificateRequests(t, cl)
	if len(crs) != 1 {
		t.Fatalf("%d CertificateRequests", len(crs))
	}
	cr := &crs[0]
	isCA, _, _ := unstructured.NestedBool(cr.Object, "spec", "isCA")
	dur, _, _ := unstructured.NestedString(cr.Object, "spec", "duration")
	req, _, _ := unstructured.NestedString(cr.Object, "spec", "request")
	kind, _, _ := unstructured.NestedString(cr.Object, "spec", "issuerRef", "kind")
	// The current sub-CA's own usages: cert-manager refuses a request
	// whose usages are not the ones its CSR carries.
	usages, _, _ := unstructured.NestedStringSlice(cr.Object, "spec", "usages")
	if strings.Join(usages, ",") != "cert sign,crl sign" {
		t.Fatalf("usages = %v", usages)
	}
	if raw, _ := base64.StdEncoding.DecodeString(req); !isCA || dur != "8760h0m0s" || string(raw) != api.subCA.CSR || kind != "ClusterIssuer" ||
		cr.GetLabels()[LabelSubCARenewal] != api.subCA.ID[:32] || cr.GetAnnotations()[annotationSubCARenewal] != api.subCA.ID || len(cr.GetOwnerReferences()) != 1 {
		t.Fatalf("the CertificateRequest = %v", cr.Object)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalWaits") || !strings.Contains(ev[0], "cmctl approve") {
		t.Fatalf("waits: %v", ev)
	}

	// Approved, issuing: quiet. Ready: checked and handed in.
	setCR(t, cl, cr, []any{cond("Approved", "True", "policy")}, "")
	r.reconcileSubCARenewal(ctx, c, api)
	if ev := subCAEvents(r); len(ev) != 0 || api.subCA.State() != subcawire.StatePending {
		t.Fatalf("issuing: %v %s", ev, api.subCA.State())
	}
	good := certPEM(p.renew(nil))
	cr = &certificateRequests(t, cl)[0]
	setCR(t, cl, cr, []any{cond("Approved", "True", "policy"), cond("Ready", "True", "Issued")}, good)
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA.State() != subcawire.StateSigned || api.subCA.Certificate != good {
		t.Fatalf("after issue: %+v", api.subCA)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalSigned") || !strings.Contains(ev[0], "issuer bank-root") {
		t.Fatalf("signed: %v", ev)
	}
}

// What the issuer answers that a person must finish: the Secret and the
// Warning say why.
func TestCustomerIssuerFallsBackToAPerson(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		conds []any
		cert  func(p *subCAPKI) string
		why   string
	}{
		{"denied", []any{cond("Denied", "True", "policy")}, nil, "was denied"},
		{"failed", []any{cond("Approved", "True", "policy"), cond("Ready", "False", "Failed")}, nil, "failed"},
		{"invalid", []any{cond("InvalidRequest", "True", "bad")}, nil, "is invalid"},
		{"no path length (cert-manager's CA issuer)", []any{cond("Approved", "True", "policy"), cond("Ready", "True", "Issued")},
			func(p *subCAPKI) string { return p.noPathLen() }, "longer path"},
		{"not PEM", []any{cond("Approved", "True", "policy"), cond("Ready", "True", "Issued")}, func(*subCAPKI) string { return "junk" }, "not PEM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newSubCAPKI(t, 30*24*time.Hour)
			c := customerCluster(p)
			c.Spec.Orchestrator.Remote.SubCAIssuerRef = &v1.IssuerRef{Kind: "Issuer", Name: "bank-root"}
			r, api, cl := customerRig(t, p, c)
			api.subCA = p.pending()
			r.reconcileSubCARenewal(ctx, c, api)
			subCAEvents(r)
			cert := ""
			if tc.cert != nil {
				cert = tc.cert(p)
			}
			setCR(t, cl, &certificateRequests(t, cl)[0], tc.conds, cert)
			r.reconcileSubCARenewal(ctx, c, api)
			ev := subCAEvents(r)
			if len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalNeedsSigning") || !strings.Contains(ev[0], tc.why) {
				t.Fatalf("events = %v, want %q", ev, tc.why)
			}
			if s := readSecret(t, cl, SubCARenewalSecret(c.Name)); string(s.Data[subCAKeyID]) != api.subCA.ID {
				t.Fatalf("no Secret for the person: %v", s.Data)
			}
			if api.subCA.State() != subcawire.StatePending || len(certificateRequests(t, cl)) != 1 {
				t.Fatal("handed in, or asked again")
			}
		})
	}
}

// What the customer's operator never signs, and what it leaves alone.
func TestCustomerRefusesOrWaits(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	otherKey := newECKey(t)
	for i, tc := range []struct {
		name  string
		rec   func() *subcawire.Renewal
		pins  []string
		event string
		gauge time.Time
	}{
		{name: "a key not on the pins", rec: p.pending, pins: []string{"sha256:" + strings.Repeat("1", 64)}, event: "not on security.externalCA.rolePins.orchestrator", gauge: p.sub.NotAfter},
		{name: "a CSR on another key than the current one", rec: func() *subcawire.Renewal {
			rec := p.pending()
			csr, _ := renewalCSR(p.sub, otherKey)
			parsed, _ := subcawire.ParseCSR(csr)
			rec.CSR, rec.ID = csr, subcawire.RenewalID(parsed, p.sub)
			return rec
		}, event: "not on the current sub-CA's key", gauge: p.sub.NotAfter},
		{name: "an ID that is not the CSR's", rec: func() *subcawire.Renewal { rec := p.pending(); rec.ID = strings.Repeat("a", 64); return rec }},
		{name: "signed: the cell installs it", rec: func() *subcawire.Renewal { rec := p.pending(); rec.Certificate = certPEM(p.renew(nil)); return rec }, gauge: p.sub.NotAfter},
		{name: "installed", rec: func() *subcawire.Renewal {
			rec := p.pending()
			rec.Certificate, rec.InstalledAt = certPEM(p.sub), 3
			return rec
		}, gauge: p.sub.NotAfter},
		{name: "none", rec: func() *subcawire.Renewal { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := customerCluster(p)
			c.Name, c.UID = fmt.Sprintf("prod-%d", i), types.UID(fmt.Sprintf("uid-%d", i))
			if tc.pins != nil {
				c.Spec.Security.ExternalCA.RolePins.Orchestrator = tc.pins
			}
			r, api, cl := customerRig(t, p, c)
			api.subCA = tc.rec()
			r.reconcileSubCARenewal(ctx, c, api)
			ev := subCAEvents(r)
			if tc.event == "" && len(ev) != 0 || tc.event != "" && (len(ev) != 1 || !strings.Contains(ev[0], tc.event)) {
				t.Fatalf("events = %v, want %q", ev, tc.event)
			}
			if !tc.gauge.IsZero() && gaugeValue(t, c) != float64(tc.gauge.Unix()) {
				t.Fatalf("gauge = %v", gaugeValue(t, c))
			}
			var s corev1.Secret
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: SubCARenewalSecret(c.Name)}, &s); err == nil {
				t.Fatal("a Secret for a person")
			}
			if strings.Contains(strings.Join(api.subCACalls, ","), "sign") {
				t.Fatal("handed in")
			}
		})
	}
	// A cell from before the routes, and one with no pins or no external CA:
	// nothing, and no error.
	c := customerCluster(p)
	r, api, _ := customerRig(t, p, c)
	api.subCAErr = &aerolapi.Error{Status: http.StatusNotFound}
	r.reconcileSubCARenewal(ctx, c, api)
	c.Spec.Security.ExternalCA.RolePins = nil
	r.reconcileSubCARenewal(ctx, c, api)
	c.Spec.Security.ExternalCA = nil
	r.reconcileSubCARenewal(ctx, c, api)
	if len(api.subCACalls) != 1 || len(subCAEvents(r)) != 0 {
		t.Fatalf("calls %v", api.subCACalls)
	}
}

// The cell refusing what the customer hands in is told once.
func TestCustomerPostRefused(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := customerCluster(p)
	r, api, cl := customerRig(t, p, c)
	api.subCA = p.pending()
	r.reconcileSubCARenewal(ctx, c, api)
	subCAEvents(r)
	s := readSecret(t, cl, SubCARenewalSecret(c.Name))
	s.Data[subCAKeySigned] = []byte(certPEM(p.renew(nil)))
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	ref := &refusingSign{fakeAPI: api}
	for range 2 {
		r.reconcileSubCARenewal(ctx, c, ref)
	}
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "the cell refused the certificate") {
		t.Fatalf("events = %v", ev)
	}
	ref.err = &aerolapi.Error{Status: http.StatusBadGateway}
	r.reconcileSubCARenewal(ctx, c, ref) // logged, not an event
	if ev := subCAEvents(r); len(ev) != 0 {
		t.Fatalf("a failed post made events %v", ev)
	}
}

type refusingSign struct {
	*fakeAPI
	err error
}

func (a *refusingSign) SignSubCARenewal(context.Context, subcawire.CertificateBody) (subcawire.Renewal, error) {
	if a.err != nil {
		return subcawire.Renewal{}, a.err
	}
	return subcawire.Renewal{}, &aerolapi.Error{Status: http.StatusUnprocessableEntity, Code: subcawire.ErrCodeRefused, Reason: "no"}
}

// wide drops the path length and the name limits.
func wide(c *x509.Certificate) {
	c.MaxPathLenZero = false
	c.PermittedDNSDomains = nil
}

// The customer's operator takes nothing from the cell on its word: the
// current sub-CA must chain to the root its own nodes trust, through no CA
// on the sub-CA's own key, or nothing is signed, on either path.
func TestCustomerChecksTheCurrentAgainstItsRoot(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{"issuer", "by-hand"} {
		for _, tc := range []struct {
			name  string
			rec   func(p *subCAPKI) *subcawire.Renewal
			nodes func(p *subCAPKI, c *v1.AerolCluster) []client.Object
			event string
		}{
			// A certificate the cell made itself on the sub-CA key, with no
			// limits, naming the root as its issuer (its name and key ID).
			{name: "a current the cell made itself", rec: func(p *subCAPKI) *subcawire.Renewal {
				fakeRoot := &x509.Certificate{RawSubject: p.root.RawSubject, SubjectKeyId: p.root.SubjectKeyId}
				return renewalOf(t, signCert(t, subCATmpl(9, 30*24*time.Hour, wide), fakeRoot, &p.subKey.PublicKey, p.subKey), p.subKey)
			}, event: "does not chain to your root"},
			// A node that trusts the sub-CA itself: a wide certificate the
			// sub-CA key signed for itself, under another name (Go's own
			// check drops a parent with the same name and key), chains to
			// that, and only to that.
			{name: "a node that trusts the sub-CA itself", rec: func(p *subCAPKI) *subcawire.Renewal {
				self := signCert(t, subCATmpl(9, 30*24*time.Hour, func(c *x509.Certificate) {
					wide(c)
					c.Subject.CommonName = "self-made"
				}), p.sub, &p.subKey.PublicKey, p.subKey)
				return renewalOf(t, self, p.subKey)
			}, nodes: func(p *subCAPKI, c *v1.AerolCluster) []client.Object {
				return []client.Object{customerNode(t, p, c, p.sub)}
			}, event: "chains only to a CA on its own key"},
			// Two steps up to a CA on its own key: a sub-CA with no path
			// length (cert-manager's CA issuer sets none) signs a CA on
			// another key, and that signs a wide certificate on the sub-CA
			// key. The CA right above is on another key; only the one
			// above it is on the sub-CA's, so a check of the next CA alone
			// would let it through.
			{name: "two steps up to a CA on its own key", rec: func(p *subCAPKI) *subcawire.Renewal {
				p.sub = signCert(t, subCATmpl(2, 30*24*time.Hour, func(c *x509.Certificate) { c.MaxPathLenZero = false }), p.root, &p.subKey.PublicKey, p.rootKey)
				k2 := newECKey(t)
				between := signCert(t, &x509.Certificate{
					SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "between"},
					NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 24 * time.Hour),
					IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				}, p.sub, &k2.PublicKey, p.subKey)
				self := signCert(t, subCATmpl(9, 20*24*time.Hour, func(c *x509.Certificate) {
					wide(c)
					c.Subject.CommonName = "self-made"
				}), between, &p.subKey.PublicKey, k2)
				rec := renewalOf(t, self, p.subKey)
				rec.Current = certPEM(self, between, p.sub)
				return rec
			}, event: "chains only to a CA on its own key"},
			{name: "a current that has run out", rec: func(p *subCAPKI) *subcawire.Renewal {
				return renewalOf(t, signCert(t, subCATmpl(9, -time.Minute, nil), p.root, &p.subKey.PublicKey, p.rootKey), p.subKey)
			}, event: "does not chain to your root"},
			{name: "no node holds ca.crt yet", rec: func(p *subCAPKI) *subcawire.Renewal { return p.pending() },
				nodes: func(*subCAPKI, *v1.AerolCluster) []client.Object { return nil }, event: "no node certificate Secret of this cluster holds ca.crt"},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				p := newSubCAPKI(t, 30*24*time.Hour)
				c := customerCluster(p)
				c.Name, c.UID = "forged", "uid-forged"
				if path == "issuer" {
					c.Spec.Orchestrator.Remote.SubCAIssuerRef = &v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-root"}
				}
				nodes := []client.Object{customerNode(t, p, c)}
				if tc.nodes != nil {
					nodes = tc.nodes(p, c)
				}
				r, api, cl := clusterRig(t, c, nodes...)
				api.subCA = tc.rec(p)
				setSubCANotAfter(c, time.Unix(1, 0))
				for range 2 {
					r.reconcileSubCARenewal(ctx, c, api)
				}
				if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], tc.event) {
					t.Fatalf("events = %v, want one %q", ev, tc.event)
				}
				if len(certificateRequests(t, cl)) != 0 {
					t.Fatal("asked the issuer")
				}
				var s corev1.Secret
				if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: SubCARenewalSecret(c.Name)}, &s); err == nil {
					t.Fatal("asked a person")
				}
				if gaugeValue(t, c) != 1 {
					t.Fatalf("the gauge took the cell's date: %v", gaugeValue(t, c))
				}
			})
		}
	}
	// An installed renewal whose certificate is not from the customer's
	// root sets no date either.
	p := newSubCAPKI(t, 30*24*time.Hour)
	c := customerCluster(p)
	c.Name, c.UID = "forged-installed", "uid-forged-installed"
	r, api, _ := customerRig(t, p, c)
	api.subCA = p.pending()
	api.subCA.Certificate, api.subCA.InstalledAt = p.lookAlike(), 3
	setSubCANotAfter(c, time.Unix(1, 0))
	r.reconcileSubCARenewal(ctx, c, api)
	if gaugeValue(t, c) != 1 {
		t.Fatalf("the gauge took an installed certificate from another root: %v", gaugeValue(t, c))
	}
}

// renewalOf is the open renewal of current, on key, as the cell sends it.
func renewalOf(t *testing.T, current *x509.Certificate, key crypto.Signer) *subcawire.Renewal {
	t.Helper()
	csr, err := renewalCSR(current, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := subcawire.ParseCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	return &subcawire.Renewal{ID: subcawire.RenewalID(parsed, current), CSR: csr, Current: certPEM(current), RequestedAt: 1}
}

// lookAlike is a renewal on the sub-CA's key, as wide as the current one,
// from a root with the root's name and key ID but another key: it passes
// every check but the chain.
func (p *subCAPKI) lookAlike() string {
	fakeKey := newECKey(p.t)
	fake := signCert(p.t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: p.root.Subject, SubjectKeyId: p.root.SubjectKeyId,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &fakeKey.PublicKey, fakeKey)
	return certPEM(signCert(p.t, subCATmpl(5, 365*24*time.Hour, nil), fake, &p.subKey.PublicKey, fakeKey))
}

// What a person or the issuer signs is checked like the cell checks it:
// from the customer's own root, and valid now.
func TestCustomerChecksTheSignedCertificate(t *testing.T) {
	ctx := context.Background()
	// handedIn: why is "" for a certificate the customer's side hands in.
	handedIn := func(t *testing.T, api *fakeAPI, ev []string, why, refusal string) {
		t.Helper()
		if why == "" {
			if len(ev) != 1 || !strings.Contains(ev[0], "SubCARenewalSigned") || api.subCA.State() != subcawire.StateSigned {
				t.Fatalf("not handed in: %s, events %v", api.subCA.State(), ev)
			}
			return
		}
		if len(ev) != 1 || !strings.Contains(ev[0], refusal) || !strings.Contains(ev[0], why) {
			t.Fatalf("events = %v, want %q", ev, why)
		}
		if api.subCA.State() != subcawire.StatePending {
			t.Fatal("handed in")
		}
	}
	for _, tc := range []struct {
		name string
		cert func(p *subCAPKI) string
		why  string
	}{
		{"signed by a look-alike root", (*subCAPKI).lookAlike, "does not chain to your root"},
		{"valid only from tomorrow", func(p *subCAPKI) string {
			return certPEM(p.renew(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(24 * time.Hour) }))
		}, "valid only from"},
		{"another name", func(p *subCAPKI) string {
			return certPEM(p.renew(func(c *x509.Certificate) { c.Subject.CommonName = "another orchestrator" }))
		}, "names"},
		// A CA whose clock runs a little fast: within ClockSkew the chain is
		// checked as of the certificate's start, so it is handed in (the
		// cell installs it once it has started); past it, it is refused.
		{"one minute ahead", func(p *subCAPKI) string {
			return certPEM(p.renew(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }))
		}, ""},
		{"ten minutes ahead", func(p *subCAPKI) string {
			return certPEM(p.renew(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(10 * time.Minute) }))
		}, "valid only from"},
	} {
		t.Run("by-hand/"+tc.name, func(t *testing.T) {
			p := newSubCAPKI(t, 30*24*time.Hour)
			c := customerCluster(p)
			r, api, cl := customerRig(t, p, c)
			api.subCA = p.pending()
			r.reconcileSubCARenewal(ctx, c, api)
			subCAEvents(r)
			s := readSecret(t, cl, SubCARenewalSecret(c.Name))
			s.Data[subCAKeySigned] = []byte(tc.cert(p))
			if err := cl.Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			r.reconcileSubCARenewal(ctx, c, api)
			handedIn(t, api, subCAEvents(r), tc.why, "SubCARenewalRefused")
		})
		t.Run("issuer/"+tc.name, func(t *testing.T) {
			p := newSubCAPKI(t, 30*24*time.Hour)
			c := customerCluster(p)
			c.Spec.Orchestrator.Remote.SubCAIssuerRef = &v1.IssuerRef{Kind: "Issuer", Name: "bank-root"}
			r, api, cl := customerRig(t, p, c)
			api.subCA = p.pending()
			r.reconcileSubCARenewal(ctx, c, api)
			subCAEvents(r)
			setCR(t, cl, &certificateRequests(t, cl)[0], []any{cond("Approved", "True", "policy"), cond("Ready", "True", "Issued")}, tc.cert(p))
			r.reconcileSubCARenewal(ctx, c, api)
			handedIn(t, api, subCAEvents(r), tc.why, "SubCARenewalNeedsSigning")
		})
	}
}

// A sub-CA limited to server and client auth keeps that limit: the CSR
// and the CertificateRequest carry it, and a renewal without it (every
// use) is not handed in.
func TestCustomerKeepsExtendedKeyUsages(t *testing.T) {
	ctx := context.Background()
	eku := func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	p := newSubCAPKI(t, 30*24*time.Hour)
	p.sub = signCert(t, subCATmpl(2, 30*24*time.Hour, eku), p.root, &p.subKey.PublicKey, p.rootKey)
	c := customerCluster(p)
	c.Spec.Orchestrator.Remote.SubCAIssuerRef = &v1.IssuerRef{Kind: "Issuer", Name: "bank-root"}
	r, api, cl := customerRig(t, p, c)
	api.subCA = p.pending()
	csr, err := subcawire.ParseCSR(api.subCA.CSR)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(csr.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) }) {
		t.Fatal("the CSR drops the extended key usages")
	}
	r.reconcileSubCARenewal(ctx, c, api)
	subCAEvents(r)
	cr := &certificateRequests(t, cl)[0]
	if usages, _, _ := unstructured.NestedStringSlice(cr.Object, "spec", "usages"); strings.Join(usages, ",") != "cert sign,crl sign,server auth,client auth" {
		t.Fatalf("usages = %v", usages)
	}
	setCR(t, cl, cr, []any{cond("Approved", "True", "policy"), cond("Ready", "True", "Issued")}, certPEM(p.renew(nil)))
	r.reconcileSubCARenewal(ctx, c, api)
	if ev := subCAEvents(r); len(ev) != 1 || !strings.Contains(ev[0], "every use") || api.subCA.State() != subcawire.StatePending {
		t.Fatalf("no extended key usage: %v, %s", ev, api.subCA.State())
	}
	// A person signs it with the limit: handed in.
	s := readSecret(t, cl, SubCARenewalSecret(c.Name))
	s.Data[subCAKeySigned] = []byte(certPEM(p.renew(eku)))
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA.State() != subcawire.StateSigned {
		t.Fatalf("with the limit: %v", subCAEvents(r))
	}
}

func TestSubCAUsages(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    *x509.Certificate
		want string
	}{
		{"no key usage: the CSR carries none, ask the least", &x509.Certificate{}, "cert sign"},
		{"in the certificate's order; a use cert-manager cannot name is left out", &x509.Certificate{
			KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageMicrosoftKernelCodeSigning, x509.ExtKeyUsageServerAuth},
		}, "digital signature,cert sign,crl sign,client auth,server auth"},
	} {
		var got []string
		for _, u := range subCAUsages(tc.c) {
			got = append(got, u.(string))
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// pkcs8PEM is key as cert-manager writes it.
func pkcs8PEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// With an RSA or Ed25519 sub-CA key a CSR's signature has no randomness,
// so next year's CSR (from the renewed certificate, same name and limits)
// is this year's byte for byte. Two renewals in a row, the cell's operator
// and the customer's on one cell (the fake answers as the leader): the
// second one opens, is signed and is installed too.
func TestSubCATwoYearsInARow(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"rsa": rsaKey, "ed25519": edKey} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			p := newSubCAPKI(t, 30*24*time.Hour)
			p.sub = signCert(t, subCATmpl(2, 30*24*time.Hour, nil), p.root, key.Public(), p.rootKey)
			secret := p.caSecret()
			secret.Data[corev1.TLSPrivateKeyKey] = pkcs8PEM(t, key)
			cell := cellCluster()
			cellR, api, cellCl := clusterRig(t, cell, caIssuer(subCASecretName), secret)
			cust := customerCluster(p)
			custR, _, custCl := customerRig(t, p, cust)

			var ids, csrs []string
			for year, now := range []time.Time{time.Now(), time.Now().Add(320 * 24 * time.Hour)} {
				cellR.Now = func() time.Time { return now }
				custR.Now = cellR.Now
				dropSubCAFetch(custR)
				cellR.reconcileSubCARenewal(ctx, cell, api)
				if api.subCA == nil || api.subCA.State() != subcawire.StatePending {
					t.Fatalf("year %d: no renewal opened: calls %v, events %v", year, api.subCACalls, subCAEvents(cellR))
				}
				ids, csrs = append(ids, api.subCA.ID), append(csrs, api.subCA.CSR)
				custR.reconcileSubCARenewal(ctx, cust, api)
				signed := signCert(t, &x509.Certificate{
					SerialNumber: big.NewInt(int64(10 + year)), Subject: p.sub.Subject,
					NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
					IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
					KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, PermittedDNSDomains: []string{"aerolvm-cluster-node"},
				}, p.root, key.Public(), p.rootKey)
				s := readSecret(t, custCl, SubCARenewalSecret(cust.Name))
				s.Data[subCAKeySigned] = []byte(certPEM(signed))
				if err := custCl.Update(ctx, s); err != nil {
					t.Fatal(err)
				}
				custR.reconcileSubCARenewal(ctx, cust, api)
				if api.subCA.State() != subcawire.StateSigned {
					t.Fatalf("year %d: not signed: %v", year, subCAEvents(custR))
				}
				dropSubCAFetch(cellR) // subCAReadNear has passed
				cellR.reconcileSubCARenewal(ctx, cell, api)
				chain, err := subcawire.ParseChain(string(readSecret(t, cellCl, subCASecretName).Data[corev1.TLSCertKey]))
				if err != nil || !chain[0].Equal(signed) || api.subCA.State() != subcawire.StateInstalled {
					t.Fatalf("year %d: not installed (%v): %v", year, err, subCAEvents(cellR))
				}
			}
			if csrs[0] != csrs[1] {
				t.Fatal("the two years' CSRs differ: this test needs a key whose signatures have no randomness")
			}
			if ids[0] == ids[1] {
				t.Fatal("next year's renewal has this year's ID")
			}
		})
	}
}

// The cell's gauge comes from the copy its servers send, so the alert
// pages whatever keeps the operator from renewing: a ClusterIssuer, an
// Issuer it may not read, one that is not a CA issuer, or none. With the
// Issuer's Secret read, the earlier date counts: a server on the old copy
// fails when that runs out.
func TestCellGaugeFromTheServersCopy(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 30*24*time.Hour)
	renewedCert := p.renew(nil)
	renewed := p.caSecret()
	renewed.Data[corev1.TLSCertKey] = []byte(certPEM(renewedCert, p.root))
	forbidden := func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if u, ok := obj.(*unstructured.Unstructured); ok && u.GroupVersionKind() == issuerGVK {
			return apierrors.NewForbidden(schema.GroupResource{Group: "cert-manager.io", Resource: "issuers"}, key.Name, errors.New("no"))
		}
		return cl.Get(ctx, key, obj, opts...)
	}
	for _, tc := range []struct {
		name      string
		cluster   func(*v1.AerolCluster)
		objs      []client.Object
		forbidden bool
		want      time.Time
	}{
		{name: "a ClusterIssuer", cluster: func(c *v1.AerolCluster) { c.Spec.Security.ExternalCA.IssuerRef.Kind = "ClusterIssuer" }, want: p.sub.NotAfter},
		{name: "an Issuer it may not read", objs: []client.Object{caIssuer(subCASecretName)}, forbidden: true, want: p.sub.NotAfter},
		{name: "not a CA issuer", objs: []client.Object{caIssuer("")}, want: p.sub.NotAfter},
		{name: "no Issuer", want: p.sub.NotAfter},
		{name: "renewed, a server still on the old copy", objs: []client.Object{caIssuer(subCASecretName), renewed}, want: p.sub.NotAfter},
		// The server on the old copy is the one that stops first.
		{name: "one server on the renewed copy, one on the old", objs: []client.Object{nodeCertSecret(t, "prod-server-2", renewedCert, p.subKey)}, want: p.sub.NotAfter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cellCluster()
			if tc.cluster != nil {
				tc.cluster(c)
			}
			// One server on the sub-CA; one Secret with no CA beside its
			// certificate, which says nothing.
			bare := nodeCertSecret(t, "prod-server-1", p.sub, p.subKey)
			leaf, _ := subcawire.ParseChain(string(bare.Data[corev1.TLSCertKey]))
			bare.Data[corev1.TLSCertKey] = []byte(certPEM(leaf[0]))
			r, api, _ := clusterRig(t, c, append(tc.objs, nodeCertSecret(t, "prod-server-0", p.sub, p.subKey), bare)...)
			if tc.forbidden {
				r.Reader = newFakeClientWith(t, interceptor.Funcs{Get: forbidden}, tc.objs...)
			}
			setSubCANotAfter(c, time.Unix(1, 0))
			r.reconcileSubCARenewal(ctx, c, api)
			if got := gaugeValue(t, c); got != float64(tc.want.Unix()) {
				t.Fatalf("gauge = %v, want %v", got, tc.want.Unix())
			}
		})
	}
}

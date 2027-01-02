package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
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
			dropSubCAFetch(r) // subCAReadNear has passed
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
			// The status write after the install was lost (the operator
			// stopped): the next pass puts the record back from the Issuer
			// Secret, the same record, and tells nothing again.
			moved := c.Status.TrustAnchor
			c.Status.TrustAnchor = nil
			dropSubCAFetch(r)
			r.reconcileSubCARenewal(ctx, c, api)
			got := c.Status.TrustAnchor
			if got == nil || got.SHA256 != moved.SHA256 || got.Source != moved.Source {
				t.Fatalf("status after a lost write = %+v; want the install's record", got)
			}
			if hasEvent(subCAEvents(r), "TrustAnchorMoved") {
				t.Fatal("a restored record was told again")
			}
			// The operator restarts: a fresh reconciler has no memory of
			// the events it sent. It restores the record from the Issuer
			// Secret's annotation, and tells nothing either.
			c.Status.TrustAnchor = nil
			fresh := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory, Now: time.Now}
			fresh.reconcileSubCARenewal(ctx, c, api)
			if got := c.Status.TrustAnchor; got == nil || got.SHA256 != moved.SHA256 || got.Source != moved.Source {
				t.Fatalf("status after a restart = %+v; want the install's record", got)
			}
			if evs := subCAEvents(fresh); hasEvent(evs, "TrustAnchorMoved") {
				t.Fatalf("a restart told the move again: %v", evs)
			}
		})
	}
}

// status.anchorNotAfter is the end of the copy in the CA issuer's ca.crt,
// for a fleet that reads the AerolClusters. It is set when it changes
// only: a pass that finds the same end leaves the same value in place, so
// the status write sends the same bytes. A moved anchor moves it.
func TestCellStatusCarriesTheAnchorsEnd(t *testing.T) {
	ctx := context.Background()
	p := newSubCAPKI(t, 200*24*time.Hour)
	c := cellCluster()
	renewed := p.renewedRoot(p.root.NotAfter.Add(365*24*time.Hour), p.rootKey)
	r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	r.reconcileSubCARenewal(ctx, c, api)
	first := c.Status.AnchorNotAfter
	if first == nil || !first.Time.Equal(p.root.NotAfter) {
		t.Fatalf("status.anchorNotAfter = %v; want the root's end %v", first, p.root.NotAfter)
	}
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if c.Status.AnchorNotAfter != first {
		t.Fatal("an unchanged end was written again")
	}
	m := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: enrollwire.SubCAIssueSecret(c.Name), Namespace: testNS},
		Data: map[string][]byte{anchorPEMKey: []byte(certPEM(renewed))}}
	if err := cl.Create(ctx, m); err != nil {
		t.Fatal(err)
	}
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api) // the person's root moves the anchor
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api) // the next pass reads the moved ca.crt
	if at := c.Status.AnchorNotAfter; at == nil || !at.Time.Equal(renewed.NotAfter) {
		t.Fatalf("status.anchorNotAfter after a move = %v; want %v", at, renewed.NotAfter)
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
	// Again: it is in, so nothing moves. A status that lost the record
	// (the status write after the move failed) gets it back from the
	// Secret, as it was: the same copy, source and time.
	moved := c.Status.TrustAnchor
	rv := readSecret(t, cl, subCASecretName).ResourceVersion
	c.Status.TrustAnchor = nil
	r.reconcileSubCARenewal(ctx, c, api)
	got := c.Status.TrustAnchor
	if readSecret(t, cl, subCASecretName).ResourceVersion != rv {
		t.Fatal("the same root moved again")
	}
	// metav1.Time keeps whole seconds in JSON, as the API server does.
	if got == nil || got.SHA256 != moved.SHA256 || got.Source != moved.Source || got.MovedAt.Unix() != moved.MovedAt.Unix() {
		t.Fatalf("status.trustAnchor after a lost write = %+v; want the move's record %+v", got, moved)
	}
	// A record edited by hand to name another copy than the one in ca.crt
	// is not put back.
	s = readSecret(t, cl, subCASecretName)
	forged := *moved
	forged.SHA256 = strings.Repeat("ab", 32)
	raw, _ := json.Marshal(&forged)
	s.Annotations[annotationAnchorMove] = string(raw)
	if err := cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	c.Status.TrustAnchor = nil
	r.reconcileSubCARenewal(ctx, c, api)
	if c.Status.TrustAnchor != nil {
		t.Fatalf("a record of a copy ca.crt does not hold was put back: %+v", c.Status.TrustAnchor)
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

// narrowRoot is p's root signed again on its key with path length 0: it
// passes CheckAnchorRenewal (a narrower copy signs no more), but a server
// certificate under the sub-CA does not verify under it. Only the proof
// refuses it.
func (p *subCAPKI) narrowRoot(t *testing.T) *x509.Certificate {
	return signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(88), Subject: p.root.Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: p.root.NotAfter.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
}

// No root is installed without the working proof, on either path: a root
// renewed on the same key that the servers' own chain fails under (path
// length 0) is refused with TrustAnchorRefused, and the anchor stays.
func TestCellRefusesARootThatFailsTheProof(t *testing.T) {
	ctx := context.Background()
	t.Run("a renewal", func(t *testing.T) {
		p := newSubCAPKI(t, 30*24*time.Hour)
		c := cellCluster()
		r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret(), nodeCertSecret(t, "prod-server-0", p.sub, p.subKey))
		r.reconcileSubCARenewal(ctx, c, api)
		narrow := p.narrowRoot(t)
		if err := subcawire.CheckAnchorRenewal(p.root, narrow, time.Now()); err != nil {
			t.Fatalf("the case needs a root CheckAnchorRenewal takes: %v", err)
		}
		api.subCA.Certificate = certPEM(p.renew(nil), narrow)
		subCAEvents(r)
		dropSubCAFetch(r)
		r.reconcileSubCARenewal(ctx, c, api)
		if s := readSecret(t, cl, subCASecretName); string(s.Data["ca.crt"]) != certPEM(p.root) || c.Status.TrustAnchor != nil {
			t.Fatal("a root the servers' chain fails under was installed with a renewal")
		}
		if !hasEvent(subCAEvents(r), "TrustAnchorRefused") {
			t.Fatal("no TrustAnchorRefused")
		}
	})
	t.Run("a person's anchor.pem", func(t *testing.T) {
		p := newSubCAPKI(t, 200*24*time.Hour)
		c := cellCluster()
		m := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: enrollwire.SubCAIssueSecret(c.Name), Namespace: testNS},
			Data: map[string][]byte{anchorPEMKey: []byte(certPEM(p.narrowRoot(t)))}}
		r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret(), m, nodeCertSecret(t, "prod-server-0", p.sub, p.subKey))
		r.reconcileSubCARenewal(ctx, c, api)
		if s := readSecret(t, cl, subCASecretName); string(s.Data["ca.crt"]) != certPEM(p.root) || c.Status.TrustAnchor != nil {
			t.Fatal("a root the servers' chain fails under was installed from anchor.pem")
		}
		if !hasEvent(subCAEvents(r), "TrustAnchorRefused") {
			t.Fatal("no TrustAnchorRefused")
		}
	})
}

// The brake (Fable, #2830 review): while only the root is near its end, a
// customer's operator that signs every renewal and hands in no root (any
// build before #2797) gets one renewal, not one after each install. Five
// cycles give one request and one install; none opens for 30 days after
// the install, and one opens after.
func TestAnchorOnlyRenewalWaitsThirtyDaysAfterAnInstall(t *testing.T) {
	ctx := context.Background()
	p := shortRootPKI(t)
	c := cellCluster()
	r, api, _ := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	for range 5 {
		r.reconcileSubCARenewal(ctx, c, api)
		if api.subCA != nil && api.subCA.State() == subcawire.StatePending {
			api.subCA.Certificate = certPEM(p.renew(nil))
			dropSubCAFetch(r)
			r.reconcileSubCARenewal(ctx, c, api)
		}
		dropSubCAFetch(r)
	}
	count := func(what string) int { return strings.Count(strings.Join(api.subCACalls, ","), what) }
	if count("request") != 1 || count("installed") != 1 {
		t.Fatalf("five cycles: %d requests, %d installs; want 1 and 1 (calls %v)", count("request"), count("installed"), api.subCACalls)
	}
	if !hasEvent(subCAEvents(r), "SubCARenewalPaused") {
		t.Fatal("the pause is not told")
	}
	base := time.Now()
	r.Now = func() time.Time { return base.Add(29 * 24 * time.Hour) }
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if count("request") != 1 {
		t.Fatal("a renewal for the root opened within 30 days of an install")
	}
	r.Now = func() time.Time { return base.Add(31 * 24 * time.Hour) }
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if count("request") != 2 {
		t.Fatalf("no renewal for the root 31 days after the install (calls %v)", api.subCACalls)
	}
}

// The brake holds back renewals for the root alone, never one for the
// sub-CA's own end. A root near its end caps the sub-CA it signs (as
// cert-manager does), so the sub-CA installed for the root can itself
// near its end within 30 days of that install: a renewal must open then.
func TestSubCARenewalOpensNearItsEndSoonAfterAnInstall(t *testing.T) {
	ctx := context.Background()
	p := &subCAPKI{t: t, rootKey: newECKey(t), subKey: newECKey(t)}
	p.root = signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(80 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	p.sub = signCert(t, subCATmpl(2, 70*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	c := cellCluster()
	r, api, _ := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	count := func() int { return strings.Count(strings.Join(api.subCACalls, ","), "request") }
	// The root is near its end, the sub-CA not yet: a renewal for the root.
	r.reconcileSubCARenewal(ctx, c, api)
	if count() != 1 || api.subCA.State() != subcawire.StatePending {
		t.Fatalf("no renewal for the root: %v", api.subCACalls)
	}
	// Signed and installed, capped by the root: 75 days.
	api.subCA.Certificate = certPEM(p.renew(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(75 * 24 * time.Hour) }))
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA.State() != subcawire.StateInstalled {
		t.Fatalf("not installed: %v", subCAEvents(r))
	}
	// 20 days on, 55 days left: the sub-CA's own end, within 30 days of
	// the install. A renewal opens.
	base := time.Now()
	r.Now = func() time.Time { return base.Add(20 * 24 * time.Hour) }
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if count() != 2 {
		t.Fatalf("the sub-CA near its own end got no renewal within 30 days of an install: %v", api.subCACalls)
	}
}

// An open renewal for the root alone does not stand in the way of the
// sub-CA's own: the customer holds it while it has no newer root, and once
// the sub-CA nears its end the same renewal is signed and installed. No
// second one is asked for.
func TestPendingAnchorRenewalServesTheSubCAsEnd(t *testing.T) {
	ctx := context.Background()
	p := shortRootPKI(t) // the sub-CA ends in 200 days, the root in 365
	c := cellCluster()
	r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	r.reconcileSubCARenewal(ctx, c, api)
	if api.subCA == nil || api.subCA.State() != subcawire.StatePending {
		t.Fatalf("no renewal for the root: %v", api.subCACalls)
	}
	id := api.subCA.ID
	base := time.Now()
	r.Now = func() time.Time { return base.Add(150 * 24 * time.Hour) }
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	if n := strings.Count(strings.Join(api.subCACalls, ","), "request"); n != 1 || api.subCA.ID != id {
		t.Fatalf("the sub-CA near its end asked again: %d requests", n)
	}
	issued := p.renew(nil)
	api.subCA.Certificate = certPEM(issued)
	dropSubCAFetch(r)
	r.reconcileSubCARenewal(ctx, c, api)
	chain, err := subcawire.ParseChain(string(readSecret(t, cl, subCASecretName).Data[corev1.TLSCertKey]))
	if err != nil || !chain[0].Equal(issued) || api.subCA.State() != subcawire.StateInstalled || api.subCA.ID != id {
		t.Fatalf("the held renewal was not installed: %v, %v", err, api.subCACalls)
	}
}

// With no ca.crt, the cell knows no root: it opens no renewal for one,
// even when tls.crt ends in a root near its end, or holds only the sub-CA
// (which is always within two years of its end), and says so with an event
// and a condition. A ca.crt clears it.
func TestNoCACrtOpensNoAnchorRenewal(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		tls  func(p *subCAPKI) string
	}{
		{"tls.crt ends in the root", func(p *subCAPKI) string { return certPEM(p.sub, p.root) }},
		{"tls.crt is the sub-CA alone", func(p *subCAPKI) string { return certPEM(p.sub) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := shortRootPKI(t)
			c := cellCluster()
			s := p.caSecret()
			s.Data = map[string][]byte{corev1.TLSCertKey: []byte(tc.tls(p)), corev1.TLSPrivateKeyKey: p.keyPEM()}
			r, api, cl := clusterRig(t, c, caIssuer(subCASecretName), s)
			for range 3 {
				r.reconcileSubCARenewal(ctx, c, api)
				dropSubCAFetch(r)
			}
			if n := strings.Count(strings.Join(api.subCACalls, ","), "request"); n != 0 {
				t.Fatalf("%d renewals opened with no ca.crt", n)
			}
			cond := meta.FindStatusCondition(c.Status.Conditions, CondTrustAnchorKnown)
			if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "NoCACrt" {
				t.Fatalf("condition = %+v", cond)
			}
			if evs := subCAEvents(r); len(evs) != 1 || !hasEvent(evs, "TrustAnchorUnknown", "has no ca.crt") {
				t.Fatalf("events = %v; want one TrustAnchorUnknown", evs)
			}
			cur := readSecret(t, cl, subCASecretName)
			cur.Data["ca.crt"] = []byte(certPEM(p.root))
			if err := cl.Update(ctx, cur); err != nil {
				t.Fatal(err)
			}
			r.reconcileSubCARenewal(ctx, c, api)
			if meta.FindStatusCondition(c.Status.Conditions, CondTrustAnchorKnown) != nil {
				t.Fatal("a ca.crt did not clear the condition")
			}
		})
	}
}

// Near an end, the cell reads its renewal at most every subCAReadNear, not
// at every pass for the two years a root is near.
func TestNearCellReadsItsRenewalAtMostEveryFewMinutes(t *testing.T) {
	ctx := context.Background()
	p := shortRootPKI(t)
	c := cellCluster()
	r, api, _ := clusterRig(t, c, caIssuer(subCASecretName), p.caSecret())
	reads := func() int { return strings.Count(strings.Join(api.subCACalls, ","), "read") }
	r.reconcileSubCARenewal(ctx, c, api)
	first := reads()
	for range 5 {
		r.reconcileSubCARenewal(ctx, c, api)
	}
	if reads() != first {
		t.Fatalf("passes within subCAReadNear read %d more times", reads()-first)
	}
	base := time.Now()
	r.Now = func() time.Time { return base.Add(subCAReadNear + time.Second) }
	r.reconcileSubCARenewal(ctx, c, api)
	if reads() != first+1 {
		t.Fatalf("a pass after subCAReadNear read %d times; want 1", reads()-first)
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
// condition TrustAnchorStored False (FieldDropped) and one Warning. The
// pass keeps its own resync: writing again sooner stores nothing. The
// condition stays through the passes that send no record; a write that
// keeps one clears it.
func TestTrustAnchorDroppedByAnOldCRD(t *testing.T) {
	ctx := context.Background()
	c := cellCluster()
	base := newFakeClient(t, c)
	dropping := true
	cl := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if ac, ok := obj.(*v1.AerolCluster); ok && dropping {
				ac.Status.TrustAnchor, ac.Status.AnchorNotAfter = nil, nil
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
		if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res != pass {
			t.Fatalf("a dropped record: %+v, %v; want the pass's own resync", res, err)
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
	// status.anchorNotAfter alone, dropped: said the same way, naming it.
	dropping = true
	cur.Status.TrustAnchor = nil
	end := metav1.Now()
	cur.Status.AnchorNotAfter = &end
	if _, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil {
		t.Fatal(err)
	}
	cond = meta.FindStatusCondition(cur.Status.Conditions, CondTrustAnchorStored)
	if cond == nil || cond.Reason != "FieldDropped" || !strings.Contains(cond.Message, "status.anchorNotAfter") || strings.Contains(cond.Message, "status.trustAnchor:") {
		t.Fatalf("a dropped anchorNotAfter: condition = %+v", cond)
	}
}

// The helpers' edges.
func TestTrustAnchorHelpers(t *testing.T) {
	p := newSubCAPKI(t, 200*24*time.Hour)
	// No ca.crt: no anchor, never a place in tls.crt (its tail may be the
	// sub-CA itself).
	if a, err := issuerAnchor(&corev1.Secret{Data: map[string][]byte{corev1.TLSCertKey: []byte(certPEM(p.sub))}}); err != nil || a != nil {
		t.Fatalf("no ca.crt: %v, %v; want no anchor", a, err)
	}
	if _, err := issuerAnchor(&corev1.Secret{Data: map[string][]byte{"ca.crt": []byte("junk")}}); err == nil {
		t.Fatal("a ca.crt that does not parse: want an error")
	}
	if a, err := issuerAnchor(&corev1.Secret{Data: map[string][]byte{corev1.TLSCertKey: []byte("junk")}}); a != nil || err != nil {
		t.Fatalf("tls.crt is not read: %v, %v", a, err)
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

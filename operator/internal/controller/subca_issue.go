package controller

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The orchestrator sub-CA's first issue (plans/managed-sandbox-plane.md
// Phase 5 item 3, "Where the sub-CA key lives", plan errata E-17;
// microvm#2305). A control-only cell with an external CA makes its own
// sub-CA key and CSR before its first server starts, on the renewal's
// path:
//
//	the CA Issuer's Secret (spec.ca.secretName) has no tls.key
//	  ─► an ECDSA P-256 key there, written once
//	subCACSR, the renewal's builder, on that key: O=AerolVM, a CA with path
//	  length 0, SubCAKeyUsage, server and client authentication, nothing
//	  else ─► enrollwire.CheckCSR ─► Secret <cluster>-sub-ca-issue, csr.pem
//	the enrollment service hands it out, the customer's root signs it, and
//	  the service writes the sign-back into the same Secret
//	  ─► enrollwire.CheckSubCA, and the certificate on the key in tls.key
//	  ─► tls.crt and ca.crt beside the key ─► cert-manager's CA Issuer signs
//	  the servers' certificates with it, and the cell starts
//
// cert-manager does not make the key: its CSR for a CA asks for no basic
// constraints (v1.21.3), so CheckCSR refuses it. cert-manager only signs
// the servers' certificates with the key.
//
// One key, ever. The key is written only where there is none, and a write
// that loses a race takes the winner's key. No key is made while a CSR is
// out: a key that went missing comes back from a person, or the first
// issue starts again on purpose. The CSR is written once. Only the CSR
// leaves; the key never leaves the Issuer's Secret.

// SubCAKeySecret holds the sub-CA's key and certificate when cert-manager
// is not installed, so no Issuer names a Secret: the CA Issuer added later
// must name this one.
func SubCAKeySecret(cluster string) string { return cluster + "-sub-ca" }

// subCAIssueCN is the most a common name may hold (RFC 5280's ub-common-
// name; AWS Private CA and Vault refuse a longer one).
const subCAIssueCN = 64

// firstSubCAIssue: a control-only cell with an external CA that has not
// started and is not being restored. A restore brings the sub-CA's Secret
// back from the backup: a new key there would make another cluster. After
// the start, the renewal keeps the sub-CA, and a certificate gone from the
// Secret is a person's to put back.
func firstSubCAIssue(c *v1.AerolCluster) bool {
	return controlOnly(c) && externalCA(c) && c.Spec.Servers.RestoreFrom == nil &&
		!meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped)
}

// reconcileFirstSubCA runs the first issue as far as it goes this pass. It
// never fails the pass: the servers wait for their certificates anyway,
// and a step that did not happen is tried at the next pass.
func (r *ClusterReconciler) reconcileFirstSubCA(ctx context.Context, c *v1.AerolCluster) {
	if !firstSubCAIssue(c) {
		return
	}
	if err := r.issueSubCA(ctx, c); err != nil {
		log.FromContext(ctx).Info("sub-CA first issue step failed; retrying", "err", err.Error())
	}
}

func (r *ClusterReconciler) issueSubCA(ctx context.Context, c *v1.AerolCluster) error {
	name, fallback, ok, err := r.subCAIssuerSecret(ctx, c)
	if err != nil || !ok {
		return err
	}
	// Past the cache, both: a key or a CSR written a moment ago must be
	// seen, or this pass would try to write another.
	s, err := r.readIssueSecret(ctx, c, name)
	if err != nil {
		return err
	}
	if s != nil && len(bytes.TrimSpace(s.Data[corev1.TLSCertKey])) > 0 {
		return nil // past the first issue
	}
	m, err := r.readIssueSecret(ctx, c, enrollwire.SubCAIssueSecret(c.Name))
	if err != nil {
		return err
	}
	if m != nil && !metav1.IsControlledBy(m, c) {
		r.subCAEvent(c, "issue-not-ours", corev1.EventTypeWarning, "SubCAIssueRefused", fmt.Sprintf(
			"Secret %s/%s is there and is not this cell's (no owner reference to it), so the operator publishes no sub-CA CSR in it. Move it out of the way", c.Namespace, m.Name))
		return nil
	}
	key, s, err := r.subCAKey(ctx, c, name, s, m, fallback)
	if err != nil || key == nil {
		return err
	}
	// The sign-back first: its checks hold whatever the CSR beside it.
	if m != nil {
		if back, ok := enrollwire.SubCAIssueSignBack(m.Data); ok {
			return r.installFirstSubCA(ctx, c, s, key, m, back)
		}
		if len(bytes.TrimSpace(m.Data[enrollwire.SubCAIssueCSRKey])) > 0 {
			r.checkPublishedCSR(c, name, key, m)
			return nil
		}
	}
	shape, err := firstSubCAShape(c)
	if err != nil {
		return err
	}
	return r.publishFirstCSR(ctx, c, m, key, name, shape)
}

// subCAIssuerSecret is the Secret the cell's CA Issuer signs with:
// spec.ca.secretName of externalCA.issuerRef. With no cert-manager in the
// cluster (no Issuer kind) no Issuer names one, so it is SubCAKeySecret,
// and fallback says so. ok is false when the key cannot go in the Issuer's
// Secret, with an event once: a ClusterIssuer, an Issuer the operator may
// not read, or one that is not a CA issuer. And, with no event, while the
// Issuer is not there yet: it comes with the cell, and the servers'
// certificates say they wait for it.
func (r *ClusterReconciler) subCAIssuerSecret(ctx context.Context, c *v1.AerolCluster) (name string, fallback, ok bool, err error) {
	ref := c.Spec.Security.ExternalCA.IssuerRef
	if ref.Kind != issuerGVK.Kind {
		r.subCAEvent(c, "issue-by-hand/cluster-issuer", corev1.EventTypeWarning, "SubCAIssueByHand",
			"the node issuer is ClusterIssuer "+ref.Name+": its CA Secret is in cert-manager's own namespace, which this operator does not read, so it makes no orchestrator sub-CA key. Use a CA Issuer in this namespace, or make the sub-CA and put it with its key in the ClusterIssuer's Secret by hand")
		return "", false, false, nil
	}
	iss := &unstructured.Unstructured{}
	iss.SetGroupVersionKind(issuerGVK)
	err = r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: ref.Name}, iss)
	switch {
	case meta.IsNoMatchError(err):
		return SubCAKeySecret(c.Name), true, true, nil
	case apierrors.IsNotFound(err):
		return "", false, false, nil
	case apierrors.IsForbidden(err):
		r.subCAEvent(c, "issue-by-hand/forbidden", corev1.EventTypeWarning, "SubCAIssueByHand",
			"this operator may not read Issuer "+ref.Name+" (the chart grants it with cluster.externalCA on a control-only cell), so it cannot find the Secret to make the orchestrator sub-CA's key in")
		return "", false, false, nil
	case err != nil:
		return "", false, false, err
	}
	secret, _, _ := unstructured.NestedString(iss.Object, "spec", "ca", "secretName")
	if secret == "" {
		r.subCAEvent(c, "issue-by-hand/not-ca", corev1.EventTypeWarning, "SubCAIssueByHand",
			"Issuer "+ref.Name+" is not a CA issuer (no spec.ca.secretName), so this operator makes no orchestrator sub-CA key for it: the cell's node issuer must be a CA Issuer that signs with the sub-CA")
		return "", false, false, nil
	}
	return secret, false, true, nil
}

// readIssueSecret reads Secret name past the cache; nil when it is not
// there.
func (r *ClusterReconciler) readIssueSecret(ctx context.Context, c *v1.AerolCluster, name string) (*corev1.Secret, error) {
	var s corev1.Secret
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// subCAKey is the key in Secret name (s as read, nil when it is not there),
// made there when it has none. It returns the Secret as it now stands. It
// makes no key while the first-issue Secret m holds a CSR: that CSR is on
// a key that was here, and a new key would leave it, and anything signed
// for it, of no use. key is nil, with an event, when it stops.
func (r *ClusterReconciler) subCAKey(ctx context.Context, c *v1.AerolCluster, name string, s, m *corev1.Secret, fallback bool) (crypto.Signer, *corev1.Secret, error) {
	if s != nil && len(bytes.TrimSpace(s.Data[corev1.TLSPrivateKeyKey])) > 0 {
		key, err := parsePrivateKey(s.Data[corev1.TLSPrivateKeyKey])
		if err != nil {
			r.subCAEvent(c, "issue-bad-key/"+name+"/"+err.Error(), corev1.EventTypeWarning, "SubCAIssueRefused", fmt.Sprintf(
				"Secret %s, tls.key: %v. The operator never replaces a key: put the sub-CA's PEM key there, or empty tls.key to have one made", name, err))
			return nil, nil, nil
		}
		return key, s, nil
	}
	if m != nil && len(bytes.TrimSpace(m.Data[enrollwire.SubCAIssueCSRKey])) > 0 {
		where := ""
		if !fallback {
			where = fmt.Sprintf(" (a key made while cert-manager was not installed is in Secret %s)", SubCAKeySecret(c.Name))
		}
		r.subCAEvent(c, "issue-lost-key/"+name, corev1.EventTypeWarning, "SubCAIssueRefused", fmt.Sprintf(
			"Secret %s holds no key, but Secret %s holds a CSR made on one, and the operator makes no second key while a CSR is out. Put that key back in Secret %s%s, or delete Secret %s to start the first issue again",
			name, m.Name, name, where, m.Name))
		return nil, nil, nil
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if s == nil {
		// No owner reference: deleting the AerolCluster must not delete
		// the key. The cell's role pin is its hash, and a cell made again
		// from a backup needs it.
		s = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: clusterLabels(c)},
			Type: corev1.SecretTypeOpaque, Data: map[string][]byte{corev1.TLSPrivateKeyKey: keyPEM}}
		err = r.Create(ctx, s)
	} else {
		s = s.DeepCopy()
		if s.Data == nil {
			s.Data = map[string][]byte{}
		}
		s.Data[corev1.TLSPrivateKeyKey] = keyPEM
		// Update, not patch: the read's version makes it fail if anyone
		// wrote the Secret since, a key included.
		err = r.Update(ctx, s)
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		// Another pass wrote first. Its key is the one, if it wrote a key.
		won, rerr := r.readIssueSecret(ctx, c, name)
		if rerr != nil {
			return nil, nil, rerr
		}
		if won == nil || len(bytes.TrimSpace(won.Data[corev1.TLSPrivateKeyKey])) == 0 {
			return nil, nil, err
		}
		return r.subCAKey(ctx, c, name, won, m, fallback)
	}
	if err != nil {
		return nil, nil, err
	}
	msg := fmt.Sprintf("made the orchestrator sub-CA's key (ECDSA P-256) in Secret %s. It never leaves that Secret; only its CSR does", name)
	if fallback {
		msg += fmt.Sprintf(". cert-manager is not installed, so no Issuer names a Secret: the CA Issuer %s you add must name %s in spec.ca.secretName", c.Spec.Security.ExternalCA.IssuerRef.Name, name)
	}
	r.subCAEvent(c, "issue-key/"+name, corev1.EventTypeNormal, "SubCAIssueKeyMade", msg)
	return ec, s, nil
}

// firstSubCAShape is what the first issue's CSR asks for, as a certificate
// subCACSR reads: organization enrollwire.SubCAOrganization and the cell's
// common name, a CA with path length 0, key usage enrollwire.SubCAKeyUsage
// and extended key usage enrollwire.SubCAExtKeyUsage, and no name limits.
// It is signed by a throwaway key: only its name and extensions are read.
// So the CSR's extensions come out of the same encoder as a renewal's,
// which copies them from a certificate.
func firstSubCAShape(c *v1.AerolCluster) (*x509.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{enrollwire.SubCAOrganization}, CommonName: subCACommonName(c)},
		NotBefore:    time.Unix(0, 0), NotAfter: time.Unix(1, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:    enrollwire.SubCAKeyUsage,
		ExtKeyUsage: slices.Clone(enrollwire.SubCAExtKeyUsage),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// subCACommonName names the cell's sub-CA for people: "orchestrator sub-CA"
// and the cell's namespace, or the namespace alone (63 at most) where both
// would not fit in a common name. Nothing trusts it.
func subCACommonName(c *v1.AerolCluster) string {
	if cn := "orchestrator sub-CA " + c.Namespace; len(cn) <= subCAIssueCN {
		return cn
	}
	return c.Namespace
}

// publishFirstCSR makes the first issue's CSR on key, asking for shape,
// checks it with enrollwire.CheckCSR, and writes it to the first-issue
// Secret m (nil: it is made). A CSR CheckCSR refuses is never written. A
// write that loses a race writes nothing: the next pass reads the winner's.
func (r *ClusterReconciler) publishFirstCSR(ctx context.Context, c *v1.AerolCluster, m *corev1.Secret, key crypto.Signer, keySecret string, shape *x509.Certificate) error {
	csr, err := subCACSR(shape, key)
	if err != nil {
		return err
	}
	parsed, err := enrollwire.CheckCSR(csr)
	if err != nil {
		r.subCAEvent(c, "issue-csr-refused/"+err.Error(), corev1.EventTypeWarning, "SubCAIssueRefused",
			"the orchestrator sub-CA's CSR was not published: "+err.Error())
		return nil
	}
	if m == nil {
		labels := clusterLabels(c)
		labels[enrollwire.SubCAIssueLabel] = "true"
		m = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: enrollwire.SubCAIssueSecret(c.Name), Namespace: c.Namespace, Labels: labels},
			Type: corev1.SecretTypeOpaque, Data: map[string][]byte{enrollwire.SubCAIssueCSRKey: []byte(csr)}}
		if err := controllerutil.SetControllerReference(c, m, r.Scheme); err != nil {
			return err
		}
		err = r.Create(ctx, m)
	} else {
		m = m.DeepCopy()
		if m.Data == nil {
			m.Data = map[string][]byte{}
		}
		m.Data[enrollwire.SubCAIssueCSRKey] = []byte(csr)
		err = r.Update(ctx, m)
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		return nil
	}
	if err != nil {
		return err
	}
	r.subCAEvent(c, "issue-csr/"+csrID(csr), corev1.EventTypeNormal, "SubCAIssueCSRPublished", fmt.Sprintf(
		"published the orchestrator sub-CA's CSR (key %s) in Secret %s, key %s, for the enrollment service to hand out. The key stays in Secret %s",
		subcawire.KeyHash(parsed.RawSubjectPublicKeyInfo), m.Name, enrollwire.SubCAIssueCSRKey, keySecret))
	return nil
}

// checkPublishedCSR tells, once, when the CSR in m is not one the operator
// would publish now: not on key, or one CheckCSR refuses. The operator
// writes the CSR once and never another over it: one may be out already.
func (r *ClusterReconciler) checkPublishedCSR(c *v1.AerolCluster, keySecret string, key crypto.Signer, m *corev1.Secret) {
	raw := string(m.Data[enrollwire.SubCAIssueCSRKey])
	csr, err := enrollwire.CheckCSR(raw)
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); err == nil && (!ok || !pub.Equal(csr.PublicKey)) {
		err = fmt.Errorf("it is not on the key in Secret %s", keySecret)
	}
	if err != nil {
		r.subCAEvent(c, "issue-published-bad/"+csrID(raw), corev1.EventTypeWarning, "SubCAIssueRefused", fmt.Sprintf(
			"Secret %s holds a sub-CA CSR the operator will not use: %v. The operator writes the CSR once and never another over it: delete Secret %s to have it made again on the key in Secret %s",
			m.Name, err, m.Name, keySecret))
	}
}

// installFirstSubCA checks the sign-back in m as the enrollment service
// did (enrollwire.CheckSubCA, against the CSR in m), checks that the
// certificate is on key, the one in Secret s, and puts it there beside the
// key: tls.crt the sub-CA then the CAs above it, the root last, and ca.crt
// the root. cert-manager's CA issuer sends that chain with every server
// certificate, and its last certificate is their ca.crt. A sign-back
// refused is not installed, and an event says why.
//
// It installs only once the cell's role pins name both CAs of the
// sign-back: the sub-CA under orchestrator and the data-plane CA under
// dataPlane. CheckSubCA checks the chain's shape, not whose root it is,
// and a node with no pins runs no role check (internal/cluster
// ca_pins.go): any CA under that root could then sign a server. The
// enrollment service sets the pins, then writes the sign-back.
func (r *ClusterReconciler) installFirstSubCA(ctx context.Context, c *v1.AerolCluster, s *corev1.Secret, key crypto.Signer, m *corev1.Secret, back enrollwire.SignBack) error {
	sub, err := enrollwire.CheckSubCA(string(m.Data[enrollwire.SubCAIssueCSRKey]), back, r.now())
	if err == nil && !samePublicKey(key, sub.Certificate) {
		err = fmt.Errorf("the certificate is not on the key in Secret %s", s.Name)
	}
	if err != nil {
		sum := sha256.Sum256([]byte(back.Certificate + back.Chain + back.DataPlaneCA))
		r.subCAEvent(c, "issue-refused/"+hex.EncodeToString(sum[:]), corev1.EventTypeWarning, "SubCAIssueRefused", fmt.Sprintf(
			"the signed orchestrator sub-CA in Secret %s was not installed: %v", m.Name, err))
		return nil
	}
	if sub.Certificate.NotBefore.After(r.now()) {
		// Signed by a clock a moment ahead (CheckSubCA allows
		// subcawire.ClockSkew). Installed now, the servers would be
		// signed under a CA whose chains fail until it starts.
		log.FromContext(ctx).Info("the signed sub-CA starts later; installing it then", "notBefore", sub.Certificate.NotBefore)
		return nil
	}
	if p := rolePins(c); p == nil || !pinned(p.Orchestrator, sub.OrchestratorPin) || !pinned(p.DataPlane, sub.DataPlanePin) {
		r.subCAEvent(c, "issue-waits/"+sub.OrchestratorPin+"/"+sub.DataPlanePin, corev1.EventTypeWarning, "SubCAIssueWaits", fmt.Sprintf(
			"the signed orchestrator sub-CA in Secret %s waits for the cell's role pins: it is installed once security.externalCA.rolePins lists %s under orchestrator and %s under dataPlane. The enrollment service sets them before it hands the sub-CA back; a sign-back whose CAs no one pinned is never installed",
			m.Name, sub.OrchestratorPin, sub.DataPlanePin))
		return nil
	}
	s = s.DeepCopy()
	s.Data[corev1.TLSCertKey] = []byte(certsPEM(append([]*x509.Certificate{sub.Certificate}, sub.Chain...)))
	s.Data["ca.crt"] = []byte(certsPEM([]*x509.Certificate{sub.Anchor}))
	// Update, not patch: the key it was checked against must still be the
	// one there.
	if err := r.Update(ctx, s); err != nil {
		return err
	}
	setSubCANotAfter(c, sub.Certificate.NotAfter)
	msg := fmt.Sprintf("installed the orchestrator sub-CA your root signed (%s, runs to %s) in Secret %s, beside its key; Issuer %s signs the servers' certificates with it",
		sub.OrchestratorPin, day(sub.Certificate.NotAfter), s.Name, c.Spec.Security.ExternalCA.IssuerRef.Name)
	typ := corev1.EventTypeNormal
	if len(sub.Warnings) > 0 {
		msg, typ = msg+". "+strings.Join(sub.Warnings, ". "), corev1.EventTypeWarning
	}
	r.subCAEvent(c, "issued/"+sub.OrchestratorPin, typ, "SubCAIssued", msg)
	return nil
}

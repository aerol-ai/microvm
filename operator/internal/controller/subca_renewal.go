package controller

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The orchestrator sub-CA's renewal (plans/managed-sandbox-plane.md Phase
// 5 item 3, ER20; pkg/subcawire has the flow and the checks). In BYOC the
// customer's root signs a sub-CA for Aerol's orchestrator, and the cell's
// cert-manager CA Issuer signs every server certificate with it. It lives
// a year. This operator runs both halves, by the cell's shape:
//
//	cell (control-only, external CA): 60 days before the sub-CA runs out,
//	  a CSR on the same key ─► the cell; once signed, checks it again,
//	  puts it in the Issuer's Secret (the key stays), tells the cell
//	remote cell (the customer's side): reads the open renewal, checks the
//	  current certificate chains to its own root (its nodes' ca.crt, never
//	  the cell's word) and the key is on rolePins.orchestrator, then either
//	  asks subCAIssuerRef (one CertificateRequest per renewal) or, when
//	  that is unset, refused or too wide, leaves the CSR in a Secret for a
//	  person to sign; checks the certificate; hands it to the cell
//
// The key never changes, so the role pins and the cluster id hold. A
// certificate wider than the one it replaces (other name limits, a looser
// path length, more uses) is never posted or installed: a person decides. cert-
// manager's CA issuer cannot set a path length on a CA it signs, so a
// renewal through it from a sub-CA with path length 0 always goes to the
// person.
//
// Each event is sent once per state, not at every pass, and a renewal
// never makes a second CertificateRequest.

const (
	// subCARenewBefore is how long before the sub-CA runs out the cell
	// asks for a new one: time for a person to sign by hand.
	subCARenewBefore = 60 * 24 * time.Hour
	// subCALifetime is how long the customer's operator asks its issuer
	// to make the new sub-CA last.
	subCALifetime = 365 * 24 * time.Hour
	// subCARead is how often the customer's operator reads the renewal
	// from the cell while nothing is open.
	subCARead = 10 * time.Minute
	// subCAReadNear is how often a cell near an end (the sub-CA's, or
	// its root's) reads its renewal (readSubCARenewal).
	subCAReadNear = 5 * time.Minute
	// LabelSubCARenewal marks the CertificateRequest of one renewal: the
	// first 32 hex digits of its ID (a label holds 63).
	LabelSubCARenewal = "aerolvm.io/sub-ca-renewal"
	// annotationSubCARenewal is the full renewal ID on it.
	annotationSubCARenewal = "aerolvm.io/sub-ca-renewal-id"
)

// SubCARenewalSecret is the Secret a person signs a renewal through.
func SubCARenewalSecret(cluster string) string { return cluster + "-sub-ca-renewal" }

// Keys of that Secret.
const (
	subCAKeyID      = "id"
	subCAKeyCSR     = "csr.pem"
	subCAKeyCurrent = "current.pem"
	subCAKeySigned  = "signed.pem"
)

var (
	issuerGVK             = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "Issuer"}
	certificateRequestGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "CertificateRequest"}
)

// The extensions a renewal CSR asks for, copied from the current sub-CA:
// it is a CA, what it may do, its name limits, and the uses of what it
// signs.
var subCACopiedExtensions = []asn1.ObjectIdentifier{
	{2, 5, 29, 19}, // basic constraints
	{2, 5, 29, 15}, // key usage
	{2, 5, 29, 30}, // name constraints
	{2, 5, 29, 37}, // extended key usage
}

// cert-manager's names for the key usages and extended key usages (its
// spec.usages). A CertificateRequest must name exactly the usages its CSR
// carries, or cert-manager refuses it, so the renewal asks for the
// current sub-CA's own.
var (
	cmKeyUsages = []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digital signature"},
		{x509.KeyUsageContentCommitment, "content commitment"},
		{x509.KeyUsageKeyEncipherment, "key encipherment"},
		{x509.KeyUsageDataEncipherment, "data encipherment"},
		{x509.KeyUsageKeyAgreement, "key agreement"},
		{x509.KeyUsageCertSign, "cert sign"},
		{x509.KeyUsageCRLSign, "crl sign"},
		{x509.KeyUsageEncipherOnly, "encipher only"},
		{x509.KeyUsageDecipherOnly, "decipher only"},
	}
	cmExtKeyUsages = map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:                        "any",
		x509.ExtKeyUsageServerAuth:                 "server auth",
		x509.ExtKeyUsageClientAuth:                 "client auth",
		x509.ExtKeyUsageCodeSigning:                "code signing",
		x509.ExtKeyUsageEmailProtection:            "email protection",
		x509.ExtKeyUsageIPSECEndSystem:             "ipsec end system",
		x509.ExtKeyUsageIPSECTunnel:                "ipsec tunnel",
		x509.ExtKeyUsageIPSECUser:                  "ipsec user",
		x509.ExtKeyUsageTimeStamping:               "timestamping",
		x509.ExtKeyUsageOCSPSigning:                "ocsp signing",
		x509.ExtKeyUsageMicrosoftServerGatedCrypto: "microsoft sgc",
		x509.ExtKeyUsageNetscapeServerGatedCrypto:  "netscape sgc",
	}
)

// subCAUsages is the CertificateRequest's spec.usages for a renewal of
// current: its key usages, then its extended key usages in its own order
// (cert-manager compares that list in order). A use cert-manager has no
// name for is left out: the new certificate then has fewer uses, which
// NoWider allows. With no key usage on current the CSR carries none, so
// cert-manager compares nothing, and "cert sign" alone asks for the least.
func subCAUsages(current *x509.Certificate) []any {
	var out []any
	for _, ku := range cmKeyUsages {
		if current.KeyUsage&ku.bit != 0 {
			out = append(out, ku.name)
		}
	}
	if current.KeyUsage == 0 {
		out = append(out, "cert sign")
	}
	for _, u := range current.ExtKeyUsage {
		if name, ok := cmExtKeyUsages[u]; ok {
			out = append(out, name)
		}
	}
	return out
}

// subCAFetch is the last renewal read from a remote cell.
type subCAFetch struct {
	rec *subcawire.Renewal
	at  time.Time
}

// subCAMemory is what the renewal keeps of one cluster between passes.
// It is keyed by the cluster's name, so it goes when the cluster does
// (forgetSubCA), and it holds the cluster's UID, so a cluster made again
// under the same name starts with none: no event it never got counts as
// told, and no renewal read for the old one stands in.
type subCAMemory struct {
	uid types.UID
	// event names the state the last event told: a state is told once.
	event string
	// fetched is the last renewal read from a remote cell.
	fetched *subCAFetch
	// reissued is when each node Certificate was last asked to be signed
	// again for a renewed sub-CA. An entry older than subCAReissue
	// throttles nothing, so each pass drops those (a node that left).
	reissued map[string]time.Time
	// anchorEvents is, for each topic, the state the last root event told
	// (anchorEvent). The root's states hold alongside a renewal's, so they
	// keep slots of their own.
	anchorEvents map[string]string
	// anchorAsked is, for each node Certificate asked to be signed again
	// because it carries an older copy of the root, which copy it was
	// asked for and when. One still old after that is behind, and is said,
	// not asked again, until anchorReissueRetry.
	anchorAsked map[string]anchorAsk
}

// anchorAsk is one node Certificate asked to move to the root copy target
// (its SHA-256, hex) at at.
type anchorAsk struct {
	target string
	at     time.Time
}

// subCAMemoryLocked is c's memory, made or started again as needed;
// r.subCAMu is held.
func (r *ClusterReconciler) subCAMemoryLocked(c *v1.AerolCluster) *subCAMemory {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	m := r.subCAMem[key]
	if m == nil || m.uid != c.UID {
		if r.subCAMem == nil {
			r.subCAMem = map[types.NamespacedName]*subCAMemory{}
		}
		m = &subCAMemory{uid: c.UID}
		r.subCAMem[key] = m
	}
	return m
}

// reconcileSubCARenewal runs this cell's half of the renewal. It never
// fails the pass: a step that did not happen is tried at the next one.
func (r *ClusterReconciler) reconcileSubCARenewal(ctx context.Context, c *v1.AerolCluster, api AerolAPI) {
	if !externalCA(c) {
		return
	}
	var err error
	switch {
	case controlOnly(c):
		err = r.renewOwnSubCA(ctx, c, api)
	case remoteOrchestrator(c) != nil && rolePins(c) != nil:
		// The customer's root first (trust_anchor_customer.go): its own
		// copies move whatever the cell does, and a renewal signed below
		// takes the newest one to the cell.
		if err := r.moveCustomerRoot(ctx, c); err != nil {
			log.FromContext(ctx).Info("moving the copies of the customer's root failed; retrying", "err", err.Error())
		}
		err = r.signRemoteSubCA(ctx, c, api)
	}
	if err != nil {
		log.FromContext(ctx).Info("sub-CA renewal step failed; retrying", "err", err.Error())
	}
}

// subCAEvent sends an event once for each state: key names the state, and
// the same key again sends nothing.
func (r *ClusterReconciler) subCAEvent(c *v1.AerolCluster, key, typ, reason, msg string) {
	r.subCAMu.Lock()
	m := r.subCAMemoryLocked(c)
	same := m.event == key
	m.event = key
	r.subCAMu.Unlock()
	if !same {
		r.event(c, typ, reason, msg)
	}
}

func setSubCANotAfter(c *v1.AerolCluster, t time.Time) {
	subCANotAfter.WithLabelValues(c.Namespace, c.Name).Set(float64(t.Unix()))
}

// forgetSubCA drops a cluster's aerolvm_sub_ca_not_after_seconds and the
// renewal's memory of it once it is deleted: a date left behind would page
// at 30 days for a cell that is gone, and the memory would stay for the
// life of the operator.
func (r *ClusterReconciler) forgetSubCA(name types.NamespacedName) {
	subCANotAfter.DeleteLabelValues(name.Namespace, name.Name)
	cellAnchorNotAfter.DeleteLabelValues(name.Namespace, name.Name)
	cellRootNotAfter.DeleteLabelValues(name.Namespace, name.Name)
	r.subCAMu.Lock()
	delete(r.subCAMem, name)
	r.subCAMu.Unlock()
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// --- the cell's half ---

// renewOwnSubCA renews the sub-CA the cell's CA Issuer signs with.
func (r *ClusterReconciler) renewOwnSubCA(ctx context.Context, c *v1.AerolCluster, api AerolAPI) error {
	// The date the alert pages on comes first, from the copy the servers
	// send, so it is there whatever stops the renewal below: a
	// ClusterIssuer, an Issuer this operator may not read, one that is not
	// a CA issuer, or none. Once the Issuer's Secret is read, the earlier
	// of the two counts: a server still on the old copy fails when that
	// runs out, whatever the Secret holds.
	copyEnds, haveCopy := r.nodeSubCAEnds(ctx, c)
	if haveCopy {
		setSubCANotAfter(c, copyEnds)
	}
	gauge := func(t time.Time) {
		if haveCopy && copyEnds.Before(t) {
			t = copyEnds
		}
		setSubCANotAfter(c, t)
	}
	ref := c.Spec.Security.ExternalCA.IssuerRef
	if ref.Kind != issuerGVK.Kind {
		r.subCAEvent(c, "by-hand/cluster-issuer", corev1.EventTypeWarning, "SubCARenewalByHand",
			"the node issuer is ClusterIssuer "+ref.Name+": its CA Secret is in cert-manager's own namespace, which this operator does not read. Renew the orchestrator sub-CA by hand before it runs out")
		return nil
	}
	iss := &unstructured.Unstructured{}
	iss.SetGroupVersionKind(issuerGVK)
	// Past the cache: one object a pass, and no watch on every Issuer.
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: ref.Name}, iss); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil // the node certificates say so already
		}
		if apierrors.IsForbidden(err) {
			r.subCAEvent(c, "by-hand/forbidden", corev1.EventTypeWarning, "SubCARenewalByHand",
				"this operator may not read Issuer "+ref.Name+" (the chart grants it with cluster.externalCA on a control-only cell), so it cannot renew the orchestrator sub-CA. Renew it by hand before it runs out")
			return nil
		}
		return err
	}
	secretName, _, _ := unstructured.NestedString(iss.Object, "spec", "ca", "secretName")
	if secretName == "" {
		r.subCAEvent(c, "by-hand/not-ca", corev1.EventTypeWarning, "SubCARenewalByHand",
			"Issuer "+ref.Name+" is not a CA issuer (no spec.ca.secretName), so this operator cannot renew the CA it signs with. Renew the orchestrator sub-CA by hand before it runs out")
		return nil
	}
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: secretName}, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	chain, err := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
	if err != nil {
		r.subCAEvent(c, "bad-secret/"+err.Error(), corev1.EventTypeWarning, "SubCARenewalRefused", "Secret "+secretName+" tls.crt: "+err.Error())
		return nil
	}
	sub := chain[0]
	gauge(sub.NotAfter)
	// The root the servers trust (#2797, trust_anchor.go): its end as a
	// metric, a renewed copy a person put in the mailbox, and the server
	// certificates that still carry an older copy.
	anchor, aerr := issuerAnchor(&s)
	if anchor == nil && aerr == nil {
		aerr = errNoCACrt
	}
	r.noAnchor(c, secretName, aerr)
	r.restoreAnchorMove(c, &s, anchor)
	if anchor != nil {
		setAnchorNotAfter(c, anchor.NotAfter)
		// In status too, for a fleet that reads the AerolClusters and
		// scrapes no operator. Only when it changes: the status write that
		// ends each pass then sends the same bytes, which the API server
		// does not store again.
		if at := c.Status.AnchorNotAfter; at == nil || !at.Time.Equal(anchor.NotAfter) {
			t := metav1.NewTime(anchor.NotAfter)
			c.Status.AnchorNotAfter = &t
		}
	}
	if moved, err := r.personAnchor(ctx, c, &s); err != nil || moved {
		return err // moved: the next pass reads the Secret as it is now
	}
	r.reissueNodeCerts(ctx, c, sub, anchor)
	// Far from the end, it still looks (every subCARead) for a renewal it
	// installed but could not close: an open one stops the next. A root
	// with less than anchorRenewBefore left opens one too, so the
	// customer's renewed root has a way in; it waits open until then.
	subNear := sub.NotAfter.Sub(r.now()) <= subCARenewBefore
	near := subNear || (anchor != nil && anchor.NotAfter.Sub(r.now()) <= anchorRenewBefore)
	maxAge := subCARead
	if near {
		maxAge = subCAReadNear
	}
	rec, err := r.readSubCARenewal(ctx, c, api, maxAge)
	if err != nil {
		return err
	}
	moved := subCARenewalMoved(chain, rec)
	switch {
	case moved && !near:
		r.subCAEvent(c, "moved/"+rec.ID, corev1.EventTypeNormal, "SubCARenewalMoved", fmt.Sprintf(
			"renewal %s cannot be installed over the certificate the issuer's Secret holds now (another key, name or CA, or narrower limits). A new renewal replaces it once the sub-CA (runs out %s) is within %d days of its end",
			short(rec.ID), day(sub.NotAfter), int(subCARenewBefore.Hours()/24)))
		return nil
	case moved:
		// Asked again below, for the Secret's certificate: the leader
		// replaces the open renewal with it.
	case rec != nil && rec.State() == subcawire.StateSigned:
		return r.installSubCA(ctx, c, api, &s, chain, rec, gauge)
	case !near:
		return nil
	case rec != nil && rec.State() == subcawire.StatePending:
		r.subCAEvent(c, "waits/"+rec.ID, corev1.EventTypeNormal, "SubCARenewalWaits", fmt.Sprintf(
			"renewal %s of the orchestrator sub-CA (runs out %s) waits for the customer's operator to have its root sign it", short(rec.ID), day(sub.NotAfter)))
		return nil
	case !subNear && rec != nil && rec.State() == subcawire.StateInstalled && r.now().Sub(time.Unix(0, rec.InstalledAt)) < anchorRenewalGap:
		// Only the root is near: no new renewal within anchorRenewalGap of
		// the last install, whatever it moved. A customer's operator from
		// before #2797 signs each one and hands in no root, and one whose
		// root the cell refused would hand in the same root: each would
		// be a new sub-CA, a CertificateRequest and a re-issue of every
		// server, back to back. The sub-CA's own end is not held back.
		at := time.Unix(0, rec.InstalledAt)
		r.anchorEvent(c, "anchor-renewal-paused", rec.ID, corev1.EventTypeNormal, "SubCARenewalPaused", fmt.Sprintf(
			"the copy of the customer's root this cell trusts runs out %s, and renewal %s was installed %s: the next renewal for the root opens from %s, unless the sub-CA (runs out %s) nears its own end first",
			day(anchor.NotAfter), short(rec.ID), day(at), day(at.Add(anchorRenewalGap)), day(sub.NotAfter)))
		return nil
	}
	key, err := parsePrivateKey(s.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		r.subCAEvent(c, "bad-key/"+err.Error(), corev1.EventTypeWarning, "SubCARenewalRefused", "Secret "+secretName+" tls.key: "+err.Error())
		return nil
	}
	csr, err := renewalCSR(sub, key)
	if err != nil {
		return err
	}
	out, err := api.RequestSubCARenewal(ctx, subcawire.RequestBody{CSR: csr, Current: string(s.Data[corev1.TLSCertKey])})
	if err != nil {
		if aerolapi.IsCode(err, subcawire.ErrCodeRefused) {
			r.subCAEvent(c, "refused/"+err.Error(), corev1.EventTypeWarning, "SubCARenewalRefused",
				"the cell refused the renewal of the orchestrator sub-CA: "+err.Error()+". Renew it by hand before "+day(sub.NotAfter))
			return nil
		}
		return quietOldCell(err)
	}
	r.rememberSubCA(c, &out)
	if moved && out.ID == rec.ID {
		// The leader kept it: a server is on a build that cannot replace
		// a renewal. The next pass asks again.
		r.subCAEvent(c, "kept/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalByHand", fmt.Sprintf(
			"renewal %s cannot be installed over the certificate the issuer's Secret holds now (another key, name or CA, or narrower limits), and the cell keeps it until every server can replace it. Upgrade the servers, or renew the orchestrator sub-CA by hand before %s",
			short(rec.ID), day(sub.NotAfter)))
		return nil
	}
	why := "the orchestrator sub-CA runs out " + day(sub.NotAfter)
	if !subNear {
		why = "the copy of the customer's root this cell trusts runs out " + day(anchor.NotAfter) + " (the customer's operator signs this renewal once its root is renewed on the same key, and hands the renewed root in with it)"
	}
	r.subCAEvent(c, "requested/"+out.ID, corev1.EventTypeNormal, "SubCARenewalRequested", fmt.Sprintf(
		"%s; asked the customer's operator to have its root sign a new certificate on the same key (renewal %s)", why, short(out.ID)))
	return nil
}

// subCARenewalMoved: the open renewal rec cannot be installed over
// chain[0], the certificate in the Issuer's Secret now (a person put in
// one on another key, name or CA), so a request for chain[0] replaces it
// at the leader. The rule is subcawire.Stranded, which the leader asks
// too: what it is not, installSubCA handles. A certificate made by hand
// on the same key that ends before the signed one is not "moved": the
// signed one goes in over it. Nor is rec's own signed certificate (this
// operator put it in and stopped before it said "installed"), or one that
// runs as long (overtaken: installSubCA closes rec).
func subCARenewalMoved(chain []*x509.Certificate, rec *subcawire.Renewal) bool {
	return rec != nil && subcawire.Stranded(*rec, chain[0])
}

// installSubCA puts a signed renewal in the Issuer's Secret: the new
// certificate in place of the first one of tls.crt, the rest of the chain
// and the key as they are. It checks the certificate again against the
// one it replaces, whatever the cell checked. gauge takes the new end.
func (r *ClusterReconciler) installSubCA(ctx context.Context, c *v1.AerolCluster, api AerolAPI, s *corev1.Secret, chain []*x509.Certificate, rec *subcawire.Renewal, gauge func(time.Time)) error {
	issued, err := subcawire.ParseChain(rec.Certificate)
	if err != nil {
		return err
	}
	switch {
	case bytes.Equal(chain[0].Raw, issued[0].Raw):
		// Put in at an earlier pass; the cell did not hear of it.
	case !issued[0].NotAfter.After(chain[0].NotAfter):
		// A newer certificate is in the Secret already (a person renewed
		// by hand): the renewal is overtaken, and closing it lets the
		// next one open.
		r.subCAEvent(c, "overtaken/"+rec.ID, corev1.EventTypeNormal, "SubCARenewalOvertaken", fmt.Sprintf(
			"renewal %s is closed without installing it: the issuer's certificate already runs to %s", short(rec.ID), day(chain[0].NotAfter)))
	default:
		csr, err := subcawire.ParseCSR(rec.CSR)
		if err != nil {
			return err
		}
		key, err := parsePrivateKey(s.Data[corev1.TLSPrivateKeyKey])
		if err != nil {
			return err
		}
		if err := subcawire.CheckRenewal(csr, chain[0], issued[0]); err != nil {
			r.subCAEvent(c, "refused/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalRefused",
				fmt.Sprintf("renewal %s was not installed: %v. Renew the orchestrator sub-CA by hand before %s", short(rec.ID), err, day(chain[0].NotAfter)))
			return nil
		}
		if !samePublicKey(key, issued[0]) {
			r.subCAEvent(c, "refused-key/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalRefused",
				fmt.Sprintf("renewal %s was not installed: its certificate is not on the key in the issuer's Secret. Renew the orchestrator sub-CA by hand before %s", short(rec.ID), day(chain[0].NotAfter)))
			return nil
		}
		if issued[0].NotBefore.After(r.now()) {
			// Signed by a clock a moment ahead of this one (the leader
			// allows subcawire.ClockSkew). Installed now, every server
			// would be signed again onto a CA whose chains fail until it
			// starts; a later pass installs it.
			log.FromContext(ctx).Info("the renewed sub-CA starts later; installing it then", "renewal", short(rec.ID), "notBefore", issued[0].NotBefore)
			return nil
		}
		// The customer's root, renewed on its own key, when the renewal
		// carries it (#2797, trust_anchor.go): checked as a copy that came
		// over the wire, then proven, then moved with the sub-CA in the
		// same Update. One refused is told, and the sub-CA goes in with the
		// root it had.
		cur, _ := issuerAnchor(s)
		root, aerr := appendedAnchor(cur, issued, r.now())
		if aerr == nil && root != nil {
			aerr = r.anchorProof(ctx, c, root, append([]*x509.Certificate{issued[0]}, chain[1:]...))
		}
		if aerr != nil {
			r.subCAEvent(c, "anchor-refused/"+rec.ID, corev1.EventTypeWarning, "TrustAnchorRefused", fmt.Sprintf(
				"renewal %s carries a root this cell does not take: %v. The sub-CA goes in with the root it had; give the customer's renewed root by hand (Secret %s, key %s) if it is theirs",
				short(rec.ID), aerr, enrollwire.SubCAIssueSecret(c.Name), anchorPEMKey))
			root = nil
		}
		var moveRec *v1.TrustAnchorStatus
		if root != nil {
			s.Data[corev1.TLSCertKey] = anchoredChain(issued[0], chain[1:], root)
			s.Data["ca.crt"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
			moveRec = r.anchorMove(cur, root, "renewal/"+rec.ID)
			stampAnchorMove(s, moveRec)
		} else {
			var crt bytes.Buffer
			crt.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued[0].Raw}))
			for _, above := range chain[1:] {
				crt.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: above.Raw}))
			}
			s.Data[corev1.TLSCertKey] = crt.Bytes()
		}
		// Update, not patch: the read's version makes a change by anyone
		// else since then fail, and the next pass reads it again.
		if err := r.Update(ctx, s); err != nil {
			return err
		}
		gauge(issued[0].NotAfter)
		if moveRec != nil {
			r.recordAnchorMove(c, moveRec)
		}
		r.subCAEvent(c, "installed/"+rec.ID, corev1.EventTypeNormal, "SubCARenewed", fmt.Sprintf(
			"the orchestrator sub-CA now runs to %s (renewal %s); the issuer signs with the same key", day(issued[0].NotAfter), short(rec.ID)))
	}
	out, err := api.SubCARenewalInstalled(ctx, rec.ID)
	if err != nil {
		return quietOldCell(err)
	}
	r.rememberSubCA(c, &out)
	return nil
}

// reissueNodeCerts asks cert-manager to sign again each node certificate
// of the cell whose Secret still carries an older copy of the sub-CA. A
// node checks a peer's whole chain, as the peer sends it, so a server
// certificate signed before the renewal fails when the old copy runs out,
// however long the certificate itself has left; cert-manager renews it
// only by its own dates. The key stays (rotationPolicy Never), so the
// node keeps the key the cluster pinned. It runs at every pass, from
// what the Secrets hold, so a sub-CA a person renewed by hand moves the
// servers too. A Certificate is asked at most once per subCAReissue, so
// an issuer that keeps failing is not asked at every pass.
//
// It also asks again for a certificate that carries an older copy of
// anchor, the root the issuer's Secret holds (#2797): cert-manager writes
// ca.crt only when it issues, so a server's trust moves only then. At most
// nodeReissueAtOnce Certificates issue at once; the rest wait for a later
// pass.
func (r *ClusterReconciler) reissueNodeCerts(ctx context.Context, c *v1.AerolCluster, sub, anchor *x509.Certificate) {
	list, err := r.nodeCertSecrets(ctx, c)
	if err != nil {
		log.FromContext(ctx).Info("read the node certificates for the renewed sub-CA failed; retrying", "err", err.Error())
		return
	}
	target := ""
	if anchor != nil {
		sum := sha256.Sum256(anchor.Raw)
		target = hex.EncodeToString(sum[:])
	}
	r.subCAMu.Lock()
	m := r.subCAMemoryLocked(c)
	for name, at := range m.reissued {
		if r.now().Sub(at) >= subCAReissue {
			delete(m.reissued, name)
		}
	}
	for name, a := range m.anchorAsked {
		if a.target != target || r.now().Sub(a.at) >= anchorReissueRetry {
			delete(m.anchorAsked, name)
		}
	}
	r.subCAMu.Unlock()
	budget := -1 // counted once something needs asking
	var asked, behind []string
	for i := range list {
		s := &list[i]
		chain, err := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
		if err != nil {
			continue
		}
		forSub := sub != nil && carriesOlderCopy(chain[1:], sub)
		forAnchor := olderAnchorCopy(s, anchor)
		if !forSub && !forAnchor {
			continue
		}
		name := NodeCert(s.Labels[LabelNode])
		if !forSub {
			// Asked once for this copy already: cert-manager copies ca.crt
			// from its issuer's CA Secret, so one still old is that
			// Secret's doing, and asking again changes nothing.
			r.subCAMu.Lock()
			a, was := m.anchorAsked[name]
			r.subCAMu.Unlock()
			if was {
				if r.now().Sub(a.at) >= subCAReissue {
					behind = append(behind, name)
				}
				continue
			}
		}
		if budget < 0 {
			issuing, err := r.issuingNow(ctx, c)
			if err != nil {
				log.FromContext(ctx).Info("count the node certificates issuing failed; retrying", "err", err.Error())
				return
			}
			budget = nodeReissueAtOnce - issuing
		}
		if budget <= 0 {
			continue // the rest wait for a later pass; those behind are still told
		}
		ok, err := r.reissue(ctx, c, s.Namespace, name)
		if err != nil {
			log.FromContext(ctx).Info("ask cert-manager to sign a node certificate again failed; retrying", "certificate", name, "err", err.Error())
			continue
		}
		if ok {
			asked = append(asked, name)
			budget--
			if forAnchor {
				r.subCAMu.Lock()
				if m.anchorAsked == nil {
					m.anchorAsked = map[string]anchorAsk{}
				}
				m.anchorAsked[name] = anchorAsk{target: target, at: r.now()}
				r.subCAMu.Unlock()
			}
		}
	}
	if len(asked) > 0 {
		what := fmt.Sprintf("the root was renewed on the same key (the newest copy runs to %s)", day(anchor.NotAfter))
		if sub != nil {
			what = fmt.Sprintf("the orchestrator sub-CA or the root was renewed (the sub-CA now to %s)", day(sub.NotAfter))
		}
		r.event(c, corev1.EventTypeNormal, "SubCANodeCertsReissued", fmt.Sprintf(
			"%s; asked cert-manager to sign these again on the same key, so none carries an old copy when it runs out: %s", what, strings.Join(asked, ", ")))
	}
	if len(behind) > 0 {
		slices.Sort(behind)
		r.anchorEvent(c, "behind", "behind/"+target+"/"+strings.Join(behind, ","), corev1.EventTypeWarning, "RootReissueBehind", fmt.Sprintf(
			"these node certificates still carry an older copy of the root than the one that runs to %s, an hour after cert-manager was asked to sign them again: %s. cert-manager copies ca.crt from its issuer's CA Secret, so that Secret is behind: issue its CA again under the renewed root (aerolvm k8s root renew does it for the install's own root). They are asked again once a day",
			day(anchor.NotAfter), strings.Join(behind, ", ")))
	}
}

// anchorReissueRetry is how long a node Certificate that is behind the root
// (asked once, still old) waits before it is asked again: its issuer's CA
// Secret may have been put right by then, and nothing else asks.
const anchorReissueRetry = 24 * time.Hour

// nodeCertSecrets is the cluster's node certificate Secrets, as cert-
// manager writes them from the operator's Certificates (externalca.go).
func (r *ClusterReconciler) nodeCertSecrets(ctx context.Context, c *v1.AerolCluster) ([]corev1.Secret, error) {
	// A node's Certificate and Secret are in the namespace its pod runs
	// in (nodeCertificate): the cell's, and the worker namespace for a
	// remote cell's workers (#2797: their copies of the root move too).
	var out []corev1.Secret
	for _, ns := range r.nodeNamespaces(c) {
		var list corev1.SecretList
		if err := r.List(ctx, &list, client.InNamespace(ns), client.MatchingLabels{LabelCluster: c.Name, LabelManagedBy: "aerolvm-operator"}, client.HasLabels{LabelNode}); err != nil {
			return nil, err
		}
		out = append(out, list.Items...)
	}
	return out, nil
}

// nodeSubCAEnds is when the sub-CA copy the cell's servers send runs out:
// the earliest end of the CA that signed a node certificate, from the
// copy beside it in its Secret. ok is false when no Secret holds one.
func (r *ClusterReconciler) nodeSubCAEnds(ctx context.Context, c *v1.AerolCluster) (ends time.Time, ok bool) {
	list, err := r.nodeCertSecrets(ctx, c)
	if err != nil {
		log.FromContext(ctx).Info("read the node certificates for the sub-CA's end failed; retrying", "err", err.Error())
		return time.Time{}, false
	}
	for i := range list {
		chain, err := subcawire.ParseChain(string(list[i].Data[corev1.TLSCertKey]))
		if err != nil {
			continue
		}
		for _, ca := range chain[1:] {
			if chain[0].CheckSignatureFrom(ca) == nil {
				if !ok || ca.NotAfter.Before(ends) {
					ends, ok = ca.NotAfter, true
				}
				break
			}
		}
	}
	return ends, ok
}

// subCAReissue is how often one Certificate is asked again while its
// Secret still carries the old copy.
const subCAReissue = time.Hour

// carriesOlderCopy says whether a chain holds the sub-CA (its name and
// key) in a copy that runs out before sub.
func carriesOlderCopy(chain []*x509.Certificate, sub *x509.Certificate) bool {
	for _, ca := range chain {
		if bytes.Equal(ca.RawSubject, sub.RawSubject) && bytes.Equal(ca.RawSubjectPublicKeyInfo, sub.RawSubjectPublicKeyInfo) && ca.NotAfter.Before(sub.NotAfter) {
			return true
		}
	}
	return false
}

// reissue sets the Issuing condition of c's node Certificate name, in ns
// (where its node's pod runs), as cmctl renew does, unless it is issuing
// already or was asked within subCAReissue. Node names are one cluster's,
// so the memory keys by name alone.
func (r *ClusterReconciler) reissue(ctx context.Context, c *v1.AerolCluster, ns, name string) (bool, error) {
	r.subCAMu.Lock()
	last, ok := r.subCAMemoryLocked(c).reissued[name]
	r.subCAMu.Unlock()
	if ok && r.now().Sub(last) < subCAReissue {
		return false, nil
	}
	cert := &unstructured.Unstructured{}
	cert.SetGroupVersionKind(certificateGVK)
	if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, cert); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil // the node is going; its Secret goes with it
		}
		return false, err
	}
	if st, _, _ := crCondition(cert, "Issuing"); st == "True" {
		return false, nil
	}
	conds, _, _ := unstructured.NestedSlice(cert.Object, "status", "conditions")
	kept := conds[:0]
	for _, raw := range conds {
		if m, _ := raw.(map[string]any); m["type"] != "Issuing" {
			kept = append(kept, raw)
		}
	}
	kept = append(kept, map[string]any{
		"type": "Issuing", "status": "True", "reason": "ManuallyTriggered",
		"message":            "the orchestrator sub-CA or the root was renewed: sign again on the same key",
		"lastTransitionTime": r.now().UTC().Format(time.RFC3339),
		"observedGeneration": cert.GetGeneration(),
	})
	if err := unstructured.SetNestedSlice(cert.Object, kept, "status", "conditions"); err != nil {
		return false, err
	}
	if err := r.Status().Update(ctx, cert); err != nil {
		return false, err
	}
	r.subCAMu.Lock()
	m := r.subCAMemoryLocked(c)
	if m.reissued == nil {
		m.reissued = map[string]time.Time{}
	}
	m.reissued[name] = r.now()
	r.subCAMu.Unlock()
	return true, nil
}

// renewalCSR asks for a new certificate on key with the current sub-CA's
// name, path length and key usages. It copies name limits too, should the
// sub-CA have any: none in BYOC (option A), but the renewal never widens.
func renewalCSR(sub *x509.Certificate, key crypto.Signer) (string, error) {
	return subCACSR(sub, key)
}

// subCACSR is the one builder of the orchestrator sub-CA's CSRs: every
// renewal's, and the first issue's (subca_issue.go). The CSR is on key and
// asks for shape's name and the limits shape carries (subCACopiedExtensions),
// byte for byte, and nothing else. A renewal's shape is the current sub-CA,
// so it never asks for more than that one has. The first issue's is
// firstSubCAShape, so a renewal of a sub-CA signed as asked asks for what
// the first CSR asked.
func subCACSR(shape *x509.Certificate, key crypto.Signer) (string, error) {
	tmpl := &x509.CertificateRequest{RawSubject: shape.RawSubject}
	for _, ext := range shape.Extensions {
		for _, id := range subCACopiedExtensions {
			if ext.Id.Equal(id) {
				tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, ext)
			}
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", fmt.Errorf("make the sub-CA's CSR: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// parsePrivateKey reads a PEM key as cert-manager writes one: PKCS#1,
// PKCS#8 or SEC 1.
func parsePrivateKey(raw []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM key")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("not a PKCS#1, PKCS#8 or EC private key")
}

func samePublicKey(key crypto.Signer, cert *x509.Certificate) bool {
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(cert.PublicKey)
}

// quietOldCell drops what a cell from before the routes (404) or below
// the cluster version that records a renewal answers: it renews nothing
// yet, and the next pass asks again.
func quietOldCell(err error) error {
	if aerolapi.IsStatus(err, http.StatusNotFound) || aerolapi.IsCode(err, upgradewire.ErrCodeClusterVersion) {
		return nil
	}
	return err
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// --- the customer's half ---

// signRemoteSubCA has the customer's root sign the cell's open renewal.
func (r *ClusterReconciler) signRemoteSubCA(ctx context.Context, c *v1.AerolCluster, api AerolAPI) error {
	rec, err := r.readSubCARenewal(ctx, c, api, subCARead)
	if err != nil || rec == nil {
		return err
	}
	// Whether the cell took the root handed in last (trust_anchor_customer.go).
	// It is the cell's word too, but it only decides whether that root is
	// handed in again: no trust moves on it.
	if err := r.settleAppendedRoot(ctx, c, rec); err != nil {
		return err
	}
	// Everything below is the cell's word. Each certificate is checked
	// against the root this cluster's own nodes trust before it counts,
	// the gauge included.
	roots, err := r.customerRoots(ctx, c)
	if err != nil {
		return err
	}
	if rec.State() == subcawire.StateInstalled {
		if issued, err := subcawire.ParseChain(rec.Certificate); err == nil && roots != nil && verifyUnderRoots(roots, issued, r.now()) == nil {
			setSubCANotAfter(c, issued[0].NotAfter)
		}
		return nil
	}
	csr, err := subcawire.ParseCSR(rec.CSR)
	if err != nil {
		return err
	}
	current, err := subcawire.ParseChain(rec.Current)
	if err != nil {
		return err
	}
	if subcawire.RenewalID(csr, current[0]) != rec.ID {
		return fmt.Errorf("renewal %s does not name its CSR and current certificate", short(rec.ID))
	}
	if roots == nil {
		r.subCAEvent(c, "no-roots/"+rec.ID, corev1.EventTypeNormal, "SubCARenewalWaits", fmt.Sprintf(
			"renewal %s of the orchestrator sub-CA waits: no node certificate Secret of this cluster holds ca.crt yet, so this operator cannot check the cell's current sub-CA against your root, and signs nothing", short(rec.ID)))
		return nil
	}
	// The limits a renewal must keep are the current certificate's, so it
	// must be the one the customer's root signed. A cell that lies could
	// otherwise send a certificate it made itself on the sub-CA key, with
	// no limits, and the "no wider" checks below would pass anything.
	if err := verifyUnderRoots(roots, current, r.now()); err != nil {
		r.subCAEvent(c, "refused-current/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalRefused", fmt.Sprintf(
			"renewal %s: the current sub-CA the cell sent does not chain to your root (the ca.crt of this cluster's node certificates): %v. Nothing is signed", short(rec.ID), err))
		return nil
	}
	setSubCANotAfter(c, current[0].NotAfter)
	if rec.State() == subcawire.StateSigned {
		return nil // the cell installs it
	}
	if err := subcawire.CheckRequest(csr, current[0]); err != nil {
		r.subCAEvent(c, "refused/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalRefused", fmt.Sprintf("renewal %s: %v", short(rec.ID), err))
		return nil
	}
	if !pinned(rolePins(c).Orchestrator, subcawire.KeyHash(csr.RawSubjectPublicKeyInfo)) {
		r.subCAEvent(c, "refused-pin/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalRefused", fmt.Sprintf(
			"renewal %s asks to renew a CA whose key (%s) is not on security.externalCA.rolePins.orchestrator, so it is not signed", short(rec.ID), subcawire.KeyHash(csr.RawSubjectPublicKeyInfo)))
		return nil
	}
	if r.holdRenewal(ctx, c, rec, current) {
		return nil
	}
	check := func(issued []*x509.Certificate) error {
		if err := subcawire.CheckRenewal(csr, current[0], issued[0]); err != nil {
			return err
		}
		if err := subcawire.CheckStarted(issued[0], r.now()); err != nil {
			return err
		}
		// The CA above the new certificate, as for the old one: the cell
		// checks this against its root too, but the customer hands in only
		// what its own root signed. At its start when that is a moment
		// ahead (CheckStarted allows ClockSkew): the signer's clock is not
		// this one.
		at := r.now()
		if issued[0].NotBefore.After(at) {
			at = issued[0].NotBefore
		}
		if err := verifyUnderRoots(roots, append(issued[:len(issued):len(issued)], current[1:]...), at); err != nil {
			return fmt.Errorf("it does not chain to your root (the ca.crt of this cluster's node certificates): %w", err)
		}
		return nil
	}
	why := "spec.orchestrator.remote.subCAIssuerRef is not set"
	if ref := remoteOrchestrator(c).SubCAIssuerRef; ref != nil && ref.Name != "" {
		issued, reason, err := r.subCAFromIssuer(ctx, c, *ref, renewalRequest(c, rec, current[0]), check)
		if err != nil {
			return err
		}
		if issued != "" {
			return r.postSubCA(ctx, c, api, rec, issued, "issuer "+ref.Name)
		}
		if reason == "" {
			return nil // the issuer is still at it
		}
		why = reason
	}
	return r.subCAByHand(ctx, c, api, rec, current[0], why, check)
}

// customerRoots is what this cluster's own nodes trust: the ca.crt of its
// node certificate Secrets, which the customer's issuer wrote ("ca.crt is
// the trust", externalca.go). Nothing the cell sends goes in it. nil when
// no Secret holds one yet.
func (r *ClusterReconciler) customerRoots(ctx context.Context, c *v1.AerolCluster) (*x509.CertPool, error) {
	list, err := r.nodeCertSecrets(ctx, c)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	found := false
	for i := range list {
		if pool.AppendCertsFromPEM(list[i].Data["ca.crt"]) {
			found = true
		}
	}
	if !found {
		return nil, nil
	}
	return pool, nil
}

// verifyUnderRoots verifies chain[0], a CA, up to roots through the rest
// of chain, at now. A chain whose only way up is a CA on chain[0]'s own
// key does not count: whoever holds that key could have made chain[0]
// itself. A certificate run out does not count either: an old one on the
// same key, from before its limits were set, must not stand in for the
// current one.
func verifyUnderRoots(roots *x509.CertPool, chain []*x509.Certificate, now time.Time) error {
	inter := x509.NewCertPool()
	for _, ca := range chain[1:] {
		inter.AddCert(ca)
	}
	chains, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return err
	}
	for _, ch := range chains {
		ok := len(ch) > 1
		for _, above := range ch[1:] {
			if bytes.Equal(above.RawSubjectPublicKeyInfo, chain[0].RawSubjectPublicKeyInfo) {
				ok = false
			}
		}
		if ok {
			return nil
		}
	}
	return errors.New("it chains only to a CA on its own key")
}

// readSubCARenewal reads the renewal from the cell, or what it read in the
// last maxAge: the customer's side waits on things in its own cluster (an
// approval, a person), and a cell far from the end only looks for a
// renewal it installed but could not close. A cell near an end reads at
// most every subCAReadNear: a renewal signed for it is installed within
// minutes, and a root with two years left does not call the cell API at
// every pass for those two years. 0 reads now.
func (r *ClusterReconciler) readSubCARenewal(ctx context.Context, c *v1.AerolCluster, api AerolAPI, maxAge time.Duration) (*subcawire.Renewal, error) {
	r.subCAMu.Lock()
	last := r.subCAMemoryLocked(c).fetched
	r.subCAMu.Unlock()
	if last != nil && r.now().Sub(last.at) < maxAge {
		return last.rec, nil
	}
	rec, err := api.SubCARenewal(ctx)
	if err != nil {
		return nil, quietOldCell(err)
	}
	r.rememberSubCA(c, rec)
	return rec, nil
}

func (r *ClusterReconciler) rememberSubCA(c *v1.AerolCluster, rec *subcawire.Renewal) {
	r.subCAMu.Lock()
	defer r.subCAMu.Unlock()
	r.subCAMemoryLocked(c).fetched = &subCAFetch{rec: rec, at: r.now()}
}

func pinned(list []string, hash string) bool {
	for _, h := range list {
		if h == hash {
			return true
		}
	}
	return false
}

// subCARequest is one sub-CA CertificateRequest the operator asks the
// sub-CA issuer for: a renewal's, or the first signing's at enrollment.
type subCARequest struct {
	// id names it: the renewal ID, or a hash of the enrollment's CSR. The
	// request carries it whole in annotation, and its first 32 digits in
	// label (a label holds 63).
	id, csr           string
	label, annotation string
	// name is the CertificateRequest's name.
	name string
	// usages is spec.usages: exactly the CSR's, or cert-manager refuses.
	usages []any
	// what names it in events: "the orchestrator sub-CA's renewal".
	what string
	// waits is the reason of the event sent while it waits for approval.
	waits string
}

// renewalRequest is rec's request, with current's usages.
func renewalRequest(c *v1.AerolCluster, rec *subcawire.Renewal, current *x509.Certificate) subCARequest {
	return subCARequest{
		id: rec.ID, csr: rec.CSR, label: LabelSubCARenewal, annotation: annotationSubCARenewal,
		name: fmt.Sprintf("%s-sub-ca-%s", c.Name, rec.ID[:12]), usages: subCAUsages(current),
		what: "the orchestrator sub-CA's renewal", waits: "SubCARenewalWaits",
	}
}

// subCAFromIssuer asks the sub-CA issuer for req: one CertificateRequest,
// found by its label. It answers the signed certificate once it is ready
// and passes check; a reason when the person must sign instead; neither
// while it waits.
func (r *ClusterReconciler) subCAFromIssuer(ctx context.Context, c *v1.AerolCluster, ref v1.IssuerRef, req subCARequest, check func([]*x509.Certificate) error) (string, string, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(certificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
	// Past the cache: the namespace holds every node certificate's
	// requests too, and this one is looked for only while it is open.
	if err := r.apiReader().List(ctx, list, client.InNamespace(c.Namespace), client.MatchingLabels{req.label: req.id[:32]}); err != nil {
		if meta.IsNoMatchError(err) {
			return "", "cert-manager is not installed (no CertificateRequest kind)", nil
		}
		if apierrors.IsForbidden(err) {
			return "", "this operator may not ask for CertificateRequests: set cluster.orchestrator.remote.subCAIssuerRef in the chart, which grants it", nil
		}
		return "", "", err
	}
	var cr *unstructured.Unstructured
	for i := range list.Items {
		if list.Items[i].GetAnnotations()[req.annotation] == req.id {
			cr = &list.Items[i]
		}
	}
	if cr == nil {
		want := subCACertificateRequest(c, ref, req)
		if err := controllerutil.SetOwnerReference(c, want, r.Scheme); err != nil {
			return "", "", err
		}
		if err := r.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
			return "", "", err
		}
		return "", "", nil
	}
	name := cr.GetNamespace() + "/" + cr.GetName()
	if st, _, msg := crCondition(cr, "Denied"); st == "True" {
		return "", "CertificateRequest " + name + " was denied: " + msg, nil
	}
	if st, reason, msg := crCondition(cr, "Ready"); st == "False" && (reason == "Failed" || reason == "Denied") {
		return "", "CertificateRequest " + name + " failed: " + msg, nil
	}
	if st, _, msg := crCondition(cr, "InvalidRequest"); st == "True" {
		return "", "CertificateRequest " + name + " is invalid: " + msg, nil
	}
	if st, _, _ := crCondition(cr, "Approved"); st != "True" {
		r.subCAEvent(c, "waits-approval/"+req.id, corev1.EventTypeNormal, req.waits, fmt.Sprintf(
			"CertificateRequest %s (%s) waits for approval by your cert-manager approver, such as approver-policy, or by a person: cmctl approve -n %s %s", name, req.what, cr.GetNamespace(), cr.GetName()))
		return "", "", nil
	}
	if st, _, _ := crCondition(cr, "Ready"); st != "True" {
		return "", "", nil
	}
	raw, _, _ := unstructured.NestedString(cr.Object, "status", "certificate")
	pemBytes, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", "CertificateRequest " + name + " holds no PEM certificate", nil
	}
	issued, err := subcawire.ParseChain(string(pemBytes))
	if err != nil {
		return "", "CertificateRequest " + name + ": " + err.Error(), nil
	}
	if err := check(issued); err != nil {
		return "", "the certificate from CertificateRequest " + name + " cannot be used: " + err.Error(), nil
	}
	return string(pemBytes), "", nil
}

// subCACertificateRequest asks ref for a CA certificate on req's CSR, for
// subCALifetime, with req's usages.
func subCACertificateRequest(c *v1.AerolCluster, ref v1.IssuerRef, req subCARequest) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{
			"request":   base64.StdEncoding.EncodeToString([]byte(req.csr)),
			"isCA":      true,
			"duration":  subCALifetime.String(),
			"usages":    req.usages,
			"issuerRef": map[string]any{"group": "cert-manager.io", "kind": ref.Kind, "name": ref.Name},
		},
	}}
	u.SetGroupVersionKind(certificateRequestGVK)
	u.SetNamespace(c.Namespace)
	u.SetName(req.name)
	u.SetLabels(map[string]string{LabelName: "aerolvm", LabelCluster: c.Name, LabelManagedBy: "aerolvm-operator", req.label: req.id[:32]})
	u.SetAnnotations(map[string]string{req.annotation: req.id})
	return u
}

// crCondition is the status, reason and message of a CertificateRequest
// condition, "" when it has none.
func crCondition(u *unstructured.Unstructured, typ string) (status, reason, message string) {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, raw := range conds {
		m, _ := raw.(map[string]any)
		if m["type"] == typ {
			status, _ = m["status"].(string)
			reason, _ = m["reason"].(string)
			message, _ = m["message"].(string)
			return status, reason, message
		}
	}
	return "", "", ""
}

// subCAByHand is the person's way: the CSR and the current certificate in
// the Secret, a Warning that says what to sign and where, and once the
// person puts the certificate there, the same checks before it is posted.
func (r *ClusterReconciler) subCAByHand(ctx context.Context, c *v1.AerolCluster, api AerolAPI, rec *subcawire.Renewal, current *x509.Certificate, why string, check func([]*x509.Certificate) error) error {
	name := SubCARenewalSecret(c.Name)
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
	switch {
	case apierrors.IsNotFound(err):
		s = corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace,
			Labels: map[string]string{LabelName: "aerolvm", LabelCluster: c.Name, LabelManagedBy: "aerolvm-operator"}}}
		s.Data = subCASecretData(rec)
		if err := controllerutil.SetOwnerReference(c, &s, r.Scheme); err != nil {
			return err
		}
		if err := r.Create(ctx, &s); err != nil {
			return err
		}
	case err != nil:
		return err
	case string(s.Data[subCAKeyID]) != rec.ID:
		// A Secret from an earlier renewal: this one's CSR, and no
		// certificate yet.
		s.Data = subCASecretData(rec)
		if err := r.Update(ctx, &s); err != nil {
			return err
		}
	}
	signed := s.Data[subCAKeySigned]
	if len(bytes.TrimSpace(signed)) == 0 {
		r.subCAEvent(c, "by-hand/"+rec.ID+"/"+why, corev1.EventTypeWarning, "SubCARenewalNeedsSigning", fmt.Sprintf(
			"the cell's orchestrator sub-CA runs out %s and must be signed by a person (%s). Have your root sign the CSR in Secret %s/%s, key %s, as a CA certificate for at most a year, with the same name, path length, key usages and extended key usages as %s and no name limits; then put the PEM certificate in key %s of the same Secret",
			day(current.NotAfter), why, c.Namespace, name, subCAKeyCSR, subCAKeyCurrent, subCAKeySigned))
		return nil
	}
	sum := sha256.Sum256(signed)
	issued, err := subcawire.ParseChain(string(signed))
	if err == nil {
		err = check(issued)
	}
	if err != nil {
		r.subCAEvent(c, "by-hand-refused/"+hex.EncodeToString(sum[:]), corev1.EventTypeWarning, "SubCARenewalRefused", fmt.Sprintf(
			"the certificate in Secret %s/%s, key %s, is not used: %v. Put one there that passes", c.Namespace, name, subCAKeySigned, err))
		return nil
	}
	return r.postSubCA(ctx, c, api, rec, string(signed), "Secret "+name)
}

func subCASecretData(rec *subcawire.Renewal) map[string][]byte {
	return map[string][]byte{subCAKeyID: []byte(rec.ID), subCAKeyCSR: []byte(rec.CSR), subCAKeyCurrent: []byte(rec.Current)}
}

// postSubCA hands the checked certificate to the cell, with the customer's
// newest root after it when the cell's copy is older (#2797).
//
// It reads the renewal again first (design 8.5): one signed or replaced
// since the pass read it (another replica, a person) is not posted to,
// so the post never meets a conflict it could have seen.
func (r *ClusterReconciler) postSubCA(ctx context.Context, c *v1.AerolCluster, api AerolAPI, rec *subcawire.Renewal, cert, from string) error {
	latest, err := r.readSubCARenewal(ctx, c, api, 0)
	if err != nil {
		return err
	}
	if latest == nil || latest.ID != rec.ID || latest.State() != subcawire.StatePending {
		return nil // the next pass follows the record as it is now
	}
	root := r.rootToAppend(ctx, c, rec)
	if root != nil {
		cert = withRoot(cert, root)
	}
	out, err := api.SignSubCARenewal(ctx, subcawire.CertificateBody{ID: rec.ID, Certificate: cert})
	if err != nil {
		if aerolapi.IsCode(err, subcawire.ErrCodeRefused) {
			r.subCAEvent(c, "cell-refused/"+rec.ID, corev1.EventTypeWarning, "SubCARenewalRefused", fmt.Sprintf(
				"the cell refused the certificate for renewal %s from %s: %v", short(rec.ID), from, err))
			return nil
		}
		return quietOldCell(err)
	}
	r.rememberSubCA(c, &out)
	if root != nil {
		if err := r.noteAppendedRoot(ctx, c, rec.ID, root, cert); err != nil {
			log.FromContext(ctx).Info("recording the root handed in failed; it may be handed in once more", "err", err.Error())
		}
	}
	r.subCAEvent(c, "signed/"+rec.ID, corev1.EventTypeNormal, "SubCARenewalSigned", fmt.Sprintf(
		"handed the cell the renewed orchestrator sub-CA (renewal %s) from %s; the cell installs it", short(rec.ID), from))
	return nil
}

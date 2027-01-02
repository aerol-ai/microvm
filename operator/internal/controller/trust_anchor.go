package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The cell's root certificate renewed on its own key (#2797), the cell's
// side. The customer's root signs the orchestrator sub-CA; the cell's CA
// Issuer Secret keeps that root as its anchor (ca.crt, and the last
// certificate of tls.crt), and cert-manager gives every server certificate
// that copy. The root can be signed again on its own key; crypto/x509
// checks an anchor's dates, so the copy the servers trust must move
// before the old one ends.
//
// The new copy reaches the cell two ways:
//
//   - on a sub-CA renewal: the customer's operator appends its root to
//     the certificate it hands in, the leader checked it
//     (internal/cluster appendedRoot), and installSubCA takes it here
//     after subcawire.CheckAnchorRenewal (both self-signed: it came over
//     the wire);
//   - from a person, key anchor.pem of the sign-back mailbox Secret
//     (<cluster>-sub-ca-issue): for a cell that missed the date (its API
//     is down, so no renewal can carry it) or a root that is not
//     self-signed. subcawire.CheckAnchorCopy: the person is the source.
//
// Either way a working proof comes first (subcawire.VerifyUnderAnchor):
// the sub-CA and a server's own certificate verify under the new copy
// alone. Then the Issuer Secret's tls.crt tail and ca.crt move in one
// Update, the server certificates are issued again (reissueNodeCerts, at
// most nodeReissueAtOnce at a time), each server reloads its ca.crt
// (internal/cluster tls_reload.go), and status.trustAnchor with a
// TrustAnchorMoved event records who moved it and when.
//
// While the anchor has less than anchorRenewBefore left, the cell opens a
// sub-CA renewal (one; it waits open until the customer renews its root
// or the sub-CA nears its own end), so the renewed root has a way in.

const (
	// anchorRenewBefore is how long before the anchor ends the cell opens
	// a renewal for it.
	anchorRenewBefore = 2 * 365 * 24 * time.Hour
	// nodeReissueAtOnce is how many node Certificates may issue at once:
	// 2,000 workers at once would be a spike on cert-manager.
	nodeReissueAtOnce = 20
	// anchorPEMKey is the mailbox Secret's key a person puts the renewed
	// root in.
	anchorPEMKey = "anchor.pem"
	// CondTrustAnchorStored is False when the API server dropped
	// status.trustAnchor (a CRD older than the operator): the move's
	// record is then in its event and the servers' audit records only.
	// It stays until a write keeps the field: the next move, once the
	// CRDs are brought up.
	CondTrustAnchorStored = "TrustAnchorStored"
	// CondTrustAnchorKnown is False when the CA issuer's Secret names no
	// root (no ca.crt, or one that does not parse). Absent otherwise.
	CondTrustAnchorKnown = "TrustAnchorKnown"
	// anchorRenewalGap is how long after any installed renewal no
	// renewal for the root alone opens (the sub-CA far from its end). A
	// customer's operator from before #2797 signs every open renewal and
	// hands in no root, so without it the cell would ask again after each
	// install, for ever.
	anchorRenewalGap = 30 * 24 * time.Hour
	// annotationAnchorMove is the record of the Issuer Secret's last
	// anchor move (status.trustAnchor as JSON), written in the same
	// Update as the move: the next pass puts it back in status when the
	// status write after the move was lost.
	annotationAnchorMove = "aerolvm.io/trust-anchor-move"
)

// trustAnchorDroppedWords is TrustAnchorStored's message, naming the
// fields the API server dropped: status.trustAnchor (record) and
// status.anchorNotAfter (end).
func trustAnchorDroppedWords(record, end bool) string {
	var lost []string
	if record {
		lost = append(lost, "status.trustAnchor: the record of the root's last move is in the TrustAnchorMoved event and the servers' audit records only")
	}
	if end {
		lost = append(lost, "status.anchorNotAfter: a fleet that reads the AerolClusters does not see when the root this cell trusts runs out")
	}
	return "the API server dropped a field the operator wrote (the AerolCluster CRD is older than this operator): " + strings.Join(lost, "; ") + ". Bring the cluster's AerolVM CRDs up to the operator's release"
}

// issuerAnchor is the anchor an Issuer Secret holds: ca.crt's first
// certificate. nil with no ca.crt: the anchor is never guessed from a
// place in tls.crt, whose last certificate can be the sub-CA itself, and
// that one is always within anchorRenewBefore of its end.
func issuerAnchor(s *corev1.Secret) (*x509.Certificate, error) {
	raw := bytes.TrimSpace(s.Data["ca.crt"])
	if len(raw) == 0 {
		return nil, nil
	}
	certs, err := subcawire.ParseChain(string(raw))
	if err != nil {
		return nil, fmt.Errorf("the ca.crt of Secret %s: %w", s.Name, err)
	}
	return certs[0], nil
}

// noAnchor warns, once for the Secret, that its ca.crt names no anchor:
// the cell then watches no root's end and opens no renewal for one
// (CondTrustAnchorKnown False). It clears the condition otherwise.
func (r *ClusterReconciler) noAnchor(c *v1.AerolCluster, secret string, err error) {
	if err == nil {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondTrustAnchorKnown)
		return
	}
	msg := fmt.Sprintf("the CA issuer's Secret %s names no root this cell's servers trust (%v): the cell cannot see when that root runs out, and asks for no renewal of it. Put the root in its ca.crt", secret, err)
	r.setCondition(c, CondTrustAnchorKnown, metav1.ConditionFalse, "NoCACrt", msg)
	r.anchorEvent(c, "no-anchor", secret+"/"+err.Error(), corev1.EventTypeWarning, "TrustAnchorUnknown", msg)
}

// errNoCACrt is an Issuer Secret with no ca.crt.
var errNoCACrt = errors.New("it has no ca.crt")

// appendedAnchor is the root a signed renewal carries after the sub-CA,
// when it is a renewal of cur: a self-signed last certificate on cur's
// key, newer than cur, passing subcawire.CheckAnchorRenewal. nil when the
// renewal carries no newer copy; an error when it carries one that is
// refused.
func appendedAnchor(cur *x509.Certificate, issued []*x509.Certificate, now time.Time) (*x509.Certificate, error) {
	if cur == nil || len(issued) < 2 {
		return nil, nil
	}
	last := issued[len(issued)-1]
	if !subcawire.SelfSigned(last) || !bytes.Equal(last.RawSubjectPublicKeyInfo, cur.RawSubjectPublicKeyInfo) {
		if subcawire.SelfSigned(last) {
			return nil, subcawire.ErrAnchorKey
		}
		return nil, nil
	}
	if !last.NotAfter.After(cur.NotAfter) {
		return nil, nil
	}
	if err := subcawire.CheckAnchorRenewal(cur, last, now); err != nil {
		return nil, err
	}
	return last, nil
}

// anchoredChain is lead, then the CAs of rest that are not a copy of the
// root, then root: an Issuer Secret's tls.crt with its anchor moved.
func anchoredChain(lead *x509.Certificate, rest []*x509.Certificate, root *x509.Certificate) []byte {
	var b bytes.Buffer
	b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lead.Raw}))
	for _, c := range rest {
		if !bytes.Equal(c.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
			b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
	}
	b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
	return b.Bytes()
}

// anchorProof is the working proof before a new copy of the root is
// written: subChain (the sub-CA first) and one server's own certificate
// chain verify under root alone. A cell with no server certificate yet
// proves the sub-CA only.
func (r *ClusterReconciler) anchorProof(ctx context.Context, c *v1.AerolCluster, root *x509.Certificate, subChain []*x509.Certificate) error {
	chains := [][]*x509.Certificate{subChain}
	list, err := r.nodeCertSecrets(ctx, c)
	if err != nil {
		return err
	}
	for i := range list {
		if chain, err := subcawire.ParseChain(string(list[i].Data[corev1.TLSCertKey])); err == nil {
			chains = append(chains, chain)
			break
		}
	}
	return subcawire.VerifyUnderAnchor(root, r.now(), chains...)
}

// recordAnchorMove is the record of a move: status.trustAnchor (written
// with the rest of the status; writeStatusCheckingJoin reports a CRD that
// drops it), a TrustAnchorMoved event, and the anchor's end as a metric.
func (r *ClusterReconciler) recordAnchorMove(c *v1.AerolCluster, st *v1.TrustAnchorStatus) {
	c.Status.TrustAnchor = st
	setAnchorNotAfter(c, st.NotAfter.Time)
	prev := "none"
	if st.PreviousNotAfter != nil {
		prev = day(st.PreviousNotAfter.Time)
	}
	r.anchorEvent(c, "moved", st.SHA256, corev1.EventTypeNormal, "TrustAnchorMoved", fmt.Sprintf(
		"the cell's root certificate moved to a copy renewed on the same key (%s): it now runs to %s (was %s), SHA-256 %s; on the word of %s. Each server takes it from its re-issued certificate without a restart",
		st.Key, day(st.NotAfter.Time), prev, st.SHA256, st.Source))
}

// anchorMove is the record of a move of the Issuer Secret's anchor from
// old to root, on source's word.
func (r *ClusterReconciler) anchorMove(old, root *x509.Certificate, source string) *v1.TrustAnchorStatus {
	sum := sha256.Sum256(root.Raw)
	st := &v1.TrustAnchorStatus{
		NotAfter: metav1.NewTime(root.NotAfter), SHA256: hex.EncodeToString(sum[:]),
		Key: subcawire.KeyHash(root.RawSubjectPublicKeyInfo), MovedAt: metav1.NewTime(r.now()), Source: source,
	}
	if old != nil {
		prev := metav1.NewTime(old.NotAfter)
		st.PreviousNotAfter = &prev
	}
	return st
}

// stampAnchorMove puts st on s, to go in the same Update as the move:
// the move and its record are written together or not at all.
func stampAnchorMove(s *corev1.Secret, st *v1.TrustAnchorStatus) {
	raw, _ := json.Marshal(st)
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
	s.Annotations[annotationAnchorMove] = string(raw)
}

// restoreAnchorMove puts the Issuer Secret's last move back in status when
// status does not hold it: the operator stopped between the Secret's
// Update and the pass's status write, which would otherwise lose the
// record for good (the next pass finds nothing left to move).
//
// Only a record of the copy in ca.crt now (anchor) is put back: a hand edit
// of the annotation cannot make status name a copy that is not there.
// Nothing is told again: the move's event went out with the move (or was
// lost with it), and with a CRD that drops the field, every pass puts the
// record back, so an event here would go out again at each restart.
func (r *ClusterReconciler) restoreAnchorMove(c *v1.AerolCluster, s *corev1.Secret, anchor *x509.Certificate) {
	raw := s.Annotations[annotationAnchorMove]
	if raw == "" || anchor == nil {
		return
	}
	var st v1.TrustAnchorStatus
	if err := json.Unmarshal([]byte(raw), &st); err != nil || st.SHA256 == "" {
		return
	}
	if sum := sha256.Sum256(anchor.Raw); st.SHA256 != hex.EncodeToString(sum[:]) {
		return
	}
	if cur := c.Status.TrustAnchor; cur != nil && cur.SHA256 == st.SHA256 {
		return
	}
	c.Status.TrustAnchor = &st
	setAnchorNotAfter(c, st.NotAfter.Time)
}

func setAnchorNotAfter(c *v1.AerolCluster, t time.Time) {
	cellAnchorNotAfter.WithLabelValues(c.Namespace, c.Name).Set(float64(t.Unix()))
}

// anchorEvent sends an event once for each state of one topic, as
// subCAEvent does, but in a slot of the topic's own. The root's states (a
// file refused, a renewal held, a date near, a node behind) hold alongside
// a renewal's; in subCAEvent's one slot the two would take turns, and each
// pass would send both again.
func (r *ClusterReconciler) anchorEvent(c *v1.AerolCluster, topic, key, typ, reason, msg string) {
	r.subCAMu.Lock()
	m := r.subCAMemoryLocked(c)
	same := m.anchorEvents[topic] == key
	if m.anchorEvents == nil {
		m.anchorEvents = map[string]string{}
	}
	m.anchorEvents[topic] = key
	r.subCAMu.Unlock()
	if !same {
		r.event(c, typ, reason, msg)
	}
}

// personAnchor installs a renewed root a person put in the mailbox Secret
// (key anchor.pem) into the Issuer Secret s: a copy of s's anchor on the
// same key, newer, passing subcawire.CheckAnchorCopy (a person is the
// source), with the working proof. It reports whether it moved the
// anchor; it refuses with an event, never an error, so a bad file
// stops nothing else.
func (r *ClusterReconciler) personAnchor(ctx context.Context, c *v1.AerolCluster, s *corev1.Secret) (bool, error) {
	var m corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: enrollwire.SubCAIssueSecret(c.Name)}, &m)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw := bytes.TrimSpace(m.Data[anchorPEMKey])
	if len(raw) == 0 {
		return false, nil
	}
	cur, err := issuerAnchor(s)
	if err != nil || cur == nil {
		return false, nil // renewOwnSubCA says the Secret names no root
	}
	refuse := func(why error) (bool, error) {
		sum := sha256.Sum256(raw)
		r.anchorEvent(c, "anchor-pem", "refused/"+hex.EncodeToString(sum[:8]), corev1.EventTypeWarning, "TrustAnchorRefused", fmt.Sprintf(
			"the root in Secret %s, key %s, is not taken: %v. Put there the customer's root renewed on the same key", m.Name, anchorPEMKey, why))
		return false, nil
	}
	certs, err := subcawire.ParseChain(string(raw))
	if err != nil {
		return refuse(err)
	}
	next := certs[0]
	if bytes.Equal(next.Raw, cur.Raw) || !next.NotAfter.After(cur.NotAfter) {
		return false, nil // in already, or an older copy: nothing to take
	}
	if err := subcawire.CheckAnchorCopy(cur, next, r.now()); err != nil {
		return refuse(err)
	}
	chain, err := subcawire.ParseChain(string(s.Data[corev1.TLSCertKey]))
	if err != nil {
		return false, nil
	}
	if err := r.anchorProof(ctx, c, next, chain); err != nil {
		return refuse(err)
	}
	s = s.DeepCopy()
	s.Data[corev1.TLSCertKey] = anchoredChain(chain[0], chain[1:], next)
	s.Data["ca.crt"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.Raw})
	st := r.anchorMove(cur, next, fmt.Sprintf("person: Secret %s rv %s, manager %s", m.Name, m.ResourceVersion, anchorPEMManager(&m)))
	stampAnchorMove(s, st)
	// Update, not patch: a change by anyone else since the read fails it.
	if err := r.Update(ctx, s); err != nil {
		return false, err
	}
	r.recordAnchorMove(c, st)
	return true, nil
}

// anchorPEMManager names the field manager that last wrote anchor.pem in
// the mailbox Secret: who put the root there. "unknown" when none says.
func anchorPEMManager(m *corev1.Secret) string {
	for i := len(m.ManagedFields) - 1; i >= 0; i-- {
		f := m.ManagedFields[i]
		if f.FieldsV1 != nil && strings.Contains(f.FieldsV1.GetRawString(), `"f:`+anchorPEMKey+`"`) {
			return f.Manager
		}
	}
	return "unknown"
}

// olderAnchorCopy says whether a node Secret holds a copy of anchor (its
// name and key) that ends before it: in ca.crt, or anywhere in tls.crt.
func olderAnchorCopy(s *corev1.Secret, anchor *x509.Certificate) bool {
	if anchor == nil {
		return false
	}
	for _, key := range []string{"ca.crt", corev1.TLSCertKey} {
		certs, err := subcawire.ParseChain(string(s.Data[key]))
		if err != nil {
			continue
		}
		if carriesOlderCopy(certs, anchor) {
			return true
		}
	}
	return false
}

// issuingNow counts the cluster's node Certificates that are issuing: the
// pace of a re-issue keeps it at most nodeReissueAtOnce.
func (r *ClusterReconciler) issuingNow(ctx context.Context, c *v1.AerolCluster) (int, error) {
	n := 0
	// Every namespace a node Certificate is in (nodeCertSecrets): the
	// pace is one for the cell, workers included.
	for _, ns := range r.nodeNamespaces(c) {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(certificateGVK.GroupVersion().WithKind(certificateGVK.Kind + "List"))
		if err := r.List(ctx, list, client.InNamespace(ns), client.MatchingLabels{LabelCluster: c.Name}); err != nil {
			if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
				return 0, nil
			}
			return 0, err
		}
		for i := range list.Items {
			if st, _, _ := crCondition(&list.Items[i], "Issuing"); st == "True" {
				n++
			}
		}
	}
	return n, nil
}

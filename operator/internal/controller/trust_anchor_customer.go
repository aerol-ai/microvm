package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The customer's side of a root renewed on its own key (#2797): the remote
// cell's operator, in the customer's cluster. It reads its copies of the
// root from the customer's own Secrets only, never from the cell:
//
//   - the chain Secret (orchestrator.remote.dataPlaneCASecret), whose last
//     certificate is the root: the one the cell was enrolled with, or the
//     renewed one aerolvm k8s root renew (its step 3) or a person wrote;
//   - each node Secret's ca.crt, which cert-manager writes from its
//     issuer's CA Secret each time it issues.
//
// A copy is a certificate there with the root's name. One on the root's
// key is a copy of it; the newest that passes subcawire.CheckAnchorCopy
// against the oldest (the source is the customer's own) moves the rest:
//
//   - the node certificates are issued again, paced (reissueNodeCerts);
//     one still old after that means the issuer's CA Secret is behind,
//     and is said;
//   - the worker CA ConfigMap takes it, and never goes back to an older
//     copy (putWorkerCA);
//   - the stored sub-CA chain's tail takes it;
//   - it goes to the cell with the next sub-CA renewal, appended to the
//     signed certificate (postSubCA), when it is self-signed. A renewal
//     the cell opened only because its copy of the root nears its end is
//     held until there is a newer copy to send, or until the sub-CA
//     itself nears its end.
//
// A copy on another key is another root, and another cell: nothing moves,
// and a RootKeyChanged Warning says so.

// CondRootCopies says whether the newest copy of the customer's root runs
// longer than anchorRenewBefore (a remote cell only).
const CondRootCopies = "RootCopies"

const (
	// annotationRootAppended, on the AerolCluster, names the renewal this
	// operator last handed a root in with, that root's SHA-256, and the
	// SHA-256 of the sub-CA it signed with it: "<renewal id> <root sha256>
	// <sub-CA sha256>". It goes once a later renewal shows what the cell
	// runs (settleAppendedRoot).
	annotationRootAppended = "aerolvm.io/root-appended"
	// annotationRootRefused, on the AerolCluster, is the SHA-256 of a
	// root the cell did not take: it is never handed in again, and only a
	// root with another SHA-256 (a new renewal of the root) is.
	annotationRootRefused = "aerolvm.io/root-refused"
)

// rootCopies is what the customer's Secrets hold of its root.
type rootCopies struct {
	// oldest is the oldest copy on the enrolled root's key: what every
	// other copy is checked against.
	oldest *x509.Certificate
	// newest is the newest copy that passes that check; source names
	// where it is ("chain-secret" or "node-secret <name>").
	newest *x509.Certificate
	source string
	// other names a Secret that holds a certificate with the root's name
	// on another key; "" when none does.
	other string
}

// customerRootCopies reads the customer's copies of its root. nil when
// there is none to read yet: a chain Secret that cannot be read (its
// checks say why), or no node Secret with a root yet.
func (r *ClusterReconciler) customerRootCopies(ctx context.Context, c *v1.AerolCluster) (*rootCopies, error) {
	type found struct {
		cert   *x509.Certificate
		source string
	}
	var copies []found
	if ro := remoteOrchestrator(c); ro.DataPlaneCASecret != nil && ro.DataPlaneCASecret.Name != "" {
		dp, why := r.dataPlaneCAs(ctx, c)
		if why != "" {
			return nil, nil
		}
		copies = append(copies, found{dp[len(dp)-1], "chain-secret"})
	}
	list, err := r.nodeCertSecrets(ctx, c)
	if err != nil {
		return nil, err
	}
	if len(copies) == 0 {
		// A cell enrolled with a credential has no chain Secret: its root
		// is the one its node Secrets hold, the oldest self-signed copy.
		// With none self-signed (a brought anchor that is an
		// intermediate), the oldest of the last certificates of each
		// ca.crt, the top of what the customer's issuer wrote: its copies
		// are still followed and warned about (RootNotSelfSigned), though
		// the cell takes a renewed one only by hand. A CA on a pinned key
		// is never the root: it is the cell's sub-CA or the data-plane CA
		// (ca.crt holds one of them when the issuer's Secret has no root).
		pinned := pinnedKeys(c)
		pick := func(selfSigned bool) {
			for i := range list {
				certs, _ := subcawire.ParseChain(string(list[i].Data["ca.crt"]))
				for j, cp := range certs {
					if selfSigned && !subcawire.SelfSigned(cp) || !selfSigned && (j != len(certs)-1 || !cp.IsCA || pinned[subcawire.KeyHash(cp.RawSubjectPublicKeyInfo)]) {
						continue
					}
					if len(copies) == 0 || cp.NotAfter.Before(copies[0].cert.NotAfter) {
						copies = []found{{cp, "node-secret " + list[i].Name}}
					}
				}
			}
		}
		if pick(true); len(copies) == 0 {
			pick(false)
		}
		if len(copies) == 0 {
			return nil, nil
		}
	}
	enrolled := copies[0].cert
	out := &rootCopies{}
	for i := range list {
		certs, err := subcawire.ParseChain(string(list[i].Data["ca.crt"]))
		if err != nil {
			continue
		}
		for _, cp := range certs {
			switch {
			case !bytes.Equal(cp.RawSubject, enrolled.RawSubject):
				// Not this root (the data-plane CA, when the issuer's
				// Secret holds no ca.crt of its own).
			case !bytes.Equal(cp.RawSubjectPublicKeyInfo, enrolled.RawSubjectPublicKeyInfo):
				if out.other == "" {
					out.other = list[i].Name
				}
			default:
				copies = append(copies, found{cp, "node-secret " + list[i].Name})
			}
		}
	}
	oldest := copies[0]
	for _, f := range copies {
		if f.cert.NotAfter.Before(oldest.cert.NotAfter) {
			oldest = f
		}
	}
	out.oldest = oldest.cert
	out.newest, out.source = oldest.cert, oldest.source
	for _, f := range copies {
		if !f.cert.NotAfter.After(out.newest.NotAfter) || subcawire.CheckAnchorCopy(out.oldest, f.cert, r.now()) != nil {
			continue
		}
		out.newest, out.source = f.cert, f.source
	}
	return out, nil
}

// pinnedKeys is the key hashes in c's role pins: the CAs that sign its
// nodes (the cell's sub-CA, the data-plane CA), never its root.
func pinnedKeys(c *v1.AerolCluster) map[string]bool {
	out := map[string]bool{}
	if ca := c.Spec.Security.ExternalCA; ca != nil && ca.RolePins != nil {
		for _, k := range append(slices.Clone(ca.RolePins.Orchestrator), ca.RolePins.DataPlane...) {
			out[k] = true
		}
	}
	if e := c.Status.Enrollment; e != nil && e.OrchestratorPin != "" {
		out[e.OrchestratorPin] = true
	}
	return out
}

// moveCustomerRoot brings every copy this operator keeps to the newest
// copy of the customer's root, each pass, and records a move once.
func (r *ClusterReconciler) moveCustomerRoot(ctx context.Context, c *v1.AerolCluster) error {
	rc, err := r.customerRootCopies(ctx, c)
	if err != nil || rc == nil {
		return err
	}
	if rc.other != "" {
		r.anchorEvent(c, "root-key", rc.other, corev1.EventTypeWarning, "RootKeyChanged", fmt.Sprintf(
			"Secret %s holds a root named as yours on another key than the one this cell was enrolled with (%s). A root on a new key is another cell, not a renewal: nothing is moved while a copy is on another key. Renew your root on its own key",
			rc.other, subcawire.KeyHash(rc.oldest.RawSubjectPublicKeyInfo)))
		return nil
	}
	newest := rc.newest
	cellRootNotAfter.WithLabelValues(c.Namespace, c.Name).Set(float64(newest.NotAfter.Unix()))
	if !subcawire.SelfSigned(rc.oldest) {
		// Design 8.3, "warn instead": the cell takes a root over the wire
		// only when it is self-signed. Once for each root.
		r.anchorEvent(c, "root-not-self-signed", sha256Hex(rc.oldest), corev1.EventTypeWarning, "RootNotSelfSigned", fmt.Sprintf(
			"your root (SHA-256 %s, to %s) is not self-signed. This operator follows its copies and warns before it runs out, but the cell takes a renewed copy only by hand: when you renew it, give its certificate to Aerol, who puts it in the cell (key %s of the cell's sub-CA mailbox Secret)",
			sha256Hex(rc.oldest), day(rc.oldest.NotAfter), anchorPEMKey))
	}
	if newest.NotAfter.Sub(r.now()) < anchorRenewBefore {
		msg := fmt.Sprintf("your root runs out %s: renew it on the same key before then, so the copies here and the cell's move in time", day(newest.NotAfter))
		r.setCondition(c, CondRootCopies, metav1.ConditionFalse, "RenewSoon", msg)
		r.anchorEvent(c, "root-soon", day(newest.NotAfter), corev1.EventTypeWarning, "RootRenewSoon", msg)
	} else {
		r.setCondition(c, CondRootCopies, metav1.ConditionTrue, "Current", "the newest copy of your root runs to "+day(newest.NotAfter))
	}
	sum := sha256.Sum256(newest.Raw)
	st := c.Status.TrustAnchor
	if !bytes.Equal(newest.Raw, rc.oldest.Raw) && (st == nil || st.SHA256 != hex.EncodeToString(sum[:]) && newest.NotAfter.After(st.NotAfter.Time)) {
		r.recordRootMove(c, newest, rc)
	}
	r.reissueNodeCerts(ctx, c, nil, newest)
	if err := r.moveWorkerCA(ctx, c, newest); err != nil {
		return err
	}
	return r.moveSubCATail(ctx, c, newest)
}

// recordRootMove is the customer's record of a move: status.trustAnchor
// and a TrustAnchorMoved event, once for each copy (the cell's side has
// recordAnchorMove).
func (r *ClusterReconciler) recordRootMove(c *v1.AerolCluster, root *x509.Certificate, rc *rootCopies) {
	sum := sha256.Sum256(root.Raw)
	prev := rc.oldest.NotAfter
	if st := c.Status.TrustAnchor; st != nil {
		prev = st.NotAfter.Time
	}
	p := metav1.NewTime(prev)
	c.Status.TrustAnchor = &v1.TrustAnchorStatus{
		NotAfter: metav1.NewTime(root.NotAfter), PreviousNotAfter: &p, SHA256: hex.EncodeToString(sum[:]),
		Key: subcawire.KeyHash(root.RawSubjectPublicKeyInfo), MovedAt: metav1.NewTime(r.now()), Source: rc.source,
	}
	r.anchorEvent(c, "moved", c.Status.TrustAnchor.SHA256, corev1.EventTypeNormal, "TrustAnchorMoved", fmt.Sprintf(
		"your root, renewed on the same key, now runs to %s (was %s), SHA-256 %s, from %s: this cell's node certificates are issued again under it, and it goes to the cell with the next renewal of its sub-CA",
		day(root.NotAfter), day(prev), c.Status.TrustAnchor.SHA256, rc.source))
}

// moveWorkerCA puts root in the worker CA ConfigMaps once the operator's
// copy holds an older copy of it (pod mode published one): a worker
// publishes its own node Secret's ca.crt only when it is reconciled.
func (r *ClusterReconciler) moveWorkerCA(ctx context.Context, c *v1.AerolCluster, root *x509.Certificate) error {
	if r.SandboxNamespace == "" {
		return nil
	}
	var kept corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: WorkerCAConfigMap(c.Name)}, &kept); err != nil {
		return client.IgnoreNotFound(err)
	}
	held, err := subcawire.ParseChain(kept.Data[workerCAKey])
	if err != nil || !carriesOlderCopy(held[:1], root) {
		return nil
	}
	ca, hash, err := firstCertPEM([]byte(certsPEM([]*x509.Certificate{root})))
	if err != nil {
		return err
	}
	return publishWorkerCA(ctx, r.Client, r.reader(), r.SandboxNamespace, c.Namespace, c.Name, ca, hash)
}

// moveSubCATail replaces an older copy of root in the stored sub-CA chain
// (Secret <cluster>-orchestrator-sub-ca, key tls.crt). Nothing verifies
// with that copy here, but it is what a person copies from.
func (r *ClusterReconciler) moveSubCATail(ctx context.Context, c *v1.AerolCluster, root *x509.Certificate) error {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: OrchestratorSubCASecret(c.Name)}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	certs, err := subcawire.ParseChain(string(s.Data[SubCAKeyCertificate]))
	if err != nil {
		return nil
	}
	moved := false
	for i := 1; i < len(certs); i++ {
		if carriesOlderCopy(certs[i:i+1], root) {
			certs[i], moved = root, true
		}
	}
	if !moved {
		return nil
	}
	s.Data[SubCAKeyCertificate] = []byte(certsPEM(certs))
	return r.Update(ctx, &s)
}

// cellRootOf is the cell's copy of the root: the certificate at the end of
// a renewal's current chain, the anchor it runs, self-signed or not (a
// brought anchor may be an intermediate; rootToAppend hands in only a
// self-signed one, and warns for another). nil when there is none.
func cellRootOf(current []*x509.Certificate) *x509.Certificate {
	if len(current) < 2 {
		return nil
	}
	return current[len(current)-1]
}

// newerRootThanCell is the customer's newest copy of its root when it is
// on the key of the cell's copy, runs later, and is not one the cell
// refused (annotationRootRefused); nil otherwise.
func (r *ClusterReconciler) newerRootThanCell(ctx context.Context, c *v1.AerolCluster, cellRoot *x509.Certificate) *x509.Certificate {
	root, _ := r.rootForCell(ctx, c, cellRoot)
	return root
}

// rootForCell is newerRootThanCell, and, when it is nil only because the
// cell refused the newest copy, that copy's SHA-256 ("" otherwise).
func (r *ClusterReconciler) rootForCell(ctx context.Context, c *v1.AerolCluster, cellRoot *x509.Certificate) (*x509.Certificate, string) {
	if cellRoot == nil {
		return nil, ""
	}
	rc, err := r.customerRootCopies(ctx, c)
	if err != nil || rc == nil || rc.other != "" {
		return nil, ""
	}
	if !bytes.Equal(rc.newest.RawSubjectPublicKeyInfo, cellRoot.RawSubjectPublicKeyInfo) || !rc.newest.NotAfter.After(cellRoot.NotAfter) {
		return nil, ""
	}
	if sha := sha256Hex(rc.newest); c.Annotations[annotationRootRefused] == sha {
		return nil, sha
	}
	return rc.newest, ""
}

// settleAppendedRoot learns whether the cell took the root this operator
// last handed in. The cell says nothing of it on the wire, but the next
// renewal it opens carries what it runs (Current, ending in its root): a
// root the cell took is there; one it refused is not. A refused root is
// never handed in again, or each renewal would carry it back and be
// refused again; a Warning says so once, and how a person gives it.
//
// Only a cell that installed the renewal the root came with can have
// refused it: it then runs the sub-CA signed with it. A cell that runs
// another sub-CA never installed that renewal (it was replaced, or ran
// out): the root is stranded, not refused, and goes with the next one.
func (r *ClusterReconciler) settleAppendedRoot(ctx context.Context, c *v1.AerolCluster, rec *subcawire.Renewal) error {
	raw := c.Annotations[annotationRootAppended]
	if raw == "" || rec == nil {
		return nil // nothing handed in, or no renewal to read
	}
	f := strings.Fields(raw)
	if len(f) == 3 && rec.ID == f[0] {
		return nil // no later renewal yet
	}
	current, err := subcawire.ParseChain(rec.Current)
	if err != nil {
		return nil
	}
	installed := len(f) == 3 && sha256Hex(current[0]) == f[2]
	took := false
	if root := cellRootOf(current); root != nil && len(f) == 3 {
		took = sha256Hex(root) == f[1]
	}
	refused := installed && !took
	if err := r.patchAnnotations(ctx, c, func(a map[string]string) {
		delete(a, annotationRootAppended)
		if refused {
			a[annotationRootRefused] = f[1]
		}
	}); err != nil {
		return err
	}
	if refused {
		id, sha := f[0], f[1]
		r.anchorEvent(c, "root-refused", sha, corev1.EventTypeWarning, "RootRefusedByCell", fmt.Sprintf(
			"the cell did not take your renewed root (SHA-256 %s) handed in with renewal %s: it still runs its older copy. It is not handed in again; a root renewed again (another SHA-256) is. Or give this one to Aerol by hand (key %s of the cell's sub-CA mailbox Secret), for a person to check and install",
			sha, short(id), anchorPEMKey))
	}
	return nil
}

// noteAppendedRoot records the root handed in with renewal id, and the
// sub-CA signed with it (signed's first certificate), for
// settleAppendedRoot.
func (r *ClusterReconciler) noteAppendedRoot(ctx context.Context, c *v1.AerolCluster, id string, root *x509.Certificate, signed string) error {
	chain, err := subcawire.ParseChain(signed)
	if err != nil {
		return err
	}
	return r.patchAnnotations(ctx, c, func(a map[string]string) {
		a[annotationRootAppended] = id + " " + sha256Hex(root) + " " + sha256Hex(chain[0])
	})
}

// sha256Hex is a certificate's SHA-256, in hex.
func sha256Hex(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// patchAnnotations changes c's annotations with a merge patch, in the
// middle of a pass. It patches a copy: a Patch decodes the server's reply
// into the object it is given, and on c that would put the stored status
// back over the status this pass has built (its record, conditions and
// times), which the pass's status write would then send. Only the
// annotations and the resourceVersion come back to c; the new
// resourceVersion keeps that status write from conflicting with this
// patch (as dropRestart does).
func (r *ClusterReconciler) patchAnnotations(ctx context.Context, c *v1.AerolCluster, edit func(map[string]string)) error {
	orig := c.DeepCopy()
	next := c.DeepCopy()
	if next.Annotations == nil {
		next.Annotations = map[string]string{}
	}
	edit(next.Annotations)
	if err := r.Patch(ctx, next, client.MergeFrom(orig)); err != nil {
		return err
	}
	c.Annotations, c.ResourceVersion = next.Annotations, next.ResourceVersion
	return nil
}

// holdRenewal reports whether an open renewal waits (design 8.4): the cell
// opened it while its sub-CA is far from its end, so only for its copy of
// the root, and the customer has no newer copy to send. Signed now, it
// would bring the cell nothing, and the cell would ask again.
func (r *ClusterReconciler) holdRenewal(ctx context.Context, c *v1.AerolCluster, rec *subcawire.Renewal, current []*x509.Certificate) bool {
	if current[0].NotAfter.Sub(r.now()) <= subCARenewBefore {
		return false
	}
	cellRoot := cellRootOf(current)
	if cellRoot == nil {
		return false
	}
	root, refused := r.rootForCell(ctx, c, cellRoot)
	if root != nil {
		return false
	}
	why := fmt.Sprintf("renewal %s of the cell's sub-CA waits: the cell asks because its copy of your root runs out %s, and its sub-CA runs to %s. ",
		short(rec.ID), day(cellRoot.NotAfter), day(current[0].NotAfter))
	if refused != "" {
		why += fmt.Sprintf("The cell refused root %s, your newest copy, so it is not handed in again. Renew your root again (a copy with another SHA-256 is handed in), or give this one to Aerol by hand (key %s of the cell's sub-CA mailbox Secret); this renewal is then signed",
			refused, anchorPEMKey)
	} else {
		why += "Renew your root on the same key; this renewal is then signed, and the renewed root goes to the cell with it"
	}
	r.anchorEvent(c, "held", rec.ID+"/"+refused, corev1.EventTypeWarning, "SubCARenewalHeld", why)
	return true
}

// rootToAppend is the root to hand the cell with a signed renewal: the
// customer's newest copy, when it runs later than the cell's and is
// self-signed. The cell takes only a self-signed root over the wire; for
// another, a person hands it over, and a Warning says so.
func (r *ClusterReconciler) rootToAppend(ctx context.Context, c *v1.AerolCluster, rec *subcawire.Renewal) *x509.Certificate {
	current, err := subcawire.ParseChain(rec.Current)
	if err != nil {
		return nil
	}
	root := r.newerRootThanCell(ctx, c, cellRootOf(current))
	if root == nil {
		return nil
	}
	if !subcawire.SelfSigned(root) {
		r.anchorEvent(c, "root-not-self-signed-renewal", rec.ID, corev1.EventTypeWarning, "RootNotSelfSigned", fmt.Sprintf(
			"your renewed root (to %s) is not self-signed, so the cell does not take it with renewal %s: give its certificate to Aerol, who puts it in the cell by hand (key %s of the cell's sub-CA mailbox Secret)",
			day(root.NotAfter), short(rec.ID), anchorPEMKey))
		return nil
	}
	return root
}

// withRoot is the signed chain cert ending in root: a copy on root's key
// already at its end is taken off first, so the chain ends in one root.
func withRoot(cert string, root *x509.Certificate) string {
	chain, err := subcawire.ParseChain(cert)
	if err != nil {
		return cert
	}
	for len(chain) > 1 && bytes.Equal(chain[len(chain)-1].RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
		chain = chain[:len(chain)-1]
	}
	return certsPEM(append(chain, root))
}

package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// The operator's copy of a remote cell's enrollment credential (#2300).
//
// A person gives a remote cell its credential in a Secret of their own
// (orchestrator.remote.enrollmentSecret), and a bank keeps that Secret in
// a GitOps tool (Argo CD, Flux, External Secrets) that puts back what git
// holds. A renewal's successor revokes the old credential at its first
// call. So if the person's Secret were the only place the successor went,
// the tool would put the revoked credential back, the successor would be
// in no Secret, and the cell would be cut off until someone enrolled it
// again by hand.
//
// So a renewal writes the successor first in a Secret the operator owns
// (CredentialCopySecret, controlled by the AerolCluster, so it goes with
// it), then in the person's Secret too. Once the copy is there, the
// operator reads it:
//
//	the person's Secret holds     the operator uses
//	the copy's credential         the copy
//	one the copy's was renewed    the copy: a tool put the old one back.
//	  from (up to RenewalChainMax   One Normal event says so; the
//	  renewals back)                person's Secret is left as it is
//	anything else                 the copy, this pass. The renewal step
//	                              asks the cell who the person's
//	                              credential is (one whoami with it).
//	                              If the cell takes it, a person put it
//	                              there on purpose: the copy takes it,
//	                              and the next pass uses it. If the cell
//	                              refuses it (an old credential renewed
//	                              more than RenewalChainMax times ago, or
//	                              one revoked), it is told once and left
//	nothing (missing, empty)      the copy
//	(no copy yet)                 the person's Secret, as before any
//	                              renewal; and after a person deletes
//	                              the copy
//
// So a credential the copy does not know is never used for a pass, and
// never written over the copy, before the cell has taken it: what the
// copy holds is replaced only by a credential that works, however many
// renewals the person's Secret is behind.
// A cell that traded an enrollment token needs none of this: its
// credential is in the operator's own EnrollmentCredentialSecret already,
// and the person's Secret holds only the spent enrollment token.
//
// Only ids go in events and logs, never a token.

// CredentialCopySecret is the operator's copy of the enrollment
// credential of cluster, when a person gave it in
// orchestrator.remote.enrollmentSecret (key token).
func CredentialCopySecret(cluster string) string { return cluster + "-credential" }

// credSource is where a remote cell's credential came from this pass, and
// what the renewal step does about it.
type credSource struct {
	// copied: the credential is the operator's copy.
	copied bool
	// behind: the person's Secret holds a credential the copy's was
	// renewed from, with id userID. The copy is used.
	behind bool
	userID string
	// candidate: the person's Secret holds a credential that is neither
	// the copy's nor one it was renewed from, with id userID ("" if not
	// an API token) and hash userHash. The copy is used; the renewal step
	// asks the cell about the person's, and the copy, which held
	// copyHash, takes it once the cell does.
	candidate bool
	userHash  [32]byte
	copyHash  [32]byte
}

// copiedToken is the operator's copy's credential, or "" with ok false
// when there is no copy (or none readable, or a Secret of that name the
// cluster does not control: the person's Secret then stands, as before
// any renewal).
func copiedToken(ctx context.Context, rd client.Reader, c *v1.AerolCluster) (string, bool) {
	var s corev1.Secret
	if err := rd.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: CredentialCopySecret(c.Name)}, &s); err != nil || !metav1.IsControlledBy(&s, c) {
		return "", false
	}
	tok := strings.TrimSpace(string(s.Data[EnrollmentTokenKey]))
	return tok, tok != ""
}

// chooseCredential applies the read rule above to the person's credential
// (user, "" when there is none) and the copy's (own).
func chooseCredential(user, own string) (string, credSource) {
	h := sha256.Sum256([]byte(own))
	switch {
	case user == "" || user == own:
		return own, credSource{copied: true, copyHash: h}
	case renewedFrom(user, own):
		return own, credSource{copied: true, copyHash: h, behind: true, userID: tokenID(user)}
	}
	return own, credSource{copied: true, copyHash: h, candidate: true, userID: tokenID(user), userHash: sha256.Sum256([]byte(user))}
}

// renewedFrom says whether cur was renewed from old: cur's id is old's
// successor's, or its successor's, up to RenewalChainMax renewals. The
// ids say it (identitywire.RenewalTokenID), so no list of old
// credentials is kept anywhere.
func renewedFrom(old, cur string) bool {
	o, err := identitywire.ParseAPIToken(old)
	if err != nil {
		return false
	}
	c, err := identitywire.ParseAPIToken(cur)
	if err != nil {
		return false
	}
	// A parsed id always has a successor id, so the walk needs no stop
	// but its length.
	id := o.ID
	for range identitywire.RenewalChainMax {
		if id, _ = identitywire.RenewalTokenID(id); id == c.ID {
			return true
		}
	}
	return false
}

// tokenID is an API token's public id, or "" for another credential.
func tokenID(tok string) string {
	t, err := identitywire.ParseAPIToken(tok)
	if err != nil {
		return ""
	}
	return t.ID
}

// writeCopy puts next in the operator's copy in place of old: the
// successor's first write. With no copy yet, the renewal started from the
// person's Secret, so that must still hold old; with one, the copy must
// hold old (or next, written already). Anything else is a person's
// change, which stands (errCredentialMoved). Reads go past the cache, and
// the update carries the read's resourceVersion: a stale or second writer
// gets a conflict, and the next pass tries again with the same successor.
func (r *ClusterReconciler) writeCopy(ctx context.Context, c *v1.AerolCluster, old, next string) error {
	name := CredentialCopySecret(c.Name)
	var s corev1.Secret
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		var user corev1.Secret
		if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: remoteOrchestrator(c).EnrollmentSecret.Name}, &user); err != nil {
			return fmt.Errorf("reading the credential Secret: %w", err)
		}
		if strings.TrimSpace(string(user.Data[EnrollmentTokenKey])) != old {
			return errCredentialMoved
		}
		s = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: clusterLabels(c)},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{EnrollmentTokenKey: []byte(next)},
		}
		if err := controllerutil.SetControllerReference(c, &s, r.Scheme); err != nil {
			return err
		}
		if err := r.Create(ctx, &s); err != nil {
			return fmt.Errorf("writing the operator's copy, Secret %s: %w", name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the operator's copy, Secret %s: %w", name, err)
	}
	if !metav1.IsControlledBy(&s, c) {
		return fmt.Errorf("Secret %s, where the operator keeps its copy of the credential, is not the operator's: move it out of the way", name)
	}
	switch strings.TrimSpace(string(s.Data[EnrollmentTokenKey])) {
	case next:
		return nil
	case old:
	default:
		return errCredentialMoved
	}
	s.Data[EnrollmentTokenKey] = []byte(next)
	if err := r.Update(ctx, &s); err != nil {
		return fmt.Errorf("writing the operator's copy, Secret %s: %w", name, err)
	}
	return nil
}

// errNoUserSecret: the person's Secret is gone, so the successor is only
// in the operator's copy.
var errNoUserSecret = errors.New("the Secret is missing")

// mirrorCredential puts next, already in the operator's copy, in the
// person's Secret too, in place of a credential next was renewed from. A
// Secret that holds next already is done; one that holds anything else is
// a person's change and is left alone (the next pass adopts it). An error
// is only reported: the operator goes on from its copy.
func (r *ClusterReconciler) mirrorCredential(ctx context.Context, c *v1.AerolCluster, next string) error {
	var s corev1.Secret
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: remoteOrchestrator(c).EnrollmentSecret.Name}, &s)
	if apierrors.IsNotFound(err) {
		return errNoUserSecret
	}
	if err != nil {
		return err
	}
	have := strings.TrimSpace(string(s.Data[EnrollmentTokenKey]))
	if have == next || !renewedFrom(have, next) {
		return nil
	}
	s.Data[EnrollmentTokenKey] = []byte(next)
	return r.Update(ctx, &s)
}

// personsCredential is the credential in the person's Secret, read past
// the cache, if its hash is still want.
func (r *ClusterReconciler) personsCredential(ctx context.Context, c *v1.AerolCluster, want [32]byte) (string, bool) {
	var s corev1.Secret
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: remoteOrchestrator(c).EnrollmentSecret.Name}, &s); err != nil {
		return "", false
	}
	tok := strings.TrimSpace(string(s.Data[EnrollmentTokenKey]))
	return tok, sha256.Sum256([]byte(tok)) == want
}

// adoptCredential makes the operator's copy hold tok, a credential a
// person put in their Secret, in place of the one it held (hash was). A
// copy that changed meanwhile (a renewal, or another operator process
// that took tok first) is left for the next pass: errCredentialMoved, so
// only the process that wrote it tells it.
func (r *ClusterReconciler) adoptCredential(ctx context.Context, c *v1.AerolCluster, tok string, was [32]byte) error {
	var s corev1.Secret
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: CredentialCopySecret(c.Name)}, &s); err != nil {
		return err
	}
	if sha256.Sum256([]byte(strings.TrimSpace(string(s.Data[EnrollmentTokenKey])))) != was || !metav1.IsControlledBy(&s, c) {
		return errCredentialMoved
	}
	s.Data[EnrollmentTokenKey] = []byte(tok)
	return r.Update(ctx, &s)
}

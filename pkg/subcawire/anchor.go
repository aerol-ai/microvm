package subcawire

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The root's certificate renewed in place (#2797). A managed cell's root
// can be signed again on its own key: aerolvm k8s root renew for a root
// the install made, cert-manager at two thirds of its life for one it
// made. The key stays, so the cluster id and the role pins (key hashes)
// hold. But every copy of the certificate taken before ends with the old
// one, and crypto/x509 checks a trust anchor's dates: once the old
// NotAfter passes, a verifier whose own copy is old refuses every chain,
// and a peer that sends the new copy cannot help it. So each copy must
// move to the new one, on each side, before then.
//
// These checks decide whether a copy may move. Both sides and every
// process that holds a copy run them, so none takes a copy another would
// refuse. They never ask the current copy to be valid: a cell that missed
// the date recovers through the same path.
//
//   - CheckAnchorRenewal is for a copy that came over the wire (the sub-CA
//     renewal carries the customer's root to the cell). Both copies must
//     be self-signed: only the key's holder can make a self-signed
//     certificate on it. crypto/x509 never checks an anchor's own
//     signature, so a copy that is not self-signed proves nothing about
//     who made it, and a person installs it.
//   - CheckAnchorCopy is for a copy from the side's own source: the
//     customer's operator reading the customer's Secrets, a node reading
//     its own mounted files, a person's copy on the cell's side. The same
//     checks, without the self-signature.
//
// Each also needs a working proof before anything is written:
// VerifyUnderAnchor, with the chains the new copy must carry.

var (
	// ErrAnchorKey is a new copy on another key. A new root key is another
	// cell (its id is the key's hash), never a renewal.
	ErrAnchorKey = errors.New("the new root certificate is on another key: a new root key makes another cell (the cell's id is the key's hash), so it is not a renewal and nothing takes it")
	// ErrAnchorNotSelfSigned is a copy over the wire that is not
	// self-signed, so nothing proves the key's holder made it.
	ErrAnchorNotSelfSigned = errors.New("the root certificate is not self-signed, so nothing proves its key's holder made the new copy: a person installs it")
)

// CheckAnchorRenewal checks next, a copy of the root that came over the
// wire, against current, the copy held now: CheckAnchorCopy, and both
// self-signed.
func CheckAnchorRenewal(current, next *x509.Certificate, now time.Time) error {
	if current == nil || next == nil {
		return errors.New("no root certificate to compare")
	}
	if !SelfSigned(current) || !SelfSigned(next) {
		return ErrAnchorNotSelfSigned
	}
	return CheckAnchorCopy(current, next, now)
}

// CheckAnchorCopy checks next, a copy of the root from the side's own
// source, against current: the same key, name and key id; a CA that may
// sign; no critical extension Go does not handle; no wider than current
// (NoWider: a renewal may never lift the path length 1 the managed root
// carries, #2783); ending later; started (CheckStarted); and self-signed
// whenever current is, so a cross-signed copy never stands in for the
// root. It never asks current to be valid.
func CheckAnchorCopy(current, next *x509.Certificate, now time.Time) error {
	if current == nil || next == nil {
		return errors.New("no root certificate to compare")
	}
	if !bytes.Equal(next.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo) {
		return ErrAnchorKey
	}
	// Verifiers find an issuer by its name and key id: under another
	// name, or another key id, the chains issued before would stop
	// finding it.
	if !bytes.Equal(next.RawSubject, current.RawSubject) {
		return fmt.Errorf("the new root certificate names %q, not the current one's %q", next.Subject, current.Subject)
	}
	if !bytes.Equal(next.SubjectKeyId, current.SubjectKeyId) {
		return fmt.Errorf("the new root certificate's subject key id (%x) is not the current one's (%x)", next.SubjectKeyId, current.SubjectKeyId)
	}
	if !next.IsCA || !next.BasicConstraintsValid {
		return errors.New("the new root certificate is not a CA")
	}
	if next.KeyUsage != 0 && next.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the new root certificate may not sign certificates")
	}
	if n := len(next.UnhandledCriticalExtensions); n > 0 {
		oids := make([]string, n)
		for i, oid := range next.UnhandledCriticalExtensions {
			oids[i] = oid.String()
		}
		return fmt.Errorf("the new root certificate carries critical extensions no verifier here handles (%s)", strings.Join(oids, ", "))
	}
	if err := NoWider(next, current); err != nil {
		return fmt.Errorf("compared with the current root certificate: %w", err)
	}
	if !next.NotAfter.After(current.NotAfter) {
		return fmt.Errorf("the new root certificate ends %s, not after the current one (%s)", next.NotAfter.UTC().Format(time.RFC3339), current.NotAfter.UTC().Format(time.RFC3339))
	}
	if err := CheckStarted(next, now); err != nil {
		return fmt.Errorf("the new root certificate: %w", err)
	}
	if SelfSigned(current) && !SelfSigned(next) {
		return errors.New("the current root certificate is self-signed and the new one is not: a cross-signed copy never stands in for the root")
	}
	return nil
}

// SelfSigned reports whether c names itself as its issuer and its
// signature checks under its own key: only that key's holder made it.
func SelfSigned(c *x509.Certificate) bool {
	return c != nil && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// VerifyUnderAnchor is the working proof before a new copy of the root is
// written: each chain (a certificate first, then the CAs above it) must
// verify with anchor as the only trusted root, at now. A copy of the root
// in a chain is only an intermediate there: it cannot stand in for the
// anchor, and an old copy that ran out is simply a path that fails. A
// chain whose first certificate starts a moment ahead is checked at its
// start, as CheckStarted allows.
func VerifyUnderAnchor(anchor *x509.Certificate, now time.Time, chains ...[]*x509.Certificate) error {
	if anchor == nil {
		return errors.New("no root certificate to verify under")
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	for i, chain := range chains {
		if len(chain) == 0 {
			return fmt.Errorf("proof %d is empty", i+1)
		}
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		at := now
		if chain[0].NotBefore.After(at) {
			at = chain[0].NotBefore
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return fmt.Errorf("%q does not verify under the new root certificate alone: %w", chain[0].Subject, err)
		}
	}
	return nil
}

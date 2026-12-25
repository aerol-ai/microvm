// Package subcawire holds the wire types and the certificate checks of the
// sub-CA renewal (plans/managed-sandbox-plane.md Phase 5 item 3, ER20).
//
// In BYOC the customer's root signs a sub-CA for Aerol's orchestrator
// nodes. It lives a year. Before it runs out, the cell asks for a new
// certificate on the same key, the customer's operator has its root sign
// it, and the cell installs it:
//
//	cell's operator ─► POST SubCARenewalPath (CSR, current certificate)
//	customer's operator ─► GET SubCARenewalPath ─► its root signs
//	  ─► POST SubCARenewalCertificatePath
//	cell's operator ─► GET ─► installs it ─► POST SubCARenewalInstalledPath
//
// The key never changes, so the role pins (CACertHash, a hash of the
// public key) and the cluster id (the root) stay as they are. A new key is
// a person's job: the pins must change with it.
//
// The cell (internal/cluster) and both operators (operator/internal/
// controller) run the same checks (CheckRenewal), so neither side can be
// handed a certificate the other would refuse. Each side also checks the
// certificate being replaced against the root it holds itself: the
// customer's operator never takes the cell's word for what the old limits
// were.
package subcawire

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// Routes. GET and the certificate POST are the customer's operator's
// (the enrollment credential); the request and installed POSTs are the
// cell's own operator's (fleet.admin).
const (
	// SubCARenewalPath: GET answers the renewal (404 when there never was
	// one). POST (RequestBody) asks for one; while one is open, it answers
	// that one and starts nothing. The exception: an open one that cannot
	// be installed over this request's current one (Stranded); this
	// request replaces it.
	SubCARenewalPath = "/v1/cluster/sub-ca-renewal"
	// SubCARenewalCertificatePath: POST (CertificateBody) hands in the
	// signed certificate. The same certificate again answers the same.
	SubCARenewalCertificatePath = "/v1/cluster/sub-ca-renewal/certificate"
	// SubCARenewalInstalledPath: POST (InstalledBody) says the cell's
	// issuer now signs with the new certificate. That closes the renewal.
	SubCARenewalInstalledPath = "/v1/cluster/sub-ca-renewal/installed"
)

// States of a renewal (Renewal.State).
const (
	StatePending   = "pending"   // asked for; nothing signed yet
	StateSigned    = "signed"    // signed; the cell has not installed it
	StateInstalled = "installed" // the cell's issuer signs with it
)

// Error codes (the "error" field of an upgradewire.ErrorResponse).
const (
	// ErrCodeOpen: the call names another renewal than the open one.
	ErrCodeOpen = "renewal_open"
	// ErrCodeRefused: a certificate or a CSR fails a check (422). Sending
	// it again gets the same answer; a person must act.
	ErrCodeRefused = "sub_ca_refused"
)

// Renewal is one renewal of the orchestrator sub-CA. Times are Unix
// nanoseconds, stamped by the cell's leader.
type Renewal struct {
	// ID is the hash of the CSR and the current certificate (RenewalID).
	ID string `json:"id"`
	// CSR asks for a new certificate on the current certificate's key.
	CSR string `json:"csr"`
	// Current is the certificate being replaced, first, and any CA above
	// it short of the root. The new one must be no wider (NoWider).
	Current string `json:"current"`
	// Certificate is the signed certificate (and its chain short of the
	// root), empty until signed.
	Certificate string `json:"certificate,omitempty"`
	RequestedAt int64  `json:"requested_at,omitempty"`
	SignedAt    int64  `json:"signed_at,omitempty"`
	InstalledAt int64  `json:"installed_at,omitempty"`
}

// State is where the renewal is.
func (r Renewal) State() string {
	switch {
	case r.InstalledAt != 0:
		return StateInstalled
	case r.Certificate != "":
		return StateSigned
	}
	return StatePending
}

// RequestBody asks for a renewal.
type RequestBody struct {
	CSR     string `json:"csr"`
	Current string `json:"current"`
}

// CertificateBody hands in the signed certificate for renewal ID.
type CertificateBody struct {
	ID          string `json:"id"`
	Certificate string `json:"certificate"`
}

// InstalledBody closes renewal ID.
type InstalledBody struct {
	ID string `json:"id"`
}

// MaxPEMBytes bounds each PEM field: a CSR or a short chain.
const MaxPEMBytes = 64 << 10

// RenewalID names a renewal by its CSR and the certificate it replaces:
// the hex SHA-256 of the two DERs, one after the other (each DER carries
// its own length, so no two pairs give the same bytes). The CSR alone is
// not enough: with an RSA or Ed25519 key its signature has no randomness,
// so next year's CSR, made from the renewed certificate with the same name
// and limits, is byte for byte this year's, and the leader would answer it
// with the installed renewal and open nothing. The current certificate is
// new at every renewal.
func RenewalID(csr *x509.CertificateRequest, current *x509.Certificate) string {
	h := sha256.New()
	h.Write(csr.Raw)
	h.Write(current.Raw)
	return hex.EncodeToString(h.Sum(nil))
}

// KeyHash is the hash a role pin names (internal/cluster CACertHash):
// "sha256:" and the hex SHA-256 of the SubjectPublicKeyInfo.
func KeyHash(spki []byte) string {
	sum := sha256.Sum256(spki)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseCSR reads one PEM CSR and checks its signature: whoever made it
// holds the key it names.
func ParseCSR(raw string) (*x509.CertificateRequest, error) {
	if len(raw) > MaxPEMBytes {
		return nil, errors.New("the CSR is too large")
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("not a PEM CERTIFICATE REQUEST")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one PEM block after the CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the CSR's signature: %w", err)
	}
	return csr, nil
}

// ParseChain reads PEM certificates: the first is the sub-CA, the rest any
// CA above it short of the root.
func ParseChain(raw string) ([]*x509.Certificate, error) {
	if len(raw) > MaxPEMBytes {
		return nil, errors.New("the certificate is too large")
	}
	var out []*x509.Certificate
	rest := []byte(raw)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a PEM %s block among the certificates", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse a certificate: %w", err)
		}
		out = append(out, cert)
	}
	if len(out) == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("not PEM certificates")
	}
	return out, nil
}

// CheckRequest is what a renewal request must hold: the CSR is on the
// current certificate's key, and the current certificate is a CA.
func CheckRequest(csr *x509.CertificateRequest, current *x509.Certificate) error {
	if !bytes.Equal(csr.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo) {
		return errors.New("the CSR is not on the current sub-CA's key; a new key needs new role pins, so a person makes that change")
	}
	if !current.IsCA || !current.BasicConstraintsValid {
		return errors.New("the current certificate is not a CA")
	}
	return nil
}

// CheckRenewal is what a signed certificate must hold before anyone posts
// or installs it: on the CSR's key (which is the current one's), the same
// name, a CA, signed by the same CA as the current one, valid past it, and
// no wider (NoWider). It does not check either certificate's chain to the
// root: only a side that holds the root can, and both do (the cell in
// internal/cluster, the customer's operator from its own nodes' ca.crt).
func CheckRenewal(csr *x509.CertificateRequest, current, issued *x509.Certificate) error {
	if err := CheckRequest(csr, current); err != nil {
		return err
	}
	if !bytes.Equal(issued.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return errors.New("the signed certificate is not on the CSR's key")
	}
	// The cell's operator finds the server certificates to sign again by
	// the sub-CA's name and key: under another name, every server would
	// keep sending the old copy until it ran out.
	if !bytes.Equal(issued.RawSubject, current.RawSubject) {
		return fmt.Errorf("the signed certificate names %q, not the current one's %q", issued.Subject, current.Subject)
	}
	if !issued.IsCA || !issued.BasicConstraintsValid {
		return errors.New("the signed certificate is not a CA")
	}
	if issued.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the signed certificate may not sign certificates")
	}
	if !bytes.Equal(issued.RawIssuer, current.RawIssuer) ||
		(len(current.AuthorityKeyId) > 0 && !bytes.Equal(issued.AuthorityKeyId, current.AuthorityKeyId)) {
		return errors.New("the signed certificate comes from another CA than the current one")
	}
	if !issued.NotAfter.After(current.NotAfter) {
		return fmt.Errorf("the signed certificate ends %s, not after the current one (%s)", issued.NotAfter.UTC().Format("2006-01-02"), current.NotAfter.UTC().Format("2006-01-02"))
	}
	return NoWider(issued, current)
}

// Stranded reports whether the open renewal r cannot be installed over
// current, the certificate the cell's CA Secret holds now. Only then may a
// request for current replace r (the cell's operator asks, the leader
// agrees); otherwise r is still the one to finish, whatever current is.
// Both sides ask this one function, so they never disagree.
//
// A signed renewal is stranded when its certificate fails CheckRenewal
// against current, the check the cell's operator runs before it installs.
// So a person who renews by hand on the same key, with a certificate that
// ends sooner, strands nothing: the signed one still goes in over it. Nor
// does one that ends as late or later: r's own certificate, put in with
// "installed" still to come, or a newer one (overtaken: the operator
// closes r). Nor, ever, does r's own current certificate: the CA did not
// move, and should the signed one fail the check against it, the operator
// refuses it and says so for a person to act on; a new request would hide
// that.
//
// A pending renewal is stranded when no certificate the cell would take
// for it could pass that check. The cell takes one only on r's key, under
// r's current name and from r's current CA (CheckRenewal against
// r.Current), so another key, name or CA in current strands it. Whatever
// else may differ waits for the signed certificate, where the check is
// exact.
//
// A record it cannot read is not stranded: it stays, as every open
// renewal did before a request could replace one.
func Stranded(r Renewal, current *x509.Certificate) bool {
	if current == nil || r.State() == StateInstalled {
		return false
	}
	own, err := ParseChain(r.Current)
	if err != nil || own[0].Equal(current) {
		return false
	}
	csr, err := ParseCSR(r.CSR)
	if err != nil {
		return false
	}
	if r.Certificate != "" {
		issued, err := ParseChain(r.Certificate)
		if err != nil || !issued[0].NotAfter.After(current.NotAfter) {
			return false
		}
		return CheckRenewal(csr, current, issued[0]) != nil
	}
	// The signed one will carry own's authority key ID when own has one;
	// with none, only the issuer's name is known.
	otherCAKey := len(own[0].AuthorityKeyId) > 0 && len(current.AuthorityKeyId) > 0 &&
		!bytes.Equal(own[0].AuthorityKeyId, current.AuthorityKeyId)
	return CheckRequest(csr, current) != nil ||
		!bytes.Equal(own[0].RawSubject, current.RawSubject) ||
		!bytes.Equal(own[0].RawIssuer, current.RawIssuer) || otherCAKey
}

// ClockSkew is how far ahead of a side's clock a new certificate may
// start: the customer's clock and the cell's are not the same one, and a
// certificate signed a moment ago must not be refused for it.
const ClockSkew = 5 * time.Minute

// CheckStarted refuses a certificate that starts later than now (and
// ClockSkew): installed, every server would be signed again onto a CA
// whose chains fail until then.
func CheckStarted(issued *x509.Certificate, now time.Time) error {
	if issued.NotBefore.After(now.Add(ClockSkew)) {
		return fmt.Errorf("the signed certificate is valid only from %s; sign one that is valid now", issued.NotBefore.UTC().Format(time.RFC3339))
	}
	return nil
}

// NoWider says whether issued may do no more than old: the same name
// limits, a path length no looser, no key usage old lacks, and extended
// key usages within old's. A renewal never weakens a limit; one that would
// is left to a person (some issuers, cert-manager's CA issuer among them,
// cannot set a path length at all).
func NoWider(issued, old *x509.Certificate) error {
	if limit, ok := pathLen(old); ok {
		if got, gotOK := pathLen(issued); !gotOK || got > limit {
			return fmt.Errorf("the signed certificate allows a longer path (%s) than the current one (%d): its issuer did not keep the path length", pathLenText(issued), limit)
		}
	}
	if diff := nameLimitsDiff(issued, old); diff != "" {
		return fmt.Errorf("the signed certificate's name limits differ from the current one's (%s)", diff)
	}
	// No key usage extension allows every use, so a certificate without
	// one is wider than any certificate with one.
	if old.KeyUsage != 0 && (issued.KeyUsage == 0 || issued.KeyUsage&^old.KeyUsage != 0) {
		extra := "every key usage (it has no key usage extension)"
		if issued.KeyUsage != 0 {
			extra = keyUsageNames(issued.KeyUsage &^ old.KeyUsage)
		}
		return fmt.Errorf("the signed certificate allows key usages the current one does not: %s (the current one allows %s)", extra, keyUsageNames(old.KeyUsage))
	}
	if diff := extKeyUsageWider(issued, old); diff != "" {
		return fmt.Errorf("the signed certificate allows %s, which the current one's extended key usages do not", diff)
	}
	return nil
}

// keyUsageNames names each key usage in ku, as RFC 5280 does
// ("digitalSignature, keyCertSign"). x509.KeyUsage's own String (Go 1.26)
// names only a single usage; a set of them prints as "KeyUsage(97)",
// which no one reading a refusal can use.
func keyUsageNames(ku x509.KeyUsage) string {
	var names []string
	for bit := x509.KeyUsage(1); bit != 0 && bit <= ku; bit <<= 1 {
		if ku&bit != 0 {
			names = append(names, bit.String())
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// extKeyUsageWider names what issued's extended key usages allow beyond
// old's, "" when nothing. On a CA they bound every certificate under it
// (Go, Windows and most verifiers check them along the chain), and none
// at all, or "any", allows every use: code signing and email too, which
// no other limit on the sub-CA bounds.
func extKeyUsageWider(issued, old *x509.Certificate) string {
	if anyUse(old) {
		return ""
	}
	if anyUse(issued) {
		return "every use"
	}
	for _, u := range issued.ExtKeyUsage {
		if !slices.Contains(old.ExtKeyUsage, u) {
			return fmt.Sprintf("extended key usage %d", u)
		}
	}
	for _, oid := range issued.UnknownExtKeyUsage {
		if !slices.ContainsFunc(old.UnknownExtKeyUsage, oid.Equal) {
			return "extended key usage " + oid.String()
		}
	}
	return ""
}

// anyUse: no extended key usage, or "any", allows every use.
func anyUse(c *x509.Certificate) bool {
	return len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny)
}

// pathLen is a CA's path length limit; ok is false when it has none.
func pathLen(c *x509.Certificate) (int, bool) {
	if c.MaxPathLen > 0 || (c.MaxPathLen == 0 && c.MaxPathLenZero) {
		return c.MaxPathLen, true
	}
	return 0, false
}

func pathLenText(c *x509.Certificate) string {
	if n, ok := pathLen(c); ok {
		return fmt.Sprint(n)
	}
	return "none"
}

// nameLimitsDiff names the first name limit that differs, "" when none.
func nameLimitsDiff(a, b *x509.Certificate) string {
	for _, f := range []struct {
		name string
		a, b []string
	}{
		{"permitted DNS", a.PermittedDNSDomains, b.PermittedDNSDomains},
		{"excluded DNS", a.ExcludedDNSDomains, b.ExcludedDNSDomains},
		{"permitted IP", ipNets(a.PermittedIPRanges), ipNets(b.PermittedIPRanges)},
		{"excluded IP", ipNets(a.ExcludedIPRanges), ipNets(b.ExcludedIPRanges)},
		{"permitted email", a.PermittedEmailAddresses, b.PermittedEmailAddresses},
		{"excluded email", a.ExcludedEmailAddresses, b.ExcludedEmailAddresses},
		{"permitted URI", a.PermittedURIDomains, b.PermittedURIDomains},
		{"excluded URI", a.ExcludedURIDomains, b.ExcludedURIDomains},
	} {
		if !slices.Equal(sorted(f.a), sorted(f.b)) {
			return f.name + ": " + strings.Join(f.a, ",") + " vs " + strings.Join(f.b, ",")
		}
	}
	if a.PermittedDNSDomainsCritical != b.PermittedDNSDomainsCritical {
		return "the name limits' critical flag"
	}
	return ""
}

func ipNets(in []*net.IPNet) []string {
	out := make([]string, 0, len(in))
	for _, n := range in {
		out = append(out, n.String())
	}
	return out
}

func sorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

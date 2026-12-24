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
// handed a certificate the other would refuse.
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
)

// Routes. GET and the certificate POST are the customer's operator's
// (the enrollment credential); the request and installed POSTs are the
// cell's own operator's (fleet.admin).
const (
	// SubCARenewalPath: GET answers the renewal (404 when there never was
	// one). POST (RequestBody) asks for one; while one is open, it answers
	// that one and starts nothing.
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
	// ID is the hash of the CSR (RenewalID): the CSR names the renewal.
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

// RenewalID names a renewal by its CSR: the hex SHA-256 of the DER.
func RenewalID(csr *x509.CertificateRequest) string {
	sum := sha256.Sum256(csr.Raw)
	return hex.EncodeToString(sum[:])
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
// or installs it: on the CSR's key (which is the current one's), a CA,
// signed by the same CA as the current one, valid past it, and no wider
// (NoWider). It does not check the chain to the root: only a side that
// has the root can (the cell does, internal/cluster).
func CheckRenewal(csr *x509.CertificateRequest, current, issued *x509.Certificate) error {
	if err := CheckRequest(csr, current); err != nil {
		return err
	}
	if !bytes.Equal(issued.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return errors.New("the signed certificate is not on the CSR's key")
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

// NoWider says whether issued may do no more than old: the same name
// limits, and a path length no looser. A renewal never weakens a limit;
// one that would is left to a person (some issuers, cert-manager's CA
// issuer among them, cannot set a path length at all).
func NoWider(issued, old *x509.Certificate) error {
	if limit, ok := pathLen(old); ok {
		if got, gotOK := pathLen(issued); !gotOK || got > limit {
			return fmt.Errorf("the signed certificate allows a longer path (%s) than the current one (%d): its issuer did not keep the path length", pathLenText(issued), limit)
		}
	}
	if diff := nameLimitsDiff(issued, old); diff != "" {
		return fmt.Errorf("the signed certificate's name limits differ from the current one's (%s)", diff)
	}
	return nil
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

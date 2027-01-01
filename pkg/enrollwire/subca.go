package enrollwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// SubCAOrganization is the organization every orchestrator sub-CA's CSR
// names. The data plane's preflight and the operator's docs tell a cell's
// certificate by it (a hint, not a trust check: anyone can put it in a
// name).
const SubCAOrganization = "AerolVM"

// SubCA is a sign-back that passed CheckSubCA, parsed.
type SubCA struct {
	// Certificate is the signed orchestrator sub-CA.
	Certificate *x509.Certificate
	// Chain is every CA above Certificate, the anchor last.
	Chain []*x509.Certificate
	// Anchor is Chain's last certificate: every node's ca.crt.
	Anchor *x509.Certificate
	// DataPlaneCA is the data-plane CA, then any CA between it and Anchor.
	DataPlaneCA []*x509.Certificate
	// OrchestratorPin and DataPlanePin are the role pins
	// (subcawire.KeyHash) of Certificate and DataPlaneCA[0].
	OrchestratorPin string
	DataPlanePin    string
	// Warnings is what passed but a person should know. Today only one:
	// the signer set no path length (the cert-manager CA issuer cannot).
	Warnings []string
}

var (
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidNameConstraints  = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
)

// csrExtensions are the only extensions a sub-CA's CSR may ask for. An
// issuer that copies the CSR's extensions (AWS Private CA's
// _CSRPassthrough templates do) would put any other one on the sub-CA
// with nothing here to check it: certificate policies, CRL or OCSP
// locations, names. Name limits are on the list only so CheckCSR can
// refuse them with errNameLimits, which says why.
var csrExtensions = []asn1.ObjectIdentifier{oidBasicConstraints, oidKeyUsage, oidExtKeyUsage, oidSubjectKeyID, oidNameConstraints}

// SubCAKeyUsage is the key usages every orchestrator sub-CA's CSR asks
// for: digital signature, certificate signing and CRL signing. That is
// what AWS Private CA's sub-CA templates set whatever the CSR asks
// (SubordinateCACertificate_PathLen0/V1 and its _CSRPassthrough form; a
// template's extensions override the CSR's), and a signed sub-CA may not
// allow more than its CSR asked. An issuer that signs a narrower set
// (certificate signing alone, say) still passes.
const SubCAKeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign

// SubCAExtKeyUsage is the extended key usage every orchestrator sub-CA's
// CSR asks for, no more and no less: what the cell's node certificates
// use. On a CA it bounds every certificate under it, so the sub-CA cannot
// sign for code signing, email or anything else.
var SubCAExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}

// CheckCSR reads the PEM CSR of an orchestrator sub-CA and checks the
// shape every one must have, so the customer's root never signs a CA
// wider than a cell needs:
//
//   - organization SubCAOrganization and a common name;
//   - a CA with path length 0;
//   - extended key usage exactly SubCAExtKeyUsage;
//   - if it names key usages, certificate signing among them (it should
//     name SubCAKeyUsage, or AWS Private CA's sub-CA will be refused);
//   - no name limits of any kind (errNameLimits says why);
//   - no extension but basic constraints, key usage, extended key usage
//     and a subject key identifier (csrExtensions says why).
//
// What keeps the sub-CA to its cell is not a name limit. Every node checks
// which CA signed a peer against the role pins (the sub-CA's key may sign
// only orchestrator nodes), and the anchor is the root of this cluster
// alone, not one other systems trust.
//
// The service runs CheckCSR on the CSR it hands out, and the operator
// before its customer's root signs anything. Client runs it on every
// answer.
func CheckCSR(raw string) (*x509.CertificateRequest, error) {
	csr, _, err := checkCSR(raw)
	return csr, err
}

// errNameLimits is why no CA on a node's path may carry name limits.
const errNameLimits = "carries name limits. Node certificates name the node and its role in URIs with no host (node:<name>, aerolvm-role:<role>), and Go's crypto/x509 (Go 1.26) refuses such a URI under any CA with name limits of any kind, so every cluster connection would fail. Sign it without name limits; the role pins hold each CA to its role"

// hasNameLimits reports whether c carries the name constraints extension,
// whatever name forms it limits.
func hasNameLimits(c *x509.Certificate) bool {
	return slices.ContainsFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidNameConstraints) })
}

func checkCSR(raw string) (*x509.CertificateRequest, *x509.Certificate, error) {
	csr, err := subcawire.ParseCSR(raw)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Equal(csr.Subject.Organization, []string{SubCAOrganization}) || csr.Subject.CommonName == "" {
		return nil, nil, fmt.Errorf("the CSR names %q; a sub-CA's CSR names organization %q and a common name", csr.Subject, SubCAOrganization)
	}
	for _, e := range csr.Extensions {
		if !slices.ContainsFunc(csrExtensions, e.Id.Equal) {
			return nil, nil, fmt.Errorf("the CSR asks for extension %s, which nothing here checks; a sub-CA's CSR asks only for basic constraints, key usage, extended key usage and a subject key identifier", e.Id)
		}
	}
	want, err := asked(csr)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case !want.BasicConstraintsValid || !want.IsCA:
		return nil, nil, errors.New("the CSR does not ask for a CA")
	case want.MaxPathLen != 0 || !want.MaxPathLenZero:
		return nil, nil, errors.New("the CSR does not ask for path length 0")
	case hasNameLimits(want):
		return nil, nil, errors.New("the CSR asks for name limits. The sub-CA " + errNameLimits)
	case !slices.Equal(sortedEKU(want.ExtKeyUsage), sortedEKU(SubCAExtKeyUsage)) || len(want.UnknownExtKeyUsage) != 0:
		return nil, nil, errors.New("the CSR's extended key usage is not exactly server and client authentication")
	case want.KeyUsage != 0 && want.KeyUsage&x509.KeyUsageCertSign == 0:
		return nil, nil, errors.New("the CSR's key usages leave out certificate signing")
	}
	return csr, want, nil
}

func sortedEKU(in []x509.ExtKeyUsage) []x509.ExtKeyUsage {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// asked is the limits a CSR asks for, as a certificate. Go keeps a CSR's
// requested extensions as raw bytes and parses them only in a
// certificate, so asked copies them into a throwaway one, signed by a
// throwaway key, and parses that. The limits asked for and the limits
// signed then come out of the same parser, and subcawire.NoWider
// compares them field by field.
func asked(csr *x509.CertificateRequest) (*x509.Certificate, error) {
	var ext []pkix.Extension
	for _, e := range csr.Extensions {
		for _, id := range []asn1.ObjectIdentifier{oidBasicConstraints, oidNameConstraints, oidKeyUsage, oidExtKeyUsage} {
			if e.Id.Equal(id) {
				ext = append(ext, e)
			}
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0), ExtraExtensions: ext}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, fmt.Errorf("the CSR's extensions: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("the CSR's extensions: %w", err)
	}
	return cert, nil
}

// CheckSubCA checks a sign-back against the CSR it answers (in PEM), at
// now. The service runs it before it starts the cell, and the operator
// before it posts: a sign-back one side refuses never reaches the other.
//
// It refuses, in order: a CSR CheckCSR refuses; a field that is not PEM
// certificates, or a Certificate of more than one; any certificate in the
// sign-back that carries name limits (errNameLimits: the data plane's
// nodes would fail under one just as the orchestrator's); a sub-CA not on the
// CSR's key, under another name, not a CA, or one that may not sign; a
// path length longer than the CSR's, or name limits, key usages or
// extended key usages other than or wider than it asked (a missing path
// length only warns: some issuers cannot set one); one that starts later
// than now and subcawire.ClockSkew; a sub-CA that does not chain to the
// anchor, or chains only through a CA on its own key; a data-plane CA that
// is not a CA, may not sign or does not chain to the same anchor; and a
// data-plane CA on the orchestrator's path to the anchor, or under it.
// The last one matters: a node takes a role when any CA in its chain is
// on that role's pin list, so with the anchor itself as the data-plane
// CA, every certificate the orchestrator's sub-CA signs would pass as a
// gateway or a worker.
func CheckSubCA(csrPEM string, back SignBack, now time.Time) (*SubCA, error) {
	csr, want, err := checkCSR(csrPEM)
	if err != nil {
		return nil, fmt.Errorf("sub-CA: %w", err)
	}
	sub, err := parseField("certificate", back.Certificate)
	if err != nil {
		return nil, err
	}
	if len(sub) != 1 {
		return nil, fmt.Errorf("sub-CA: certificate holds %d certificates; send the sub-CA alone, and the CAs above it in chain", len(sub))
	}
	chain, err := parseField("chain", back.Chain)
	if err != nil {
		return nil, err
	}
	dp, err := parseField("dataPlaneCA", back.DataPlaneCA)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		name  string
		certs []*x509.Certificate
	}{{"certificate", sub}, {"chain", chain}, {"dataPlaneCA", dp}} {
		for _, c := range f.certs {
			if hasNameLimits(c) {
				return nil, fmt.Errorf("sub-CA: %s: %q %s", f.name, c.Subject, errNameLimits)
			}
		}
	}
	out := &SubCA{Certificate: sub[0], Chain: chain, Anchor: chain[len(chain)-1], DataPlaneCA: dp}
	if err := out.checkSigned(csr, want); err != nil {
		return nil, fmt.Errorf("sub-CA: %w", err)
	}
	if err := subcawire.CheckStarted(out.Certificate, now); err != nil {
		return nil, fmt.Errorf("sub-CA: %w", err)
	}
	if err := out.checkChains(now); err != nil {
		return nil, err
	}
	out.OrchestratorPin = subcawire.KeyHash(out.Certificate.RawSubjectPublicKeyInfo)
	out.DataPlanePin = subcawire.KeyHash(dp[0].RawSubjectPublicKeyInfo)
	return out, nil
}

func parseField(name, raw string) ([]*x509.Certificate, error) {
	certs, err := subcawire.ParseChain(raw)
	if err != nil {
		return nil, fmt.Errorf("sub-CA: %s: %w", name, err)
	}
	return certs, nil
}

// checkSigned: the signed sub-CA is what the CSR asked for, and no more.
func (s *SubCA) checkSigned(csr *x509.CertificateRequest, want *x509.Certificate) error {
	got := s.Certificate
	if !bytes.Equal(got.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return errors.New("the signed certificate is not on the CSR's key")
	}
	// By value, not by bytes: an issuer may encode the same name
	// another way. Renewals keep these bytes (subcawire.CheckRenewal).
	if got.Subject.String() != csr.Subject.String() {
		return fmt.Errorf("the signed certificate names %q, not the CSR's %q", got.Subject, csr.Subject)
	}
	if !got.IsCA || !got.BasicConstraintsValid {
		return errors.New("the signed certificate is not a CA")
	}
	if got.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the signed certificate may not sign certificates")
	}
	if got.MaxPathLen <= 0 && !got.MaxPathLenZero {
		// Passes either way: a cert-manager CA issuer cannot set a path
		// length (#2783). It warns only when no CA above limits the sub-CA
		// to 0 itself, as the root the managed install makes does (path
		// length 1): under that root, a CA the sub-CA signed would verify
		// nowhere.
		if !PathLimited(got, s.Chain) {
			s.Warnings = append(s.Warnings, "the signed sub-CA has no path length limit, so it could sign further CAs; the CSR asked for 0. The cell never asks it to, and the role pins still keep it from signing a gateway or a worker")
		}
		loose := *want
		loose.MaxPathLen, loose.MaxPathLenZero = -1, false
		want = &loose
	}
	if err := subcawire.NoWider(got, want); err != nil {
		// NoWider speaks of renewals: here "the current one" is the CSR.
		return fmt.Errorf("compared with what the CSR asked for: %w", err)
	}
	return nil
}

// PathLimited reports whether a CA above sub keeps it from signing a CA
// that any verifier accepts: a CA at distance d above sub (d is 1 for
// sub's issuer) whose path length is d or less (RFC 5280 4.2.1.9: the
// path length counts the CAs below it, sub and those between). above
// holds the CAs above sub in any order; the path up is found by name and
// signature, and stops at a self-signed CA or when no issuer is found.
//
// The managed install's root has path length 1 (#2783), so a sub-CA
// signed directly under it is limited, whatever it says itself: a
// cert-manager CA issuer writes no path length on the CAs it signs.
//
// Where more than one certificate in above could be the issuer (two
// copies of one CA, the same name and key, one limited and one not), it
// is limited only if every such path is: a verifier that trusts the open
// copy takes a CA under the sub-CA. So the answer never depends on the
// order of above, and a disagreement keeps the warning (#2799 review).
//
// above comes from a sign-back (up to subcawire.MaxPEMBytes of chain), so
// the walk is bounded: each certificate's issuers are found once, and the
// answer for a certificate at a distance is kept. That is O(n²) signature
// checks, as a single walk up was. A path longer than above holds loops
// (cross-signed CAs); it counts as not limited, which keeps the warning.
func PathLimited(sub *x509.Certificate, above []*x509.Certificate) bool {
	n := len(above)
	cert := func(j int) *x509.Certificate {
		if j == n {
			return sub
		}
		return above[j]
	}
	issuers := make([][]int, n+1)
	found := make([]bool, n+1)
	issuersOf := func(j int) []int {
		if !found[j] {
			c := cert(j)
			for i, p := range above {
				if bytes.Equal(p.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(p) == nil {
					issuers[j] = append(issuers[j], i)
				}
			}
			found[j] = true
		}
		return issuers[j]
	}
	memo := map[[2]int]bool{}
	// limited: every issuer of cert(j) limits it at distance d, or leads
	// up to one that does. With no issuer in above, nothing limits it.
	var limited func(j, d int) bool
	limited = func(j, d int) bool {
		if d > n {
			return false
		}
		key := [2]int{j, d}
		if v, ok := memo[key]; ok {
			return v
		}
		ps := issuersOf(j)
		ok := len(ps) > 0
		for _, i := range ps {
			p := above[i]
			if p.BasicConstraintsValid && (p.MaxPathLen > 0 || p.MaxPathLenZero) && p.MaxPathLen <= d {
				continue // this path is limited here
			}
			if bytes.Equal(p.RawSubject, p.RawIssuer) || !limited(i, d+1) {
				// A root with no limit for cert(j), or an open path above.
				ok = false
				break
			}
		}
		memo[key] = ok
		return ok
	}
	return limited(n, 1)
}

// checkChains: both CAs chain to the anchor, apart.
func (s *SubCA) checkChains(now time.Time) error {
	if !s.Anchor.IsCA || !s.Anchor.BasicConstraintsValid {
		return errors.New("sub-CA: chain: its last certificate, the anchor every node trusts, is not a CA")
	}
	orch, err := verifyTo(s.Anchor, s.Certificate, s.Chain[:len(s.Chain)-1], now)
	if err != nil {
		return fmt.Errorf("sub-CA: the signed certificate does not chain to the anchor: %w", err)
	}
	dpCA := s.DataPlaneCA[0]
	if !dpCA.IsCA || !dpCA.BasicConstraintsValid || dpCA.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("sub-CA: dataPlaneCA: its first certificate is not a CA that may sign certificates")
	}
	// Before dataPlaneCA's own chain: the anchor as dataPlaneCA, the
	// likeliest mistake, would fail there with a reason that hides it.
	for _, ca := range orch {
		if bytes.Equal(ca.RawSubjectPublicKeyInfo, dpCA.RawSubjectPublicKeyInfo) {
			return errors.New("sub-CA: dataPlaneCA is the orchestrator sub-CA or a CA above it, the anchor included; the data plane needs a CA of its own beside it, under the anchor")
		}
	}
	dp, err := verifyTo(s.Anchor, dpCA, s.DataPlaneCA[1:], now)
	if err != nil {
		return fmt.Errorf("sub-CA: dataPlaneCA does not chain to the anchor: %w", err)
	}
	for _, ca := range dp {
		if bytes.Equal(ca.RawSubjectPublicKeyInfo, s.Certificate.RawSubjectPublicKeyInfo) {
			return errors.New("sub-CA: dataPlaneCA is under the orchestrator sub-CA; the data plane needs a CA of its own beside it, under the anchor")
		}
	}
	return nil
}

// verifyTo verifies cert, a CA, up to anchor through inter, at now (or at
// cert's start when that is a moment ahead: CheckStarted allows
// ClockSkew). It returns cert and every CA above it, on every path found.
// A path that passes a CA on cert's own key does not count: whoever holds
// that key could have made cert itself.
func verifyTo(anchor, cert *x509.Certificate, inter []*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	pool := x509.NewCertPool()
	for _, ca := range inter {
		pool.AddCert(ca)
	}
	if cert.NotBefore.After(now) {
		now = cert.NotBefore
	}
	paths, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, err
	}
	var all []*x509.Certificate
	ok := false
	for _, path := range paths {
		own := slices.ContainsFunc(path[1:], func(ca *x509.Certificate) bool {
			return bytes.Equal(ca.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo)
		})
		if len(path) > 1 && !own {
			ok = true
		}
		all = append(all, path...)
	}
	if !ok {
		return nil, errors.New("it chains only through a CA on its own key")
	}
	return all, nil
}

package subcawire

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// rootCopy is a copy of the cell's root: path length 1 and a key id, as
// the managed install makes it (#2783), on key, ending at notAfter. edit
// changes the template; signer, when not nil, signs it instead of key
// (a forged or cross-signed copy), with parent as its issuer (nil: the
// template itself, so it names itself as issuer).
func rootCopy(t *testing.T, key *ecdsa.PrivateKey, serial int64, notAfter time.Time, edit func(*x509.Certificate), parent *x509.Certificate, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "AerolVM cell-1 root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	if edit != nil {
		edit(tmpl)
	}
	if signer == nil {
		signer = key
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckAnchor(t *testing.T) {
	now := time.Now()
	key, other := newKey(t), newKey(t)
	current := rootCopy(t, key, 1, now.Add(30*24*time.Hour), nil, nil, nil)
	later := now.Add(10 * 365 * 24 * time.Hour)
	// A parent CA for copies that are not self-signed.
	parentKey := newKey(t)
	parent := rootCopy(t, parentKey, 9, later.Add(time.Hour), func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "corporate root"}
		c.MaxPathLen, c.SubjectKeyId = 2, []byte{9}
	}, nil, nil)
	issuedCurrent := rootCopy(t, key, 10, now.Add(30*24*time.Hour), nil, parent, parentKey)

	for _, tc := range []struct {
		name string
		cur  *x509.Certificate
		next *x509.Certificate
		// copyErr is CheckAnchorCopy's refusal ("" passes); renewalErr
		// CheckAnchorRenewal's.
		copyErr, renewalErr string
	}{
		{name: "renewed on the same key", cur: current, next: rootCopy(t, key, 2, later, nil, nil, nil)},
		{name: "renewed after the current copy ran out (recovery)", cur: rootCopy(t, key, 1, now.Add(-time.Hour), func(c *x509.Certificate) { c.NotBefore = now.Add(-48 * time.Hour) }, nil, nil),
			next: rootCopy(t, key, 2, later, nil, nil, nil)},
		{name: "starts within the clock skew", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.NotBefore = now.Add(ClockSkew / 2) }, nil, nil)},
		{name: "another key", cur: current, next: rootCopy(t, other, 2, later, nil, nil, nil),
			copyErr: "on another key", renewalErr: "on another key"},
		{name: "another name", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "AerolVM cell-2 root"} }, nil, nil),
			copyErr: "names", renewalErr: "names"},
		{name: "another key id", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.SubjectKeyId = []byte{5, 6} }, nil, nil),
			copyErr: "subject key id", renewalErr: "subject key id"},
		{name: "not a CA", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.IsCA, c.MaxPathLen = false, -1 }, nil, nil),
			copyErr: "not a CA", renewalErr: "self-signed"},
		{name: "may not sign", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }, nil, nil),
			copyErr: "may not sign", renewalErr: "self-signed"},
		{name: "an unhandled critical extension", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
		}, nil, nil), copyErr: "no verifier here handles (1.3.6.1.4.1.99999.1)", renewalErr: "critical extensions"},
		{name: "the path length lifted", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.MaxPathLen = -1 }, nil, nil),
			copyErr: "longer path", renewalErr: "longer path"},
		{name: "name limits added", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"cell-1.example"} }, nil, nil),
			copyErr: "name limits", renewalErr: "name limits"},
		{name: "more key usages", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature }, nil, nil),
			copyErr: "key usages", renewalErr: "key usages"},
		{name: "ends at the same time", cur: current, next: rootCopy(t, key, 2, current.NotAfter, nil, nil, nil),
			copyErr: "not after the current one", renewalErr: "not after the current one"},
		{name: "ends earlier", cur: current, next: rootCopy(t, key, 2, now.Add(24*time.Hour), nil, nil, nil),
			copyErr: "not after the current one", renewalErr: "not after the current one"},
		{name: "starts later than the clock skew", cur: current, next: rootCopy(t, key, 2, later, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Hour) }, nil, nil),
			copyErr: "valid only from", renewalErr: "valid only from"},
		// Go never checks an anchor's own signature, so a copy that names
		// itself but was signed by another key would pass every other check.
		{name: "forged: names itself, signed by another key", cur: current, next: rootCopy(t, key, 2, later, nil, nil, other),
			copyErr: "cross-signed copy never stands in", renewalErr: "not self-signed"},
		{name: "cross-signed by another CA", cur: current, next: rootCopy(t, key, 2, later, nil, parent, parentKey),
			copyErr: "cross-signed copy never stands in", renewalErr: "not self-signed"},
		// A root the customer brought, under its own corporate root: its
		// own source may move it; the wire may not.
		{name: "not self-signed, from the side's own source", cur: issuedCurrent, next: rootCopy(t, key, 11, later, nil, parent, parentKey),
			renewalErr: "not self-signed"},
		{name: "no current copy", cur: nil, next: current, copyErr: "no root certificate", renewalErr: "no root certificate"},
		{name: "no new copy", cur: current, next: nil, copyErr: "no root certificate", renewalErr: "no root certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, f := range []struct {
				name  string
				check func(cur, next *x509.Certificate, now time.Time) error
				want  string
			}{{"CheckAnchorCopy", CheckAnchorCopy, tc.copyErr}, {"CheckAnchorRenewal", CheckAnchorRenewal, tc.renewalErr}} {
				err := f.check(tc.cur, tc.next, now)
				switch {
				case f.want == "" && err != nil:
					t.Errorf("%s: %v; want it to pass", f.name, err)
				case f.want != "" && (err == nil || !strings.Contains(err.Error(), f.want)):
					t.Errorf("%s: %v; want an error with %q", f.name, err, f.want)
				}
			}
		})
	}
	if err := CheckAnchorRenewal(current, rootCopy(t, other, 2, later, nil, nil, nil), now); !errors.Is(err, ErrAnchorKey) {
		t.Errorf("another key: %v; want ErrAnchorKey", err)
	}
	if err := CheckAnchorRenewal(current, rootCopy(t, key, 2, later, nil, nil, other), now); !errors.Is(err, ErrAnchorNotSelfSigned) {
		t.Errorf("forged: %v; want ErrAnchorNotSelfSigned", err)
	}
}

func TestSelfSigned(t *testing.T) {
	key, other := newKey(t), newKey(t)
	at := time.Now().Add(time.Hour)
	if !SelfSigned(rootCopy(t, key, 1, at, nil, nil, nil)) {
		t.Error("a root signed by its own key is self-signed")
	}
	if SelfSigned(rootCopy(t, key, 1, at, nil, nil, other)) {
		t.Error("a certificate naming itself but signed by another key is not self-signed")
	}
	// Signed by its own key, but naming another issuer: the signature half
	// alone would pass it (#2818 review). A template as the parent, so the
	// issuer's name is another while the signing key is the certificate's
	// own.
	otherIssuer := &x509.Certificate{Subject: pkix.Name{CommonName: "another issuer"}}
	if SelfSigned(rootCopy(t, key, 1, at, nil, otherIssuer, key)) {
		t.Error("a certificate signed by its own key but naming another issuer is not self-signed")
	}
	if SelfSigned(nil) {
		t.Error("nil is not self-signed")
	}
}

// VerifyUnderAnchor is the proof a new copy works before it is written:
// what the old copy signed verifies under the new copy alone, and an old
// copy in a chain cannot carry it.
func TestVerifyUnderAnchor(t *testing.T) {
	now := time.Now()
	key := newKey(t)
	old := rootCopy(t, key, 1, now.Add(time.Hour), nil, nil, nil)
	next := rootCopy(t, key, 2, now.Add(10*365*24*time.Hour), nil, nil, nil)
	// A sub-CA and a node certificate signed while the old copy was current.
	subKey, leafKey := newKey(t), newKey(t)
	sub := sign(t, subTemplate(3, now.Add(365*24*time.Hour), func(c *x509.Certificate) { c.PermittedDNSDomains, c.PermittedURIDomains = nil, nil }), old, &subKey.PublicKey, key)
	leaf := sign(t, &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "node"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), DNSNames: []string{"aerolvm-cluster-node"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, sub, &leafKey.PublicKey, subKey)

	if err := VerifyUnderAnchor(next, now, []*x509.Certificate{sub, old}, []*x509.Certificate{leaf, sub, old}); err != nil {
		t.Fatalf("the sub-CA and a node certificate under the new copy: %v", err)
	}
	// After the old copy's end, with the old copy still in the chains.
	if err := VerifyUnderAnchor(next, now.Add(2*time.Hour), []*x509.Certificate{leaf, sub, old}); err != nil {
		t.Fatalf("after the old copy ran out: %v", err)
	}
	// The same check under the old copy fails then: the reason copies move.
	if err := VerifyUnderAnchor(old, now.Add(2*time.Hour), []*x509.Certificate{sub}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("under the old copy after its end: %v; want expired", err)
	}
	// A root of the same name on another key proves nothing, and the old
	// copy in the chain cannot carry the proof to it.
	impostor := rootCopy(t, newKey(t), 5, now.Add(10*365*24*time.Hour), nil, nil, nil)
	if err := VerifyUnderAnchor(impostor, now, []*x509.Certificate{sub, old}); err == nil || !strings.Contains(err.Error(), "does not verify under the new root certificate alone") {
		t.Fatalf("under a root on another key: %v", err)
	}
	// A certificate that starts a moment ahead is checked at its start.
	ahead := sign(t, subTemplate(6, now.Add(365*24*time.Hour), func(c *x509.Certificate) {
		c.PermittedDNSDomains, c.PermittedURIDomains, c.NotBefore = nil, nil, now.Add(ClockSkew/2)
	}), next, &subKey.PublicKey, key)
	if err := VerifyUnderAnchor(next, now, []*x509.Certificate{ahead}); err != nil {
		t.Fatalf("a sub-CA starting a moment ahead: %v", err)
	}
	if err := VerifyUnderAnchor(next, now, []*x509.Certificate{}); err == nil || !strings.Contains(err.Error(), "proof 1 is empty") {
		t.Fatalf("an empty proof: %v", err)
	}
	if err := VerifyUnderAnchor(nil, now, []*x509.Certificate{sub}); err == nil {
		t.Fatal("no anchor: want an error")
	}
}

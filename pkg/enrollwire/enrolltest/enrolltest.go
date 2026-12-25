// Package enrolltest is an enrollment service in memory, and the
// certificates to drive it with, for the tests of both sides of
// pkg/enrollwire: an operator's trade, and a service built on the wire.
//
// Fake keeps the contract's rules (enrollwire.Service): states only move
// forward, a repeated call in the same state gets the same answer, and
// every sign-back runs enrollwire.CheckSubCA. A test moves the parts the
// service does on its own (start the cell, see the first link) with Start
// and Link.
package enrolltest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// Enrollment is one token's enrollment in a Fake.
type Enrollment struct {
	State enrollwire.State
	// CSR is handed out from CSRHandedOut on.
	CSR string
	// Credential and CABundle are handed out in CellStarting.
	Credential string
	CABundle   string
	// ACMEDNS and Domain are handed out until Linked.
	ACMEDNS *enrollwire.ACMEDNSLogin
	Domain  string
	// Failure is copied to every answer while set.
	Failure string
	// SubCA is the accepted sign-back, checked; Back is as it was sent.
	SubCA *enrollwire.SubCA
	Back  *enrollwire.SignBack
	// Revoked: a newer token replaced this one.
	Revoked bool
	// Calls counts Trade and SendSubCA calls.
	Calls int
}

// Fake is an enrollwire.Service in memory.
type Fake struct {
	// Now is the clock CheckSubCA runs at; nil is time.Now.
	Now func() time.Time
	// Err, when set, is returned by every call instead of an answer.
	Err error

	mu  sync.Mutex
	all map[string]*Enrollment
}

// Add puts e under token, replacing any enrollment there.
func (f *Fake) Add(token string, e Enrollment) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.all == nil {
		f.all = map[string]*Enrollment{}
	}
	f.all[token] = &e
}

// Get is a copy of token's enrollment.
func (f *Fake) Get(token string) (Enrollment, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.all[token]
	if !ok {
		return Enrollment{}, false
	}
	return *e, true
}

// Update runs edit on token's enrollment under the lock; false when there
// is none.
func (f *Fake) Update(token string, edit func(*Enrollment)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.all[token]
	if ok {
		edit(e)
	}
	return ok
}

// Start moves token from SignedSubCABack to CellStarting with the
// credential the new cell made.
func (f *Fake) Start(token, credential, caBundle string) bool {
	return f.Update(token, func(e *Enrollment) {
		if e.State == enrollwire.StateSignedSubCABack {
			e.State, e.Credential, e.CABundle = enrollwire.StateCellStarting, credential, caBundle
		}
	})
}

// Link moves token from CellStarting to Linked.
func (f *Fake) Link(token string) bool {
	return f.Update(token, func(e *Enrollment) {
		if e.State == enrollwire.StateCellStarting {
			e.State = enrollwire.StateLinked
		}
	})
}

func (f *Fake) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// find is token's enrollment, counted, or the refusal for it. f.mu held.
func (f *Fake) find(token string) (*Enrollment, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	e, ok := f.all[token]
	switch {
	case !ok:
		return nil, enrollwire.Errorf(enrollwire.CodeTokenInvalid, "no enrollment has this token")
	case e.Revoked:
		return nil, enrollwire.Errorf(enrollwire.CodeTokenRevoked, "a newer token replaced this one")
	}
	e.Calls++
	return e, nil
}

// Trade answers token's enrollment as it stands.
func (f *Fake) Trade(_ context.Context, token string) (enrollwire.TradeAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, err := f.find(token)
	if err != nil {
		return enrollwire.TradeAnswer{}, err
	}
	return answer(e), nil
}

// SendSubCA checks back and moves CSRHandedOut to SignedSubCABack. The
// same sign-back again, in any later state, gets the answer as it stands;
// another one is a wrong_state.
func (f *Fake) SendSubCA(_ context.Context, token string, back enrollwire.SignBack) (enrollwire.TradeAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, err := f.find(token)
	if err != nil {
		return enrollwire.TradeAnswer{}, err
	}
	switch {
	case e.Back != nil && *e.Back == back:
		return answer(e), nil
	case e.State != enrollwire.StateCSRHandedOut:
		return enrollwire.TradeAnswer{}, enrollwire.Errorf(enrollwire.CodeWrongState, "the enrollment is in state %s; a sign-back is taken only in %s", e.State, enrollwire.StateCSRHandedOut)
	}
	sub, err := enrollwire.CheckSubCA(e.CSR, back, f.now())
	if err != nil {
		return enrollwire.TradeAnswer{}, &enrollwire.Error{Code: enrollwire.CodeSubCARefused, Message: err.Error()}
	}
	e.State, e.SubCA, e.Back = enrollwire.StateSignedSubCABack, sub, &back
	return answer(e), nil
}

// answer is what e's state hands out (enrollwire.TradeAnswer's fields).
func answer(e *Enrollment) enrollwire.TradeAnswer {
	a := enrollwire.TradeAnswer{State: e.State, Failure: e.Failure}
	switch e.State {
	case enrollwire.StateLinked:
		return a
	case enrollwire.StateReserved, enrollwire.StateSignedSubCABack:
		a.RetryAfterSeconds = 5
	case enrollwire.StateCellStarting:
		a.Credential, a.CABundle = e.Credential, e.CABundle
	}
	if e.State.AtLeast(enrollwire.StateCSRHandedOut) {
		a.CSR = e.CSR
	}
	a.ACMEDNS, a.Domain = e.ACMEDNS, e.Domain
	return a
}

// Serve serves svc over TLS for the test's life and returns a Client for
// it.
func Serve(tb testing.TB, svc enrollwire.Service) (*httptest.Server, *enrollwire.Client) {
	tb.Helper()
	srv := httptest.NewTLSServer(enrollwire.Handler(svc))
	tb.Cleanup(srv.Close)
	c, err := enrollwire.NewClient(srv.URL, srv.Client())
	if err != nil {
		tb.Fatal(err)
	}
	return srv, c
}

// PKI is a customer's root with a data-plane CA under it, and the key
// and CSR of an orchestrator sub-CA, as an enrollment has them.
type PKI struct {
	RootKey, DataPlaneKey, SubKey crypto.Signer
	Root, DataPlane               *x509.Certificate
	// CSR is the sub-CA's PEM CSR: organization AerolVM, a CA with path
	// length 0, permitted DNS names Names.
	CSR   string
	Names []string
}

// NewPKI makes a PKI whose sub-CA may name only names (default
// "cell.example").
func NewPKI(tb testing.TB, names ...string) *PKI {
	tb.Helper()
	if len(names) == 0 {
		names = []string{"cell.example"}
	}
	p := &PKI{RootKey: Key(tb), DataPlaneKey: Key(tb), SubKey: Key(tb), Names: names}
	now := time.Now()
	p.Root = Sign(tb, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "customer root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, p.RootKey.Public(), p.RootKey)
	p.DataPlane = Sign(tb, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "customer data plane"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, p.Root, p.DataPlaneKey.Public(), p.RootKey)
	p.CSR = CSR(tb, p.SubKey, pkix.Name{CommonName: "orchestrator sub-CA", Organization: []string{enrollwire.SubCAOrganization}}, names, 0)
	return p
}

// SignBack has the root sign p.CSR as asked (a CA, path length 0, the
// name limits, a year from an hour ago), after edit changes the template,
// and returns the sign-back with p's chain and data-plane CA.
func (p *PKI) SignBack(tb testing.TB, edit func(*x509.Certificate)) enrollwire.SignBack {
	tb.Helper()
	csr, err := enrollwire.CheckCSR(p.CSR)
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: csr.Subject,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, PermittedDNSDomains: p.Names, PermittedDNSDomainsCritical: true,
	}
	if edit != nil {
		edit(tmpl)
	}
	sub := Sign(tb, tmpl, p.Root, csr.PublicKey, p.RootKey)
	return enrollwire.SignBack{Certificate: PEM(sub), Chain: PEM(p.Root), DataPlaneCA: PEM(p.DataPlane)}
}

// Key is a new P-256 key.
func Key(tb testing.TB) crypto.Signer {
	tb.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

// Sign signs tmpl for pub with priv under parent (nil: self-signed).
func Sign(tb testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	tb.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		tb.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// CSR is a PEM CSR on key for subject that asks for a CA with path length
// pathLen (-1: none) and permitted DNS names (none: no name limits).
func CSR(tb testing.TB, key crypto.Signer, subject pkix.Name, names []string, pathLen int) string {
	tb.Helper()
	bc := struct {
		IsCA    bool `asn1:"optional"`
		PathLen int  `asn1:"optional,default:-1"`
	}{IsCA: true, PathLen: pathLen}
	bcDER, err := asn1.Marshal(bc)
	if err != nil {
		tb.Fatal(err)
	}
	ext := []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: bcDER}}
	if len(names) > 0 {
		ext = append(ext, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: NameConstraints(tb, names)})
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, ExtraExtensions: ext}, key)
	if err != nil {
		tb.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// NameConstraints is the DER of a name constraints extension that
// permits the DNS names names.
func NameConstraints(tb testing.TB, names []string) []byte {
	tb.Helper()
	type subtree struct {
		Base asn1.RawValue
	}
	var permitted []subtree
	for _, n := range names {
		permitted = append(permitted, subtree{Base: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(n)}})
	}
	der, err := asn1.Marshal(struct {
		Permitted []subtree `asn1:"tag:0,optional"`
	}{permitted})
	if err != nil {
		tb.Fatal(err)
	}
	return der
}

// PEM is certs as PEM, one after another.
func PEM(certs ...*x509.Certificate) string {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(out)
}

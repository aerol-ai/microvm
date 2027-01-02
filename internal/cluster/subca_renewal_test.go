package cluster

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// subCAPKI is a cell's PKI the BYOC way: the customer's root, the
// orchestrator sub-CA under it (path length 0), and a server certificate
// the sub-CA signed. The sub-CA has a name limit, which BYOC's never has
// (TestNodeCertUnderSubCANameLimits), so a renewal that changes it is
// tested; this server certificate has no node: URI, so it still verifies.
type subCAPKI struct {
	rootKey *ecdsa.PrivateKey
	root    *x509.Certificate
	subKey  *ecdsa.PrivateKey
	sub     *x509.Certificate
	server  *x509.Certificate
}

func subCAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func subCASign(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func subCATemplate(serial int64, life time.Duration, edit func(*x509.Certificate)) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "aerol orchestrator"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:            x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomains: []string{"aerolvm-cluster-node", "localhost"},
	}
	if edit != nil {
		edit(tmpl)
	}
	return tmpl
}

func newSubCAPKI(t *testing.T) *subCAPKI {
	t.Helper()
	p := &subCAPKI{rootKey: subCAKey(t), subKey: subCAKey(t)}
	p.root = subCASign(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	p.sub = subCASign(t, subCATemplate(2, 30*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	serverKey := subCAKey(t)
	p.server = subCASign(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "srv-1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"aerolvm-cluster-node"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, p.sub, &serverKey.PublicKey, p.subKey)
	return p
}

// csr is a new CSR on the sub-CA's key; each one has another ID (ECDSA
// signatures are random).
func (p *subCAPKI) csr(t *testing.T, key crypto.Signer) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: p.sub.Subject}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (p *subCAPKI) renew(t *testing.T, edit func(*x509.Certificate)) string {
	t.Helper()
	return subCAPEM(subCASign(t, subCATemplate(4, 365*24*time.Hour, edit), p.root, &p.subKey.PublicKey, p.rootKey))
}

func subCAPEM(certs ...*x509.Certificate) string {
	return chainPEM(certs)
}

func (p *subCAPKI) trust(pins map[string]bool) func() subCATrust {
	roots := x509.NewCertPool()
	roots.AddCert(p.root)
	return func() subCATrust {
		return subCATrust{roots: roots, anchors: []*x509.Certificate{p.root}, self: p.server, pins: pins}
	}
}

// The key hash a role pin names is the one the operators compute.
func TestSubCAKeyHashIsCACertHash(t *testing.T) {
	p := newSubCAPKI(t)
	if got, want := subcawire.KeyHash(p.sub.RawSubjectPublicKeyInfo), CACertHash(p.sub); got != want {
		t.Fatalf("subcawire.KeyHash = %s, CACertHash = %s", got, want)
	}
}

// checkCurrent takes only the CA that signs this cell's servers.
func TestSubCATrustCheckCurrent(t *testing.T) {
	p := newSubCAPKI(t)
	other := newSubCAPKI(t)
	// Another sub-CA under the same root, which did not sign this server.
	siblingKey := subCAKey(t)
	sibling := subCASign(t, subCATemplate(9, 30*24*time.Hour, nil), p.root, &siblingKey.PublicKey, p.rootKey)
	pinned := map[string]bool{CACertHash(p.sub): true}
	for _, tc := range []struct {
		name  string
		trust subCATrust
		chain []*x509.Certificate
		err   string
	}{
		{"the sub-CA, no pins", p.trust(nil)(), []*x509.Certificate{p.sub}, ""},
		{"the sub-CA, pinned", p.trust(pinned)(), []*x509.Certificate{p.sub}, ""},
		{"the sub-CA with the root after it", p.trust(pinned)(), []*x509.Certificate{p.sub, p.root}, ""},
		{"another root's sub-CA", p.trust(nil)(), []*x509.Certificate{other.sub}, "does not chain to the cluster's root"},
		{"a sibling that did not sign this server", p.trust(nil)(), []*x509.Certificate{sibling}, "did not sign this server's certificate"},
		{"no server certificate", subCATrust{roots: p.trust(nil)().roots}, []*x509.Certificate{p.sub}, "did not sign this server's certificate"},
		{"not on the pins", p.trust(map[string]bool{CACertHash(sibling): true})(), []*x509.Certificate{p.sub}, "not on the orchestrator role pins"},
	} {
		err := tc.trust.checkCurrent(tc.chain)
		if tc.err == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
}

// With no hook, the trust is the cluster's own: its root pool and its own
// certificate. A cluster with no TLS has none.
func TestSubCATrustFromClusterTLS(t *testing.T) {
	if _, err := (&Cluster{}).subCATrust(); err == nil {
		t.Fatal("no TLS gave a trust")
	}
	c, cleanup := newTestCluster(t, "sca-tls", true, nil)
	defer cleanup()
	tr, err := c.subCATrust()
	if err != nil || tr.roots == nil || tr.self == nil || tr.pins != nil {
		t.Fatalf("trust = %+v %v", tr, err)
	}
}

func subCAErr(err error) (int, string) {
	var re *RolloutError
	if errors.As(err, &re) {
		return re.Status, re.Body.Error
	}
	return 0, ""
}

// The whole renewal on a one-server cell: each step once, each again, and
// each refusal. A repeat writes no log entry.
func TestSubCARenewalOnOneNodeCluster(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(map[string]bool{CACertHash(p.sub): true})
	ctx := context.Background()
	current := subCAPEM(p.sub, p.root)
	index := func() uint64 { return c.raft.raft.LastIndex() }

	off := &Cluster{}
	for name, call := range map[string]func() error{
		"read":    func() error { _, err := off.SubCARenewal(ctx); return err },
		"request": func() error { _, _, err := off.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{}); return err },
		"sign": func() error {
			_, _, err := off.SignSubCARenewal(ctx, "pat:op", subcawire.CertificateBody{})
			return err
		},
		"installed": func() error {
			_, _, err := off.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrNotLeader) {
			t.Fatalf("%s off the leader = %v", name, err)
		}
	}
	// A step the record cannot take when it applies (another step got in
	// first) is a 409, not a 500.
	if _, _, err := c.proposeSubCARenewal(ctx, "pat:op", SubCARenewalStep{Step: subCAStepSign, ID: "gone", Certificate: "x"}); func() bool { s, _ := subCAErr(err); return s != http.StatusConflict }() {
		t.Fatalf("a step the FSM refuses = %v", err)
	}
	if got, err := c.SubCARenewal(ctx); got != nil || err != nil {
		t.Fatalf("no renewal yet = %+v %v", got, err)
	}

	// Requests the leader refuses before it writes anything.
	otherKey := subCAKey(t)
	other := newSubCAPKI(t)
	for _, tc := range []struct {
		name   string
		req    subcawire.RequestBody
		status int
		code   string
	}{
		{"no CSR", subcawire.RequestBody{Current: current}, http.StatusBadRequest, "bad_request"},
		{"no current certificate", subcawire.RequestBody{CSR: p.csr(t, p.subKey)}, http.StatusBadRequest, "bad_request"},
		{"a CSR on another key", subcawire.RequestBody{CSR: p.csr(t, otherKey), Current: current}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
		{"a current certificate from another root", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(newSubCAPKI(t).sub)}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
		// A well-formed request for a CA this cell does not use: the CSR
		// is on that CA's own key, so only checkCurrent can refuse it.
		{"another CA, on its own key", subcawire.RequestBody{CSR: other.csr(t, other.subKey), Current: subCAPEM(other.sub, other.root)}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
	} {
		_, _, err := c.RequestSubCARenewal(ctx, "pat:op", tc.req)
		if s, code := subCAErr(err); s != tc.status || code != tc.code {
			t.Fatalf("%s = %v", tc.name, err)
		}
	}
	if got, _ := c.SubCARenewal(ctx); got != nil {
		t.Fatalf("a refused request wrote %+v", got)
	}

	csrA := p.csr(t, p.subKey)
	a, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: csrA, Current: current})
	if err != nil || !changed || a.State() != subcawire.StatePending || a.RequestedAt == 0 {
		t.Fatalf("request = %+v %v %v", a, changed, err)
	}
	last := index()
	for _, csr := range []string{csrA, p.csr(t, p.subKey)} {
		// The same request, and another one while a is open, answer a.
		got, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: csr, Current: current})
		if err != nil || changed || got != a {
			t.Fatalf("request again = %+v %v %v", got, changed, err)
		}
	}
	if index() != last {
		t.Fatal("a repeat request wrote a log entry")
	}

	// Certificates the leader refuses.
	for _, tc := range []struct {
		name   string
		body   subcawire.CertificateBody
		status int
		code   string
	}{
		{"another renewal", subcawire.CertificateBody{ID: "nope", Certificate: p.renew(t, nil)}, http.StatusConflict, subcawire.ErrCodeOpen},
		{"not PEM", subcawire.CertificateBody{ID: a.ID, Certificate: "x"}, http.StatusBadRequest, "bad_request"},
		{"no path length", subcawire.CertificateBody{ID: a.ID, Certificate: p.renew(t, func(c *x509.Certificate) { c.MaxPathLenZero = false })}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
		{"another name limit", subcawire.CertificateBody{ID: a.ID, Certificate: p.renew(t, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} })}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
		{"signed by a look-alike root", subcawire.CertificateBody{ID: a.ID, Certificate: subCAPEM(lookAlike(t, p))}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
		{"valid only from tomorrow", subcawire.CertificateBody{ID: a.ID, Certificate: p.renew(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(24 * time.Hour) })}, http.StatusUnprocessableEntity, subcawire.ErrCodeRefused},
	} {
		_, _, err := c.SignSubCARenewal(ctx, "token:enroll", tc.body)
		if s, code := subCAErr(err); s != tc.status || code != tc.code {
			t.Fatalf("%s = %v", tc.name, err)
		}
	}
	if _, _, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: a.ID}); func() bool { s, _ := subCAErr(err); return s != http.StatusConflict }() {
		t.Fatalf("installed before signed = %v", err)
	}

	// Signed by a CA whose clock runs two minutes fast: within ClockSkew,
	// so the leader takes it, as the customer's side does.
	signed := p.renew(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(2 * time.Minute) })
	b, changed, err := c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: a.ID, Certificate: signed})
	if err != nil || !changed || b.State() != subcawire.StateSigned || b.Certificate != signed {
		t.Fatalf("sign = %+v %v %v", b, changed, err)
	}
	last = index()
	// The same certificate again, with other text around it, answers the
	// same; another good certificate is refused.
	if got, changed, err := c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: a.ID, Certificate: "\n" + signed + "\n"}); err != nil || changed || got != b {
		t.Fatalf("sign again = %+v %v %v", got, changed, err)
	}
	if _, _, err := c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: a.ID, Certificate: p.renew(t, nil)}); func() bool { s, _ := subCAErr(err); return s != http.StatusConflict }() {
		t.Fatalf("another certificate = %v", err)
	}
	if got, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: current}); err != nil || changed || got != b {
		t.Fatalf("request while signed = %+v %v %v", got, changed, err)
	}
	if index() != last {
		t.Fatal("a repeat wrote a log entry")
	}

	d, changed, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: a.ID})
	if err != nil || !changed || d.State() != subcawire.StateInstalled {
		t.Fatalf("installed = %+v %v %v", d, changed, err)
	}
	last = index()
	if got, changed, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: a.ID}); err != nil || changed || got != d {
		t.Fatalf("installed again = %+v %v %v", got, changed, err)
	}
	if got, changed, err := c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: a.ID, Certificate: signed}); err != nil || changed || got != d {
		t.Fatalf("sign after installed = %+v %v %v", got, changed, err)
	}
	if index() != last {
		t.Fatal("a repeat after installed wrote a log entry")
	}
	if _, _, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: "older"}); func() bool { s, _ := subCAErr(err); return s != http.StatusNotFound }() {
		t.Fatalf("an unknown renewal = %v", err)
	}

	// A year on, the next renewal opens.
	e, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: current})
	if err != nil || !changed || e.ID == a.ID || e.State() != subcawire.StatePending {
		t.Fatalf("the next renewal = %+v %v %v", e, changed, err)
	}
	if got, err := c.SubCARenewal(ctx); err != nil || got == nil || *got != e {
		t.Fatalf("read = %+v %v", got, err)
	}
}

// With an RSA or Ed25519 sub-CA key a CSR's signature has no randomness,
// so next year's CSR (from the renewed certificate, same name and limits)
// is this year's byte for byte. The second renewal still opens: its ID
// names the certificate it replaces too.
func TestSubCARenewalTwoYearsInARow(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"rsa": rsaKey, "ed25519": edKey} {
		t.Run(name, func(t *testing.T) {
			c, cleanup := rolloutTestCluster(t)
			defer cleanup()
			ctx := context.Background()
			p := newSubCAPKI(t)
			p.sub = subCASign(t, subCATemplate(2, 30*24*time.Hour, nil), p.root, key.Public(), p.rootKey)
			serverKey := subCAKey(t)
			p.server = subCASign(t, &x509.Certificate{
				SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "srv-1"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
				DNSNames: []string{"aerolvm-cluster-node"}, KeyUsage: x509.KeyUsageDigitalSignature,
			}, p.sub, &serverKey.PublicKey, key)
			c.subCATrustHook = p.trust(nil)
			csrFor := func(cur *x509.Certificate) string {
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: cur.RawSubject}, key)
				if err != nil {
					t.Fatal(err)
				}
				return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
			}
			renewed := subCASign(t, subCATemplate(4, 365*24*time.Hour, nil), p.root, key.Public(), p.rootKey)
			if csrFor(p.sub) != csrFor(renewed) {
				t.Fatal("the two years' CSRs differ: this test needs a key whose signatures have no randomness")
			}

			first, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: csrFor(p.sub), Current: subCAPEM(p.sub, p.root)})
			if err != nil || !changed {
				t.Fatalf("this year's request = %+v %v %v", first, changed, err)
			}
			if _, _, err := c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: first.ID, Certificate: subCAPEM(renewed)}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: first.ID}); err != nil {
				t.Fatal(err)
			}
			next, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: csrFor(renewed), Current: subCAPEM(renewed, p.root)})
			if err != nil || !changed || next.ID == first.ID || next.State() != subcawire.StatePending {
				t.Fatalf("next year's request = %+v %v %v", next, changed, err)
			}
		})
	}
}

// lookAlike is a certificate on the sub-CA's key, as wide as the current
// one, from a root with the same name but another key.
func lookAlike(t *testing.T, p *subCAPKI) *x509.Certificate {
	t.Helper()
	fakeKey := subCAKey(t)
	fake := subCASign(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: p.root.Subject, SubjectKeyId: p.root.SubjectKeyId,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &fakeKey.PublicKey, fakeKey)
	return subCASign(t, subCATemplate(5, 365*24*time.Hour, nil), fake, &p.subKey.PublicKey, fakeKey)
}

// Below the version every server must apply, the leader writes nothing.
func TestSubCARenewalWaitsForEveryServer(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(nil)
	if err := c.raft.raft.AddNonvoter("sca-old", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "sca-old", Alive: true, FSMOpsVersion: subCARenewalFSMOpsVersion - 1})
	_, _, err := c.RequestSubCARenewal(context.Background(), "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(p.sub)})
	if !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("with an older server = %v", err)
	}
	if got := c.fsm.subCARenewalView(); got != nil {
		t.Fatalf("written anyway: %+v", got)
	}
}

// A leader whose term barrier has not returned (LeaderReadReady) answers
// no sub-CA call and writes nothing: its copy may not hold what an earlier
// leader committed, so it would check a step against an older record. Once
// the barrier returns, the same calls go through.
func TestSubCARenewalWaitsForLeaderReadReady(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(nil)
	ctx := context.Background()
	req := subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(p.sub)}
	open, _, err := c.RequestSubCARenewal(ctx, "pat:op", req)
	if err != nil {
		t.Fatal(err)
	}

	// A new term whose barrier fails.
	c.leaderReadTerm.Store(0)
	c.barrierHook = func(time.Duration) error { return errors.New("quorum lost") }
	last := c.raft.raft.LastIndex()
	for name, call := range map[string]func() error{
		"read":    func() error { _, err := c.SubCARenewal(ctx); return err },
		"request": func() error { _, _, err := c.RequestSubCARenewal(ctx, "pat:op", req); return err },
		"sign": func() error {
			_, _, err := c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: open.ID, Certificate: p.renew(t, nil)})
			return err
		},
		"installed": func() error {
			_, _, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: open.ID})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrLeaderReadNotReady) {
			t.Fatalf("%s before the barrier = %v", name, err)
		}
	}
	if c.raft.raft.LastIndex() != last {
		t.Fatal("a call before the barrier wrote a log entry")
	}
	if got := c.fsm.subCARenewalView(); got == nil || *got != open {
		t.Fatalf("the record moved: %+v", got)
	}

	c.barrierHook = nil
	if got, err := c.SubCARenewal(ctx); err != nil || got == nil || *got != open {
		t.Fatalf("after the barrier = %+v %v", got, err)
	}
}

// moveTo is the cell's CA moving to key k, as a person would do it: a new
// certificate on k from the root, and this server's own certificate
// signed again by it (checkCurrent asks that the current CA signed it).
func (p *subCAPKI) moveTo(t *testing.T, c *Cluster, k *ecdsa.PrivateKey, serial int64) *x509.Certificate {
	t.Helper()
	cur := subCASign(t, subCATemplate(serial, 20*24*time.Hour, nil), p.root, &k.PublicKey, p.rootKey)
	serverKey := subCAKey(t)
	self := subCASign(t, &x509.Certificate{
		SerialNumber: big.NewInt(serial + 100), Subject: pkix.Name{CommonName: "srv-1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"aerolvm-cluster-node"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, cur, &serverKey.PublicKey, k)
	roots := x509.NewCertPool()
	roots.AddCert(p.root)
	c.subCATrustHook = func() subCATrust { return subCATrust{roots: roots, self: self} }
	return cur
}

// An open renewal that cannot be installed over the certificate a
// request names (the CA moved to another key) is replaced, pending or
// signed, once that certificate passes checkCurrent. A request for the
// record's own current, for its signed certificate (the cell put it in and
// has not said "installed"), or for one a person made by hand on the same
// key that ends sooner (ac1591b's probe on #2135: the signed one still
// installs over it) answers the record and writes nothing.
func TestSubCARenewalReplacesAStrandedRenewal(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(nil)
	ctx := context.Background()
	index := func() uint64 { return c.raft.raft.LastIndex() }
	// A certificate on key k that a person made by hand, from the root.
	byHand := func(k *ecdsa.PrivateKey, serial int64) string {
		return subCAPEM(subCASign(t, subCATemplate(serial, 20*24*time.Hour, nil), p.root, &k.PublicKey, p.rootKey), p.root)
	}
	request := func(k *ecdsa.PrivateKey, current string) (subcawire.Renewal, bool, error) {
		return c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, k), Current: current})
	}
	answers := func(what string, rec subcawire.Renewal, k *ecdsa.PrivateKey, current string) {
		t.Helper()
		last := index()
		if got, changed, err := request(k, current); err != nil || changed || got != rec {
			t.Fatalf("%s = %+v %v %v", what, got, changed, err)
		}
		if index() != last {
			t.Fatalf("%s wrote a log entry", what)
		}
	}

	a, changed, err := request(p.subKey, subCAPEM(p.sub, p.root))
	if err != nil || !changed {
		t.Fatalf("a = %+v %v %v", a, changed, err)
	}
	answers("one made by hand on a's key while a is pending", a, p.subKey, byHand(p.subKey, 5))

	// The CA moves to another key: b replaces pending a.
	kb := subCAKey(t)
	movedB := subCAPEM(p.moveTo(t, c, kb, 6), p.root)
	b, changed, err := request(kb, movedB)
	if err != nil || !changed || b.ID == a.ID || b.Current != movedB || b.State() != subcawire.StatePending {
		t.Fatalf("b = %+v %v %v", b, changed, err)
	}
	answers("b's certificate again", b, kb, movedB)
	// Another root's certificate fails checkCurrent: nothing replaced.
	other := newSubCAPKI(t)
	last := index()
	if _, _, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: other.csr(t, other.subKey), Current: subCAPEM(other.sub, other.root)}); func() bool { s, _ := subCAErr(err); return s != http.StatusUnprocessableEntity }() {
		t.Fatalf("another root's certificate = %v", err)
	}
	if index() != last {
		t.Fatal("a request that replaces nothing wrote a log entry")
	}

	// Signed b: its own signed certificate, and one made by hand on its key
	// that ends sooner, answer b; the CA moving to another key replaces it.
	signed := subCAPEM(subCASign(t, subCATemplate(7, 365*24*time.Hour, nil), p.root, &kb.PublicKey, p.rootKey))
	b, changed, err = c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: b.ID, Certificate: signed})
	if err != nil || !changed {
		t.Fatalf("sign b = %+v %v %v", b, changed, err)
	}
	answers("b's signed certificate", b, kb, signed+subCAPEM(p.root))
	answers("one made by hand on b's key, ending before b's signed one", b, kb, byHand(kb, 8))
	kd := subCAKey(t)
	movedD := subCAPEM(p.moveTo(t, c, kd, 9), p.root)
	d, changed, err := request(kd, movedD)
	if err != nil || !changed || d.ID == b.ID || d.Current != movedD || d.State() != subcawire.StatePending {
		t.Fatalf("d = %+v %v %v", d, changed, err)
	}
	if _, _, err := c.SubCARenewalInstalled(ctx, "pat:op", subcawire.InstalledBody{ID: b.ID}); func() bool { s, _ := subCAErr(err); return s != http.StatusConflict }() {
		t.Fatalf("installed for replaced b = %v", err)
	}
	if got := c.fsm.subCARenewalView(); got == nil || *got != d {
		t.Fatalf("the record = %+v", got)
	}
}

// Until every server can replace a renewal, a request for a certificate on
// another key answers the open one as before: a server on an older build
// would keep it while the rest replace it.
func TestSubCARenewalReplaceWaitsForEveryServer(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(nil)
	ctx := context.Background()
	a, _, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(p.sub)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.raft.raft.AddNonvoter("sca-old", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "sca-old", Alive: true, FSMOpsVersion: subCARenewalReplaceFSMOpsVersion - 1})
	last := c.raft.raft.LastIndex()
	k := subCAKey(t)
	moved := subCAPEM(p.moveTo(t, c, k, 5))
	got, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, k), Current: moved})
	if err != nil || changed || got != a || c.raft.raft.LastIndex() != last {
		t.Fatalf("with an older server = %+v %v %v", got, changed, err)
	}
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "sca-old", Alive: true, FSMOpsVersion: subCARenewalReplaceFSMOpsVersion})
	if got, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, k), Current: moved}); err != nil || !changed || got.ID == a.ID {
		t.Fatalf("once every server can = %+v %v %v", got, changed, err)
	}
}

// subCARenewalReplaceable is subcawire.Stranded (TestStranded has its
// whole table) for a request with another ID.
func TestSubCARenewalReplaceable(t *testing.T) {
	p := newSubCAPKI(t)
	current := subCAPEM(p.sub)
	csr := p.csr(t, p.subKey)
	signed := p.renew(t, nil)
	byHand := subCASign(t, subCATemplate(5, 20*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	onAnotherKey := subCASign(t, subCATemplate(6, 20*24*time.Hour, nil), p.root, &subCAKey(t).PublicKey, p.rootKey)
	for _, tc := range []struct {
		name    string
		rec     subcawire.Renewal
		id      string
		current *x509.Certificate
		want    bool
	}{
		{"pending, another key", subcawire.Renewal{ID: "a", CSR: csr, Current: current}, "b", onAnotherKey, true},
		{"signed, another key", subcawire.Renewal{ID: "a", CSR: csr, Current: current, Certificate: signed}, "b", onAnotherKey, true},
		{"pending, made by hand on its key", subcawire.Renewal{ID: "a", CSR: csr, Current: current}, "b", byHand, false},
		{"signed, made by hand on its key, ending sooner", subcawire.Renewal{ID: "a", CSR: csr, Current: current, Certificate: signed}, "b", byHand, false},
		{"the same renewal", subcawire.Renewal{ID: "a", CSR: csr, Current: current}, "a", onAnotherKey, false},
		{"installed", subcawire.Renewal{ID: "a", CSR: csr, Current: current, Certificate: signed, InstalledAt: 1}, "b", onAnotherKey, false},
		{"its own current", subcawire.Renewal{ID: "a", CSR: csr, Current: subCAPEM(byHand)}, "b", byHand, false},
		{"its own signed certificate", subcawire.Renewal{ID: "a", CSR: csr, Current: current, Certificate: subCAPEM(byHand)}, "b", byHand, false},
		{"a current that does not parse", subcawire.Renewal{ID: "a", CSR: csr, Current: "x"}, "b", onAnotherKey, false},
	} {
		if got := subCARenewalReplaceable(tc.rec, tc.id, tc.current); got != tc.want {
			t.Errorf("%s = %v", tc.name, got)
		}
	}
}

// No peer can move the renewal through the raw apply route, a server
// included: only the leader's checks above propose it.
func TestSubCARenewalIsNotForwardable(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-sca-fwd", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	payload, err := encodeCommand(command{Op: opSubCARenewal, SubCARenewal: &SubCARenewalStep{Step: subCAStepRequest, ID: "a", CSR: "c", Current: "c"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(context.Background(), payload); !errors.Is(err, errSubCARenewalNotForwardable) {
		t.Fatalf("forwarded = %v", err)
	}
	if got := c.fsm.subCARenewalView(); got != nil {
		t.Fatalf("a forwarded op wrote %+v", got)
	}
}

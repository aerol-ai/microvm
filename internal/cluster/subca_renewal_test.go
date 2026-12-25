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
// orchestrator sub-CA under it (path length 0, a name limit), and a server
// certificate the sub-CA signed.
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
	return func() subCATrust { return subCATrust{roots: roots, self: p.server, pins: pins} }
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

// An open renewal made for another certificate than the one a request
// names (the CA moved) is replaced, pending or signed, once that
// certificate passes checkCurrent. A request for the record's own current,
// or for its signed certificate (the cell put it in and has not said
// "installed"), answers the record and writes nothing.
func TestSubCARenewalReplacesARenewalForAnotherCertificate(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(nil)
	ctx := context.Background()
	index := func() uint64 { return c.raft.raft.LastIndex() }
	// Other certificates on the sub-CA's key, as a person would put in.
	moved := func(serial int64) string {
		return subCAPEM(subCASign(t, subCATemplate(serial, 20*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey), p.root)
	}
	request := func(current string) (subcawire.Renewal, bool, error) {
		return c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: current})
	}

	a, changed, err := request(subCAPEM(p.sub, p.root))
	if err != nil || !changed {
		t.Fatalf("a = %+v %v %v", a, changed, err)
	}
	// Pending a, replaced by b for another certificate.
	movedB := moved(5)
	b, changed, err := request(movedB)
	if err != nil || !changed || b.ID == a.ID || b.Current != movedB || b.State() != subcawire.StatePending {
		t.Fatalf("b = %+v %v %v", b, changed, err)
	}
	last := index()
	if got, changed, err := request(movedB); err != nil || changed || got != b {
		t.Fatalf("b's certificate again = %+v %v %v", got, changed, err)
	}
	// Another root's certificate fails checkCurrent: nothing replaced.
	other := newSubCAPKI(t)
	if _, _, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: other.csr(t, other.subKey), Current: subCAPEM(other.sub, other.root)}); func() bool { s, _ := subCAErr(err); return s != http.StatusUnprocessableEntity }() {
		t.Fatalf("another root's certificate = %v", err)
	}
	if index() != last {
		t.Fatal("a request that replaces nothing wrote a log entry")
	}

	// Signed b: its own signed certificate answers b; another certificate
	// replaces it.
	signed := p.renew(t, nil)
	b, changed, err = c.SignSubCARenewal(ctx, "token:enroll", subcawire.CertificateBody{ID: b.ID, Certificate: signed})
	if err != nil || !changed {
		t.Fatalf("sign b = %+v %v %v", b, changed, err)
	}
	last = index()
	if got, changed, err := request(signed + subCAPEM(p.root)); err != nil || changed || got != b {
		t.Fatalf("b's signed certificate = %+v %v %v", got, changed, err)
	}
	if index() != last {
		t.Fatal("the signed certificate wrote a log entry")
	}
	movedD := moved(6)
	d, changed, err := request(movedD)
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

// Until every server can replace a renewal, a request for another
// certificate answers the open one as before: a server on an older build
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
	moved := subCAPEM(subCASign(t, subCATemplate(5, 20*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey))
	got, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: moved})
	if err != nil || changed || got != a || c.raft.raft.LastIndex() != last {
		t.Fatalf("with an older server = %+v %v %v", got, changed, err)
	}
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "sca-old", Alive: true, FSMOpsVersion: subCARenewalReplaceFSMOpsVersion})
	if got, changed, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: moved}); err != nil || !changed || got.ID == a.ID {
		t.Fatalf("once every server can = %+v %v %v", got, changed, err)
	}
}

// subCARenewalReplaceable on records a request cannot replace.
func TestSubCARenewalReplaceable(t *testing.T) {
	p := newSubCAPKI(t)
	current := subCAPEM(p.sub)
	another := subCASign(t, subCATemplate(5, 20*24*time.Hour, nil), p.root, &p.subKey.PublicKey, p.rootKey)
	for _, tc := range []struct {
		name string
		rec  subcawire.Renewal
		id   string
		want bool
	}{
		{"pending, for another certificate", subcawire.Renewal{ID: "a", Current: current}, "b", true},
		{"signed, for another certificate", subcawire.Renewal{ID: "a", Current: current, Certificate: p.renew(t, nil)}, "b", true},
		{"the same renewal", subcawire.Renewal{ID: "a", Current: current}, "a", false},
		{"installed", subcawire.Renewal{ID: "a", Current: current, Certificate: p.renew(t, nil), InstalledAt: 1}, "b", false},
		{"its own current", subcawire.Renewal{ID: "a", Current: subCAPEM(another)}, "b", false},
		{"its own signed certificate", subcawire.Renewal{ID: "a", Current: current, Certificate: subCAPEM(another)}, "b", false},
		{"a current that does not parse", subcawire.Renewal{ID: "a", Current: "x"}, "b", false},
	} {
		if got := subCARenewalReplaceable(tc.rec, tc.id, another); got != tc.want {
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

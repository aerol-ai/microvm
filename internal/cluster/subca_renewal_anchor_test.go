package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// anchorAuditRecorder keeps the upgrade audit records the cluster writes.
type anchorAuditRecorder struct {
	mu  sync.Mutex
	evs []UpgradeAuditEvent
}

func (*anchorAuditRecorder) RecreateSandbox(context.Context, string, models.CreateSandboxRequest, PlacementSecrets, map[int]ExposedPortRoute) error {
	return nil
}

func (r *anchorAuditRecorder) RecordClusterUpgrade(ev UpgradeAuditEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
}

func (r *anchorAuditRecorder) events() []UpgradeAuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]UpgradeAuditEvent(nil), r.evs...)
}

// rootCopyOf is p's root signed again on its key, ending at notAfter;
// edit changes it.
func (p *subCAPKI) rootCopyOf(t *testing.T, serial int64, notAfter time.Time, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: p.root.Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if edit != nil {
		edit(tmpl)
	}
	return subCASign(t, tmpl, nil, &p.rootKey.PublicKey, p.rootKey)
}

// A root appended after the sub-CA is the customer's root renewed (#2797):
// the same copy or an older one moves nothing; a newer one must be a
// renewal of the cell's copy; another key is refused.
func TestAppendedRoot(t *testing.T) {
	now := time.Now()
	p := newSubCAPKI(t)
	anchors := []*x509.Certificate{p.root}
	renewed := p.rootCopyOf(t, 20, p.root.NotAfter.Add(365*24*time.Hour), nil)
	for _, tc := range []struct {
		name   string
		issued []*x509.Certificate
		moves  bool
		want   string
	}{
		{"the sub-CA alone", []*x509.Certificate{p.sub}, false, ""},
		{"an intermediate, not a root", []*x509.Certificate{p.sub, p.sub}, false, ""},
		{"the same copy", []*x509.Certificate{p.sub, p.root}, false, ""},
		{"an older copy", []*x509.Certificate{p.sub, p.rootCopyOf(t, 21, now.Add(24*time.Hour), nil)}, false, ""},
		{"a renewed copy", []*x509.Certificate{p.sub, renewed}, true, ""},
		{"another key", []*x509.Certificate{p.sub, newSubCAPKI(t).root}, false, "on another key"},
		{"a renewed copy under another name", []*x509.Certificate{p.sub, p.rootCopyOf(t, 22, renewed.NotAfter, func(c *x509.Certificate) {
			c.Subject = pkix.Name{CommonName: "another name"}
		})}, false, "names"},
	} {
		got, err := appendedRoot(anchors, tc.issued, now)
		switch {
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v; want %q", tc.name, err, tc.want)
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.moves != (got != nil):
			t.Errorf("%s: moved %v, want %v", tc.name, got != nil, tc.moves)
		}
	}
	got, _ := appendedRoot(anchors, []*x509.Certificate{p.sub, renewed}, now)
	if got.Key != CACertHash(renewed) || !got.OldNotAfter.Equal(p.root.NotAfter) || !got.NewNotAfter.Equal(renewed.NotAfter) || len(got.SHA256) != 64 {
		t.Fatalf("move = %+v", got)
	}
	if _, err := appendedRoot(nil, []*x509.Certificate{p.sub, renewed}, now); !errors.Is(err, subcawire.ErrAnchorKey) {
		t.Fatalf("no anchors: %v; want ErrAnchorKey", err)
	}

	// Two copies of the root in ca.crt: a new one is checked against the
	// newest. One between them moves nothing; one past both moves from the
	// newest.
	newer := p.rootCopyOf(t, 23, p.root.NotAfter.Add(200*24*time.Hour), nil)
	two := []*x509.Certificate{p.root, newer}
	if got, err := appendedRoot(two, []*x509.Certificate{p.sub, p.rootCopyOf(t, 24, p.root.NotAfter.Add(100*24*time.Hour), nil)}, now); err != nil || got != nil {
		t.Fatalf("a copy between the two loaded ones: %+v, %v; want no move", got, err)
	}
	if got, err := appendedRoot(two, []*x509.Certificate{p.sub, renewed}, now); err != nil || got == nil || !got.OldNotAfter.Equal(newer.NotAfter) {
		t.Fatalf("a copy past both: %+v, %v; want a move from the newest", got, err)
	}

	// A cell whose anchor a person brought (a CA below a root): the
	// customer's own root above it, on a key ca.crt does not hold, moves
	// nothing and refuses nothing.
	if got, err := appendedRoot([]*x509.Certificate{p.sub}, []*x509.Certificate{p.sub, newSubCAPKI(t).root}, now); err != nil || got != nil {
		t.Fatalf("a root above a brought anchor: %+v, %v; want nothing", got, err)
	}
}

// The leader's working proof (#2828 review): a renewed root on the same
// key, narrowed to path length 0, passes CheckAnchorRenewal (it signs no
// more), and the sub-CA's own chain verifies under it, as no CA sits
// between them. This server's certificate, under the sub-CA, does not:
// the leader refuses it, stores nothing and writes no record, so the
// cell's operator never gets a root it would refuse at install.
func TestSignSubCARenewalRefusesARootThatFailsTheProof(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(map[string]bool{CACertHash(p.sub): true})
	audit := &anchorAuditRecorder{}
	c.AttachRecreator(audit)
	ctx := context.Background()
	open, _, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(p.sub, p.root)})
	if err != nil {
		t.Fatal(err)
	}
	narrow := p.rootCopyOf(t, 77, p.root.NotAfter.Add(365*24*time.Hour), func(c *x509.Certificate) { c.MaxPathLenZero = true })
	signed := p.renew(t, nil)
	if err := subcawire.CheckAnchorRenewal(p.root, narrow, time.Now()); err != nil {
		t.Fatalf("the case needs a root CheckAnchorRenewal takes: %v", err)
	}
	_, _, err = c.SignSubCARenewal(ctx, "enroll:cell-1", subcawire.CertificateBody{ID: open.ID, Certificate: signed + subCAPEM(narrow)})
	if s, code := subCAErr(err); s != http.StatusUnprocessableEntity || code != subcawire.ErrCodeRefused || !strings.Contains(err.Error(), "does not verify under the new root certificate alone") {
		t.Fatalf("a root that fails the proof = %v; want sub_ca_refused", err)
	}
	if rec, err := c.subCARenewalFor(open.ID); err != nil || rec.Certificate != "" {
		t.Fatalf("the refused renewal was stored: %v", err)
	}
	for _, ev := range audit.events() {
		if ev.Route == "sub-ca-renewal-anchor" {
			t.Fatalf("a refused root wrote a record: %+v", ev)
		}
	}
	// The same renewal with a renewed root that keeps the path length is
	// taken.
	if _, changed, err := c.SignSubCARenewal(ctx, "enroll:cell-1", subcawire.CertificateBody{ID: open.ID, Certificate: signed + subCAPEM(p.rootCopyOf(t, 78, narrow.NotAfter, nil))}); err != nil || !changed {
		t.Fatalf("a root that passes the proof = %v, changed %v", err, changed)
	}
}

// A post whose proposal fails writes no record: here another certificate
// was signed for the renewal between the post's checks and its proposal.
func TestSignSubCARenewalFailedProposalWritesNoRecord(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(map[string]bool{CACertHash(p.sub): true})
	audit := &anchorAuditRecorder{}
	c.AttachRecreator(audit)
	ctx := context.Background()
	open, _, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(p.sub, p.root)})
	if err != nil {
		t.Fatal(err)
	}
	c.subCABeforeSignHook = func() {
		c.subCABeforeSignHook = nil
		if _, _, err := c.SignSubCARenewal(ctx, "enroll:cell-1", subcawire.CertificateBody{ID: open.ID, Certificate: p.renew(t, nil)}); err != nil {
			t.Errorf("the other post: %v", err)
		}
	}
	renewed := p.rootCopyOf(t, 30, p.root.NotAfter.Add(365*24*time.Hour), nil)
	if _, _, err := c.SignSubCARenewal(ctx, "enroll:cell-1", subcawire.CertificateBody{ID: open.ID, Certificate: p.renew(t, nil) + subCAPEM(renewed)}); err == nil {
		t.Fatal("a post that lost to another certificate must fail")
	}
	for _, ev := range audit.events() {
		if ev.Route == "sub-ca-renewal-anchor" {
			t.Fatalf("a failed proposal wrote a record: %+v", ev)
		}
	}
}

// subCATrust reads the node's TLS as in force: the anchors and the pool of
// the ca.crt this node runs now (a renewed copy once it took one), not the
// one read at boot, and its own certificate.
func TestSubCATrustTakesTheBundleInForce(t *testing.T) {
	p := newSubCAPKI(t)
	boot := x509.NewCertPool()
	boot.AddCert(p.root)
	ct := &ClusterTLS{caPool: boot, caPEM: []byte(subCAPEM(p.root)), nodeCert: tls.Certificate{Certificate: [][]byte{p.server.Raw, p.sub.Raw}, Leaf: p.server}}
	c := &Cluster{tls: ct}
	tr, err := c.subCATrust()
	if err != nil || len(tr.anchors) != 1 || !tr.anchors[0].Equal(p.root) || tr.roots != boot || tr.self == nil || !tr.self.Equal(p.server) {
		t.Fatalf("at boot: %v, %+v", err, tr)
	}
	live := p.rootCopyOf(t, 40, p.root.NotAfter.Add(100*24*time.Hour), nil)
	pool := x509.NewCertPool()
	pool.AddCert(live)
	ct.live.Store(&liveTLS{pool: pool, pem: []byte(subCAPEM(live)), cert: &ct.nodeCert})
	tr, err = c.subCATrust()
	if err != nil || len(tr.anchors) != 1 || !tr.anchors[0].Equal(live) || tr.roots != pool {
		t.Fatalf("after a reload: %v, anchors %v; want the copy in force", err, tr.anchors)
	}
	// So a post that appends the copy this node runs moves nothing.
	if got, err := appendedRoot(tr.anchors, []*x509.Certificate{p.sub, live}, time.Now()); err != nil || got != nil {
		t.Fatalf("the copy in force appended: %+v, %v; want no move", got, err)
	}
}

// On the leader: a signed renewal that carries the customer's renewed root
// is stored as posted, and the move is an audit record naming the caller
// and the renewal; one that carries a root on another key is refused and
// writes nothing.
func TestSignSubCARenewalWithAppendedRoot(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	p := newSubCAPKI(t)
	c.subCATrustHook = p.trust(map[string]bool{CACertHash(p.sub): true})
	audit := &anchorAuditRecorder{}
	c.AttachRecreator(audit)
	ctx := context.Background()
	open, _, err := c.RequestSubCARenewal(ctx, "pat:op", subcawire.RequestBody{CSR: p.csr(t, p.subKey), Current: subCAPEM(p.sub, p.root)})
	if err != nil {
		t.Fatal(err)
	}
	signed := p.renew(t, nil)
	other := newSubCAPKI(t).root
	if _, _, err := c.SignSubCARenewal(ctx, "enroll:cell-1", subcawire.CertificateBody{ID: open.ID, Certificate: signed + subCAPEM(other)}); func() bool {
		s, code := subCAErr(err)
		return s != http.StatusUnprocessableEntity || code != subcawire.ErrCodeRefused
	}() {
		t.Fatalf("a root on another key = %v, want sub_ca_refused", err)
	}
	renewed := p.rootCopyOf(t, 30, p.root.NotAfter.Add(365*24*time.Hour), nil)
	// Two posts of the same certificate at once: both pass the checks, and
	// the first to reach the log signs it. The second, in between here, is
	// that first one; the outer post then changes nothing, and writes no
	// record of its own.
	body := subcawire.CertificateBody{ID: open.ID, Certificate: signed + subCAPEM(renewed)}
	c.subCABeforeSignHook = func() {
		c.subCABeforeSignHook = nil
		got, changed, err := c.SignSubCARenewal(ctx, "enroll:cell-1", body)
		if err != nil || !changed || !strings.HasSuffix(got.Certificate, subCAPEM(renewed)) {
			t.Errorf("sign with the renewed root = %v, changed %v, certificate ends in the root %v", err, changed, strings.HasSuffix(got.Certificate, subCAPEM(renewed)))
		}
	}
	if _, changed, err := c.SignSubCARenewal(ctx, "enroll:cell-1", body); err != nil || changed {
		t.Fatalf("the post that lost the race = %v, changed %v; want no error and no change", err, changed)
	}
	var anchorEvs []UpgradeAuditEvent
	for _, ev := range audit.events() {
		if ev.Route == "sub-ca-renewal-anchor" {
			anchorEvs = append(anchorEvs, ev)
		}
	}
	if len(anchorEvs) != 1 || anchorEvs[0].Caller != "enroll:cell-1" || anchorEvs[0].RolloutID != open.ID {
		t.Fatalf("anchor audit records = %+v, want one naming the caller and the renewal", anchorEvs)
	}
	if d := strings.Join(anchorEvs[0].Detail, " "); !strings.Contains(d, "anchor_new_not_after="+renewed.NotAfter.UTC().Format(time.RFC3339)) || strings.Contains(d, "file=") {
		t.Fatalf("anchor audit detail = %q", d)
	}
	// The same post again answers the record and writes no second record.
	if _, changed, err := c.SignSubCARenewal(ctx, "enroll:cell-1", subcawire.CertificateBody{ID: open.ID, Certificate: signed + subCAPEM(renewed)}); err != nil || changed {
		t.Fatalf("the same post again = %v, changed %v", err, changed)
	}
	if n := len(audit.events()); n == 0 {
		t.Fatal("no audit at all")
	}
	count := 0
	for _, ev := range audit.events() {
		if ev.Route == "sub-ca-renewal-anchor" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("anchor records after a repeat = %d, want 1", count)
	}
}

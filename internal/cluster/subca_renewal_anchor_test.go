package cluster

import (
	"context"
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

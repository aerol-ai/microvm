package cluster

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The leader's side of the sub-CA renewal (pkg/subcawire has the flow;
// fsm_subca_renewal.go the record). The leader checks every certificate
// before it proposes a step, against what only the cell knows: its root,
// its own certificate and its role pins. A step that would change nothing
// answers the record and writes nothing, so a retry or a second operator
// never adds a log entry.

// errSubCARenewalNotForwardable refuses opSubCARenewal on the raw apply
// route: only the leader's checks below propose it, so a forward could
// skip them and hand the cell's issuer a certificate nobody checked.
var errSubCARenewalNotForwardable = errors.New("cluster: the sub-CA renewal is written only by the leader")

// SubCARenewals is the sub-CA renewal capability of a server (pkg/api/v1).
// Workers and gateways forward to the leader before they get here.
type SubCARenewals interface {
	SubCARenewal(ctx context.Context) (*subcawire.Renewal, error)
	RequestSubCARenewal(ctx context.Context, caller string, req subcawire.RequestBody) (subcawire.Renewal, bool, error)
	SignSubCARenewal(ctx context.Context, caller string, req subcawire.CertificateBody) (subcawire.Renewal, bool, error)
	SubCARenewalInstalled(ctx context.Context, caller string, req subcawire.InstalledBody) (subcawire.Renewal, bool, error)
}

var _ SubCARenewals = (*Cluster)(nil)

// subCATrust is what a renewal is checked against: the cluster's root
// (ca.crt), this server's own certificate, and the orchestrator role pins
// (nil when the cell has none).
type subCATrust struct {
	roots *x509.CertPool
	self  *x509.Certificate
	pins  map[string]bool
}

func (c *Cluster) subCATrust() (subCATrust, error) {
	if c.subCATrustHook != nil {
		return c.subCATrustHook(), nil
	}
	if c.tls == nil || c.tls.roots() == nil {
		return subCATrust{}, errors.New("cluster: no cluster TLS to check a sub-CA against")
	}
	tr := subCATrust{roots: c.tls.roots(), self: c.tls.selfLeaf()}
	if p := c.tls.currentPins(); p != nil {
		tr.pins = p.orchestrator
	}
	return tr, nil
}

// checkCurrent: the certificate a renewal replaces is the CA that signs
// this cell's servers. It chains to the root, it signed this server's own
// certificate, and its key is on the orchestrator pins. A renewal for any
// other CA is refused: the cell's issuer would then sign with a key the
// cell does not use.
func (tr subCATrust) checkCurrent(chain []*x509.Certificate) error {
	cur := chain[0]
	if err := verifyCAChain(tr.roots, chain, time.Now()); err != nil {
		return fmt.Errorf("the current certificate does not chain to the cluster's root: %w", err)
	}
	if tr.self == nil || tr.self.CheckSignatureFrom(cur) != nil {
		return errors.New("the current certificate did not sign this server's certificate, so it is not this cell's orchestrator CA")
	}
	if tr.pins != nil && !tr.pins[subcawire.KeyHash(cur.RawSubjectPublicKeyInfo)] {
		return errors.New("the current certificate's key is not on the orchestrator role pins")
	}
	return nil
}

// verifyCAChain verifies chain[0], a CA, up to roots through the rest, as
// of at.
func verifyCAChain(roots *x509.CertPool, chain []*x509.Certificate, at time.Time) error {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err
}

// chainPEM is chain as PEM, one form for one chain: a certificate sent
// again with other line breaks or text around it is the same one.
func chainPEM(chain []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range chain {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// subCALeaderReady: the renewal runs on the leader, once its copy holds
// everything an earlier leader committed (LeaderReadReady), so a step is
// never checked against an older record.
func (c *Cluster) subCALeaderReady(ctx context.Context) error {
	if !c.IsLeader() {
		return ErrNotLeader
	}
	return c.LeaderReadReady(ctx)
}

func subCARefused(err error) error {
	return rolloutErr(http.StatusUnprocessableEntity, subcawire.ErrCodeRefused, err.Error(), "")
}

func subCABadRequest(err error) error {
	return rolloutErr(http.StatusBadRequest, "bad_request", err.Error(), "")
}

// SubCARenewal reads the record on the leader; nil when there never was
// one.
func (c *Cluster) SubCARenewal(ctx context.Context) (*subcawire.Renewal, error) {
	if err := c.subCALeaderReady(ctx); err != nil {
		return nil, err
	}
	return c.fsm.subCARenewalView(), nil
}

// RequestSubCARenewal opens a renewal: req.CSR on the key of req.Current,
// the CA that signs this cell's servers. While one is open, it answers
// that one and writes nothing; the caller follows it. The one exception is
// an open renewal that cannot be installed over req.Current
// (subCARenewalReplaceable): the request replaces it.
func (c *Cluster) RequestSubCARenewal(ctx context.Context, caller string, req subcawire.RequestBody) (subcawire.Renewal, bool, error) {
	if err := c.subCALeaderReady(ctx); err != nil {
		return subcawire.Renewal{}, false, err
	}
	csr, err := subcawire.ParseCSR(req.CSR)
	if err != nil {
		return subcawire.Renewal{}, false, subCABadRequest(err)
	}
	chain, err := subcawire.ParseChain(req.Current)
	if err != nil {
		return subcawire.Renewal{}, false, subCABadRequest(err)
	}
	if err := subcawire.CheckRequest(csr, chain[0]); err != nil {
		return subcawire.Renewal{}, false, subCARefused(err)
	}
	tr, err := c.subCATrust()
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	if err := tr.checkCurrent(chain); err != nil {
		return subcawire.Renewal{}, false, subCARefused(err)
	}
	id := subcawire.RenewalID(csr, chain[0])
	step := SubCARenewalStep{Step: subCAStepRequest, ID: id,
		CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), Current: chainPEM(chain)}
	if cur := c.fsm.subCARenewalView(); cur != nil && (cur.State() != subcawire.StateInstalled || cur.ID == id) {
		if !subCARenewalReplaceable(*cur, id, chain[0]) {
			return *cur, false, nil
		}
		// A server on an older build would keep the open record while the
		// rest replace it; until every server is on this one, the request
		// is answered as before.
		if c.raftServersSupport(subCARenewalReplaceFSMOpsVersion, "replacing a sub-CA renewal") != nil {
			return *cur, false, nil
		}
		step.Replaces = cur.ID
	}
	return c.proposeSubCARenewal(ctx, caller, step)
}

// subCARenewalReplaceable: the open renewal cur cannot be installed over
// current, the certificate the cell's CA Secret holds now (the CA moved:
// a person put in another one on another key, name or CA), so a
// request for current, which checkCurrent has passed, replaces it.
//
// The rule is subcawire.Stranded, the one the cell's operator asks before
// it sends such a request. The leader asks it again, so an operator that
// asks anyway (an older one, or one that read the Secret mid-change) never
// drops a renewal that still installs: a certificate a person made by hand
// on the same key, ending before the signed one, takes the signed one,
// and that request is answered with the open record.
func subCARenewalReplaceable(cur subcawire.Renewal, id string, current *x509.Certificate) bool {
	if cur.ID == id {
		return false
	}
	return subcawire.Stranded(cur, current)
}

// SignSubCARenewal takes the certificate the customer's root signed for
// the open renewal. The same certificate again answers the record; another
// one for a renewal already signed is refused.
func (c *Cluster) SignSubCARenewal(ctx context.Context, caller string, req subcawire.CertificateBody) (subcawire.Renewal, bool, error) {
	if err := c.subCALeaderReady(ctx); err != nil {
		return subcawire.Renewal{}, false, err
	}
	cur, err := c.subCARenewalFor(req.ID)
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	issued, err := subcawire.ParseChain(req.Certificate)
	if err != nil {
		return subcawire.Renewal{}, false, subCABadRequest(err)
	}
	cert := chainPEM(issued)
	if cur.Certificate == cert {
		return cur, false, nil
	}
	if cur.Certificate != "" {
		return subcawire.Renewal{}, false, rolloutErr(http.StatusConflict, "conflict",
			"renewal "+cur.ID+" is already signed with another certificate", "read the renewal: the cell installs the certificate it holds")
	}
	csr, err := subcawire.ParseCSR(cur.CSR)
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	current, err := subcawire.ParseChain(cur.Current)
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	if err := subcawire.CheckRenewal(csr, current[0], issued[0]); err != nil {
		return subcawire.Renewal{}, false, subCARefused(err)
	}
	now := time.Now()
	if err := subcawire.CheckStarted(issued[0], now); err != nil {
		return subcawire.Renewal{}, false, subCARefused(err)
	}
	tr, err := c.subCATrust()
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	// A CA whose clock runs a little fast signs a certificate that starts
	// a little ahead. CheckStarted bounds how far; the chain is checked as
	// of its start, so the customer's side and the leader take the same
	// certificates (the cell installs it once it has started).
	at := now
	if issued[0].NotBefore.After(at) {
		at = issued[0].NotBefore
	}
	if err := verifyCAChain(tr.roots, issued, at); err != nil {
		return subcawire.Renewal{}, false, subCARefused(fmt.Errorf("the signed certificate does not chain to the cluster's root: %w", err))
	}
	return c.proposeSubCARenewal(ctx, caller, SubCARenewalStep{Step: subCAStepSign, ID: cur.ID, Certificate: cert})
}

// SubCARenewalInstalled closes a signed renewal: the cell's issuer signs
// with the new certificate.
func (c *Cluster) SubCARenewalInstalled(ctx context.Context, caller string, req subcawire.InstalledBody) (subcawire.Renewal, bool, error) {
	if err := c.subCALeaderReady(ctx); err != nil {
		return subcawire.Renewal{}, false, err
	}
	cur, err := c.subCARenewalFor(req.ID)
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	switch cur.State() {
	case subcawire.StateInstalled:
		return cur, false, nil
	case subcawire.StatePending:
		return subcawire.Renewal{}, false, rolloutErr(http.StatusConflict, "conflict", "renewal "+cur.ID+" is not signed yet", "")
	}
	return c.proposeSubCARenewal(ctx, caller, SubCARenewalStep{Step: subCAStepInstalled, ID: cur.ID})
}

// subCARenewalFor is the record when it is renewal id: 404 when there is
// none or it is an older one, 409 naming the open one when another is
// open.
func (c *Cluster) subCARenewalFor(id string) (subcawire.Renewal, error) {
	cur := c.fsm.subCARenewalView()
	switch {
	case cur != nil && cur.ID == id:
		return *cur, nil
	case cur != nil && cur.State() != subcawire.StateInstalled:
		return subcawire.Renewal{}, rolloutErr(http.StatusConflict, subcawire.ErrCodeOpen,
			"renewal "+cur.ID+" is open, not "+id, "read the renewal and follow the open one")
	}
	return subcawire.Renewal{}, rolloutErr(http.StatusNotFound, "not_found", "no renewal "+id, "")
}

// proposeSubCARenewal writes one step, once every server applies it.
func (c *Cluster) proposeSubCARenewal(ctx context.Context, caller string, step SubCARenewalStep) (subcawire.Renewal, bool, error) {
	if err := c.raftServersSupport(subCARenewalFSMOpsVersion, "sub-CA renewals"); err != nil {
		return subcawire.Renewal{}, false, err
	}
	payload, err := encodeCommand(command{Op: opSubCARenewal, StampUnixNano: time.Now().UnixNano(), SubCARenewal: &step})
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if errors.Is(err, errSubCARenewal) {
		// Another step got in first (two operators, or a retry that
		// crossed a change): the record says what to do now.
		return subcawire.Renewal{}, false, rolloutErr(http.StatusConflict, "conflict", err.Error(), "read the renewal and follow it")
	}
	if err != nil {
		return subcawire.Renewal{}, false, err
	}
	res, _ := result.(subCARenewalApplyResult)
	if res.Changed && c.logger != nil {
		c.logger.Info("cluster: the orchestrator sub-CA's renewal moved", "id", res.Record.ID, "step", step.Step, "state", res.Record.State(), "replaces", step.Replaces, "caller", caller)
	}
	return res.Record, res.Changed, nil
}

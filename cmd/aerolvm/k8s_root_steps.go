package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The steps of root renew after the root itself (#2797). The root can be
// signed again on its own key, but every copy of its certificate taken
// before still ends with the old one, and Go's TLS checks a trust anchor's
// dates. The copies this command owns move here, in order: the
// data-plane CA (whose Secret gives each gateway's and worker's
// certificate its ca.crt), then the chain Secret (the operator moves the
// rest once it sees a newer root there). Each step looks first, so renew
// is safe to run again after any stop.

const (
	// k8sDataPlaneCA is the Certificate (and its Secret) of the CA that
	// signs the gateways and workers, under the root.
	k8sDataPlaneCA = "aerolvm-data-plane-ca"
	// k8sRootCertificate is the Certificate of a root cert-manager made
	// (installs before v0.8.3).
	k8sRootCertificate = "aerolvm-root"
)

// k8sRenewWait is how long renew waits for cert-manager to issue a
// Certificate again.
var k8sRenewWait = 10 * time.Minute

// k8sRootByCertManager has cert-manager issue the root it made again
// (rotationPolicy Never: the same key) and waits for the renewed copy in
// the root's Secret. It must be a renewal of the old one
// (subcawire.CheckAnchorCopy): the same key, name and key id, no wider,
// ending later. A root on another key would be another cell: k8sReissue
// refuses a Certificate that does not keep its key, and renew stops if
// one came anyway.
func k8sRootByCertManager(ctx context.Context, env k8sEnv, caNS string, old *x509.Certificate, now time.Time, say func(string, ...any)) (*x509.Certificate, error) {
	asked, err := k8sReissue(ctx, env, caNS, k8sRootCertificate, "aerolvm root renew: the root's certificate, on the same key")
	if err != nil {
		return nil, err
	}
	asked.key, asked.subject = old.RawSubjectPublicKeyInfo, old.RawSubject
	say("aerolvm: asked cert-manager to issue Certificate %s/%s again; waiting for Secret %s/%s", caNS, k8sRootCertificate, caNS, k8sRootSecret)
	certs, err := k8sWaitCerts(ctx, env, caNS, k8sRootSecret, "tls.crt", func(c []*x509.Certificate) bool {
		return len(c) > 0 && c[0].NotAfter.After(old.NotAfter)
	}, (&k8sApprover{env: env, asked: asked, say: say}).round)
	if err != nil {
		return nil, fmt.Errorf("waiting for cert-manager to renew the root in Secret %s/%s: %v", caNS, k8sRootSecret, err)
	}
	fresh := certs[0]
	if err := subcawire.CheckAnchorCopy(old, fresh, now); err != nil {
		return nil, fmt.Errorf("the root cert-manager issued in Secret %s/%s is not a renewal of the old one (%v): nothing else was changed; a root on another key is another cell", caNS, k8sRootSecret, err)
	}
	if err := subcawire.SameLimits(old, fresh); err != nil {
		return nil, fmt.Errorf("the root cert-manager issued in Secret %s/%s does not keep the old one's limits (%v): nothing else was changed. Running nodes would refuse it until a restart: make Certificate %s/%s ask for the old root's limits, then run renew again", caNS, k8sRootSecret, err, caNS, k8sRootCertificate)
	}
	say("aerolvm: cert-manager renewed the root in Secret %s/%s: it now expires %s", caNS, k8sRootSecret, fresh.NotAfter.UTC().Format(time.RFC3339))
	return fresh, nil
}

// k8sDataPlaneCAUnder makes the data-plane CA's Secret carry root: when its
// ca.crt holds another copy, it has cert-manager issue the data-plane CA
// again (rotationPolicy Never: the same key, which the dataPlane role pin
// names) and waits. It returns the data-plane CA's certificate. The copy
// it had must be the root's (the same key, older); the new CA must be on
// the old one's key.
func k8sDataPlaneCAUnder(ctx context.Context, env k8sEnv, caNS string, root *x509.Certificate, now time.Time, say func(string, ...any)) (*x509.Certificate, error) {
	read := func() ([]*x509.Certificate, []*x509.Certificate, error) {
		tls, err := k8sSecretCerts(ctx, env, caNS, k8sDataPlaneCA, "tls.crt")
		if err != nil {
			return nil, nil, err
		}
		ca, err := k8sSecretCerts(ctx, env, caNS, k8sDataPlaneCA, "ca.crt")
		return tls, ca, err
	}
	tls, ca, err := read()
	if err != nil {
		return nil, fmt.Errorf("reading Secret %s/%s: %v", caNS, k8sDataPlaneCA, err)
	}
	if bytes.Equal(ca[0].Raw, root.Raw) {
		say("aerolvm: the data-plane CA in Secret %s/%s already carries the renewed root", caNS, k8sDataPlaneCA)
		return tls[0], nil
	}
	// What it carries must be an older copy of this root: another root (or
	// a newer copy than the one in the root's Secret) is not this renewal's
	// to change.
	if err := subcawire.CheckAnchorCopy(ca[0], root, now); err != nil {
		return nil, fmt.Errorf("the ca.crt of Secret %s/%s is not an older copy of this root (%v): nothing was changed", caNS, k8sDataPlaneCA, err)
	}
	dpKey := tls[0].RawSubjectPublicKeyInfo
	asked, err := k8sReissue(ctx, env, caNS, k8sDataPlaneCA, "aerolvm root renew: under the renewed root")
	if err != nil {
		return nil, err
	}
	asked.key, asked.subject = dpKey, tls[0].RawSubject
	say("aerolvm: asked cert-manager to issue Certificate %s/%s again under the renewed root; waiting", caNS, k8sDataPlaneCA)
	if _, err := k8sWaitCerts(ctx, env, caNS, k8sDataPlaneCA, "ca.crt", func(c []*x509.Certificate) bool {
		return len(c) > 0 && bytes.Equal(c[0].Raw, root.Raw)
	}, (&k8sApprover{env: env, asked: asked, say: say}).round); err != nil {
		return nil, fmt.Errorf("waiting for the data-plane CA in Secret %s/%s to carry the renewed root: %v", caNS, k8sDataPlaneCA, err)
	}
	if tls, _, err = read(); err != nil {
		return nil, fmt.Errorf("reading Secret %s/%s: %v", caNS, k8sDataPlaneCA, err)
	}
	if !bytes.Equal(tls[0].RawSubjectPublicKeyInfo, dpKey) {
		return nil, fmt.Errorf("the data-plane CA cert-manager issued again in Secret %s/%s is on another key: the gateways' and workers' role pin names the old one; set rotationPolicy Never on Certificate %s/%s and pin the new key", caNS, k8sDataPlaneCA, caNS, k8sDataPlaneCA)
	}
	say("aerolvm: the data-plane CA in Secret %s/%s now carries the renewed root", caNS, k8sDataPlaneCA)
	return tls[0], nil
}

// k8sReissue asks cert-manager to issue Certificate ns/name again, as
// cmctl renew does: the Issuing condition, True, ManuallyTriggered. One
// already issuing is left to finish.
//
// It refuses a Certificate that does not keep its key (rotationPolicy
// Never): issued again, it would get a new one, and a root or CA on a new
// key is another cell to everything pinned to the old one.
//
// The conditions are a list keyed by type, and cert-manager keeps an
// Issuing False after an issuance that failed: an appended Issuing would
// be a second entry of that type, which the API server refuses. So the
// whole list is written, without the old Issuing, as the operator does
// (operator/internal/controller/subca_renewal.go, reissue). The read's
// resourceVersion goes with it, so a status cert-manager wrote in between
// is not lost: the write fails instead, and renew is run again.
//
// It returns what it asked (k8sAsked): the request cert-manager makes for
// it carries the next revision, and is renew's to approve only when the
// Issuing condition is renew's own (set now, or by a renew that stopped).
func k8sReissue(ctx context.Context, env k8sEnv, ns, name, why string) (*k8sAsked, error) {
	raw, err := env.kubectl(ctx, "-n", ns, "get", "certificates.cert-manager.io", name, "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("reading Certificate %s/%s: %v", ns, name, err)
	}
	var cert struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Spec struct {
			IsCA       bool `json:"isCA"`
			PrivateKey struct {
				RotationPolicy string `json:"rotationPolicy"`
			} `json:"privateKey"`
		} `json:"spec"`
		Status struct {
			Revision   int              `json:"revision"`
			Conditions []map[string]any `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &cert); err != nil {
		return nil, fmt.Errorf("reading Certificate %s/%s: %v", ns, name, err)
	}
	if !cert.Spec.IsCA {
		return nil, fmt.Errorf("the Certificate %s/%s is not a CA (spec.isCA): renew only issues the cell's CAs again", ns, name)
	}
	if p := cert.Spec.PrivateKey.RotationPolicy; p != "Never" {
		return nil, fmt.Errorf("the Certificate %s/%s does not keep its key (spec.privateKey.rotationPolicy is %q, not Never): issued again, it would get a new key, and a CA on a new key is another cell to everything pinned to the old one. Set rotationPolicy Never on it", ns, name, p)
	}
	asked := &k8sAsked{ns: ns, name: name, rev: cert.Status.Revision + 1, ours: true}
	conds := make([]map[string]any, 0, len(cert.Status.Conditions)+1)
	for _, c := range cert.Status.Conditions {
		if c["type"] != "Issuing" {
			conds = append(conds, c)
			continue
		}
		if c["status"] == "True" {
			msg, _ := c["message"].(string)
			asked.ours = strings.HasPrefix(msg, k8sRenewMark)
			return asked, nil
		}
	}
	conds = append(conds, map[string]any{
		"type": "Issuing", "status": "True", "reason": "ManuallyTriggered", "message": why,
		"lastTransitionTime": time.Now().UTC().Format(time.RFC3339),
	})
	patch, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"resourceVersion": cert.Metadata.ResourceVersion},
		"status":   map[string]any{"conditions": conds},
	})
	if _, err := env.kubectl(ctx, "-n", ns, "patch", "certificates.cert-manager.io", name, "--subresource=status", "--type=merge", "-p", string(patch)); err != nil {
		return nil, fmt.Errorf("asking cert-manager to issue Certificate %s/%s again: %v", ns, name, err)
	}
	return asked, nil
}

// k8sRenewMark begins the message of every Issuing condition renew sets:
// a renew run again after a stop knows the request it caused by it.
const k8sRenewMark = "aerolvm root renew"

// k8sAsked is a CA Certificate renew asked cert-manager to issue again.
type k8sAsked struct {
	ns, name string
	// rev is the revision of the CertificateRequest the ask makes.
	rev int
	// ours: the Issuing condition is renew's, so that request is too.
	ours bool
	// key is the CA's key (DER SubjectPublicKeyInfo) and subject its name
	// (DER): the request must be on that key, for that name. A request
	// for another name would be an edit of the Certificate made between
	// renew's ask and cert-manager's request; for the data-plane CA no
	// later check would see it.
	key, subject []byte
}

// k8sApprover approves the CertificateRequest a renew's ask made, and no
// other (#2797). The pinned cert-manager runs with its own approval off,
// and no approver-policy policy covers the cell's CAs: the install
// approves each CA's first request once (approveTrialCA), and without
// this, renew would wait on a request nobody approves.
//
// It checks what approveTrialCA checks, and the key: the request is the
// one for this Certificate's next revision, asked by cert-manager's
// controller, for a CA, from the issuer the install gave that CA, owned
// by the Certificate, on the CA's own key, with no verdict yet. Anything
// else stops renew with the request's name and the command that approves
// it, for a person to check first.
type k8sApprover struct {
	env     k8sEnv
	asked   *k8sAsked
	say     func(string, ...any)
	account string
	done    bool
}

// round looks once: nothing yet, approved already, or one to approve.
func (a *k8sApprover) round(ctx context.Context) error {
	if a.done || a.asked == nil {
		return nil
	}
	ns, name := a.asked.ns, a.asked.name
	raw, err := a.env.kubectl(ctx, "-n", ns, "get", "certificaterequests", "-o", "json")
	if err != nil {
		return fmt.Errorf("listing the CertificateRequests in %s, to approve the one for Certificate %s: %v. Approve it yourself (cmctl approve -n %s <request>), then run renew again", ns, name, err, ns)
	}
	var list struct {
		Items []k8sRenewRequest `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("listing the CertificateRequests in %s: %v", ns, err)
	}
	rev := strconv.Itoa(a.asked.rev)
	for _, r := range list.Items {
		if r.Metadata.Annotations["cert-manager.io/certificate-name"] != name || r.Metadata.Annotations["cert-manager.io/certificate-revision"] != rev {
			continue
		}
		stop := func(why string) error {
			return fmt.Errorf("CertificateRequest %s/%s, for Certificate %s/%s, %s: renew does not approve it. Check it, then approve it yourself (cmctl approve -n %s %s) and run renew again",
				ns, r.Metadata.Name, ns, name, why, ns, r.Metadata.Name)
		}
		switch r.verdict() {
		case "Approved":
			a.done = true
			return nil
		case "Denied":
			return fmt.Errorf("CertificateRequest %s/%s, for Certificate %s/%s, was denied: renew stops. Find out why, then run renew again", ns, r.Metadata.Name, ns, name)
		}
		if !a.asked.ours {
			return stop("was asked while the Certificate was issuing already, not by renew")
		}
		if a.account == "" {
			found, err := k8sFindCertManager(ctx, a.env)
			if err != nil {
				return stop(fmt.Sprintf("waits for approval, and renew cannot tell cert-manager's controller (%v)", err))
			}
			a.account = "system:serviceaccount:cert-manager:cert-manager"
			if found != nil {
				a.account = "system:serviceaccount:" + found.namespace + ":" + found.account
			}
		}
		if why := r.check(name, a.account, a.asked.key, a.asked.subject); why != "" {
			return stop(why)
		}
		conds := append(r.Status.Conditions, map[string]any{
			"type": "Approved", "status": "True", "reason": "AerolvmRootRenew",
			"message":            k8sRenewMark + " approves the request it caused: Certificate " + ns + "/" + name + " again, on the same key",
			"lastTransitionTime": time.Now().UTC().Format(time.RFC3339),
		})
		patch, _ := json.Marshal(map[string]any{
			"metadata": map[string]any{"resourceVersion": r.Metadata.ResourceVersion},
			"status":   map[string]any{"conditions": conds},
		})
		if _, err := a.env.kubectl(ctx, "-n", ns, "patch", "certificaterequest", r.Metadata.Name, "--subresource=status", "--type=merge", "-p", string(patch)); err != nil {
			return stop(fmt.Sprintf("waits for approval, and approving it failed (%v)", err))
		}
		a.say("aerolvm: approved CertificateRequest %s/%s: cert-manager's request (%s) to issue Certificate %s/%s again from ClusterIssuer %s, revision %s, on the CA's own key",
			ns, r.Metadata.Name, a.account, ns, name, k8sTrialIssuer[name], rev)
		a.done = true
		return nil
	}
	return nil
}

// k8sRenewRequest is what renew reads of a CertificateRequest.
type k8sRenewRequest struct {
	Metadata struct {
		Name            string            `json:"name"`
		ResourceVersion string            `json:"resourceVersion"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Username  string `json:"username"`
		IsCA      bool   `json:"isCA"`
		Request   []byte `json:"request"`
		IssuerRef struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"issuerRef"`
	} `json:"spec"`
	Status struct {
		Conditions []map[string]any `json:"conditions"`
	} `json:"status"`
}

// verdict is "Approved" or "Denied" when the request has one, else "".
func (r k8sRenewRequest) verdict() string {
	for _, c := range r.Status.Conditions {
		if t, _ := c["type"].(string); (t == "Approved" || t == "Denied") && c["status"] == "True" {
			return t
		}
	}
	return ""
}

// check says what makes r not the request renew caused for cert, or "".
func (r k8sRenewRequest) check(cert, account string, key, subject []byte) string {
	owned := false
	for _, o := range r.Metadata.OwnerReferences {
		owned = owned || o.Kind == "Certificate" && o.Name == cert
	}
	switch {
	case r.Spec.Username != account:
		return fmt.Sprintf("was asked by %q, not by cert-manager's controller (%s)", r.Spec.Username, account)
	case !r.Spec.IsCA:
		return "is not for a CA"
	case r.Spec.IssuerRef.Kind != "ClusterIssuer" || r.Spec.IssuerRef.Name != k8sTrialIssuer[cert]:
		return fmt.Sprintf("names issuer %s %q, not ClusterIssuer %q", r.Spec.IssuerRef.Kind, r.Spec.IssuerRef.Name, k8sTrialIssuer[cert])
	case !owned:
		return "is not owned by the Certificate"
	}
	block, _ := pem.Decode(r.Spec.Request)
	if block == nil {
		return "holds no CSR"
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "holds a CSR that does not parse"
	}
	if !bytes.Equal(csr.RawSubjectPublicKeyInfo, key) {
		return "asks for another key than the CA's"
	}
	if !bytes.Equal(csr.RawSubject, subject) {
		return fmt.Sprintf("asks for another name (%q) than the CA's", csr.Subject)
	}
	return ""
}

// k8sSecretCerts is the certificates in a Secret's field (base64 PEM).
func k8sSecretCerts(ctx context.Context, env k8sEnv, ns, secret, field string) ([]*x509.Certificate, error) {
	b64, err := env.kubectl(ctx, "-n", ns, "get", "secret", secret, "-o", "jsonpath={.data."+strings.ReplaceAll(field, ".", `\.`)+"}")
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", field, err)
	}
	certs, err := k8sPEMCerts(raw)
	if err == nil && len(certs) == 0 {
		err = fmt.Errorf("%s holds no certificate", field)
	}
	return certs, err
}

// k8sWaitCerts reads a Secret's field until done says so, for up to
// k8sRenewWait. each runs between looks (the approval of the request the
// wait is for); an error from it ends the wait.
func k8sWaitCerts(ctx context.Context, env k8sEnv, ns, secret, field string, done func([]*x509.Certificate) bool, each func(context.Context) error) ([]*x509.Certificate, error) {
	i := &k8sInstaller{env: env}
	for n := int(k8sRenewWait / max(k8sPollEvery(), time.Millisecond)); ; n-- {
		certs, err := k8sSecretCerts(ctx, env, ns, secret, field)
		if err == nil && done(certs) {
			return certs, nil
		}
		if n <= 0 {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("not there after %s", k8sRenewWait)
		}
		if each != nil {
			if err := each(ctx); err != nil {
				return nil, err
			}
		}
		if err := i.sleep(ctx); err != nil {
			return nil, err
		}
	}
}

// k8sRecordRootRenewal writes the renewal on the install record: how the
// root moved (re-signed, cert-manager, unchanged), both ends, the new
// copy's SHA-256 and when. A record of a change of trust, beside the
// install's own.
//
// A run that found the root renewed already ("unchanged": a run after one
// that stopped) has no previous end of its own: old is the renewed copy.
// It keeps the record's previous end, and when the record names this copy
// already, how and when it was renewed too. record is the install
// record's data as read.
func k8sRecordRootRenewal(ctx context.Context, env k8sEnv, markName string, record map[string]string, old, fresh *x509.Certificate, how string, now time.Time) error {
	sum := sha256.Sum256(fresh.Raw)
	end := fresh.NotAfter.UTC().Format(time.RFC3339)
	data := map[string]string{
		"root-not-after": end,
		"root-sha256":    hex.EncodeToString(sum[:]),
		"root-key":       subcawire.KeyHash(fresh.RawSubjectPublicKeyInfo),
	}
	if how != "unchanged" {
		data["root-previous-not-after"] = old.NotAfter.UTC().Format(time.RFC3339)
	}
	if how != "unchanged" || record["root-not-after"] != end {
		data["root-renewed-at"], data["root-renewed-how"] = now.UTC().Format(time.RFC3339), how
	}
	patch, _ := json.Marshal(map[string]any{"data": data})
	_, err := env.kubectl(ctx, "-n", k8sMarkerNS, "patch", "configmap", markName, "--type=merge", "-p", string(patch))
	return err
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	if err := k8sReissue(ctx, env, caNS, k8sRootCertificate, "aerolvm root renew: the root's certificate, on the same key"); err != nil {
		return nil, err
	}
	say("aerolvm: asked cert-manager to issue Certificate %s/%s again; waiting for Secret %s/%s", caNS, k8sRootCertificate, caNS, k8sRootSecret)
	certs, err := k8sWaitCerts(ctx, env, caNS, k8sRootSecret, "tls.crt", func(c []*x509.Certificate) bool {
		return len(c) > 0 && c[0].NotAfter.After(old.NotAfter)
	})
	if err != nil {
		return nil, fmt.Errorf("waiting for cert-manager to renew the root in Secret %s/%s: %v", caNS, k8sRootSecret, err)
	}
	fresh := certs[0]
	if err := subcawire.CheckAnchorCopy(old, fresh, now); err != nil {
		return nil, fmt.Errorf("the root cert-manager issued in Secret %s/%s is not a renewal of the old one (%v): nothing else was changed; a root on another key is another cell", caNS, k8sRootSecret, err)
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
	if err := k8sReissue(ctx, env, caNS, k8sDataPlaneCA, "aerolvm root renew: under the renewed root"); err != nil {
		return nil, err
	}
	say("aerolvm: asked cert-manager to issue Certificate %s/%s again under the renewed root; waiting", caNS, k8sDataPlaneCA)
	if _, err := k8sWaitCerts(ctx, env, caNS, k8sDataPlaneCA, "ca.crt", func(c []*x509.Certificate) bool {
		return len(c) > 0 && bytes.Equal(c[0].Raw, root.Raw)
	}); err != nil {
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
func k8sReissue(ctx context.Context, env k8sEnv, ns, name, why string) error {
	raw, err := env.kubectl(ctx, "-n", ns, "get", "certificates.cert-manager.io", name, "-o", "json")
	if err != nil {
		return fmt.Errorf("reading Certificate %s/%s: %v", ns, name, err)
	}
	var cert struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Spec struct {
			PrivateKey struct {
				RotationPolicy string `json:"rotationPolicy"`
			} `json:"privateKey"`
		} `json:"spec"`
		Status struct {
			Conditions []map[string]any `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &cert); err != nil {
		return fmt.Errorf("reading Certificate %s/%s: %v", ns, name, err)
	}
	if p := cert.Spec.PrivateKey.RotationPolicy; p != "Never" {
		return fmt.Errorf("the Certificate %s/%s does not keep its key (spec.privateKey.rotationPolicy is %q, not Never): issued again, it would get a new key, and a CA on a new key is another cell to everything pinned to the old one. Set rotationPolicy Never on it", ns, name, p)
	}
	conds := make([]map[string]any, 0, len(cert.Status.Conditions)+1)
	for _, c := range cert.Status.Conditions {
		if c["type"] != "Issuing" {
			conds = append(conds, c)
			continue
		}
		if c["status"] == "True" {
			return nil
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
		return fmt.Errorf("asking cert-manager to issue Certificate %s/%s again: %v", ns, name, err)
	}
	return nil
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
// k8sRenewWait.
func k8sWaitCerts(ctx context.Context, env k8sEnv, ns, secret, field string, done func([]*x509.Certificate) bool) ([]*x509.Certificate, error) {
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
		if err := i.sleep(ctx); err != nil {
			return nil, err
		}
	}
}

// k8sRecordRootRenewal writes the renewal on the install record: how the
// root moved (re-signed, cert-manager, unchanged), both ends, the new
// copy's SHA-256 and when. A record of a change of trust, beside the
// install's own.
func k8sRecordRootRenewal(ctx context.Context, env k8sEnv, markName string, old, fresh *x509.Certificate, how string, now time.Time) error {
	sum := sha256.Sum256(fresh.Raw)
	patch, _ := json.Marshal(map[string]any{"data": map[string]string{
		"root-renewed-at":         now.UTC().Format(time.RFC3339),
		"root-renewed-how":        how,
		"root-not-after":          fresh.NotAfter.UTC().Format(time.RFC3339),
		"root-previous-not-after": old.NotAfter.UTC().Format(time.RFC3339),
		"root-sha256":             hex.EncodeToString(sum[:]),
		"root-key":                subcawire.KeyHash(fresh.RawSubjectPublicKeyInfo),
	}})
	_, err := env.kubectl(ctx, "-n", k8sMarkerNS, "patch", "configmap", markName, "--type=merge", "-p", string(patch))
	return err
}

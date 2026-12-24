package caddymod

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func init() {
	caddy.RegisterModule(adminPairs{})
}

// The contract with sandboxd (pkg/caddy/cert_reload.go).
const (
	PairsModuleID = "admin.api.aerolvm_tls_pairs"
	// PairsPath checks the certificate and key files a TLS certificates
	// config loads, the way Caddy loads them, without loading them.
	// sandboxd asks it before it makes Caddy read those files again.
	PairsPath = "/aerolvm/tls-pairs"
)

// maxPairsBody bounds a check's request: the certificates config, which
// names a few files.
const maxPairsBody = 1 << 20

// adminPairs is admin.api.aerolvm_tls_pairs. It answers, from inside the
// edge, whether Caddy would take each certificate and key file pair that
// the posted certificates config (the body of GET
// /config/apps/tls/certificates) loads with load_files.
//
// Why it exists: Caddy refuses a reload whose key does not match its
// certificate and keeps the config it had, which is right. But a refused
// reload left a read lock held in certmagic's certificate cache, and about
// an hour later every TLS handshake hung (#1958, caddyserver/caddy#8231).
// The patches in caddymod/patches fix that bug. This check keeps a bad pair
// from reaching Caddy's reload at all, so a later bug on that path has
// nothing to set it off.
//
// The check runs in Caddy, not in sandboxd, because only the edge holds
// the key: on Kubernetes, sandboxd's container mounts tls.crt alone.
//
// 200 {"checked": n}: Caddy would take all n pairs. 422: it would refuse
// one; the error names the pair and Caddy's reason, never key bytes.
type adminPairs struct{}

// CaddyModule returns the Caddy module information.
func (adminPairs) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: PairsModuleID, New: func() caddy.Module { return new(adminPairs) }}
}

// Routes returns the admin endpoint.
func (adminPairs) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: PairsPath, Handler: caddy.AdminHandlerFunc(checkPairs)}}
}

type pairsResult struct {
	Checked int `json:"checked"`
}

func checkPairs(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: errors.New("method not allowed")}
	}
	var certs struct {
		LoadFiles caddytls.FileLoader `json:"load_files"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxPairsBody)).Decode(&certs); err != nil {
		return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: fmt.Errorf("decoding the certificates config: %w", err)}
	}
	// Placeholders in the paths ({env.X}) resolve as when Caddy provisions
	// the loader. That is all Provision does, and it never fails.
	_ = certs.LoadFiles.Provision(caddy.Context{Context: r.Context()})
	for i, pair := range certs.LoadFiles {
		if err := loadPair(pair); err != nil {
			return caddy.APIError{HTTPStatus: http.StatusUnprocessableEntity,
				Err: fmt.Errorf("load_files[%d] (certificate %s, key %s): %w", i, pair.Certificate, pair.Key, err)}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(pairsResult{Checked: len(certs.LoadFiles)})
}

// loadPair loads one pair with Caddy's own file loader, then checks what
// the TLS app checks next, before it caches the certificate: that the leaf
// names something (certmagic's fillCertFromLeaf).
func loadPair(pair caddytls.CertKeyFilePair) error {
	certs, err := caddytls.FileLoader{pair}.LoadCertificates()
	if err != nil {
		return err
	}
	for _, c := range certs {
		leaf := c.Leaf
		if leaf == nil {
			// tls.X509KeyPair parsed it to match the key, so this cannot
			// fail; with GODEBUG=x509keypairleaf=0 it only does not keep it.
			leaf, _ = x509.ParseCertificate(c.Certificate.Certificate[0])
		}
		if leaf == nil || !namesSomething(leaf) {
			return errors.New("certificate has no names")
		}
	}
	return nil
}

// namesSomething is certmagic's rule for a certificate it will cache: a
// common name, or any DNS name, IP address, email address or URI.
func namesSomething(leaf *x509.Certificate) bool {
	return leaf.Subject.CommonName != "" || len(leaf.DNSNames) > 0 || len(leaf.IPAddresses) > 0 ||
		len(leaf.EmailAddresses) > 0 || len(leaf.URIs) > 0
}

var _ caddy.AdminRouter = adminPairs{}

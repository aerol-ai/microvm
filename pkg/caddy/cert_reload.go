package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// tlsPairsPath is caddymod's pair check (caddymod/tlspairs.go, PairsPath;
// TestTLSPairsPathMatchesPlugin keeps the two the same).
const tlsPairsPath = "/aerolvm/tls-pairs"

// ErrCertificatePairRefused is a reload not sent: the edge's own check
// says Caddy would refuse the files, most often a tls.key that is not
// tls.crt's key.
var ErrCertificatePairRefused = errors.New("the edge would refuse these certificate files, so they were not reloaded")

// ErrEdgeCertificateFiles is a config change the edge's Caddy refused
// because the certificate files its config loads did not load. Caddy reads
// them again on every config change, not only on sandboxd's reload (review
// of #1981, P3-1). So while a bad pair sits in the Secret, every edge config
// write fails: a tls port route, the layer4 bootstrap, a route on a node
// without proxy routing. The pair check guards only the reload. This makes
// the other writes say why, not just "500".
var ErrEdgeCertificateFiles = errors.New("the edge refused this config change: Caddy loads its certificate files again on every change, and they do not load; fix the TLS Secret (tls.crt and tls.key)")

// certificateFilesError is ErrEdgeCertificateFiles with Caddy's reason
// when detail, an admin API error body, is a certificate file that did not
// load (caddytls's "loading certificates: ..." or "caching unmanaged
// certificate: ..."), and nil for any other error.
func certificateFilesError(detail string) error {
	if !strings.Contains(detail, "loading certificates: ") && !strings.Contains(detail, "caching unmanaged certificate: ") {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrEdgeCertificateFiles, apiErrorText(detail))
}

// refusedForCertificateFiles reads the start of a 5xx answer to a config
// write. When Caddy says its certificate files did not load, the answer
// becomes ErrEdgeCertificateFiles; any other answer goes back to the caller
// as it came, body and all. Only a failed write pays for the read.
func refusedForCertificateFiles(resp *http.Response) (*http.Response, error) {
	head, _ := io.ReadAll(io.LimitReader(resp.Body, caddyErrDetailMax))
	if err := certificateFilesError(string(head)); err != nil {
		resp.Body.Close()
		return nil, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	return resp, nil
}

// ReloadCertificates makes Caddy read the TLS certificates its config loads
// from files again (C25 in plans/kubernetes-v2-architecture.md). On
// Kubernetes, cert-manager renews the sandbox-link wildcard into a Secret
// mounted read-only into the edge container, and the Caddyfile names those
// files; Caddy reads them only when its TLS app is provisioned, so a renewal
// would otherwise go unused until a restart. Writing the certificates config
// back unchanged with Cache-Control: must-revalidate makes Caddy apply it
// anyway (it skips an unchanged config otherwise), which provisions the TLS
// app again and reads the files fresh. A config that loads no certificates
// from files (404 or null) has nothing to reload.
//
// Before the reload, the edge checks the files (checkCertificatePairs). A
// pair it would refuse is never sent: the error wraps
// ErrCertificatePairRefused.
func (c *Client) ReloadCertificates(ctx context.Context) (bool, error) {
	target := c.baseURL + "/config/apps/tls/certificates"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.do(req)
	if err != nil {
		return false, fmt.Errorf("read caddy certificates: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil {
		return false, fmt.Errorf("read caddy certificates: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return false, nil
	case resp.StatusCode >= 400:
		return false, caddyErr("read caddy certificates", resp.StatusCode, string(bytes.TrimSpace(body)))
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, nil
	}
	if err := c.checkCertificatePairs(ctx, body); err != nil {
		return false, err
	}
	// The same target and context built the GET above, so this cannot fail.
	req, _ = http.NewRequestWithContext(ctx, http.MethodPatch, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "must-revalidate")
	resp, err = c.do(req)
	if err != nil {
		return false, fmt.Errorf("reload caddy certificates: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, caddyErrDetailMax))
		return false, caddyErr("reload caddy certificates", resp.StatusCode, string(bytes.TrimSpace(detail)))
	}
	return true, nil
}

// checkCertificatePairs asks the edge's Caddy whether it would take the
// certificate and key files in certs (the certificates config), with
// caddymod's admin.api.aerolvm_tls_pairs. The check runs in Caddy because
// only the edge holds the key: on Kubernetes, sandboxd mounts tls.crt
// alone.
//
// Why ask first: a reload Caddy refused, with a key that did not match,
// left a lock held in its certificate cache, and about an hour later the
// edge stopped answering TLS (#1958). The Caddy AerolVM ships has that bug
// fixed (caddymod/patches); this keeps a bad pair from reaching the reload
// at all.
//
// A Caddy without the plugin answers 404 (an older edge image, or a
// machine's own Caddy): the reload goes ahead, as it did before the check
// existed. Any other failure sends no reload: the watch tries again in a
// minute, and counts the failure.
func (c *Client) checkCertificatePairs(ctx context.Context, certs []byte) error {
	// Direct, not through the batch or the admin lock: it changes no
	// config.
	status, detail, err := c.sendDirect(ctx, http.MethodPost, c.baseURL+tlsPairsPath, certs)
	switch {
	case err != nil:
		return fmt.Errorf("check caddy certificates: %w", err)
	case status == http.StatusNotFound:
		return nil
	case status == http.StatusUnprocessableEntity:
		return fmt.Errorf("%w: %s", ErrCertificatePairRefused, apiErrorText(detail))
	case status >= 400:
		return caddyErr("check caddy certificates", status, detail)
	}
	return nil
}

// apiErrorText is the message in a Caddy admin error body ({"error":
// "..."}), or the body as it came.
func apiErrorText(body string) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(body), &e) == nil && e.Error != "" {
		return e.Error
	}
	return body
}

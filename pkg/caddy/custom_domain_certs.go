package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// The contract with caddymod's certificate route (caddymod/certs.go;
// TestCustomDomainCertsMatchThePlugin keeps the names the same).
const (
	customDomainCertsPath = "/aerolvm/certs"
	certEventsHandler     = "aerolvm_cert_events"
)

// customDomainCertBodyMax bounds a certificate route answer: a few fields
// and one error message the plugin cuts at 1 KiB.
const customDomainCertBodyMax = 16 << 10

// ErrNoCertsPlugin is a Caddy that does not answer the certificate route:
// a Caddy without AerolVM's plugin, or with one older than the route. It
// cannot say whether a custom domain has a certificate, and cannot delete
// one.
var ErrNoCertsPlugin = errors.New("caddy has no aerolvm certificate route (a Caddy without AerolVM's plugin, or an older one)")

// CustomDomainCert is what the edge's Caddy holds for one custom domain.
type CustomDomainCert struct {
	// Stored: Caddy's storage has a certificate for the name.
	Stored   bool      `json:"stored"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	// Failure is the last issuance that failed, when no success came
	// after it, since that Caddy started.
	Failure *CustomDomainCertFailure `json:"failure,omitempty"`
	Deleted int                      `json:"deleted,omitempty"`
}

// CustomDomainCertFailure is one failed issuance.
type CustomDomainCertFailure struct {
	Error string    `json:"error"`
	At    time.Time `json:"at"`
}

// CustomDomainCert asks Caddy whether its storage holds a certificate for
// host, and how its last issuance ended (#132). ErrNoCertsPlugin when the
// Caddy lacks the route.
func (c *Client) CustomDomainCert(ctx context.Context, host string) (CustomDomainCert, error) {
	return c.customDomainCert(ctx, http.MethodGet, host)
}

// DeleteCustomDomainCert removes host's certificate, key and metadata from
// Caddy's storage (#127) and returns how many files went. Deleting what is
// not there removes nothing and is not an error. ErrNoCertsPlugin when the
// Caddy lacks the route.
func (c *Client) DeleteCustomDomainCert(ctx context.Context, host string) (int, error) {
	st, err := c.customDomainCert(ctx, http.MethodDelete, host)
	return st.Deleted, err
}

// customDomainCert goes straight to Caddy, outside any Batch: the route is
// the plugin's, not config, and Batch's emulator does not know it.
func (c *Client) customDomainCert(ctx context.Context, method, host string) (CustomDomainCert, error) {
	if !c.enabled {
		return CustomDomainCert{}, ErrNoCertsPlugin
	}
	target := c.baseURL + customDomainCertsPath + "?host=" + url.QueryEscape(host)
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return CustomDomainCert{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return CustomDomainCert{}, fmt.Errorf("%s %s: %w", method, customDomainCertsPath, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, customDomainCertBodyMax))
	if err != nil {
		return CustomDomainCert{}, fmt.Errorf("read %s: %w", customDomainCertsPath, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return CustomDomainCert{}, ErrNoCertsPlugin
	case resp.StatusCode >= 400:
		return CustomDomainCert{}, caddyErr(method+" "+customDomainCertsPath, resp.StatusCode, apiErrorText(string(bytes.TrimSpace(body))))
	}
	var st CustomDomainCert
	if err := json.Unmarshal(body, &st); err != nil {
		return CustomDomainCert{}, fmt.Errorf("decode %s: %w", customDomainCertsPath, err)
	}
	return st, nil
}

// EnsureCertEvents subscribes the plugin's event recorder to certmagic's
// cert_obtaining, cert_obtained and cert_failed events, so the certificate
// route can say why a custom domain has no certificate (#132). Caddy keeps
// the subscription in memory, so a restarted edge loses it: the caller runs
// this again before it reads failures. A Caddy that has it already costs
// one GET and no write. A Caddy without the plugin is ErrNoCertsPlugin and
// gets no write: a subscription that names a module Caddy lacks fails the
// whole config.
func (c *Client) EnsureCertEvents(ctx context.Context) error {
	if !c.enabled {
		return nil
	}
	return c.withAdminLock(ctx, func(ctx context.Context) error {
		raw, err := c.getRaw(ctx, "/config/apps/events")
		if err != nil {
			return err
		}
		var app struct {
			Subscriptions []json.RawMessage `json:"subscriptions"`
		}
		if raw != nil {
			if err := json.Unmarshal(raw, &app); err != nil {
				return fmt.Errorf("decode the events app: %w", err)
			}
		}
		if bytes.Contains(raw, []byte(`"`+certEventsHandler+`"`)) {
			return nil
		}
		if err := c.certsPluginLoaded(ctx); err != nil {
			return err
		}
		sub := map[string]any{
			"events":   []string{"cert_obtaining", "cert_obtained", "cert_failed"},
			"handlers": []map[string]any{{"handler": certEventsHandler}},
		}
		// PUT creates a key and POST onto a list appends one item. A POST
		// onto a missing key would set it to the object, not a list.
		method, path, value := http.MethodPost, "/config/apps/events/subscriptions", any(sub)
		switch {
		case raw == nil:
			method, path, value = http.MethodPut, "/config/apps/events", map[string]any{"subscriptions": []any{sub}}
		case app.Subscriptions == nil:
			method, value = http.MethodPut, []any{sub}
		}
		body, _ := json.Marshal(value)
		status, detail, err := c.sendJSONDetail(ctx, method, c.baseURL+path, body)
		if err != nil {
			return err
		}
		if status >= 400 {
			return caddyErr("install the certificate event subscription", status, apiErrorText(detail))
		}
		return nil
	})
}

// certsPluginLoaded asks the certificate route with no host: the plugin
// refuses that with 400 before it reads storage, and a Caddy without the
// route answers 404.
func (c *Client) certsPluginLoaded(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+customDomainCertsPath, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", customDomainCertsPath, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, customDomainCertBodyMax))
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return ErrNoCertsPlugin
	case resp.StatusCode >= 500:
		return caddyErr("GET "+customDomainCertsPath, resp.StatusCode, "")
	}
	return nil
}

// getRaw GETs a config path: nil for a missing one (404, null, or the 400
// Caddy answers under a missing key).
func (c *Client) getRaw(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("get %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusBadRequest:
		return nil, nil
	case resp.StatusCode >= 400:
		return nil, caddyErr("get "+path, resp.StatusCode, apiErrorText(string(bytes.TrimSpace(body))))
	}
	if t := bytes.TrimSpace(body); bytes.Equal(t, []byte("null")) {
		return nil, nil
	}
	return body, nil
}

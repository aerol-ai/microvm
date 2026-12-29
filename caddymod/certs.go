package caddymod

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/caddyserver/certmagic"
)

func init() {
	caddy.RegisterModule(adminCerts{})
	caddy.RegisterModule(CertEvents{})
}

// The contract with sandboxd (pkg/caddy/custom_domain_certs.go).
const (
	CertsModuleID = "admin.api.aerolvm_certs"
	// CertsPath answers for one custom domain's certificate in Caddy's own
	// storage, ?host=<name>: GET says whether Caddy holds one and the last
	// issuance outcome CertEvents saw; DELETE removes it.
	CertsPath = "/aerolvm/certs"

	CertEventsName     = "aerolvm_cert_events"
	CertEventsModuleID = "events.handlers." + CertEventsName
)

// adminCerts is admin.api.aerolvm_certs.
//
// Why it lives in Caddy: Caddy keeps its certificates in its own storage
// (the file system, or the shared S3 bucket a cluster uses), which sandboxd
// cannot read: on Kubernetes the edge is another container, and the bucket's
// credentials are Caddy's. sandboxd asks here instead.
//
//   - GET (#132): has Caddy got a certificate for the host, and how did its
//     last issuance end? sandboxd moves a custom domain from issuing to
//     ready or failed on the answer; before, the status stayed pending_dns
//     for good.
//   - DELETE (#127): after a custom domain is detached, its certificate,
//     key and metadata are removed. Before, they stayed in storage until
//     their renewal came round, about 60 days.
//
// The certificate is looked for under each issuer the TLS app's policies
// name (an ACME CA, or the internal one): certmagic keeps a site's files
// under certificates/<issuer>/<host>/. Listing the storage instead would
// read every certificate in the bucket on each call.
type adminCerts struct{}

// CaddyModule returns the Caddy module information.
func (adminCerts) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: CertsModuleID, New: func() caddy.Module { return new(adminCerts) }}
}

// Routes returns the admin endpoint.
func (adminCerts) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: CertsPath, Handler: caddy.AdminHandlerFunc(serveCerts)}}
}

// CertState is GET's answer, and DELETE's with Deleted set.
type CertState struct {
	Host string `json:"host"`
	// Stored: Caddy's storage holds a certificate for the host.
	Stored   bool      `json:"stored"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	// Failure is the last issuance failure CertEvents saw for the host
	// since this Caddy started, when no success came after it.
	Failure *CertFailure `json:"failure,omitempty"`
	// Deleted counts the files a DELETE removed.
	Deleted int `json:"deleted,omitempty"`
}

// CertFailure is one failed issuance (certmagic's cert_failed event).
type CertFailure struct {
	Error string    `json:"error"`
	At    time.Time `json:"at"`
}

// storageAccess is what serveCerts needs from the running config: its
// storage and the issuers its TLS policies name. A var so tests can stand
// in for a config.
var storageAccess = activeStorage

func activeStorage() (certmagic.Storage, []string, error) {
	ctx := caddy.ActiveContext()
	if ctx.Context == nil {
		return nil, nil, errors.New("no config is loaded")
	}
	return ctx.Storage(), issuerKeys(ctx), nil
}

// issuerKeys are the storage keys of the issuers the TLS app's automation
// policies name, each once.
func issuerKeys(ctx caddy.Context) []string {
	app, err := ctx.AppIfConfigured("tls")
	if err != nil {
		return nil
	}
	tlsApp, ok := app.(*caddytls.TLS)
	if !ok || tlsApp.Automation == nil {
		return nil
	}
	var keys []string
	seen := map[string]bool{}
	for _, p := range tlsApp.Automation.Policies {
		for _, iss := range p.Issuers {
			if k := iss.IssuerKey(); k != "" && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	return keys
}

func serveCerts(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: errors.New("method not allowed")}
	}
	host, err := certHost(r.URL.Query().Get("host"))
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
	}
	storage, issuers, err := storageAccess()
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusServiceUnavailable, Err: err}
	}
	var state CertState
	if r.Method == http.MethodGet {
		state, err = lookupCert(r.Context(), storage, issuers, host)
	} else {
		state, err = deleteCert(r.Context(), storage, issuers, host)
	}
	if err != nil {
		return caddy.APIError{HTTPStatus: http.StatusBadGateway, Err: fmt.Errorf("certificate storage: %w", err)}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(state)
}

// certHost checks a custom domain's name. It refuses a wildcard: no custom
// domain is one, and the platform's own *.<domain> certificate must never
// be within reach of a DELETE here.
func certHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || len(host) > 253 {
		return "", errors.New("host: want a domain name")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("host %q: not a domain name", raw)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("host %q: not a domain name", raw)
			}
		}
	}
	return host, nil
}

// lookupCert finds the host's certificate under each issuer, the one that
// ends last when more than one does.
func lookupCert(ctx context.Context, storage certmagic.Storage, issuers []string, host string) (CertState, error) {
	state := CertState{Host: host}
	for _, iss := range issuers {
		raw, err := storage.Load(ctx, certmagic.StorageKeys.SiteCert(iss, host))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return CertState{}, err
		}
		notAfter := leafNotAfter(raw)
		if !state.Stored || notAfter.After(state.NotAfter) {
			state.Stored, state.Issuer, state.NotAfter = true, iss, notAfter
		}
	}
	state.Failure = certEvents.failure(host)
	return state, nil
}

// leafNotAfter is the first certificate's expiry in a PEM bundle; zero
// when it does not parse (the file is still there).
func leafNotAfter(raw []byte) time.Time {
	block, _ := pem.Decode(raw)
	if block == nil {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter
}

// deleteCert removes the host's certificate, key and metadata under each
// issuer, then the site's folder (on the file system that is a folder; a
// bucket has none, and the call is a no-op there). It deletes only files
// that exist, so it counts what it removed and a repeat removes nothing.
func deleteCert(ctx context.Context, storage certmagic.Storage, issuers []string, host string) (CertState, error) {
	state := CertState{Host: host}
	for _, iss := range issuers {
		for _, key := range []string{
			certmagic.StorageKeys.SiteCert(iss, host),
			certmagic.StorageKeys.SitePrivateKey(iss, host),
			certmagic.StorageKeys.SiteMeta(iss, host),
		} {
			if !storage.Exists(ctx, key) {
				continue
			}
			if err := storage.Delete(ctx, key); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return CertState{}, err
			}
			state.Deleted++
		}
		if prefix := certmagic.StorageKeys.CertsSitePrefix(iss, host); storage.Exists(ctx, prefix) {
			_ = storage.Delete(ctx, prefix)
		}
	}
	certEvents.forget(host)
	return state, nil
}

// CertEvents is events.handlers.aerolvm_cert_events. sandboxd subscribes
// it to certmagic's cert_obtaining, cert_obtained and cert_failed events
// (pkg/caddy EnsureCertEvents), so GET /aerolvm/certs can say why a custom
// domain has no certificate: Caddy's storage keeps no record of a failure.
//
// The record is in memory, for this Caddy process: a restart forgets the
// failures, and the next attempt records again.
type CertEvents struct{}

// CaddyModule returns the Caddy module information.
func (CertEvents) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: CertEventsModuleID, New: func() caddy.Module { return new(CertEvents) }}
}

// Handle records a failure, and clears it when an attempt starts or
// succeeds, so a failure on record is the latest attempt's. Its time is
// the event's: sandboxd takes a failure as an attempt's outcome only when
// it is no older than the ask that allowed the attempt.
func (CertEvents) Handle(_ context.Context, e caddy.Event) error {
	host, _ := e.Data["identifier"].(string)
	if host == "" {
		return nil
	}
	switch e.Name() {
	case "cert_obtaining", "cert_obtained":
		certEvents.forget(host)
	case "cert_failed":
		msg := "certificate issuance failed"
		if err, ok := e.Data["error"].(error); ok && err != nil {
			msg = err.Error()
		}
		certEvents.record(host, CertFailure{Error: msg, At: e.Timestamp()})
	}
	return nil
}

// maxCertFailures bounds the record. A name gets an attempt only after
// sandboxd's ask allows it, so this many failing at once means something
// else is wrong; the oldest go first.
const maxCertFailures = 4096

// certFailureMaxMessage bounds one stored error: an ACME problem document
// can be long, and sandboxd stores it as the domain's last_error.
const certFailureMaxMessage = 1024

var certEvents = &failureLog{byHost: map[string]CertFailure{}}

type failureLog struct {
	mu     sync.Mutex
	byHost map[string]CertFailure
}

func (l *failureLog) record(host string, f CertFailure) {
	host = strings.ToLower(host)
	if len(f.Error) > certFailureMaxMessage {
		f.Error = f.Error[:certFailureMaxMessage]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.byHost[host]; !ok && len(l.byHost) >= maxCertFailures {
		oldest, at := "", time.Time{}
		for h, g := range l.byHost {
			if oldest == "" || g.At.Before(at) {
				oldest, at = h, g.At
			}
		}
		delete(l.byHost, oldest)
	}
	l.byHost[host] = f
}

func (l *failureLog) forget(host string) {
	l.mu.Lock()
	delete(l.byHost, strings.ToLower(host))
	l.mu.Unlock()
}

func (l *failureLog) failure(host string) *CertFailure {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.byHost[strings.ToLower(host)]
	if !ok {
		return nil
	}
	return &f
}

var (
	_ caddy.AdminRouter   = adminCerts{}
	_ caddyevents.Handler = CertEvents{}
)

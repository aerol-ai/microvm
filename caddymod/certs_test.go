package caddymod

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/caddypki"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
	"github.com/caddyserver/certmagic"
)

// refusingIssuer is a test issuer that refuses every order at once, with
// certmagic's ErrNoRetry, so the failure (and its cert_failed event)
// comes before the handshake ends. An ACME test server that refuses
// instead left the timing to certmagic's retry loop: 1 run in 10 recorded
// no failure within a minute.
type refusingIssuer struct{}

func init() { caddy.RegisterModule(refusingIssuer{}) }

func (refusingIssuer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "tls.issuance.aerolvm_test_refuse", New: func() caddy.Module { return new(refusingIssuer) }}
}

func (refusingIssuer) IssuerKey() string { return "aerolvm-test-refuse" }

func (refusingIssuer) Issue(context.Context, *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	return nil, certmagic.ErrNoRetry{Err: errors.New("test CA refuses every order")}
}

// End to end through a real Caddy, with no network: an on-demand policy on
// Caddy's internal CA issues good.example.test at its first handshake, and
// one on an issuer that refuses everything fails bad.example.test. The
// admin route then says Caddy holds the first (#132 ready) and why it has
// none for the second (#132 failed), and DELETE removes the first's files
// from Caddy's storage (#127), once.
func TestCertsThroughCaddy(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	certEvents.forget("good.example.test")
	certEvents.forget("bad.example.test")
	storageRoot := t.TempDir()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(allow.Close)
	adminAddr, httpsAddr := freeAddr(t), freeAddr(t)
	onDemand := map[string]any{"permission": map[string]any{"module": "http", "endpoint": allow.URL}}
	cfg := map[string]any{
		"admin":   map[string]any{"listen": adminAddr, "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": storageRoot},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "discard"}}}},
		"apps": map[string]any{
			// Never touch the machine's trust store.
			"pki": map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}},
			"events": map[string]any{"subscriptions": []any{map[string]any{
				"events":   []string{"cert_obtaining", "cert_obtained", "cert_failed"},
				"handlers": []any{map[string]any{"handler": CertEventsName}},
			}}},
			"tls": map[string]any{"automation": map[string]any{
				"on_demand": onDemand,
				"policies": []any{
					map[string]any{"subjects": []string{"bad.example.test"}, "on_demand": true,
						"issuers": []any{map[string]any{"module": "aerolvm_test_refuse"}}},
					map[string]any{"on_demand": true, "issuers": []any{map[string]any{"module": "internal"}}},
				},
			}},
			"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
				"listen":                  []string{httpsAddr},
				"automatic_https":         map[string]any{"disable_redirects": true},
				"tls_connection_policies": []any{map[string]any{}},
				"routes": []any{map[string]any{"handle": []any{map[string]any{
					"handler": "static_response", "body": "ok"}}}},
			}}},
		},
	}
	raw, _ := json.Marshal(cfg)
	if err := caddy.Load(raw, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	handshake := func(host string) error {
		conn, err := tls.DialWithDialer(&netDialer, "tcp", httpsAddr, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err != nil {
			return err
		}
		return conn.Close()
	}
	admin := func(method, host string) (int, CertState) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+adminAddr+CertsPath+"?host="+host, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var st CertState
		_ = json.NewDecoder(resp.Body).Decode(&st)
		return resp.StatusCode, st
	}

	if code, st := admin(http.MethodGet, "good.example.test"); code != http.StatusOK || st.Stored || st.Failure != nil {
		t.Fatalf("before any handshake: %d %+v, want 200, nothing stored", code, st)
	}
	if err := handshake("good.example.test"); err != nil {
		t.Fatalf("handshake on the internal CA: %v", err)
	}
	code, st := admin(http.MethodGet, "good.example.test")
	if code != http.StatusOK || !st.Stored || st.Issuer == "" || st.NotAfter.Before(time.Now()) || st.Failure != nil {
		t.Fatalf("after issuance: %d %+v, want a stored, unexpired certificate", code, st)
	}
	siteDir := filepath.Join(storageRoot, "certificates", st.Issuer, "good.example.test")
	if files, _ := os.ReadDir(siteDir); len(files) != 3 {
		t.Fatalf("%s holds %d files, want the certificate, key and metadata", siteDir, len(files))
	}

	if err := handshake("bad.example.test"); err == nil {
		t.Fatal("a handshake on the refusing issuer succeeded")
	}
	waitFor(t, "the failure recorded", func() bool { _, st := admin(http.MethodGet, "bad.example.test"); return st.Failure != nil })
	if _, st := admin(http.MethodGet, "bad.example.test"); st.Stored || !strings.Contains(st.Failure.Error, "test CA refuses every order") {
		t.Fatalf("after a refused issuance: %+v, want the CA's reason", st)
	}

	if code, st := admin(http.MethodDelete, "good.example.test"); code != http.StatusOK || st.Deleted != 3 {
		t.Fatalf("DELETE: %d %+v, want 3 files deleted", code, st)
	}
	if _, err := os.Stat(siteDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s is still there after DELETE (%v)", siteDir, err)
	}
	if code, st := admin(http.MethodGet, "good.example.test"); code != http.StatusOK || st.Stored {
		t.Fatalf("GET after DELETE: %d %+v", code, st)
	}
	if code, st := admin(http.MethodDelete, "good.example.test"); code != http.StatusOK || st.Deleted != 0 {
		t.Fatalf("a second DELETE: %d %+v, want nothing deleted", code, st)
	}
	for _, tc := range []struct{ method, host string }{
		{http.MethodGet, "*.example.test"},
		{http.MethodDelete, ""},
		{http.MethodPost, "good.example.test"},
	} {
		if code, _ := admin(tc.method, tc.host); code < 400 {
			t.Fatalf("%s %q answered %d, want a refusal", tc.method, tc.host, code)
		}
	}
}

var netDialer = net.Dialer{Timeout: 30 * time.Second}

func TestCertHost(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"App.Example.com", "app.example.com", true},
		{"app.example.com.", "app.example.com", true},
		{" xn--bcher-kva.example ", "xn--bcher-kva.example", true},
		{"", "", false},
		{"*.example.com", "", false},
		{"a..b", "", false},
		{"../etc/passwd", "", false},
		{"a/b.example.com", "", false},
		{"under_score.example.com", "", false},
		{strings.Repeat("a", 64) + ".example.com", "", false},
		{strings.Repeat("a.", 127) + "aa", "", false},
	} {
		got, err := certHost(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("certHost(%q) = %q, %v; want %q, ok %v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

// failingStorage is a certmagic.Storage whose every call fails, but for
// Exists, which reports every key.
type failingStorage struct{ certmagic.Storage }

func (failingStorage) Load(context.Context, string) ([]byte, error) {
	return nil, errors.New("bucket unreachable")
}
func (failingStorage) Exists(context.Context, string) bool  { return true }
func (failingStorage) Delete(context.Context, string) error { return errors.New("bucket unreachable") }
func (failingStorage) String() string                       { return "failing" }
func (failingStorage) List(context.Context, string, bool) ([]string, error) {
	return nil, errors.New("not used")
}

// A storage error is 502 and no config 503; neither is ever "not stored".
func TestServeCertsErrors(t *testing.T) {
	orig := storageAccess
	t.Cleanup(func() { storageAccess = orig })
	serve := func(method string) int {
		rec := httptest.NewRecorder()
		err := serveCerts(rec, httptest.NewRequest(method, CertsPath+"?host=a.example.com", nil))
		var apiErr caddy.APIError
		if errors.As(err, &apiErr) {
			return apiErr.HTTPStatus
		}
		if err != nil {
			t.Fatal(err)
		}
		return rec.Code
	}
	storageAccess = func() (certmagic.Storage, []string, error) { return nil, nil, errors.New("no config is loaded") }
	if got := serve(http.MethodGet); got != http.StatusServiceUnavailable {
		t.Fatalf("no config: %d, want 503", got)
	}
	storageAccess = func() (certmagic.Storage, []string, error) { return failingStorage{}, []string{"ca"}, nil }
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if got := serve(m); got != http.StatusBadGateway {
			t.Fatalf("%s with a failing storage: %d, want 502", m, got)
		}
	}
	// With no issuers configured there is nothing to look under.
	storageAccess = func() (certmagic.Storage, []string, error) { return failingStorage{}, nil, nil }
	if got := serve(http.MethodGet); got != http.StatusOK {
		t.Fatalf("no issuers: %d, want 200", got)
	}
}

// The failure record keeps the newest maxCertFailures hosts, cuts long
// messages, and a success (or a delete) clears a host.
func TestCertEventsRecord(t *testing.T) {
	l := &failureLog{byHost: map[string]CertFailure{}}
	base := time.Now()
	for i := range maxCertFailures + 10 {
		l.record(fmt.Sprintf("h%05d.example", i), CertFailure{Error: "x", At: base.Add(time.Duration(i) * time.Second)})
	}
	if len(l.byHost) != maxCertFailures {
		t.Fatalf("%d hosts recorded, want %d", len(l.byHost), maxCertFailures)
	}
	if l.failure("h00000.example") != nil || l.failure(fmt.Sprintf("h%05d.example", maxCertFailures+9)) == nil {
		t.Fatal("the oldest failure was kept, or the newest dropped")
	}
	l.record("Long.Example", CertFailure{Error: strings.Repeat("e", 5000), At: base})
	if f := l.failure("long.example"); f == nil || len(f.Error) != certFailureMaxMessage {
		t.Fatalf("a long message: %+v", f)
	}
	l.forget("LONG.example")
	if l.failure("long.example") != nil {
		t.Fatal("forget kept the failure")
	}

	// The handler: a failure is recorded with its error, a success clears it.
	orig := certEvents
	certEvents = &failureLog{byHost: map[string]CertFailure{}}
	t.Cleanup(func() { certEvents = orig })
	h := CertEvents{}
	ev := func(name string, data map[string]any) caddy.Event {
		e, err := caddy.NewEvent(caddy.Context{Context: context.Background()}, name, data)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	_ = h.Handle(context.Background(), ev("cert_failed", map[string]any{"identifier": "a.example", "error": errors.New("rate limited")}))
	_ = h.Handle(context.Background(), ev("cert_failed", map[string]any{"identifier": "b.example"}))
	_ = h.Handle(context.Background(), ev("cert_failed", map[string]any{"error": errors.New("no name")}))
	if f := certEvents.failure("a.example"); f == nil || f.Error != "rate limited" {
		t.Fatalf("a.example: %+v", f)
	}
	if f := certEvents.failure("b.example"); f == nil || f.Error == "" {
		t.Fatalf("a failure with no error value: %+v", f)
	}
	_ = h.Handle(context.Background(), ev("cert_obtained", map[string]any{"identifier": "a.example"}))
	if certEvents.failure("a.example") != nil {
		t.Fatal("a success did not clear the failure")
	}
	// A new attempt clears the last one's failure: what is on record is
	// always the latest attempt's.
	_ = h.Handle(context.Background(), ev("cert_failed", map[string]any{"identifier": "c.example", "error": errors.New("x")}))
	_ = h.Handle(context.Background(), ev("cert_obtaining", map[string]any{"identifier": "c.example"}))
	if certEvents.failure("c.example") != nil {
		t.Fatal("a new attempt kept the last attempt's failure")
	}
	if len(certEvents.byHost) != 1 {
		t.Fatalf("recorded %v", certEvents.byHost)
	}
}

func TestCertModulesRegistered(t *testing.T) {
	for _, id := range []string{CertsModuleID, CertEventsModuleID} {
		if _, err := caddy.GetModule(id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	if routes := (adminCerts{}).Routes(); len(routes) != 1 || routes[0].Pattern != CertsPath {
		t.Fatalf("admin routes = %+v", routes)
	}
	if leafNotAfter([]byte("not pem")) != (time.Time{}) || leafNotAfter([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")) != (time.Time{}) {
		t.Fatal("leafNotAfter of a file that does not parse is not zero")
	}
}

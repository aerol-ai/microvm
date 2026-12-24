package caddy

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// C25: the certificates config is written back unchanged with
// must-revalidate, so Caddy provisions its TLS app again and reads the
// renewed files; a config with no file certificates is left alone. Before
// that, the edge checks the files (caddymod's tls-pairs): a pair it would
// refuse is never sent (#1958), and a Caddy without the check reloads as
// before.
func TestReloadCertificates(t *testing.T) {
	const certs = `{"load_files":[{"certificate":"/etc/aerolvm/tls/tls.crt","key":"/etc/aerolvm/tls/tls.key"}]}`
	const mismatch = `{"error":"load_files[0] (certificate /etc/aerolvm/tls/tls.crt, key /etc/aerolvm/tls/tls.key): tls: private key does not match public key"}`
	for _, tc := range []struct {
		name         string
		getStatus    int
		getBody      string
		checkStatus  int // 0: the check is not asked
		checkBody    string
		patchStatus  int
		wantReloaded bool
		wantErr      string
		wantRefused  bool // the error is ErrCertificatePairRefused
	}{
		{name: "file certificates are checked, then reloaded", getStatus: 200, getBody: certs, checkStatus: 200, checkBody: `{"checked":1}`, patchStatus: 200, wantReloaded: true},
		{name: "a Caddy without the check reloads as before", getStatus: 200, getBody: certs, checkStatus: 404, patchStatus: 200, wantReloaded: true},
		{name: "a pair the edge would refuse is not sent", getStatus: 200, getBody: certs, checkStatus: 422, checkBody: mismatch,
			wantErr: "so they were not reloaded: load_files[0] (certificate /etc/aerolvm/tls/tls.crt, key /etc/aerolvm/tls/tls.key): tls: private key does not match public key", wantRefused: true},
		{name: "a refusal that is not JSON is shown as it came", getStatus: 200, getBody: certs, checkStatus: 422, checkBody: "no", wantErr: "were not reloaded: no", wantRefused: true},
		{name: "a check that fails sends no reload", getStatus: 200, getBody: certs, checkStatus: 500, checkBody: "boom", wantErr: "check caddy certificates failed: 500: boom"},
		{name: "no TLS app yet", getStatus: 404, getBody: `{"error":"invalid traversal path"}`},
		{name: "no certificates", getStatus: 200, getBody: "null\n"},
		{name: "an empty answer", getStatus: 200, getBody: ""},
		{name: "Caddy refuses the read", getStatus: 500, getBody: "boom", wantErr: "read caddy certificates failed: 500: boom"},
		{name: "Caddy refuses the reload", getStatus: 200, getBody: certs, checkStatus: 200, patchStatus: 400, wantErr: "reload caddy certificates failed: 400: loading new config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patched string
			var revalidate string
			var checked string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tlsPairsPath && r.Method == http.MethodPost {
					b, _ := io.ReadAll(r.Body)
					checked = string(b)
					w.WriteHeader(tc.checkStatus)
					_, _ = io.WriteString(w, tc.checkBody)
					return
				}
				if r.URL.Path != "/config/apps/tls/certificates" {
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
				switch r.Method {
				case http.MethodGet:
					w.WriteHeader(tc.getStatus)
					_, _ = io.WriteString(w, tc.getBody)
				case http.MethodPatch:
					b, _ := io.ReadAll(r.Body)
					patched, revalidate = string(b), r.Header.Get("Cache-Control")
					w.WriteHeader(tc.patchStatus)
					if tc.patchStatus >= 400 {
						_, _ = io.WriteString(w, "loading new config: tls: open /etc/aerolvm/tls/tls.crt: no such file")
					}
				}
			}))
			defer srv.Close()
			c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, CaddyServerID: "srv0", HTTPClientTimeout: 5 * time.Second})
			reloaded, err := c.ReloadCertificates(context.Background())
			if tc.checkStatus != 0 && checked != certs {
				t.Fatalf("the check got %q, want the certificates config", checked)
			}
			if tc.checkStatus == 0 && checked != "" {
				t.Fatal("a config with nothing to reload was checked")
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || reloaded {
					t.Fatalf("= %v %v, want the error %q", reloaded, err, tc.wantErr)
				}
				if errors.Is(err, ErrCertificatePairRefused) != tc.wantRefused {
					t.Fatalf("errors.Is(%v, ErrCertificatePairRefused) = %v, want %v", err, !tc.wantRefused, tc.wantRefused)
				}
				if tc.patchStatus == 0 && patched != "" {
					t.Fatal("the reload was sent after the check failed")
				}
				return
			}
			if err != nil || reloaded != tc.wantReloaded {
				t.Fatalf("= %v %v, want %v", reloaded, err, tc.wantReloaded)
			}
			if tc.wantReloaded && (patched != certs || revalidate != "must-revalidate") {
				t.Fatalf("patched %q with Cache-Control %q", patched, revalidate)
			}
			if !tc.wantReloaded && patched != "" {
				t.Fatal("a config with nothing to reload was written")
			}
		})
	}
}

func TestReloadCertificatesUnreachable(t *testing.T) {
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: "http://127.0.0.1:1", HTTPClientTimeout: time.Second})
	if _, err := c.ReloadCertificates(context.Background()); err == nil || !strings.Contains(err.Error(), "read caddy certificates") {
		t.Fatalf("err = %v", err)
	}
}

// Transport failures at each step are errors, never a silent "reloaded".
func TestReloadCertificatesTransportFailures(t *testing.T) {
	bad := New(config.Config{EnableCaddy: true, CaddyAdminURL: "http://bad host", HTTPClientTimeout: time.Second})
	if _, err := bad.ReloadCertificates(context.Background()); err == nil {
		t.Fatal("a malformed admin URL was accepted")
	}
	hijack := func(w http.ResponseWriter, partial string) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = buf.WriteString(partial)
		_ = buf.Flush()
		_ = conn.Close()
	}
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{name: "the body is cut off", h: func(w http.ResponseWriter, r *http.Request) {
			hijack(w, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"load_files\"")
		}, want: "read caddy certificates"},
		{name: "the check connection drops", h: func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, `{"load_files":[]}`)
				return
			}
			hijack(w, "")
		}, want: "check caddy certificates"},
		{name: "the reload connection drops", h: func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				_, _ = io.WriteString(w, `{"load_files":[]}`)
			case http.MethodPost:
				_, _ = io.WriteString(w, `{"checked":0}`)
			default:
				hijack(w, "")
			}
		}, want: "reload caddy certificates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.h)
			defer srv.Close()
			c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, HTTPClientTimeout: 5 * time.Second})
			if ok, err := c.ReloadCertificates(context.Background()); err == nil || ok || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("= %v %v, want an error naming %q", ok, err, tc.want)
			}
		})
	}
}

// Review of #1981, P3-1: Caddy loads its certificate files again on every
// config change, so with a bad pair in the Secret any edge config write
// fails, not only the reload. Such a 5xx comes back as
// ErrEdgeCertificateFiles with Caddy's reason; any other answer reaches the
// caller as it came, body and all.
func TestEdgeConfigWritesNameTheCertificateFiles(t *testing.T) {
	const mismatch = `{"error":"provision tls: loading certificates: tls: private key does not match public key"}`
	const noNames = `{"error":"provision tls: caching unmanaged certificate: certificate has no names"}`
	const automate = `{"error":"provision tls: loading certificates with 'automate' requires array of strings, got: string"}`
	long := `{"error":"boom ` + strings.Repeat("x", 3*caddyErrDetailMax) + `"}`
	for _, tc := range []struct {
		name, method string
		status       int
		body         string
		wantFiles    string // the reason in an ErrEdgeCertificateFiles; "" = passed through
	}{
		{"a route write after a bad renewal", http.MethodPut, 500, mismatch, "provision tls: loading certificates: tls: private key does not match public key"},
		{"a patch, certificate with no names", http.MethodPatch, 500, noNames, "certificate has no names"},
		{"a delete", http.MethodDelete, 500, mismatch, "private key does not match public key"},
		{"another 500, longer than the part read", http.MethodPut, 500, long, ""},
		{"a 400 is the caller's", http.MethodPut, 400, mismatch, ""},
		{"a read is the caller's", http.MethodGet, 500, mismatch, ""},
		{"a config error, not a file", http.MethodPost, 500, automate, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, HTTPClientTimeout: 5 * time.Second})
			req, _ := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+"/config/apps/http/servers/srv0/routes/0", strings.NewReader("{}"))
			resp, err := c.do(req)
			if tc.wantFiles != "" {
				if !errors.Is(err, ErrEdgeCertificateFiles) || !strings.Contains(err.Error(), tc.wantFiles) || resp != nil {
					t.Fatalf("= %v, %v; want ErrEdgeCertificateFiles with %q", resp, err, tc.wantFiles)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.status || string(got) != tc.body {
				t.Fatalf("= %d %d bytes, want %d and the body as it came (%d bytes)", resp.StatusCode, len(got), tc.status, len(tc.body))
			}
		})
	}

	// The same through the callers: a write that keeps Caddy's reason, the
	// batch's one load, and the reload racing a key change (P3-2).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/config/":
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"routes":[]}}}}}`)
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"load_files":[{"certificate":"/c","key":"/k"}]}`)
		case r.URL.Path == tlsPairsPath:
			_, _ = io.WriteString(w, `{"checked":1}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, mismatch)
		}
	}))
	defer srv.Close()
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, CaddyServerID: "srv0", HTTPClientTimeout: 5 * time.Second})
	ctx := context.Background()
	_, _, err := c.sendJSONDetail(ctx, http.MethodPut, srv.URL+"/config/apps/http/servers/srv0/routes/0", []byte("{}"))
	if !errors.Is(err, ErrEdgeCertificateFiles) {
		t.Fatalf("a route write: %v", err)
	}
	err = c.Batch(ctx, func() error {
		_, err := c.sendJSON(ctx, http.MethodPost, srv.URL+"/config/apps/http/servers/srv0/routes", []byte(`{"@id":"x"}`))
		return err
	})
	if !errors.Is(err, ErrEdgeCertificateFiles) || !strings.Contains(err.Error(), "load batched caddy config failed: 500") {
		t.Fatalf("the batch's load: %v", err)
	}
	if ok, err := c.ReloadCertificates(ctx); ok || !errors.Is(err, ErrEdgeCertificateFiles) || errors.Is(err, ErrCertificatePairRefused) {
		t.Fatalf("a reload after the check passed and the key changed: %v %v", ok, err)
	}
	if err := caddyErr("x", 500, "boom"); errors.Is(err, ErrEdgeCertificateFiles) || err.Error() != "x failed: 500: boom" {
		t.Fatalf("caddyErr on another error: %v", err)
	}
}

// The check's path is the plugin's PairsPath, read from its source: the
// plugin is its own Go module, so this one cannot import it.
func TestTLSPairsPathMatchesPlugin(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "caddymod", "tlspairs.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got string
	ast.Inspect(file, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok && len(vs.Names) == 1 && vs.Names[0].Name == "PairsPath" {
			if lit, ok := vs.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				got, _ = strconv.Unquote(lit.Value)
			}
		}
		return true
	})
	if got != tlsPairsPath {
		t.Fatalf("plugin PairsPath = %q, want %q", got, tlsPairsPath)
	}
}

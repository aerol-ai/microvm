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

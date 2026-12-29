package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The route and handler names are the plugin's (caddymod/certs.go), read
// from its source since it is its own Go module.
func TestCustomDomainCertsMatchThePlugin(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "caddymod", "certs.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok && len(vs.Names) == 1 && len(vs.Values) == 1 {
			if lit, ok := vs.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				got[vs.Names[0].Name], _ = strconv.Unquote(lit.Value)
			}
		}
		return true
	})
	if got["CertsPath"] != customDomainCertsPath || got["CertEventsName"] != certEventsHandler {
		t.Fatalf("plugin CertsPath %q, CertEventsName %q; want %q, %q", got["CertsPath"], got["CertEventsName"], customDomainCertsPath, certEventsHandler)
	}
}

func certsClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	return New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: 5 * time.Second})
}

func TestCustomDomainCert(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		want    CustomDomainCert
		wantErr string
		noPlug  bool
	}{
		{"stored", 200, `{"host":"a.example","stored":true,"issuer":"acme-v02","not_after":"2027-03-01T00:00:00Z"}`,
			CustomDomainCert{Stored: true, Issuer: "acme-v02", NotAfter: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}, "", false},
		{"failed", 200, `{"host":"a.example","stored":false,"failure":{"error":"no such host","at":"2026-12-01T10:00:00Z"}}`,
			CustomDomainCert{Failure: &CustomDomainCertFailure{Error: "no such host", At: at}}, "", false},
		{"nothing yet", 200, `{"host":"a.example","stored":false}`, CustomDomainCert{}, "", false},
		{"no plugin", 404, `404 page not found`, CustomDomainCert{}, "", true},
		{"storage down", 502, `{"error":"s3: timeout"}`, CustomDomainCert{}, "502: s3: timeout", false},
		{"not json", 200, `<html>`, CustomDomainCert{}, "decode", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotURL string
			c := certsClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotURL = r.Method + " " + r.URL.RequestURI()
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			got, err := c.CustomDomainCert(context.Background(), "a.example")
			if gotURL != "GET /aerolvm/certs?host=a.example" {
				t.Fatalf("asked %q", gotURL)
			}
			switch {
			case tc.noPlug:
				if !errors.Is(err, ErrNoCertsPlugin) {
					t.Fatalf("err = %v, want ErrNoCertsPlugin", err)
				}
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			case err != nil:
				t.Fatal(err)
			case !reflect.DeepEqual(got, tc.want):
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestDeleteCustomDomainCert(t *testing.T) {
	var gotURL string
	c := certsClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.Method + " " + r.URL.RequestURI()
		_, _ = io.WriteString(w, `{"host":"a.example","stored":false,"deleted":3}`)
	})
	n, err := c.DeleteCustomDomainCert(context.Background(), "a.example")
	if err != nil || n != 3 || gotURL != "DELETE /aerolvm/certs?host=a.example" {
		t.Fatalf("deleted %d, %v, asked %q", n, err, gotURL)
	}

	// A disabled client, a Caddy that does not answer.
	off := New(config.Config{})
	if _, err := off.DeleteCustomDomainCert(context.Background(), "a.example"); !errors.Is(err, ErrNoCertsPlugin) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := off.CustomDomainCert(context.Background(), "a.example"); !errors.Is(err, ErrNoCertsPlugin) {
		t.Fatalf("disabled: %v", err)
	}
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	gone := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: time.Second})
	if _, err := gone.DeleteCustomDomainCert(context.Background(), "a.example"); err == nil || errors.Is(err, ErrNoCertsPlugin) {
		t.Fatalf("unreachable: %v", err)
	}
}

// EnsureCertEvents adds one subscription for the plugin's recorder,
// whatever the events app looks like, and writes nothing when it is
// there or when Caddy lacks the plugin.
func TestEnsureCertEvents(t *testing.T) {
	ours := map[string]any{
		"events":   []any{"cert_obtaining", "cert_obtained", "cert_failed"},
		"handlers": []any{map[string]any{"handler": certEventsHandler}},
	}
	other := map[string]any{"events": []any{"started"}, "handlers": []any{map[string]any{"handler": "exec"}}}
	base := func(events any) map[string]any {
		apps := map[string]any{"http": map[string]any{"servers": map[string]any{}}}
		if events != nil {
			apps["events"] = events
		}
		return map[string]any{"apps": apps}
	}
	for _, tc := range []struct {
		name       string
		config     map[string]any
		plugin     bool
		wantEvents any
		wantWrites int
		wantErr    error
	}{
		{"no events app", base(nil), true, map[string]any{"subscriptions": []any{ours}}, 1, nil},
		{"events app, no subscriptions", base(map[string]any{}), true, map[string]any{"subscriptions": []any{ours}}, 1, nil},
		{"another subscription", base(map[string]any{"subscriptions": []any{other}}), true, map[string]any{"subscriptions": []any{other, ours}}, 1, nil},
		{"there already", base(map[string]any{"subscriptions": []any{other, ours}}), true, map[string]any{"subscriptions": []any{other, ours}}, 0, nil},
		{"no plugin", base(nil), false, nil, 0, ErrNoCertsPlugin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			emu := NewCaddyConfigEmulator(tc.config)
			var mu sync.Mutex
			writes := 0
			c := certsClient(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.Path == customDomainCertsPath {
					if !tc.plugin {
						http.NotFound(w, r)
						return
					}
					http.Error(w, `{"error":"host is required"}`, http.StatusBadRequest)
					return
				}
				if r.Method != http.MethodGet {
					writes++
				}
				resp, _ := emu.RoundTrip(r)
				w.WriteHeader(resp.StatusCode)
				_, _ = io.Copy(w, resp.Body)
			})
			for range 2 { // the second call finds it and writes nothing
				if err := c.EnsureCertEvents(context.Background()); !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if writes != tc.wantWrites {
				t.Fatalf("%d writes, want %d", writes, tc.wantWrites)
			}
			raw, _ := json.Marshal(tc.config)
			var cfg map[string]any
			_ = json.Unmarshal(raw, &cfg)
			got := cfg["apps"].(map[string]any)["events"]
			want, _ := json.Marshal(tc.wantEvents)
			var wantV any
			_ = json.Unmarshal(want, &wantV)
			if !reflect.DeepEqual(got, wantV) {
				t.Fatalf("events app = %v, want %v", got, wantV)
			}
		})
	}
}

func TestEnsureCertEventsErrors(t *testing.T) {
	if err := New(config.Config{}).EnsureCertEvents(context.Background()); err != nil {
		t.Fatalf("disabled: %v", err)
	}
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{"config read fails", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}, "500"},
		{"events app not an object", func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `[1]`)
		}, "decode the events app"},
		{"plugin check fails", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == customDomainCertsPath {
				http.Error(w, "boom", http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `null`)
		}, "503"},
		{"write refused", func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == customDomainCertsPath:
				http.Error(w, "host is required", http.StatusBadRequest)
			case r.Method == http.MethodGet:
				_, _ = io.WriteString(w, `null`)
			default:
				http.Error(w, `{"error":"unknown module: events.handlers.aerolvm_cert_events"}`, http.StatusBadRequest)
			}
		}, "install the certificate event subscription failed: 400: unknown module"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := certsClient(t, tc.h).EnsureCertEvents(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	gone := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: time.Second})
	if err := gone.certsPluginLoaded(context.Background()); err == nil {
		t.Fatal("unreachable: no error")
	}
}

// Transport failures on the certificate route and the events app are
// errors, never a silent "nothing stored" or "subscribed" (#127, #132).
func TestCustomDomainCertTransportFailures(t *testing.T) {
	ctx := context.Background()
	bad := New(config.Config{EnableCaddy: true, CaddyAdminURL: "http://bad host", HTTPClientTimeout: time.Second})
	if _, err := bad.CustomDomainCert(ctx, "a.example"); err == nil {
		t.Fatal("CustomDomainCert: a malformed admin URL was accepted")
	}
	if err := bad.EnsureCertEvents(ctx); err == nil {
		t.Fatal("EnsureCertEvents: a malformed admin URL was accepted")
	}
	if err := bad.certsPluginLoaded(ctx); err == nil {
		t.Fatal("certsPluginLoaded: a malformed admin URL was accepted")
	}
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	gone := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: time.Second})
	if err := gone.EnsureCertEvents(ctx); err == nil || !strings.Contains(err.Error(), "get /config/apps/events") {
		t.Fatalf("EnsureCertEvents, Caddy down = %v, want the events read error", err)
	}

	// hangUp writes partial (a status line and a body shorter than its
	// Content-Length, or nothing) and closes the connection.
	hangUp := func(w http.ResponseWriter, partial string) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = buf.WriteString(partial)
		_ = buf.Flush()
		_ = conn.Close()
	}
	const cutShort = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"
	cert := func(c *Client) error { _, err := c.CustomDomainCert(ctx, "a.example"); return err }
	events := func(c *Client) error { return c.EnsureCertEvents(ctx) }
	for _, tc := range []struct {
		name string
		call func(*Client) error
		h    http.HandlerFunc
		want string
	}{
		{"the certificate answer is cut off", cert, func(w http.ResponseWriter, r *http.Request) { hangUp(w, cutShort) }, "read /aerolvm/certs"},
		{"the events app answer is cut off", events, func(w http.ResponseWriter, r *http.Request) { hangUp(w, cutShort) }, "read /config/apps/events"},
		{"the subscription write drops", events, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == customDomainCertsPath:
				http.Error(w, `{"error":"host is required"}`, http.StatusBadRequest)
			case r.Method == http.MethodGet:
				_, _ = io.WriteString(w, `null`)
			default:
				hangUp(w, "")
			}
		}, "PUT "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(certsClient(t, tc.h)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

// Caddy answers a read under a missing key with 404 or 400: there is no
// events app yet, and the subscription goes in with one PUT of the app.
func TestEnsureCertEventsWithoutEventsApp(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusBadRequest} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var mu sync.Mutex
			var writes []string
			c := certsClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == customDomainCertsPath:
					http.Error(w, `{"error":"host is required"}`, http.StatusBadRequest)
				case r.Method == http.MethodGet:
					http.Error(w, `{"error":"invalid traversal path"}`, status)
				default:
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					writes = append(writes, r.Method+" "+r.URL.Path+" "+string(body))
					mu.Unlock()
				}
			})
			if err := c.EnsureCertEvents(context.Background()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(writes) != 1 || !strings.HasPrefix(writes[0], `PUT /config/apps/events {"subscriptions":[`) || !strings.Contains(writes[0], certEventsHandler) {
				t.Fatalf("writes %q, want one PUT of the events app with the subscription", writes)
			}
		})
	}
}

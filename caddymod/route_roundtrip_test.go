package caddymod

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/map"
)

// jsonEqual is pkg/caddy's sameJSON: the same JSON value, whatever the
// key order.
func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// sandboxd reads the owner route back from Caddy at every boot and rewrites
// it only when it differs from the one it would write (pkg/caddy
// RefreshStaticSandboxRoute). That compare must hold against Caddy's own
// encoding, or every boot would reload Caddy for nothing. Here a real Caddy
// loads the route sandboxd writes, in both lookup forms
// (testdata/static_sandbox_routes.json, which pkg/caddy
// TestStaticSandboxRouteFixture keeps equal to its route), and both a read
// after the load and a read after a PATCH of the same route give it back
// unchanged.
func TestOwnerRouteSurvivesCaddysRoundTrip(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	raw, err := os.ReadFile(filepath.Join("testdata", "static_sandbox_routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var forms map[string]json.RawMessage
	if err := json.Unmarshal(raw, &forms); err != nil {
		t.Fatal(err)
	}
	if len(forms) != 2 {
		t.Fatalf("fixture forms = %d, want plugin and stock", len(forms))
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for form, route := range forms {
		t.Run(form, func(t *testing.T) {
			adminAddr, httpAddr := freeAddr(t), freeAddr(t)
			cfg := fmt.Sprintf(`{"admin":{"listen":%q,"config":{"persist":false}},
				"apps":{"http":{"servers":{"srv0":{"listen":[%q],"automatic_https":{"disable":true},"routes":[%s]}}}}}`,
				adminAddr, httpAddr, route)
			if err := caddy.Load([]byte(cfg), true); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = caddy.Stop() })
			byID := "http://" + adminAddr + "/id/sandbox-ingress-proxy"
			read := func() []byte {
				t.Helper()
				resp, err := client.Get(byID)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET %s: %d %s", byID, resp.StatusCode, body)
				}
				return body
			}
			if got := read(); !jsonEqual(got, route) {
				t.Fatalf("after load, Caddy gives back\n%s\nwant\n%s", got, route)
			}
			req, _ := http.NewRequest(http.MethodPatch, byID, bytes.NewReader(route))
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("PATCH %s: %d %s", byID, resp.StatusCode, body)
			}
			if got := read(); !jsonEqual(got, route) {
				t.Fatalf("after a PATCH, Caddy gives back\n%s\nwant\n%s", got, route)
			}
		})
	}
}

package aerolapi

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// connectProxy is an HTTP CONNECT proxy on loopback that records each
// tunnel it opens.
func connectProxy(t *testing.T) (addr string, seen func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var targets []string
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				mu.Lock()
				targets = append(targets, req.Host)
				mu.Unlock()
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			})
		}
	})
	return ln.Addr().String(), func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), targets...) }
}

// #2128: the operator reaches a remote cell's API through the proxy the
// environment names (HTTPS_PROXY, NO_PROXY), by choice: a client trusted
// by a CA bundle (TrustOnly) and one on the system roots both take it,
// with TLS end to end in the tunnel. With no proxy named, calls go direct.
func TestCallsTakeTheEnvironmentsProxy(t *testing.T) {
	if reflect.ValueOf(apiProxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("the operator's calls do not take the environment's proxy")
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	cell := httptest.NewTLSServer(ok)
	defer cell.Close()
	target := strings.TrimPrefix(cell.URL, "https://")
	proxy, seen := connectProxy(t)
	for _, tc := range []struct {
		name    string
		proxied bool
	}{
		{name: "a proxy named for the API", proxied: true},
		{name: "no proxy for the API (NO_PROXY)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := apiProxy
			var asked []string
			apiProxy = func(r *http.Request) (*url.URL, error) {
				asked = append(asked, r.URL.Host)
				if !tc.proxied {
					return nil, nil
				}
				return url.Parse("http://" + proxy)
			}
			t.Cleanup(func() { apiProxy = old })
			before := len(seen())
			c := New(cell.URL, "tok")
			c.TrustOnly(certPEM(cell))
			if !c.Ready(context.Background()) {
				t.Fatal("the call did not get through")
			}
			if len(asked) == 0 || asked[0] != target {
				t.Fatalf("the proxy was asked for %v, want %s", asked, target)
			}
			tunnels := seen()[before:]
			if tc.proxied && (len(tunnels) != 1 || tunnels[0] != target) {
				t.Fatalf("tunnels %v, want one to %s", tunnels, target)
			}
			if !tc.proxied && len(tunnels) != 0 {
				t.Fatalf("a call with no proxy went through one: %v", tunnels)
			}
			// The client on the system roots takes the same proxy: it
			// fails on the test CA, after asking for it.
			asked = nil
			if New(cell.URL, "tok").Ready(context.Background()) {
				t.Fatal("the test CA is trusted without its bundle")
			}
			if len(asked) == 0 {
				t.Fatal("the system-roots client asked for no proxy")
			}
		})
	}
}

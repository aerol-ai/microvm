package toolboxhttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestEveryCallGetsItsOwnConnection: no connection is pooled between calls,
// so none can carry a call to the next sandbox that takes the address.
func TestEveryCallGetsItsOwnConnection(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Connection") != "close" {
			t.Errorf("a plain call did not ask to close its connection: %q", r.Header.Get("Connection"))
		}
		_, _ = io.WriteString(w, "ok")
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	c := Client(5 * time.Second)
	for i := 0; i < 5; i++ {
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if n := conns.Load(); n != 5 {
		t.Fatalf("5 calls used %d connections", n)
	}
}

// TestUpgradeStillWorks: a WebSocket-style upgrade is not marked
// "Connection: close" and gets its 101.
func TestUpgradeStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Connection"), "upgrade") {
			http.Error(w, "connection header "+r.Header.Get("Connection"), http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello")
		_ = rw.Flush()
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := Transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", resp.StatusCode)
	}
	line, _ := bufio.NewReader(resp.Body.(io.Reader)).ReadString('o')
	if line != "hello" {
		t.Fatalf("upgraded stream = %q", line)
	}
}

// proxyHelperEnv makes the test binary run TestTransportIgnoresProxyEnvironmentHelper.
const proxyHelperEnv = "AEROL_TOOLBOXHTTP_PROXY_HELPER"

// proxyEnv names a proxy in every variable Go reads, and lifts the
// exceptions that would turn it off.
var proxyEnv = []string{
	"HTTP_PROXY=http://proxy.invalid:3128",
	"http_proxy=http://proxy.invalid:3128",
	"HTTPS_PROXY=http://proxy.invalid:3128",
	"https_proxy=http://proxy.invalid:3128",
	"NO_PROXY=",
	"no_proxy=",
	"REQUEST_METHOD=",
}

// TestTransportIgnoresProxyEnvironment: a toolbox call goes to the address
// it names, even when sandboxd's environment names a proxy. The call runs
// in a child process started with that environment, because Go reads the
// proxy variables once per process: by now another test may have read them.
func TestTransportIgnoresProxyEnvironment(t *testing.T) {
	for name, tr := range map[string]*http.Transport{"Transport": Transport, "ProxyTransport": ProxyTransport} {
		if tr.Proxy != nil {
			t.Errorf("%s has a Proxy function", name)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTransportIgnoresProxyEnvironmentHelper$", "-test.count=1", "-test.v")
	cmd.Env = append(append(os.Environ(), proxyHelperEnv+"=1"), proxyEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("with a proxy in the environment: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestTransportIgnoresProxyEnvironmentHelper") {
		t.Fatalf("the helper did not run:\n%s", out)
	}
}

// TestTransportIgnoresProxyEnvironmentHelper sends one call through each
// transport and records where it dials. Nothing leaves the process: the
// dial fails on purpose.
func TestTransportIgnoresProxyEnvironmentHelper(t *testing.T) {
	if os.Getenv(proxyHelperEnv) == "" {
		t.Skip("helper process only")
	}
	if os.Getenv("HTTP_PROXY") == "" {
		t.Fatal("the helper runs without HTTP_PROXY")
	}
	for name, base := range map[string]*http.Transport{"Transport": Transport, "ProxyTransport": ProxyTransport} {
		tr := base.Clone()
		var mu sync.Mutex
		var dialed []string
		tr.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return nil, errors.New("no dial in this test")
		}
		req, err := http.NewRequest(http.MethodGet, "http://10.0.0.2:2280/probe", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := tr.RoundTrip(req); err == nil {
			resp.Body.Close()
		}
		mu.Lock()
		got := strings.Join(dialed, ",")
		mu.Unlock()
		if got != "10.0.0.2:2280" {
			t.Errorf("%s: a call to 10.0.0.2:2280 dialed %q", name, got)
		}
	}
}

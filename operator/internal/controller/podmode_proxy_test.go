package controller

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The names the join service is reached at in these tests. They do not
// resolve: only the stand-in proxy (caProxy) and the swapped caFetchDial
// know where they lead, so no fetch goes anywhere by itself.
const (
	testJoinHost     = "join.cell.test"
	testStrangerHost = "stranger.cell.test"
)

// caFetchServers starts a join service that serves the cell's CA with a
// cell node's certificate, and a stranger that serves the same answer
// with httptest's own certificate. It returns their addresses and the
// CA's hash pin.
func caFetchServers(t *testing.T) (cell, stranger, hash string) {
	t.Helper()
	caCert, caKey, ca, hash := testCAWithKey(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != clusterInfoPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(signInfo(t, testJoinToken, clusterInfo{CACert: string(ca), ClusterID: "cell-1", Version: "v0.7.7"}))
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{nodeServerCert(t, caCert, caKey, clusterNodeName)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	other := httptest.NewTLSServer(handler)
	t.Cleanup(other.Close)
	return srv.Listener.Addr().String(), other.Listener.Addr().String(), hash
}

// caProxy is an HTTP CONNECT proxy on loopback. It opens a tunnel only to
// a host:port in routes, to the address routes gives, and records each
// tunnel asked for.
func caProxy(t *testing.T, routes map[string]string) (addr string, seen func() []string) {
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
				to := routes[req.Host]
				var up net.Conn
				if to != "" {
					up, err = net.Dial("tcp", to)
				}
				if to == "" || err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			})
		}
	})
	return ln.Addr().String(), func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(targets) }
}

// dialVia is a caFetchDial that dials the proxy at proxy as it is, and
// any other address only through direct, recording each such dial. An
// address in neither is refused.
func dialVia(proxy string, direct map[string]string, record func(string)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == proxy {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		record(addr)
		to, ok := direct[addr]
		if !ok {
			return nil, fmt.Errorf("a direct dial to %s, which only the proxy reaches", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, to)
	}
}

// #2128: in pod mode the operator reads a remote cell's CA from its join
// service through the proxy the environment names, as its API calls go
// (aerolapi's apiProxy). The join service here is reachable only through
// the stand-in proxy. TLS runs end to end inside the tunnel: the fetch
// still checks the far end's certificate (servedByCellNode), and refuses
// a server that is no cell node. With no proxy named for the join URL
// (NO_PROXY), the fetch dials it directly and opens no tunnel.
func TestFetchClusterCATakesItsProxy(t *testing.T) {
	if reflect.ValueOf(caFetchProxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("the CA fetch does not take the environment's proxy")
	}
	cell, stranger, hash := caFetchServers(t)
	join, strange := testJoinHost+":443", testStrangerHost+":443"
	proxy, seen := caProxy(t, map[string]string{join: cell, strange: stranger})
	for _, tc := range []struct {
		name    string
		host    string
		proxied bool
		direct  map[string]string
		want    string // in the error; "" for the CA
	}{
		{name: "a proxy for the join service", host: testJoinHost, proxied: true},
		{name: "a server that is no cell node, through the proxy", host: testStrangerHost, proxied: true, want: "not a cell node's"},
		{name: "no proxy for the join service (NO_PROXY)", host: testJoinHost, direct: map[string]string{join: cell}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldProxy, oldDial := caFetchProxy, caFetchDial
			t.Cleanup(func() { caFetchProxy, caFetchDial = oldProxy, oldDial })
			var mu sync.Mutex
			var asked, dialed []string
			caFetchProxy = func(r *http.Request) (*url.URL, error) {
				mu.Lock()
				asked = append(asked, r.URL.Host)
				mu.Unlock()
				if !tc.proxied {
					return nil, nil
				}
				return url.Parse("http://" + proxy)
			}
			caFetchDial = dialVia(proxy, tc.direct, func(a string) { mu.Lock(); dialed = append(dialed, a); mu.Unlock() })
			before := len(seen())
			ca, err := FetchClusterCA(context.Background(), "https://"+tc.host, testJoinToken, hash)
			switch {
			case tc.want == "" && (err != nil || len(ca) == 0):
				t.Fatalf("FetchClusterCA = %v, want the cell's CA", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("FetchClusterCA = %v, want an error naming %q", err, tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(asked, []string{tc.host}) {
				t.Errorf("the proxy was asked for %v, want [%s]", asked, tc.host)
			}
			tunnels, wantTunnels, wantDialed := seen()[before:], []string{tc.host + ":443"}, []string(nil)
			if !tc.proxied {
				wantTunnels, wantDialed = nil, []string{tc.host + ":443"}
			}
			if !slices.Equal(tunnels, wantTunnels) || !slices.Equal(dialed, wantDialed) {
				t.Errorf("tunnels %v and direct dials %v, want %v and %v", tunnels, dialed, wantTunnels, wantDialed)
			}
		})
	}
}

// caFetchChildEnv marks a run of this test binary that does one fetch for
// TestFetchClusterCAHonorsTheProxyEnvironment.
const caFetchChildEnv = "AEROLVM_TEST_CAFETCH_CHILD"

// #2128: the real caFetchProxy, http.ProxyFromEnvironment, honors
// HTTPS_PROXY and NO_PROXY. It reads them once per process, so each case
// runs this test's binary again with them set from the start, and the
// child fetches with the operator's own caFetchProxy. The child dials the
// join service directly only through dialVia, which reports each such
// dial on its output.
func TestFetchClusterCAHonorsTheProxyEnvironment(t *testing.T) {
	if os.Getenv(caFetchChildEnv) != "" {
		caFetchChild(t)
		return
	}
	cell, _, hash := caFetchServers(t)
	join := testJoinHost + ":443"
	proxy, seen := caProxy(t, map[string]string{join: cell})
	for _, tc := range []struct {
		name    string
		noProxy string
		proxied bool
	}{
		{name: "HTTPS_PROXY names a proxy", proxied: true},
		{name: "NO_PROXY names the join service's domain", noProxy: ".cell.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFetchClusterCAHonorsTheProxyEnvironment$", "-test.count=1")
			cmd.Env = append(withoutProxyEnv(os.Environ()), caFetchChildEnv+"=1",
				"HTTPS_PROXY=http://"+proxy, "NO_PROXY="+tc.noProxy,
				"AEROLVM_TEST_CAFETCH_DIRECT="+cell, "AEROLVM_TEST_CAFETCH_HASH="+hash)
			before := len(seen())
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "fetched the cell's CA") {
				t.Fatalf("the child: %v\n%s", err, out)
			}
			tunnels, direct := seen()[before:], strings.Contains(string(out), "direct dial to "+join)
			if tc.proxied && (!slices.Equal(tunnels, []string{join}) || direct) {
				t.Fatalf("tunnels %v, direct dial %v: want one tunnel to %s and no direct dial\n%s", tunnels, direct, join, out)
			}
			if !tc.proxied && (len(tunnels) != 0 || !direct) {
				t.Fatalf("tunnels %v, direct dial %v: want no tunnel and a direct dial\n%s", tunnels, direct, out)
			}
		})
	}
}

// caFetchChild is the child's side: one fetch with the operator's own
// caFetchProxy, and dialVia to reach the join service directly.
func caFetchChild(t *testing.T) {
	proxy, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil {
		t.Fatal(err)
	}
	caFetchDial = dialVia(proxy.Host, map[string]string{testJoinHost + ":443": os.Getenv("AEROLVM_TEST_CAFETCH_DIRECT")},
		func(a string) { fmt.Println("direct dial to " + a) })
	if _, err := FetchClusterCA(context.Background(), "https://"+testJoinHost, testJoinToken, os.Getenv("AEROLVM_TEST_CAFETCH_HASH")); err != nil {
		t.Fatal(err)
	}
	fmt.Println("fetched the cell's CA")
}

// withoutProxyEnv is env without the variables http.ProxyFromEnvironment
// reads, in either case, so the child sees only the ones a case sets.
func withoutProxyEnv(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUEST_METHOD":
			return true
		}
		return false
	})
}

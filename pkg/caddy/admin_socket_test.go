package caddy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// adminSocketDir is a folder for an admin socket: a socket path must fit in
// sun_path (104 bytes on macOS), and t.TempDir's often does not.
func adminSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "cadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// serveOnSocket serves h on a new socket and returns its path.
func serveOnSocket(t *testing.T, h http.Handler) string {
	t.Helper()
	sock := filepath.Join(adminSocketDir(t), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func adminTestConfig(adminURL string) config.Config {
	return config.Config{EnableCaddy: true, CaddyAdminURL: adminURL, CaddyServerID: "srv0", Domain: "d.test",
		L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: 5 * time.Second}
}

// The admin API on a unix socket does exactly what it does on TCP: the same
// calls give the same config, the batch is still one /load, and nothing
// else changes. The socket client's base URL names localhost:80, where
// nothing listens, so a request that went over TCP would fail.
func TestAdminAPIOverUnixSocket(t *testing.T) {
	for _, transport := range []string{"tcp", "unix"} {
		t.Run(transport, func(t *testing.T) {
			f := newFullCaddyFake(t, dynamicConfig)
			adminURL := ""
			if transport == "tcp" {
				srv := httptest.NewServer(f.handler())
				t.Cleanup(srv.Close)
				adminURL = srv.URL
			} else {
				adminURL = "unix://" + serveOnSocket(t, f.handler())
			}
			c := New(adminTestConfig(adminURL))
			ctx := context.Background()
			if err := c.Ping(ctx); err != nil {
				t.Fatalf("ping: %v", err)
			}
			var removed int
			if err := c.Batch(ctx, func() error {
				if err := c.EnsureStaticSandboxRoute(ctx, testSpec); err != nil {
					return err
				}
				var err error
				removed, err = c.PruneDynamicRoutes(ctx)
				return err
			}); err != nil {
				t.Fatalf("batch: %v", err)
			}
			if loads, writes := f.counts(); loads != 1 || writes != 0 || removed != 7 {
				t.Fatalf("loads=%d writes=%d removed=%d, want one load, no other write, 7 removed", loads, writes, removed)
			}
			// A write outside a batch goes straight to the admin API.
			if err := c.EnsureStaticIngressRoutes(ctx, testSpec); err != nil {
				t.Fatalf("direct write: %v", err)
			}
			if _, writes := f.counts(); writes == 0 {
				t.Fatal("the direct write never reached the admin API")
			}
			if got := strings.Join(f.ids(t, "/apps/http/servers/srv0/routes"), ","); got != StaticSandboxRouteID+",api," {
				t.Fatalf("http routes = %q", got)
			}
		})
	}
}

// A socket that is not there yet (Caddy restarting) is a transient admin
// error, as a refused TCP connection is, so callers retry it soon.
func TestAdminSocketMissingIsTransient(t *testing.T) {
	c := New(adminTestConfig("unix://" + filepath.Join(adminSocketDir(t), "gone.sock")))
	err := c.Ping(context.Background())
	if err == nil || !IsTransientAdminError(err) {
		t.Fatalf("ping on a missing socket = %v, want a transient admin error", err)
	}
}

func TestNewAdminBaseURL(t *testing.T) {
	for _, tc := range []struct{ adminURL, want string }{
		{"http://127.0.0.1:2019/", "http://127.0.0.1:2019"},
		{"unix:///run/caddy/admin.sock", adminSocketBaseURL},
		// Load refuses this one; built by hand it is kept as written and
		// fails on first use rather than dialing anything else.
		{"unix://run/caddy/admin.sock", "unix://run/caddy/admin.sock"},
	} {
		if got := New(adminTestConfig(tc.adminURL)).baseURL; got != tc.want {
			t.Fatalf("New(%q).baseURL = %q, want %q", tc.adminURL, got, tc.want)
		}
	}
}

func TestAdminTransportDialsTheSocket(t *testing.T) {
	tcp, ok := adminTransport("").(*http.Transport)
	if !ok || !tcp.DisableKeepAlives || tcp.Proxy == nil {
		t.Fatalf("TCP admin transport = %#v, want the keep-alive-free clone of the default", tcp)
	}

	sock := filepath.Join(adminSocketDir(t), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
		accepted <- err
	}()

	tr, ok := adminTransport(sock).(*http.Transport)
	if !ok || !tr.DisableKeepAlives || tr.Proxy != nil || tr.DialContext == nil {
		t.Fatalf("socket admin transport = %#v, want keep-alives off, no proxy, its own dial", tr)
	}
	// Whatever address the request names, the dial is the socket.
	conn, err := tr.DialContext(context.Background(), "tcp", "example.invalid:80")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dial never reached the socket")
	}

	// A replaced DefaultTransport that is no *http.Transport still gets
	// the keep-alive-free fallback, which dials the socket too.
	orig := http.DefaultTransport
	http.DefaultTransport = roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unused") })
	defer func() { http.DefaultTransport = orig }()
	if tr, ok := adminTransport(sock).(*http.Transport); !ok || tr.DialContext == nil || !tr.DisableKeepAlives {
		t.Fatal("the fallback transport must dial the socket too")
	}
}

// A socket sandboxd cannot dial fails loudly: no fallback to a TCP port, and
// the error names the socket and what to check, while staying a transient
// admin error that wraps the cause.
func TestAdminSocketErrorSaysWhatToCheck(t *testing.T) {
	dir := adminSocketDir(t)
	missing := filepath.Join(dir, "missing.sock")

	// A socket file nothing listens on (Caddy stopped without removing it).
	dead := filepath.Join(dir, "dead.sock")
	ln, err := net.Listen("unix", dead)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()

	// A socket sandboxd's user may not open.
	closed := filepath.Join(dir, "closed.sock")
	ln2, err := net.Listen("unix", closed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln2.Close() })
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, socket, hint string
		cause              error
	}{
		{"no socket", missing, "Caddy is not running", syscall.ENOENT},
		{"nothing listening", dead, "nothing listens on it", syscall.ECONNREFUSED},
	}
	if os.Geteuid() != 0 { // root opens any socket
		cases = append(cases, struct {
			name, socket, hint string
			cause              error
		}{"no permission", closed, "may not open it", syscall.EACCES})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := New(adminTestConfig("unix://" + tc.socket)).Ping(context.Background())
			if err == nil || !IsTransientAdminError(err) || !errors.Is(err, tc.cause) {
				t.Fatalf("ping = %v, want a transient admin error wrapping %v", err, tc.cause)
			}
			for _, want := range []string{tc.socket, "SB_CADDY_ADMIN_URL", tc.hint} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not say %q", err, want)
				}
			}
		})
	}
	other := adminSocketError("/run/x.sock", errors.New("boom"))
	if got := other.Error(); got != "caddy admin socket /run/x.sock (SB_CADDY_ADMIN_URL): boom" {
		t.Fatalf("other cause = %q", got)
	}
}

package config

import (
	"strings"
	"testing"
)

func TestCaddyAdminSocket(t *testing.T) {
	long := "/run/" + strings.Repeat("a", maxUnixSocketPath-len("/run/")+1)
	for _, tc := range []struct {
		name, in, want, err string
	}{
		{name: "the default TCP address", in: "http://127.0.0.1:2019"},
		{name: "an https address", in: "https://caddy.internal:2019"},
		{name: "empty", in: ""},
		{name: "no scheme", in: "127.0.0.1:2019"},
		{name: "a socket", in: "unix:///run/caddy/admin.sock", want: "/run/caddy/admin.sock"},
		{name: "a socket, spaces and upper case", in: "  UNIX:///run/caddy/admin.sock ", want: "/run/caddy/admin.sock"},
		{name: "the longest path", in: "unix://" + long[:len(long)-1], want: long[:len(long)-1]},
		{name: "two slashes", in: "unix://run/caddy/admin.sock", err: "three slashes"},
		{name: "opaque", in: "unix:run/caddy/admin.sock", err: "three slashes"},
		{name: "a user", in: "unix://u@/run/caddy/admin.sock", err: "three slashes"},
		{name: "a query", in: "unix:///run/caddy/admin.sock?x=1", err: "no query"},
		{name: "a bare question mark", in: "unix:///run/caddy/admin.sock?", err: "no query"},
		{name: "a fragment", in: "unix:///run/caddy/admin.sock#a", err: "no query"},
		{name: "no path", in: "unix://", err: "absolute, clean"},
		{name: "a folder", in: "unix:///run/caddy/", err: "absolute, clean"},
		{name: "dot dot", in: "unix:///run/../caddy/admin.sock", err: "absolute, clean"},
		{name: "too long", in: "unix://" + long, err: "at most 107"},
		{name: "bad escape", in: "unix:///run/%zz", err: "SB_CADDY_ADMIN_URL: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CaddyAdminSocket(tc.in)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("CaddyAdminSocket(%q) = %q, %v; want an error with %q", tc.in, got, err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("CaddyAdminSocket(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
			}
		})
	}
}

// Load takes a socket URL, refuses a malformed one, and the port-clash
// check (pat_scope) never reads a socket as a port.
func TestLoad_CaddyAdminSocket(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_CADDY_ADMIN_URL", "unix:///run/caddy/admin.sock")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CaddyAdminURL != "unix:///run/caddy/admin.sock" {
		t.Fatalf("CaddyAdminURL = %q", cfg.CaddyAdminURL)
	}
	if got := (&Config{CaddyAdminURL: "unix:///run/caddy/2019"}).listenerOnPort("2019"); got != "" {
		t.Fatalf("a socket clashes with port 2019 through %s", got)
	}
	if got := (&Config{CaddyAdminURL: "http://127.0.0.1:2019"}).listenerOnPort("2019"); got != "SB_CADDY_ADMIN_URL" {
		t.Fatalf("the TCP admin address on 2019 clashes through %q, want SB_CADDY_ADMIN_URL", got)
	}

	t.Setenv("SB_CADDY_ADMIN_URL", "unix://run/caddy/admin.sock")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CADDY_ADMIN_URL") {
		t.Fatalf("Load with a two-slash socket URL = %v, want it refused", err)
	}

	// The default is unchanged.
	t.Setenv("SB_CADDY_ADMIN_URL", "")
	if cfg, err := Load(); err != nil || cfg.CaddyAdminURL != "http://127.0.0.1:2019" {
		t.Fatalf("default CaddyAdminURL = %q, %v", cfg.CaddyAdminURL, err)
	}
}

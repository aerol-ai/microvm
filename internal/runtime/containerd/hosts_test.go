package containerd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
)

func TestPrepareSandboxHostFilesRunDirIsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareSandboxHostFiles(path, "sb-1"); err == nil {
		t.Fatal("want error when run dir is a file")
	}
}

// useHostResolvFiles stands in a host whose /etc/resolv.conf holds host
// and whose systemd-resolved upstream list holds upstream ("" = no such
// file), for the rest of t.
func useHostResolvFiles(t *testing.T, host, upstream string) {
	t.Helper()
	dir := t.TempDir()
	src := resolvconf.Sources{Host: filepath.Join(dir, "resolv.conf"), Upstream: filepath.Join(dir, "upstream.conf")}
	if err := os.WriteFile(src.Host, []byte(host), 0o644); err != nil {
		t.Fatal(err)
	}
	if upstream != "" {
		if err := os.WriteFile(src.Upstream, []byte(upstream), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := hostResolvSources
	t.Cleanup(func() { hostResolvSources = old })
	hostResolvSources = src
}

// TestHostResolvSourcesAreTheHosts: outside tests the driver reads both of
// the host's files, systemd-resolved's upstream list included (#1945).
// The other DNS tests stand in fixtures, so only this one sees the default.
func TestHostResolvSourcesAreTheHosts(t *testing.T) {
	if hostResolvSources != resolvconf.HostSources {
		t.Fatalf("hostResolvSources = %+v, want %+v", hostResolvSources, resolvconf.HostSources)
	}
}

// TestSandboxResolvConfFromTheHostFiles is the #1945 guard for containerd,
// the default engine. A sandbox gets systemd-resolved's real servers when
// the host file names only its stub, and never an IPv6 server, since every
// sandbox runs with IPv6 off. Both ways the driver hands them over must
// agree: the file it writes itself (single mode without the helper) and
// the values it sends the helper (hostNaming).
func TestSandboxResolvConfFromTheHostFiles(t *testing.T) {
	const stub = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"
	const upstream = "nameserver 10.0.0.2\nnameserver fd00:ec2::253\nsearch ec2.internal\n"
	for _, tc := range []struct {
		name, host, upstream, want string
	}{
		{"a systemd-resolved host", stub, upstream, "search ec2.internal\nnameserver 10.0.0.2\n"},
		{"a systemd-resolved host with IPv6 upstreams only", stub, "nameserver 2001:db8::53\n", "nameserver 8.8.8.8\n"},
		{"a systemd-resolved host without its upstream list", stub, "", "search .\noptions edns0 trust-ad\nnameserver 8.8.8.8\n"},
		{"an IPv6-only host", "nameserver 2001:db8::1\nnameserver fd00::2\n", "", "nameserver 8.8.8.8\n"},
		{"a dual-stack host", "nameserver 2001:db8::1\nnameserver 192.0.2.1\n", "", "nameserver 192.0.2.1\n"},
		{"a local dnsmasq is not systemd's", "nameserver 127.0.0.1\n", upstream, "nameserver 8.8.8.8\n"},
		{"a plain host", "search corp.example\nnameserver 10.0.0.2\n", upstream, "search corp.example\nnameserver 10.0.0.2\n"},
		{"a GCP host: its resolver is the metadata address", stub, "nameserver 169.254.169.254\nsearch google.internal\n", "search google.internal\nnameserver 8.8.8.8\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useHostResolvFiles(t, tc.host, tc.upstream)
			hf, err := prepareSandboxHostFiles(t.TempDir(), "sb-dns")
			if err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(hf.ResolvConf)
			if err != nil {
				t.Fatal(err)
			}
			if string(body) != tc.want {
				t.Errorf("resolv.conf = %q, want %q", body, tc.want)
			}
			naming, err := hostNaming("sb-dns")
			if err != nil {
				t.Fatal(err)
			}
			sent := resolvconf.Config{Nameservers: naming.GetNameservers(), Search: naming.GetSearch(), Options: naming.GetDnsOptions()}
			if got := sent.Render(); got != tc.want {
				t.Errorf("helper values render %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPrepareSandboxHostFiles(t *testing.T) {
	dir := t.TempDir()
	hf, err := prepareSandboxHostFiles(dir, "sb-abc")
	if err != nil {
		t.Fatalf("prepareSandboxHostFiles() error = %v", err)
	}
	for _, p := range []string{hf.ResolvConf, hf.Hosts, hf.Hostname} {
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("expected host file %q: %v", p, statErr)
		}
	}
	name, err := os.ReadFile(hf.Hostname)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(name)) != "sb-abc" {
		t.Fatalf("hostname = %q, want sb-abc", strings.TrimSpace(string(name)))
	}
}

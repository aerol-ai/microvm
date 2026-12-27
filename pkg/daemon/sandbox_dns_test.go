package daemon

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
)

// The start line says which DNS servers sandboxes get, and warns when the
// host names none they can reach, so an operator on a network that blocks
// public DNS learns it at start and not from a failing build (#1945).
// Host files are fixtures; "-" is a file that is not there, "dir" a
// directory (opens, then fails to read).
func TestLogSandboxDNS(t *testing.T) {
	for _, tc := range []struct {
		name, host, upstream string
		level                string
		want                 []string
	}{
		{name: "a systemd-resolved host", host: "nameserver 127.0.0.53\n", upstream: "nameserver 10.0.0.2\nnameserver fd00::2\n",
			level: "level=INFO", want: []string{"get the host's DNS servers", "nameservers=[10.0.0.2]", "upstream.conf", "left_out=\"[127.0.0.53 fd00::2]\""}},
		{name: "an IPv6-only host", host: "nameserver 2001:db8::1\n", upstream: "-",
			level: "level=WARN", want: []string{"no DNS server a sandbox can reach", "8.8.8.8", "left_out=[2001:db8::1]"}},
		{name: "a GCP host: its resolver is the metadata address", host: "nameserver 127.0.0.53\n", upstream: "nameserver 169.254.169.254\n",
			level: "level=WARN", want: []string{"no DNS server a sandbox can reach", "cloud metadata", "left_out=\"[127.0.0.53 169.254.169.254]\""}},
		{name: "an unreadable host file", host: "dir", upstream: "-",
			level: "level=WARN", want: []string{"cannot be read", "containerd creates and image builds fail"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src := resolvconf.Sources{Host: filepath.Join(dir, "resolv.conf"), Upstream: filepath.Join(dir, "upstream.conf")}
			for path, body := range map[string]string{src.Host: tc.host, src.Upstream: tc.upstream} {
				switch body {
				case "-":
				case "dir":
					if err := os.Mkdir(path, 0o755); err != nil {
						t.Fatal(err)
					}
				default:
					if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			var buf syncBuffer
			logSandboxDNS(slog.New(slog.NewTextHandler(&buf, nil)), src)
			out := buf.String()
			if !strings.Contains(out, tc.level) || strings.Count(out, "\n") != 1 {
				t.Fatalf("log = %q, want one line at %s", out, tc.level)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("log = %q, want %q in it", out, w)
				}
			}
		})
	}
}

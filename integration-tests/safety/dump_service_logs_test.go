package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDumpServiceLogsKeepsCaddyBootCertificateLines: #2488's run failed
// its health check while Caddy served an expired certificate, and the dump
// kept only Caddy's last 200 journal lines. The lines that explained it
// (the stored certificate loading, the renewal a reload cancelled) were in
// Caddy's first second and were gone. dump_service_logs now also prints
// Caddy's certificate lines from the whole boot journal. These run the real
// function with ssh running its remote script here, and a journalctl stub
// whose -n tail holds only the last line.
func TestDumpServiceLogsKeepsCaddyBootCertificateLines(t *testing.T) {
	bin := t.TempDir()
	for name, body := range map[string]string{
		// The remote script is ssh's last argument.
		"ssh":       `exec bash -c "${@: -1}"`,
		"sudo":      `exec "$@"`,
		"systemctl": `echo active`,
		"ss":        `true`,
		// -b is the whole boot; -n N is the tail, here just the last line.
		"journalctl": `case " $* " in *" -b "*) printf '%s\n' "$JOURNAL" ;; *) printf '%s\n' "${JOURNAL##*$'\n'}" ;; esac`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	boot := strings.Join([]string{
		`06:43:12 caddy: {"msg":"certificate is expired","identifiers":["*.example.test"]}`,
		`06:43:13 caddy: {"msg":"renewing certificate","error":"context canceled"}`,
		`06:43:25 caddy: {"msg":"handled request","status":200}`,
		`06:53:12 caddy: {"msg":"handled request","status":200}`,
	}, "\n")
	quiet := strings.Join([]string{
		`06:43:25 caddy: {"msg":"handled request","status":200}`,
		`06:53:12 caddy: {"msg":"handled request","status":200}`,
	}, "\n")
	for _, tc := range []struct {
		name, svc, journal string
		want, notWant      []string
	}{
		{
			name: "caddy keeps its boot certificate lines", svc: "caddy", journal: boot,
			want: []string{
				"--- certificate events (FULL boot journal, grepped, first 300) ---",
				`"msg":"certificate is expired"`,
				`"error":"context canceled"`,
			},
		},
		{
			name: "caddy with none says so", svc: "caddy", journal: quiet,
			want: []string{"(no certificate lines in boot journal)"},
		},
		{
			name: "sandboxd gets no certificate section", svc: "sandboxd", journal: boot,
			notWant: []string{"--- certificate events"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `source "$1/lib/common.sh"; dump_service_logs ubuntu@node "$2" 1`, "bash", integrationDir(t), tc.svc)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "JOURNAL="+tc.journal)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("dump_service_logs: %v\n%s", err, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(string(out), w) {
					t.Errorf("output has %q:\n%s", w, out)
				}
			}
			// The tail is still there, after the boot lines.
			if !strings.Contains(string(out), "--- journal (last 1 lines) ---\n06:53:12") {
				t.Errorf("output lacks the journal tail:\n%s", out)
			}
		})
	}
}

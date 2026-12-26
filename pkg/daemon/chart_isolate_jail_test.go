package daemon

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestChartV8JailUser: with V8 isolates on, every container that starts
// or adopts workerd names the same jail user, sandboxd's default unless
// worker.isolate.jailUID says otherwise. Unset, sandboxd used to fall
// back to 1000, the machine image's first login user.
func TestChartV8JailUser(t *testing.T) {
	helm := chartHelm(t)
	def := strconv.Itoa(config.DefaultIsolateJailID)
	if def == strconv.Itoa(config.DefaultWasmWorkerID) {
		t.Fatalf("the V8 jail and WASM workers share the default id %s", def)
	}
	for _, tc := range []struct {
		name       string
		flags      []string
		containers []string
		want       string
	}{
		{"single", nil, []string{"agent"}, def},
		{"split", []string{"--set", "privilegeMode=split"}, []string{"agent", "runtime"}, def},
		{"split, a jail user of its own", []string{"--set", "privilegeMode=split", "--set", "worker.isolate.jailUID=62000"}, []string{"agent", "runtime"}, "62000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append([]string{"--set", "worker.isolate.enabled=true"}, tc.flags...)...)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range tc.containers {
				env := workerEnv(t, out, c)
				if env["SB_ISOLATE_JAIL_UID"] != tc.want || env["SB_ISOLATE_JAIL_GID"] != tc.want {
					t.Errorf("%s: SB_ISOLATE_JAIL_UID/GID %q/%q, want %s", c, env["SB_ISOLATE_JAIL_UID"], env["SB_ISOLATE_JAIL_GID"], tc.want)
				}
			}
		})
	}
	// Off, the chart names no jail user.
	out, err := renderChart(helm)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := workerEnv(t, out, "agent")["SB_ISOLATE_JAIL_UID"]; ok {
		t.Errorf("V8 isolates off, the agent still gets SB_ISOLATE_JAIL_UID=%s", v)
	}
}

// TestChartV8JailUserRefusesLoginIDs: in a pod sandboxd checks the image's
// users, not the machine's, so the chart refuses a worker.isolate.jailUID
// that machine images give login users (1000 to 60000), and root's 0. The
// ends of the range are the rows that matter; ids outside it render, and
// with V8 isolates off nothing is checked.
func TestChartV8JailUserRefusesLoginIDs(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		value string
		want  string // "" renders, with the value as the jail user
	}{
		{"just under the login ids", "999", ""},
		{"just over the login ids", "60001", ""},
		{"the first login id", "1000", "worker.isolate.jailUID 1000 is in 1000 to 60000, the ids machine images give login users"},
		{"the last login id", "60000", "worker.isolate.jailUID 60000 is in 1000 to 60000"},
		{"root", "0", "worker.isolate.jailUID cannot be 0"},
		{"not a number", "abc", `worker.isolate.jailUID is a whole number, got "abc"`},
		{"not a whole number", "61001.5", `worker.isolate.jailUID is a whole number, got "61001.5"`},
	} {
		for _, mode := range []string{"single", "split"} {
			t.Run(tc.name+", "+mode, func(t *testing.T) {
				out, err := renderChart(helm, "--set", "worker.isolate.enabled=true", "--set", "privilegeMode="+mode, "--set", "worker.isolate.jailUID="+tc.value)
				if tc.want != "" {
					if err == nil || !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("render: %v, want a refusal saying %q", err, tc.want)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if env := workerEnv(t, out, "agent"); env["SB_ISOLATE_JAIL_UID"] != tc.value || env["SB_ISOLATE_JAIL_GID"] != tc.value {
					t.Fatalf("SB_ISOLATE_JAIL_UID/GID %q/%q, want %s", env["SB_ISOLATE_JAIL_UID"], env["SB_ISOLATE_JAIL_GID"], tc.value)
				}
			})
		}
	}
	// A value from a values file is a float64 to Helm: it renders whole.
	vf := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(vf, []byte("worker:\n  isolate:\n    enabled: true\n    jailUID: 62000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := renderChart(helm, "-f", vf)
	if err != nil {
		t.Fatal(err)
	}
	if got := workerEnv(t, out, "agent")["SB_ISOLATE_JAIL_UID"]; got != "62000" {
		t.Fatalf("from a values file: SB_ISOLATE_JAIL_UID %q, want 62000", got)
	}
	// Off, the value is not read.
	if _, err := renderChart(helm, "--set", "worker.isolate.jailUID=1000"); err != nil {
		t.Fatalf("V8 isolates off, a login id still refused: %v", err)
	}
}

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/rootd"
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
		// sandboxd refuses the WASM workers' default uid for the jail even
		// with WASM off; the row is built from that default so the two
		// cannot drift.
		{"the WASM workers' uid", strconv.Itoa(config.DefaultWasmWorkerID), fmt.Sprintf("worker.isolate.jailUID %d is the WASM workers' uid", config.DefaultWasmWorkerID)},
		// sandboxd reads ids in base 10; Helm's int64 would read 061000 as
		// octal, 25088, and name the login ids instead.
		{"the WASM workers' uid with a leading zero", "0" + strconv.Itoa(config.DefaultWasmWorkerID), fmt.Sprintf("worker.isolate.jailUID %d is the WASM workers' uid", config.DefaultWasmWorkerID)},
		// The split agent's uid, which the root helper refuses for the jail;
		// built from its default so the two cannot drift (#2357).
		{"sandboxd's own in split", strconv.Itoa(rootd.DefaultAgentUID), fmt.Sprintf("worker.isolate.jailUID %d is the user sandboxd runs as in privilege mode split", rootd.DefaultAgentUID)},
		{"Kubernetes' nonroot", "65532", "worker.isolate.jailUID 65532 is Kubernetes' nonroot user"},
		{"nobody", "65534", "worker.isolate.jailUID 65534 is nobody"},
		{"the largest id", strconv.FormatInt(config.MaxUnixID, 10), ""},
		{"(uid_t)-1", "4294967295", "worker.isolate.jailUID 4294967295 is past 4294967294"},
		{"ten digits past 32 bits", "9999999999", "worker.isolate.jailUID 9999999999 is past 4294967294"},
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
	// A leading zero renders as sandboxd reads it, in base 10.
	out, err = renderChart(helm, "--set", "worker.isolate.enabled=true", "--set", "worker.isolate.jailUID=062000")
	if err != nil {
		t.Fatal(err)
	}
	if got := workerEnv(t, out, "agent")["SB_ISOLATE_JAIL_UID"]; got != "62000" {
		t.Fatalf("062000: SB_ISOLATE_JAIL_UID %q, want 62000", got)
	}
	// Off, the value is not read.
	if _, err := renderChart(helm, "--set", "worker.isolate.jailUID=1000"); err != nil {
		t.Fatalf("V8 isolates off, a login id still refused: %v", err)
	}
	// Every Firecracker VM runs as worker.firecracker.jailerUID: with
	// Firecracker on, the jail may not share it. 990 is values.yaml's
	// default, a float64 to Helm, so the compare sees it whole.
	for _, tc := range []struct {
		name string
		set  []string
		want string // "" renders
	}{
		{"the default jailer uid", []string{"worker.firecracker.enabled=true", "worker.isolate.jailUID=990"}, "worker.isolate.jailUID 990 is worker.firecracker.jailerUID"},
		{"a jailer uid set beside it", []string{"worker.firecracker.enabled=true", "worker.firecracker.jailerUID=62000", "worker.isolate.jailUID=62000"}, "worker.isolate.jailUID 62000 is worker.firecracker.jailerUID"},
		{"another jailer uid", []string{"worker.firecracker.enabled=true", "worker.firecracker.jailerUID=62000", "worker.isolate.jailUID=62001"}, ""},
		{"a jailer uid with a leading zero", []string{"worker.firecracker.enabled=true", "worker.firecracker.jailerUID=062000", "worker.isolate.jailUID=62000"}, "worker.isolate.jailUID 62000 is worker.firecracker.jailerUID"},
		{"a jail uid with a leading zero", []string{"worker.firecracker.enabled=true", "worker.firecracker.jailerUID=62000", "worker.isolate.jailUID=062000"}, "worker.isolate.jailUID 62000 is worker.firecracker.jailerUID"},
		{"Firecracker off", []string{"worker.firecracker.jailerUID=62000", "worker.isolate.jailUID=62000"}, ""},
		// worker.extraEnv comes last in the agent's env and wins: the ids
		// sandboxd compares are its SB_JAILER_UID/GID (#2390 F26b).
		{"a jailer uid set in extraEnv", []string{"worker.firecracker.enabled=true", "worker.extraEnv.SB_JAILER_UID=62000", "worker.isolate.jailUID=62000"},
			"worker.isolate.jailUID 62000 is worker.extraEnv.SB_JAILER_UID, the user every Firecracker VM runs as"},
		{"a jailer gid set in extraEnv", []string{"worker.firecracker.enabled=true", "worker.extraEnv.SB_JAILER_GID=62000", "worker.isolate.jailUID=62000"},
			"worker.isolate.jailUID 62000 is worker.extraEnv.SB_JAILER_GID, the group every Firecracker VM runs as"},
		{"the jailer moved off it in extraEnv", []string{"worker.firecracker.enabled=true", "worker.firecracker.jailerUID=62000", "worker.extraEnv.SB_JAILER_UID=63000", "worker.extraEnv.SB_JAILER_GID=63000", "worker.isolate.jailUID=62000"}, ""},
		// sandboxd reads a jailer uid it cannot parse as its default,
		// 61002 (config.DefaultJailerID; 1000 before #2460).
		{"a jailer uid in extraEnv sandboxd cannot read", []string{"worker.firecracker.enabled=true", "worker.extraEnv.SB_JAILER_UID=abc", "worker.isolate.jailUID=61002"},
			"worker.isolate.jailUID 61002 is worker.extraEnv.SB_JAILER_UID, the user every Firecracker VM runs as"},
		// Without the jailer there is no jailer user to share.
		{"the jailer turned off in extraEnv", []string{"worker.firecracker.enabled=true", "worker.firecracker.jailerUID=62000", "worker.extraEnv.SB_FIRECRACKER_USE_JAILER=false", "worker.isolate.jailUID=62000"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--set", "worker.isolate.enabled=true"}
			for _, kv := range tc.set {
				args = append(args, "--set", kv)
			}
			_, err := renderChart(helm, args...)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("render: %v, want a refusal saying %q", err, tc.want)
			}
		})
	}
	// From a values file both are float64s, which Helm prints as 4e+06
	// from a million up: the compare must see both whole.
	big := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(big, []byte("worker:\n  isolate:\n    enabled: true\n    jailUID: 4000000\n  firecracker:\n    enabled: true\n    jailerUID: 4000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := renderChart(helm, "-f", big); err == nil || !strings.Contains(err.Error(), "worker.isolate.jailUID 4000000 is worker.firecracker.jailerUID") {
		t.Fatalf("a jailer uid of 4000000 from a values file: %v, want a refusal", err)
	}
}

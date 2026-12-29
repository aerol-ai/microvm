package daemon

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestChartJailerUIDNotTheWasmWorkers: every Firecracker VM runs as
// worker.firecracker.jailerUID, uid and gid. The chart sets no WASM worker
// ids, so with WASM on the workers run as sandboxd's default, and sandboxd
// refuses a jailer with that id (#2364). The chart refuses it at install,
// not with a pod that never starts. Each id is read as sandboxd reads it:
// base 10 (061000 is 61000), and worker.extraEnv, which comes last in the
// agent's env, wins. (The chart runs Firecracker only in privilege mode
// single: split refuses worker.firecracker.enabled.)
func TestChartJailerUIDNotTheWasmWorkers(t *testing.T) {
	helm := chartHelm(t)
	wasm := strconv.Itoa(config.DefaultWasmWorkerID)
	if wasm != "61000" {
		t.Fatalf("sandboxd's WASM worker default is %s; the chart's check names 61000", wasm)
	}
	// The chart's envID fallback for SB_JAILER_UID/GID is sandboxd's
	// default, as the rows below that set an unreadable id expect.
	if j := strconv.Itoa(config.DefaultJailerID); j != "61002" {
		t.Fatalf("sandboxd's jailer default is %s; the chart's fallback names 61002", j)
	}
	const (
		// Each with its harm: a shared uid lets either signal the other, a
		// shared gid lets a worker read the VMs' group-readable files.
		uidClash = "the Firecracker jailer's uid (worker.firecracker.jailerUID) and the WASM workers' uid (sandboxd's default) are both 61000: an escape from a VM or a WASM sandbox could signal the other's processes and read their files"
		gidClash = "the Firecracker jailer's gid (worker.firecracker.jailerUID) and the WASM workers' gid (sandboxd's default) are both 61000: a WASM worker in the jailer's group could read every VM's files"
	)
	for _, tc := range []struct {
		name string
		set  []string
		jail string // the SB_JAILER_UID/GID it renders, when it renders
		want string // "" renders
	}{
		{"WASM on, the WASM workers' id", []string{"worker.wasm.enabled=true", "worker.firecracker.jailerUID=61000"}, "", uidClash},
		// --set keeps a number with a leading zero as text.
		{"WASM on, the WASM workers' id with a leading zero", []string{"worker.wasm.enabled=true", "worker.firecracker.jailerUID=061000"}, "", uidClash},
		{"WASM on, the default", []string{"worker.wasm.enabled=true"}, "990", ""},
		{"WASM on, the id next to it", []string{"worker.wasm.enabled=true", "worker.firecracker.jailerUID=61001"}, "61001", ""},
		{"WASM off, the WASM workers' id", []string{"worker.firecracker.jailerUID=61000"}, "61000", ""},
		{"WASM on only in extraEnv", []string{"worker.extraEnv.SB_ENABLE_WASM=true", "worker.firecracker.jailerUID=61000"}, "", uidClash},
		// sandboxd reads "1" as true too (strconv.ParseBool).
		{"WASM on only in extraEnv, as 1", []string{"worker.extraEnv.SB_ENABLE_WASM=1", "worker.firecracker.jailerUID=61000"}, "", uidClash},
		{"WASM on, turned off in extraEnv", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_ENABLE_WASM=false", "worker.firecracker.jailerUID=61000"}, "61000", ""},
		{"WASM workers that keep sandboxd's ids", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_WASM_WORKER_DROP_PRIVS=false", "worker.firecracker.jailerUID=61000"}, "61000", ""},
		{"WASM workers that keep sandboxd's ids, as 0", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_WASM_WORKER_DROP_PRIVS=0", "worker.firecracker.jailerUID=61000"}, "61000", ""},
		{"WASM workers moved to other ids", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_WASM_WORKER_UID=70000", "worker.extraEnv.SB_WASM_WORKER_GID=70000", "worker.firecracker.jailerUID=61000"}, "61000", ""},
		{"only the WASM workers' uid moved", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_WASM_WORKER_UID=70000", "worker.firecracker.jailerUID=61000"}, "", gidClash},
		// sandboxd reads a uid it cannot parse as its default, 61000.
		{"a WASM worker uid sandboxd cannot read", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_WASM_WORKER_UID=abc", "worker.extraEnv.SB_WASM_WORKER_GID=70000", "worker.firecracker.jailerUID=61000"}, "",
			"the Firecracker jailer's uid (worker.firecracker.jailerUID) and the WASM workers' uid (worker.extraEnv.SB_WASM_WORKER_UID) are both 61000"},
		{"the WASM workers' gid set to the jailer's", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_WASM_WORKER_GID=990"}, "",
			"the Firecracker jailer's gid (worker.firecracker.jailerUID) and the WASM workers' gid (worker.extraEnv.SB_WASM_WORKER_GID) are both 990"},
		// sandboxd reads a jailer uid it cannot parse as its default,
		// 61002 (config.DefaultJailerID; 1000 before #2460).
		{"a jailer uid in extraEnv sandboxd cannot read", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_JAILER_UID=abc", "worker.extraEnv.SB_WASM_WORKER_UID=61002"}, "",
			"the Firecracker jailer's uid (worker.extraEnv.SB_JAILER_UID) and the WASM workers' uid (worker.extraEnv.SB_WASM_WORKER_UID) are both 61002"},
		{"the jailer's uid set in extraEnv", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_JAILER_UID=61000"}, "",
			"the Firecracker jailer's uid (worker.extraEnv.SB_JAILER_UID) and the WASM workers' uid (sandboxd's default) are both 61000"},
		{"the jailer's gid set in extraEnv", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_JAILER_GID=061000"}, "",
			"the Firecracker jailer's gid (worker.extraEnv.SB_JAILER_GID) and the WASM workers' gid (sandboxd's default) are both 61000"},
		// sandboxd trims the value before it reads it (getEnvInt).
		{"a jailer uid in extraEnv with spaces", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_JAILER_UID= 61000 "}, "",
			"the Firecracker jailer's uid (worker.extraEnv.SB_JAILER_UID) and the WASM workers' uid (sandboxd's default) are both 61000"},
		// sandboxd would read neither, and run every VM as its default 61002.
		{"a jailer uid that is not a number", []string{"worker.firecracker.jailerUID=abc"}, "", `worker.firecracker.jailerUID is a whole number, got "abc"`},
		{"a jailer uid with a leading zero renders whole", []string{"worker.firecracker.jailerUID=0990"}, "990", ""},
		// Without the jailer there is no jailer user: sandboxd compares
		// nothing, and the pod starts (#2390 F24).
		{"WASM on, the jailer turned off in extraEnv", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_FIRECRACKER_USE_JAILER=false", "worker.firecracker.jailerUID=61000"}, "61000", ""},
		// sandboxd reads a setting it cannot parse as its default, on.
		{"WASM on, a jailer setting sandboxd cannot read", []string{"worker.wasm.enabled=true", "worker.extraEnv.SB_FIRECRACKER_USE_JAILER=no", "worker.firecracker.jailerUID=61000"}, "", uidClash},
		// The ids sandboxd refuses at start with the jailer on (#2390): 0,
		// root, and past the largest id a process can have.
		{"a jailer uid of 0", []string{"worker.firecracker.jailerUID=0"}, "", "worker.firecracker.jailerUID cannot be 0: every Firecracker VM would run as root"},
		{"the largest id", []string{"worker.firecracker.jailerUID=" + strconv.FormatInt(config.MaxUnixID, 10)}, "4294967294", ""},
		{"(uid_t)-1", []string{"worker.firecracker.jailerUID=4294967295"}, "", "worker.firecracker.jailerUID 4294967295 is past 4294967294"},
		{"ten digits past 32 bits", []string{"worker.firecracker.jailerUID=9999999999"}, "", "worker.firecracker.jailerUID 9999999999 is past 4294967294"},
		{"a gid of 0 in extraEnv", []string{"worker.extraEnv.SB_JAILER_GID=0"}, "", "worker.extraEnv.SB_JAILER_GID cannot be 0"},
		{"(uid_t)-1 in extraEnv", []string{"worker.extraEnv.SB_JAILER_UID=4294967295"}, "", "worker.extraEnv.SB_JAILER_UID 4294967295 is past 4294967294"},
		// Without the jailer no privilege is dropped, and sandboxd takes 0.
		{"0 with the jailer off", []string{"worker.extraEnv.SB_FIRECRACKER_USE_JAILER=false", "worker.firecracker.jailerUID=0"}, "0", ""},
		// extraEnv comes last in the agent's env and wins: sandboxd never
		// reads the 0.
		{"0 in values, other ids in extraEnv", []string{"worker.firecracker.jailerUID=0", "worker.extraEnv.SB_JAILER_UID=62000", "worker.extraEnv.SB_JAILER_GID=62000"}, "62000", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--set", "worker.firecracker.enabled=true"}
			for _, kv := range tc.set {
				args = append(args, "--set", kv)
			}
			out, err := renderChart(helm, args...)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("render: %v, want a refusal saying %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if env := workerEnv(t, out, "agent"); env["SB_JAILER_UID"] != tc.jail || env["SB_JAILER_GID"] != tc.jail {
				t.Errorf("SB_JAILER_UID/GID %q/%q, want %s", env["SB_JAILER_UID"], env["SB_JAILER_GID"], tc.jail)
			}
		})
	}
	// A leading + is a number to sandboxd (strconv.Atoi): +61000 is 61000
	// (#2390 F08). --set would read it as a number and drop the +, so
	// these keep it with --set-string.
	for _, tc := range []struct {
		name       string
		args       []string
		jail, want string
	}{
		{"a jailer uid with a leading +", []string{"--set", "worker.wasm.enabled=true", "--set-string", "worker.firecracker.jailerUID=+61000"}, "", uidClash},
		{"a jailer uid with a leading + renders whole", []string{"--set-string", "worker.firecracker.jailerUID=+0990"}, "990", ""},
		{"a jailer uid in extraEnv with a leading +", []string{"--set", "worker.wasm.enabled=true", "--set-string", "worker.extraEnv.SB_JAILER_UID=+61000"}, "",
			"the Firecracker jailer's uid (worker.extraEnv.SB_JAILER_UID) and the WASM workers' uid (sandboxd's default) are both 61000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append([]string{"--set", "worker.firecracker.enabled=true"}, tc.args...)...)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("render: %v, want a refusal saying %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if env := workerEnv(t, out, "agent"); env["SB_JAILER_UID"] != tc.jail || env["SB_JAILER_GID"] != tc.jail {
				t.Errorf("SB_JAILER_UID/GID %q/%q, want %s", env["SB_JAILER_UID"], env["SB_JAILER_GID"], tc.jail)
			}
		})
	}
	// From a values file the id is a float64: the compare sees it whole.
	f := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(f, []byte("worker:\n  wasm:\n    enabled: true\n  firecracker:\n    enabled: true\n    jailerUID: 61000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := renderChart(helm, "-f", f); err == nil || !strings.Contains(err.Error(), uidClash) {
		t.Fatalf("a jailer uid of 61000 from a values file: %v, want a refusal", err)
	}
	// A float64 from a million up, which toString prints as 4e+06, renders
	// whole.
	big := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(big, []byte("worker:\n  firecracker:\n    enabled: true\n    jailerUID: 4000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := renderChart(helm, "-f", big)
	if err != nil {
		t.Fatal(err)
	}
	if got := workerEnv(t, out, "agent")["SB_JAILER_UID"]; got != "4000000" {
		t.Fatalf("a jailer uid of 4000000 from a values file: SB_JAILER_UID %q, want 4000000", got)
	}
}

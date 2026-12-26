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
// not with a pod that never starts. (The chart runs Firecracker only in
// privilege mode single: split refuses worker.firecracker.enabled.)
func TestChartJailerUIDNotTheWasmWorkers(t *testing.T) {
	helm := chartHelm(t)
	wasm := strconv.Itoa(config.DefaultWasmWorkerID)
	if wasm != "61000" {
		t.Fatalf("sandboxd's WASM worker default is %s; the chart's check names 61000", wasm)
	}
	const refusal = "worker.firecracker.jailerUID 61000 is the WASM workers' uid and gid"
	for _, tc := range []struct {
		name       string
		set        []string
		containers []string // where SB_JAILER_UID/GID render, when it renders
		want       string   // "" renders
	}{
		{"WASM on, the WASM workers' id", []string{"worker.wasm.enabled=true", "worker.firecracker.jailerUID=61000"}, nil, refusal},
		{"WASM on, the default", []string{"worker.wasm.enabled=true"}, []string{"agent"}, ""},
		{"WASM on, the id next to it", []string{"worker.wasm.enabled=true", "worker.firecracker.jailerUID=61001"}, []string{"agent"}, ""},
		{"WASM off, the WASM workers' id", []string{"worker.firecracker.jailerUID=61000"}, []string{"agent"}, ""},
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
			for _, c := range tc.containers {
				env := workerEnv(t, out, c)
				if env["SB_JAILER_UID"] == "" || env["SB_JAILER_UID"] != env["SB_JAILER_GID"] {
					t.Errorf("%s: SB_JAILER_UID/GID %q/%q, want one id", c, env["SB_JAILER_UID"], env["SB_JAILER_GID"])
				}
			}
		})
	}
	// From a values file the id is a float64: the compare sees it whole.
	f := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(f, []byte("worker:\n  wasm:\n    enabled: true\n  firecracker:\n    enabled: true\n    jailerUID: 61000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := renderChart(helm, "-f", f); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("a jailer uid of 61000 from a values file: %v, want a refusal", err)
	}
}

package daemon

import (
	"strconv"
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

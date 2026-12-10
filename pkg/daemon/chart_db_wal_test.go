package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// worker.database.walSizeLimit sets SB_DB_WAL_SIZE_LIMIT on every worker's
// agent, and nothing when it is empty, so a chart that leaves it alone
// renders as before (TestChartDefaultRendersUnchanged holds that for every
// other value set). 0 is a value, not "off". A value sandboxd would refuse
// (not a whole number, below 0, past an int64) fails at helm install
// instead of as workers that do not start: the chart takes at most 18
// digits, which always fit. Set both here and in worker.extraEnv, the
// render fails too: the extraEnv copy would win on the pod without a word.

const dbWALEnv = "SB_DB_WAL_SIZE_LIMIT"

func TestChartDBWALSizeLimit(t *testing.T) {
	helm := chartHelm(t)
	dir := t.TempDir()
	// From a values file a number reaches the chart as a float64, which
	// toString would print as 4.194304e+06.
	whole, fraction, huge := filepath.Join(dir, "whole.yaml"), filepath.Join(dir, "fraction.yaml"), filepath.Join(dir, "huge.yaml")
	for path, body := range map[string]string{
		whole:    "worker:\n  database:\n    walSizeLimit: 4194304\n",
		fraction: "worker:\n  database:\n    walSizeLimit: 2.5\n",
		huge:     "worker:\n  database:\n    walSizeLimit: 99999999999999999999\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const set = "worker.database.walSizeLimit"
	for _, tc := range []struct {
		name  string
		flags []string
		want  string // "" means no setting at all
		err   string
	}{
		{name: "defaults"},
		{name: "blank", flags: []string{"--set-string", set + "="}},
		{name: "null", flags: []string{"--set", set + "=null"}},
		{name: "0", flags: []string{"--set", set + "=0"}, want: "0"},
		{name: "0 as a string", flags: []string{"--set-string", set + "=0"}, want: "0"},
		{name: "cluster mode", flags: append([]string{"--set", set + "=0"}, chartClusterFlags...), want: "0"},
		{name: "a size from a values file", flags: []string{"-f", whole}, want: "4194304"},
		{name: "below zero", flags: []string{"--set", set + "=-1"},
			err: `worker.database.walSizeLimit is a whole number of bytes, 0 or more, at most 18 digits, got "-1"`},
		{name: "a fraction", flags: []string{"--set", set + "=1.5"}, err: `got "1.5"`},
		{name: "a fraction from a values file", flags: []string{"-f", fraction}, err: `got "2.5"`},
		{name: "a unit", flags: []string{"--set-string", set + "=4MB"}, err: `got "4MB"`},
		// sandboxd reads an int64: 18 digits always fit, 20 never do, and 19
		// fit only up to its maximum (about 9.2e18), so the chart stops at 18.
		{name: "18 digits", flags: []string{"--set-string", set + "=999999999999999999"}, want: "999999999999999999"},
		{name: "19 digits, past an int64", flags: []string{"--set-string", set + "=9999999999999999999"}, err: `at most 18 digits, got "9999999999999999999"`},
		{name: "past an int64", flags: []string{"--set-string", set + "=99999999999999999999"}, err: `at most 18 digits, got "99999999999999999999"`},
		{name: "past an int64 from a values file", flags: []string{"-f", huge}, err: `at most 18 digits, got "1e+20"`},
		{name: "worker.extraEnv alone, as before the value", flags: []string{"--set-string", "worker.extraEnv." + dbWALEnv + "=0"}, want: "0"},
		{name: "set twice", flags: []string{"--set", set + "=0", "--set-string", "worker.extraEnv." + dbWALEnv + "=4096"},
			err: "SB_DB_WAL_SIZE_LIMIT is set twice: keep worker.database.walSizeLimit and remove worker.extraEnv.SB_DB_WAL_SIZE_LIMIT."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("render = %v, want an error naming %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, has := workerEnv(t, out, "agent")[dbWALEnv]
			if tc.want == "" {
				if has || strings.Contains(out, dbWALEnv) {
					t.Fatalf("rendered %s=%q with the value empty", dbWALEnv, got)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("%s=%q, want %q", dbWALEnv, got, tc.want)
			}
			// Only workers pause VMs; servers and gateways keep SQLite's
			// default.
			if strings.Contains(strings.Join(tc.flags, " "), "mode=cluster") {
				for _, role := range []string{"server", "gateway"} {
					if v, ok := controlEnv(t, out, role)[dbWALEnv]; ok {
						t.Errorf("the %s pod has %s=%q; only workers take it", role, dbWALEnv, v)
					}
				}
			}
		})
	}
}

// What the chart renders is what sandboxd reads: the limit, and one store
// option for it.
func TestChartDBWALSizeLimitReachesSandboxd(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, "--set", "worker.database.walSizeLimit=0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_DB_PATH", filepath.Join(t.TempDir(), "state.db"))
	t.Setenv(dbWALEnv, workerEnv(t, out, "agent")[dbWALEnv])
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DBWALSizeLimit == nil || *cfg.DBWALSizeLimit != 0 {
		t.Fatalf("sandboxd reads the limit as %v, want 0", cfg.DBWALSizeLimit)
	}
	if n := len(storeOptions(cfg, testLogger())); n != 1 {
		t.Fatalf("the daemon opens its store with %d options, want 1", n)
	}
}

// The setting adds its own lines to the worker pod and no blank one: a
// whitespace-only line in the agent's env list is noise in every diff.
func TestChartDBWALSizeLimitAddsNoBlankLine(t *testing.T) {
	helm := chartHelm(t)
	blank := func(out string) int {
		n := 0
		for _, l := range strings.Split(out, "\n") {
			if l != "" && strings.TrimSpace(l) == "" {
				n++
			}
		}
		return n
	}
	before, err := renderChart(helm)
	if err != nil {
		t.Fatal(err)
	}
	after, err := renderChart(helm, "--set", "worker.database.walSizeLimit=0")
	if err != nil {
		t.Fatal(err)
	}
	if b, a := blank(before), blank(after); a != b {
		t.Fatalf("whitespace-only lines: %d with the value set, %d without", a, b)
	}
}

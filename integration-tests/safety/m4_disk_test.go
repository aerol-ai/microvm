package safety

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// M4_DISK_GIB, each machine's disk, reaches every place the M4 kit uses
// it (review of #1705): the NodeClass the run applies (nodes.yaml), the
// estimate's price, and the cost check after each step. 200 GiB by
// default, where a machine's CPU runs out before its disk; 60 when asked.
// No AWS: the estimate and the dry run call no tool, and the cost check
// runs after a check the gate refuses, which calls none either.
func TestM4DiskSizeReachesTheMachinesAndThePrice(t *testing.T) {
	for _, c := range []struct {
		env     []string
		gib     string
		perHour float64
		label   string
	}{
		{nil, "200", 1.367, "+ 1030 GB gp3"},
		{[]string{"M4_DISK_GIB=60"}, "60", 1.290, "+ 330 GB gp3"},
	} {
		t.Run(c.gib+" GiB", func(t *testing.T) {
			root := m4Kit(t)
			state := func(name string) string { return filepath.Join(root, "integration-tests", "k8s", ".state", name) }

			// The estimate: priced per hour for this disk (five machines and
			// the servers' 30 GB), and the label says the same.
			out, code, calls := m4Run(t, root, c.env, "m4t-est", "estimate")
			if code != 0 || calls != "" || !strings.Contains(out, c.label) {
				t.Fatalf("estimate: exit %d, calls %q, want %q\n%s", code, calls, c.label, out)
			}
			raw, err := os.ReadFile(filepath.Join(state("m4t-est"), "estimate.json"))
			if err != nil {
				t.Fatal(err)
			}
			var est struct {
				PerHour float64 `json:"per_hour"`
			}
			if err := json.Unmarshal(raw, &est); err != nil {
				t.Fatal(err)
			}
			if math.Abs(est.PerHour-c.perHour) > 0.0005 {
				t.Errorf("per_hour %.4f, want %.3f", est.PerHour, c.perHour)
			}

			// The machines: the dry run renders the NodeClass with this disk.
			out, code, calls = m4Run(t, root, append([]string{"DRY_RUN=1"}, c.env...), "m4t-dry", "all")
			if code != 0 || calls != "" {
				t.Fatalf("dry run: exit %d, calls %q\n%s", code, calls, out)
			}
			nodes, err := os.ReadFile(filepath.Join(state("m4t-dry"), "nodes.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(nodes), `size: "`+c.gib+`Gi"`) {
				t.Errorf("nodes.yaml lacks size: %q:\n%s", c.gib+"Gi", nodes)
			}

			// The cost check after each step: a stand-in cost.py records the
			// arguments the run gives it.
			args := filepath.Join(t.TempDir(), "args")
			stand := "import os, sys\nwith open(os.environ['COST_ARGS'], 'a') as f:\n    f.write(' '.join(sys.argv[1:]) + '\\n')\nprint('COST stand-in')\n"
			if err := os.WriteFile(filepath.Join(root, "integration-tests", "k8s", "m4", "cost.py"), []byte(stand), 0o755); err != nil {
				t.Fatal(err)
			}
			out, code, calls = m4Run(t, root, append([]string{"COST_ARGS=" + args}, c.env...), "m4t-check", "verify")
			if code != 7 || calls != "" {
				t.Fatalf("verify: exit %d (want 7, the gate's refusal), calls %q\n%s", code, calls, out)
			}
			got := readLog(t, args)
			if !strings.Contains(got, "--running ") || !strings.Contains(got, " --disk-gib "+c.gib+" ") {
				t.Errorf("the cost check gave cost.py %q, want --running and --disk-gib %s", got, c.gib)
			}
		})
	}
}

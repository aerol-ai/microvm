package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The chart refuses a worker pool duration that is not a Go duration
// (#2825), with the value's name, instead of rendering an AerolCluster the
// API server would refuse (or an older CRD would store, and no operator
// could then read).
func TestChartRefusesNonGoDurations(t *testing.T) {
	helm := chartHelm(t)
	base := []string{"--set", "mode=cluster", "--set", "cluster.zones={z-a,z-b,z-c}",
		"--set", "cluster.workerPools[0].name=general", "--set", "cluster.workerPools[0].machine.cpu=8",
		"--set", "cluster.workerPools[0].machine.memoryGiB=32", "--set", "cluster.workerPools[0].minWorkers=3",
		"--set", "cluster.workerPools[0].maxWorkers=9", "--show-only", "templates/cluster.yaml"}
	for _, tc := range []struct{ flag, set, fail, want string }{
		{set: "cluster.workerPools[0].maxMachineAge=720h"},
		// A plain 0 is a Go duration: a drainWindow of 0 starts the moves
		// at once. As a string, as an AerolCluster stores it.
		{flag: "--set-string", set: "cluster.workerPools[0].decommission.drainWindow=0", want: `drainWindow: "0"`},
		{flag: "--set-string", set: "cluster.workerPools[0].decommission.drainWindow=00", fail: `got "00"`},
		{set: "cluster.workerPools[0].decommission.drainWindow=15m"},
		{set: "cluster.workerPools[0].decommission.deadline=1h30m"},
		{set: "cluster.workerPools[0].maxMachineAge=30d", fail: `cluster.workerPools[0].maxMachineAge is a Go duration in hours, minutes or seconds, largest unit first, each unit once, up to 6 digits, such as 720h, 1h30m or 15m, got "30d"`},
		{set: "cluster.workerPools[0].maxMachineAge=100000000000h", fail: `got "100000000000h"`},
		{set: "cluster.workerPools[0].maxMachineAge=2562048h", fail: `got "2562048h"`},
		{set: "cluster.workerPools[0].maxMachineAge=999999h999999h999999h", fail: `got "999999h999999h999999h"`},
		// A bare number renders as a number, which the CRD's type: string
		// refuses; the chart says to quote it.
		{set: "cluster.workerPools[0].maxMachineAge=72", fail: `cluster.workerPools[0].maxMachineAge is 72, not a string: a Go duration is a string, so quote it`},
		{set: "cluster.workerPools[0].decommission.drainWindow=0", fail: `cluster.workerPools[0].decommission.drainWindow is 0, not a string: a Go duration is a string, so quote it, such as "0"`},
		{flag: "--set-json", set: "cluster.workerPools[0].decommission.deadline=1.5", fail: `cluster.workerPools[0].decommission.deadline is 1.5, not a string`},
		{set: "cluster.workerPools[0].maxMachineAge=72h", want: `maxMachineAge: 72h`},
		{set: "cluster.workerPools[0].decommission.drainWindow=1d", fail: `cluster.workerPools[0].decommission.drainWindow is a Go duration`},
		{set: "cluster.workerPools[0].decommission.deadline=45 m", fail: `cluster.workerPools[0].decommission.deadline is a Go duration`},
	} {
		flag := tc.flag
		if flag == "" {
			flag = "--set"
		}
		out, err := renderChart(helm, append(append([]string{}, base...), flag, tc.set)...)
		switch {
		case tc.fail == "" && err != nil:
			t.Errorf("%s: %v", tc.set, err)
		case tc.want != "" && !strings.Contains(out, tc.want):
			t.Errorf("%s: the render has no %q", tc.set, tc.want)
		case tc.fail != "" && (err == nil || !strings.Contains(err.Error(), tc.fail)):
			t.Errorf("%s: err %v, want %q", tc.set, err, tc.fail)
		}
	}
}

// The chart checks a duration in two places: aerolvm.checkDuration (the
// worker pools', #2825) and the gateway roll's own check in cluster.yaml
// (#2803). Both must take exactly what the CRD's pattern takes: one
// regex, the CRD's, in both, so neither lets through a value the API
// server would refuse, nor refuses one it would take.
func TestChartDurationChecksMatchTheCRD(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "charts", "aerolvm"}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	crd := regexp.MustCompile(`(?m)^\s+pattern: (\^\(0\|.*)$`).FindAllStringSubmatch(read("crds", "aerolvm.io_aerolclusters.yaml"), -1)
	// 3 worker pool, 2 gateway roll, and the status copy of the pools'
	// decommission (2 more).
	if len(crd) < 5 {
		t.Fatalf("the CRD has %d duration patterns, want at least 5 (3 worker pool, 2 gateway roll)", len(crd))
	}
	want := crd[0][1]
	for _, m := range crd {
		if m[1] != want {
			t.Fatalf("the CRD's duration patterns differ: %q, %q", m[1], want)
		}
	}
	for _, file := range []string{"_helpers.tpl", "cluster.yaml"} {
		found := regexp.MustCompile(`regexMatch "(\^\(0\|[^"]*)"`).FindAllStringSubmatch(read("templates", file), -1)
		if len(found) != 1 {
			t.Fatalf("%s: %d duration checks, want 1", file, len(found))
		}
		if got := strings.ReplaceAll(found[0][1], `\\`, `\`); got != want {
			t.Errorf("%s checks %q; the CRD's pattern is %q", file, got, want)
		}
	}
}

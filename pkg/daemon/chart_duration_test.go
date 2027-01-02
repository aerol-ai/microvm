package daemon

import (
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
	for _, tc := range []struct{ set, fail string }{
		{set: "cluster.workerPools[0].maxMachineAge=720h"},
		{set: "cluster.workerPools[0].decommission.drainWindow=15m"},
		{set: "cluster.workerPools[0].decommission.deadline=1h30m"},
		{set: "cluster.workerPools[0].maxMachineAge=30d", fail: `cluster.workerPools[0].maxMachineAge is a Go duration in hours, minutes or seconds, largest unit first, each unit once, up to 6 digits, such as 720h, 1h30m or 15m, got "30d"`},
		{set: "cluster.workerPools[0].maxMachineAge=100000000000h", fail: `got "100000000000h"`},
		{set: "cluster.workerPools[0].maxMachineAge=2562048h", fail: `got "2562048h"`},
		{set: "cluster.workerPools[0].maxMachineAge=999999h999999h999999h", fail: `got "999999h999999h999999h"`},
		{set: "cluster.workerPools[0].maxMachineAge=72", fail: `got "72"`},
		{set: "cluster.workerPools[0].decommission.drainWindow=1d", fail: `cluster.workerPools[0].decommission.drainWindow is a Go duration`},
		{set: "cluster.workerPools[0].decommission.deadline=45 m", fail: `cluster.workerPools[0].decommission.deadline is a Go duration`},
	} {
		_, err := renderChart(helm, append(append([]string{}, base...), "--set", tc.set)...)
		switch {
		case tc.fail == "" && err != nil:
			t.Errorf("%s: %v", tc.set, err)
		case tc.fail != "" && (err == nil || !strings.Contains(err.Error(), tc.fail)):
			t.Errorf("%s: err %v, want %q", tc.set, err, tc.fail)
		}
	}
}

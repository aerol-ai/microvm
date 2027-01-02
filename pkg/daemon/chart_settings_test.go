package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// cluster.chartSettingsRoll (#2803): servers and gateways report by
// default, roll when set, and nothing else; gatewayReplaceEvery 72h.
func TestChartSettingsRollValue(t *testing.T) {
	helm := chartHelm(t)
	base := []string{"--set", "mode=cluster", "--set", "cluster.zones={z-a,z-b,z-c}",
		"--set", "cluster.workerPools[0].name=general", "--set", "cluster.workerPools[0].machine.cpu=8",
		"--set", "cluster.workerPools[0].machine.memoryGiB=32", "--set", "cluster.workerPools[0].minWorkers=3",
		"--set", "cluster.workerPools[0].maxWorkers=9", "--show-only", "templates/cluster.yaml"}
	for _, tc := range []struct {
		set, want, fail string
	}{
		{want: "servers: report"},
		{set: "cluster.chartSettingsRoll.servers=roll", want: "servers: roll"},
		{set: "cluster.chartSettingsRoll.servers=always", fail: `cluster.chartSettingsRoll.servers is report or roll, got "always"`},
		{want: "gateways: report"},
		{want: `gatewayReplaceEvery: "72h"`},
		{set: "cluster.chartSettingsRoll.gateways=roll", want: "gateways: roll"},
		{set: "cluster.chartSettingsRoll.gatewayReplaceEvery=168h", want: `gatewayReplaceEvery: "168h"`},
		{set: "cluster.chartSettingsRoll.gateways=always", fail: `cluster.chartSettingsRoll.gateways is report or roll, got "always"`},
		{want: `gatewaySettle: "60s"`},
		{set: "cluster.chartSettingsRoll.gatewayReplaceEvery=3d", fail: `cluster.chartSettingsRoll.gatewayReplaceEvery is a Go duration in hours, minutes or seconds, largest unit first, each unit once, up to 6 digits, such as 72h or 60s, got "3d"`},
		{set: "cluster.chartSettingsRoll.gatewayReplaceEvery=100000000000h", fail: `got "100000000000h"`},
		{set: "cluster.chartSettingsRoll.gatewaySettle=2562048h", fail: `got "2562048h"`},
		{set: "cluster.chartSettingsRoll.gatewayReplaceEvery=999999h999999h999999h", fail: `got "999999h999999h999999h"`},
		{set: "cluster.chartSettingsRoll.gatewayReplaceEvery=1h30m", want: `gatewayReplaceEvery: "1h30m"`},
		{set: "cluster.chartSettingsRoll.gatewaySettle=90", fail: `cluster.chartSettingsRoll.gatewaySettle is a Go duration`},
		// A plain 0 is a Go duration (settle 0: the old gateway goes as soon
		// as the new one serves); from --set it is a number, which the chart
		// must not drop.
		{set: "cluster.chartSettingsRoll.gatewaySettle=0", want: `gatewaySettle: "0"`},
		{set: "cluster.chartSettingsRoll.gatewaySettle=00", fail: `got "00"`},
	} {
		args := base
		if tc.set != "" {
			args = append(append([]string{}, base...), "--set", tc.set)
		}
		out, err := renderChart(helm, args...)
		if tc.fail != "" {
			if err == nil || !strings.Contains(err.Error(), tc.fail) {
				t.Fatalf("%s: err %v, want %q", tc.set, err, tc.fail)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.set, err)
		}
		if !strings.Contains(out, "\n  chartSettingsRoll:\n") || !strings.Contains(out, "\n    "+tc.want+"\n") {
			t.Fatalf("%s: no %q in the AerolCluster", tc.set, tc.want)
		}
		if !regexp.MustCompile(`\n  podTemplatesDigest: "[0-9a-f]{64}"\n`).MatchString(out) {
			t.Fatalf("%s: no podTemplatesDigest", tc.set)
		}
	}
}

// The server and gateway templates reach no Helm `lookup` (#2803): a
// listed setting that came from a lookup could change at any helm upgrade
// with no value changed, and in roll mode make every server again. Walks
// every helper the two templates include, from aerolvm.controlPodSpec and
// aerolvm.nodePodAnnotations.
func TestControlTemplatesUseNoLookup(t *testing.T) {
	dir := filepath.Join("..", "..", "charts", "aerolvm", "templates")
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	defines := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// A define's body is taken up to the next define: wider than the
		// body, never narrower, so a lookup is never missed.
		src := string(raw)
		locs := regexp.MustCompile(`\{\{-?\s*define\s+"([^"]+)"`).FindAllStringSubmatchIndex(src, -1)
		for i, l := range locs {
			end := len(src)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			defines[src[l[2]:l[3]]] = src[l[1]:end]
		}
	}
	includeRe := regexp.MustCompile(`(?:include|template)\s+"([^"]+)"`)
	lookupRe := regexp.MustCompile(`\blookup\s+"`)
	seen := map[string]bool{}
	var walk func(name, path string)
	walk = func(name, path string) {
		if seen[name] {
			return
		}
		seen[name] = true
		body, ok := defines[name]
		if !ok {
			t.Fatalf("%s: no define %q", path, name)
		}
		if lookupRe.MatchString(body) {
			t.Fatalf("%s → %s calls lookup", path, name)
		}
		for _, m := range includeRe.FindAllStringSubmatch(body, -1) {
			walk(m[1], path+" → "+name)
		}
	}
	for _, root := range []string{"aerolvm.controlPodSpec", "aerolvm.nodePodAnnotations"} {
		walk(root, "templates")
	}
	if len(seen) < 10 {
		t.Fatalf("walked only %d helpers: the parse is wrong", len(seen))
	}
}

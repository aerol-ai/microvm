// Offline tests for byoc-lab/trial-idle.sh, which measures an idle trial
// cell's server to size a trial. They run the script's report and down
// steps with byocLabEnv's stand-ins for kind, kubectl and docker on PATH.
// Nothing touches a cluster, Docker or the network.
package safety

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func trialIdle(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(integrationDir(t), "byoc-lab", "trial-idle.sh")}, args...)...)
	cmd.Env = env
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

const trialIdleHeader = "unix,usage_usec,memory_current,inactive_file,anon,heap_inuse,heap_sys,data_kib,restarts\n"

// The report reads the samples: CPU from the CPU time between two
// samples, the working set as memory.current less inactive_file, and the
// sizes from them. The numbers are picked so each rule shows: p50 and p95
// by rank, the CPU request as p95 x 1.5 rounded up to 10m, the memory
// request as the peak x 1.3 rounded up to 16Mi, and the memory limit four
// times that.
func TestTrialIdleReport(t *testing.T) {
	needTools(t, "python3", "perl")
	const mib = 1 << 20
	rows := []struct {
		unix, usage, current, inactive, heap, data int
	}{
		{1000, 0, 60 * mib, 10 * mib, 8 * mib, 1024},
		{1010, 100_000, 120 * mib, 20 * mib, 9 * mib, 1024},   // 0.01 cores; ws 100 MiB, the peak
		{1020, 600_000, 90 * mib, 10 * mib, 12 * mib, 1536},   // 0.05
		{1030, 900_000, 85 * mib, 10 * mib, 11 * mib, 2048},   // 0.03
		{1040, 1_100_000, 80 * mib, 10 * mib, 10 * mib, 2048}, // 0.02
	}
	csv := trialIdleHeader
	for _, r := range rows {
		csv += strings.Join([]string{itoa(r.unix), itoa(r.usage), itoa(r.current), itoa(r.inactive), "1", itoa(r.heap), "1", itoa(r.data), "0"}, ",") + "\n"
	}
	env, _ := byocLabEnv(t)
	sd := t.TempDir()
	writeFile(t, filepath.Join(sd, "samples.csv"), csv)
	writeFile(t, filepath.Join(sd, "node-arch"), "aarch64\n")
	out, code := trialIdle(t, env, sd, "report")
	if code != 0 {
		t.Fatalf("report: exit %d %s", code, out)
	}
	for _, want := range []string{
		"NOTE measured on kind, aarch64\n",
		"NOTE samples 5 over 1 min; agent restarts 0\n",
		"NOTE cpu cores p50 0.0200 p95 0.0500 max 0.0500\n",
		"NOTE working set MiB first 50.0 max 100.0 last 70.0\n",
		"NOTE heap in use MiB first 8.0 max 12.0 last 10.0\n",
		"NOTE data folder MiB first 1.0 last 2.0, growth 90.00 MiB an hour\n",
		// 0.05 x 1.5 = 75m, up to 80m; 100 MiB x 1.3 = 130, up to 144Mi.
		"NOTE sizes: requests cpu 80m memory 144Mi; limits cpu 1 memory 576Mi\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if lab := readLog(t, filepath.Join(sd, "lab.txt")); !strings.Contains(lab, "NOTE sizes: requests cpu 80m memory 144Mi") || !strings.Contains(lab, "NOTE measured on kind, aarch64") {
		t.Errorf("the report is not in lab.txt:\n%s", lab)
	}

	// An idle server under the floors gets them: 10m, 64Mi (256Mi limit).
	sd = t.TempDir()
	writeFile(t, filepath.Join(sd, "samples.csv"), trialIdleHeader+
		"0,0,1048576,0,0,,,,0\n10,1000,1048576,0,0,,,,0\n20,2000,1048576,0,0,,,,0\n")
	out, code = trialIdle(t, env, sd, "report")
	if code != 0 || !strings.Contains(out, "NOTE sizes: requests cpu 10m memory 64Mi; limits cpu 1 memory 256Mi\n") {
		t.Errorf("floors: exit %d %s", code, out)
	}
	if !strings.Contains(out, "NOTE measured on kind, arch not recorded\n") || strings.Contains(out, "heap in use") || strings.Contains(out, "data folder") {
		t.Errorf("a run with no arch, heap or data folder reads as one:\n%s", out)
	}
}

func TestTrialIdleReportRefuses(t *testing.T) {
	needTools(t, "python3", "perl")
	env, _ := byocLabEnv(t)
	for _, tc := range []struct {
		name, csv, want string
	}{
		{"no samples", "", "no samples: run sample first"},
		{"two samples", trialIdleHeader + "0,0,1,0,0,,,,0\n10,1,1,0,0,,,,0\n", "too few samples"},
		// A row the cgroup read missed is skipped, not read as zero.
		{"rows with no reading", trialIdleHeader + "0,0,1,0,0,,,,0\n10,,,0,0,,,,0\n20,,,0,0,,,,0\n", "too few samples"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			if tc.csv != "" {
				writeFile(t, filepath.Join(sd, "samples.csv"), tc.csv)
			}
			out, code := trialIdle(t, env, sd, "report")
			if code == 0 || !strings.Contains(out, tc.want) || strings.Contains(out, "NOTE sizes") {
				t.Fatalf("exit %d, want a refusal with %q: %s", code, tc.want, out)
			}
		})
	}
}

// down deletes the kind cluster only when this state folder made it: the
// folder's owner id must be on the cluster. Unlike lab.sh's down, it
// keeps a cluster with no owner id, and it never touches the lab's cells
// or forwarders.
func TestTrialIdleDown(t *testing.T) {
	needTools(t, "perl")
	const name = "aerolvm-trial-idle"
	for _, tc := range []struct {
		name, mine, label string
		exists, noAPI     bool
		deleted, fails    bool
		say               string
	}{
		{name: "no cluster: nothing to do"},
		{name: "this folder's cluster: deleted", exists: true, mine: "1111222233334444", label: "1111222233334444", deleted: true},
		{name: "another folder's: kept", exists: true, mine: "1111222233334444", label: "9999888877776666", fails: true, say: "did not make it"},
		{name: "a cluster with no owner id: kept", exists: true, mine: "1111222233334444", fails: true, say: "did not make it"},
		{name: "a folder with no owner id: kept", exists: true, label: "9999888877776666", fails: true, say: "did not make it"},
		{name: "no id on either side: kept", exists: true, fails: true, say: "did not make it"},
		{name: "its API does not answer: kept", exists: true, mine: "1111222233334444", label: "1111222233334444", noAPI: true, fails: true, say: "could not read the owner id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := []string{"OWNER_LABEL=" + tc.label}
			if tc.exists {
				extra = append(extra, "KIND_CLUSTERS=aerolvm-byoc-a "+name)
			}
			if tc.noAPI {
				extra = append(extra, "KUBECTL_FAIL=1")
			}
			env, log := byocLabEnv(t, extra...)
			sd := t.TempDir()
			if tc.mine != "" {
				writeFile(t, filepath.Join(sd, "owner-id"), tc.mine+"\n")
			}
			out, code := trialIdle(t, env, sd, "down")
			calls := readLog(t, log)
			if (code != 0) != tc.fails || !strings.Contains(out, tc.say) {
				t.Fatalf("down: exit %d, want failure %v with %q: %s", code, tc.fails, tc.say, out)
			}
			if got := strings.Contains(calls, "kind delete cluster --name "+name); got != tc.deleted {
				t.Errorf("deleted = %v, want %v:\n%s", got, tc.deleted, calls)
			}
			if strings.Contains(calls, "aerolvm-byoc-a") || strings.Contains(calls, "docker rm") {
				t.Errorf("down touched the lab's cell or forwarders:\n%s", calls)
			}
		})
	}
}

// A run with no step, or with a step it does not know, prints its usage
// and does nothing.
func TestTrialIdleUsage(t *testing.T) {
	needTools(t, "perl")
	env, log := byocLabEnv(t)
	for _, args := range [][]string{{t.TempDir()}, {t.TempDir(), "nope"}} {
		out, code := trialIdle(t, env, args...)
		if code != 2 || !strings.Contains(out, "trial-idle.sh <state-dir> up") {
			t.Errorf("%v: exit %d %s", args, code, out)
		}
	}
	if calls := readLog(t, log); calls != "" {
		t.Errorf("usage ran commands:\n%s", calls)
	}
}

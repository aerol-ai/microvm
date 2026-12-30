// Offline tests for byoc-lab/trial-idle.sh, which measures an idle trial
// cell's server to size a trial. They run the script's report and down
// steps with byocLabEnv's stand-ins for kind, kubectl and docker on PATH.
// Nothing touches a cluster, Docker or the network.
package safety

import (
	"os"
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
// by rank, the CPU request as p95 x 1.5 rounded up to 10m, and memory as
// the peak x 1.3 rounded up to 16Mi, times four, for both the request and
// the limit (#2700 review: a request under the limit makes the trial's
// only server the first pod evicted).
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
		// 0.05 x 1.5 = 75m, up to 80m; 100 MiB x 1.3 = 130, up to 144Mi, x 4.
		"NOTE sizes: requests cpu 80m memory 576Mi; limits cpu 1 memory 576Mi\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if lab := readLog(t, filepath.Join(sd, "lab.txt")); !strings.Contains(lab, "NOTE sizes: requests cpu 80m memory 576Mi") || !strings.Contains(lab, "NOTE measured on kind, aarch64") {
		t.Errorf("the report is not in lab.txt:\n%s", lab)
	}

	// An idle server under the floors gets them: 10m, and 64Mi x 4.
	sd = t.TempDir()
	writeFile(t, filepath.Join(sd, "samples.csv"), trialIdleHeader+
		"0,0,1048576,0,0,,,,0\n10,1000,1048576,0,0,,,,0\n20,2000,1048576,0,0,,,,0\n")
	out, code = trialIdle(t, env, sd, "report")
	if code != 0 || !strings.Contains(out, "NOTE sizes: requests cpu 10m memory 256Mi; limits cpu 1 memory 256Mi\n") {
		t.Errorf("floors: exit %d %s", code, out)
	}
	if !strings.Contains(out, "NOTE measured on kind, arch not recorded\n") || strings.Contains(out, "heap in use") || strings.Contains(out, "data folder") {
		t.Errorf("a run with no arch, heap or data folder reads as one:\n%s", out)
	}
}

// sampleStubs puts first on env's PATH a kubectl, docker and curl that
// answer the sample step's reads, and a sleep that does not wait. Their
// calls are counted: the docker read of the cgroup fails on its second
// call, and kubectl's restart count on its third (a busy host's
// timeouts). From the fourth cgroup read on, cell A's API is away, so
// reach fails after its 30 tries.
func sampleStubs(t *testing.T, env []string) []string {
	t.Helper()
	dir := t.TempDir()
	count := `n=$(cat "$STUBS/$1" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$STUBS/$1"`
	for name, body := range map[string]string{
		"kubectl": `case " $* " in
  *" get pods "*) echo aerolvm-server-0 ;;
  *"metadata.uid"*) echo 1234-5678 ;;
  *" exec "*) printf '66000\t/var/lib/sandboxd\n' ;;
  *"restartCount"*) set -- restarts; ` + count + `; [ "$n" -ne 3 ] || exit 1; echo 0 ;;
esac
exit 0`,
		"docker": `case "$*" in
  *" find "*) echo /sys/fs/cgroup/kubepods.slice/kubepods-pod1234_5678.slice ;;
  *" uname -m") echo aarch64 ;;
  *" sh -c "*) set -- cgroup; ` + count + `; [ "$n" -ne 2 ] || exit 1; [ "$n" -lt 4 ] || touch "$STUBS/down"
    printf 'usage_usec %d\nmemory_current 20971520\ninactive_file 1048576\nanon 1\n' $((n * 100000)) ;;
esac
exit 0`,
		"curl": `case "$*" in
  *"/ready"*) [ ! -e "$STUBS/down" ] || exit 7 ;;
  *"/debug/vars"*) echo '{"memstats": {"HeapInuse": 8388608, "HeapSys": 16777216}}' ;;
esac
exit 0`,
		"sleep": `exit 0`,
	} {
		writeFile(t, filepath.Join(dir, name), "#!/bin/sh\n"+body+"\n")
		if err := os.Chmod(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := []string{"STUBS=" + dir}
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			e = "PATH=" + dir + string(os.PathListSeparator) + strings.TrimPrefix(e, "PATH=")
		}
		out = append(out, e)
	}
	return out
}

// A read that fails leaves its fields empty, and sampling goes on
// (#2700 review: under set -e a failed docker exec ended the run). The
// report then skips the row with no cgroup reading.
func TestTrialIdleSampleGoesOnAfterAFailedRead(t *testing.T) {
	needTools(t, "python3", "perl")
	env, _ := byocLabEnv(t)
	env = sampleStubs(t, append(env, "TRIAL_IDLE_EVERY=0", "TRIAL_IDLE_SAMPLES=4"))
	sd := t.TempDir()
	writeFile(t, filepath.Join(sd, "auth-a"), "Authorization: Bearer x\n")
	out, code := trialIdle(t, env, sd, "sample", "1")
	if code != 0 || !strings.Contains(out, "NOTE sampled aerolvm-server-0 for 1 minutes") {
		t.Fatalf("sample: exit %d %s", code, out)
	}
	rows := strings.Split(strings.TrimSpace(readLog(t, filepath.Join(sd, "samples.csv"))), "\n")
	if len(rows) != 5 || rows[0]+"\n" != trialIdleHeader {
		t.Fatalf("samples.csv:\n%s", strings.Join(rows, "\n"))
	}
	for i, want := range []string{
		",100000,20971520,1048576,1,8388608,16777216,66000,0",
		",,,,,8388608,16777216,66000,0",                      // the cgroup read failed
		",300000,20971520,1048576,1,8388608,16777216,66000,", // the restart count failed
		",400000,20971520,1048576,1,,,66000,0",               // the API was away
	} {
		if _, rest, _ := strings.Cut(rows[i+1], ","); ","+rest != want {
			t.Errorf("row %d = %q, want …%q", i+1, rows[i+1], want)
		}
	}
	// The rows came within a second or two (TRIAL_IDLE_EVERY=0): a minute
	// apart, so the report has CPU between them.
	for i := 1; i < len(rows); i++ {
		_, rest, _ := strings.Cut(rows[i], ",")
		rows[i] = itoa(i*60) + "," + rest
	}
	writeFile(t, filepath.Join(sd, "samples.csv"), strings.Join(rows, "\n")+"\n")
	out, code = trialIdle(t, env, sd, "report")
	if code != 0 || !strings.Contains(out, "NOTE samples 3 over 3 min") {
		t.Fatalf("report: exit %d %s", code, out)
	}
}

// The sample step refuses settings that are not whole numbers before it
// reads anything.
func TestTrialIdleSampleRefuses(t *testing.T) {
	needTools(t, "perl")
	for _, tc := range []struct {
		name, minutes, env, want string
	}{
		{"no minutes", "0", "", "minutes is a whole number above 0, got 0"},
		{"minutes not a number", "half", "", "minutes is a whole number above 0, got half"},
		{"every not a number", "1", "TRIAL_IDLE_EVERY=0.5", "TRIAL_IDLE_EVERY is a whole number of seconds, got 0.5"},
		{"samples not a number", "1", "TRIAL_IDLE_SAMPLES=-1", "TRIAL_IDLE_SAMPLES is a whole number, got -1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, log := byocLabEnv(t)
			if tc.env != "" {
				env = append(env, tc.env)
			}
			out, code := trialIdle(t, env, t.TempDir(), "sample", tc.minutes)
			if code == 0 || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, want a refusal with %q: %s", code, tc.want, out)
			}
			if calls := readLog(t, log); strings.Contains(calls, "kubectl") || strings.Contains(calls, "docker") {
				t.Errorf("a refused sample read something:\n%s", calls)
			}
		})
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
		// CPU is per second between rows: none in one second gives none.
		{"all in one second", trialIdleHeader + "5,0,1,0,0,,,,0\n5,1,1,0,0,,,,0\n5,2,1,0,0,,,,0\n", "too few samples: no two are a second apart"},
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

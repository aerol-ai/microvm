package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The M4 kit's per-stage lines (m4/n1-stats.py): each create's
// Server-Timing header, as bench.sh pm_one writes it on its N1T line, gives
// the p50 and the mean of every stage over the label's creates that
// worked. No AWS, no network: a fake curl answers pm_one.

// n1BenchLog runs bench.sh pm_one once per create, around a fake curl that
// answers with each create's code and Server-Timing header, and returns
// what pm_one printed: the bench log's lines for those creates.
func n1BenchLog(t *testing.T, creates []struct{ label, code, st string }) string {
	t.Helper()
	needTools(t, "python3", "jq")
	dir := t.TempDir()
	curl := `#!/bin/sh
hdr=""
while [ $# -gt 0 ]; do
  case "$1" in -D) hdr="$2"; shift ;; esac
  shift
done
printf 'HTTP/1.1 %s\r\nServer-Timing: %s\r\n\r\n' "$STUB_CODE" "$STUB_ST" > "$hdr"
printf '{"id":"sb-1"}\n%s' "$STUB_CODE"
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(curl), 0o755); err != nil {
		t.Fatal(err)
	}
	harness := `set -uo pipefail
image=alpine:3.20
now() { python3 -c 'import time; print(int(time.time()*1000))'; }
av() { :; }
` + shellFunc(t, "n1/bench.sh", "pm_body") + shellFunc(t, "n1/bench.sh", "pm_one") + `
pm_last="" pm_id=""
pm_one "$1" "$2" "$(pm_body 1 512 '["sleep","infinity"]')"
`
	hp := filepath.Join(dir, "harness.sh")
	if err := os.WriteFile(hp, []byte(harness), 0o755); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	for i, c := range creates {
		cmd := exec.Command("bash", hp, c.label, string(rune('1'+i)))
		cmd.Env = append(m4Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"STUB_ST="+c.st, "STUB_CODE="+c.code, "AV_URL=http://av.invalid", "AV_TOKEN=t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pm_one %s: %v\n%s", c.label, err, out)
		}
		log.Write(out)
	}
	return log.String()
}

// n1StageCreates is two cold creates that worked and one that did not,
// and a burst create, each with the header a worker sends: the second
// cold create has a stage the first lacks (kubepod_lease), the first a
// stage twice (svc_policy, 1 and 2 ms), and the failed one numbers that
// must count nowhere.
var n1StageCreates = []struct{ label, code, st string }{
	{"pm-cold", "201", "create;dur=5400.0, engine;desc=kubepod, svc_validate;dur=0.2, svc_policy;dur=1.0, svc_policy;dur=2.0, kubepod_wait;dur=5000.0, kube_pod;dur=5000.0, kubepod_driver;dur=5390.0"},
	{"pm-cold", "201", "create;dur=5600.0, engine;desc=kubepod, svc_validate;dur=0.4, svc_policy;dur=1.0, kubepod_wait;dur=5200.0, kube_pod;dur=6000.0, kubepod_lease;dur=3.0, kubepod_driver;dur=5590.0"},
	{"pm-cold", "500", "create;dur=10.0, svc_validate;dur=99.0, kubepod_spec;dur=99.0"},
	{"pm-burst", "201", "create;dur=45000.0, kubepod_pool;dur=0.0;desc=miss, kubepod_wait_schedule;dur=44000.0"},
}

const (
	n1ColdP50  = "pm-cold stages p50 ms (n=2): create=5400.0 svc_validate=0.2 svc_policy=1.0 kubepod_wait=5000.0 kube_pod=5000.0 kubepod_driver=5390.0 kubepod_lease=3.0(1/2)"
	n1ColdMean = "pm-cold stages mean ms (n=2): create=5500.0 svc_validate=0.3 svc_policy=2.0 kubepod_wait=5100.0 kube_pod=5500.0 kubepod_driver=5490.0 kubepod_lease=3.0(1/2)"
	n1BurstP50 = "pm-burst stages p50 ms (n=1): create=45000.0 kubepod_pool=0.0 kubepod_wait_schedule=44000.0"
)

// n1-stats.py reads the stages off the bench's own N1T lines: the p50 and
// the mean of each, per label, in the order they first came; a stage some
// creates lack says in how many it was; a stage twice in one create is
// the two added up; a create that failed counts nowhere; an entry with no
// dur (engine) is no stage.
func TestM4N1StatsPrintsStageLines(t *testing.T) {
	log := filepath.Join(t.TempDir(), "bench.log")
	if err := os.WriteFile(log, []byte(n1BenchLog(t, n1StageCreates)), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("python3", "-I", k8sFile(t, "m4", "n1-stats.py"), log, "--need", "pm-cold=2").CombinedOutput()
	if err != nil {
		t.Fatalf("n1-stats.py: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, w := range []string{n1ColdP50, n1ColdMean, n1BurstP50} {
		found := false
		for _, l := range lines {
			found = found || l == w
		}
		if !found {
			t.Errorf("lacks the line\n%s\nin:\n%s", w, out)
		}
	}
	if strings.Contains(string(out), "99.0") || strings.Contains(string(out), "engine=") {
		t.Errorf("a failed create's stages or an entry with no dur were counted:\n%s", out)
	}
	if !strings.Contains(string(out), "VERDICT ok") {
		t.Errorf("no verdict:\n%s", out)
	}

	// step_n1 puts the cold creates' p50 and mean lines in its PASS line:
	// the kube_* stages are whole seconds, so their p50 alone says little.
	bench := filepath.Join(t.TempDir(), "pm-cold.log")
	if err := os.WriteFile(bench, []byte(n1BenchLog(t, n1StageCreates[:3])), 0o644); err != nil {
		t.Fatal(err)
	}
	sd := t.TempDir()
	script := m4FuncHarness(t, `set -euo pipefail
sd="$OUT" dry=0 HERE="$M4_DIR"
gate() { :; }; bench_up() { :; }; worker_pods() { echo w1; }; api_cordon() { :; }; api_uncordon() { :; }
machine_of() { echo m1; }; k() { :; }; wait_until() { return 0; }; bench_done() { :; }; bench_stop() { :; }
say() { :; }; record_machines() { :; }; masked() { cat; }
result() { echo "$1 $2 ${3:-}" >> "$sd/m4.txt"; }
kubectl() {
  case "$*" in
    *"cat /tmp/n1-pm-cold.log"*) cat "$BENCH" ;;
    *"cat /tmp/n1-"*) local p="$*"; p="${p##*/tmp/n1-}"; echo "N1 ${p%.log} 1: 900 ms" ;;
  esac
}`, nil, []string{"step_n1"}, "step_n1")
	runM4Func(t, script, "OUT="+sd, "M4_DIR="+k8sFile(t, "m4"), "BENCH="+bench,
		"M4_N1_COLD=2", "M4_N1_WARM=1", "M4_N1_BURST=1", "M4_N1_EXEC=1")
	m4 := readLog(t, filepath.Join(sd, "m4.txt"))
	if !strings.HasPrefix(m4, "PASS n1 ") || !strings.Contains(m4, ";"+n1ColdP50+";") || !strings.Contains(m4, ";"+n1ColdMean+";") {
		t.Errorf("m4.txt lacks the cold creates' p50 or mean stage line:\n%s", m4)
	}
	if strings.Count(m4, "\n") != 1 {
		t.Errorf("m4.txt is not one line:\n%s", m4)
	}
}

// The n1 step's local tool runs for real before anything is made or paid
// for, in a dry run too, on a sample of the bench's lines: a broken
// n1-stats.py refuses the run (exit 2) and calls no tool. A run without n1
// (down alone) is never held by it.
func TestM4N1PreflightReadsTheSample(t *testing.T) {
	root := m4Kit(t)
	out, code, calls := m4Run(t, root, []string{"DRY_RUN=1"}, "m4t-1", "n1")
	if code != 0 || calls != "" {
		t.Fatalf("a dry run of n1: exit %d, calls %q\n%s", code, calls, out)
	}
	if !strings.Contains(out, "preflight: n1-stats.py read the sample: pm-cold stages p50 ms (n=2): create=5490.0 svc_validate=0.2 kubepod_spec=0.1") {
		t.Errorf("the preflight did not run n1-stats.py:\n%s", out)
	}
	if i, j := strings.Index(out, "preflight: n1-stats.py"), strings.Index(out, "bash /bench/n1-run.sh pm-cold"); i < 0 || j < 0 || i > j {
		t.Errorf("the preflight is not before the bench: %d %d\n%s", i, j, out)
	}
	broken := filepath.Join(root, "integration-tests", "k8s", "m4", "n1-stats.py")
	if err := os.WriteFile(broken, []byte("print('VERDICT ok')\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A dry run of all, and a paid run of n1 (a paid run with up asks the
	// AWS CLI its version first, another check before any spend).
	for _, c := range []struct {
		env  []string
		step string
	}{{[]string{"DRY_RUN=1"}, "all"}, {nil, "n1"}} {
		out, code, calls := m4Run(t, root, c.env, "m4t-1", c.step)
		if code != 2 || !strings.Contains(out, "n1-stats.py cannot read the bench's lines") || !strings.Contains(out, "nothing ran") || calls != "" {
			t.Errorf("%v %s, a broken n1-stats.py: exit %d (want 2), calls %q\n%s", c.env, c.step, code, calls, out)
		}
		if strings.Contains(out, "PLAN ") {
			t.Errorf("%v %s: the plan was printed after the refusal", c.env, c.step)
		}
	}
	if out, code, _ := m4Run(t, root, []string{"DRY_RUN=1"}, "m4t-1", "down"); code != 0 || strings.Contains(out, "n1-stats.py") {
		t.Errorf("down alone was held by the n1 preflight: exit %d\n%s", code, out)
	}
}

package safety

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// N1's cold creates after the m1d-3 cold gap (k8s/m1, README "What made
// split's cold creates look slower"). At 0.1 CPU a sandbox's own limit is
// 10 ms in each 100 ms period, and a gVisor boot uses about that much: some
// boots ran out and waited for the next period, and how many depended on the
// machine (the us-east-1a worker both times, whichever mode it ran). The
// cold p50 compared machines, not modes. These tests hold the kit's answers:
// cold creates at a size whose own limit a boot never meets, a single worker
// from the split worker's zone, and the CPU counters kept as evidence.

// A cold create asks for COLD_CPU (1 unless set); warm and burst keep the
// pool's 0.1. A COLD_CPU that is not a number stops the bench before any
// create, rather than every create failing on bad JSON.
func TestM1N1ColdCreatesAskForTheColdSize(t *testing.T) {
	body := shellFunc(t, "m1/n1-bench.sh", "body")
	for _, tc := range []struct {
		phase, coldCPU string
		want           float64
	}{
		{"cold", "", 1},
		{"cold", "2", 2},
		{"cold", "0.5", 0.5},
		{"warm", "2", 0.1},
		{"burst", "", 0.1},
	} {
		script := "phase=" + tc.phase + "\n"
		if tc.coldCPU != "" {
			script += "COLD_CPU=" + tc.coldCPU + "\n"
		}
		out := m1Bash(t, script+body+"\nbody public.ecr.aws/docker/library/busybox:1.36\n")
		var req struct {
			CPU float64 `json:"cpu"`
		}
		if err := json.Unmarshal([]byte(out), &req); err != nil {
			t.Fatalf("%s COLD_CPU=%q: body is not JSON: %v\n%s", tc.phase, tc.coldCPU, err, out)
		}
		if req.CPU != tc.want {
			t.Errorf("%s COLD_CPU=%q: cpu %v, want %v", tc.phase, tc.coldCPU, req.CPU, tc.want)
		}
	}
	for _, bad := range []string{"1,", "x", "1 ", "-1"} {
		cmd := exec.Command("bash", k8sFile(t, "m1/n1-bench.sh"), "cold", "1")
		cmd.Env = append(cleanEnviron(), "GW=http://127.0.0.1:9", "TOKEN=t", "SPLIT_NODE=a", "SINGLE_NODE=b", "COLD_CPU="+bad)
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "COLD_CPU must be a number") {
			t.Errorf("COLD_CPU=%q: %v, want exit 2 before any create\n%s", bad, err, out)
		}
	}
}

// pick_single takes the single worker in the split worker's zone when there
// is one, else the first single worker.
func TestM1N1PicksASingleWorkerInTheSplitWorkersZone(t *testing.T) {
	fn := shellFunc(t, "m1/m1-eks.sh", "pick_single")
	for _, tc := range []struct {
		name, zones, want string
	}{
		{"same zone second", "s=1a a=1b b=1a", "b"},
		{"same zone first", "s=1a a=1a b=1b", "a"},
		{"none in the zone", "s=1a a=1b b=1b", "a"},
		{"zone unknown", "s= a=1a b=1a", "a"},
	} {
		script := `set -euo pipefail
ZONES="` + tc.zones + `"
workers_in() { [[ "$1" == single ]] && printf 'a\nb\n'; true; }
zone_of() { local w; for w in $ZONES; do [[ "${w%%=*}" == "$1" ]] && { echo "${w#*=}"; return 0; }; done; }
` + fn + `
pick_single s
`
		if got := strings.TrimSpace(m1Bash(t, script)); got != tc.want {
			t.Errorf("%s: pick_single = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// runtime_cpu reads the runtime container's group from PID 1's cgroup line
// (the supervisor, in <container>/supervisor), with and without a cgroup
// namespace of the container's own, and a sandbox's own group under it.
// The in-pod script runs here, with /proc and /sys/fs/cgroup in a folder of
// the test's.
func TestM1N1RuntimeCPUReadsTheContainersGroup(t *testing.T) {
	stat := func(n int) string {
		return "usage_usec 9" + strings.Repeat("0", n) + "\nuser_usec 1\nsystem_usec 2\nnr_periods 4" + strings.Repeat("0", n) +
			"\nnr_throttled " + string(rune('0'+n)) + "\nthrottled_usec 7" + strings.Repeat("0", n) + "\nnr_bursts 0\n"
	}
	for _, tc := range []struct {
		name, line, group string
	}{
		{"own cgroup namespace", "0::/supervisor", ""},
		{"the machine's namespace", "0::/kubepods.slice/kubepods-podx.slice/cri-containerd-a.scope/supervisor", "/kubepods.slice/kubepods-podx.slice/cri-containerd-a.scope"},
	} {
		root := t.TempDir()
		must := func(p, body string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		must(filepath.Join(root, "proc/1/cgroup"), tc.line+"\n")
		cg := filepath.Join(root, "sys/fs/cgroup"+tc.group)
		must(filepath.Join(cg, "cpu.stat"), stat(3))
		must(filepath.Join(cg, "sandboxes/sb-1/cpu.stat"), stat(1))
		script := `set -euo pipefail
dry=0; sd=/nonexistent; workers=aerolvm-workers
bounded() { shift; "$@"; }
# The pod's exec, here: the script after "sh -c", its paths moved into ROOT.
kubectl() {
  while [[ $# -gt 0 && "$1" != -- ]]; do shift; done
  shift 3 # --, sh, -c
  local s="${1//\/proc\/1\/cgroup/$ROOT/proc/1/cgroup}"
  shift
  s="${s//\/sys\/fs\/cgroup/$ROOT/sys/fs/cgroup}"
  sh -c "$s" "$@"
}
` + shellFunc(t, "m1/m1-eks.sh", "runtime_cpu") + `
echo "A[$(runtime_cpu w)]"
echo "B[$(runtime_cpu w sb-1)]"
`
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append(cleanEnviron(), "ROOT="+root)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", tc.name, err, out)
		}
		want := "A[usage_usec=9000 nr_periods=4000 nr_throttled=3 throttled_usec=7000 ]\n" +
			"B[usage_usec=9000 nr_periods=4000 nr_throttled=3 throttled_usec=7000 box.usage_usec=90 box.nr_periods=40 box.nr_throttled=1 box.throttled_usec=70 ]\n"
		if string(out) != want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, out, want)
		}
	}
}

// cpu_summary turns the before and after lines into the periods each
// runtime container ran out of CPU in, per phase; a read that failed shows
// as "?".
func TestM1N1CPUSummary(t *testing.T) {
	f := filepath.Join(t.TempDir(), "cpu.txt")
	if err := os.WriteFile(f, []byte(`before cold split usage_usec=100 nr_periods=10 nr_throttled=5 throttled_usec=1000
before cold single usage_usec=100 nr_periods=10 nr_throttled=2 throttled_usec=500
after cold split usage_usec=900 nr_periods=50 nr_throttled=5 throttled_usec=1000
after cold single ?
before warm split usage_usec=900 nr_periods=50 nr_throttled=5 throttled_usec=1000
before warm single usage_usec=100 nr_periods=10 nr_throttled=2 throttled_usec=500
after warm split usage_usec=999 nr_periods=60 nr_throttled=8 throttled_usec=301000
after warm single usage_usec=200 nr_periods=12 nr_throttled=2 throttled_usec=500
`), 0o644); err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(m1Bash(t, shellFunc(t, "m1/m1-eks.sh", "cpu_summary")+"\ncpu_summary "+f+"\n"))
	want := "cold: split +0 periods (0 ms), single ?; warm: split +3 periods (300 ms), single +0 periods (0 ms)"
	if got != want {
		t.Errorf("cpu_summary:\n got %q\nwant %q", got, want)
	}
}

// n1_quota pins each side in turn, times a create at each size, reads the
// sandbox's own counters before its delete, and writes one line per create;
// quota_summary groups them by size and side. curl, the API and the reads
// are stubs here.
func TestM1N1QuotaProbe(t *testing.T) {
	needTools(t, "jq")
	sd, bin := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(sd, "evidence", "n1"), 0o755); err != nil {
		t.Fatal(err)
	}
	// One create in three gets a 503, and only 0.1 CPU boots run out:
	// toolbox_wait 97.5 ms when they do, 2.5 ms when not.
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(`#!/bin/bash
hdr="" bf="" data=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -D) hdr="$2"; shift ;;
    -o) bf="$2"; shift ;;
    -d) data="$2"; shift ;;
  esac
  shift
done
n=$(( $(cat "$SD/n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$SD/n"
if (( n % 3 == 0 )); then printf 'HTTP/1.1 503\r\n\r\n' > "$hdr"; echo '{"error":"busy"}' > "$bf"; printf 503; exit 0; fi
tw=2.5; [[ "$data" == *'"cpu":0.1,'* ]] && tw=97.5
printf 'HTTP/1.1 201\r\nServer-Timing: create;dur=120.0, toolbox_wait;dur=%s, readiness;desc=socket\r\n\r\n' "$tw" > "$hdr"
echo "{\"id\":\"sb-$n\"}" > "$bf"
printf 201
`), 0o755); err != nil {
		t.Fatal(err)
	}
	script := `set -euo pipefail
dry=0; sd="$SD"; gw_lport=1
BUSYBOX=public.ecr.aws/docker/library/busybox:1.36
log() { echo "$*" >> "$sd/log"; }
sleep() { :; }
gw_up() { :; }
auth_header() { echo /dev/null; }
api_cordon() { log "cordon $1"; }
api_uncordon() { log "uncordon $1"; }
api() { log "api $1 $2"; echo 200; echo '{}'; }
runtime_cpu() {
  local t=$(( $(cat "$sd/rt" 2>/dev/null || echo 0) + 1 )); echo "$t" > "$sd/rt"
  if [[ -n "${2:-}" ]]; then
    local b=0; [[ "$(cat "$sd/size")" == 0.1 ]] && b=1
    echo "usage_usec=1 nr_periods=1 nr_throttled=$t throttled_usec=1 box.usage_usec=9000 box.nr_periods=2 box.nr_throttled=$b box.throttled_usec=1"
  else
    echo "usage_usec=1 nr_periods=1 nr_throttled=$t throttled_usec=1"
  fi
}
` + shellFunc(t, "m1/m1-eks.sh", "kv") + shellFunc(t, "m1/m1-eks.sh", "n1_quota") + shellFunc(t, "m1/m1-eks.sh", "quota_summary") + `
echo 0.1 > "$sd/size"
n1_quota w-split w-single 2 0.1
echo 1 > "$sd/size"
n1_quota w-split w-single 2 1
quota_summary "$sd/evidence/n1/quota.txt"
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(cleanEnviron(), "SD="+sd, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("n1_quota: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(readLog(t, filepath.Join(sd, "evidence", "n1", "quota.txt"))), "\n")
	if len(lines) != 8 {
		t.Fatalf("%d lines in quota.txt, want 8 (2 sizes x 2 rounds x 2 sides):\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, want := range []string{
		"Q split 1 cpu=0.1 code=201 id=sb-1 toolbox_wait=97.5 box_periods=2 box_throttled=1 box_cpu_usec=9000 runtime_throttled=1",
		"Q split 2 cpu=0.1 code=503 id=none toolbox_wait=? box_periods=? box_throttled=? box_cpu_usec=? runtime_throttled=?",
		"Q split 1 cpu=1 code=201 id=sb-5 toolbox_wait=2.5 box_periods=2 box_throttled=0 box_cpu_usec=9000 runtime_throttled=1",
		"Q single 1 cpu=1 code=503 id=none toolbox_wait=? box_periods=? box_throttled=? box_cpu_usec=? runtime_throttled=?",
	} {
		if !strings.Contains(strings.Join(lines, "\n")+"\n", want+"\n") {
			t.Errorf("no line %q in quota.txt:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	log := readLog(t, filepath.Join(sd, "log"))
	// Each create is pinned to its side first, deleted after its read, and
	// both workers are open at the end.
	if !strings.HasPrefix(log, "cordon w-single\nuncordon w-split\napi DELETE /v1/sandboxes/sb-1\ncordon w-split\nuncordon w-single\n") {
		t.Errorf("pins and deletes out of order:\n%s", log)
	}
	if strings.Count(log, "api DELETE") != 6 || strings.Contains(log, "sb-3") || strings.Contains(log, "sb-6") {
		t.Errorf("want a delete for each of the 6 sandboxes made, none for the refused creates:\n%s", log)
	}
	if !strings.HasSuffix(log, "uncordon w-split\nuncordon w-single\n") {
		t.Errorf("both workers not open at the end:\n%s", log)
	}
	sum := strings.TrimSpace(string(out))
	for _, want := range []string{
		"0.1 CPU split: 1 of 1 boots ran out of their own limit (toolbox_wait p50 97.5 ms), 0 did not (- ms); runtime container +1 periods",
		"0.1 CPU single: 2 of 2 boots ran out of their own limit (toolbox_wait p50 97.5 ms), 0 did not (- ms); runtime container +2 periods",
		"1 CPU split: 0 of 2 boots ran out of their own limit (toolbox_wait p50 - ms), 2 did not (2.5 ms); runtime container +2 periods",
		"1 CPU single: 0 of 1 boots ran out of their own limit (toolbox_wait p50 - ms), 1 did not (2.5 ms)",
	} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
}

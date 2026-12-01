package safety

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// N1 in the M1 EKS drill (k8s/m1), after live run m1d-3: a warm pool learns
// every image a create misses for and keeps warm slots for it, so the first
// cold busybox create taught both workers' pools busybox. One side's "cold"
// creates then came from the pool, and learned slots refilled beside the
// timed creates. These tests hold the kit's answers: cold creates the pool
// never serves or learns, the pool hit or miss read from the worker's own
// Server-Timing, steady pools before a phase, and a cost check that counts
// only the steps a run does.

// m1Bash runs script with bash and returns its output; a failure fails t.
func m1Bash(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("bash: %v\n%s", err, out)
	}
	return string(out)
}

// A cold create carries LOGNAME in its env, which keeps it off the pool
// (internal/runtime/containerd poolEligible): served by no slot, and no
// miss, so nothing is learned. Warm and burst creates do not.
func TestM1N1ColdCreatesStayOffThePool(t *testing.T) {
	body := shellFunc(t, "m1/n1-bench.sh", "body")
	for _, tc := range []struct {
		phase   string
		wantEnv bool
	}{{"cold", true}, {"warm", false}, {"burst", false}} {
		out := m1Bash(t, "phase="+tc.phase+"\n"+body+"\nbody public.ecr.aws/docker/library/busybox:1.36\n")
		var req map[string]any
		if err := json.Unmarshal([]byte(out), &req); err != nil {
			t.Fatalf("%s: body is not JSON: %v\n%s", tc.phase, err, out)
		}
		env, has := req["env"].(map[string]any)
		if has != tc.wantEnv {
			t.Fatalf("%s: env present %v, want %v: %s", tc.phase, has, tc.wantEnv, out)
		}
		if tc.wantEnv && env["LOGNAME"] != "root" {
			t.Fatalf("%s: env %v, want LOGNAME=root", tc.phase, env)
		}
	}
}

// pool_state splits a worker's running park-* tasks into pinned slots
// (gVisor, the pinned image) and learned ones (any other image or
// runtime); stopped tasks and sandbox containers are not counted.
func TestM1PoolStateSplitsPinnedFromLearned(t *testing.T) {
	fn := shellFunc(t, "m1/m1-eks.sh", "pool_state")
	script := `set -euo pipefail
dry=0; sd=/nonexistent; workers=aerolvm-workers
ALPINE=public.ecr.aws/docker/library/alpine:3.20
# The time limit (m1-lib.sh bounded) would exec the real kubectl; here it
# just runs the stub below.
bounded() { shift; "$@"; }
kubectl() {
  cat <<'OUT'
TASK        PID    STATUS
park-aaa    101    RUNNING
park-bbb    102    RUNNING
park-ccc    103    RUNNING
park-ddd    104    STOPPED
park-eee    105    RUNNING
park-fff    106    RUNNING
sb-123      107    RUNNING
---
CONTAINER   IMAGE                                        RUNTIME
park-aaa    public.ecr.aws/docker/library/alpine:3.20    io.containerd.runsc.v1
park-bbb    public.ecr.aws/docker/library/alpine:3.20    io.containerd.runsc.v1
park-ccc    public.ecr.aws/docker/library/alpine:3.20    io.containerd.runsc.v1
park-ddd    public.ecr.aws/docker/library/alpine:3.20    io.containerd.runsc.v1
park-eee    public.ecr.aws/docker/library/busybox:1.36   io.containerd.runsc.v1
park-fff    public.ecr.aws/docker/library/alpine:3.20    io.containerd.runc.v2
sb-123      public.ecr.aws/docker/library/alpine:3.20    io.containerd.runsc.v1
OUT
}
` + fn + "\npool_state aerolvm-general-a\n"
	if got := strings.TrimSpace(m1Bash(t, script)); got != "3 2" {
		t.Fatalf("pool_state = %q, want \"3 2\" (3 pinned; busybox and runc alpine learned)", got)
	}
}

// pools_ready waits for full pinned slots and nothing learned on every
// worker it names.
func TestM1PoolsReadyNeedsFullAndNothingLearned(t *testing.T) {
	fn := shellFunc(t, "m1/m1-eks.sh", "pools_ready")
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"10 0", "10 0", true},
		{"12 0", "10 0", true},
		{"10 6", "10 0", false}, // m1d-3's split worker: learned busybox
		{"10 0", "9 0", false},  // still refilling
		{"0 0", "10 0", false},
	} {
		script := fmt.Sprintf(`M1_N1_POOL_DEPTH=10
pool_state() { case "$1" in a) echo %q ;; b) echo %q ;; esac; }
%s
if pools_ready a b; then echo ready; else echo wait; fi
`, tc.a, tc.b, fn)
		got := strings.TrimSpace(m1Bash(t, script)) == "ready"
		if got != tc.want {
			t.Errorf("pools_ready with %q and %q = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// n1Stats runs n1-stats.py on log and returns its output (exit 1, a verdict
// over the budget, is not an error here).
func n1Stats(t *testing.T, log string) string {
	t.Helper()
	needTools(t, "python3")
	f := filepath.Join(t.TempDir(), "bench.log")
	if err := os.WriteFile(f, []byte(log), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("python3", "-I", k8sFile(t, "m1/n1-stats.py"), f).CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
			t.Fatalf("n1-stats.py: %v\n%s", err, out)
		}
	}
	return string(out)
}

// warmLog is 30 warm rounds; rounds 4 and 5 miss on the split side. With
// marker, each line carries pool=; without it the lines are m1d-2's form.
func warmLog(marker bool) string {
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		for _, side := range []string{"split", "single"} {
			miss := side == "split" && (i == 4 || i == 5)
			ms, pool := 17.5, "hit"
			if side == "split" {
				ms = 18.0
			}
			if miss {
				ms, pool = 230.0, "miss"
			}
			fmt.Fprintf(&b, "N1 warm %d %s client_ms=30 create_ms=%.1f code=201 id=sb-%d", i, side, ms, i)
			if marker {
				b.WriteString(" pool=" + pool)
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// The worker's own word decides a pool miss when the log has it; an older
// log falls back to "either side over 100 ms".
func TestM1N1StatsDropsPoolMisses(t *testing.T) {
	for _, marker := range []bool{true, false} {
		out := n1Stats(t, warmLog(marker))
		if !strings.Contains(out, "2 pool-miss rounds left out") || !strings.Contains(out, "warm   split  n=28") {
			t.Fatalf("marker %v: want 2 rounds left out and 28 kept:\n%s", marker, out)
		}
	}
	// A slow create the worker says came from the pool is kept: the time
	// rule no longer guesses for a log that has the marker.
	slowHit := strings.Replace(warmLog(true), "N1 warm 9 split client_ms=30 create_ms=18.0", "N1 warm 9 split client_ms=30 create_ms=140.0", 1)
	if out := n1Stats(t, slowHit); !strings.Contains(out, "2 pool-miss rounds left out") {
		t.Fatalf("a slow hit was left out as a miss:\n%s", out)
	}
	// pool=none on every line (no create asked the pool) says nothing
	// about misses: the time rule decides, as for an older log.
	none := strings.ReplaceAll(warmLog(false), "\n", " pool=none\n")
	if out := n1Stats(t, none); !strings.Contains(out, "2 pool-miss rounds left out") {
		t.Fatalf("pool=none log:\n%s", out)
	}
}

// A warm phase whose pool missed on every round (or all but one) on one
// side has no usable pairs. It must fail the run and say why; it used to
// print no warm line at all and exit 0, so N1 passed with no warm result.
func TestM1N1StatsFailsWhenAPhaseHasNoUsablePairs(t *testing.T) {
	needTools(t, "python3")
	var cold strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&cold, "N1 cold %d split client_ms=200 create_ms=140.0 code=201 id=sb-c%d pool=none\n", i, i)
		fmt.Fprintf(&cold, "N1 cold %d single client_ms=200 create_ms=139.5 code=201 id=sb-d%d pool=none\n", i, i)
	}
	warm := func(hits int) string {
		var b strings.Builder
		for i := 1; i <= 240; i++ {
			pool := "miss"
			if i <= hits {
				pool = "hit"
			}
			fmt.Fprintf(&b, "N1 warm %d split client_ms=30 create_ms=18.0 code=201 id=sb-w%d pool=%s\n", i, i, pool)
			fmt.Fprintf(&b, "N1 warm %d single client_ms=30 create_ms=17.5 code=201 id=sb-x%d pool=hit\n", i, i)
		}
		return b.String()
	}
	for _, hits := range []int{0, 1} {
		f := filepath.Join(t.TempDir(), "bench.log")
		if err := os.WriteFile(f, []byte(cold.String()+warm(hits)), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("python3", "-I", k8sFile(t, "m1/n1-stats.py"), f).CombinedOutput()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 1 {
			t.Fatalf("%d warm hit(s): want exit 1, got %v\n%s", hits, err, out)
		}
		want := fmt.Sprintf("warm   NO DATA: %d usable pair(s), need 2; %d pool-miss rounds left out", hits, 240-hits)
		if !strings.Contains(string(out), want) {
			t.Fatalf("%d warm hit(s): want %q in:\n%s", hits, want, out)
		}
	}
}

// The running cost check projects only the steps a run does: m1d-3 ran
// N1 alone, and every other step's minutes would have counted against its
// limit.
func TestM1CostProjectionCountsOnlyPlannedSteps(t *testing.T) {
	needTools(t, "python3")
	start := fmt.Sprint(time.Now().Add(-10 * time.Minute).Unix())
	run := func(extra ...string) string {
		args := append([]string{"-I", k8sFile(t, "m1/cost.py"), "--running", "--limit", "100", "--vm-hours", "0",
			"--cell-start", start, "--done", "up,setup"}, extra...)
		out, err := exec.Command("python3", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("cost.py: %v\n%s", err, out)
		}
		return string(out)
	}
	// n1 (15) and down (20) are left of up,setup,n1,down.
	if out := run("--plan", "up,setup,n1,down"); !strings.Contains(out, "with 35 planned min left") {
		t.Fatalf("planned run: %s", out)
	}
	// No plan: every step not done (190 - up 20 - setup 3).
	if out := run(); !strings.Contains(out, "with 167 planned min left") {
		t.Fatalf("whole run: %s", out)
	}
}

// A warm phase with 3 hits in 240 rounds, or no cold or warm line at all,
// is no result. With --need (step_n1 passes the pairs it asked for), a
// phase needs at least half of them, and a phase with no line is NO DATA;
// without --need, a log with no paired phase (burst alone) still fails.
func TestM1N1StatsNeedsHalfOfWhatEachPhaseAskedFor(t *testing.T) {
	needTools(t, "python3")
	lines := func(phase string, rounds, hits int, split, single float64) string {
		var b strings.Builder
		for i := 1; i <= rounds; i++ {
			pool := "none"
			if phase == "warm" {
				pool = "miss"
				if i <= hits {
					pool = "hit"
				}
			}
			fmt.Fprintf(&b, "N1 %s %d split client_ms=30 create_ms=%.1f code=201 id=sb-s%d pool=%s\n", phase, i, split, i, pool)
			fmt.Fprintf(&b, "N1 %s %d single client_ms=30 create_ms=%.1f code=201 id=sb-n%d pool=hit\n", phase, i, single, i)
		}
		return b.String()
	}
	cold := lines("cold", 40, 0, 140.0, 139.5)
	burst := lines("burst", 20, 0, 18.0, 17.5)
	for _, tc := range []struct {
		desc, log string
		args      []string
		exit      int
		has       []string
	}{
		{"3 warm hits of 240 rounds, 120 asked for", cold + lines("warm", 240, 3, 18.0, 17.5) + burst, []string{"--need", "cold=40,warm=120"},
			1, []string{"warm   NO DATA: 3 usable pair(s), need 60; 237 pool-miss rounds left out", "cold   split-single median +0.50"}},
		{"59 warm hits: one short of half", cold + lines("warm", 240, 59, 18.0, 17.5), []string{"--need", "cold=40,warm=120"},
			1, []string{"warm   NO DATA: 59 usable pair(s), need 60"}},
		{"60 warm hits: half", cold + lines("warm", 240, 60, 18.0, 17.5), []string{"--need", "cold=40,warm=120"},
			0, []string{"warm   split-single median +0.50", "warm   split-single p50 gap +0.50"}},
		{"burst lines only", burst, []string{"--need", "cold=40,warm=120"},
			1, []string{"cold   NO DATA: no timed N1 line, need 20 pairs", "warm   NO DATA: no timed N1 line, need 60 pairs"}},
		{"no warm line", cold + burst, []string{"--need", "cold=40,warm=120"},
			1, []string{"warm   NO DATA: no timed N1 line, need 60 pairs"}},
		{"burst lines only, no --need", burst, nil,
			1, []string{"n1-stats: NO DATA: no paired phase"}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "bench.log")
			if err := os.WriteFile(f, []byte(tc.log), 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("python3", append([]string{"-I", k8sFile(t, "m1/n1-stats.py"), f}, tc.args...)...).CombinedOutput()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.exit {
				t.Errorf("exit %d, want %d:\n%s", code, tc.exit, out)
			}
			for _, s := range tc.has {
				if !strings.Contains(string(out), s) {
					t.Errorf("no %q in:\n%s", s, out)
				}
			}
		})
	}
}

// bounded (m1-lib.sh) is the time limit on the kubectl exec checks a paid
// run polls. It set an alarm and exec'd the command, but kubectl is a Go
// program, and Go's runtime catches SIGALRM and ignores it, so nothing was
// limited (review of #1490). Now the command is perl's child, and at the
// limit its whole tree is killed: a Go program, a plain sleep and a shell
// with a child each end near the limit with 124, and leave no process. A
// quick command keeps its own status.
func TestM1BoundedEndsAGoProgram(t *testing.T) {
	needTools(t, "perl", "ps", "go")
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	// A Go program, as kubectl is: it writes its pid, then sleeps 20 s.
	for f, body := range map[string]string{
		"go.mod": "module gosleep\n\ngo 1.21\n",
		"main.go": `package main

import (
	"os"
	"strconv"
	"time"
)

func main() {
	_ = os.WriteFile(os.Args[1], []byte(strconv.Itoa(os.Getpid())), 0o644)
	time.Sleep(20 * time.Second)
}
`,
	} {
		if err := os.WriteFile(filepath.Join(src, f), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gosleep := filepath.Join(dir, "gosleep")
	build := exec.Command("go", "build", "-o", gosleep, ".")
	build.Dir = src
	build.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	fn := shellFunc(t, "m1/m1-lib.sh", "bounded")
	for _, tc := range []struct {
		desc, limit, cmd, want string
		pids                   []string // files the command wrote its pids to
	}{
		{"a Go program", "2", `"$G" "$D/go.pid"`, "rc=124", []string{"go.pid"}},
		{"a plain sleep", "2", "sleep 20", "rc=124", nil},
		{"a shell and its child", "2", `bash -c 'echo $$ > "$1/sh.pid"; sleep 20 & echo $! > "$1/kid.pid"; wait' bash "$D"`, "rc=124", []string{"sh.pid", "kid.pid"}},
		{"a quick command", "10", `sh -c 'exit 3'`, "rc=3", nil},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+fn+"rc=0; bounded "+tc.limit+" "+tc.cmd+" || rc=$?; echo rc=$rc\n")
			cmd.Env = append(cleanEnviron(), "D="+dir, "G="+gosleep)
			start := time.Now()
			out, err := cmd.CombinedOutput()
			took := time.Since(start)
			if err != nil || strings.TrimSpace(string(out)) != tc.want {
				t.Fatalf("bounded %s %s: %q (%v), want %s", tc.limit, tc.cmd, out, err, tc.want)
			}
			if tc.want == "rc=124" && (took < 1900*time.Millisecond || took > 6*time.Second) {
				t.Errorf("a limit of 2 s ended the command after %s", took)
			}
			if tc.want != "rc=124" && took > 5*time.Second {
				t.Errorf("a quick command took %s", took)
			}
			for _, f := range tc.pids {
				raw, err := os.ReadFile(filepath.Join(dir, f))
				if err != nil {
					t.Fatalf("no pid in %s: %v", f, err)
				}
				pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
				if err != nil {
					t.Fatal(err)
				}
				gone := false
				for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
					if syscall.Kill(pid, 0) != nil {
						gone = true
						break
					}
				}
				if !gone {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					t.Errorf("process %d (%s) outlived the limit", pid, f)
				}
			}
		})
	}
}

// pool_note is evidence, not a gate: a read that fails (an exec to a
// worker that restarts, or one past its time limit) is noted and N1 goes
// on. Under the check's errexit and pipefail, the failed assignment used
// to end all of N1 (review of #1490). Here kubectl is a stub on PATH (run
// by the real bounded) that fails for the split worker.
func TestM1PoolNoteGoesOnAfterAFailedRead(t *testing.T) {
	needTools(t, "perl", "ps")
	sd := t.TempDir()
	bin := filepath.Join(sd, "bin")
	if err := os.MkdirAll(filepath.Join(sd, "evidence", "n1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(`#!/bin/sh
case "$*" in
  *" exec split-a "*) echo "error: unable to upgrade connection" >&2; exit 1 ;;
esac
cat <<'OUT'
TASK      PID  STATUS
park-aaa  101  RUNNING
---
CONTAINER IMAGE                                      RUNTIME
park-aaa  public.ecr.aws/docker/library/alpine:3.20  io.containerd.runsc.v1
OUT
`), 0o755); err != nil {
		t.Fatal(err)
	}
	script := `set -euo pipefail
dry=0; sd="$SD"; workers=aerolvm-workers
ALPINE=public.ecr.aws/docker/library/alpine:3.20
say() { echo "say $*"; }
` + shellFunc(t, "m1/m1-lib.sh", "bounded") + shellFunc(t, "m1/m1-eks.sh", "pool_state") + shellFunc(t, "m1/m1-eks.sh", "pool_note") + `
pool_note "before warm, waited 3s" split-a single-b
echo went-on
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(cleanEnviron(), "SD="+sd, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "went-on") {
		t.Fatalf("a failed read ended the caller: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "say n1: could not read split-a's pool (before warm, waited 3s)") {
		t.Errorf("the failed read was not logged:\n%s", out)
	}
	want := "before warm, waited 3s: split pinned ? learned ?; single pinned 1 learned 0"
	if got := strings.TrimSpace(readLog(t, filepath.Join(sd, "evidence", "n1", "pool.txt"))); got != want {
		t.Errorf("pool.txt = %q, want %q", got, want)
	}
}

// A phase still running at M1_N1_PHASE_WAIT is stopped before the next one
// starts (review of #1490): a warm phase whose pool kept missing ran past
// the wait, and burst started in the same pod while warm still cordoned
// and uncordoned both workers. step_n1 runs for real here, with the bench
// pod's commands run on this machine (the pod's /tmp and /bench in a
// folder of the test's) and a fake n1-bench.sh: cold and burst finish,
// warm hangs with two children. The stop must end warm's whole process
// group and nothing else, and open both workers, before burst starts. The
// verdict is n1-stats.py's own, given --need: warm kept 3 of the 120
// pairs asked for, so N1 fails, and the FAIL line says NO DATA.
func TestM1N1StopsAPhaseThatOutrunsItsWait(t *testing.T) {
	needTools(t, "python3", "ps")
	sd, pod := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(pod, "bench"), 0o755); err != nil {
		t.Fatal(err)
	}
	phase := func(name string, rounds, hits int) string {
		var b strings.Builder
		for i := 1; i <= rounds; i++ {
			pool := "none"
			if name == "warm" {
				pool = "miss"
				if i <= hits {
					pool = "hit"
				}
			}
			fmt.Fprintf(&b, "N1 %s %d split client_ms=30 create_ms=18.0 code=201 id=sb-s%d pool=%s\n", name, i, i, pool)
			fmt.Fprintf(&b, "N1 %s %d single client_ms=30 create_ms=17.5 code=201 id=sb-n%d pool=hit\n", name, i, i)
		}
		return b.String()
	}
	files := map[string]string{
		"cold.lines":  phase("cold", 40, 0),
		"warm.lines":  phase("warm", 240, 3),
		"burst.lines": phase("burst", 20, 0),
		"bench/n1-bench.sh": `#!/bin/bash
# n1-bench.sh <phase> <n>: the phase's lines, then done. Warm hangs
# instead, with two children, as a warm phase whose pool keeps missing.
cat "$POD/$1.lines"
if [[ "$1" == warm ]]; then
  sleep 60 & echo $! > "$POD/warm-kid1"
  sleep 60 & echo $! > "$POD/warm-kid2"
  wait
fi
echo "N1 done $1"
`,
	}
	for f, body := range files {
		if err := os.WriteFile(filepath.Join(pod, f), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Not the bench's: it must outlive the stop.
	outsider := exec.Command("sleep", "60")
	if err := outsider.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outsider.Process.Kill(); _, _ = outsider.Process.Wait() })
	pidIn := func(f string) int {
		raw, err := os.ReadFile(filepath.Join(pod, f))
		if err != nil {
			return 0
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
		return n
	}
	// Whatever of the bench is left if the stop failed: only what this
	// test started (warm's group, by the pid the launch wrote).
	t.Cleanup(func() {
		if g := pidIn("n1-warm.pid"); g > 0 {
			_ = syscall.Kill(-g, syscall.SIGKILL)
		}
	})
	script := `set -euo pipefail
dry=0; sd="$SD"; HERE="$M1_DIR"
log() { echo "$*" >> "$sd/log"; }
gate() { :; }
bench_up() { :; }
workers_in() { echo "w-$1"; }
pick_single() { echo w-single; }
zone_of() { echo z-1; }
cpu_note() { log "cpu_note $*"; }
cpu_summary() { echo cpu-summary; }
n1_quota() { log "n1_quota $*"; }
quota_summary() { echo quota-summary; }
need() { [[ -n "$2" ]]; }
worker_pods() { echo w-split w-single w-other; }
machine_of() { echo machine-1; }
now() { date +%s; }
api_cordon() { log "cordon $1"; }
api_uncordon() { log "uncordon $1"; }
pools_ready() { :; }
pool_note() { :; }
say() { log "say $*"; }
result() { log "result $*"; }
bounded() { shift; "$@"; }
# The bench pod's commands run here: what follows "--", with the pod's
# /tmp/ and /bench/ in $POD.
in_pod() {
  while [[ $# -gt 0 && "$1" != -- ]]; do shift; done
  shift
  local a=() x
  for x in "$@"; do x="${x//\/tmp\//$POD/}"; a+=("${x//\/bench\//$POD/bench/}"); done
  "${a[@]}"
}
k() { log "k $*"; in_pod "$@"; }
kubectl() { log "kubectl $*"; in_pod "$@"; }
# m1-lib.sh's wait_until, polling every 0.1 s for at most 3 s.
wait_until() {
  local what="$2" i
  shift 2
  for i in $(seq 1 30); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
  say "timed out: $what"
  return 1
}
` + shellFunc(t, "m1/m1-eks.sh", "bench_done") + shellFunc(t, "m1/m1-eks.sh", "bench_stop") + shellFunc(t, "m1/m1-eks.sh", "step_n1") + `
step_n1
echo n1-ended
`
	outFile, err := os.Create(filepath.Join(sd, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer outFile.Close()
	cmd := exec.Command("bash", "-c", script)
	var env []string
	for _, e := range cleanEnviron() {
		if !strings.HasPrefix(e, "M1_") {
			env = append(env, e)
		}
	}
	cmd.Env = append(env, "SD="+sd, "POD="+pod, "M1_DIR="+k8sFile(t, "m1"))
	// To a file, not a pipe: a bench left running would hold a pipe open.
	cmd.Stdout, cmd.Stderr = outFile, outFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("step_n1 did not end in 60 s:\n%s", readLog(t, filepath.Join(sd, "log")))
	}
	log := readLog(t, filepath.Join(sd, "log"))
	if out := readLog(t, filepath.Join(sd, "out")); err != nil || !strings.Contains(out, "n1-ended") {
		t.Fatalf("step_n1: %v\n%s\n%s", err, out, log)
	}
	at := func(s string) int {
		i := strings.Index(log, s)
		if i < 0 {
			t.Fatalf("no %q in the log:\n%s", s, log)
		}
		return i
	}
	// The cold size reaches the bench, the runtime containers' counters are
	// read around each phase, and the probe runs after the last phase at
	// 0.1 CPU and at the cold size (m1d-3's cold gap).
	launchCold := at("COLD_CPU=1 bash -c set -m; nohup bash /bench/n1-bench.sh cold 40")
	if before, after := at("cpu_note before cold w-split w-single"), at("cpu_note after cold w-split w-single"); !(before < launchCold && launchCold < after) {
		t.Errorf("cold's counters not read around its launch:\n%s", log)
	}
	if q := at("n1_quota w-split w-single 10 0.1 1"); q < at("cpu_note after burst") {
		t.Errorf("the probe ran before burst ended:\n%s", log)
	}
	for _, r := range []string{"result INFO n1-quota quota-summary", "result INFO n1-runtime-cpu cpu-summary"} {
		at(r)
	}
	launchWarm := at("n1-bench.sh warm 120 > /tmp/n1-warm.log")
	stop := at("kill -s KILL")
	launchBurst := at("n1-bench.sh burst 20 > /tmp/n1-burst.log")
	if !(launchWarm < stop && stop < launchBurst) {
		t.Errorf("warm was not stopped between its launch and burst's:\n%s", log)
	}
	if n := strings.Count(log, "kill -s KILL"); n != 1 {
		t.Errorf("%d stops, want 1 (warm only):\n%s", n, log)
	}
	for _, w := range []string{"uncordon w-split", "uncordon w-single"} {
		if i := strings.Index(log[stop:], w); i < 0 || stop+i > launchBurst {
			t.Errorf("no %q between the stop and burst's launch:\n%s", w, log)
		}
	}
	// Warm's bench and both its children are gone; the outsider is not.
	for _, f := range []string{"n1-warm.pid", "warm-kid1", "warm-kid2"} {
		pid := pidIn(f)
		if pid == 0 {
			t.Fatalf("no pid in %s", f)
		}
		gone := false
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if syscall.Kill(pid, 0) != nil {
				gone = true
				break
			}
		}
		if !gone {
			t.Errorf("warm's process %d (%s) outlived the stop", pid, f)
		}
	}
	if syscall.Kill(outsider.Process.Pid, 0) != nil {
		t.Error("the stop killed a process that was not the bench's")
	}
	bench := readLog(t, filepath.Join(sd, "evidence", "n1", "bench.log"))
	if !strings.Contains(bench, "N1 stopped warm at the time limit") || !strings.Contains(bench, "N1 done burst") {
		t.Errorf("bench.log lacks the stop or burst:\n%s", bench)
	}
	if !strings.Contains(log, "result FAIL n1 ") || !strings.Contains(log, "warm   NO DATA: 3 usable pair(s), need 60") {
		t.Errorf("want a FAIL that says warm has NO DATA:\n%s", log)
	}
}

package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// podmode-warm.sh waits for parked pods by the pool's own count (the
// aerolvm_kubepod_pool_parked gauge on the worker's /v1/metrics), never by
// how many of the pool's pods Kubernetes runs. The pool queues a pod only
// once its address is shut at the gateway and the pod is proved (kubepod
// poolSpawner.Park), so a create made when the pod only runs misses. In
// CI run 48459318616 the latency loop counted a refill pod that ran but
// was not queued, and its third warm create made its own pod.

// podmodeWarmHarness writes a script holding podmode-warm.sh's
// ready_parked, wait_parked, parked and parked_why around stubs: curl
// answers /v1/metrics with the gauge values in $GAUGES, one per call (the
// last one repeats; "-" is an answer with no pod-mode gauge, "e" an HTTP
// error, which fails the call only under --fail, as real curl does, and
// "x" no answer at all), and kubectl lists two of the pool's pods, both
// running.
func podmodeWarmHarness(t *testing.T, body string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`set -uo pipefail
auth='Authorization: Bearer tok' api=http://127.0.0.1:1/v1 sns=sbx claimed=""
curl() {
  echo "curl $*" >> "$OUT/calls"
  local n g a fail=0
  for a in "$@"; do
    case "$a" in --fail) fail=1 ;; --*) ;; -*f*) fail=1 ;; esac
  done
  n=$(($(wc -l < "$OUT/calls")))
  set -- $GAUGES
  if [[ "$n" -gt "$#" ]]; then n="$#"; fi
  g="${!n}"
  case "$g" in
    x) return 7 ;;
    e) if [[ "$fail" == 1 ]]; then return 22; fi; printf '{"error":"forbidden"}\n' ;;
    -) printf 'aerolvm_docker_pool_parked 9\n' ;;
    *) printf '# HELP aerolvm_kubepod_pool_parked AerolVM expvar metric aerolvm_kubepod_pool_parked.\n# TYPE aerolvm_kubepod_pool_parked gauge\naerolvm_docker_pool_parked 9\naerolvm_kubepod_pool_parked %s\naerolvm_kubepod_pool_parked_total 9\n' "$g" ;;
  esac
}
k() { printf '%s' '{"items":[{"metadata":{"name":"aerolvm-park-a-0"},"status":{"phase":"Running"}},{"metadata":{"name":"aerolvm-park-b-0"},"status":{"phase":"Running"}}]}'; }
sleep() { :; }
`)
	for _, fn := range []string{"parked", "ready_parked", "wait_parked", "parked_why"} {
		b.WriteString(shellFunc(t, "podmode-warm.sh", fn))
	}
	b.WriteString(body + "\n")
	p := filepath.Join(t.TempDir(), "harness.sh")
	if err := os.WriteFile(p, []byte(b.String()), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPodmodeWarmWaitsOnThePoolsOwnCount(t *testing.T) {
	needTools(t, "python3")
	script := podmodeWarmHarness(t, `wait_parked "$WANT" "$SECS"; rc=$?
echo "rc=$rc polls=$(wc -l < "$OUT/calls" | tr -d ' ')"
echo "why=$(parked_why)"`)
	for _, c := range []struct {
		name, gauges, want, secs string
		out                      []string
	}{
		// The flake: Kubernetes runs two of the pool's pods, the pool has
		// queued none. The wait must not end.
		{"running is not ready", "0", "1", "3",
			[]string{"rc=1 polls=3", "why=the pool holds 0 ready; running: aerolvm-park-a-0 aerolvm-park-b-0"}},
		{"queued on the third poll", "0 0 1", "1", "5", []string{"rc=0 polls=3"}},
		{"two sizes, each at depth", "1 2", "2", "5", []string{"rc=0 polls=2"}},
		{"an answer with no pod-mode gauge is none", "-", "1", "2", []string{"rc=1 polls=2", "why=the pool holds 0 ready"}},
		// A dead port-forward or a refused token is not an empty pool: the
		// reason says the worker did not answer.
		{"no answer is not an empty pool", "x", "1", "2",
			[]string{"rc=1 polls=2", "why=no answer from /v1/metrics; running: aerolvm-park-a-0 aerolvm-park-b-0"}},
		{"an HTTP error is not an empty pool", "e", "1", "2", []string{"rc=1 polls=2", "why=no answer from /v1/metrics"}},
		{"an answer after a failed read", "x 1", "1", "5", []string{"rc=0 polls=2"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			cmd := exec.Command("bash", script)
			cmd.Env = append(m4Environ(), "OUT="+out, "GAUGES="+c.gauges, "WANT="+c.want, "SECS="+c.secs)
			got, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			for _, w := range c.out {
				if !strings.Contains(string(got), w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if !strings.Contains(calls, "-H Authorization: Bearer tok http://127.0.0.1:1/v1/metrics") {
				t.Errorf("the gauge is not read from the worker's /v1/metrics with the token:\n%s", calls)
			}
		})
	}
}

// Every wait in podmode-warm.sh that can time out says so: a step reads
// it, or it prints why. A bare wait, or one ending in "|| true", hid the
// pool falling behind until a later step failed with no reason.
func TestPodmodeWarmWaitsSayWhenTheyTimeOut(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "podmode-warm.sh"))
	if err != nil {
		t.Fatal(err)
	}
	said := regexp.MustCompile(`^\s*(wait_parked [^;|]+; step \$\? |wait_parked [^;|]+\|\| echo |if ! wait_parked [^;|]+; then$)`)
	n := 0
	for i, l := range strings.Split(string(src), "\n") {
		if !strings.Contains(l, "wait_parked ") || strings.HasPrefix(strings.TrimSpace(l), "#") || strings.HasPrefix(l, "wait_parked() {") {
			continue
		}
		n++
		if !said.MatchString(l) {
			t.Errorf("podmode-warm.sh:%d: a wait that can time out without a word:\n\t%s", i+1, l)
		}
	}
	if n < 6 {
		t.Errorf("found %d waits in podmode-warm.sh; this guard would pass having checked almost nothing", n)
	}
	// The waits read /v1/metrics through the port-forward: one that does
	// not answer after the worker restart must fail its own step, not
	// read as a pool that never parks.
	starts := 0
	for i, l := range strings.Split(string(src), "\n") {
		if strings.TrimSpace(l) != "start_pf" && !strings.HasPrefix(l, "start_pf ") && !strings.HasPrefix(l, "start_pf;") {
			continue
		}
		starts++
		if !strings.HasPrefix(l, "start_pf || ") && !strings.HasPrefix(l, "start_pf; step $? ") {
			t.Errorf("podmode-warm.sh:%d: a port-forward that can fail without a word:\n\t%s", i+1, l)
		}
	}
	if starts < 2 {
		t.Errorf("found %d start_pf calls in podmode-warm.sh, want the first one and the one after the worker restart", starts)
	}
}

// The waits ask for the right count. The latency loop counts each create
// the pool fell behind on (the step after the loop reads $short), and the
// learned-size step waits for both sizes: the gauge counts every size, so
// a wait for depth alone passes before the new size is parked.
func TestPodmodeWarmWaitsAskForTheRightCount(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "podmode-warm.sh"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")
	loop, learned := -1, -1
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "if ! wait_parked ") && loop < 0 {
			loop = i
		}
		if strings.Contains(l, `step $? "a size not parked makes its own pod`) {
			learned = i
		}
	}
	if loop < 0 || loop+1 >= len(lines) {
		t.Fatal("podmode-warm.sh: no `if ! wait_parked` in the latency loop")
	}
	if got := strings.TrimSpace(lines[loop+1]); got != `short+=" $i"` {
		t.Errorf("podmode-warm.sh:%d: the line after the latency loop's wait is %q, want short+=\" $i\"", loop+2, got)
	}
	if learned < 0 {
		t.Fatal(`podmode-warm.sh: no step "a size not parked makes its own pod"`)
	}
	next := ""
	for _, l := range lines[learned+1:] {
		if strings.HasPrefix(l, "wait_parked ") {
			next = l
			break
		}
	}
	if !strings.HasPrefix(next, "wait_parked $((depth * 2)) ") {
		t.Errorf("podmode-warm.sh: the wait after a size the pool has not parked is %q, want wait_parked $((depth * 2))", next)
	}
}

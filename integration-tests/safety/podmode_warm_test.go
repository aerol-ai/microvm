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
// last one repeats; "-" is an answer with no pod-mode gauge, "x" no answer
// at all), and kubectl lists two of the pool's pods, both running.
func podmodeWarmHarness(t *testing.T, body string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`set -uo pipefail
auth='Authorization: Bearer tok' api=http://127.0.0.1:1/v1 sns=sbx claimed=""
curl() {
  echo "curl $*" >> "$OUT/calls"
  local n g
  n=$(($(wc -l < "$OUT/calls")))
  set -- $GAUGES
  if [[ "$n" -gt "$#" ]]; then n="$#"; fi
  g="${!n}"
  case "$g" in
    x) return 7 ;;
    -) printf 'aerolvm_docker_pool_parked 9\n' ;;
    *) printf '# HELP aerolvm_kubepod_pool_parked AerolVM expvar metric aerolvm_kubepod_pool_parked.\n# TYPE aerolvm_kubepod_pool_parked gauge\naerolvm_docker_pool_parked 9\naerolvm_kubepod_pool_parked %s\naerolvm_kubepod_pool_parked_total 9\n' "$g" ;;
  esac
}
k() { printf '%s' '{"items":[{"metadata":{"name":"aerolvm-park-a-0"},"status":{"phase":"Running"}},{"metadata":{"name":"aerolvm-park-b-0"},"status":{"phase":"Running"}}]}'; }
sleep() { :; }
`)
	for _, fn := range []string{"parked", "ready_parked", "wait_parked"} {
		b.WriteString(shellFunc(t, "podmode-warm.sh", fn))
	}
	src, err := os.ReadFile(k8sFile(t, "podmode-warm.sh"))
	if err != nil {
		t.Fatal(err)
	}
	why := regexp.MustCompile(`(?m)^parked_why\(\) \{.*\}$`).Find(src)
	if why == nil {
		t.Fatal("no one-line parked_why() in podmode-warm.sh")
	}
	b.WriteString(string(why) + "\n" + body + "\n")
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
		{"no answer is none", "x", "1", "2", []string{"rc=1 polls=2", "why=the pool holds 0 ready"}},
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
}

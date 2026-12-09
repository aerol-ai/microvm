package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// split.sh prints the root helper's state and the worker's logs, once,
// when a check failed, before f8 deletes the worker pod. CI run 48304197056
// failed "restarts: the supervisor started the helper again (60 -> none)";
// f8 then deleted the pod, and the workflow's "Worker logs" step, which runs
// after split.sh, read only the new pod ("PodInitializing"). Nothing said
// why the helper never came back. This runs split.sh's own worker_logs,
// helper_state, step_f8 and its last lines (the step loop and the exit)
// with kubectl, docker and the steps stubbed.
func TestSplitPrintsWorkerLogsBeforeTheDelete(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "split.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, "\nlogged=0\n") {
		t.Fatal("split.sh does not set logged=0 at the top level")
	}
	// pass, fail and check are one line each.
	var oneLiners []string
	for _, l := range strings.Split(s, "\n") {
		for _, name := range []string{"pass", "fail", "check"} {
			if strings.HasPrefix(l, name+"() {") {
				oneLiners = append(oneLiners, l)
			}
		}
	}
	if len(oneLiners) != 3 {
		t.Fatalf("split.sh's pass, fail and check: found %q", oneLiners)
	}
	const loop = "\nfor s in \"${steps[@]}\"; do\n"
	i := strings.Index(s, loop)
	if i < 0 {
		t.Fatal("split.sh has no step loop")
	}
	tail := s[i+1:]

	var b strings.Builder
	b.WriteString("set -uo pipefail\npod=aerolvm-0 node=aerolvm-control-plane failed=0 pf=\"\" logged=0\n")
	b.WriteString(strings.Join(oneLiners, "\n") + "\n")
	b.WriteString(`k() {
  echo "k $*" >> "$OUT/calls"
  case "$*" in
    "logs aerolvm-0 -c runtime") printf 'containerd: some noise\ntime=1 level=WARN msg="supervisor: the root helper exited; sandboxes keep running; starting it again"\ncontainerd: more noise\n' ;;
    "logs aerolvm-0 -c runtime --tail=100") echo "runtime tail" ;;
    "logs aerolvm-0 -c agent --tail=200") echo "agent tail" ;;
    "delete pod aerolvm-0 "*) return "$DELETE_RC" ;;
  esac
}
runtime() {
  echo "runtime $1 $2" >> "$OUT/calls"
  printf '%s' "$3" > "$OUT/state.sh"
  echo "helper state"
}
helper_pid() { echo "helper_pid" >> "$OUT/calls"; echo "$HELPER_PID"; }
# f8's mount check runs docker under bash -c.
docker() {
  echo "docker $*" >> "$OUT/calls"
  case "$*" in *"grep -c isolate-jail"*) echo 0 ;; esac
}
export -f docker
export OUT
step_restarts() { [ "$RESTARTS" = ok ] && pass "restarts: fine" || fail "restarts: the supervisor started the helper again (60 -> none)"; }
`)
	b.WriteString(shellFunc(t, "split.sh", "helper_state"))
	b.WriteString(shellFunc(t, "split.sh", "worker_logs"))
	b.WriteString(shellFunc(t, "split.sh", "step_f8"))
	b.WriteString("steps=($STEPS)\n")
	b.WriteString(tail)
	script := filepath.Join(t.TempDir(), "harness.sh")
	writeFile(t, script, b.String())

	const (
		del      = "k delete pod aerolvm-0 --wait=true --timeout=120s"
		header   = "== a check failed: the root helper (pid "
		agentLog = "k logs aerolvm-0 -c agent --tail=200"
	)
	// What worker_logs reads, in order.
	reads := []string{"helper_pid", "runtime sh -c", "k logs aerolvm-0 -c runtime", "k logs aerolvm-0 -c runtime --tail=100", agentLog}
	for _, c := range []struct {
		name, steps, restarts, deleteRC, helperPID string
		wantRC                                     int
		// logs: worker_logs prints them; deletes: f8 deleted the pod;
		// before: the logs came before the delete.
		logs, deletes, before bool
		pid                   string
	}{
		// Run 48304197056: a check failed, then f8.
		{name: "a check failed, then f8", steps: "restarts f8", restarts: "bad", deleteRC: "0", wantRC: 1,
			logs: true, deletes: true, before: true, pid: "none, so no helper runs)"},
		{name: "a check failed with the helper up", steps: "restarts f8", restarts: "bad", deleteRC: "0", helperPID: "3030", wantRC: 1,
			logs: true, deletes: true, before: true, pid: "3030)"},
		{name: "every check passed", steps: "restarts f8", restarts: "ok", deleteRC: "0", wantRC: 0, deletes: true},
		// Without f8 the pod stays: the end of the script prints them.
		{name: "a check failed, no f8", steps: "restarts", restarts: "bad", deleteRC: "0", wantRC: 1, logs: true, pid: "none, so no helper runs)"},
		// f8's own delete failed: the pod may still be Terminating.
		{name: "only f8 failed", steps: "restarts f8", restarts: "ok", deleteRC: "1", wantRC: 1, logs: true, deletes: true, pid: "none, so no helper runs)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			cmd := exec.Command("bash", script)
			cmd.Env = append(m4Environ(), "OUT="+out, "STEPS="+c.steps, "RESTARTS="+c.restarts, "DELETE_RC="+c.deleteRC, "HELPER_PID="+c.helperPID)
			got, err := cmd.CombinedOutput()
			rc := 0
			if ee, ok := err.(*exec.ExitError); ok {
				rc = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if rc != c.wantRC {
				t.Errorf("exit %d, want %d\n%s", rc, c.wantRC, got)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			lines := strings.Split(calls, "\n")
			at := func(call string) int {
				for n, l := range lines {
					if l == call || (call == "runtime sh -c" && strings.HasPrefix(l, call)) {
						return n
					}
				}
				return -1
			}
			o := string(got)
			want := 0
			if c.logs {
				want = 1
			}
			if n := strings.Count(calls, agentLog+"\n"); n != want {
				t.Errorf("the agent's log read %d time(s), want %d:\n%s", n, want, calls)
			}
			if n := strings.Count(o, header); n != want {
				t.Errorf("the header printed %d time(s), want %d:\n%s", n, want, o)
			}
			if (at(del) >= 0) != c.deletes {
				t.Errorf("deleted the pod: %v, want %v:\n%s", at(del) >= 0, c.deletes, calls)
			}
			if !c.logs {
				return
			}
			prev := -1
			for _, r := range reads {
				n := at(r)
				if n < 0 || n < prev {
					t.Fatalf("worker_logs did not read %q in order:\n%s", r, calls)
				}
				prev = n
				if c.before && n > at(del) {
					t.Errorf("%q came after the delete (%q):\n%s", r, del, calls)
				}
			}
			if !strings.Contains(o, header+c.pid) {
				t.Errorf("no %q in:\n%s", header+c.pid, o)
			}
			// The supervisor's lines are picked out of the runtime log;
			// containerd's are not repeated.
			for _, want := range []string{"helper state", `msg="supervisor: the root helper exited`, "runtime tail", "agent tail", "== the end of the worker's logs"} {
				if !strings.Contains(o, want) {
					t.Errorf("no %q in:\n%s", want, o)
				}
			}
			if strings.Contains(o, "containerd: some noise") {
				t.Errorf("containerd's lines printed in the supervisor's section:\n%s", o)
			}
			// The state script, run in the runtime container, is valid sh.
			if msg, err := exec.Command("sh", "-n", filepath.Join(out, "state.sh")).CombinedOutput(); err != nil {
				t.Errorf("helper_state's script: sh -n: %v\n%s", err, msg)
			}
		})
	}
}

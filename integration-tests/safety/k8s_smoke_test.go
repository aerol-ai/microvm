package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// scripts/k8s-smoke.sh reaches the API through `kubectl port-forward`.
// Right after `make k8s-dev` replaced the worker pod, a forward can attach
// to the old pod and stay up while nothing answers through it. The wait
// started the forward again only once it exited, so it spent its 60 s on a
// dead pod and failed "the API never answered through kubectl
// port-forward" (kubernetes job, run 48944101623 attempt 1). These run
// the script against a fake kubectl, go and aerolvm, up to the first
// sandbox create, which the fake refuses so the script stops there.

// k8sSmokeRun is what one run of k8s-smoke.sh against the fakes did.
type k8sSmokeRun struct {
	err      error
	output   string
	forwards []int  // the PIDs of the port-forwards it started, in order
	aerolvm  string // the fake aerolvm's log: one line per call
}

// runK8sSmoke runs k8s-smoke.sh with a kubectl whose first port-forward
// behaves as firstForward says ("exits" or "stays up") and whose later
// forwards reach the new pod; with "none answer", no forward ever does.
// sleep returns at once, so the script's 60 s wait takes about a second.
func runK8sSmoke(t *testing.T, firstForward string) k8sSmokeRun {
	t.Helper()
	for _, tool := range []string{"bash", "base64", "git", "mktemp", "seq", "wc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := func(name, script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A port-forward records its PID, then stays up as the forward. The
	// first one either exits (its pod went away) or stays up on the old
	// pod; a later one reaches the new pod, which fresh.pid says.
	stub("kubectl", `set -u
case " $* " in
*" port-forward svc/aerolvm "*)
	echo "$$" >> "$FAKE_DIR/forwards"
	n="$(wc -l < "$FAKE_DIR/forwards")"
	if [ "$n" -eq 1 ] && [ "$FIRST_FORWARD" = exits ]; then exit 1; fi
	if [ "$n" -gt 1 ] && [ "$FIRST_FORWARD" != "none answer" ]; then echo "$$" > "$FAKE_DIR/fresh.pid"; fi
	exec "$REAL_SLEEP" 300
	;;
*" get secret aerolvm-api-token "*) printf 'dG9rZW4=' ;;
*" get pod aerolvm-0 "*) printf '10.244.0.9' ;;
*" get svc kubernetes "*) printf '10.96.0.1' ;;
*) echo "fake kubectl: unexpected $*" >&2; exit 1 ;;
esac
`)
	// go build -o <path> writes the fake aerolvm. It answers health only
	// while a forward to the new pod runs. A create returns no sandbox, so
	// the script stops with "docker create failed".
	stub("go", `set -eu
while [ "$#" -gt 0 ] && [ "$1" != -o ]; do shift; done
cat > "$2" <<'AEROLVM'
#!/usr/bin/env bash
echo "$1 token=$SB_PAT_TOKEN url=$SB_API_URL" >> "$FAKE_DIR/aerolvm.log"
case "$1" in
health)
	pid="$(cat "$FAKE_DIR/fresh.pid" 2>/dev/null)" && kill -0 "$pid" 2>/dev/null && exit 0
	echo 'aerolvm: dial tcp 127.0.0.1:21290: connect: connection refused' >&2
	exit 1
	;;
create) echo "{}" ;;
*) exit 1 ;;
esac
AEROLVM
chmod +x "$2"
`)
	stub("sleep", `exec "$REAL_SLEEP" 0.01`)
	// The create's answer names no sandbox, whatever jq is asked.
	stub("jq", `cat >/dev/null`)

	script := clusterScript(t, "k8s-smoke.sh")
	cmd := exec.Command("bash", script)
	cmd.Dir = filepath.Dir(filepath.Dir(script))
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DIR="+dir, "FIRST_FORWARD="+firstForward, "REAL_SLEEP="+realSleep,
		"AEROL_SMOKE_PORT=21290")
	out, runErr := cmd.CombinedOutput()

	run := k8sSmokeRun{err: runErr, output: string(out)}
	raw, _ := os.ReadFile(filepath.Join(dir, "forwards"))
	for _, f := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			t.Fatalf("forwards: %v", err)
		}
		run.forwards = append(run.forwards, pid)
	}
	// Each forward is a sleep this test started: stop any the script left.
	t.Cleanup(func() {
		for _, pid := range run.forwards {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	log, _ := os.ReadFile(filepath.Join(dir, "aerolvm.log"))
	run.aerolvm = string(log)
	return run
}

// processRuns reports whether pid still runs, waiting up to two seconds for it
// to go: a killed process takes a moment to exit.
func processRuns(pid int) bool {
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if syscall.Kill(pid, 0) != nil {
			return false
		}
	}
	return true
}

func TestK8sSmokeRestartsAPortForwardThatNeverAnswers(t *testing.T) {
	for _, tc := range []struct {
		name         string
		firstForward string
	}{
		// The case that already worked: the old pod went away, so did the forward.
		{name: "the first forward exits", firstForward: "exits"},
		// The flake: the forward stays up on the old pod.
		{name: "the first forward stays up on the old pod", firstForward: "stays up"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runK8sSmoke(t, tc.firstForward)
			if strings.Contains(run.output, "never answered") {
				t.Fatalf("the script gave up on the API with %d forward(s) started:\n%s", len(run.forwards), run.output)
			}
			if !strings.Contains(run.output, "k8s-smoke: docker create failed") {
				t.Fatalf("the script did not stop at the fake's refused create:\n%s", run.output)
			}
			if !strings.Contains(run.aerolvm, "health token=token url=http://127.0.0.1:21290\ncreate ") {
				t.Errorf("no health check passed before the create; the fake aerolvm saw:\n%s", run.aerolvm)
			}
			if len(run.forwards) < 2 {
				t.Errorf("the script started %d port-forward(s); want a new one in place of the first", len(run.forwards))
			}
			// The script kills the forwards it started, and only those: the
			// first when it gives up on it, the last when it exits. Each
			// must be gone, or it would still hold the local port.
			for i, pid := range run.forwards {
				if processRuns(pid) {
					t.Errorf("port-forward %d (PID %d) still runs after the script ended", i+1, pid)
				}
			}
		})
	}
}

// When no forward ever answers, the script gives up after 60 checks with a
// new forward after every 10 failed ones: 6 in all. A 7th, started after the
// 60th check, would get only the caller's one last check, a second later,
// before the script gives up and stops it.
func TestK8sSmokeStartsNoForwardAfterItsLastCheck(t *testing.T) {
	run := runK8sSmoke(t, "none answer")
	if !strings.Contains(run.output, "k8s-smoke: the API never answered through kubectl port-forward") {
		t.Fatalf("the script did not give up on the API:\n%s", run.output)
	}
	if got, want := len(run.forwards), 6; got != want {
		t.Errorf("the script started %d port-forwards, want %d: the first, and one after each 10 failed checks but the last", got, want)
	}
	if n := strings.Count(run.aerolvm, "health "); n != 61 {
		t.Errorf("the fake aerolvm saw %d health checks, want 60 and the script's last one:\n%s", n, run.aerolvm)
	}
	for i, pid := range run.forwards {
		if processRuns(pid) {
			t.Errorf("port-forward %d (PID %d) still runs after the script ended", i+1, pid)
		}
	}
}

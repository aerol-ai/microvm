//go:build unix

package prometheus_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakePgrep stands in for pgrep in TestWedgeStepsRun: it logs its
// arguments and prints the PIDs in PGREP_PIDS, with a name under -a, as
// pgrep does.
const fakePgrep = `#!/bin/sh
printf '%s\n' "$*" >> "$PGREP_CALLS"
for p in $PGREP_PIDS; do
	case " $* " in
	*" -a "*) echo "$p caddy" ;;
	*) echo "$p" ;;
	esac
done
`

// wedgeTarget stands in for Caddy or sandboxd. It reports the signal it
// got in its exit code (128 + the signal's number, as a shell does), so
// the test does not depend on a core dump for SIGQUIT.
const wedgeTarget = `trap 'exit 131' QUIT; trap 'exit 143' TERM; while :; do sleep 0.1; done`

// TestWedgeStepsRun runs the runbook's two scripts (review of #1940,
// P2-R3-1) as sh runs them in the pod, with a pgrep that reports real
// processes. With one match, that process gets the step's signal. With
// none, or two (a customer's caddy beside the edge's), the script says
// stop, fails, and signals nothing.
func TestWedgeStepsRun(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	caddy, sandboxd := wedgeSteps(t, wedgeSection(t, repoRoot(t)))
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pgrep"), []byte(fakePgrep), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name   string
		script string
		kill   string
		exit   int
	}{
		{"step 1", caddy.script, "kill -QUIT $1", 128 + int(syscall.SIGQUIT)},
		{"step 2", sandboxd.script, "kill -TERM $1", 128 + int(syscall.SIGTERM)},
	} {
		safeToRun(t, step.name, step.script, step.kill)
		for _, matches := range []int{1, 0, 2} {
			t.Run(fmt.Sprintf("%s/%d matches", step.name, matches), func(t *testing.T) {
				var targets []*exec.Cmd
				var pids []string
				for i := 0; i < matches; i++ {
					c := exec.Command("sh", "-c", wedgeTarget)
					if err := c.Start(); err != nil {
						t.Fatal(err)
					}
					targets = append(targets, c)
					pids = append(pids, strconv.Itoa(c.Process.Pid))
				}
				calls := filepath.Join(t.TempDir(), "calls")
				run := exec.Command("sh", "-c", step.script)
				run.Env = append(os.Environ(),
					"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
					"PGREP_PIDS="+strings.Join(pids, " "),
					"PGREP_CALLS="+calls)
				out, err := run.CombinedOutput()
				if matches == 1 {
					if err != nil || !strings.Contains(string(out), "to "+pids[0]) {
						t.Errorf("one match: %v\n%s", err, out)
					}
				} else {
					want := fmt.Sprintf("stop: %d processes match, not 1. Nothing was signalled.", matches)
					if err == nil || !strings.Contains(string(out), want) {
						t.Errorf("%d matches: want a failure that says %q; got %v\n%s", matches, want, err, out)
					}
				}
				logged, _ := os.ReadFile(calls)
				for _, c := range strings.Split(strings.TrimSpace(string(logged)), "\n") {
					if !strings.Contains(" "+c+" ", " -P 0 ") {
						t.Errorf("pgrep %s: not only a container's first process", c)
					}
				}
				for _, c := range targets {
					if matches != 1 {
						// Still running, so it got nothing: end it here.
						_ = c.Process.Signal(syscall.SIGKILL)
					}
					code := waitExit(t, c)
					switch {
					case matches == 1 && code != step.exit:
						t.Errorf("the one match ended with %d, want %d (the step's signal)", code, step.exit)
					case matches != 1 && code != -1:
						t.Errorf("a process was signalled although %d matched: it ended with %d", matches, code)
					}
				}
			})
		}
	}
}

// safeToRun stops the test before it runs a script that could signal a
// process the stand-in pgrep did not report: an edit to the runbook would
// otherwise reach this machine's own processes. The only signal allowed
// is kill to the one PID the script counted.
func safeToRun(t *testing.T, name, script, kill string) {
	t.Helper()
	for _, bad := range []string{"pkill", "killall", "/pgrep", "/kill"} {
		if strings.Contains(script, bad) {
			t.Fatalf("%s is not run: it has %q, which reaches real processes: %s", name, bad, script)
		}
	}
	kills := regexp.MustCompile(`\bkill\b[^;&|]*`).FindAllString(script, -1)
	if len(kills) == 0 {
		t.Fatalf("%s sends no signal: %s", name, script)
	}
	for _, k := range kills {
		if strings.TrimSpace(k) != kill {
			t.Fatalf("%s is not run: %q may signal another process than the one it counted (want %q)", name, strings.TrimSpace(k), kill)
		}
	}
}

// waitExit waits up to 10 s for c and returns its exit code, or -1 when
// a signal ended it.
func waitExit(t *testing.T, c *exec.Cmd) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = c.Process.Kill()
		<-done
		t.Fatalf("pid %d did not end", c.Process.Pid)
	}
	if ws, ok := c.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return -1
	}
	return c.ProcessState.ExitCode()
}

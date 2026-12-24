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

// sealKill goes before each script the tests run. A shell function runs in
// place of the kill builtin (in sh, dash and bash), and this one sends
// only SEAL_SIGNAL, to one PID the stand-in pgrep reported: the test's own
// child. Anything else it refuses with exit 97, and no signal is sent. So
// the guard does not depend on reading the script: an edit that sets $1
// some other way ("set -- -1", every process the user may signal) reaches
// nothing (review of #1940, P3-R4-1). safeToRun refuses the words that get
// past a function: command, builtin, unset, eval, exec.
const sealKill = `kill() {
	if [ "$#" = 2 ] && [ "$1" = "$SEAL_SIGNAL" ]; then
		case "$2" in
		'' | *[!0-9]*) ;;
		*) case " $PGREP_PIDS " in *" $2 "*) command kill "$@"; return ;; esac ;;
		esac
	fi
	echo "seal: refused kill $*" >&2
	exit 97
}
`

// sealRefused is the seal's exit code.
const sealRefused = 97

// wedgeTarget stands in for Caddy or sandboxd. It reports the signal it
// got in its exit code (128 + the signal's number, as a shell does), so
// the test does not depend on a core dump for SIGQUIT.
const wedgeTarget = `trap 'exit 131' QUIT; trap 'exit 143' TERM; while :; do sleep 0.1; done`

// wedgeStepRun is one of the runbook's two scripts, as TestWedgeStepsRun
// runs it.
type wedgeStepRun struct {
	name   string
	script string
	kill   string // the one kill the script may run
	signal string // its signal, as kill takes it
	exit   int    // a target's exit code after that signal
}

func wedgeStepRuns(t *testing.T) []wedgeStepRun {
	caddy, sandboxd := wedgeSteps(t, wedgeSection(t, repoRoot(t)))
	return []wedgeStepRun{
		{"step 1", caddy.script, "kill -QUIT $1", "-QUIT", 128 + int(syscall.SIGQUIT)},
		{"step 2", sandboxd.script, "kill -TERM $1", "-TERM", 128 + int(syscall.SIGTERM)},
	}
}

// standIn is a folder holding only the stand-in pgrep: the scripts run
// with it as their whole PATH. kill, echo, [ and set are shell builtins,
// so they need nothing else, and a real pgrep is never on the path, even
// when the stand-in cannot run (a temp folder mounted noexec).
func standIn(t *testing.T) string {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pgrep"), []byte(fakePgrep), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// runSealed runs script under sealKill, with the stand-in pgrep reporting
// pids, and returns its output, its exit code and the pgrep calls.
func runSealed(t *testing.T, bin, signal, script string, pids []string) (string, int, string) {
	t.Helper()
	calls := filepath.Join(t.TempDir(), "calls")
	run := exec.Command("sh", "-c", sealKill+script)
	run.Env = []string{
		"PATH=" + bin,
		"PGREP_PIDS=" + strings.Join(pids, " "),
		"PGREP_CALLS=" + calls,
		"SEAL_SIGNAL=" + signal,
	}
	out, err := run.CombinedOutput()
	code := 0
	if err != nil {
		code = -1
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		}
	}
	logged, _ := os.ReadFile(calls)
	return string(out), code, strings.TrimSpace(string(logged))
}

// startTargets starts n stand-ins for Caddy or sandboxd. With ownGroup
// each leads a process group of its own, so a signal to its group reaches
// it alone.
func startTargets(t *testing.T, n int, ownGroup bool) ([]*exec.Cmd, []string) {
	t.Helper()
	var targets []*exec.Cmd
	var pids []string
	for range n {
		c := exec.Command("sh", "-c", wedgeTarget)
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: ownGroup}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill() })
		targets = append(targets, c)
		pids = append(pids, strconv.Itoa(c.Process.Pid))
	}
	return targets, pids
}

// TestWedgeStepsRun runs the runbook's two scripts (review of #1940,
// P2-R3-1) as sh runs them in the pod, with a pgrep that reports real
// processes. With one match, that process gets the step's signal. With
// none, or two (a customer's caddy beside the edge's), the script says
// stop, fails, and signals nothing.
func TestWedgeStepsRun(t *testing.T) {
	bin := standIn(t)
	for _, step := range wedgeStepRuns(t) {
		safeToRun(t, step.name, step.script, step.kill)
		for _, matches := range []int{1, 0, 2} {
			t.Run(fmt.Sprintf("%s/%d matches", step.name, matches), func(t *testing.T) {
				targets, pids := startTargets(t, matches, false)
				out, code, calls := runSealed(t, bin, step.signal, step.script, pids)
				if matches == 1 {
					if code != 0 || !strings.Contains(out, "to "+pids[0]) {
						t.Errorf("one match: exit %d\n%s", code, out)
					}
				} else {
					want := fmt.Sprintf("stop: %d processes match, not 1. Nothing was signalled.", matches)
					if code != 1 || !strings.Contains(out, want) {
						t.Errorf("%d matches: want exit 1 and %q; got exit %d\n%s", matches, want, code, out)
					}
				}
				if calls == "" {
					t.Error("the stand-in pgrep was not run")
				}
				for _, c := range strings.Split(calls, "\n") {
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

// TestWedgeStepsRunSeal edits each runbook script so that $1, or the kill,
// names a process the stand-in pgrep did not report, and runs it: the
// seal refuses each edit, and no process gets a signal. The decoys are
// this test's own children, so a broken seal reaches nothing else. A
// process group stands for "set -- -1": the reviewer's edit, which here
// would signal every process the user may signal (P3-R4-1).
func TestWedgeStepsRunSeal(t *testing.T) {
	bin := standIn(t)
	for _, step := range wedgeStepRuns(t) {
		if !strings.Contains(step.script, step.kill) {
			t.Fatalf("%s has no %q: %s", step.name, step.kill, step.script)
		}
		for _, edit := range []struct {
			name string
			edit func(kill, decoy string) string
		}{
			{"$1 set to a PID pgrep did not report", func(kill, decoy string) string { return "set -- " + decoy + "; " + kill }},
			{"$1 set to a process group", func(kill, decoy string) string { return "set -- -" + decoy + "; " + kill }},
			{"a second PID after $1", func(kill, decoy string) string { return kill + " " + decoy }},
			{"another signal", func(_, decoy string) string { return "kill -KILL " + decoy }},
		} {
			t.Run(step.name+"/"+edit.name, func(t *testing.T) {
				targets, pids := startTargets(t, 1, false)
				decoys, decoyPIDs := startTargets(t, 1, true)
				script := strings.Replace(step.script, step.kill, edit.edit(step.kill, decoyPIDs[0]), 1)
				out, code, _ := runSealed(t, bin, step.signal, script, pids)
				if code != sealRefused || !strings.Contains(out, "seal: refused kill") || strings.Contains(out, "sent ") {
					t.Errorf("edited to %q: exit %d, want %d and a refusal\n%s", script, code, sealRefused, out)
				}
				for _, c := range append(targets, decoys...) {
					_ = c.Process.Signal(syscall.SIGKILL)
					if code := waitExit(t, c); code != -1 {
						t.Errorf("pid %d got a signal through the seal: it ended with %d", c.Process.Pid, code)
					}
				}
			})
		}
	}
	// What gets past a function is refused before anything runs.
	for _, bypass := range []string{"command kill -TERM $1", "builtin kill -TERM $1", "unset -f kill; kill -TERM $1",
		"eval kill -TERM $1", "exec kill -TERM $1", "PATH=/usr/bin pgrep -P 0 -x -f sandboxd"} {
		if reason := unsafeReason(bypass, "kill -TERM $1"); reason == "" {
			t.Errorf("%q would run", bypass)
		}
	}
}

// A stand-in pgrep that cannot run (a temp folder mounted noexec) fails
// the scripts; it never lets the shell find the real pgrep further down
// a PATH, which could match a real caddy or sandboxd on this machine
// (P3-R4-1).
func TestWedgeStepsRunNeverFindsTheRealPgrep(t *testing.T) {
	bin := standIn(t)
	if err := os.Chmod(filepath.Join(bin, "pgrep"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, step := range wedgeStepRuns(t) {
		targets, pids := startTargets(t, 1, false)
		out, code, calls := runSealed(t, bin, step.signal, step.script, pids)
		if code != 1 || !strings.Contains(out, "Permission denied") || !strings.Contains(out, "stop: 0 processes match") || calls != "" {
			t.Errorf("%s with a stand-in that cannot run: exit %d, calls %q\n%s", step.name, code, calls, out)
		}
		_ = targets[0].Process.Signal(syscall.SIGKILL)
		if code := waitExit(t, targets[0]); code != -1 {
			t.Errorf("%s signalled its target with no pgrep: it ended with %d", step.name, code)
		}
	}
}

// safeToRun stops the test before it runs a script the seal could not
// hold: words that get past the kill function or reach a real pgrep or
// kill, and any kill but the one to the PID the script counted. The seal
// (sealKill) is what holds at run time; this is the first line.
func safeToRun(t *testing.T, name, script, kill string) {
	t.Helper()
	if reason := unsafeReason(script, kill); reason != "" {
		t.Fatalf("%s is not run: %s: %s", name, reason, script)
	}
}

// unsafeReason says why script is not safe to run, or "".
func unsafeReason(script, kill string) string {
	for _, bad := range []string{"pkill", "killall", "/pgrep", "/kill"} {
		if strings.Contains(script, bad) {
			return fmt.Sprintf("it has %q, which reaches real processes", bad)
		}
	}
	for _, bad := range []string{"command", "builtin", "unset", "eval", "exec", "PATH"} {
		if regexp.MustCompile(`\b` + bad + `\b`).MatchString(script) {
			return fmt.Sprintf("it has %q, which gets past the test's kill function or its PATH", bad)
		}
	}
	kills := regexp.MustCompile(`\bkill\b[^;&|]*`).FindAllString(script, -1)
	if len(kills) == 0 {
		return "it sends no signal"
	}
	for _, k := range kills {
		if strings.TrimSpace(k) != kill {
			return fmt.Sprintf("%q may signal another process than the one it counted (want %q)", strings.TrimSpace(k), kill)
		}
	}
	return ""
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

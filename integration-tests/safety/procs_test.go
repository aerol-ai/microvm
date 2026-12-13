package safety

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// needSIGINT fails a test that stops a run with SIGINT, as a terminal's
// Ctrl-C does, when this process started with SIGINT ignored. The runs it
// starts then start with SIGINT ignored too: an ignored signal stays
// ignored across fork and exec, and bash cannot trap a signal that was
// ignored when it started. The run never sees the Ctrl-C, and the test
// fails far from the cause, after a long wait.
//
// go test never starts the test binary that way: it takes SIGINT itself
// (signal.Notify), which un-ignores it for the binary. A test binary run
// on its own does get it ignored, under `trap "" INT` or as a background
// job of a script (`./safety.test &`).
//
// It fails and does not skip: a skip passes in a plain run, so the Ctrl-C
// paths would look tested when they were not.
func needSIGINT(t *testing.T) {
	t.Helper()
	if signal.Ignored(syscall.SIGINT) {
		t.Fatal(sigintIgnoredMsg)
	}
}

const sigintIgnoredMsg = "SIGINT is ignored in this test process, so the runs this test starts ignore it too and its Ctrl-C cannot stop them. " +
	"Run the tests with go test, or run the test binary in the foreground and not under trap \"\" INT: " +
	"a background job of a script (./safety.test &) starts with SIGINT ignored"

// groupHasCommand reports whether a process in process group pgid runs
// exactly args (its arguments joined by spaces). pgrep -g -x -f is used
// when it is on PATH; a Linux host without procps has no pgrep, and there
// the same list is read from /proc. With neither, the test is skipped.
func groupHasCommand(t *testing.T, pgid int, args string) bool {
	t.Helper()
	if _, err := exec.LookPath("pgrep"); err == nil {
		return exec.Command("pgrep", "-g", strconv.Itoa(pgid), "-x", "-f", args).Run() == nil
	}
	return procGroupHas(procList(t), pgid, args)
}

// pidsRunning lists the processes whose command line holds text: pgrep -f
// when pgrep is on PATH, else /proc, as groupHasCommand does.
func pidsRunning(t *testing.T, text string) []int {
	t.Helper()
	if _, err := exec.LookPath("pgrep"); err == nil {
		out, _ := exec.Command("pgrep", "-f", text).Output()
		var pids []int
		for _, f := range strings.Fields(string(out)) {
			if pid, err := strconv.Atoi(f); err == nil {
				pids = append(pids, pid)
			}
		}
		return pids
	}
	return procPids(procList(t), text)
}

type procEntry struct {
	pid, pgid int
	args      string
}

// procList reads every process's group and command line from /proc. A
// process that ends while it is read is left out, as it is from pgrep.
func procList(t *testing.T) []procEntry {
	t.Helper()
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		t.Skipf("no pgrep on PATH, and no /proc to read the processes from: %v", err)
	}
	var out []procEntry
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + d.Name() + "/stat")
		if err != nil {
			continue
		}
		// The name (field 2) is in parentheses and may hold spaces and
		// parentheses itself, so the fields are counted from the last ")":
		// state, parent, process group.
		i := bytes.LastIndexByte(stat, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(stat[i+1:]))
		if len(f) < 3 {
			continue
		}
		pgid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		// Kernel threads and zombies have no command line; pgrep -f
		// matches them by name, which no caller here looks for.
		cmdline, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil || len(cmdline) == 0 {
			continue
		}
		args := strings.ReplaceAll(strings.TrimRight(string(cmdline), "\x00"), "\x00", " ")
		out = append(out, procEntry{pid: pid, pgid: pgid, args: args})
	}
	return out
}

func procGroupHas(list []procEntry, pgid int, args string) bool {
	for _, p := range list {
		if p.pgid == pgid && p.args == args {
			return true
		}
	}
	return false
}

func procPids(list []procEntry, text string) []int {
	var pids []int
	for _, p := range list {
		if strings.Contains(p.args, text) {
			pids = append(pids, p.pid)
		}
	}
	return pids
}

// The /proc reading that stands in for a missing pgrep finds a process by
// its group and whole command line, as pgrep -g -x -f does, and by part of
// its command line, as pgrep -f does. Where pgrep is on PATH, it gives the
// same answers.
func TestProcListFindsWhatPgrepFinds(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc on this host; pgrep is used here")
	}
	// A sleep length no other process uses, to find the process by.
	marker := fmt.Sprintf("%d.%03d", 60+os.Getpid()%30, time.Now().Nanosecond()/1e6)
	cmd := exec.Command("sleep", marker)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid, args := cmd.Process.Pid, "sleep "+marker

	list := procList(t)
	for _, c := range []struct {
		name string
		pgid int
		args string
		want bool
	}{
		{"its group and command", pid, args, true},
		{"another group", syscall.Getpgrp(), args, false},
		{"part of its command", pid, "sleep", false},
	} {
		if got := procGroupHas(list, c.pgid, c.args); got != c.want {
			t.Errorf("/proc, %s: %v, want %v", c.name, got, c.want)
		}
		if _, err := exec.LookPath("pgrep"); err == nil {
			if got := groupHasCommand(t, c.pgid, c.args); got != c.want {
				t.Errorf("pgrep, %s: %v, want %v", c.name, got, c.want)
			}
		}
	}
	if got := procPids(list, args); !slices.Equal(got, []int{pid}) {
		t.Errorf("/proc pids running %q = %v, want [%d]", args, got, pid)
	}
	if _, err := exec.LookPath("pgrep"); err == nil {
		if got := pidsRunning(t, args); !slices.Equal(got, []int{pid}) {
			t.Errorf("pgrep pids running %q = %v, want [%d]", args, got, pid)
		}
	}
}

// needSIGINT fails, with its message, in a test binary that starts with
// SIGINT ignored. The binary runs itself under bash's `trap "" INT`, so
// this process's own SIGINT handling never changes: a parallel test's
// child started meanwhile would inherit an ignored SIGINT.
func TestNeedSIGINTFailsWhenSIGINTIsIgnored(t *testing.T) {
	if os.Getenv("SAFETY_SIGINT_IGNORED_CHILD") == "1" {
		needSIGINT(t)
		return
	}
	needTools(t)
	child := exec.Command("bash", "-c", `trap "" INT; exec "$0" -test.run '^TestNeedSIGINTFailsWhenSIGINTIsIgnored$' -test.count=1`, os.Args[0])
	child.Env = append(os.Environ(), "SAFETY_SIGINT_IGNORED_CHILD=1")
	out, err := child.CombinedOutput()
	if err == nil || !strings.Contains(string(out), sigintIgnoredMsg) {
		t.Fatalf("with SIGINT ignored: err %v, want a failure with the message; output:\n%s", err, out)
	}
	// This process was started by go test (or by hand, in the
	// foreground): SIGINT is not ignored, and the tests that send it run.
	needSIGINT(t)
}

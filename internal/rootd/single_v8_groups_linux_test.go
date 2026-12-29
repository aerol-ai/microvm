//go:build linux

package rootd

import (
	"bufio"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestStopSingleV8GroupsOnLinux (#2367): real processes, real pidfds, real
// /proc. Single's jailed workerd (one that stops on SIGTERM, one that
// ignores it) and its unjailed one are gone after the stop. The helper's
// group with single's shape of name, and a process in the hosts' cgroup
// that is not workerd, keep running. As root, on a writable cgroup v2
// mount, with a static test binary, the cgroups and chroots are real ones
// and the stop reads them from the kernel; elsewhere their listing and
// /proc's answers stand in, and the signals are still the kernel's.
func TestStopSingleV8GroupsOnLinux(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	// The binary each group runs: the test binary, as workerd.
	install := func(dir string) string {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(dir, "workerd")
		if err := os.WriteFile(bin, raw, 0o755); err != nil {
			t.Fatal(err)
		}
		return bin
	}
	for _, key := range []string{"t1", "t2", "aerolvm-isolate-x"} {
		install(filepath.Join(base, key))
	}
	unjailedBin := install(filepath.Join(t.TempDir(), "bin"))

	g := SingleV8Groups{Mount: "/sys/fs/cgroup", ChrootBase: base, Workerd: unjailedBin, Grace: 300 * time.Millisecond, KillWait: 5 * time.Second}
	real := realV8Cgroups(t, self)
	if real != "" {
		g.JailRoot, g.Hosts = real, real+"-hosts"
	} else {
		g.JailRoot, g.Hosts = "/aerolvm-isolate", "/aerolvm-isolate-hosts"
	}
	jailed := func(key string) string { return g.JailRoot + "/aerolvm-isolate-" + key }
	// start starts a stand-in in mode, chrooted at chroot when real, and
	// puts it in cgroup when real.
	type standIn struct {
		cmd            *exec.Cmd
		cgroup, chroot string
		exe            string
	}
	start := func(mode, cgroup, chroot, bin string, argv ...string) standIn {
		s := standIn{cgroup: cgroup, chroot: chroot, exe: bin}
		path := bin
		if real != "" && chroot != "" {
			path = "/workerd"
		}
		s.cmd = exec.Command(path, argv...)
		if real != "" && chroot != "" {
			s.cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: chroot}
		}
		s.cmd.Env = append(os.Environ(), singleWorkerModeEnv+"="+mode)
		out, err := s.cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.cmd.Process.Kill(); _ = s.cmd.Wait() })
		if mode != "" {
			line, err := bufio.NewReader(out).ReadString('\n')
			if err != nil || line != "ready\n" {
				t.Fatalf("stand-in %s: %q, %v", path, line, err)
			}
		}
		if real != "" {
			if err := os.WriteFile(filepath.Join(g.Mount, cgroup, "cgroup.procs"), []byte(strconv.Itoa(s.cmd.Process.Pid)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	stops := start("term", jailed("t1"), filepath.Join(base, "t1"), filepath.Join(base, "t1", "workerd"))
	stubborn := start("ignore-term", jailed("t2"), filepath.Join(base, "t2"), filepath.Join(base, "t2", "workerd"))
	unjailed := start("term", g.Hosts, "", unjailedBin)
	helpers := start("term", jailed("x"), filepath.Join(base, "aerolvm-isolate-x"), filepath.Join(base, "aerolvm-isolate-x", "workerd"))
	other := start("", g.Hosts, "", "sleep", "60")
	all := []standIn{stops, stubborn, unjailed, helpers, other}

	if real == "" {
		// /proc's answers for what a real run reads from the kernel.
		mount := t.TempDir()
		g.Mount = mount
		for _, s := range all[:4] {
			if err := os.MkdirAll(filepath.Join(mount, s.cgroup), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		info := map[int]standIn{}
		for _, s := range all {
			info[s.cmd.Process.Pid] = s
		}
		oldPIDs, oldCgroup, oldRoot, oldExe := singleGroupPIDs, singleProcCgroup, singleProcRoot, singleProcExe
		t.Cleanup(func() {
			singleGroupPIDs, singleProcCgroup, singleProcRoot, singleProcExe = oldPIDs, oldCgroup, oldRoot, oldExe
		})
		singleGroupPIDs = func(file string) ([]int, error) {
			var pids []int
			for _, s := range all {
				if filepath.Join(mount, s.cgroup, "cgroup.procs") == file {
					pids = append(pids, s.cmd.Process.Pid)
				}
			}
			return pids, nil
		}
		singleProcCgroup = func(pid int) (string, error) { return info[pid].cgroup, nil }
		singleProcRoot = func(pid int) (string, error) {
			if c := info[pid].chroot; c != "" {
				return c, nil
			}
			return "/", nil
		}
		singleProcExe = func(pid int) (string, error) {
			if info[pid].cmd.Path == "sleep" || strings.HasSuffix(info[pid].cmd.Path, "/sleep") {
				return info[pid].cmd.Path, nil
			}
			return info[pid].exe, nil
		}
	}

	begin := time.Now()
	res := StopSingleV8Groups(g)
	took := time.Since(begin)
	var stopped []int
	for _, p := range res.Stopped {
		stopped = append(stopped, p.PID)
	}
	slices.Sort(stopped)
	want := []int{stops.cmd.Process.Pid, stubborn.cmd.Process.Pid, unjailed.cmd.Process.Pid}
	slices.Sort(want)
	if fmt.Sprint(stopped) != fmt.Sprint(want) || len(res.Errors) != 0 {
		t.Fatalf("stopped %v, want %v; errors %q", stopped, want, res.Errors)
	}
	if len(res.Left) != 1 || res.Left[0].PID != other.cmd.Process.Pid || !strings.Contains(res.Left[0].Why, "does not run "+unjailedBin) {
		t.Fatalf("left %+v", res.Left)
	}
	for _, c := range []standIn{stops, unjailed} {
		if _ = c.cmd.Wait(); !c.cmd.ProcessState.Sys().(syscall.WaitStatus).Signaled() ||
			c.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
			t.Errorf("pid %d ended with %v, want SIGTERM", c.cmd.Process.Pid, c.cmd.ProcessState)
		}
	}
	if _ = stubborn.cmd.Wait(); stubborn.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Errorf("the workerd that ignores SIGTERM ended with %v, want SIGKILL", stubborn.cmd.ProcessState)
	}
	if !alive(helpers.cmd.Process.Pid) || !alive(other.cmd.Process.Pid) {
		t.Fatalf("a process the stop must leave is gone: the helper's %v, other %v", alive(helpers.cmd.Process.Pid), alive(other.cmd.Process.Pid))
	}
	// The jailed groups' cgroups went; the helper's and the hosts' stay.
	wantRemoved := []string{filepath.Join(g.Mount, jailed("t1")), filepath.Join(g.Mount, jailed("t2"))}
	if fmt.Sprint(res.Removed) != fmt.Sprint(wantRemoved) {
		t.Fatalf("removed %q, want %q", res.Removed, wantRemoved)
	}
	for _, cg := range []string{jailed("x"), g.Hosts} {
		if _, err := os.Stat(filepath.Join(g.Mount, cg)); err != nil {
			t.Fatalf("cgroup %s: %v", cg, err)
		}
	}
	if took < g.Grace || took > g.Grace+2*g.KillWait {
		t.Fatalf("the stop took %v", took)
	}
	t.Logf("real cgroups and chroots: %v; took %v", real != "", took)
}

// realV8Cgroups makes a jail cgroup root and a hosts' cgroup of the test's
// own under the cgroup v2 mount, and the groups' cgroups in the first, when
// this process may (root on a writable mount) and its binary runs in a
// chroot with nothing else in it (static). It returns the jail cgroup root
// ("" when it cannot) and removes them all at the end.
func realV8Cgroups(t *testing.T, self string) string {
	if os.Geteuid() != 0 {
		return ""
	}
	f, err := elf.Open(self)
	if err != nil {
		return ""
	}
	dynamic := slices.ContainsFunc(f.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
	_ = f.Close()
	if dynamic {
		t.Logf("the test binary needs its loader, so it cannot run in an empty chroot (build with CGO_ENABLED=0): the cgroups' listing stands in")
		return ""
	}
	root := fmt.Sprintf("/aerolvm-test-%d-v8", os.Getpid())
	dirs := []string{root + "-hosts"}
	for _, key := range []string{"t1", "t2", "x"} {
		dirs = append(dirs, root+"/aerolvm-isolate-"+key)
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join("/sys/fs/cgroup", d), 0o755); err != nil {
			t.Logf("no cgroup of its own (%v): the cgroups' listing stands in", err)
			return ""
		}
	}
	t.Cleanup(func() {
		// The processes' own cleanups ran first and reaped them; a cgroup
		// is removed only once the kernel has emptied it.
		for _, d := range append(dirs, root) {
			for i := 0; i < 50; i++ {
				if err := os.Remove(filepath.Join("/sys/fs/cgroup", d)); err == nil || os.IsNotExist(err) {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	})
	return root
}

// TestRemoveEmptiedCgroup: for a moment after a cgroup's last process
// exits, the kernel can still call it busy. So EBUSY is tried again until
// the deadline, and any other error ends the try at once. rmdir("/") is
// EBUSY on Linux for every user, before any permission check, so "/"
// stands in for a busy cgroup; nothing can be removed there.
func TestRemoveEmptiedCgroup(t *testing.T) {
	dir := t.TempDir()
	empty, full := filepath.Join(dir, "empty"), filepath.Join(dir, "full")
	for _, d := range []string{empty, filepath.Join(full, "child")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		dir    string
		wait   time.Duration // until the deadline
		want   error
		atOnce bool // returns before the deadline
	}{
		{"an emptied cgroup goes", empty, time.Second, nil, true},
		{"a cgroup already gone counts as removed", filepath.Join(dir, "gone"), time.Second, nil, true},
		{"a refusal other than busy ends at once", full, time.Second, syscall.ENOTEMPTY, true},
		{"a busy cgroup is tried again until the deadline", "/", 50 * time.Millisecond, syscall.EBUSY, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			err := removeEmptiedCgroup(tc.dir, start.Add(tc.wait))
			took := time.Since(start)
			if !errors.Is(err, tc.want) {
				t.Fatalf("removeEmptiedCgroup(%s) = %v, want %v", tc.dir, err, tc.want)
			}
			if tc.atOnce && took >= tc.wait {
				t.Fatalf("took %v, want an answer before the deadline (%v)", took, tc.wait)
			}
			if !tc.atOnce && took < tc.wait {
				t.Fatalf("gave up after %v, want tries until the deadline (%v)", took, tc.wait)
			}
		})
	}
}

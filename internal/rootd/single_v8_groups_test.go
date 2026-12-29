package rootd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/rootpolicy"
	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// fakeV8Proc is what /proc says about one pid, and the cgroup whose
// cgroup.procs lists it.
type fakeV8Proc struct {
	listedIn, cgroup, root, exe string
	openErr, rootErr, exeErr    error
}

// fakeV8Host replaces the stop's host seams over a cgroup mount at mount
// (a temp folder: its folders are real, its listings and /proc are not).
// opened says which pids the stop held.
func fakeV8Host(t *testing.T, mount string, procs map[int]fakeV8Proc, held map[int]*fakeWorker, listErr map[string]error) (opened func(int) bool) {
	t.Helper()
	var mu sync.Mutex
	open := map[int]bool{}
	oldPIDs, oldOpen, oldCgroup, oldExe, oldRoot := singleGroupPIDs, openSingleProc, singleProcCgroup, singleProcExe, singleProcRoot
	t.Cleanup(func() {
		singleGroupPIDs, openSingleProc, singleProcCgroup, singleProcExe, singleProcRoot = oldPIDs, oldOpen, oldCgroup, oldExe, oldRoot
	})
	singleGroupPIDs = func(file string) ([]int, error) {
		cg, ok := strings.CutPrefix(filepath.Dir(file), mount)
		if !ok || filepath.Base(file) != "cgroup.procs" {
			t.Errorf("listed %s", file)
		}
		var pids []int
		for pid, p := range procs {
			if p.listedIn == cg {
				pids = append(pids, pid)
			}
		}
		slices.Sort(pids)
		return pids, listErr[cg]
	}
	openSingleProc = func(pid int) (hostproc.Process, error) {
		if err := procs[pid].openErr; err != nil {
			return nil, err
		}
		mu.Lock()
		open[pid] = true
		mu.Unlock()
		return held[pid], nil
	}
	singleProcCgroup = func(pid int) (string, error) {
		if procs[pid].cgroup == "" {
			return "", os.ErrNotExist
		}
		return procs[pid].cgroup, nil
	}
	singleProcRoot = func(pid int) (string, error) { return procs[pid].root, procs[pid].rootErr }
	singleProcExe = func(pid int) (string, error) { return procs[pid].exe, procs[pid].exeErr }
	return func(pid int) bool {
		mu.Lock()
		defer mu.Unlock()
		return open[pid]
	}
}

// v8GroupsAt is single's V8 cgroups on a VM, on the cgroup mount at mount.
func v8GroupsAt(mount string) SingleV8Groups {
	return SingleV8Groups{Mount: mount, JailRoot: "/aerolvm-isolate", Hosts: "/aerolvm-isolate-hosts",
		ChrootBase: "/srv/isolate-jail", Workerd: "/usr/local/bin/workerd", Grace: 50 * time.Millisecond, KillWait: 50 * time.Millisecond}
}

// jailedV8 is single's workerd for group key, as /proc names it.
func jailedV8(key string) fakeV8Proc {
	cg := "/aerolvm-isolate/aerolvm-isolate-" + key
	return fakeV8Proc{listedIn: cg, cgroup: cg, root: "/srv/isolate-jail/" + key, exe: "/srv/isolate-jail/" + key + "/workerd"}
}

// TestStopSingleV8Groups (#2367): the V8 group hosts privilege mode single
// left are stopped before split's sandboxd starts, jailed or not, whatever
// their key's length; the helper's own groups, and anything that is not
// single's workerd, are not.
func TestStopSingleV8Groups(t *testing.T) {
	// 60 characters: aerolvm-isolate-<key> is 76, past the helper's ids,
	// so split's sweep never lists it.
	long := strings.Repeat("k", 60)
	unjailed := fakeV8Proc{listedIn: "/aerolvm-isolate-hosts", cgroup: "/aerolvm-isolate-hosts", root: "/", exe: "/usr/local/bin/workerd"}
	with := func(p fakeV8Proc, edit func(*fakeV8Proc)) fakeV8Proc { edit(&p); return p }
	for _, tc := range []struct {
		name    string
		dirs    []string // under the jail cgroup root
		files   []string // under the jail cgroup root: what a cgroup should not hold
		procs   map[int]fakeV8Proc
		exitOn  map[int][]syscall.Signal
		listErr map[string]error
		stopped []int
		left    map[int]string // pid -> part of why
		errs    []string
		removed []string // under the jail cgroup root
		signals map[int]string
	}{
		{
			name: "a node that was always split: the helper's groups stay",
			dirs: []string{"t1", "aerolvm-isolate-x"},
			procs: map[int]fakeV8Proc{
				10: {listedIn: "/aerolvm-isolate/t1", cgroup: "/aerolvm-isolate/t1", root: "/srv/isolate-jail/t1", exe: "/srv/isolate-jail/t1/workerd"},
				// The helper's group for a tenant whose key starts with
				// aerolvm-isolate-: single's shape of name, the helper's root.
				11: {listedIn: "/aerolvm-isolate/aerolvm-isolate-x", cgroup: "/aerolvm-isolate/aerolvm-isolate-x",
					root: "/srv/isolate-jail/aerolvm-isolate-x", exe: "/srv/isolate-jail/aerolvm-isolate-x/workerd"},
			},
			signals: map[int]string{10: "", 11: ""},
		},
		{
			name:    "single's jailed groups stop on SIGTERM, a long key too, and their cgroups go",
			dirs:    []string{"aerolvm-isolate-t1", "aerolvm-isolate-" + long},
			procs:   map[int]fakeV8Proc{20: jailedV8("t1"), 21: with(jailedV8(long), func(p *fakeV8Proc) { p.root += " (deleted)"; p.exe += " (deleted)" })},
			exitOn:  map[int][]syscall.Signal{20: {syscall.SIGTERM}, 21: {syscall.SIGTERM}},
			stopped: []int{20, 21},
			removed: []string{"aerolvm-isolate-" + long, "aerolvm-isolate-t1"},
			signals: map[int]string{20: "terminated", 21: "terminated"},
		},
		{
			name:    "an unjailed group, run from a workerd since replaced, is stopped; the hosts' cgroup stays",
			procs:   map[int]fakeV8Proc{30: with(unjailed, func(p *fakeV8Proc) { p.exe += " (deleted)" })},
			exitOn:  map[int][]syscall.Signal{30: {syscall.SIGTERM}},
			stopped: []int{30},
			signals: map[int]string{30: "terminated"},
		},
		{
			name:    "a workerd that ignores SIGTERM is killed",
			dirs:    []string{"aerolvm-isolate-t1"},
			procs:   map[int]fakeV8Proc{40: jailedV8("t1")},
			exitOn:  map[int][]syscall.Signal{40: {syscall.SIGKILL}},
			stopped: []int{40},
			removed: []string{"aerolvm-isolate-t1"},
			signals: map[int]string{40: "terminated,killed"},
		},
		{
			// A real cgroup holds no files of its own; one that does stands
			// in for a removal the kernel refuses for good (ENOTEMPTY).
			name:    "a cgroup that cannot be removed is said; its workerd still counts as stopped",
			dirs:    []string{"aerolvm-isolate-t1"},
			files:   []string{"aerolvm-isolate-t1/left"},
			procs:   map[int]fakeV8Proc{42: jailedV8("t1")},
			exitOn:  map[int][]syscall.Signal{42: {syscall.SIGTERM}},
			stopped: []int{42},
			errs:    []string{"aerolvm-isolate-t1: remove "},
			signals: map[int]string{42: "terminated"},
		},
		{
			name:    "a workerd still there after SIGKILL is said, and its cgroup stays",
			dirs:    []string{"aerolvm-isolate-t1"},
			procs:   map[int]fakeV8Proc{41: jailedV8("t1")},
			errs:    []string{"pid 41 (cgroup /aerolvm-isolate/aerolvm-isolate-t1) is still there"},
			signals: map[int]string{41: "terminated,killed"},
		},
		{
			name: "what is not single's workerd is left alone and said, and its cgroup stays",
			dirs: []string{"aerolvm-isolate-t1"},
			procs: map[int]fakeV8Proc{
				50: with(jailedV8("t1"), func(p *fakeV8Proc) { p.root = "/srv/isolate-jail/t2" }),
				51: with(jailedV8("t1"), func(p *fakeV8Proc) { p.rootErr = errors.New("permission denied") }),
				52: with(jailedV8("t1"), func(p *fakeV8Proc) { p.exe = "/srv/isolate-jail/t1/sh" }),
				53: with(jailedV8("t1"), func(p *fakeV8Proc) { p.exeErr = errors.New("no such process") }),
				54: with(unjailed, func(p *fakeV8Proc) { p.root = "/srv/x" }),
				55: with(unjailed, func(p *fakeV8Proc) { p.exe = "/usr/bin/sleep" }),
			},
			left: map[int]string{50: "not single's chroot /srv/isolate-jail/t1", 51: "root folder cannot be read", 52: "does not run /srv/isolate-jail/t1/workerd",
				53: "binary cannot be read", 54: "single's unjailed workerd has none", 55: "does not run /usr/local/bin/workerd"},
			signals: map[int]string{50: "", 51: "", 52: "", 53: "", 54: "", 55: ""},
		},
		{
			name: "a cgroup single's group and the helper's share: single's workerd goes, the helper's and the cgroup stay",
			dirs: []string{"aerolvm-isolate-x"},
			procs: map[int]fakeV8Proc{
				60: jailedV8("x"),
				61: with(jailedV8("x"), func(p *fakeV8Proc) {
					p.root, p.exe = "/srv/isolate-jail/aerolvm-isolate-x", "/srv/isolate-jail/aerolvm-isolate-x/workerd"
				}),
			},
			exitOn:  map[int][]syscall.Signal{60: {syscall.SIGTERM}, 61: {syscall.SIGTERM}},
			stopped: []int{60},
			signals: map[int]string{60: "terminated", 61: ""},
		},
		{
			name: "a process gone, or moved, is not the cgroup's to stop",
			dirs: []string{"aerolvm-isolate-t1"},
			procs: map[int]fakeV8Proc{
				70: with(jailedV8("t1"), func(p *fakeV8Proc) { p.cgroup = "/aerolvm-isolate/t1" }),
				71: with(jailedV8("t1"), func(p *fakeV8Proc) { p.cgroup = "" }),
				72: with(jailedV8("t1"), func(p *fakeV8Proc) { p.openErr = hostproc.ErrGone }),
			},
			signals: map[int]string{70: "", 71: ""},
		},
		{
			name: "a pid that cannot be held is said, and its cgroup stays",
			dirs: []string{"aerolvm-isolate-t1"},
			procs: map[int]fakeV8Proc{
				80: with(jailedV8("t1"), func(p *fakeV8Proc) { p.openErr = hostproc.ErrUnsupported }),
				81: jailedV8("t1"),
			},
			exitOn:  map[int][]syscall.Signal{81: {syscall.SIGTERM}},
			stopped: []int{81},
			errs:    []string{"pid 80 in "},
			signals: map[int]string{81: "terminated"},
		},
		{
			name:    "a cgroup that cannot be listed is said",
			listErr: map[string]error{"/aerolvm-isolate-hosts": errors.New("permission denied")},
			errs:    []string{"aerolvm-isolate-hosts: permission denied"},
		},
		{
			name: "folders that are not single's groups are not looked in",
			dirs: []string{"aerolvm-isolate--dash", "aerolvm-isolate-a..b", "aerolvm-isolate-"},
			procs: map[int]fakeV8Proc{
				90: {listedIn: "/aerolvm-isolate/aerolvm-isolate--dash", cgroup: "/aerolvm-isolate/aerolvm-isolate--dash", root: "/srv/isolate-jail/-dash", exe: "/srv/isolate-jail/-dash/workerd"},
				91: {listedIn: "/aerolvm-isolate/aerolvm-isolate-a..b", cgroup: "/aerolvm-isolate/aerolvm-isolate-a..b", root: "/srv/isolate-jail/a..b", exe: "/srv/isolate-jail/a..b/workerd"},
			},
			signals: map[int]string{90: "", 91: ""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mount := t.TempDir()
			g := v8GroupsAt(mount)
			for _, d := range append([]string{"x"}, tc.dirs...) {
				if err := os.MkdirAll(filepath.Join(mount, "aerolvm-isolate", d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, f := range tc.files {
				if err := os.WriteFile(filepath.Join(mount, "aerolvm-isolate", f), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			// A file with a group's name is no group.
			if err := os.WriteFile(filepath.Join(mount, "aerolvm-isolate", "aerolvm-isolate-file"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			held := map[int]*fakeWorker{}
			for pid := range tc.procs {
				held[pid] = newFakeWorker(pid, tc.exitOn[pid]...)
			}
			opened := fakeV8Host(t, mount, tc.procs, held, tc.listErr)
			res := StopSingleV8Groups(g)
			var stopped []int
			for _, p := range res.Stopped {
				stopped = append(stopped, p.PID)
				info := tc.procs[p.PID]
				if p.Exe != info.exe || p.Root != info.root || p.Cgroup != info.cgroup {
					t.Errorf("stopped %+v, want what /proc says: %+v", p, info)
				}
				if key, _ := strings.CutPrefix(filepath.Base(info.cgroup), "aerolvm-isolate-"); info.root != "/" && p.Group != key {
					t.Errorf("stopped %+v, want group %q", p, key)
				}
			}
			slices.Sort(stopped)
			if fmt.Sprint(stopped) != fmt.Sprint(tc.stopped) {
				t.Errorf("stopped %v, want %v", stopped, tc.stopped)
			}
			if len(res.Left) != len(tc.left) {
				t.Errorf("left %+v, want %v", res.Left, tc.left)
			}
			for _, p := range res.Left {
				if want := tc.left[p.PID]; want == "" || !strings.Contains(p.Why, want) {
					t.Errorf("left pid %d because %q, want %q", p.PID, p.Why, want)
				}
			}
			if len(res.Errors) != len(tc.errs) {
				t.Fatalf("errors %q, want %q", res.Errors, tc.errs)
			}
			for i, want := range tc.errs {
				if !strings.Contains(res.Errors[i], want) {
					t.Errorf("error %q, want %q", res.Errors[i], want)
				}
			}
			for pid, want := range tc.signals {
				if got := held[pid].signals(); got != want {
					t.Errorf("pid %d got signals %q, want %q", pid, got, want)
				}
			}
			for pid, w := range held {
				if opened(pid) && !w.closed {
					t.Errorf("pid %d still held", pid)
				}
			}
			var removed []string
			for _, d := range res.Removed {
				removed = append(removed, strings.TrimPrefix(d, filepath.Join(mount, "aerolvm-isolate")+"/"))
			}
			if fmt.Sprint(removed) != fmt.Sprint(tc.removed) {
				t.Errorf("removed %q, want %q", removed, tc.removed)
			}
			for _, d := range append([]string{"x"}, tc.dirs...) {
				_, err := os.Stat(filepath.Join(mount, "aerolvm-isolate", d))
				if gone := errors.Is(err, os.ErrNotExist); gone != slices.Contains(tc.removed, d) {
					t.Errorf("cgroup %s: removed %v (%v)", d, gone, err)
				}
			}
		})
	}
}

// TestStopSingleV8GroupsJailRootUnreadable: a jail cgroup root that
// cannot be read is said, and the hosts' cgroup is still looked in. A file
// stands in for it, so the read fails for root too (ENOTDIR).
func TestStopSingleV8GroupsJailRootUnreadable(t *testing.T) {
	mount := t.TempDir()
	g := v8GroupsAt(mount)
	if err := os.WriteFile(filepath.Join(mount, "aerolvm-isolate"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	unjailed := fakeV8Proc{listedIn: "/aerolvm-isolate-hosts", cgroup: "/aerolvm-isolate-hosts", root: "/", exe: "/usr/local/bin/workerd"}
	held := map[int]*fakeWorker{30: newFakeWorker(30, syscall.SIGTERM)}
	fakeV8Host(t, mount, map[int]fakeV8Proc{30: unjailed}, held, nil)
	res := StopSingleV8Groups(g)
	if want := "list " + filepath.Join(mount, "aerolvm-isolate") + ": "; len(res.Errors) != 1 || !strings.HasPrefix(res.Errors[0], want) {
		t.Fatalf("errors %q, want one that starts %q", res.Errors, want)
	}
	if len(res.Stopped) != 1 || res.Stopped[0].PID != 30 {
		t.Fatalf("stopped %+v, want the unjailed group's workerd", res.Stopped)
	}
}

// TestStopSingleV8GroupsJailRootIsTheMount: with the jail cgroup root at
// the mount itself, the hosts' cgroup is one of its folders with a group's
// shape of name ("hosts"). It is looked in once, as the hosts' cgroup.
func TestStopSingleV8GroupsJailRootIsTheMount(t *testing.T) {
	mount := t.TempDir()
	g := v8GroupsAt(mount)
	g.JailRoot = "/"
	for _, d := range []string{"aerolvm-isolate-hosts", "aerolvm-isolate-t1"} {
		if err := os.MkdirAll(filepath.Join(mount, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	procs := map[int]fakeV8Proc{
		10: {listedIn: "/aerolvm-isolate-hosts", cgroup: "/aerolvm-isolate-hosts", root: "/", exe: "/usr/local/bin/workerd"},
		11: {listedIn: "/aerolvm-isolate-t1", cgroup: "/aerolvm-isolate-t1", root: "/srv/isolate-jail/t1", exe: "/srv/isolate-jail/t1/workerd"},
	}
	held := map[int]*fakeWorker{10: newFakeWorker(10, syscall.SIGTERM), 11: newFakeWorker(11, syscall.SIGTERM)}
	var mu sync.Mutex
	listed := map[string]int{}
	fakeV8Host(t, mount, procs, held, nil)
	pids := singleGroupPIDs
	singleGroupPIDs = func(file string) ([]int, error) {
		mu.Lock()
		listed[filepath.Base(filepath.Dir(file))]++
		mu.Unlock()
		return pids(file)
	}
	res := StopSingleV8Groups(g)
	if len(res.Stopped) != 2 || len(res.Left)+len(res.Errors) != 0 || listed["aerolvm-isolate-hosts"] != 1 {
		t.Fatalf("result %+v, listed %v", res, listed)
	}
	if fmt.Sprint(res.Removed) != fmt.Sprint([]string{filepath.Join(mount, "aerolvm-isolate-t1")}) {
		t.Fatalf("removed %q", res.Removed)
	}
}

// TestStopSingleV8GroupsHoldsBeforeReading (#2367): each pid is held
// before anything about it is read by pid. Read first and held after, a
// pid reused between the two would be held unchecked, and signalled.
func TestStopSingleV8GroupsHoldsBeforeReading(t *testing.T) {
	mount := t.TempDir()
	if err := os.MkdirAll(filepath.Join(mount, "aerolvm-isolate", "aerolvm-isolate-t1"), 0o755); err != nil {
		t.Fatal(err)
	}
	procs := map[int]fakeV8Proc{
		10: jailedV8("t1"),
		20: {listedIn: "/aerolvm-isolate-hosts", cgroup: "/aerolvm-isolate-hosts", root: "/", exe: "/usr/bin/sleep"},
		30: {listedIn: "/aerolvm-isolate-hosts", cgroup: "/aerolvm-isolate-hosts", root: "/srv/x"},
		40: {listedIn: "/aerolvm-isolate-hosts", cgroup: "/elsewhere"},
	}
	held := map[int]*fakeWorker{}
	for pid := range procs {
		held[pid] = newFakeWorker(pid, syscall.SIGTERM)
	}
	fakeV8Host(t, mount, procs, held, nil)
	var mu sync.Mutex
	var calls []string
	note := func(what string, pid int) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, fmt.Sprintf("%s %d", what, pid))
	}
	open, cgroup, root, exe := openSingleProc, singleProcCgroup, singleProcRoot, singleProcExe
	openSingleProc = func(pid int) (hostproc.Process, error) { note("open", pid); return open(pid) }
	singleProcCgroup = func(pid int) (string, error) { note("cgroup", pid); return cgroup(pid) }
	singleProcRoot = func(pid int) (string, error) { note("root", pid); return root(pid) }
	singleProcExe = func(pid int) (string, error) { note("exe", pid); return exe(pid) }

	res := StopSingleV8Groups(v8GroupsAt(mount))
	if len(res.Stopped) != 1 || res.Stopped[0].PID != 10 || len(res.Left) != 2 {
		t.Fatalf("result %+v", res)
	}
	for pid := range procs {
		var seen []string
		for _, c := range calls {
			if what, p, _ := strings.Cut(c, " "); p == fmt.Sprint(pid) {
				seen = append(seen, what)
			}
		}
		if len(seen) < 2 || seen[0] != "open" || slices.Contains(seen[1:], "open") {
			t.Errorf("pid %d: calls %v, want it held first, then read", pid, seen)
		}
	}
}

// TestSingleV8GroupsFromEnv: single's V8 cgroups are where single's
// sandboxd makes them, by its own rules.
func TestSingleV8GroupsFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name                                      string
		env                                       map[string]string
		jailRoot, hosts, chrootBase, workerd, err string
	}{
		{name: "a VM: the defaults", jailRoot: "/aerolvm-isolate", hosts: "/aerolvm-isolate-hosts"},
		{name: "what install.sh writes", env: map[string]string{"SB_ISOLATE_JAIL_CGROUP_ROOT": "/sys/fs/cgroup/aerolvm-isolate",
			"SB_ISOLATE_JAIL_CHROOT_BASE": "/srv/isolate-jail"}, jailRoot: "/aerolvm-isolate", hosts: "/aerolvm-isolate-hosts"},
		{name: "the host-process parent", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/aerolvm.slice"},
			jailRoot: "/aerolvm.slice/aerolvm-isolate", hosts: "/aerolvm.slice/aerolvm-isolate-hosts"},
		{name: "else containerd's parent", env: map[string]string{"SB_CONTAINERD_CGROUP_PARENT": " /kubepods/x "},
			jailRoot: "/kubepods/x/aerolvm-isolate", hosts: "/kubepods/x/aerolvm-isolate-hosts"},
		{name: "the operator's own jail cgroup root, over the parent", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/aerolvm.slice",
			"SB_ISOLATE_JAIL_CGROUP_ROOT": " /sys/fs/cgroup/custom/v8/ "}, jailRoot: "/custom/v8", hosts: "/aerolvm.slice/aerolvm-isolate-hosts"},
		{name: "a jail cgroup root at the mount itself", env: map[string]string{"SB_ISOLATE_JAIL_CGROUP_ROOT": "/sys/fs/cgroup"},
			jailRoot: "/", hosts: "/aerolvm-isolate-hosts"},
		{name: "a jail cgroup root off the mount: no jailed group ran", env: map[string]string{"SB_ISOLATE_JAIL_CGROUP_ROOT": "/sys/fs/cgroupx/v8"},
			hosts: "/aerolvm-isolate-hosts"},
		{name: "a relative jail cgroup root: no jailed group ran", env: map[string]string{"SB_ISOLATE_JAIL_CGROUP_ROOT": "v8"},
			hosts: "/aerolvm-isolate-hosts"},
		{name: "the chroot base and workerd, cleaned", env: map[string]string{"SB_ISOLATE_JAIL_CHROOT_BASE": "/var/lib/jail/",
			"SB_ISOLATE_WORKERD_PATH": " /opt/workerd/bin/workerd "}, jailRoot: "/aerolvm-isolate", hosts: "/aerolvm-isolate-hosts",
			chrootBase: "/var/lib/jail", workerd: "/opt/workerd/bin/workerd"},
		{name: "a relative parent", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "aerolvm"}, err: "want a clean absolute cgroup path"},
		{name: "the root as parent", env: map[string]string{"SB_CONTAINERD_CGROUP_PARENT": "/"}, err: "want a clean absolute cgroup path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := SingleV8GroupsFromEnv(func(k string) string { return tc.env[k] })
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) || !strings.HasPrefix(err.Error(), "V8 groups' cgroups: ") {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			chrootBase, workerd := "/srv/isolate-jail", "/usr/local/bin/workerd"
			if tc.chrootBase != "" {
				chrootBase, workerd = tc.chrootBase, tc.workerd
			}
			want := SingleV8Groups{Mount: "/sys/fs/cgroup", JailRoot: tc.jailRoot, Hosts: tc.hosts, ChrootBase: chrootBase, Workerd: workerd,
				Grace: singleWorkerGrace, KillWait: singleWorkerKillWait}
			if err != nil || g != want {
				t.Fatalf("got %+v, %v; want %+v", g, err, want)
			}
		})
	}
}

// TestSingleV8NamesAreSandboxds: the stop looks where single's sandboxd
// puts its V8 groups. The names are sandboxd's (internal/runtime/isolate),
// and a group key single could start is one the stop takes.
func TestSingleV8NamesAreSandboxds(t *testing.T) {
	spec, err := isolateruntime.BuildJailSpec(isolateruntime.Config{UseJail: true, JailChrootBase: "/srv/isolate-jail",
		JailCgroupRoot: "/sys/fs/cgroup/aerolvm-isolate", JailUID: 64000, JailGID: 64000}, "t1", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if spec.CgroupName != singleV8JailPrefix+"t1" || spec.ChrootDir != filepath.Join("/srv/isolate-jail", "t1") {
		t.Fatalf("single's group t1: cgroup %q, chroot %q", spec.CgroupName, spec.ChrootDir)
	}
	if isolateruntime.HostsCgroupName != singleV8HostsGroup {
		t.Fatalf("single's unjailed hosts' cgroup %q, the stop's %q", isolateruntime.HostsCgroupName, singleV8HostsGroup)
	}
	for _, key := range []string{"t1", "own-0123456789abcdef0123456789abcdef", "warm-1a2b-3", strings.Repeat("k", 64), "a.b_c-d"} {
		if _, err := isolateruntime.SanitizeGroupKey(key); err != nil {
			t.Fatalf("key %q: %v", key, err)
		}
		if err := rootpolicy.CheckHostID(rootpolicy.HostWorkerd, key); err != nil {
			t.Errorf("a key single starts, %q, is one the stop skips: %v", key, err)
		}
	}
}

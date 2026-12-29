package rootd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/isolate"
)

// The V8 group hosts privilege mode single started (#2367).
//
// Single's sandboxd starts each V8 group's workerd itself, and the workerd
// outlives it on purpose, as a WASM worker does (#2341). A jailed one runs
// in its group's own cgroup, aerolvm-isolate-<key> under single's jail
// cgroup root (SB_ISOLATE_JAIL_CGROUP_ROOT), chrooted at <chroot
// base>/<key>. An unjailed one (SB_ISOLATE_USE_JAIL=false) runs as root in
// the hosts' cgroup, aerolvm-isolate-hosts under the host-process parent.
//
// A switch to split leaves them running, and split's sandboxd is not root:
// it stops only the groups the helper lists. The helper's groups are
// <parent>/aerolvm-isolate/<id>, the folder single's jail cgroup root is
// by default, so the helper lists a jailed group of single's there as one
// of its own, and split's boot sweep kills it. That is by chance, and it
// misses three cases:
//
//   - a key longer than 48 characters: aerolvm-isolate-<key> is then not
//     a helper id (rootpolicy.CheckHostID takes at most 64);
//   - a jail cgroup root the operator moved;
//   - an unjailed group, which runs as root.
//
// Those ran on until a reboot, with their tenants' code and memory. Split's
// sweep tears their chroot down under them, so nothing could reach them.
//
// So `aerolvm-rootd agent-folders`, as root before every sandboxd start in
// split, stops them all, with the WASM workers' hold-then-check. The jail
// cgroup root can hold the helper's own groups too, and a helper group
// whose tenant key starts with aerolvm-isolate- has a name of the same
// shape. The process's root tells the two apart: the helper chroots its
// group <id> at <base>/<id>, and single chroots its group <key> at
// <base>/<key>. So a workerd in aerolvm-isolate-<key> whose root is
// <base>/<key> is single's. The hosts' cgroup is single's alone: split
// never runs a group unjailed (internal/config).

// The names single's sandboxd gives its V8 cgroups
// (internal/runtime/isolate BuildJailSpec and HostsCgroupName).
const (
	singleV8JailPrefix = "aerolvm-isolate-"
	singleV8HostsGroup = "aerolvm-isolate-hosts"
	singleV8JailRoot   = "aerolvm-isolate"
)

// SingleV8Groups is where privilege mode single's V8 group hosts run.
type SingleV8Groups struct {
	// Mount is the cgroup v2 mount. JailRoot is single's jail cgroup root,
	// and Hosts the unjailed hosts' cgroup, as /proc/<pid>/cgroup names
	// them ("/aerolvm-isolate", "/aerolvm-isolate-hosts"). JailRoot is ""
	// when it is not on the mount: single could start no jailed group there.
	Mount, JailRoot, Hosts string
	// ChrootBase is the folder each jailed group's chroot is in
	// (SB_ISOLATE_JAIL_CHROOT_BASE).
	ChrootBase string
	// Workerd is the binary an unjailed group runs (SB_ISOLATE_WORKERD_PATH).
	Workerd string
	// Grace is how long a workerd has after SIGTERM, KillWait how long the
	// kernel has after SIGKILL, and then how long an emptied group's
	// cgroup has to go.
	Grace, KillWait time.Duration
}

// SingleV8GroupsFromEnv is where single's sandboxd puts its V8 groups, from
// its own settings, by its own rules (internal/config): the jail cgroup
// root is SB_ISOLATE_JAIL_CGROUP_ROOT, else aerolvm-isolate under the
// host-process parent; the hosts' cgroup is aerolvm-isolate-hosts under
// that parent (internal/runtime/isolate, pkg/hostproc NewCgroup).
func SingleV8GroupsFromEnv(getenv func(string) string) (SingleV8Groups, error) {
	parent, err := singleHostParent(getenv)
	if err != nil {
		return SingleV8Groups{}, fmt.Errorf("V8 groups' cgroups: %w", err)
	}
	g := SingleV8Groups{
		Mount:      defaultCgroupRoot,
		Hosts:      path.Join("/", parent, singleV8HostsGroup),
		ChrootBase: filepath.Clean(envOr(getenv, "SB_ISOLATE_JAIL_CHROOT_BASE", "/srv/isolate-jail")),
		Workerd:    filepath.Clean(envOr(getenv, "SB_ISOLATE_WORKERD_PATH", "/usr/local/bin/workerd")),
		Grace:      singleWorkerGrace,
		KillWait:   singleWorkerKillWait,
	}
	root := envOr(getenv, "SB_ISOLATE_JAIL_CGROUP_ROOT", filepath.Join(defaultCgroupRoot, parent, singleV8JailRoot))
	if filepath.IsAbs(root) {
		if rel, err := filepath.Rel(g.Mount, filepath.Clean(root)); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			g.JailRoot = path.Join("/", filepath.ToSlash(rel))
		}
	}
	return g, nil
}

// envOr is getenv(key), trimmed, or def when that is empty.
func envOr(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

// SingleV8Proc is one process the stop found in a V8 group's cgroup.
type SingleV8Proc struct {
	PID int
	// Group is the jailed group's key, "" for an unjailed one.
	Group string
	// Cgroup is the cgroup it was found in, as /proc names it.
	Cgroup string
	// Exe and Root are what /proc/<pid>/exe and /proc/<pid>/root name.
	Exe, Root string
	// Why it was left as it was.
	Why string
}

// SingleV8Result is what one stop did.
type SingleV8Result struct {
	// Stopped are the workerd processes that are gone now.
	Stopped []SingleV8Proc
	// Left are processes in single's cgroups that are not single's
	// workerd: left running.
	Left []SingleV8Proc
	// Removed are the jailed groups' cgroups the stop emptied and removed.
	Removed []string
	// Errors say what could not be read, stopped or removed. The next
	// start tries again.
	Errors []string
}

// singleProcRoot is the stop's /proc/<pid>/root reader; tests replace it.
var singleProcRoot = hostproc.Root

// singleV8Cgroup is one cgroup the stop looks in.
type singleV8Cgroup struct {
	cgroup string // as /proc names it
	key    string // the jailed group's key; "" for the hosts' cgroup
}

// StopSingleV8Groups stops the V8 group hosts privilege mode single left:
// SIGTERM to each, SIGKILL to those still there after Grace, and at most
// KillWait more for the kernel to end them. Then it removes each jailed
// group's cgroup it emptied, for at most KillWait. Like the WASM stop, it
// holds a start for about Grace + KillWait and a second more when a process
// stays; the removal adds time only when a cgroup is slow to go.
func StopSingleV8Groups(g SingleV8Groups) SingleV8Result {
	var res SingleV8Result
	var handles []hostproc.Process
	defer func() { closeAll(handles) }()
	type held struct {
		SingleV8Proc
		proc hostproc.Process
	}
	var found []held
	// kept are the cgroups that still hold, or may hold, a process the
	// stop leaves: they are not removed.
	kept := map[string]bool{}
	for _, cg := range singleV8Cgroups(g, &res) {
		dir := filepath.Join(g.Mount, filepath.FromSlash(cg.cgroup))
		pids, err := singleGroupPIDs(filepath.Join(dir, "cgroup.procs"))
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("list %s: %v", dir, err))
			continue
		}
		for _, pid := range pids {
			// Held first, then checked: what is read below is about the
			// process the handle holds, which no later process with its pid
			// can be.
			p, err := openSingleProc(pid)
			if errors.Is(err, hostproc.ErrGone) {
				continue
			}
			if err != nil {
				kept[cg.cgroup] = true
				res.Errors = append(res.Errors, fmt.Sprintf("pid %d in %s: %v", pid, dir, err))
				continue
			}
			handles = append(handles, p)
			proc, is := singleV8Workerd(g, cg, pid)
			switch is {
			case singleV8Gone:
			case singleV8Helpers:
				kept[cg.cgroup] = true
			case singleV8Other:
				kept[cg.cgroup] = true
				res.Left = append(res.Left, proc)
			case singleV8Single:
				found = append(found, held{proc, p})
			}
		}
	}
	if len(found) == 0 {
		return res
	}
	procs := make([]hostproc.Process, len(found))
	for i, h := range found {
		procs[i] = h.proc
		_ = h.proc.Signal(syscall.SIGTERM)
	}
	waitForExits(procs, g.Grace)
	for _, p := range procs {
		if !exited(p) {
			_ = p.Signal(syscall.SIGKILL)
		}
	}
	waitForExits(procs, g.KillWait)
	var emptied []string
	for _, h := range found {
		if !exited(h.proc) {
			kept[h.Cgroup] = true
			res.Errors = append(res.Errors, fmt.Sprintf("V8 group workerd pid %d (cgroup %s) is still there %s after SIGKILL", h.PID, h.Cgroup, g.KillWait))
			continue
		}
		res.Stopped = append(res.Stopped, h.SingleV8Proc)
		// A jailed group's cgroup goes with its workerd. The hosts' cgroup
		// stays: it is one cgroup for every unjailed group.
		if h.Group != "" && !slices.Contains(emptied, h.Cgroup) {
			emptied = append(emptied, h.Cgroup)
		}
	}
	deadline := time.Now().Add(g.KillWait)
	for _, cg := range emptied {
		if kept[cg] {
			continue
		}
		dir := filepath.Join(g.Mount, filepath.FromSlash(cg))
		if err := removeEmptiedCgroup(dir, deadline); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("remove %s: %v", dir, err))
			continue
		}
		res.Removed = append(res.Removed, dir)
	}
	return res
}

// singleV8Cgroups lists the cgroups single's V8 groups can be in: each
// aerolvm-isolate-<key> under the jail cgroup root, and the hosts' cgroup.
func singleV8Cgroups(g SingleV8Groups, res *SingleV8Result) []singleV8Cgroup {
	var out []singleV8Cgroup
	if g.JailRoot != "" {
		dir := filepath.Join(g.Mount, filepath.FromSlash(g.JailRoot))
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			res.Errors = append(res.Errors, fmt.Sprintf("list %s: %v", dir, err))
		}
		for _, e := range entries {
			key, ok := strings.CutPrefix(e.Name(), singleV8JailPrefix)
			cg := path.Join(g.JailRoot, e.Name())
			// A key single could have started (its key rule is the
			// helper's), and not the hosts' cgroup when the jail cgroup
			// root is its parent.
			if !e.IsDir() || !ok || cg == g.Hosts || rootpolicy.CheckHostID(rootpolicy.HostWorkerd, key) != nil {
				continue
			}
			out = append(out, singleV8Cgroup{cgroup: cg, key: key})
		}
	}
	if g.Hosts != "" {
		out = append(out, singleV8Cgroup{cgroup: g.Hosts})
	}
	return out
}

// What a process in one of single's V8 cgroups is.
type singleV8Is int

const (
	// singleV8Gone: it is gone, or has moved to another cgroup; no longer
	// the cgroup's to stop.
	singleV8Gone singleV8Is = iota
	// singleV8Helpers: the helper's group named aerolvm-isolate-<key>,
	// split's own.
	singleV8Helpers
	// singleV8Other: not single's workerd; Why says what.
	singleV8Other
	// singleV8Single: a workerd single started.
	singleV8Single
)

// singleV8Workerd reads what pid, in cg, is.
func singleV8Workerd(g SingleV8Groups, cg singleV8Cgroup, pid int) (SingleV8Proc, singleV8Is) {
	found := SingleV8Proc{PID: pid, Group: cg.key, Cgroup: cg.cgroup}
	other := func(format string, args ...any) (SingleV8Proc, singleV8Is) {
		found.Why = fmt.Sprintf(format, args...)
		return found, singleV8Other
	}
	if group, err := singleProcCgroup(pid); err != nil || group != cg.cgroup {
		return found, singleV8Gone
	}
	root, err := singleProcRoot(pid)
	if err != nil {
		return other("its root folder cannot be read: %v", err)
	}
	found.Root = root
	root = strings.TrimSuffix(root, " (deleted)")
	if cg.key != "" {
		want := filepath.Join(g.ChrootBase, cg.key)
		if root == filepath.Join(g.ChrootBase, path.Base(cg.cgroup)) {
			return found, singleV8Helpers
		}
		if root != want {
			return other("its root is %s, not single's chroot %s", root, want)
		}
	} else if root != "/" {
		return other("its root is %s; single's unjailed workerd has none", root)
	}
	exe, err := singleProcExe(pid)
	if err != nil {
		return other("its binary cannot be read: %v", err)
	}
	found.Exe = exe
	exe = strings.TrimSuffix(exe, " (deleted)")
	if cg.key != "" {
		if want := filepath.Join(g.ChrootBase, cg.key, isolate.JailWorkerdPath); exe != want {
			return other("it does not run %s", want)
		}
	} else if !isWorkerd(exe, g.Workerd) {
		return other("it does not run %s", g.Workerd)
	}
	return found, singleV8Single
}

// isWorkerd reports whether exe, as /proc names it, is the workerd at
// want: want itself, or the file a link at want names.
func isWorkerd(exe, want string) bool {
	if exe == want {
		return true
	}
	real, err := filepath.EvalSymlinks(want)
	return err == nil && exe == real
}

// removeEmptiedCgroup removes a cgroup whose processes just exited. For a
// moment after the last exit the kernel can still count it populated and
// refuse with EBUSY, so that is tried again until deadline.
func removeEmptiedCgroup(dir string, deadline time.Time) error {
	for {
		err := os.Remove(dir)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if !errors.Is(err, syscall.EBUSY) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

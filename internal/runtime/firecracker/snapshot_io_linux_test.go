//go:build linux

package firecracker

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The helper's cgroup on a stand-in cgroup tree: made on first use, its
// memory.high set, leftovers ended, and off for good when it is not a
// cgroup v2 group.
func TestSnapshotIOCgroupDir(t *testing.T) {
	for _, tc := range []struct {
		name       string
		tree       func(t *testing.T, root string) // lays the stand-in tree out
		memoryHigh int64
		on         bool
		high       string // memory.high's content after, "" if not written
		noKill     bool   // the kernel has no cgroup.kill
		noHigh     bool   // the group has no memory.high
	}{
		{name: "no cgroup v2", tree: func(*testing.T, string) {}},
		{name: "the directory made is not a cgroup", tree: func(t *testing.T, root string) {
			touch(t, filepath.Join(root, "cgroup.controllers"))
		}},
		{name: "a cgroup, with memory.high", tree: cgroupTree, memoryHigh: 512 << 20, on: true, high: "536870912"},
		{name: "a cgroup, no memory.high: a cap left from before is lifted", tree: cgroupTree, on: true, high: "max"},
		{name: "memory.high cannot be set: the helper still runs", tree: func(t *testing.T, root string) {
			cgroupTree(t, root)
			removeFile(t, filepath.Join(root, snapshotIOCgroupName, "memory.high"))
			if err := os.Mkdir(filepath.Join(root, snapshotIOCgroupName, "memory.high"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, memoryHigh: 1 << 20, on: true},
		// No memory controller handed down: no memory.high, and none made.
		{name: "no memory controller: the helper still runs", tree: func(t *testing.T, root string) {
			cgroupTree(t, root)
			removeFile(t, filepath.Join(root, snapshotIOCgroupName, "memory.high"))
		}, memoryHigh: 1 << 20, on: true, noHigh: true},
		// cgroup.kill is Linux 5.14+: before it, nothing is ended, quietly,
		// and no file is made.
		{name: "a kernel before cgroup.kill", tree: func(t *testing.T, root string) {
			cgroupTree(t, root)
			removeFile(t, filepath.Join(root, snapshotIOCgroupName, "cgroup.kill"))
		}, on: true, high: "max", noKill: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.tree(t, root)
			c := newSnapshotIOCgroup(nil, root, tc.memoryHigh).(*cgroupDir)
			var logs bytes.Buffer
			c.logger = slog.New(slog.NewTextHandler(&logs, nil))
			for range 2 {
				if _, on := c.fd(); on != tc.on {
					t.Fatalf("fd on = %v, want %v", on, tc.on)
				}
			}
			dir := c.path()
			if got, _ := os.ReadFile(filepath.Join(dir, "memory.high")); string(got) != tc.high {
				t.Errorf("memory.high = %q, want %q", got, tc.high)
			}
			if tc.noHigh {
				if _, err := os.Lstat(filepath.Join(dir, "memory.high")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("memory.high was made: %v", err)
				}
				if !strings.Contains(logs.String(), "cannot set memory.high") || !strings.Contains(logs.String(), "no such file") {
					t.Errorf("the warning does not say the file is missing: %s", logs.String())
				}
			}
			if strings.Contains(logs.String(), "cannot end leftover") {
				t.Errorf("warned: %s", logs.String())
			}
			if tc.on {
				got, err := os.ReadFile(filepath.Join(dir, "cgroup.kill"))
				if tc.noKill && !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("cgroup.kill was made: %q, %v", got, err)
				} else if !tc.noKill && string(got) != "1" {
					t.Errorf("cgroup.kill = %q: the leftovers were not ended", got)
				}
				c.disable(os.ErrPermission)
				if _, on := c.fd(); on {
					t.Fatal("still on after disable")
				}
			}
		})
	}
}

// The helper starts in the cgroup at fd (clone3 with CLONE_INTO_CGROUP),
// and the kernel kills it if the thread that started it ends (Pdeathsig).
func TestSnapshotIOProcAttr(t *testing.T) {
	a := snapshotIOProcAttr(7)
	if a == nil || !a.UseCgroupFD || a.CgroupFD != 7 || a.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("proc attr %+v, want UseCgroupFD, CgroupFD 7, Pdeathsig SIGKILL", a)
	}
}

// cgroupTree lays out a cgroup v2 root with the helper's group in it, as
// the kernel would make it (cgroup.procs and, from Linux 5.14, cgroup.kill
// come with the group; memory.high with the memory controller).
func cgroupTree(t *testing.T, root string) {
	t.Helper()
	touch(t, filepath.Join(root, "cgroup.controllers"))
	if err := os.Mkdir(filepath.Join(root, snapshotIOCgroupName), 0o755); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(root, snapshotIOCgroupName, "cgroup.procs"))
	touch(t, filepath.Join(root, snapshotIOCgroupName, "cgroup.kill"))
	touch(t, filepath.Join(root, snapshotIOCgroupName, "memory.high"))
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The real thing, root only (a privileged container or a node): the helper
// starts in the cgroup, so the page cache of the copy it makes is charged
// there. A page is charged to one cgroup, so none of it is the caller's.
// memory.high is set as asked.
func TestSnapshotIOCgroupIsChargedForTheCopy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("no cgroup v2")
	}
	parent := filepath.Join("/sys/fs/cgroup", "aerolvm-snapio-test-"+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Skip("cannot make a cgroup here:", err)
	}
	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(parent, snapshotIOCgroupName))
		_ = os.Remove(parent)
	})
	if err := os.WriteFile(filepath.Join(parent, "cgroup.subtree_control"), []byte("+memory"), 0o644); err != nil {
		t.Skip("no memory controller to hand down:", err)
	}
	// The helper is the test binary, but it starts as production starts it:
	// through the production snapshotIOProcAttr, which testHelper swaps out.
	attr := snapshotIOProcAttr
	testHelper(t, "1")
	snapshotIOProcAttr = attr
	// A cap well above the copy: the helper's own memory counts too (a -race
	// build's is large), and over the cap the kernel would drop the very
	// pages this test looks for.
	const high = 1 << 30
	var logs bytes.Buffer
	cg := newSnapshotIOCgroup(slog.New(slog.NewTextHandler(&logs, nil)), parent, high)
	s := &snapshotIO{cgroup: cg}

	const data = 16 << 20
	dir, err := os.MkdirTemp("/var/tmp", "snapio-") // a real disk, not tmpfs
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(dir, "src"))
		_ = os.Remove(filepath.Join(dir, "dst"))
		_ = os.Remove(dir)
	})
	src := filepath.Join(dir, "src")
	writeSparseFile(t, src, 64<<20, []sparseRun{{off: 8 << 20, data: pattern(data, 21)}})

	if _, ok, err := s.do(fileOp{Op: opCopyHash, Src: src, Dst: filepath.Join(dir, "dst")}); !ok || err != nil {
		t.Fatalf("do: ok=%v err=%v", ok, err)
	}
	// Three quarters, not all: the kernel counts memory.stat per CPU and
	// adds it up in batches, so it can trail by a few pages (4 on 5.10).
	// A helper left in this process's cgroup would put about 0 here.
	if got := memoryStat(t, cg.path(), "file"); got < data*3/4 {
		t.Fatalf("the helper's cgroup holds %d bytes of page cache, want about the %d the copy wrote", got, data)
	}
	if got, _ := os.ReadFile(filepath.Join(cg.path(), "memory.high")); strings.TrimSpace(string(got)) != strconv.Itoa(high) {
		t.Fatalf("memory.high = %q", got)
	}
	// No warning, on a kernel with cgroup.kill or without it (before 5.14).
	if logs.Len() != 0 {
		t.Fatalf("warned: %s", logs.String())
	}
}

// memoryStat is one counter of a cgroup's memory.stat.
func memoryStat(t *testing.T, dir, key string) int64 {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "memory.stat"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), " "); ok && k == key {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("no %s in %s/memory.stat", key, dir)
	return 0
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

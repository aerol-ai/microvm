package capacity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cgTree writes files under a fake cgroup root: path -> {file: contents}.
func cgTree(t *testing.T, tree map[string]map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for dir, files := range tree {
		d := filepath.Join(root, filepath.FromSlash(dir))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

// The F10 worker's layout (Kubernetes Phase 0): the pod and its container
// carry the pod's limits; sandboxes/ is capped below them; the machine's
// root has none.
const (
	podSlice  = "/kubepods.slice/kubepods-pod1.slice"
	scope     = podSlice + "/cri-containerd-a.scope"
	sandboxes = scope + "/sandboxes"
)

func TestReadCgroupLimit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tree     map[string]map[string]string
		group    string
		want     CgroupLimit
		errMatch string
	}{
		{
			name: "worker pod: tightest of each, memory from sandboxes/",
			tree: map[string]map[string]string{
				"/":       {"cpu.max": "max 100000", "memory.max": "max"},
				podSlice:  {"cpu.max": "1500000 100000", "memory.max": "57982058496"},
				scope:     {"cpu.max": "1500000 100000", "memory.max": "57982058496"},
				sandboxes: {"memory.max": "53687091200"},
			},
			group: sandboxes,
			want:  CgroupLimit{CPUs: 15, MemoryBytes: 53687091200, MemoryPath: sandboxes},
		},
		{
			name:  "no limits anywhere",
			tree:  map[string]map[string]string{"/": {}, scope: {"cpu.max": "max 100000", "memory.max": "max"}},
			group: scope,
			want:  CgroupLimit{},
		},
		{
			name:  "fractional CPUs",
			tree:  map[string]map[string]string{scope: {"cpu.max": "50000 100000"}},
			group: scope,
			want:  CgroupLimit{CPUs: 0.5},
		},
		{
			name:  "a group namespaced to the root (non-privileged pod)",
			tree:  map[string]map[string]string{"/": {"cpu.max": "300000 100000", "memory.max": "12884901888"}},
			group: "/",
			want:  CgroupLimit{CPUs: 3, MemoryBytes: 12884901888, MemoryPath: "/"},
		},
		{
			name:     "malformed cpu.max",
			tree:     map[string]map[string]string{scope: {"cpu.max": "300000"}},
			group:    scope,
			errMatch: "cpu.max",
		},
		{
			name:     "malformed memory.max",
			tree:     map[string]map[string]string{scope: {"memory.max": "lots"}},
			group:    scope,
			errMatch: "memory.max",
		},
		{
			name:     "zero quota",
			tree:     map[string]map[string]string{scope: {"cpu.max": "0 100000"}},
			group:    scope,
			errMatch: "bad quota",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadCgroupLimit(cgTree(t, tc.tree), tc.group)
			if tc.errMatch != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errMatch) {
					t.Fatalf("err = %v, want one naming %q", err, tc.errMatch)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestReadCgroupLimitUnreadable(t *testing.T) {
	root := t.TempDir()
	// A directory where the file should be: os.ReadFile fails with something
	// other than "not there".
	if err := os.MkdirAll(filepath.Join(root, "g", "memory.max"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCgroupLimit(root, "/g"); err == nil {
		t.Fatal("an unreadable memory.max must be an error, not no limit")
	}
	if err := os.MkdirAll(filepath.Join(root, "h", "cpu.max"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCgroupLimit(root, "/h"); err == nil {
		t.Fatal("an unreadable cpu.max must be an error, not no limit")
	}
}

func TestHostInfoClampedTo(t *testing.T) {
	host := HostInfo{CPUCores: 16, MemoryTotalMB: 63000, DiskTotalGB: 100}
	for _, tc := range []struct {
		name string
		host HostInfo
		l    CgroupLimit
		want HostInfo
	}{
		{"pod smaller than the machine", host, CgroupLimit{CPUs: 15, MemoryBytes: 53687091200},
			HostInfo{CPUCores: 15, CPUs: 15, MemoryTotalMB: 51200, DiskTotalGB: 100}},
		{"no limit keeps the machine", host, CgroupLimit{}, host},
		{"a limit above the machine keeps the machine", host, CgroupLimit{CPUs: 64, MemoryBytes: 1 << 40}, host},
		{"half a CPU is one core", host, CgroupLimit{CPUs: 0.5}, HostInfo{CPUCores: 1, CPUs: 1, MemoryTotalMB: 63000, DiskTotalGB: 100}},
		{"3.9 CPUs: 3 whole cores, the budget keeps 3.9", host, CgroupLimit{CPUs: 3.9}, HostInfo{CPUCores: 3, CPUs: 3.9, MemoryTotalMB: 63000, DiskTotalGB: 100}},
		{"an EKS m7i.xlarge worker's 2.7 CPUs", HostInfo{CPUCores: 4}, CgroupLimit{CPUs: 2.7}, HostInfo{CPUCores: 2, CPUs: 2.7}},
		{"nothing detected takes the limit", HostInfo{}, CgroupLimit{CPUs: 3, MemoryBytes: 12884901888},
			HostInfo{CPUCores: 3, CPUs: 3, MemoryTotalMB: 12288}},
		{"a limit above the machine keeps the machine's whole cores", HostInfo{CPUCores: 2}, CgroupLimit{CPUs: 2.5}, HostInfo{CPUCores: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.host.ClampedTo(tc.l)
			if got.CPUCores != tc.want.CPUCores || got.CPUs != tc.want.CPUs || got.MemoryTotalMB != tc.want.MemoryTotalMB || got.DiskTotalGB != tc.want.DiskTotalGB {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

type fixedProbe struct {
	mb  int
	err error
}

func (p fixedProbe) FreeMB() (int, error) { return p.mb, p.err }

func TestCgroupMemProbe(t *testing.T) {
	const gib = int64(1 << 30)
	l := CgroupLimit{MemoryBytes: gib, MemoryPath: sandboxes}
	for _, tc := range []struct {
		name     string
		current  string
		fallback MemProbe
		want     int
		wantErr  bool
	}{
		{"room left under the cgroup", "805306368", fixedProbe{mb: 60000}, 256, false},
		{"the machine is fuller than the cgroup", "0", fixedProbe{mb: 100}, 100, false},
		{"over the limit reads as none", "2147483648", fixedProbe{mb: 60000}, 0, false},
		{"no fallback", "805306368", nil, 256, false},
		{"fallback fails", "0", fixedProbe{err: errors.New("meminfo")}, 0, true},
		{"memory.current unreadable", "", fixedProbe{mb: 60000}, 0, true},
		{"memory.current malformed", "lots", fixedProbe{mb: 60000}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			if tc.current != "" {
				files["memory.current"] = tc.current
			}
			root := cgTree(t, map[string]map[string]string{sandboxes: files})
			got, err := NewCgroupMemProbe(root, l, tc.fallback).FreeMB()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("FreeMB = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCgroupMemProbeCachesAndPassesThrough(t *testing.T) {
	root := cgTree(t, map[string]map[string]string{sandboxes: {"memory.current": "0"}})
	p := NewCgroupMemProbe(root, CgroupLimit{MemoryBytes: 1 << 30, MemoryPath: sandboxes}, nil)
	first, err := p.FreeMB()
	if err != nil || first != 1024 {
		t.Fatalf("first = %d, %v", first, err)
	}
	// A burst of admissions within the cache window reads the file once.
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(sandboxes), "memory.current"), []byte("1073741824\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if again, _ := p.FreeMB(); again != first {
		t.Fatalf("within the cache window: %d, want the cached %d", again, first)
	}

	fallback := fixedProbe{mb: 7}
	if got := NewCgroupMemProbe(root, CgroupLimit{}, fallback); got != MemProbe(fallback) {
		t.Fatalf("with no memory limit the probe must be the fallback itself, got %T", got)
	}
}

// The working-set probe counts inactive file pages as free; the plain one
// reads memory.current alone, with the same files. A memory.stat the
// working-set probe cannot read counts as no inactive pages.
func TestCgroupWorkingSetProbe(t *testing.T) {
	const gib = int64(1 << 30)
	l := CgroupLimit{MemoryBytes: gib, MemoryPath: sandboxes}
	// 768 MiB in use, 512 MiB of it inactive page cache.
	const current = "805306368"
	stat := "anon 134217728\nfile 671088640\nactive_file 134217728\ninactive_file 536870912\nslab 1048576"
	for _, tc := range []struct {
		name        string
		stat        string // "" no memory.stat; "/" a folder in its place
		fallback    MemProbe
		plain, wset int
	}{
		{name: "inactive page cache", stat: stat, fallback: fixedProbe{mb: 60000}, plain: 256, wset: 768},
		{name: "the machine is fuller still", stat: stat, fallback: fixedProbe{mb: 300}, plain: 256, wset: 300},
		{name: "no inactive page cache", stat: "anon 805306368\ninactive_file 0", plain: 256, wset: 256},
		{name: "more inactive than in use reads as all free", stat: "inactive_file 2147483648", plain: 256, wset: 1024},
		{name: "no inactive_file line", stat: "anon 1\nfile 2", plain: 256, wset: 256},
		{name: "a malformed inactive_file", stat: "inactive_file lots", plain: 256, wset: 256},
		{name: "a negative inactive_file", stat: "inactive_file -5", plain: 256, wset: 256},
		{name: "no memory.stat", plain: 256, wset: 256},
		{name: "memory.stat unreadable", stat: "/", plain: 256, wset: 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"memory.current": current}
			if tc.stat != "" && tc.stat != "/" {
				files["memory.stat"] = tc.stat
			}
			root := cgTree(t, map[string]map[string]string{sandboxes: files})
			if tc.stat == "/" {
				if err := os.Mkdir(filepath.Join(root, filepath.FromSlash(sandboxes), "memory.stat"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range []struct {
				name string
				new  func(string, CgroupLimit, MemProbe) MemProbe
				want int
			}{{"plain", NewCgroupMemProbe, tc.plain}, {"working set", NewCgroupWorkingSetProbe, tc.wset}} {
				got, err := p.new(root, l, tc.fallback).FreeMB()
				if err != nil || got != p.want {
					t.Errorf("%s: FreeMB = %d, %v; want %d", p.name, got, err, p.want)
				}
			}
		})
	}

	// With no memory limit both are the fallback itself, and a
	// memory.current it cannot read is the working-set probe's error too.
	fallback := fixedProbe{mb: 7}
	if got := NewCgroupWorkingSetProbe(t.TempDir(), CgroupLimit{}, fallback); got != MemProbe(fallback) {
		t.Fatalf("with no memory limit the probe must be the fallback itself, got %T", got)
	}
	root := cgTree(t, map[string]map[string]string{sandboxes: {"memory.stat": stat}})
	if _, err := NewCgroupWorkingSetProbe(root, l, nil).FreeMB(); err == nil {
		t.Fatal("no memory.current: no error")
	}
}

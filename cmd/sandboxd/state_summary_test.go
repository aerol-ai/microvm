package main

import (
	"bytes"
	"encoding/gob"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// summaryRaftDir is a Raft folder with snapshots at index 10 and 20, as a
// restored server's: gob decodes a payload by field name, so a struct with
// some of the FSM snapshot's fields is one.
func summaryRaftDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	snaps, err := raft.NewFileSnapshotStore(dir, 3, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	addr, trans := raft.NewInmemTransport("127.0.0.1:1")
	defer trans.Close()
	conf := raft.Configuration{Servers: []raft.Server{{ID: "server-0", Address: addr}}}
	for _, s := range []struct {
		index   uint64
		drained map[string]bool
	}{{10, map[string]bool{"n1": true}}, {20, map[string]bool{"n1": true, "n2": true}}} {
		sink, err := snaps.Create(raft.SnapshotVersionMax, s.index, 2, conf, 1, trans)
		if err != nil {
			t.Fatal(err)
		}
		if err := gob.NewEncoder(sink).Encode(struct {
			Version      uint64
			DrainedNodes map[string]bool
		}{s.index, s.drained}); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// `sandboxd state-summary` prints cluster.StateSummary's lines, and its
// report file holds the same bytes.
func TestStateSummaryCLI(t *testing.T) {
	dir := summaryRaftDir(t)
	want, err := cluster.StateSummary(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	rep := filepath.Join(t.TempDir(), "termination-log")
	var stdout, stderr bytes.Buffer
	if code := runStateSummaryCLI([]string{"--raft-dir", dir, "--index", "10", "--report-file", rep}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != strings.Join(want, "\n")+"\n" {
		t.Fatalf("stdout:\n%s\nwant:\n%s", stdout.String(), strings.Join(want, "\n"))
	}
	if !strings.Contains(stdout.String(), "state.raft_index=10\n") || !strings.Contains(stdout.String(), "state.records.DrainedNodes=1\n") {
		t.Fatalf("stdout:\n%s", stdout.String())
	}
	if raw, err := os.ReadFile(rep); err != nil || string(raw) != stdout.String() {
		t.Fatalf("report %q %v", raw, err)
	}

	// No --index: the newest. The folder comes from the environment.
	t.Setenv("SB_RAFT_DATA_DIR", dir)
	stdout.Reset()
	if code := runStateSummaryCLI(nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "state.records.DrainedNodes=2\n") {
		t.Fatalf("exit %d:\n%s\n%s", code, stdout.String(), stderr.String())
	}
}

// An index no snapshot has fails, never falls back to another snapshot,
// and the report is the error's line.
func TestStateSummaryCLIErrors(t *testing.T) {
	dir := summaryRaftDir(t)
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"an unknown index", []string{"--raft-dir", dir, "--index", "15"}, 1, "sandboxd state-summary: state summary: no Raft snapshot at index 15 in " + filepath.Join(dir, "snapshots") + "; it holds 10, 20\n"},
		{"no Raft folder", []string{"--raft-dir", filepath.Join(dir, "none")}, 1, "sandboxd state-summary: state summary: open "},
		{"index 0", []string{"--raft-dir", dir, "--index", "0"}, 2, "sandboxd state-summary: --index must be a Raft index, 1 or more\n"},
		{"a bad index", []string{"--raft-dir", dir, "--index", "x"}, 2, `sandboxd state-summary: invalid value "x" for flag -index`},
		{"an argument", []string{"--raft-dir", dir, "extra"}, 2, `sandboxd state-summary: unexpected argument "extra"` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := filepath.Join(t.TempDir(), "termination-log")
			var stdout, stderr bytes.Buffer
			code := runStateSummaryCLI(append(tc.args, "--report-file="+rep), &stdout, &stderr)
			raw, _ := os.ReadFile(rep)
			if code != tc.code || stdout.Len() != 0 || !strings.HasPrefix(string(raw), tc.want) || !strings.Contains(stderr.String(), strings.TrimSpace(string(raw))) {
				t.Fatalf("exit %d, stdout %q\nstderr %s\nreport %q", code, stdout.String(), stderr.String(), raw)
			}
		})
	}
}

func TestDefaultRaftDir(t *testing.T) {
	t.Setenv("SB_RAFT_DATA_DIR", "")
	t.Setenv("SB_DB_PATH", "")
	if got := defaultRaftDir(); got != "/var/lib/sandboxd/raft" {
		t.Errorf("default = %s", got)
	}
	t.Setenv("SB_DB_PATH", " /var/lib/sandboxd/db/state.db ")
	if got := defaultRaftDir(); got != "/var/lib/sandboxd/db/raft" {
		t.Errorf("beside SB_DB_PATH = %s", got)
	}
	t.Setenv("SB_RAFT_DATA_DIR", "/data/raft")
	if got := defaultRaftDir(); got != "/data/raft" {
		t.Errorf("SB_RAFT_DATA_DIR = %s", got)
	}
}

// fakeCgroup points the memory-limit check at files in a temp folder: v2
// and v1 hold those files' contents, and "" leaves a file out.
func fakeCgroup(t *testing.T, v2, v1 string) {
	t.Helper()
	dir := t.TempDir()
	files := []string{filepath.Join(dir, "memory.max"), filepath.Join(dir, "memory.limit_in_bytes")}
	for i, body := range []string{v2, v1} {
		if body == "" {
			continue
		}
		if err := os.WriteFile(files[i], []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := cgroupMemoryFiles
	cgroupMemoryFiles = files
	t.Cleanup(func() { cgroupMemoryFiles = old })
}

// Before it decodes, state-summary checks state.bin against the memory
// limit. Too big, it decodes nothing: it prints the size and the limit
// with result=too_big and exits 3. The state.bin here fails its CRC, so a
// decode (or a read) before the check would exit 1 instead.
func TestStateSummaryCLIMemoryLimit(t *testing.T) {
	const fits, tight = "1073741824\n", "52428800\n"
	for _, tc := range []struct {
		name, v2, v1 string
		tooBig       bool
		limit        string
		warn         bool
	}{
		{name: "v2 under the limit", v2: fits},
		{name: "v2 over the limit", v2: tight, tooBig: true, limit: "52428800"},
		{name: "v2 with no limit", v2: "max\n"},
		{name: "v1 over the limit", v1: tight, tooBig: true, limit: "52428800"},
		{name: "v1 with no limit", v1: "9223372036854771712\n"},
		{name: "v2 first", v2: fits, v1: tight},
		{name: "no cgroup"},
		{name: "a limit that is not a number", v2: "lots\n", warn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeCgroup(t, tc.v2, tc.v1)
			dir := summaryRaftDir(t)
			state := filepath.Join(snapshotDir(t, dir, 10), "state.bin")
			st, err := os.Stat(state)
			if err != nil {
				t.Fatal(err)
			}
			rep := filepath.Join(t.TempDir(), "termination-log")
			var stdout, stderr bytes.Buffer
			if tc.tooBig {
				raw, _ := os.ReadFile(state)
				raw[len(raw)/2] ^= 0xff
				if err := os.WriteFile(state, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code := runStateSummaryCLI([]string{"--raft-dir", dir, "--index", "10", "--report-file", rep}, &stdout, &stderr)
			raw, _ := os.ReadFile(rep)
			if string(raw) != stdout.String() || strings.Contains(stderr.String(), "warning") != tc.warn {
				t.Fatalf("exit %d, report %q, stdout %q, stderr %s", code, raw, stdout.String(), stderr.String())
			}
			if !tc.tooBig {
				if code != 0 || !strings.Contains(stdout.String(), "state.raft_index=10\n") {
					t.Fatalf("exit %d:\n%s\n%s", code, stdout.String(), stderr.String())
				}
				return
			}
			want := "memory_limit_bytes=" + tc.limit + "\nresult=too_big\nstate_bin_bytes=" + strconv.FormatInt(st.Size(), 10) + "\n"
			if code != 3 || stdout.String() != want || !strings.Contains(stderr.String(), "nothing was decoded") {
				t.Fatalf("exit %d, stdout %q, want %q\nstderr %s", code, stdout.String(), want, stderr.String())
			}
		})
	}
}

// summaryTooBig refuses above 90% of the limit, by the byte. size 8 needs
// 80 MiB + 400 bytes, which is 90% of 93207200 exactly.
func TestSummaryTooBig(t *testing.T) {
	for _, tc := range []struct {
		size, limit int64
		want        bool
	}{
		{8, 93207200, false},
		{8, 93207198, true},
		{0, 1 << 30, false},
		{20 << 20, 1 << 30, true},
		{math.MaxInt64 / 2, math.MaxInt64, true},
		{1 << 20, math.MaxInt64, false},
	} {
		if got := summaryTooBig(tc.size, tc.limit); got != tc.want {
			t.Errorf("size %d, limit %d: too big %v, want %v", tc.size, tc.limit, got, tc.want)
		}
	}
}

// A limit file that cannot be read is an error, not "no limit".
func TestMemoryLimitUnreadable(t *testing.T) {
	dir := t.TempDir()
	old := cgroupMemoryFiles
	cgroupMemoryFiles = []string{dir}
	t.Cleanup(func() { cgroupMemoryFiles = old })
	if n, err := memoryLimit(); err == nil || n != 0 {
		t.Fatalf("a folder as the limit file: %d, %v", n, err)
	}
	cgroupMemoryFiles = []string{filepath.Join(dir, "memory.max")}
	if err := os.WriteFile(cgroupMemoryFiles[0], []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := memoryLimit(); err == nil || n != 0 {
		t.Fatalf("a limit of 0: %d, %v", n, err)
	}
}

// snapshotDir is the folder of the snapshot at index in a Raft folder.
func snapshotDir(t *testing.T, raftDir string, index uint64) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(raftDir, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "2-"+strconv.FormatUint(index, 10)+"-") {
			return filepath.Join(raftDir, "snapshots", e.Name())
		}
	}
	t.Fatalf("no snapshot at %d in %s", index, raftDir)
	return ""
}

// The paths the kernel uses, in order: cgroup v2's file, then v1's. Every
// other test points cgroupMemoryFiles at files of its own, so a typo here
// would go unseen, and a drill pod would decode with no memory check.
func TestCgroupMemoryFilesAreTheKernels(t *testing.T) {
	want := []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}
	if !slices.Equal(cgroupMemoryFiles, want) {
		t.Fatalf("cgroupMemoryFiles = %q, want %q", cgroupMemoryFiles, want)
	}
}

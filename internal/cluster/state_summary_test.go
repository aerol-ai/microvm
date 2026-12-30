package cluster

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc64"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/raft"
)

// summarySnapshot persists fsm's snapshot into dir's FileSnapshotStore at
// index and term, as raft does.
func summarySnapshot(t *testing.T, dir string, fsm *placementFSM, index, term uint64) {
	t.Helper()
	snaps, err := raft.NewFileSnapshotStore(dir, 5, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	addr, trans := raft.NewInmemTransport("127.0.0.1:1")
	defer trans.Close()
	conf := raft.Configuration{Servers: []raft.Server{{ID: bootTestNode, Address: addr}}}
	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Release()
	sink, err := snaps.Create(raft.SnapshotVersionMax, index, term, conf, 1, trans)
	if err != nil {
		t.Fatal(err)
	}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
}

// summaryFolder is a Raft folder holding two snapshots of one FSM: at index
// 10 with three placements and one drained node, and at index 20 with a
// fourth placement. The action log is at seq 9.
func summaryFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fsm := newPlacementFSM()
	for _, id := range []string{"sb-secret-a", "sb-secret-b", "sb-secret-c"} {
		applyOp(t, fsm, command{Op: opPlace, SandboxID: id, OwnerNodeID: "n1"})
	}
	applyOp(t, fsm, command{Op: opSetNodeDrainState, NodeID: "n1", Drained: true})
	fsm.mu.Lock()
	fsm.actionLog.Last, fsm.actionLog.Head = 9, "c0ffee"
	fsm.mu.Unlock()
	summarySnapshot(t, dir, fsm, 10, 2)
	applyOp(t, fsm, command{Op: opPlace, SandboxID: "sb-secret-d", OwnerNodeID: "n1"})
	summarySnapshot(t, dir, fsm, 20, 2)
	return dir
}

// folderState is every file under dir with its size and time, to show a
// summary wrote nothing.
func folderState(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%s %d %d", p, info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStateSummary(t *testing.T) {
	dir := summaryFolder(t)
	before := folderState(t, dir)

	at10, err := StateSummary(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"state.raft_index=10", "state.raft_term=2", "state.action_log_seq=9", "state.action_log_head=c0ffee",
		"state.records.Rows=3", "state.records.DrainedNodes=1", "state.records.ActionLog=1",
		"state.records.Volumes=0", "state.records.Brake=0",
	} {
		if !slices.Contains(at10, want) {
			t.Errorf("the summary at 10 lacks %q:\n%s", want, strings.Join(at10, "\n"))
		}
	}
	// Sorted, every line state.<key>=<value>, and one line per payload
	// field: a field added to the snapshot later is counted without a
	// change here.
	if !slices.IsSorted(at10) {
		t.Errorf("not sorted:\n%s", strings.Join(at10, "\n"))
	}
	fields := 0
	pt := reflect.TypeFor[fsmSnapshotPayload]()
	for i := range pt.NumField() {
		f := pt.Field(i)
		if f.IsExported() && f.Name != "Version" {
			fields++
			if !slices.ContainsFunc(at10, func(l string) bool { return strings.HasPrefix(l, "state.records."+f.Name+"=") }) {
				t.Errorf("no record count for %s", f.Name)
			}
		}
	}
	if len(at10) != fields+5 {
		t.Errorf("%d lines for %d fields:\n%s", len(at10), fields, strings.Join(at10, "\n"))
	}
	for _, l := range at10 {
		k, _, ok := strings.Cut(l, "=")
		if !ok || !strings.HasPrefix(k, StateSummaryPrefix) || strings.Contains(l, "sb-secret") || strings.Contains(l, "n1") {
			t.Errorf("line %q", l)
		}
	}

	// No index is the newest snapshot, the one raft restores.
	newest, err := StateSummary(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(newest, "state.raft_index=20") || !slices.Contains(newest, "state.records.Rows=4") {
		t.Errorf("the newest:\n%s", strings.Join(newest, "\n"))
	}
	again, err := StateSummary(dir, 20)
	if err != nil || !slices.Equal(again, newest) {
		t.Errorf("index 20 = %v, %v; want the newest", again, err)
	}
	if after := folderState(t, dir); !slices.Equal(after, before) {
		t.Errorf("the summary changed the folder:\n%s\nwas\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
	}
}

// snapshotDirAt is the folder of the snapshot at index in a summary folder.
func snapshotDirAt(t *testing.T, dir string, index uint64) string {
	t.Helper()
	_, d, err := pickSnapshot(filepath.Join(dir, raftSnapshotsDir), index)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// rewriteState replaces a snapshot's state.bin and, with fixCRC, its CRC.
func rewriteState(t *testing.T, snap string, body []byte, fixCRC bool) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(snap, raftSnapshotState), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if !fixCRC {
		return
	}
	raw, err := os.ReadFile(filepath.Join(snap, raftSnapshotMeta))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	h := crc64.New(crc64.MakeTable(crc64.ECMA))
	h.Write(body)
	m["CRC"] = h.Sum(nil)
	if raw, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, raftSnapshotMeta), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStateSummaryRefusals(t *testing.T) {
	cases := []struct {
		name  string
		index uint64
		edit  func(t *testing.T, dir string)
		want  string
	}{
		{name: "an index no snapshot has", index: 15, want: "no Raft snapshot at index 15 in"},
		{name: "an index below every snapshot", index: 1, want: "it holds 10, 20"},
		{name: "no snapshots folder", edit: func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, raftSnapshotsDir)); err != nil {
				t.Fatal(err)
			}
		}, want: "no such file or directory"},
		{name: "an empty snapshots folder", edit: func(t *testing.T, dir string) {
			for _, i := range []uint64{10, 20} {
				if err := os.RemoveAll(snapshotDirAt(t, dir, i)); err != nil {
					t.Fatal(err)
				}
			}
		}, want: "holds no Raft snapshot"},
		{name: "a changed state.bin", index: 10, edit: func(t *testing.T, dir string) {
			snap := snapshotDirAt(t, dir, 10)
			raw, err := os.ReadFile(filepath.Join(snap, raftSnapshotState))
			if err != nil {
				t.Fatal(err)
			}
			raw[len(raw)/2] ^= 0xff
			rewriteState(t, snap, raw, false)
		}, want: "state.bin does not match the CRC in meta.json"},
		{name: "a state.bin that is not a snapshot", index: 10, edit: func(t *testing.T, dir string) {
			rewriteState(t, snapshotDirAt(t, dir, 10), []byte("not gob"), true)
		}, want: "decode"},
		{name: "a missing state.bin", index: 10, edit: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(snapshotDirAt(t, dir, 10), raftSnapshotState)); err != nil {
				t.Fatal(err)
			}
		}, want: "state.bin: no such file"},
		// raft refuses a snapshot whose meta.json has no CRC; so does the
		// summary, before it decodes a byte.
		{name: "a meta.json with no CRC", index: 10, edit: func(t *testing.T, dir string) {
			p := filepath.Join(snapshotDirAt(t, dir, 10), raftSnapshotMeta)
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil || m["CRC"] == nil {
				t.Fatalf("meta.json %s: %v", raw, err)
			}
			delete(m, "CRC")
			if raw, err = json.Marshal(m); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "state.bin does not match the CRC in meta.json"},
		// raft skips a snapshot whose meta.json does not read; so does the
		// summary, and the index is then not held.
		{name: "an unreadable meta.json", index: 10, edit: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(snapshotDirAt(t, dir, 10), raftSnapshotMeta), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "no Raft snapshot at index 10 in"},
		{name: "a snapshot version raft cannot restore", index: 10, edit: func(t *testing.T, dir string) {
			p := filepath.Join(snapshotDirAt(t, dir, 10), raftSnapshotMeta)
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			raw = []byte(strings.Replace(string(raw), fmt.Sprintf(`"Version":%d`, raft.SnapshotVersionMax), `"Version":99`, 1))
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "no Raft snapshot at index 10 in"},
		{name: "an action-log head of two lines", index: 30, edit: func(t *testing.T, dir string) {
			fsm := newPlacementFSM()
			fsm.mu.Lock()
			fsm.actionLog.Last, fsm.actionLog.Head = 1, "a\nstate.records.Rows=999"
			fsm.mu.Unlock()
			summarySnapshot(t, dir, fsm, 30, 3)
		}, want: "the action-log head is not one line"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := summaryFolder(t)
			if tc.edit != nil {
				tc.edit(t, dir)
			}
			lines, err := StateSummary(dir, tc.index)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q; lines %v", err, tc.want, lines)
			}
			if lines != nil {
				t.Fatalf("lines with an error: %v", lines)
			}
		})
	}
}

// An unfinished snapshot (raft's .tmp folder) is not a snapshot: not the
// newest, and not one an index can name.
func TestStateSummarySkipsAnUnfinishedSnapshot(t *testing.T) {
	dir := summaryFolder(t)
	tmp := filepath.Join(dir, raftSnapshotsDir, "9-90-1"+raftSnapshotTmp)
	if err := os.CopyFS(tmp, os.DirFS(snapshotDirAt(t, dir, 20))); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(tmp, raftSnapshotMeta))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(strings.Replace(string(raw), `"Index":20`, `"Index":90`, 1), `"Term":2`, `"Term":9`, 1))
	if err := os.WriteFile(filepath.Join(tmp, raftSnapshotMeta), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// A file beside the folders is not one either.
	if err := os.WriteFile(filepath.Join(dir, raftSnapshotsDir, "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := StateSummary(dir, 0)
	if err != nil || !slices.Contains(lines, "state.raft_index=20") {
		t.Fatalf("newest = %v, %v", lines, err)
	}
	if _, err := StateSummary(dir, 90); err == nil {
		t.Fatal("the unfinished snapshot's index was found")
	}
}

// Among snapshots at one index the newest by raft's order is read: a
// higher term first, then the ID.
func TestNewerSnapshot(t *testing.T) {
	a := snapshotFileMeta{ID: "2-10-1", Index: 10, Term: 2}
	for _, tc := range []struct {
		b    snapshotFileMeta
		want bool
	}{
		{snapshotFileMeta{ID: "3-10-1", Index: 10, Term: 3}, true},
		{snapshotFileMeta{ID: "1-10-9", Index: 10, Term: 1}, false},
		{snapshotFileMeta{ID: "2-11-0", Index: 11, Term: 2}, true},
		{snapshotFileMeta{ID: "2-10-2", Index: 10, Term: 2}, true},
		{a, false},
	} {
		if got := newerSnapshot(tc.b, a); got != tc.want {
			t.Errorf("newerSnapshot(%+v, %+v) = %v", tc.b, a, got)
		}
	}
}

// A field counts its records, never how they are held: an empty set
// behind a pointer is none, as a nil one is.
func TestRecordCount(t *testing.T) {
	type set struct{ Keys []string }
	three := []string{"a", "b", "c"}
	for _, tc := range []struct {
		v    any
		want int
	}{
		{(*set)(nil), 0},
		{&set{}, 0},
		{&set{Keys: three}, 1},
		{&three, 3},
		{three, 3},
		{map[string]bool{"a": true}, 1},
		{[2]int{}, 2},
		{0, 0},
		{7, 1},
		{"", 0},
		{"x", 1},
		{set{}, 0},
	} {
		if got := recordCount(reflect.ValueOf(tc.v)); got != tc.want {
			t.Errorf("recordCount(%#v) = %d, want %d", tc.v, got, tc.want)
		}
	}
	holder := struct{ V any }{}
	if got := recordCount(reflect.ValueOf(holder).Field(0)); got != 0 {
		t.Errorf("a nil interface = %d", got)
	}
	holder.V = &set{Keys: three}
	if got := recordCount(reflect.ValueOf(holder).Field(0)); got != 1 {
		t.Errorf("an interface holding a set = %d", got)
	}
}

// drillReportBudget is the most of a pod's 4096-byte termination message a
// drill's report may use: the drill's pod spec keeps the rest free.
const drillReportBudget = 3072

// A summary is a drill's report (`state-summary --report-file
// /dev/termination-log`), so it must fit the budget with every value at its
// widest: a uint64 count on each line and the action log's sha256 head. A
// new snapshot field adds a line, and this fails before the report outgrows
// its budget.
func TestStateSummaryFitsADrillReport(t *testing.T) {
	lines, err := StateSummary(summaryFolder(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, l := range lines {
		k, _, _ := strings.Cut(l, "=")
		v := fmt.Sprint(uint64(math.MaxUint64))
		if k == StateSummaryPrefix+"action_log_head" {
			v = strings.Repeat("f", sha256.Size*2)
		}
		b.WriteString(k + "=" + v + "\n")
	}
	if b.Len() > drillReportBudget {
		t.Fatalf("the widest summary is %d bytes, over the drill's %d:\n%s", b.Len(), drillReportBudget, b.String())
	}
	t.Logf("%d lines, at most %d bytes", len(lines), b.Len())
}

// StateSummaryFits hands fits the picked snapshot's state.bin size before
// it reads the file. A refusal stops it there: the file is not read (the
// CRC pass would fail on this one) and the refusal comes back wrapped.
func TestStateSummaryFits(t *testing.T) {
	dir := summaryFolder(t)
	size := func(index uint64) int64 {
		st, err := os.Stat(filepath.Join(snapshotDirAt(t, dir, index), raftSnapshotState))
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	// index 0 is the newest snapshot, at 20.
	for _, tc := range []struct{ index, at uint64 }{{10, 10}, {0, 20}} {
		var seen int64
		lines, err := StateSummaryFits(dir, tc.index, func(n int64) error { seen = n; return nil })
		if want := size(tc.at); err != nil || len(lines) == 0 || seen != want {
			t.Fatalf("index %d: fits saw %d, want %d; %d lines, %v", tc.index, seen, want, len(lines), err)
		}
	}

	snap := snapshotDirAt(t, dir, 10)
	raw, err := os.ReadFile(filepath.Join(snap, raftSnapshotState))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0xff
	rewriteState(t, snap, raw, false)
	tooBig := errors.New("too big")
	lines, err := StateSummaryFits(dir, 10, func(int64) error { return tooBig })
	if !errors.Is(err, tooBig) || lines != nil {
		t.Fatalf("a refusal: %v, %v", lines, err)
	}
	// Without the refusal the same file is read, and fails its CRC.
	if _, err := StateSummaryFits(dir, 10, func(int64) error { return nil }); err == nil || !strings.Contains(err.Error(), "does not match the CRC") {
		t.Fatalf("read after a pass: %v", err)
	}
	if err := os.Remove(filepath.Join(snap, raftSnapshotState)); err != nil {
		t.Fatal(err)
	}
	if _, err := StateSummaryFits(dir, 10, func(int64) error { return nil }); err == nil || !strings.Contains(err.Error(), "state.bin: no such file") {
		t.Fatalf("no state.bin: %v", err)
	}
}

// A snapshot from before the payload envelope is a bare
// map[string]Placement. The FSM's restore still reads it, so the summary
// must too: the placements are counted, and the version is the highest
// placement version, as restore sets it. The same bytes go through the
// FSM's Restore, so the summary and the restore cannot drift apart.
func TestStateSummaryReadsTheBareMapFormat(t *testing.T) {
	legacy := map[string]Placement{
		"sb-secret-a": {SandboxID: "sb-secret-a", OwnerNodeID: "n1", Version: 7},
		"sb-secret-b": {SandboxID: "sb-secret-b", OwnerNodeID: "n2", Version: 42},
		"sb-secret-c": {SandboxID: "sb-secret-c", OwnerNodeID: "n1", Version: 9},
	}
	var raw bytes.Buffer
	if err := gob.NewEncoder(&raw).Encode(legacy); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	snaps, err := raft.NewFileSnapshotStore(dir, 5, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	addr, trans := raft.NewInmemTransport("127.0.0.1:1")
	defer trans.Close()
	conf := raft.Configuration{Servers: []raft.Server{{ID: bootTestNode, Address: addr}}}
	sink, err := snaps.Create(raft.SnapshotVersionMax, 5, 1, conf, 1, trans)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}

	lines, err := StateSummary(dir, 5)
	if err != nil {
		t.Fatalf("a bare-map snapshot: %v", err)
	}
	for _, want := range []string{"state.raft_index=5", "state.fsm_version=42", "state.records.Placements=3",
		"state.records.Rows=0", "state.action_log_seq=0", "state.action_log_head="} {
		if !slices.Contains(lines, want) {
			t.Fatalf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	for _, l := range lines {
		if strings.Contains(l, "sb-secret") {
			t.Fatalf("a line names a sandbox: %s", l)
		}
	}

	// The FSM restores the same bytes to the same version and count.
	fsm := newPlacementFSM()
	if err := fsm.Restore(io.NopCloser(bytes.NewReader(raw.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if got := fsm.currentVersion(); !slices.Contains(lines, fmt.Sprintf("state.fsm_version=%d", got)) {
		t.Fatalf("restore's version %d is not the summary's", got)
	}
	for id := range legacy {
		if _, ok := fsm.get(id); !ok {
			t.Fatalf("%s not restored", id)
		}
	}

	// A gob of neither format is still an error, the envelope's.
	snap := snapshotDirAt(t, dir, 5)
	var other bytes.Buffer
	if err := gob.NewEncoder(&other).Encode([]string{"x"}); err != nil {
		t.Fatal(err)
	}
	rewriteState(t, snap, other.Bytes(), true)
	if _, err := StateSummary(dir, 5); err == nil || !strings.Contains(err.Error(), "decode") || !strings.Contains(err.Error(), "fsmSnapshotPayload") {
		t.Fatalf("neither format: %v", err)
	}
}

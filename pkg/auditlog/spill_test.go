package auditlog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func readSpillLines(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("line %d does not parse: %v (%q)", len(out)+1, err, sc.Text())
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A record's capability rides on the line as a top-level field so the
// daemon's drain can authenticate it; Append (no capability) must not emit
// the field at all, and the caller's records are never mutated.
func TestSpillFileAppendRecordsCarriesCapability(t *testing.T) {
	dir := t.TempDir()
	s := SpillFileIn(dir)
	records := []SpillRecord{
		{Event: Event{SandboxID: "sb-1", Kind: "egress", Destination: "a:1", Result: "success"}, Capability: "sb-1|inc-1|9999999999|mac"},
		{Event: GapMarker("node-x", 2, time.Now().UTC())},
	}
	if err := s.AppendRecords(records); err != nil {
		t.Fatal(err)
	}
	if err := s.Append([]Event{{SandboxID: "sb-2", Kind: "egress", Destination: "b:2", Result: "success"}}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want 3", len(lines))
	}
	var first SpillRecord
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Capability != "sb-1|inc-1|9999999999|mac" || first.SandboxID != "sb-1" || first.EventID == "" || first.Time.IsZero() {
		t.Fatalf("record round trip = %+v", first)
	}
	for i, line := range lines[1:] {
		var rec SpillRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Capability != "" {
			t.Fatalf("line %d carries a capability it was not given: %s", i+1, line)
		}
		if strings.Contains(line, `"capability"`) {
			t.Fatalf("line %d emits an empty capability field: %s", i+1, line)
		}
	}
	if records[0].EventID != "" {
		t.Fatal("AppendRecords mutated the caller's records")
	}
	if err := (SpillFile{}).AppendRecords(records); !errors.Is(err, ErrNoSpillPath) {
		t.Fatalf("unset paths err = %v", err)
	}
	if err := s.AppendRecords(nil); err != nil {
		t.Fatalf("empty AppendRecords: %v", err)
	}
}

func TestSpillFileAppendIsOneBatchWithIDsAndTimes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit", "nested")
	s := SpillFileIn(dir)
	if s.Path != filepath.Join(dir, SpillFileName) || s.LockPath != filepath.Join(dir, LockFileName) {
		t.Fatalf("paths = %+v", s)
	}
	if err := s.Append(nil); err != nil {
		t.Fatalf("empty append: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("empty append must not touch the filesystem")
	}
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	batch := []Event{
		{SandboxID: "sb-1", Kind: "egress", Destination: "a:1", Result: "success"},
		{SandboxID: "sb-2", Kind: "egress", Destination: "b:2", Result: "success", Time: fixed, EventID: "keep-me"},
		GapMarker("node-x", 7, fixed),
	}
	if err := s.Append(batch); err != nil {
		t.Fatal(err)
	}
	got := readSpillLines(t, s.Path)
	if len(got) != 3 {
		t.Fatalf("lines = %d, want 3", len(got))
	}
	if got[0].EventID == "" || got[0].Time.IsZero() || got[1].EventID != "keep-me" || !got[1].Time.Equal(fixed) {
		t.Fatalf("ids/times not filled: %+v", got[:2])
	}
	if got[2].Kind != "gap" || got[2].Reason != "overflow" || got[2].Dropped != 7 || got[2].NodeID != "node-x" || got[2].Actor != "node-x" {
		t.Fatalf("gap marker = %+v", got[2])
	}
	// The caller's slice is not mutated (ids are assigned on copies).
	if batch[0].EventID != "" {
		t.Fatal("Append mutated the caller's events")
	}
	if _, err := os.Stat(s.LockPath); err != nil {
		t.Fatalf("lock sidecar not created: %v", err)
	}
	if err := (SpillFile{}).Append(batch); !errors.Is(err, ErrNoSpillPath) {
		t.Fatalf("unset paths err = %v", err)
	}
}

func TestSpillFileAppendSerializesWholeBatches(t *testing.T) {
	s := SpillFileIn(filepath.Join(t.TempDir(), "audit"))
	const writers, perWriter, batchSize = 8, 20, 50
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range perWriter {
				batch := make([]Event, batchSize)
				for i := range batch {
					batch[i] = Event{SandboxID: fmt.Sprintf("w%d", w), Ref: fmt.Sprintf("b%d", b), Result: "success", Destination: fmt.Sprintf("i%d", i)}
				}
				if err := s.Append(batch); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	got := readSpillLines(t, s.Path)
	if len(got) != writers*perWriter*batchSize {
		t.Fatalf("lines = %d, want %d", len(got), writers*perWriter*batchSize)
	}
	// Batches never interleave: consecutive lines of one batch are contiguous.
	for i := 0; i < len(got); i += batchSize {
		for j := 1; j < batchSize; j++ {
			if got[i+j].SandboxID != got[i].SandboxID || got[i+j].Ref != got[i].Ref {
				t.Fatalf("batch interleaved at line %d: %+v vs %+v", i+j, got[i], got[i+j])
			}
		}
	}
}

func TestSpillFileAppendAndLockErrors(t *testing.T) {
	// The lock sidecar cannot be opened (its directory is a file).
	blockedLock := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blockedLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (SpillFile{Path: filepath.Join(t.TempDir(), SpillFileName), LockPath: filepath.Join(blockedLock, LockFileName)}).Append([]Event{{SandboxID: "sb"}}); err == nil {
		t.Fatal("unopenable lock accepted")
	}
	if err := WithFileLock("", func() error { return nil }); err == nil {
		t.Fatal("empty lock path accepted")
	}
	// The spill path is a directory: the append fails after the lock.
	dir2 := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir2, SpillFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SpillFileIn(dir2).Append([]Event{{SandboxID: "sb"}}); err == nil {
		t.Fatal("spill-as-directory accepted")
	}
	// The audit directory cannot be created (a file is in the way).
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SpillFileIn(filepath.Join(blocker, "audit")).Append([]Event{{SandboxID: "sb"}}); err == nil {
		t.Fatal("mkdir through a file accepted")
	}
	ran := false
	if err := WithFileLock(filepath.Join(dir2, LockFileName), func() error { ran = true; return errors.New("inner") }); err == nil || !ran {
		t.Fatalf("lock did not run fn or propagate its error: ran=%v err=%v", ran, err)
	}
}

// A loss marker is a gap marker that also says why, and for which sandbox
// (#2290). An empty reason is the old "overflow".
func TestLossMarker(t *testing.T) {
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name, sandboxID, reason, wantReason string
	}{
		{"a full queue", "sb-1", LossOverflow, "overflow"},
		{"a failed spill write", "sb-1", LossSpillWriteFailed, "spill_write_failed"},
		{"a stopping worker", "sb-1", LossWorkerStopped, "worker_stopped"},
		{"a worker killed in its last write", "sb-1", LossWorkerKilledWriting, "worker_killed_writing"},
		{"no reason", "", "", "overflow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := LossMarker("node-x", tc.sandboxID, tc.reason, 3, fixed)
			want := GapMarker("node-x", 3, fixed)
			want.SandboxID, want.Reason = tc.sandboxID, tc.wantReason
			if got != want {
				t.Fatalf("LossMarker = %+v, want %+v", got, want)
			}
		})
	}
}

// The stop file names are part of the protocol between a worker and
// sandboxd, which may be of different versions, and the spill cap lets
// only these names stay in a worker's folder: they never change.
func TestIsWorkerStopFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"stop.draining", true},
		{"stop.writing", true},
		{"stop.done", true},
		{WorkerStopDraining, true},
		{"stop", false},
		{"stop.", false},
		{"stop.done.tmp", false},
		{"STOP.DONE", false},
		{SpillFileName, false},
		{LockFileName, false},
		{"", false},
	} {
		if got := IsWorkerStopFile(tc.name); got != tc.want {
			t.Errorf("IsWorkerStopFile(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A capped spill file takes a batch only whole and only while it fits; a
// refused batch leaves the file as it was. No cap is no limit.
func TestSpillFileMaxBytes(t *testing.T) {
	line := func(t *testing.T, s SpillFile) int64 {
		t.Helper()
		if err := s.Append([]Event{GapMarker("n", 1, time.Unix(1, 0).UTC())}); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(s.Path)
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	one := line(t, SpillFileIn(t.TempDir()))
	for _, tc := range []struct {
		name    string
		max     int64
		batches int
		want    error
	}{
		{"no cap", 0, 5, nil},
		{"fits exactly", 3 * one, 3, nil},
		{"one past the cap", 3*one - 1, 3, ErrSpillFull},
		{"one line over an empty file", one - 1, 1, ErrSpillFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := SpillFileIn(t.TempDir())
			s.MaxBytes = tc.max
			var err error
			var before int64
			for i := 0; i < tc.batches; i++ {
				if st, serr := os.Stat(s.Path); serr == nil {
					before = st.Size()
				}
				err = s.Append([]Event{GapMarker("n", 1, time.Unix(1, 0).UTC())})
				if err != nil {
					break
				}
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			st, serr := os.Stat(s.Path)
			if serr != nil {
				t.Fatal(serr)
			}
			if tc.want != nil && st.Size() != before {
				t.Fatalf("a refused batch changed the file: %d -> %d", before, st.Size())
			}
			if tc.max > 0 && st.Size() > tc.max {
				t.Fatalf("file %d bytes is past the cap %d", st.Size(), tc.max)
			}
		})
	}
	t.Run("the sync is the file's own", func(t *testing.T) {
		// A no-op would pass every other test here and lose the last
		// write of a stopping worker to a crash.
		f, err := os.CreateTemp(t.TempDir(), "sync")
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if syncSpill(f) == nil {
			t.Fatal("syncSpill on a closed file returned nil: it does not sync")
		}
	})
	t.Run("an append is synced before it returns", func(t *testing.T) {
		s := SpillFileIn(t.TempDir())
		var synced []string
		syncSpill = func(f *os.File) error {
			synced = append(synced, f.Name())
			return f.Sync()
		}
		t.Cleanup(func() { syncSpill = (*os.File).Sync })
		if err := s.Append([]Event{GapMarker("n", 1, time.Unix(1, 0).UTC())}); err != nil {
			t.Fatal(err)
		}
		if len(synced) != 1 || synced[0] != s.Path {
			t.Fatalf("synced %v, want the spill file once", synced)
		}
		bad := errors.New("sync failed")
		syncSpill = func(*os.File) error { return bad }
		if err := s.Append([]Event{GapMarker("n", 1, time.Unix(1, 0).UTC())}); !errors.Is(err, bad) {
			t.Fatalf("err = %v, want the sync error", err)
		}
	})
	t.Run("a file it cannot size is not written", func(t *testing.T) {
		s := SpillFileIn(t.TempDir())
		s.MaxBytes = 1 << 20
		bad := errors.New("stat failed")
		statSpill = func(*os.File) (os.FileInfo, error) { return nil, bad }
		t.Cleanup(func() { statSpill = (*os.File).Stat })
		if err := s.Append([]Event{GapMarker("n", 1, time.Unix(1, 0).UTC())}); !errors.Is(err, bad) {
			t.Fatalf("err = %v, want the stat error", err)
		}
		if st, err := os.Stat(s.Path); err != nil || st.Size() != 0 {
			t.Fatalf("a file it could not size was written: %v, %v", st, err)
		}
	})
}

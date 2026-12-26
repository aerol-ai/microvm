package service

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// drainWarnings keeps the drain's warnings, each as its message and its
// attributes, while a test runs.
type drainWarnings struct {
	mu   sync.Mutex
	recs []map[string]string
}

func (w *drainWarnings) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (w *drainWarnings) WithAttrs([]slog.Attr) slog.Handler           { return w }
func (w *drainWarnings) WithGroup(string) slog.Handler                { return w }
func (w *drainWarnings) Handle(_ context.Context, r slog.Record) error {
	if !strings.HasPrefix(r.Message, "audit drain:") {
		return nil
	}
	rec := map[string]string{"msg": r.Message}
	r.Attrs(func(a slog.Attr) bool {
		rec[a.Key] = a.Value.String()
		return true
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	w.recs = append(w.recs, rec)
	return nil
}

func (w *drainWarnings) take() []map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.recs
	w.recs = nil
	return out
}

func captureDrainWarnings(t *testing.T) *drainWarnings {
	t.Helper()
	w := &drainWarnings{}
	old := slog.Default()
	slog.SetDefault(slog.New(w))
	t.Cleanup(func() { slog.SetDefault(old) })
	return w
}

// A worker spill segment, lock or folder the drain may not open. In
// privilege mode split sandboxd reads a worker's files through the workers'
// group, and one without it is shut to sandboxd: one that a worker
// privilege mode single started makes after a switch to split (#2274), a
// folder single made that the start's walk could not change, or one a
// worker shut on purpose. The drain used to stop at a segment or a lock
// with nothing said, and pass a folder with nothing said; an unreadable
// segment held back every segment after it. Now a segment is chained as one
// spill_unreadable gap and removed, so the rest still drain; a lock or a
// folder is said once and waits. Each is counted, and warned about with the
// folder, the sandbox and the path.
func TestDrainWorkerSpillItCannotOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any file")
	}
	warnings := captureDrainWarnings(t)
	s, root := workerSpillSink(t)
	drained := func() string {
		t.Helper()
		s.workerScanAt = time.Time{}
		for s.drainSpill() {
		}
		out, err := os.ReadFile(s.path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(out)
	}
	// Folders are listed by name: the shut segment is claimed first.
	folder := func(name, record string, segment, lock os.FileMode) string {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cov96aWrite(t, filepath.Join(dir, auditlog.LockFileName), nil)
		cov96aWrite(t, filepath.Join(dir, auditlog.SpillFileName), gapLine(t, record))
		if err := os.Chmod(filepath.Join(dir, auditlog.SpillFileName), segment); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, auditlog.LockFileName), lock); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	shut := folder("sb-a-shut", "shut-record", 0, 0o600)
	locked := folder("sb-b-locked", "locked-record", 0o600, 0)
	folder("sb-c-open", "open-record", 0o600, 0o600)
	// A folder single made and the walk left: its worker's alone, which
	// sandboxd may list but not search.
	closed := folder("sb-d-closed", "closed-record", 0o600, 0o600)
	if err := os.Chmod(closed, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	unreadable := `"reason":"` + secretAuditReasonSpillUnreadable + `"`
	before := auditSpillUnreadableTotal.Value()

	log := drained()
	if strings.Count(log, unreadable) != 1 || strings.Contains(log, "shut-record") {
		t.Fatalf("the shut segment: want one spill_unreadable gap and none of its records: %s", log)
	}
	if !strings.Contains(log, "open-record") {
		t.Fatalf("the segment after the shut one did not drain: %s", log)
	}
	if strings.Contains(log, "locked-record") || strings.Contains(log, "closed-record") {
		t.Fatalf("a segment whose lock or folder the drain cannot open was taken: %s", log)
	}
	if got := auditSpillUnreadableTotal.Value() - before; got != 3 {
		t.Fatalf("aerolvm_audit_spill_unreadable_total rose %d, want 3 (one segment, one lock, one folder)", got)
	}
	for _, p := range []string{filepath.Join(shut, auditlog.SpillFileName), s.spillWorkingPath, s.spillWorkingPath + ".off",
		s.spillWorkingPath + spillFromSuffix, s.spillWorkingPath + spillSizeSuffix} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", p, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(locked, auditlog.SpillFileName)); err != nil {
		t.Fatalf("the segment behind the shut lock is gone: %v", err)
	}
	want := []map[string]string{
		{"msg": "audit drain: a WASM worker's spill segment cannot be opened; removed unread, one gap chained",
			"folder": "sb-a-shut", "sandbox": "a-shut", "path": s.spillWorkingPath},
		{"msg": "audit drain: a WASM worker's spill lock cannot be opened; its records wait",
			"folder": "sb-b-locked", "sandbox": "b-locked", "path": filepath.Join(locked, auditlog.LockFileName)},
		{"msg": "audit drain: a WASM worker's spill folder cannot be searched; its records wait",
			"folder": "sb-d-closed", "sandbox": "d-closed", "path": closed},
	}
	got := warnings.take()
	if len(got) != len(want) {
		t.Fatalf("warnings %v, want %d", got, len(want))
	}
	for i, w := range want {
		for k, v := range w {
			if got[i][k] != v {
				t.Errorf("warning %d: %s = %q, want %q (%v)", i, k, got[i][k], v, got[i])
			}
		}
		if !strings.Contains(got[i]["error"], "permission denied") {
			t.Errorf("warning %d does not say why: %v", i, got[i])
		}
	}

	// Again: the shut lock and folder are said once, and the daemon's own
	// spill drains.
	cov96aWrite(t, s.spillPath, gapLine(t, "daemon-record"))
	if log := drained(); !strings.Contains(log, "daemon-record") || strings.Contains(log, "locked-record") ||
		strings.Contains(log, "closed-record") {
		t.Fatalf("the second drain: %s", log)
	}
	if got := auditSpillUnreadableTotal.Value() - before; got != 3 {
		t.Fatalf("the shut lock or folder was counted again: %d", got)
	}
	if got := warnings.take(); len(got) != 0 {
		t.Fatalf("the shut lock or folder was warned about again: %v", got)
	}
	// Their records waited. The lock's drain once root gives the lock
	// group read (the runbook's fix: a restart's walk leaves a folder with
	// split's layout alone); here the test's own uid stands in for the
	// group. The folder's drain once the walk gives it split's layout at
	// a start.
	if err := os.Chmod(filepath.Join(locked, auditlog.LockFileName), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if log := drained(); !strings.Contains(log, "locked-record") || !strings.Contains(log, "closed-record") {
		t.Fatalf("the records behind the lock and the folder did not drain once they opened: %s", log)
	}

	// A drain that stopped after the gap and its offset removes the shut
	// segment with no second gap; one that stopped before chains it again.
	for _, tc := range []struct {
		name   string
		offset bool
		gaps   int
	}{
		{"stopped after the offset", true, 0},
		{"stopped before the offset", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := workerSpillSink(t)
			line := gapLine(t, "resumed-record")
			cov96aWrite(t, s.spillWorkingPath, line)
			cov96aWrite(t, s.spillWorkingPath+spillFromSuffix, []byte("sb-alpha"))
			if err := keepSpillClaim(s.spillWorkingPath, int64(len(line))); err != nil {
				t.Fatal(err)
			}
			if tc.offset {
				if err := persistSpillOffset(s.spillWorkingPath+".off", int64(len(line))); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(s.spillWorkingPath, 0); err != nil {
				t.Fatal(err)
			}
			for s.drainSpill() {
			}
			out, _ := os.ReadFile(s.path)
			if got := strings.Count(string(out), unreadable); got != tc.gaps {
				t.Fatalf("spill_unreadable gaps %d, want %d: %s", got, tc.gaps, out)
			}
			if _, err := os.Lstat(s.spillWorkingPath); !os.IsNotExist(err) {
				t.Fatalf("the shut segment was not removed: %v", err)
			}
		})
	}
	warnings.take()
}

// Only a permission error on a worker's segment drops it. Any other open
// error may pass (EMFILE, EIO, ELOOP), and the daemon's own spill is
// sandboxd's to read: the segment stays the working one, no gap is
// chained, nothing is counted, and the next drain that can open it takes
// its records.
func TestDrainKeepsASegmentItCannotOpenYet(t *testing.T) {
	warnings := captureDrainWarnings(t)
	unreadable := `"reason":"` + secretAuditReasonSpillUnreadable + `"`
	for _, tc := range []struct {
		name   string
		worker bool
		err    error
	}{
		{"a worker's, too many open files", true, syscall.EMFILE},
		{"a worker's, an I/O error", true, syscall.EIO},
		{"a worker's, a link loop", true, syscall.ELOOP},
		{"the daemon's own, permission denied", false, syscall.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, root := workerSpillSink(t)
			record := "kept-" + strings.ReplaceAll(tc.name, " ", "-")
			if tc.worker {
				dir := filepath.Join(root, "sb-kept")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				cov96aWrite(t, filepath.Join(dir, auditlog.LockFileName), nil)
				cov96aWrite(t, filepath.Join(dir, auditlog.SpillFileName), gapLine(t, record))
			} else {
				cov96aWrite(t, s.spillPath, gapLine(t, record))
			}
			old := openSpillSegment
			openSpillSegment = func(name string) (*os.File, error) {
				return nil, &os.PathError{Op: "open", Path: name, Err: tc.err}
			}
			t.Cleanup(func() { openSpillSegment = old })
			before := auditSpillUnreadableTotal.Value()
			for range 3 {
				s.workerScanAt = time.Time{}
				if s.drainSpill() {
					t.Fatal("the drain says it drained a segment it could not open")
				}
			}
			out, _ := os.ReadFile(s.path)
			if strings.Contains(string(out), unreadable) || strings.Contains(string(out), record) {
				t.Fatalf("a segment the drain could not open yet was chained: %s", out)
			}
			if _, err := os.Lstat(s.spillWorkingPath); err != nil {
				t.Fatalf("the segment was removed: %v", err)
			}
			if got := auditSpillUnreadableTotal.Value() - before; got != 0 {
				t.Fatalf("aerolvm_audit_spill_unreadable_total rose %d", got)
			}
			if got := warnings.take(); len(got) != 0 {
				t.Fatalf("warned: %v", got)
			}
			openSpillSegment = old
			for s.drainSpill() {
			}
			out, _ = os.ReadFile(s.path)
			if !strings.Contains(string(out), record) || strings.Contains(string(out), unreadable) {
				t.Fatalf("once it opened, the segment did not drain whole: %s", out)
			}
		})
	}
}

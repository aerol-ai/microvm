package hostport

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// flakyFlush is a conntrack flusher that fails while fail is set, the way
// a process without CAP_NET_ADMIN fails. ports holds the flushes that
// worked.
type flakyFlush struct {
	mu    sync.Mutex
	fail  bool
	ports []int
}

func (f *flakyFlush) flush(hp int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("operation not permitted")
	}
	f.ports = append(f.ports, hp)
	return nil
}

func (f *flakyFlush) set(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
}

func (f *flakyFlush) flushed() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Sorted(slices.Values(f.ports))
}

// A conntrack flush that fails is not lost (#2116). Its rules are already
// gone, so a later attempt finds nothing to remove. Each path that
// flushes (Remove, Set to nil, Reconcile, Clear) owes the host port it
// could not flush, and the next attempt flushes it.
func TestFailedFlushIsRetried(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(f *Forwarder) error
		// alwaysFlushes: Set to nil flushes on every call, rules or not (a
		// restarted helper may not know what an earlier one removed).
		alwaysFlushes bool
	}{
		{"Remove", func(f *Forwarder) error { return f.Remove(22000) }, false},
		{"Set nil", func(f *Forwarder) error { return f.Set(22000, nil) }, true},
		{"Reconcile", func(f *Forwarder) error { return f.Reconcile(nil) }, false},
		{"Clear", func(f *Forwarder) error { return f.Clear() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMem()
			fl := &flakyFlush{fail: true}
			f := New(m, fl.flush)
			if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
				t.Fatal(err)
			}
			if err := tc.op(f); err == nil || !strings.Contains(err.Error(), "flush conntrack hp=22000") {
				t.Fatalf("with the flush failing: %v, want its error", err)
			}
			for _, c := range []string{"nat/" + ChainNAT, "nat/" + ChainPost, "filter/" + ChainFwd} {
				if len(m.chains[c]) != 0 {
					t.Fatalf("%s keeps %v: the rules go even when the flush fails", c, m.chains[c])
				}
			}
			fl.set(false)
			if err := tc.op(f); err != nil {
				t.Fatalf("the retry: %v", err)
			}
			if got := fl.flushed(); !slices.Equal(got, []int{22000}) {
				t.Fatalf("flushes after the retry = %v, want [22000]", got)
			}
			if err := tc.op(f); err != nil || !tc.alwaysFlushes && len(fl.flushed()) != 1 {
				t.Fatalf("a third call: err=%v flushes=%v, want nothing owed", err, fl.flushed())
			}
		})
	}
}

// A delete that fails half way still owes the host ports whose rules it
// removed: the retry removes the rest and flushes them all.
func TestPartialDeleteOwesTheFlushes(t *testing.T) {
	m := newMem()
	earlier := New(m, nil)
	if err := earlier.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	if err := earlier.Ensure(22001, dnat("10.1.0.9:22001", true)); err != nil {
		t.Fatal(err)
	}
	fl := &flakyFlush{}
	// Six rules, deleted chain by chain: the sixth and last Delete fails,
	// after every rule of one port and two of the other are gone.
	f := New(&failNthDelete{memBackend: m, n: 6}, fl.flush)
	if err := f.Clear(); err == nil {
		t.Fatal("the injected delete failure was hidden")
	}
	if err := f.Clear(); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if got := fl.flushed(); !slices.Equal(got, []int{22000, 22001}) {
		t.Fatalf("flushes = %v, want [22000 22001]", got)
	}
}

// The owed set outlives the process through PersistOwed: a new forwarder
// on the same file (the next boot) flushes what the last one could not,
// and the file goes once nothing is owed.
func TestOwedFlushesOutliveTheProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owed")
	m := newMem()
	failing := &flakyFlush{fail: true}
	first := New(m, failing.flush)
	if err := first.PersistOwed(path); err != nil {
		t.Fatal(err)
	}
	for _, hp := range []int{22001, 22000} {
		if err := first.Ensure(hp, dnat("10.0.0.5:5432", true)); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.Clear(); err == nil {
		t.Fatal("the flush failure was hidden")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "22000\n22001\n" {
		t.Fatalf("owed file = %q, %v; want both ports", b, err)
	}

	ok := &flakyFlush{}
	next := New(m, ok.flush)
	if err := next.PersistOwed(path); err != nil {
		t.Fatal(err)
	}
	if got := next.Owed(); !slices.Equal(got, []int{22000, 22001}) {
		t.Fatalf("the next process owes %v, want [22000 22001]", got)
	}
	if err := next.Clear(); err != nil {
		t.Fatal(err)
	}
	if got := ok.flushed(); !slices.Equal(got, []int{22000, 22001}) {
		t.Fatalf("flushed %v, want [22000 22001]", got)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the owed file stayed after every flush worked: %v", err)
	}
}

// onDelete calls hook before each Delete, where a crash can stop the
// process.
type onDelete struct {
	*memBackend
	hook func()
}

func (b *onDelete) Delete(table, chain string, spec ...string) error {
	b.hook()
	return b.memBackend.Delete(table, chain, spec...)
}

// A crash between a rule's delete and its flush (a planted crash: the
// process stops right after its last delete, or right before its first,
// so nothing after runs) still leaves the port in the owed file, because
// the port is written there before any of its rules is deleted
// (write-ahead). The next process reads the file and flushes it.
func TestOwedSurvivesACrashBetweenDeleteAndFlush(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(*Forwarder) error
	}{
		{"Remove", func(f *Forwarder) error { return f.Remove(22000) }},
		{"Set nil", func(f *Forwarder) error { return f.Set(22000, nil) }},
		{"Reconcile", func(f *Forwarder) error { return f.Reconcile(nil) }},
		{"Clear", func(f *Forwarder) error { return f.Clear() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "owed")
			m := newMem()
			var atDelete, atFlush []string // the file on disk at each point
			disk := func() string { b, _ := os.ReadFile(path); return string(b) }
			b := &onDelete{memBackend: m, hook: func() { atDelete = append(atDelete, disk()) }}
			f := New(b, func(int) error {
				atFlush = append(atFlush, disk())
				return errors.New("the process died here")
			})
			if err := f.PersistOwed(path); err != nil {
				t.Fatal(err)
			}
			if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
				t.Fatal(err)
			}
			_ = tc.remove(f)
			if len(atDelete) == 0 || len(atFlush) == 0 {
				t.Fatalf("deletes %d, flushes %d; want both", len(atDelete), len(atFlush))
			}
			for i, s := range append(atDelete, atFlush...) {
				if s != "22000\n" {
					t.Fatalf("point %d (of %d deletes, then the flush): the owed file held %q, want 22000 written before the first delete", i, len(atDelete), s)
				}
			}
			// The next process starts from the file as the crash left it.
			crashed := filepath.Join(dir, "after-crash")
			if err := os.WriteFile(crashed, []byte(atDelete[0]), 0o644); err != nil {
				t.Fatal(err)
			}
			fl := &flakyFlush{}
			next := New(m, fl.flush)
			if err := next.PersistOwed(crashed); err != nil {
				t.Fatal(err)
			}
			if err := next.Clear(); err != nil {
				t.Fatal(err)
			}
			if got := fl.flushed(); !slices.Equal(got, []int{22000}) {
				t.Fatalf("the next process flushed %v, want [22000]", got)
			}
		})
	}
}

// A flush that works leaves no file behind: the file is written before the
// delete and removed once the flush works.
func TestOwedFileOnlyWhileOwed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owed")
	fl := &flakyFlush{}
	f := New(newMem(), fl.flush)
	if err := f.PersistOwed(path); err != nil {
		t.Fatal(err)
	}
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(22000); err != nil {
		t.Fatal(err)
	}
	if err := f.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an owed file with nothing owed: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 0 {
		t.Fatalf("files left: %v", entries)
	}
}

// A file that does not hold host ports is not a reason to stop: the lines
// that parse are owed, the rest are named in the error and dropped, and
// the file is rewritten (or removed) to match.
func TestPersistOwedSkipsBadLines(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		content string
		owed    []int
		file    string // "" = removed
	}{
		{"22000\nbogus\n70000\n0\n", []int{22000}, "22000\n"},
		{"garbage", nil, ""},
	} {
		path := filepath.Join(dir, "owed")
		if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		f := New(newMem(), (&flakyFlush{}).flush)
		err := f.PersistOwed(path)
		if err == nil || !strings.Contains(err.Error(), "not host ports") {
			t.Errorf("%q: err = %v, want the bad lines named", tc.content, err)
		}
		if got := f.Owed(); !slices.Equal(got, tc.owed) {
			t.Errorf("%q: owed %v, want %v", tc.content, got, tc.owed)
		}
		b, rerr := os.ReadFile(path)
		if tc.file == "" && !errors.Is(rerr, fs.ErrNotExist) || tc.file != "" && string(b) != tc.file {
			t.Errorf("%q: file now %q (%v), want %q", tc.content, b, rerr, tc.file)
		}
	}
	// A file that cannot be read is an error, and nothing is owed.
	unreadable := filepath.Join(dir, "dir")
	if err := os.Mkdir(unreadable, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := New(newMem(), (&flakyFlush{}).flush).PersistOwed(unreadable); err == nil {
		t.Error("reading a directory as the owed file: no error")
	}
}

// A file that cannot be written is logged, not returned: the rules are
// right either way, and the set stays owed in memory.
func TestOwedFileWriteFailureIsLogged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-dir", "owed")
	var logged strings.Builder
	f := New(newMem(), (&flakyFlush{fail: true}).flush)
	f.SetLogger(slog.New(slog.NewTextHandler(&logged, nil)))
	if err := f.PersistOwed(path); err != nil {
		t.Fatal(err)
	}
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(22000); err == nil || !strings.Contains(err.Error(), "flush conntrack") {
		t.Fatalf("Remove = %v, want the flush error only", err)
	}
	if !strings.Contains(logged.String(), "could not keep the owed conntrack flushes") {
		t.Fatalf("log = %q, want the file error", logged.String())
	}
	if got := f.Owed(); !slices.Equal(got, []int{22000}) {
		t.Fatalf("owed %v, want [22000]", got)
	}
}

// aerolvm_hostport_flush_owed counts owed ports across the process's
// forwarders, and a failed retry logs at most one line per owedLogEvery.
func TestOwedGaugeAndLog(t *testing.T) {
	base := owedGauge.Value()
	var logged strings.Builder
	now := time.Unix(1000, 0)
	fl := &flakyFlush{fail: true}
	f := New(newMem(), fl.flush)
	f.SetLogger(slog.New(slog.NewTextHandler(&logged, nil)))
	f.now = func() time.Time { return now }
	other := New(newMem(), fl.flush)
	for _, fw := range []*Forwarder{f, other} {
		if err := fw.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
			t.Fatal(err)
		}
		_ = fw.Remove(22000)
	}
	if got := owedGauge.Value() - base; got != 2 {
		t.Fatalf("gauge moved %d, want 2 (one owed port in each forwarder)", got)
	}
	_ = f.Remove(22000) // a retry within the minute: no second line
	if n := strings.Count(logged.String(), "conntrack flush failed"); n != 1 {
		t.Fatalf("%d log lines within owedLogEvery, want 1", n)
	}
	now = now.Add(owedLogEvery)
	_ = f.Remove(22000)
	if n := strings.Count(logged.String(), "conntrack flush failed"); n != 2 {
		t.Fatalf("%d log lines after owedLogEvery, want 2", n)
	}
	fl.set(false)
	for _, fw := range []*Forwarder{f, other} {
		if err := fw.Remove(22000); err != nil {
			t.Fatal(err)
		}
	}
	if got := owedGauge.Value() - base; got != 0 {
		t.Fatalf("gauge moved %d after every flush worked, want 0", got)
	}
}

// A host port that gets a new target before its owed flush runs is not
// flushed: a flush by port would cut the new target's connections too, and
// a port that is still wanted is never flushed (owed.go).
func TestOwedPortTakenAgainIsNotFlushed(t *testing.T) {
	next := dnat("10.0.0.9:5432", true)
	for _, tc := range []struct {
		name string
		take func(*Forwarder) error
	}{
		{"Ensure", func(f *Forwarder) error { return f.Ensure(22000, next) }},
		{"Set", func(f *Forwarder) error { return f.Set(22000, &next) }},
		{"Reconcile", func(f *Forwarder) error { return f.Reconcile(map[int]Target{22000: next}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fl := &flakyFlush{fail: true}
			f := New(newMem(), fl.flush)
			if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
				t.Fatal(err)
			}
			if err := f.Remove(22000); err == nil {
				t.Fatal("the flush failure was hidden")
			}
			fl.set(false)
			if err := tc.take(f); err != nil {
				t.Fatal(err)
			}
			if got := f.Owed(); len(got) != 0 {
				t.Fatalf("owed %v after 22000 got a target again", got)
			}
			if err := f.Reconcile(map[int]Target{22000: next}); err != nil {
				t.Fatal(err)
			}
			if got := fl.flushed(); len(got) != 0 {
				t.Fatalf("flushed %v, want nothing: 22000 has a target again", got)
			}
		})
	}
}

// The owed file is replaced by a rename, never rewritten in place, so a
// crash mid-write leaves the old set or the new one. A new inode on each
// write shows the rename; no temporary file is left behind.
func TestOwedFileIsReplacedWhole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owed")
	f := New(newMem(), (&flakyFlush{fail: true}).flush)
	if err := f.PersistOwed(path); err != nil {
		t.Fatal(err)
	}
	var stats []os.FileInfo
	for _, hp := range []int{22000, 22001} {
		if err := f.Ensure(hp, dnat("10.0.0.5:5432", true)); err != nil {
			t.Fatal(err)
		}
		_ = f.Remove(hp)
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stats = append(stats, st)
	}
	if os.SameFile(stats[0], stats[1]) {
		t.Fatal("the owed file was rewritten in place, not replaced")
	}
	// A failed retry changes nothing, so it writes nothing.
	_ = f.Remove(22001)
	if st, err := os.Stat(path); err != nil || !os.SameFile(stats[1], st) {
		t.Fatalf("a failed retry rewrote the unchanged owed file (%v)", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "22000\n22001\n" {
		t.Fatalf("owed file = %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("files left: %v", entries)
	}
	// A rename that fails takes its temporary file with it.
	blocked := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(blocked, []byte("22000\n")); err == nil {
		t.Fatal("renamed over a directory that holds files")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("files left after a failed write: %v", entries)
	}
}

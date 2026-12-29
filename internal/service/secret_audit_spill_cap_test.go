package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// spillCapFolder makes a worker's folder under root with a spill file of
// size bytes (none when size is negative) and its empty lock.
func spillCapFolder(t *testing.T, root, name string, size int) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(dir, auditlog.LockFileName), nil)
	if size >= 0 {
		cov96aWrite(t, filepath.Join(dir, auditlog.SpillFileName), spillPadding(size))
	}
	return dir
}

// holdSpillLocks takes every folder's lock under root, as a worker that
// keeps it does, until the test ends: the sink's drain then claims no file
// and removes no retired folder, so only the cap pass acts on them. The
// pass takes no worker's lock. A running sink's drain holds a folder's lock
// for a moment while it claims that folder's spill file, so a busy lock is
// tried again until spillLockWait ends (#2632). flock has no timed wait,
// and a blocking one would hang the test on a holder that never lets go.
func holdSpillLocks(t *testing.T, root string) {
	t.Helper()
	dirs := []string{root}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, filepath.Join(root, e.Name()))
		}
	}
	for _, dir := range dirs {
		f, err := os.Open(filepath.Join(dir, auditlog.LockFileName))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		if err := flockSpillWithin(f, spillLockWait); err != nil {
			t.Fatalf("lock %s: %v", dir, err)
		}
	}
}

// lateSpillFolder makes a folder under root while a sink runs, holds every
// folder's lock (holdSpillLocks), and only then writes its spill file of
// size bytes, as a worker writes under its lock. Made with the file first,
// the folder could be met by the drain before the locks: it then holds the
// folder's lock (EWOULDBLOCK here), or it claims the file itself, and the
// cap pass never sees it (#2632).
func lateSpillFolder(t *testing.T, root, name string, size int) {
	t.Helper()
	dir := spillCapFolder(t, root, name, -1)
	holdSpillLocks(t, root)
	cov96aWrite(t, filepath.Join(dir, auditlog.SpillFileName), spillPadding(size))
}

// spillLockWait bounds holdSpillLocks' wait for a lock the drain holds.
const spillLockWait = 5 * time.Second

// flockSpillWithin takes f's lock, trying a busy one again until wait ends.
func flockSpillWithin(f *os.File, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(time.Millisecond)
	}
}

// #2632: holdSpillLocks waits out a lock someone holds for a moment (a
// drain pass claiming a spill file), and still gives up on one that is
// never let go.
func TestHoldSpillLocksWaitsForABusyLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), auditlog.WorkerSpillDirName)
	spillCapFolder(t, root, "", -1)
	busy := filepath.Join(spillCapFolder(t, root, "sb-busy", 10), auditlog.LockFileName)
	other := func() *os.File {
		f, err := os.Open(busy)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	drain := other()
	if err := unix.Flock(int(drain.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	// The kernel lock orders the release before holdSpillLocks returns, but
	// the race detector cannot see that: the files close only after the
	// release is done, so they never close under it.
	fd := int(drain.Fd())
	released := make(chan struct{})
	time.AfterFunc(100*time.Millisecond, func() { _ = unix.Flock(fd, unix.LOCK_UN); close(released) })
	defer func() { <-released }()
	start := time.Now()
	holdSpillLocks(t, root)
	if took := time.Since(start); took < 50*time.Millisecond {
		t.Fatalf("holdSpillLocks returned in %v, before the busy lock was let go", took)
	}
	if err := unix.Flock(int(other().Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("after holdSpillLocks, another lock of the folder got %v, want EWOULDBLOCK", err)
	}
	if err := flockSpillWithin(other(), 20*time.Millisecond); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("a lock never let go: %v, want EWOULDBLOCK after the wait", err)
	}
}

// quarantineCalls swaps quarantineSpillFolder for a recorder.
type quarantineCalls struct {
	mu    sync.Mutex
	calls []string // label/sandbox
	block chan struct{}
}

func recordQuarantines(t *testing.T) *quarantineCalls {
	t.Helper()
	q := &quarantineCalls{}
	old := quarantineSpillFolder
	quarantineSpillFolder = func(label, sandboxID, why string) int {
		q.mu.Lock()
		q.calls = append(q.calls, label+"/"+sandboxID)
		block := q.block
		q.mu.Unlock()
		if block != nil {
			<-block
		}
		return 1
	}
	t.Cleanup(func() { quarantineSpillFolder = old })
	return q
}

func (q *quarantineCalls) list() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.calls)
}

// #2336: the pass sizes every folder, with no link followed, and names
// what no worker that keeps the rules writes. The root folder's own
// folders are the workers'.
func TestSizeWorkerSpill(t *testing.T) {
	root := t.TempDir()
	spillCapFolder(t, root, "", 10)
	spillCapFolder(t, root, "sb-ok", 100)
	spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+1)
	spillCapFolder(t, root, "gone-sb-old", 30)
	spillCapFolder(t, root, "sb-nofile", -1)
	junk := spillCapFolder(t, root, "sb-junk", 7)
	cov96aWrite(t, filepath.Join(junk, "extra.bin"), make([]byte, 50))
	if err := os.Mkdir(filepath.Join(junk, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(junk, "sub", "hidden"), make([]byte, 4096))
	if err := os.Symlink("/etc/passwd", filepath.Join(junk, "ln")); err != nil {
		t.Fatal(err)
	}
	lockData := spillCapFolder(t, root, "sb-lockdata", 5)
	cov96aWrite(t, filepath.Join(lockData, auditlog.LockFileName), []byte("x"))
	linked := spillCapFolder(t, root, "sb-linked", 5)
	if err := os.Link(filepath.Join(linked, auditlog.SpillFileName), filepath.Join(root, "outside")); err != nil {
		t.Fatal(err)
	}
	notFile := spillCapFolder(t, root, "sb-spilldir", -1)
	if err := os.Mkdir(filepath.Join(notFile, auditlog.SpillFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	// #2057: a stopping worker's stop file is its own while it is an
	// empty plain file. Anything else under the three names is foreign.
	stopping := spillCapFolder(t, root, "sb-stopping", 9)
	cov96aWrite(t, filepath.Join(stopping, auditlog.WorkerStopWriting), nil)
	stopData := spillCapFolder(t, root, "sb-stopdata", 4)
	cov96aWrite(t, filepath.Join(stopData, auditlog.WorkerStopDone), []byte("x"))
	stopLink := spillCapFolder(t, root, "sb-stoplink", 3)
	if err := os.Symlink("/etc/passwd", filepath.Join(stopLink, auditlog.WorkerStopDraining)); err != nil {
		t.Fatal(err)
	}
	stopDir := spillCapFolder(t, root, "sb-stopdir", 2)
	if err := os.Mkdir(filepath.Join(stopDir, auditlog.WorkerStopDone), 0o700); err != nil {
		t.Fatal(err)
	}

	folders, total := sizeWorkerSpill(root)
	byName := map[string]spillFolder{}
	sum := int64(0)
	for _, f := range folders {
		byName[f.name] = f
		sum += f.bytes
	}
	if sum != total {
		t.Fatalf("total %d, folders add up to %d", total, sum)
	}
	for _, tc := range []struct {
		name    string
		spill   int64
		foreign []string
		broken  bool
	}{
		{name: "", spill: 10},
		{name: "sb-ok", spill: 100},
		{name: "sb-big", spill: auditlog.WorkerSpillMaxBytes + 1, broken: true},
		{name: "gone-sb-old", spill: 30},
		{name: "sb-nofile"},
		{name: "sb-junk", spill: 7, foreign: []string{"extra.bin", "ln", "sub"}, broken: true},
		{name: "sb-lockdata", spill: 5, foreign: []string{auditlog.LockFileName}, broken: true},
		{name: "sb-linked", foreign: []string{auditlog.SpillFileName}, broken: true},
		{name: "sb-spilldir", foreign: []string{auditlog.SpillFileName}, broken: true},
		{name: "sb-stopping", spill: 9},
		{name: "sb-stopdata", spill: 4, foreign: []string{auditlog.WorkerStopDone}, broken: true},
		{name: "sb-stoplink", spill: 3, foreign: []string{auditlog.WorkerStopDraining}, broken: true},
		{name: "sb-stopdir", spill: 2, foreign: []string{auditlog.WorkerStopDone}, broken: true},
	} {
		f, ok := byName[tc.name]
		if !ok {
			t.Fatalf("folder %q not sized", tc.name)
		}
		slices.Sort(f.foreign)
		if f.spill != tc.spill || !slices.Equal(f.foreign, tc.foreign) || (f.broken() != "") != tc.broken {
			t.Errorf("folder %q: spill %d, foreign %v, broken %q; want %d, %v, %v", tc.name, f.spill, f.foreign, f.broken(), tc.spill, tc.foreign, tc.broken)
		}
	}
	// A link in the root folder is counted as itself, and the file the
	// hard link above shares counts once in each place it is named.
	if got := byName["sb-junk"].bytes; got < 7+50 {
		t.Fatalf("sb-junk sized %d bytes", got)
	}
	if _, ok := byName["sub"]; ok {
		t.Fatal("a folder inside a worker's folder was sized as a worker's")
	}

	t.Run("a folder sandboxd may not read is left out", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every folder")
		}
		shut := spillCapFolder(t, root, "sb-shut", 99)
		if err := os.Chmod(shut, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
		folders, after := sizeWorkerSpill(root)
		if after != total {
			t.Fatalf("total %d with a shut folder, %d without", after, total)
		}
		for _, f := range folders {
			if f.name == "sb-shut" {
				t.Fatal("a shut folder was sized")
			}
		}
	})
	t.Run("no root", func(t *testing.T) {
		if folders, total := sizeWorkerSpill(filepath.Join(root, "missing")); folders != nil || total != 0 {
			t.Fatalf("sized %v, %d", folders, total)
		}
	})
}

// #2336: every broken folder is cut whatever the total; past the total
// cap the largest spill files go next, down to 90% of the cap.
func TestPlanSpillCuts(t *testing.T) {
	const mib = 1 << 20
	honest := func(name string, spill int64) spillFolder {
		return spillFolder{name: name, bytes: spill, spill: spill}
	}
	type cut struct {
		name, reason string
		broken       bool
	}
	for _, tc := range []struct {
		name    string
		folders []spillFolder
		max     int64
		want    []cut
		after   int64
	}{
		{
			name:    "under the cap: nothing",
			folders: []spillFolder{honest("sb-a", 3*mib), honest("sb-b", 3*mib)},
			max:     8 * mib, after: 6 * mib,
		},
		{
			name: "a spill file over its own cap: cut unread, under the total too",
			folders: []spillFolder{honest("sb-a", mib),
				{name: "sb-big", bytes: 5 * mib, spill: 5 * mib}},
			max:  64 * mib,
			want: []cut{{"sb-big", secretAuditReasonSpillTooLarge, true}}, after: mib,
		},
		{
			name:    "only other entries: they go, the spill file stays for the drain",
			folders: []spillFolder{{name: "sb-junk", bytes: 2*mib + 10, spill: 2 * mib, foreign: []string{"x"}, foreignBytes: 10}},
			max:     64 * mib,
			want:    []cut{{"sb-junk", "", true}}, after: 2 * mib,
		},
		{
			name: "over the total: the largest first, down to 90%",
			folders: []spillFolder{honest("sb-a", 2*mib), honest("sb-b", 4*mib), honest("sb-c", 3*mib),
				honest("sb-d", 4*mib), honest("sb-e", mib)},
			max: 10 * mib,
			// 14 MiB, low mark 9 MiB: sb-b, then sb-d (a tie goes by name).
			want:  []cut{{"sb-b", secretAuditReasonSpillTotalCap, false}, {"sb-d", secretAuditReasonSpillTotalCap, false}},
			after: 6 * mib,
		},
		{
			name:    "just over the cap: down to 90%, not to the cap",
			folders: []spillFolder{honest("sb-a", 2*mib), honest("sb-b", 2*mib), honest("sb-c", 2*mib), honest("sb-d", 2*mib), honest("sb-e", 2*mib+1)},
			max:     10 * mib,
			want:    []cut{{"sb-e", secretAuditReasonSpillTotalCap, false}},
			after:   8 * mib,
		},
		{
			name:    "the root folder and a retired one count and are cut like any",
			folders: []spillFolder{honest("", 4*mib), honest("gone-sb-x", 4*mib), honest("sb-a", mib)},
			max:     4 * mib,
			want:    []cut{{"", secretAuditReasonSpillTotalCap, false}, {"gone-sb-x", secretAuditReasonSpillTotalCap, false}}, after: mib,
		},
		{
			name: "a broken folder's cut counts toward the total first",
			folders: []spillFolder{honest("sb-a", 3*mib), honest("sb-b", 3*mib),
				{name: "sb-big", bytes: 6 * mib, spill: 6 * mib}},
			max:  8 * mib,
			want: []cut{{"sb-big", secretAuditReasonSpillTooLarge, true}}, after: 6 * mib,
		},
		{
			name: "a folder broken only by its other entries can still be cut at the total",
			folders: []spillFolder{honest("sb-a", mib),
				{name: "sb-junk", bytes: 4*mib + 1, spill: 4 * mib, foreign: []string{"x"}, foreignBytes: 1}},
			max:   4 * mib,
			want:  []cut{{"sb-junk", "", true}, {"sb-junk", secretAuditReasonSpillTotalCap, false}},
			after: mib,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			total := int64(0)
			for _, f := range tc.folders {
				total += f.bytes
			}
			cuts, after := planSpillCuts(tc.folders, total, tc.max)
			var got []cut
			for _, c := range cuts {
				got = append(got, cut{c.name, c.reason, c.broken != ""})
			}
			if !slices.Equal(got, tc.want) || after != tc.after {
				t.Fatalf("cuts %v, after %d; want %v, %d", got, after, tc.want, tc.after)
			}
		})
	}
}

// #2336: the writer sizes each spill file again under spillMu, chains every
// gap durably, then removes the files. A file the drain took, or one no
// longer over the cap it was cut for, stays; a gap that cannot be written
// removes nothing.
func TestCutWorkerSpill(t *testing.T) {
	gapsOf := func(t *testing.T, s *fileAuditSink, reason string) int {
		t.Helper()
		out, err := os.ReadFile(s.path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.Count(string(out), `"reason":"`+reason+`"`)
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}

	// The cut holds spillMu, the lock a claim holds, so the drain cannot
	// take a file between its size and its removal.
	t.Run("waits for a claim", func(t *testing.T) {
		s, root := workerSpillSink(t)
		spillCapFolder(t, root, "sb-a", 300)
		s.spillMu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.cutWorkerSpill([]spillCut{{name: "sb-a", reason: secretAuditReasonSpillTotalCap, spill: 300}})
		}()
		select {
		case <-done:
			s.spillMu.Unlock()
			t.Fatal("the cut ran while a claim held spillMu")
		case <-time.After(100 * time.Millisecond):
		}
		if !exists(filepath.Join(root, "sb-a", auditlog.SpillFileName)) {
			t.Fatal("the cut removed a file while a claim held spillMu")
		}
		s.spillMu.Unlock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the cut did not run once the claim ended")
		}
		if exists(filepath.Join(root, "sb-a", auditlog.SpillFileName)) {
			t.Fatal("the cut kept the file")
		}
	})

	t.Run("gaps, then the files", func(t *testing.T) {
		s, root := workerSpillSink(t)
		spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+5)
		spillCapFolder(t, root, "sb-a", 300)
		spillCapFolder(t, root, "", 200)
		cut, cutBytes, tooLarge := auditWorkerSpillCutTotal.Value(), auditWorkerSpillCutBytesTotal.Value(), auditSpillTooLargeTotal.Value()
		var sawGaps int
		s.writeHook = func() { sawGaps++ }
		cuts := s.cutWorkerSpill([]spillCut{
			{name: "sb-big", reason: secretAuditReasonSpillTooLarge, spill: auditlog.WorkerSpillMaxBytes + 5, broken: "x"},
			{name: "sb-a", reason: secretAuditReasonSpillTotalCap, spill: 300},
			{name: "", reason: secretAuditReasonSpillTotalCap, spill: 200},
		})
		if sawGaps != 3 {
			t.Fatalf("%d gaps written", sawGaps)
		}
		if gapsOf(t, s, secretAuditReasonSpillTooLarge) != 1 || gapsOf(t, s, secretAuditReasonSpillTotalCap) != 2 {
			t.Fatal("the gaps are not in the chain")
		}
		for _, c := range cuts {
			if exists(filepath.Join(root, c.name, auditlog.SpillFileName)) {
				t.Fatalf("folder %q kept its spill file", c.name)
			}
			if !exists(filepath.Join(root, c.name, auditlog.LockFileName)) {
				t.Fatalf("folder %q lost its lock", c.name)
			}
		}
		if cuts[0].spill != auditlog.WorkerSpillMaxBytes+5 || cuts[1].spill != 300 || cuts[2].spill != 200 {
			t.Fatalf("removed %d, %d, %d", cuts[0].spill, cuts[1].spill, cuts[2].spill)
		}
		if auditWorkerSpillCutTotal.Value()-cut != 3 || auditWorkerSpillCutBytesTotal.Value()-cutBytes != auditlog.WorkerSpillMaxBytes+505 || auditSpillTooLargeTotal.Value()-tooLarge != 1 {
			t.Fatal("cuts not counted")
		}
	})

	t.Run("sized again: what changed since the pass stays", func(t *testing.T) {
		s, root := workerSpillSink(t)
		spillCapFolder(t, root, "sb-taken", -1)    // the drain claimed it
		spillCapFolder(t, root, "sb-shrunk", 100)  // a new file, under the cap
		spillCapFolder(t, root, "sb-new", 10)      // smaller than the one sized
		spillCapFolder(t, root, "sb-grew", 900)    // the worker added to it
		spillCapFolder(t, root, "sb-empty", 0)     // nothing to drop
		spillCapFolder(t, root, "sb-junkonly", 50) // no reason: the file stays
		cuts := s.cutWorkerSpill([]spillCut{
			{name: "sb-taken", reason: secretAuditReasonSpillTotalCap, spill: 500},
			{name: "sb-shrunk", reason: secretAuditReasonSpillTooLarge, spill: auditlog.WorkerSpillMaxBytes + 1, broken: "x"},
			{name: "sb-new", reason: secretAuditReasonSpillTotalCap, spill: 500},
			{name: "sb-grew", reason: secretAuditReasonSpillTotalCap, spill: 500},
			{name: "sb-empty", reason: secretAuditReasonSpillTotalCap, spill: 500},
			{name: "sb-junkonly", spill: 50, broken: "x"},
		})
		for i, want := range []int64{0, 0, 0, 900, 0, 0} {
			if cuts[i].spill != want {
				t.Errorf("%s: removed %d, want %d", cuts[i].name, cuts[i].spill, want)
			}
		}
		if gapsOf(t, s, secretAuditReasonSpillTotalCap) != 1 || gapsOf(t, s, secretAuditReasonSpillTooLarge) != 0 {
			t.Fatal("a gap for a file that stays")
		}
		for name, kept := range map[string]bool{"sb-shrunk": true, "sb-new": true, "sb-grew": false, "sb-junkonly": true} {
			if exists(filepath.Join(root, name, auditlog.SpillFileName)) != kept {
				t.Errorf("%s: spill file kept = %v, want %v", name, !kept, kept)
			}
		}
	})

	t.Run("a gap that cannot be written removes nothing", func(t *testing.T) {
		s, root := workerSpillSink(t)
		spillCapFolder(t, root, "sb-a", 300)
		s.writePoison = errors.New("disk gone")
		cuts := s.cutWorkerSpill([]spillCut{{name: "sb-a", reason: secretAuditReasonSpillTotalCap, spill: 300}})
		if cuts[0].spill != 0 || !exists(filepath.Join(root, "sb-a", auditlog.SpillFileName)) {
			t.Fatal("a file went with no gap for it")
		}
	})

	t.Run("a file that will not go after its gap is said and kept", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root removes from a read-only folder")
		}
		s, root := workerSpillSink(t)
		dir := spillCapFolder(t, root, "sb-ro", 300)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		cuts := s.cutWorkerSpill([]spillCut{{name: "sb-ro", reason: secretAuditReasonSpillTotalCap, spill: 300}})
		if cuts[0].spill != 0 || gapsOf(t, s, secretAuditReasonSpillTotalCap) != 1 {
			t.Fatal("the cut must say nothing went, and keep its gap")
		}
	})
}

// capSink opens a sink with the total cap, its first pass run at once.
func capSink(t *testing.T, root func(dir string), max int64) (*fileAuditSink, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	spill := filepath.Join(dir, auditlog.WorkerSpillDirName)
	if err := os.MkdirAll(spill, 0o700); err != nil {
		t.Fatal(err)
	}
	root(spill)
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: max, wasmSpillEvery: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, spill
}

// spillCapWait polls cond for up to 10 s.
func spillCapWait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// #2336 end to end: the sink's own passes cut what breaks the rules, from
// the start, and what is over the total, once the drain has caught up, and
// quarantine only the worker of a broken folder that is a live worker's
// own.
func TestSpillCapPass(t *testing.T) {
	q := recordQuarantines(t)
	const mib = 1 << 20
	quarantined, bytesBefore := auditWorkerSpillQuarantinedTotal.Value(), auditWorkerSpillCutTotal.Value()
	s, root := capSink(t, func(root string) {
		spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+1)
		junk := spillCapFolder(t, root, "sb-junk", 100)
		cov96aWrite(t, filepath.Join(junk, "extra"), make([]byte, 10))
		spillCapFolder(t, root, "gone-sb-old", auditlog.WorkerSpillMaxBytes+1)
		for i := range 5 {
			spillCapFolder(t, root, fmt.Sprintf("sb-h%d", i), 3*mib+i)
		}
		spillCapFolder(t, root, "", auditlog.WorkerSpillMaxBytes+1)
		holdSpillLocks(t, root)
	}, 10*mib)

	spillCapWait(t, "the cuts", func() bool {
		_, err := os.Lstat(filepath.Join(root, "sb-junk", "extra"))
		return os.IsNotExist(err) && len(q.list()) > 0
	})
	// Only a live worker's own broken folder stops its worker: not the
	// root folder (every root worker's), not a retired one (already
	// stopped), and not one cut at the total (it kept the rules).
	spillCapWait(t, "the quarantines", func() bool { return len(q.list()) == 2 })
	got := q.list()
	slices.Sort(got)
	if !slices.Equal(got, []string{"sb-big/big", "sb-junk/junk"}) {
		t.Fatalf("quarantined %v", got)
	}
	if n := auditWorkerSpillQuarantinedTotal.Value() - quarantined; n != 2 {
		t.Fatalf("counted %d quarantines", n)
	}
	for _, name := range []string{"sb-big", "gone-sb-old", ""} {
		if _, err := os.Lstat(filepath.Join(root, name, auditlog.SpillFileName)); !os.IsNotExist(err) {
			t.Fatalf("%q kept its spill file over the cap", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "sb-junk", auditlog.SpillFileName)); err != nil {
		t.Fatal("a spill file under the cap went with the junk beside it")
	}
	// After the broken cuts, 15 MiB and 110 bytes stay, over 10 MiB: the
	// largest honest files go until 90% of it (9 MiB less 54 bytes) or
	// less is left. Two leave 9 MiB and 103 bytes, so three go. Not on the
	// start pass: once the drain has caught up (the held locks leave it
	// nothing to read), on a later one.
	// The writer removes them one at a time, largest first: wait for all
	// three, not the first.
	spillCapWait(t, "the cuts at the total", func() bool {
		for i := 2; i < 5; i++ {
			if _, err := os.Lstat(filepath.Join(root, fmt.Sprintf("sb-h%d", i), auditlog.SpillFileName)); !os.IsNotExist(err) {
				return false
			}
		}
		return true
	})
	for i := range 5 {
		_, err := os.Lstat(filepath.Join(root, fmt.Sprintf("sb-h%d", i), auditlog.SpillFileName))
		if cut := i >= 2; os.IsNotExist(err) != cut {
			t.Fatalf("sb-h%d cut = %v, want %v (the largest three)", i, !cut, cut)
		}
	}
	if got := q.list(); len(got) != 2 {
		t.Fatalf("quarantined %v after the cuts at the total: those workers kept the rules", got)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	s.Close() // the pass has ended: its counts and gauge are in
	// sb-big, gone-sb-old and the root folder's file over the cap; sb-junk's
	// other entry; three at the total.
	if n := auditWorkerSpillCutTotal.Value() - bytesBefore; n != 7 {
		t.Fatalf("counted %d cut folders, want 7", n)
	}
	out, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), `"reason":"spill_too_large"`); n != 3 {
		t.Fatalf("%d spill_too_large gaps", n)
	}
	if n := strings.Count(string(out), `"reason":"spill_total_cap"`); n != 3 {
		t.Fatalf("%d spill_total_cap gaps", n)
	}
	if strings.Contains(string(out), `"sandbox_id":"h`) || strings.Contains(string(out), `"sandbox_id":"big"`) {
		t.Fatal("a gap names a sandbox: every sandbox's page shows node gaps")
	}
	if g := auditWorkerSpillBytes.Value(); g > 10*mib {
		t.Fatalf("the gauge says %d bytes after the cut", g)
	}
}

// #2057 on #2336 (the #2414 review's RV6): a stopping worker keeps one
// empty stop file in its folder until Supervisor.Stop reads and removes
// it. A pass in that window leaves the worker and the file alone: read as
// foreign, the worker would be stopped in its last write and the file
// Stop reads removed. A stop file with bytes in it is still foreign.
func TestSpillCapLeavesAStoppingWorkersStopFile(t *testing.T) {
	q := recordQuarantines(t)
	names := []string{auditlog.WorkerStopDraining, auditlog.WorkerStopWriting, auditlog.WorkerStopDone}
	folder := func(name string) string { return "sb-" + strings.TrimPrefix(name, "stop.") }
	s, root := capSink(t, func(root string) {
		spillCapFolder(t, root, "", -1)
		for _, name := range names {
			cov96aWrite(t, filepath.Join(spillCapFolder(t, root, folder(name), 10), name), nil)
		}
		cov96aWrite(t, filepath.Join(spillCapFolder(t, root, "sb-data", 10), auditlog.WorkerStopDone), []byte("x"))
		holdSpillLocks(t, root)
	}, 1<<30)
	spillCapWait(t, "the cut of the stop file with bytes", func() bool {
		_, err := os.Lstat(filepath.Join(root, "sb-data", auditlog.WorkerStopDone))
		return os.IsNotExist(err) && len(q.list()) > 0
	})
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	s.Close() // the pass has ended: every cut it planned is made
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(root, folder(name), name)); err != nil {
			t.Errorf("the pass removed %s/%s before Stop read it: %v", folder(name), name, err)
		}
	}
	if got := q.list(); !slices.Equal(got, []string{"sb-data/data"}) {
		t.Fatalf("quarantined %v, want only the folder whose stop file has bytes", got)
	}
}

// #2336: a quarantine runs off the writer, at most one per folder at a
// time, and neither a pass nor Close waits for one past its bound: in
// privilege mode split it is a call to the root helper.
func TestSpillCapQuarantineIsBounded(t *testing.T) {
	q := recordQuarantines(t)
	q.block = make(chan struct{})
	release := sync.OnceFunc(func() { close(q.block) })
	t.Cleanup(release)

	c := &spillCap{stop: make(chan struct{}), quarantining: map[string]bool{}, wait: 100 * time.Millisecond}
	t.Cleanup(func() { close(c.stop) })
	// bounded runs one pass's quarantine call and fails, by name, when it
	// waits past five times the bound: a wait with no bound fails here in
	// half a second, not at the package's test timeout.
	bounded := func(label string) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.quarantine(label, "test")
		}()
		select {
		case <-done:
		case <-time.After(5 * c.wait):
			t.Fatalf("a pass waited past 5 x its %v bound for %s's quarantine, which does not return", c.wait, label)
		}
	}
	bounded("sb-a")
	bounded("sb-a")
	bounded("sb-b")
	// Wait for sb-b's call, not for two calls: a second call for sb-a
	// fails the check below by name, at once.
	spillCapWait(t, "sb-b's quarantine", func() bool { return slices.Contains(q.list(), "sb-b/b") })
	if got := q.list(); !slices.Equal(got, []string{"sb-a/a", "sb-b/b"}) {
		t.Fatalf("calls %v: a second quarantine for a folder with one in flight", got)
	}
	release()
	spillCapWait(t, "the quarantines to end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.quarantining) == 0
	})
	bounded("sb-a")
	if got := q.list(); len(got) != 3 {
		t.Fatalf("after the first ended, a new pass made no call: %v", got)
	}

	t.Run("Close does not wait for one", func(t *testing.T) {
		q.mu.Lock()
		q.block = make(chan struct{})
		block := q.block
		q.mu.Unlock()
		t.Cleanup(func() { close(block) })
		s, _ := capSink(t, func(root string) {
			spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+1)
			spillCapFolder(t, root, "", -1)
			holdSpillLocks(t, root)
		}, 1<<30)
		spillCapWait(t, "the quarantine call", func() bool { return slices.Contains(q.list(), "sb-big/big") })
		start := time.Now()
		s.Close()
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("Close waited %v for a quarantine", took)
		}
		select {
		case <-s.spillCap.done:
		default:
			t.Fatal("Close left the cap goroutine running")
		}
	})
}

// #2336 at density: a node can hold thousands of WASM workers. The pass
// sizes them holding no lock the writer takes, and stays short both when
// nothing is cut and when most are.
func TestSpillCapPassAtDensity(t *testing.T) {
	const folders = 2000
	recordQuarantines(t)
	s, root := workerSpillSink(t)
	for i := range folders {
		spillCapFolder(t, root, fmt.Sprintf("sb-%04d", i), 1000+i)
	}

	// A pass with nothing to cut takes no lock: it finishes while spillMu
	// is held.
	c := newSpillCap(filepath.Join(root, auditlog.SpillFileName), 1<<30, 0)
	s.spillMu.Lock()
	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		c.pass()
		done <- time.Since(start)
	}()
	var walk time.Duration
	select {
	case walk = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the walk waited on spillMu")
	}
	s.spillMu.Unlock()
	t.Logf("a pass over %d folders, nothing to cut: %v", folders, walk)
	if g := auditWorkerSpillBytes.Value(); g < int64(folders)*1000 {
		t.Fatalf("the gauge says %d bytes", g)
	}
	if walk > 2*time.Second {
		t.Fatalf("sizing %d folders took %v", folders, walk)
	}

	// A pass that cuts most of them: the writer's share is one durable
	// batch of gaps and the removals.
	got, total := sizeWorkerSpill(root)
	cuts, _ := planSpillCuts(got, total, total/5)
	start := time.Now()
	cuts = s.cutWorkerSpill(cuts)
	cut := time.Since(start)
	n := 0
	for _, c := range cuts {
		if c.spill > 0 {
			n++
		}
	}
	t.Logf("cut %d of %d folders on the writer in %v", n, folders, cut)
	if n < folders/2 {
		t.Fatalf("cut only %d folders", n)
	}
	if cut > 5*time.Second {
		t.Fatalf("the writer spent %v cutting %d folders", cut, n)
	}
}

// #2336: what else a broken folder holds goes; an entry that will not go
// (in privilege mode split, a folder the worker made inside and shut) is
// warned about and counted once, and tried again on the next pass.
func TestSpillCapRemoveForeign(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root empties a shut folder")
	}
	root := t.TempDir()
	dir := spillCapFolder(t, root, "sb-junk", 10)
	cov96aWrite(t, filepath.Join(dir, "extra"), make([]byte, 40))
	shut := filepath.Join(dir, "shut")
	if err := os.Mkdir(shut, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(shut, "kept"), make([]byte, 5))
	if err := os.Chmod(shut, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })

	c := &spillCap{root: root, stuck: map[string]struct{}{}}
	budget := func() *removeBudget { return &removeBudget{left: workerSpillRemoveBudget} }
	cut := spillCut{name: "sb-junk", foreign: []string{"extra", "shut"}, foreignBytes: 40 + 64}
	stuck, cutBytes := auditWorkerSpillStuckTotal.Value(), auditWorkerSpillCutBytesTotal.Value()
	if gone := c.removeForeign(cut, budget()); gone != 0 {
		t.Fatalf("said %d bytes went, with one entry left", gone)
	}
	if _, err := os.Lstat(filepath.Join(dir, "extra")); !os.IsNotExist(err) {
		t.Fatal("the entry that could go was kept")
	}
	if auditWorkerSpillStuckTotal.Value()-stuck != 1 || auditWorkerSpillCutBytesTotal.Value() != cutBytes {
		t.Fatal("the stuck entry was not counted once, or bytes were counted that did not go")
	}
	c.removeForeign(cut, budget())
	if auditWorkerSpillStuckTotal.Value()-stuck != 1 {
		t.Fatal("a stuck entry counted again on the next pass")
	}
	if err := os.Chmod(shut, 0o700); err != nil {
		t.Fatal(err)
	}
	if gone := c.removeForeign(spillCut{name: "sb-junk", foreign: []string{"shut"}, foreignBytes: 64}, budget()); gone != 64 {
		t.Fatalf("once it could go, %d bytes said gone", gone)
	}
	if len(c.stuck) != 0 {
		t.Fatal("a removed entry is still remembered as stuck")
	}
	if c.removeForeign(spillCut{name: "sb-junk"}, budget()) != 0 {
		t.Fatal("nothing to remove, but bytes said gone")
	}
	before := auditWorkerSpillStuckTotal.Value()
	if c.removeForeign(spillCut{name: "sb-gone", foreign: []string{"x"}, foreignBytes: 1}, budget()) != 0 ||
		auditWorkerSpillStuckTotal.Value()-before != 1 {
		t.Fatal("a folder that cannot be opened: no bytes gone, warned once")
	}
}

// #2336: the pass runs again on its ticker, so a folder that breaks the
// rules after sandboxd started is cut on the next pass. No cap, no pass.
func TestSpillCapRunsOnItsTicker(t *testing.T) {
	q := recordQuarantines(t)
	dir := filepath.Join(t.TempDir(), "audit")
	root := filepath.Join(dir, auditlog.WorkerSpillDirName)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	spillCapFolder(t, root, "", -1)
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: 1 << 30, wasmSpillEvery: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	// The first pass ran at start with nothing to cut; the folder below
	// breaks the rules after it.
	lateSpillFolder(t, root, "sb-late", auditlog.WorkerSpillMaxBytes+1)
	spillCapWait(t, "the next pass", func() bool { return slices.Contains(q.list(), "sb-late/late") })
	spillCapWait(t, "the late folder's cut", func() bool {
		_, err := os.Lstat(filepath.Join(root, "sb-late", auditlog.SpillFileName))
		return os.IsNotExist(err)
	})
	if s.spillCapMax() != 1<<30 {
		t.Fatalf("cap %d", s.spillCapMax())
	}

	t.Run("no cap: no goroutine", func(t *testing.T) {
		n, err := newFileAuditSinkFrom(filepath.Join(t.TempDir(), "audit"), fileAuditSinkOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if n.spillCap != nil || n.spillCapReq() != nil || n.spillCapMax() != 0 {
			t.Fatal("a sink with no cap sizes folders")
		}
		n.Close()
		none := &fileAuditSink{}
		none.startSpillCap()
		none.stopSpillCap()
		if newSpillCap("", 1<<30, 0) != nil || newSpillCap("/x/s", 0, 0) != nil {
			t.Fatal("a cap with no root or no size")
		}
	})
}

// #2336: a pass that waits on the writer, to hand it the cuts or for its
// answer, ends when the cap goroutine stops: Close never waits on a writer
// busy elsewhere.
func TestSpillCapPassStopsWhileWaitingOnTheWriter(t *testing.T) {
	recordQuarantines(t)
	for _, tc := range []struct {
		name   string
		answer bool // the writer takes the request but never answers
	}{
		{name: "handing over the cuts"},
		{name: "waiting for the answer", answer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, root := workerSpillSink(t)
			spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+1)
			// Not the sink's cap: no writer serves this one's channel.
			c := newSpillCap(filepath.Join(root, auditlog.SpillFileName), 1<<30, 0)
			if tc.answer {
				go func() { <-c.req }()
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.pass()
			}()
			time.Sleep(20 * time.Millisecond)
			close(c.stop)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the pass did not end on stop")
			}
			if _, err := os.Lstat(filepath.Join(root, "sb-big", auditlog.SpillFileName)); err != nil {
				t.Fatal("a pass that never reached the writer removed a file")
			}
		})
	}
}

// feedSpillFolder makes a folder d in folder with seed files, and four
// writers that keep adding files to it, as a worker that broke out of its
// engine could, until stop closes. It returns d and a wait for the writers.
func feedSpillFolder(t *testing.T, folder string, stop <-chan struct{}) (string, func()) {
	t.Helper()
	tree := filepath.Join(folder, "d")
	removeFiles(t, tree, "seed-", 3000)
	var feeders sync.WaitGroup
	for w := range 4 {
		feeders.Add(1)
		go func() {
			defer feeders.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				_ = os.Mkdir(tree, 0o700)
				if f, err := os.Create(filepath.Join(tree, fmt.Sprintf("w%d-%d", w, i))); err == nil {
					_ = f.Close()
				}
			}
		}()
	}
	return tree, feeders.Wait
}

// #2397 review (P2-1): a broken worker that keeps adding files to a folder
// it made in its spill folder is stopped first, before the pass removes
// anything of the folder, and Close does not wait on the removal.
func TestSpillCapStopsAWorkerFeedingItsFolder(t *testing.T) {
	stop := make(chan struct{})
	var once sync.Once
	var treeAtCall atomic.Bool
	dir := filepath.Join(t.TempDir(), "audit")
	root := filepath.Join(dir, auditlog.WorkerSpillDirName)
	spillCapFolder(t, root, "", -1)
	evil := spillCapFolder(t, root, "sb-evil", 10)
	tree, wait := feedSpillFolder(t, evil, stop)
	t.Cleanup(func() { once.Do(func() { close(stop) }); wait() })
	old := quarantineSpillFolder
	quarantineSpillFolder = func(label, sandboxID, why string) int {
		// The kill: the worker writes no more.
		if _, err := os.Lstat(filepath.Join(tree, "seed-0")); err == nil {
			treeAtCall.Store(true)
		}
		once.Do(func() { close(stop) })
		return 1
	}
	t.Cleanup(func() { quarantineSpillFolder = old })

	start := time.Now()
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: 1 << 30, wasmSpillEvery: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-stop:
	case <-time.After(5 * time.Second):
		t.Fatal("the broken worker was not stopped within 5 s while it kept writing")
	}
	t.Logf("stopped after %v", time.Since(start))
	if !treeAtCall.Load() {
		t.Fatal("the pass removed the folder's entries before it stopped the worker")
	}
	spillCapWait(t, "the folder's entries to go", func() bool {
		_, err := os.Lstat(tree)
		return os.IsNotExist(err)
	})
	closeStart := time.Now()
	s.Close()
	if took := time.Since(closeStart); took > 2*time.Second {
		t.Fatalf("Close waited %v", took)
	}
}

// #2397 review (P2-1): a worker that keeps writing into its folder (its
// stop has not landed) holds no pass: each removes at most its budget, so
// the next pass runs and sees a folder that broke the rules later. And
// Close, while a pass removes the fed folder, returns: the removal stops
// with the cap.
func TestSpillCapCloseWhileAFolderIsFed(t *testing.T) {
	q := recordQuarantines(t)
	stop := make(chan struct{})
	dir := filepath.Join(t.TempDir(), "audit")
	root := filepath.Join(dir, auditlog.WorkerSpillDirName)
	spillCapFolder(t, root, "", -1)
	_, wait := feedSpillFolder(t, spillCapFolder(t, root, "sb-evil", 10), stop)
	defer func() { close(stop); wait() }()
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: 1 << 30, wasmSpillEvery: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	spillCapWait(t, "the fed folder's quarantine", func() bool { return slices.Contains(q.list(), "sb-evil/evil") })
	time.Sleep(300 * time.Millisecond) // passes are removing the fed folder
	lateSpillFolder(t, root, "sb-late", auditlog.WorkerSpillMaxBytes+1)
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(q.list(), "sb-late/late") {
		if time.Now().After(deadline) {
			t.Fatal("a fed folder held the pass: a folder that broke the rules later was not seen in 5 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	closed := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		s.Close()
		closed <- time.Since(start)
	}()
	select {
	case took := <-closed:
		t.Logf("Close took %v", took)
		if took > 2*time.Second {
			t.Fatalf("Close waited %v", took)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return in 10 s while the worker kept writing")
	}
}

// #2397 review (P2-2): the pass at start runs before the daemon takes the
// running workers over, so a broken folder's worker is not found then. The
// folder is kept and its worker sought again on later passes, though the
// cut has left it clean, and the worker is stopped once it is known.
func TestSpillCapSeeksAWorkerTakenOverLater(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, root string)
	}{
		{"spill file over 4 MiB", func(t *testing.T, root string) {
			spillCapFolder(t, root, "sb-esc", auditlog.WorkerSpillMaxBytes+1)
		}},
		{"other files only", func(t *testing.T, root string) {
			cov96aWrite(t, filepath.Join(spillCapFolder(t, root, "sb-esc", 10), "extra"), make([]byte, 100))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var known atomic.Bool
			var before, after atomic.Int32
			old := quarantineSpillFolder
			quarantineSpillFolder = func(label, sandboxID, why string) int {
				if !known.Load() {
					before.Add(1)
					return 0 // no live slot has this folder yet
				}
				after.Add(1)
				return 1
			}
			t.Cleanup(func() { quarantineSpillFolder = old })
			q0 := auditWorkerSpillQuarantinedTotal.Value()
			s, root := capSink(t, func(root string) {
				spillCapFolder(t, root, "", -1)
				tc.make(t, root)
				holdSpillLocks(t, root)
			}, 1<<30)
			spillCapWait(t, "the start pass's call", func() bool { return before.Load() > 0 })
			spillCapWait(t, "the cut", func() bool {
				folders, _ := sizeWorkerSpill(root)
				for _, f := range folders {
					if f.name == "sb-esc" && f.broken() != "" {
						return false
					}
				}
				return true
			})
			known.Store(true) // the daemon takes the worker over
			spillCapWait(t, "the worker's stop", func() bool { return after.Load() > 0 })
			spillCapWait(t, "the count", func() bool { return auditWorkerSpillQuarantinedTotal.Value()-q0 == 1 })
			// Stopped: sought no more.
			n := after.Load()
			time.Sleep(200 * time.Millisecond)
			if after.Load() != n {
				t.Fatalf("sought again after its worker was stopped: %d calls, then %d", n, after.Load())
			}
			s.Close()
		})
	}
}

// #2397 review (P2-2): once the daemon has taken the workers over, a
// broken folder's worker not found is not running: one more pass seeks it
// at once, then the folder is settled and sought no more. A worker that
// starts later for the same sandbox is not stopped for the old folder.
func TestSpillCapSettlesOnAdoption(t *testing.T) {
	var calls atomic.Int32
	old := quarantineSpillFolder
	quarantineSpillFolder = func(label, sandboxID, why string) int {
		calls.Add(1)
		return 0
	}
	t.Cleanup(func() { quarantineSpillFolder = old })
	dir := filepath.Join(t.TempDir(), "audit")
	root := filepath.Join(dir, auditlog.WorkerSpillDirName)
	spillCapFolder(t, root, "", -1)
	spillCapFolder(t, root, "sb-esc", auditlog.WorkerSpillMaxBytes+1)
	holdSpillLocks(t, root)
	// An hour between passes: only the start and the adoption run one.
	sink, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: 1 << 30, wasmSpillEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	spillCapWait(t, "the start pass's call", func() bool { return calls.Load() == 1 })
	spillCapWait(t, "the folder pending", func() bool {
		sink.spillCap.mu.Lock()
		defer sink.spillCap.mu.Unlock()
		return sink.spillCap.pending["sb-esc"] != ""
	})

	// The daemon's adoption, through the Service.
	svc := &Service{}
	svc.secretAudit = sink
	svc.secretAuditOnce.Do(func() {})
	svc.AdoptWasmSandboxes(context.Background())
	spillCapWait(t, "the pass the adoption runs", func() bool { return calls.Load() == 2 })
	spillCapWait(t, "the folder settled", func() bool {
		sink.spillCap.mu.Lock()
		defer sink.spillCap.mu.Unlock()
		return len(sink.spillCap.pending) == 0 && len(sink.spillCap.quarantining) == 0
	})
	svc.spillCapWorkersAdopted() // a second signal is harmless
	(&fileAuditSink{}).spillCapWorkersAdopted()
	var none *fileAuditSink
	none.spillCapWorkersAdopted()
	if !sink.spillCap.isAdopted() || (&spillCap{}).isAdopted() {
		t.Fatal("adoption state")
	}
}

// #2397 review (P2-2): the folders kept for a worker not found yet are
// bounded; one already kept stays.
func TestSpillCapPendingIsBounded(t *testing.T) {
	old := quarantineSpillFolder
	quarantineSpillFolder = func(label, sandboxID, why string) int { return 0 }
	t.Cleanup(func() { quarantineSpillFolder = old })
	c := newSpillCap("/x/spill", 1<<30, 0)
	for i := range workerSpillPendingMax {
		c.pending[fmt.Sprintf("sb-%d", i)] = "test"
	}
	c.quarantine("sb-new", "test")
	c.quarantine("sb-0", "test")
	if len(c.pending) != workerSpillPendingMax || c.pending["sb-new"] != "" || c.pending["sb-0"] == "" {
		t.Fatalf("pending: %d entries, sb-new %q, sb-0 %q", len(c.pending), c.pending["sb-new"], c.pending["sb-0"])
	}
}

// #2397 review: a folder whose worker was stopped is not sought again while
// it stays broken (what it holds may take passes to remove), and is again
// once it was clean and breaks anew. Each broken folder is logged by name
// when it is found, once per break, the root and retired folders too.
func TestSpillCapSeeksAFolderOncePerBreak(t *testing.T) {
	q := recordQuarantines(t)
	w := captureDrainWarnings(t)
	found := func() []string {
		var out []string
		for _, rec := range w.take() {
			if rec["msg"] == "audit drain: a WASM worker spill folder breaks the spill rules" {
				out = append(out, rec["folder"]+"="+rec["why"])
			}
		}
		sort.Strings(out)
		return out
	}
	c := newSpillCap("/x/spill", 1<<30, 0)
	t.Cleanup(func() { close(c.stop) })
	broken := []spillCut{{name: "sb-a", broken: "x"}, {name: "", broken: "y"}, {name: "gone-sb-b", broken: "z"}}
	c.stopBroken(broken)
	want := []string{"=y", "gone-sb-b=z", "sb-a=x"}
	if got := found(); !slices.Equal(got, want) {
		t.Fatalf("logged %v, want %v", got, want)
	}
	c.stopBroken(broken)
	if got := found(); len(got) != 0 {
		t.Fatalf("logged again while still broken: %v", got)
	}
	if got := q.list(); !slices.Equal(got, []string{"sb-a/a"}) {
		t.Fatalf("calls %v: want one, for the live worker's own folder only", got)
	}
	c.stopBroken(nil) // clean
	c.stopBroken(broken)
	if got := q.list(); len(got) != 2 {
		t.Fatalf("calls %v: a folder broken anew is sought again", got)
	}
	if got := found(); !slices.Equal(got, want) {
		t.Fatalf("broken anew: logged %v, want %v", got, want)
	}
}

// #2397 review (P3-3): the total rule never acts on the start pass, then
// waits for the drain to catch up once, or the grace to pass. A broken
// folder is cut from the start.
func TestSpillCapTotalWaitsForTheDrain(t *testing.T) {
	recordQuarantines(t)
	type pass struct{ broken, total int }
	run := func(c *spillCap) pass {
		got := make(chan pass, 1)
		go func() {
			var p pass
			select {
			case req := <-c.req:
				for _, cut := range req.cuts {
					if cut.broken != "" {
						p.broken++
					}
					if cut.reason == secretAuditReasonSpillTotalCap {
						p.total++
					}
				}
				req.done <- nil
			case <-time.After(time.Second):
			}
			got <- p
		}()
		c.pass()
		return <-got
	}
	build := func(t *testing.T) *spillCap {
		root := filepath.Join(t.TempDir(), auditlog.WorkerSpillDirName)
		spillCapFolder(t, root, "", -1)
		spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+1)
		for i := range 3 {
			spillCapFolder(t, root, fmt.Sprintf("sb-h%d", i), 3<<20)
		}
		c := newSpillCap(filepath.Join(root, auditlog.SpillFileName), 4<<20, 0)
		t.Cleanup(func() { close(c.stop) })
		return c
	}

	c := build(t)
	if p := run(c); p.broken != 1 || p.total != 0 {
		t.Fatalf("start pass %+v: the broken folder only", p)
	}
	if p := run(c); p.total != 0 {
		t.Fatalf("second pass, drain not caught up, in grace: %+v", p)
	}
	c.caughtUp.Store(true)
	if p := run(c); p.total == 0 {
		t.Fatalf("after the drain caught up: %+v", p)
	}

	c = build(t)
	c.grace = 0
	if p := run(c); p.total != 0 {
		t.Fatalf("start pass, past the grace: %+v", p)
	}
	if p := run(c); p.total == 0 {
		t.Fatalf("past the grace: %+v", p)
	}
}

// #2397 review (S16): the gauge is the total after the pass's cuts, not
// the total it sized before them. Later passes would set it right, so this
// runs one pass alone, with the writer's part played here.
func TestSpillCapGaugeAfterTheCut(t *testing.T) {
	recordQuarantines(t)
	root := filepath.Join(t.TempDir(), auditlog.WorkerSpillDirName)
	spillCapFolder(t, root, "", -1)
	spillCapFolder(t, root, "sb-big", auditlog.WorkerSpillMaxBytes+1)
	cov96aWrite(t, filepath.Join(spillCapFolder(t, root, "sb-junk", 100), "extra"), make([]byte, 30))
	c := newSpillCap(filepath.Join(root, auditlog.SpillFileName), 1<<30, 0)
	t.Cleanup(func() { close(c.stop) })
	_, total := sizeWorkerSpill(root)
	go func() {
		req := <-c.req
		req.done <- req.cuts // the writer cut every one
	}()
	c.pass()
	// sb-big's file and sb-junk's other entry went; sb-junk's file stays.
	if g, want := auditWorkerSpillBytes.Value(), total-(auditlog.WorkerSpillMaxBytes+1)-30; g != want {
		t.Fatalf("gauge %d after the cut, want %d (sized %d before it)", g, want, total)
	}
}

// #2397 review (P3-3): the drain marks the cap once it finds nothing to
// read.
func TestSpillCapDrainCatchesUp(t *testing.T) {
	s, _ := capSink(t, func(root string) { spillCapFolder(t, root, "", -1) }, 1<<30)
	spillCapWait(t, "the drain to find nothing", s.spillCap.caughtUp.Load)
}

// #2397 review (F12): only a drain that found nothing to read, and failed
// at nothing, marks the cap caught up: not one that errs, and not one
// that had a segment to drain.
func TestSpillCapCaughtUpOnlyWhenTheDrainIsDone(t *testing.T) {
	t.Run("the drain fails", func(t *testing.T) {
		dir := t.TempDir()
		blocker := filepath.Join(dir, "blocker")
		cov96aWrite(t, blocker, []byte("x"))
		s := &fileAuditSink{spillPath: filepath.Join(blocker, auditlog.SpillFileName), lockPath: filepath.Join(dir, "lock"), spillCap: &spillCap{}}
		s.drainSpill()
		if s.spillCap.caughtUp.Load() {
			t.Fatal("a drain that failed marked the cap caught up")
		}
	})

	t.Run("a segment to drain, then none", func(t *testing.T) {
		s := cov96aManualSink(t)
		s.spillCap = &spillCap{}
		line, err := json.Marshal(auditlog.SpillRecord{Event: SecretAuditEvent{EventID: "g", Kind: secretAuditKindGap, Result: secretAuditResultGap, Dropped: 1}})
		if err != nil {
			t.Fatal(err)
		}
		cov96aWrite(t, s.spillPath, append(line, '\n'))
		if !s.drainSpill() {
			t.Fatal("the segment was not drained")
		}
		if s.spillCap.caughtUp.Load() {
			t.Fatal("a drain that had a segment marked the cap caught up")
		}
		if s.drainSpill() {
			t.Fatal("a second segment drained from nothing")
		}
		if !s.spillCap.caughtUp.Load() {
			t.Fatal("a drain that found nothing did not mark the cap caught up")
		}
	})
}

// #2397 review (P3-1, S04): a worker that keeps the rules stops at exactly
// its cap, so a file of that size is honest, to the pass and to the
// writer's second look.
func TestSpillCapHonestAtTheCap(t *testing.T) {
	root := t.TempDir()
	spillCapFolder(t, root, "sb-full", auditlog.WorkerSpillMaxBytes)
	folders, total := sizeWorkerSpill(root)
	for _, f := range folders {
		if f.broken() != "" {
			t.Fatalf("a full honest folder is broken: %q", f.broken())
		}
	}
	if cuts, _ := planSpillCuts(folders, total, 1<<30); len(cuts) != 0 {
		t.Fatalf("cuts for an honest full folder: %+v", cuts)
	}
	s, sroot := workerSpillSink(t)
	spillCapFolder(t, sroot, "sb-full", auditlog.WorkerSpillMaxBytes)
	holdSpillLocks(t, sroot)
	cuts := s.cutWorkerSpill([]spillCut{{name: "sb-full", reason: secretAuditReasonSpillTooLarge, spill: auditlog.WorkerSpillMaxBytes + 1, broken: "x"}})
	if cuts[0].spill != 0 {
		t.Fatal("the writer cut a file exactly at the per-worker cap as too large")
	}
	if _, err := os.Lstat(filepath.Join(sroot, "sb-full", auditlog.SpillFileName)); err != nil {
		t.Fatal("removed")
	}
}

// #2397 review (P3-1, S05 and S06): a cut's gaps are written durably
// before any file goes (a durable batch rewrites the chain tip file), one
// per file, each with dropped 1 and no sandbox named.
func TestSpillCapGapsAreDurableAndShaped(t *testing.T) {
	s, root := workerSpillSink(t)
	spillCapFolder(t, root, "sb-a", 300)
	spillCapFolder(t, root, "sb-b", 400)
	holdSpillLocks(t, root)
	tip := func() string {
		raw, _ := os.ReadFile(s.tipPath)
		return string(raw)
	}
	tip0 := tip()
	cuts := s.cutWorkerSpill([]spillCut{
		{name: "sb-a", reason: secretAuditReasonSpillTotalCap, spill: 300},
		{name: "sb-b", reason: secretAuditReasonSpillTotalCap, spill: 400},
	})
	if cuts[0].spill != 300 || cuts[1].spill != 400 {
		t.Fatalf("not cut: %+v", cuts)
	}
	if tip() == tip0 {
		t.Fatal("the gap batch was not synced before the files went")
	}
	out, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	var gaps int
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		if ev.Reason != secretAuditReasonSpillTotalCap {
			continue
		}
		gaps++
		if ev.Dropped != 1 || ev.SandboxID != "" || ev.Kind != secretAuditKindGap || ev.Result != secretAuditResultGap {
			t.Fatalf("gap %+v", ev)
		}
	}
	if gaps != 2 {
		t.Fatalf("%d gaps for 2 files", gaps)
	}
}

// #2397 review (P3-1, S07): the quarantine counter moves only for a worker
// that was stopped.
func TestSpillCapCountsOnlyAStop(t *testing.T) {
	old := quarantineSpillFolder
	quarantineSpillFolder = func(label, sandboxID, why string) int { return 0 }
	t.Cleanup(func() { quarantineSpillFolder = old })
	q0 := auditWorkerSpillQuarantinedTotal.Value()
	c := &spillCap{stop: make(chan struct{}), quarantining: map[string]bool{}, wait: time.Second}
	t.Cleanup(func() { close(c.stop) })
	c.quarantine("sb-x", "test")
	if d := auditWorkerSpillQuarantinedTotal.Value() - q0; d != 0 {
		t.Fatalf("counted %d quarantines with no worker stopped", d)
	}
}

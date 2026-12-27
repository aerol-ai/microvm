package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// spillCapFolder makes a worker's folder under root with a spill file of
// size bytes (none when size is negative) and its empty lock.
func spillCapFolder(t *testing.T, root, name string, size int) string {
	t.Helper()
	dir := root
	if name != "" {
		dir = filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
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
// pass takes no worker's lock.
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
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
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
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: max})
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

// #2336 end to end: the sink's own pass, at its start, cuts what breaks
// the rules and what is over the total, and quarantines only the worker of
// a broken folder that is a live worker's own.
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
	// less is left. Two leave 9 MiB and 103 bytes, so three go.
	for i := range 5 {
		_, err := os.Lstat(filepath.Join(root, fmt.Sprintf("sb-h%d", i), auditlog.SpillFileName))
		if cut := i >= 2; os.IsNotExist(err) != cut {
			t.Fatalf("sb-h%d cut = %v, want %v (the largest three)", i, !cut, cut)
		}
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
	cut := spillCut{name: "sb-junk", foreign: []string{"extra", "shut"}, foreignBytes: 40 + 64}
	stuck, cutBytes := auditWorkerSpillStuckTotal.Value(), auditWorkerSpillCutBytesTotal.Value()
	if gone := c.removeForeign(cut); gone != 0 {
		t.Fatalf("said %d bytes went, with one entry left", gone)
	}
	if _, err := os.Lstat(filepath.Join(dir, "extra")); !os.IsNotExist(err) {
		t.Fatal("the entry that could go was kept")
	}
	if auditWorkerSpillStuckTotal.Value()-stuck != 1 || auditWorkerSpillCutBytesTotal.Value() != cutBytes {
		t.Fatal("the stuck entry was not counted once, or bytes were counted that did not go")
	}
	c.removeForeign(cut)
	if auditWorkerSpillStuckTotal.Value()-stuck != 1 {
		t.Fatal("a stuck entry counted again on the next pass")
	}
	if err := os.Chmod(shut, 0o700); err != nil {
		t.Fatal(err)
	}
	if gone := c.removeForeign(spillCut{name: "sb-junk", foreign: []string{"shut"}, foreignBytes: 64}); gone != 64 {
		t.Fatalf("once it could go, %d bytes said gone", gone)
	}
	if len(c.stuck) != 0 {
		t.Fatal("a removed entry is still remembered as stuck")
	}
	if c.removeForeign(spillCut{name: "sb-junk"}) != 0 {
		t.Fatal("nothing to remove, but bytes said gone")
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
	spillCapFolder(t, root, "sb-late", auditlog.WorkerSpillMaxBytes+1)
	holdSpillLocks(t, root)
	spillCapWait(t, "the next pass", func() bool { return slices.Contains(q.list(), "sb-late/late") })
	if _, err := os.Lstat(filepath.Join(root, "sb-late", auditlog.SpillFileName)); !os.IsNotExist(err) {
		t.Fatal("the late folder's file over the cap was kept")
	}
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

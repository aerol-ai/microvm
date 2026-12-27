package worker

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// standInOwnFolder has the test's worker own its spill folder, as one that
// dropped its privileges does (workerOwnsSpillFolder).
func standInOwnFolder(t *testing.T, owns bool) {
	t.Helper()
	prev := workerOwnsSpillFolder
	workerOwnsSpillFolder = func() bool { return owns }
	t.Cleanup(func() { workerOwnsSpillFolder = prev })
}

// stopFilesIn lists the stop files in dir.
func stopFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if auditlog.IsWorkerStopFile(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// #2057: sandboxd reads the stop file a worker left, and nothing else. A
// worker owns the folder and may put anything there, so anything but one
// empty regular file under one of the fixed names is "unexpected", which
// stopEndOf reads as the rules from before the stop file. The read never
// blocks, and leaves no stop file behind.
func TestReadStopState(t *testing.T) {
	empty := func(name string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name string
		// setup fills the folder; nil leaves it empty.
		setup func(t *testing.T, dir string)
		// folder: "" a folder, "none" no folder, "file" a file in its place.
		folder string
		want   workerStopState
	}{
		{name: "no stop file", want: stopStateNone},
		{name: "no folder", folder: "none", want: stopStateNone},
		{name: "draining", setup: empty(auditlog.WorkerStopDraining), want: stopStateDraining},
		{name: "writing", setup: empty(auditlog.WorkerStopWriting), want: stopStateWriting},
		{name: "done", setup: empty(auditlog.WorkerStopDone), want: stopStateDone},
		{name: "other files are not read", setup: func(t *testing.T, dir string) {
			empty("stop.done.tmp")(t, dir)
			empty(auditlog.SpillFileName)(t, dir)
		}, want: stopStateNone},
		{name: "two stop files", setup: func(t *testing.T, dir string) {
			empty(auditlog.WorkerStopWriting)(t, dir)
			empty(auditlog.WorkerStopDone)(t, dir)
		}, want: stopStateUnexpected},
		{name: "a stop file with bytes in it", setup: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, auditlog.WorkerStopDone), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: stopStateUnexpected},
		{name: "a symlink to an empty file", setup: func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, auditlog.WorkerStopDone)); err != nil {
				t.Fatal(err)
			}
		}, want: stopStateUnexpected},
		{name: "a folder under a stop file's name", setup: func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, auditlog.WorkerStopDone), 0o700); err != nil {
				t.Fatal(err)
			}
		}, want: stopStateUnexpected},
		{name: "a FIFO under a stop file's name", setup: func(t *testing.T, dir string) {
			if err := syscall.Mkfifo(filepath.Join(dir, auditlog.WorkerStopDone), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: stopStateUnexpected},
		{name: "the folder is a file", folder: "file", want: stopStateUnexpected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "w-folder")
			switch tc.folder {
			case "":
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			got := make(chan workerStopState, 1)
			go func() { got <- readStopState(dir) }()
			select {
			case state := <-got:
				if state != tc.want {
					t.Fatalf("readStopState = %v, want %v", state, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("readStopState blocked")
			}
			if tc.folder == "" {
				if left := stopFilesIn(t, dir); len(left) != 0 {
					t.Fatalf("%v still in the folder after the read", left)
				}
			}
		})
	}
	if readStopState("") != stopStateNone {
		t.Fatal("a worker kept root has no stop file to read")
	}
}

// stopEndOf: the stop file can take a mark away only by saying done, and
// gives worker_killed_writing only to a worker Stop killed in its last
// write. A quarantined worker is marked whatever it says.
func TestStopEndOf(t *testing.T) {
	for _, tc := range []struct {
		name        string
		end         WorkerEnd
		state       workerStopState
		quarantined bool
		killed      bool
		want        WorkerEnd
	}{
		{"done, killed after its last write landed", WorkerEndKilled, stopStateDone, false, true, ""},
		{"done, exited by itself", "", stopStateDone, false, false, ""},
		{"done, but quarantined", WorkerEndQuarantined, stopStateDone, true, true, WorkerEndQuarantined},
		{"writing, killed", WorkerEndKilled, stopStateWriting, false, true, WorkerEndKilledWriting},
		{"writing, exited by itself with no status", "", stopStateWriting, false, false, WorkerEndUnwritten},
		{"writing, exited unwritten", WorkerEndUnwritten, stopStateWriting, false, false, WorkerEndUnwritten},
		{"writing, crashed", WorkerEndCrashed, stopStateWriting, false, false, WorkerEndCrashed},
		{"draining, killed", WorkerEndKilled, stopStateDraining, false, true, WorkerEndKilled},
		{"draining, exited by itself with no status", "", stopStateDraining, false, false, WorkerEndUnwritten},
		{"draining, crashed", WorkerEndCrashed, stopStateDraining, false, false, WorkerEndCrashed},
		{"none, killed", WorkerEndKilled, stopStateNone, false, true, WorkerEndKilled},
		{"none, exited by itself", "", stopStateNone, false, false, ""},
		{"unexpected, killed", WorkerEndKilled, stopStateUnexpected, false, true, WorkerEndKilled},
		{"unexpected, exited by itself", "", stopStateUnexpected, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stopEndOf(tc.end, tc.state, tc.quarantined, tc.killed); got != tc.want {
				t.Fatalf("stopEndOf(%q, %v, quarantined %v, killed %v) = %q, want %q", tc.end, tc.state, tc.quarantined, tc.killed, got, tc.want)
			}
		})
	}
}

// The worker's side (#2057): its stop file says draining from the start of
// the drain, writing from the first append of the last write, and done
// only once that write landed. A worker kept root, whose folder others
// share, makes none.
func TestStopFileFollowsTheLastWrite(t *testing.T) {
	rec := workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}, Capability: "cap-sb-a"}
	for _, tc := range []struct {
		name string
		owns bool
		// setup runs on the spiller before the drain.
		setup   func(t *testing.T, dir string, s *workerEgressSpiller)
		wantErr bool
		want    []string
	}{
		{name: "nothing held", owns: true, want: []string{auditlog.WorkerStopDone}},
		{
			name: "records written",
			owns: true,
			setup: func(t *testing.T, _ string, s *workerEgressSpiller) {
				s.enqueueRecord(rec)
			},
			want: []string{auditlog.WorkerStopDone},
		},
		{
			// The spill file's name is taken by a folder: every append
			// fails, and the worker exits unwritten. Writing stays, so it
			// was there before the first append.
			name: "the last write fails",
			owns: true,
			setup: func(t *testing.T, dir string, s *workerEgressSpiller) {
				if err := os.Mkdir(filepath.Join(dir, auditlog.SpillFileName), 0o700); err != nil {
					t.Fatal(err)
				}
				s.enqueueRecord(rec)
			},
			wantErr: true,
			want:    []string{auditlog.WorkerStopWriting},
		},
		{
			name: "a worker kept root makes none",
			setup: func(t *testing.T, _ string, s *workerEgressSpiller) {
				s.enqueueRecord(rec)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			standInWorkerExit(t)
			standInOwnFolder(t, tc.owns)
			dir := t.TempDir()
			s := newWorkerEgressSpiller(dir, "n-stopfile")
			workerEgressSpill.Store(s)
			if tc.setup != nil {
				tc.setup(t, dir, s)
			}
			err := drainWorkerEgress()
			if (err != nil) != tc.wantErr {
				t.Fatalf("drainWorkerEgress = %v, want an error: %v", err, tc.wantErr)
			}
			if got := stopFilesIn(t, dir); !equalNames(got, tc.want) {
				t.Fatalf("stop files after the drain = %v, want %v", got, tc.want)
			}
		})
	}
}

// The stop file says writing while the last write's append is still under
// way, not only after it (#2057 review, R12): a worker killed there may
// have put some records in the log, so sandboxd must read
// worker_killed_writing, not killed. The test holds the spill file's lock,
// so the append waits on it, and reads the stop file then. Before the
// release nothing is in the spill file; after it the stop file says done.
func TestStopFileSaysWritingDuringTheAppend(t *testing.T) {
	stopDrainState(t)
	standInWorkerExit(t)
	standInOwnFolder(t, true)
	dir := t.TempDir()
	s := newWorkerEgressSpiller(dir, "n-stopfile")
	workerEgressSpill.Store(s)
	s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}, Capability: "cap-sb-a"})
	locked, release := make(chan struct{}), make(chan struct{})
	lockDone := make(chan error, 1)
	go func() {
		lockDone <- auditlog.WithFileLock(s.file.LockPath, func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	done := make(chan error, 1)
	go func() { done <- drainWorkerEgress() }()
	released := false
	free := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(free)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if got := stopFilesIn(t, dir); equalNames(got, []string{auditlog.WorkerStopWriting}) {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the drain ended (%v) with the spill file's lock held", err)
		default:
		}
		if time.Now().After(deadline) {
			got := stopFilesIn(t, dir)
			free()
			<-done
			t.Fatalf("stop files while the last write waits on its append = %v, want %v", got, []string{auditlog.WorkerStopWriting})
		}
	}
	if st, err := os.Stat(s.file.Path); err == nil && st.Size() > 0 {
		t.Fatalf("the spill file has %d bytes with its lock held", st.Size())
	}
	free()
	if err := <-done; err != nil {
		t.Fatalf("drainWorkerEgress = %v", err)
	}
	if err := <-lockDone; err != nil {
		t.Fatal(err)
	}
	if got := stopFilesIn(t, dir); !equalNames(got, []string{auditlog.WorkerStopDone}) {
		t.Fatalf("stop files after the drain = %v, want %v", got, []string{auditlog.WorkerStopDone})
	}
}

// A confined worker's own folder in privilege mode single (privateSpill)
// loses the stop files an earlier worker of the same label left (#2057
// review, R16). Left there, the new worker's O_EXCL create of
// stop.draining fails, and sandboxd reads the old file as this worker's:
// a stale stop.draining with an exit by itself is a false "unwritten"
// mark. Only the fixed names go: the records in the folder stay for the
// drain.
func TestPrivateSpillClearsAnOldStopFile(t *testing.T) {
	root := t.TempDir()
	const label = "w-again"
	dir := filepath.Join(root, label)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range stopFiles {
		if err := os.WriteFile(filepath.Join(dir, f.name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	records := filepath.Join(dir, auditlog.SpillFileName)
	if err := os.WriteFile(records, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The worker's user; root gives the folder to another, as in production.
	c := Confinement{UID: os.Getuid(), GID: os.Getgid()}
	if c.UID == 0 {
		c = Confinement{UID: 1000, GID: 1000}
	}
	env := privateSpill([]string{"A=1", spillEnv + "=" + root}, label, c)
	if want := []string{"A=1", spillEnv + "=" + dir}; !equalNames(env, want) {
		t.Fatalf("privateSpill env = %v, want %v", env, want)
	}
	if got := stopFilesIn(t, dir); len(got) != 0 {
		t.Fatalf("a new worker's own folder still has %v", got)
	}
	if _, err := os.Stat(records); err != nil {
		t.Fatalf("the folder's records went with the stop files: %v", err)
	}
}

func equalNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A worker with no spill folder (Q4 of #2057) has nowhere to count what it
// drops at its stop. It says so with its exit status, so sandboxd marks a
// gap; one that dropped nothing exits 0 as before.
func TestStopDrainWithNoSpillFolder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		held    bool
		wantErr error
	}{
		{name: "nothing held"},
		{name: "a held record is dropped", held: true, wantErr: errStopDropped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			standInWorkerExit(t)
			workerEgressSpill.Store(nil)
			if tc.held {
				holdWorkerEgress(egressAuditJob{sandboxID: "sb-a", address: "d:443"})
			}
			before := workerEgressDropped.Load()
			if err := drainWorkerEgress(); !errors.Is(err, tc.wantErr) {
				t.Fatalf("drainWorkerEgress = %v, want %v", err, tc.wantErr)
			}
			if tc.held && workerEgressDropped.Load() != before+1 {
				t.Fatalf("dropped +%d, want +1", workerEgressDropped.Load()-before)
			}
		})
	}
}

// A stop file an earlier worker left must never be read as a later one's:
// sandboxd clears the names when it makes a worker's folder and when it
// removes it, so a folder with nothing else in it goes.
func TestSpillFolderStopFilesAreCleared(t *testing.T) {
	root := t.TempDir()
	t.Setenv(spillEnv, root)
	const label = "w-stale"
	dir := filepath.Join(root, label)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range stopFiles {
		if err := os.WriteFile(filepath.Join(dir, f.name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The folder's group is never root's; root may give it any other.
	gid := os.Getgid()
	if gid == 0 {
		gid = 1000
	}
	if err := SharedSpillFolder(label, gid); err != nil {
		t.Fatal(err)
	}
	if got := stopFilesIn(t, dir); len(got) != 0 {
		t.Fatalf("a new worker's folder still has %v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, auditlog.WorkerStopDone), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	RemoveSpillFolder(label)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a folder with only a stop file left was not removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+label)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a folder with only a stop file left was retired for the drain")
	}
}

// Supervisor.Stop reads the stop file once the worker has exited (#2057):
// done takes the kill's mark away, writing makes it
// worker_killed_writing, draining with an exit by itself is unwritten.
// Two stop files, or a FIFO, are today's rules: the kill is marked, and
// the read does not block. The stop file is gone after the Stop.
func TestSupervisorStopReadsTheStopFile(t *testing.T) {
	for _, tc := range []struct {
		mode string
		read workerStopState
		want WorkerEnd
	}{
		{"done-hang", stopStateDone, ""},
		{"writing-hang", stopStateWriting, WorkerEndKilledWriting},
		{"draining-exit", stopStateDraining, WorkerEndUnwritten},
		{"two-hang", stopStateUnexpected, WorkerEndKilled},
		{"fifo-hang", stopStateUnexpected, WorkerEndKilled},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv(spillEnv, root)
			sup, notes, sock := endSupervisor(t, tc.mode)
			var read []workerStopState
			stopStateRead = func(_ string, s workerStopState) { read = append(read, s) }
			t.Cleanup(func() { stopStateRead = nil })
			before := endCount(tc.want)
			stopped := make(chan error, 1)
			go func() { stopped <- sup.Stop("sb-end") }()
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatalf("Stop: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("Stop never returned")
			}
			_, ends := notes.list()
			if len(read) != 1 || read[0] != tc.read {
				t.Fatalf("Stop read %v, want one %v", read, tc.read)
			}
			switch {
			case tc.want == "" && len(ends) != 0:
				t.Fatalf("noted %v, want none: the last write landed", ends)
			case tc.want != "" && (len(ends) != 1 || ends[0] != tc.want):
				t.Fatalf("noted %v, want one %q", ends, tc.want)
			case tc.want != "" && endCount(tc.want)-before != 1:
				t.Fatalf("aerolvm_wasm_worker_ended_undrained_total{%s} +%d, want +1", tc.want, endCount(tc.want)-before)
			}
			dir := filepath.Join(root, spillLabel(spawnSpec{}, sock))
			if _, err := os.Lstat(dir); err == nil {
				t.Fatalf("the worker's folder %s is still there after Stop: %v", dir, stopFilesIn(t, dir))
			}
		})
	}
}

// stopFileThere is the read of one name. Whatever is not one empty regular
// file, from the lstat to the open, is not a step: a name swapped in
// between (a worker racing the read), one that cannot be opened, or one
// under a path that is not a folder.
func TestStopFileThere(t *testing.T) {
	for _, tc := range []struct {
		name string
		// setup returns the path to read.
		setup   func(t *testing.T, dir string) string
		swap    bool
		want    bool
		wantErr error
		anyErr  bool // any error will do
	}{
		{name: "an empty regular file", setup: func(t *testing.T, dir string) string {
			return emptyIn(t, dir, auditlog.WorkerStopDone)
		}, want: true},
		{name: "nothing there", setup: func(_ *testing.T, dir string) string {
			return filepath.Join(dir, auditlog.WorkerStopDone)
		}},
		{name: "under a file, not a folder", setup: func(t *testing.T, dir string) string {
			return filepath.Join(emptyIn(t, dir, "not-a-folder"), auditlog.WorkerStopDone)
		}, anyErr: true},
		{name: "swapped for another empty file after the lstat", setup: func(t *testing.T, dir string) string {
			return emptyIn(t, dir, auditlog.WorkerStopDone)
		}, swap: true, wantErr: errStopFileShape},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := tc.setup(t, dir)
			if tc.swap {
				other := emptyIn(t, dir, "other")
				prev := stopFileLstated
				stopFileLstated = func(p string) {
					if err := os.Rename(other, p); err != nil {
						t.Error(err)
					}
				}
				t.Cleanup(func() { stopFileLstated = prev })
			}
			got, err := stopFileThere(path)
			switch {
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("stopFileThere = %v, %v; want %v", got, err, tc.wantErr)
			case tc.anyErr && err == nil:
				t.Fatalf("stopFileThere = %v, nil; want an error", got)
			case tc.wantErr == nil && !tc.anyErr && err != nil:
				t.Fatalf("stopFileThere: %v", err)
			case got != tc.want:
				t.Fatalf("stopFileThere = %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("a file it may not open", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root opens any file")
		}
		path := emptyIn(t, t.TempDir(), auditlog.WorkerStopDone)
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		if got, err := stopFileThere(path); got || err == nil {
			t.Fatalf("stopFileThere = %v, %v; want an error", got, err)
		}
	})
}

func emptyIn(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// clearWorkerStopFiles with no folder clears nothing, and never the names
// in the working directory.
func TestClearWorkerStopFilesNeedsAFolder(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	emptyIn(t, dir, auditlog.WorkerStopDone)
	clearWorkerStopFiles("")
	if got := stopFilesIn(t, dir); !equalNames(got, []string{auditlog.WorkerStopDone}) {
		t.Fatalf("stop files left = %v, want the working directory's untouched", got)
	}
}

// A worker that cannot keep its stop file stays at the step it reached,
// and tries no later step: sandboxd then reads an earlier step, which only
// ever marks more. Here the first name is taken (a folder from an earlier
// worker the spawn could not clear), so there is no step at all, which is
// today's rules.
func TestStopFileThatCannotBeKept(t *testing.T) {
	stopDrainState(t)
	standInWorkerExit(t)
	standInOwnFolder(t, true)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, auditlog.WorkerStopDraining), 0o700); err != nil {
		t.Fatal(err)
	}
	s := newWorkerEgressSpiller(dir, "n-stopfile")
	workerEgressSpill.Store(s)
	if err := drainWorkerEgress(); err != nil {
		t.Fatalf("drainWorkerEgress: %v", err)
	}
	if !s.stopBroken || s.stopAt != "" {
		t.Fatalf("stopBroken %v, at %q; want broken at no step", s.stopBroken, s.stopAt)
	}
	if got := stopFilesIn(t, dir); !equalNames(got, []string{auditlog.WorkerStopDraining}) {
		t.Fatalf("stop files = %v, want only the folder that was there", got)
	}
	if got := readStopState(dir); got != stopStateUnexpected {
		t.Fatalf("readStopState = %v, want unexpected (a folder under the name)", got)
	}
}

// AdoptedWorkerEnd (#2382): a worker sandboxd adopted and stopped itself
// is read from the kill and the stop file in the first of its candidate
// folders that has one, counted when it is a possible gap, and its stop
// file is gone after.
func TestAdoptedWorkerEnd(t *testing.T) {
	for _, tc := range []struct {
		name   string
		killed bool
		// files: label -> stop file in that folder.
		files map[string]string
		want  WorkerEnd
	}{
		{name: "exited by itself, no stop file", want: ""},
		{name: "killed, no stop file", killed: true, want: WorkerEndKilled},
		{name: "killed after its last write landed", killed: true, files: map[string]string{"sb-a": auditlog.WorkerStopDone}, want: ""},
		{name: "killed while writing", killed: true, files: map[string]string{"sb-a": auditlog.WorkerStopWriting}, want: WorkerEndKilledWriting},
		{name: "exited while draining", files: map[string]string{"sb-a": auditlog.WorkerStopDraining}, want: WorkerEndUnwritten},
		{name: "the second folder has it", killed: true, files: map[string]string{"w-slot": auditlog.WorkerStopDone}, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv(spillEnv, root)
			for label, name := range tc.files {
				if err := os.Mkdir(filepath.Join(root, label), 0o700); err != nil {
					t.Fatal(err)
				}
				emptyIn(t, filepath.Join(root, label), name)
			}
			before := endCount(tc.want)
			if got := AdoptedWorkerEnd(tc.killed, "", "sb-a", "w-slot"); got != tc.want {
				t.Fatalf("AdoptedWorkerEnd = %q, want %q", got, tc.want)
			}
			if tc.want != "" && endCount(tc.want)-before != 1 {
				t.Fatalf("aerolvm_wasm_worker_ended_undrained_total{%s} +%d, want +1", tc.want, endCount(tc.want)-before)
			}
			for label := range tc.files {
				if got := stopFilesIn(t, filepath.Join(root, label)); len(got) != 0 {
					t.Fatalf("stop files left in %s: %v", label, got)
				}
			}
		})
	}
}

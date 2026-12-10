package firecracker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// snapshotIOHelperEnv makes this test binary the snapshot I/O helper
// (TestSnapshotIOHelperProcess): "1" runs it; "die", "garbled" and "short"
// misbehave.
const snapshotIOHelperEnv = "AEROLVM_TEST_SNAPSHOT_IO_HELPER"

// TestSnapshotIOHelperProcess is the helper the tests below start: this
// binary again, as cmd/sandboxd starts itself with SnapshotIOFlag.
func TestSnapshotIOHelperProcess(t *testing.T) {
	switch os.Getenv(snapshotIOHelperEnv) {
	case "1":
		if err := RunSnapshotIOHelper(os.Stdin, os.Stdout); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	case "die":
		os.Stderr.WriteString("helper boom\n")
		os.Exit(3)
	case "garbled":
		os.Stdout.WriteString("not json\n")
		os.Exit(0)
	case "short":
		os.Stdout.WriteString(`{"sums":[]}` + "\n")
		os.Exit(0)
	}
	t.Skip("the snapshot I/O helper, started by the other tests")
}

// testHelper makes the helper this test binary in mode (see
// snapshotIOHelperEnv), started with no cgroup, and counts its starts.
func testHelper(t *testing.T, mode string) *atomic.Int32 {
	t.Helper()
	starts := new(atomic.Int32)
	cmdFn, startFn, attrFn := snapshotIOCommand, snapshotIOStart, snapshotIOProcAttr
	t.Cleanup(func() { snapshotIOCommand, snapshotIOStart, snapshotIOProcAttr = cmdFn, startFn, attrFn })
	// GOCOVERDIR: a -cover build of this binary warns on stderr at exit
	// without one, and the tests read the helper's stderr.
	coverDir := t.TempDir()
	snapshotIOCommand = func() (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSnapshotIOHelperProcess$")
		cmd.Env = []string{snapshotIOHelperEnv + "=" + mode, "GOCOVERDIR=" + coverDir}
		return cmd, nil
	}
	snapshotIOStart = func(cmd *exec.Cmd) error { starts.Add(1); return cmd.Start() }
	snapshotIOProcAttr = func(int) *syscall.SysProcAttr { return nil }
	return starts
}

// fakeIOCgroup is a cgroup that is on until disabled.
type fakeIOCgroup struct {
	mu       sync.Mutex
	disabled error
}

func (c *fakeIOCgroup) fd() (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return 0, c.disabled == nil
}

func (c *fakeIOCgroup) disable(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled == nil {
		c.disabled = err
	}
}

func (c *fakeIOCgroup) path() string { return "/fake/aerolvm-snapshot-io" }

// The helper gives the sums and copies the work in process gives, op by op.
func TestSnapshotIOHelperMatchesInProcess(t *testing.T) {
	testHelper(t, "1")
	s := &snapshotIO{cgroup: &fakeIOCgroup{}}
	for _, tc := range sparseHashCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "snapshot.memory")
			writeSparseFile(t, src, tc.size, tc.runs)
			want := fileDigest(t, src)
			sums, ok, err := s.do(
				fileOp{Op: opCopyHash, Src: src, Dst: filepath.Join(dir, "copy-hash")},
				fileOp{Op: opHash, Src: src},
				fileOp{Op: opCopy, Src: src, Dst: filepath.Join(dir, "copy")},
				fileOp{Op: opCopyChroot, Src: src, Dst: filepath.Join(dir, "copy-chroot")},
			)
			if !ok || err != nil {
				t.Fatalf("do: ok=%v err=%v", ok, err)
			}
			for i, op := range []fileOp{{Op: opCopyHash, Src: src, Dst: filepath.Join(dir, "in-process")}, {Op: opHash, Src: src}} {
				inProc, err := runFileOp(op)
				if err != nil {
					t.Fatal(err)
				}
				if sums[i] != inProc || sums[i].size != tc.size {
					t.Errorf("%s: helper %+v, in process %+v", op.Op, sums[i], inProc)
				}
			}
			if sums[2] != (fileSum{}) || sums[3] != (fileSum{}) {
				t.Errorf("copies: sums %+v, %+v, want none", sums[2], sums[3])
			}
			for _, copied := range []string{"copy-hash", "copy", "copy-chroot"} {
				if fileDigest(t, filepath.Join(dir, copied)) != want {
					t.Errorf("%s: the copy's bytes differ from the source's", copied)
				}
			}
		})
	}
}

// What the caller gets when the helper or one of its ops fails.
func TestSnapshotIODoErrors(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		name     string
		mode     string
		ops      []fileOp
		index    int // the failed op, or -1 for the helper itself
		sums     int // sums returned with the error
		notExist bool
		msg      string
	}{
		{name: "a missing file", mode: "1", ops: []fileOp{{Op: opHash, Src: missing}},
			index: 0, notExist: true, msg: "no such file"},
		{name: "the second op fails", mode: "1", ops: []fileOp{{Op: opHash, Src: src}, {Op: opCopy, Src: missing, Dst: filepath.Join(dir, "x")}},
			index: 1, sums: 1, notExist: true, msg: "stat " + missing},
		{name: "an unknown op", mode: "1", ops: []fileOp{{Op: "move", Src: src}},
			index: 0, msg: `unknown file op "move"`},
		{name: "the helper dies", mode: "die", ops: []fileOp{{Op: opHash, Src: src}},
			index: -1, msg: "snapshot I/O helper: helper boom (exit status 3)"},
		{name: "the helper answers garbled, and says nothing", mode: "garbled", ops: []fileOp{{Op: opHash, Src: src}},
			index: -1, msg: "snapshot I/O helper: invalid character"},
		{name: "the helper answers short", mode: "short", ops: []fileOp{{Op: opHash, Src: src}},
			index: -1, msg: "snapshot I/O helper: 0 sums for 1 files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testHelper(t, tc.mode)
			cg := &fakeIOCgroup{}
			sums, ok, err := (&snapshotIO{cgroup: cg}).do(tc.ops...)
			if !ok || err == nil {
				t.Fatalf("do: ok=%v err=%v, want the helper's error", ok, err)
			}
			if got := opIndex(err); got != tc.index {
				t.Errorf("op index %d, want %d (%v)", got, tc.index, err)
			}
			if len(sums) != tc.sums {
				t.Errorf("%d sums, want %d", len(sums), tc.sums)
			}
			if errors.Is(err, fs.ErrNotExist) != tc.notExist {
				t.Errorf("errors.Is(err, fs.ErrNotExist) = %v, want %v (%v)", !tc.notExist, tc.notExist, err)
			}
			if !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("err = %q, want it to name %q", err, tc.msg)
			}
			if cg.disabled != nil {
				t.Errorf("a failed op turned the helper off: %v", cg.disabled)
			}
		})
	}
}

// A helper that cannot start in its cgroup (an old kernel, no right to the
// cgroup) turns the helper off for good: the work is done in process.
// So does a start error this code does not know.
func TestSnapshotIOFallsBackWhenTheHelperCannotStart(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		set  func()
	}{
		{name: "the clone is refused", set: func() {
			snapshotIOStart = func(*exec.Cmd) error { return errors.New("clone3: operation not permitted") }
		}},
		{name: "ENOSYS: a kernel without clone3", set: startFails(syscall.ENOSYS)},
		{name: "EINVAL: a kernel without CLONE_INTO_CGROUP", set: startFails(syscall.EINVAL)},
		{name: "EPERM", set: startFails(syscall.EPERM)},
		{name: "EACCES: no right to the cgroup", set: startFails(syscall.EACCES)},
		{name: "EBUSY: a cgroup with controllers on its leaf", set: startFails(syscall.EBUSY)},
		{name: "no sandboxd binary", set: func() {
			snapshotIOCommand = func() (*exec.Cmd, error) { return nil, errors.New("no binary") }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			starts := testHelper(t, "1")
			tc.set()
			cg := &fakeIOCgroup{}
			s := &snapshotIO{cgroup: cg}
			for range 2 {
				if _, ok, err := s.do(fileOp{Op: opHash, Src: src}); ok || err != nil {
					t.Fatalf("do: ok=%v err=%v, want the work left to the caller", ok, err)
				}
			}
			if cg.disabled == nil {
				t.Fatal("the helper is still on")
			}
			if n := starts.Load(); n != 0 {
				t.Fatalf("%d helpers started", n)
			}
		})
	}
	if _, ok, err := (*snapshotIO)(nil).do(fileOp{Op: opHash, Src: src}); ok || err != nil {
		t.Fatalf("a nil helper (the setting off): ok=%v err=%v", ok, err)
	}
}

// startFails makes each helper start fail with errno, as the fork/exec of
// the clone does.
func startFails(errno syscall.Errno) func() {
	return func() {
		snapshotIOStart = func(*exec.Cmd) error {
			return &fs.PathError{Op: "fork/exec", Path: snapshotIOExe, Err: errno}
		}
	}
}

// A start that fails for a reason that passes (the host out of processes
// or memory for now) sends that one op back to sandboxd and leaves the
// helper on: the next op starts it again, and once the host has room it
// runs.
func TestSnapshotIOStartThatMayPassRunsTheOpInProcess(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, errno := range []syscall.Errno{syscall.EAGAIN, syscall.ENOMEM} {
		t.Run(errno.Error(), func(t *testing.T) {
			starts := testHelper(t, "1")
			run := snapshotIOStart
			startFails(errno)()
			cg := &fakeIOCgroup{}
			s := &snapshotIO{cgroup: cg}
			for range 2 {
				if sums, ok, err := s.do(fileOp{Op: opHash, Src: src}); ok || err != nil || sums != nil {
					t.Fatalf("do: sums=%v ok=%v err=%v, want the op sent back to sandboxd", sums, ok, err)
				}
			}
			if cg.disabled != nil {
				t.Fatalf("the helper was turned off: %v", cg.disabled)
			}
			// The host has room again: the helper runs.
			snapshotIOStart = run
			if sums, ok, err := s.do(fileOp{Op: opHash, Src: src}); !ok || err != nil || len(sums) != 1 {
				t.Fatalf("do after: sums=%v ok=%v err=%v", sums, ok, err)
			}
			if n := starts.Load(); n != 1 {
				t.Fatalf("%d helpers started, want 1", n)
			}
		})
	}
}

// While the host stays out of processes (a pids limit reached), every
// pause and resume still works, its file work done in sandboxd, and the
// helper stays on for when the host has room again.
func TestSnapshotIOStartStormPausesAndResumes(t *testing.T) {
	ctx := context.Background()
	f := snapshotIOSandbox(t, true, false, false)
	cg := f.driver.snapIO.cgroup.(*fakeIOCgroup)
	var tries atomic.Int32
	snapshotIOStart = func(*exec.Cmd) error {
		tries.Add(1)
		return &fs.PathError{Op: "fork/exec", Path: snapshotIOExe, Err: syscall.EAGAIN}
	}
	const rounds = 3
	for i := range rounds {
		if err := f.driver.Stop(ctx, snapshotIOSandboxID); err != nil {
			t.Fatalf("pause %d with the host out of processes: %v", i+1, err)
		}
		if _, err := f.driver.StartWithIdentity(ctx, snapshotIOSandboxID, snapshotIOSandboxID, "tok"); err != nil {
			t.Fatalf("resume %d with the host out of processes: %v", i+1, err)
		}
	}
	if n := tries.Load(); n < 2*rounds {
		t.Fatalf("%d helper starts tried, want one or more for each pause and resume", n)
	}
	if cg.disabled != nil {
		t.Fatalf("the helper was turned off: %v", cg.disabled)
	}
}

// The helper's side of the protocol, in process: ops run in order, stop at
// the first that fails, and the reply names it. A request it cannot read
// or a reply it cannot write is its own error.
func TestRunSnapshotIOHelper(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("snapshot"))
	sum := helperSum{Digest: fmt.Sprintf("%x", digest), Size: 8}
	missing := filepath.Join(dir, "missing")
	at := func(i int) *int { return &i }
	// The text the same op gives in process.
	_, err := runFileOp(fileOp{Op: opHash, Src: missing})
	missingErr := err.Error()
	for _, tc := range []struct {
		name  string
		req   string
		out   io.Writer
		want  helperReply
		err   string // RunSnapshotIOHelper's own error
		files []string
	}{
		{name: "every op", req: mustJSON(t, []fileOp{
			{Op: opCopy, Src: src, Dst: filepath.Join(dir, "a")},
			{Op: opCopyHash, Src: src, Dst: filepath.Join(dir, "b")},
			{Op: opHash, Src: src},
		}), want: helperReply{Sums: []helperSum{{}, sum, sum}}, files: []string{"a", "b"}},
		{name: "a missing file stops the rest", req: mustJSON(t, []fileOp{
			{Op: opHash, Src: src},
			{Op: opHash, Src: missing},
			{Op: opCopy, Src: src, Dst: filepath.Join(dir, "never")},
		}), want: helperReply{Sums: []helperSum{sum}, Failed: at(1), Error: missingErr, NotExist: true}},
		{name: "an unknown op", req: mustJSON(t, []fileOp{{Op: "move", Src: src}}),
			want: helperReply{Sums: []helperSum{}, Failed: at(0), Error: `unknown file op "move"`}},
		{name: "no ops", req: "[]", want: helperReply{Sums: []helperSum{}}},
		{name: "not JSON", req: "not json", err: "snapshot I/O helper: read the request"},
		{name: "the reply cannot be written", req: "[]", out: failingWriter{}, err: "snapshot I/O helper: write the reply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			out := tc.out
			if out == nil {
				out = &buf
			}
			err := RunSnapshotIOHelper(strings.NewReader(tc.req), out)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got helperReply
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatalf("reply %q: %v", buf.String(), err)
			}
			if mustJSON(t, got) != mustJSON(t, tc.want) {
				t.Fatalf("reply %s, want %s", mustJSON(t, got), mustJSON(t, tc.want))
			}
			for _, f := range tc.files {
				if b, err := os.ReadFile(filepath.Join(dir, f)); err != nil || string(b) != "snapshot" {
					t.Fatalf("%s: %q, %v", f, b, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "never")); err == nil {
				t.Fatal("an op after the failed one ran")
			}
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// snapshotIOMode is how a test runs the snapshot file work.
type snapshotIOMode struct {
	name string
	// off is the setting off: the code from before it, in its order.
	off bool
	// inHelper is the helper doing every copy: sandboxd copies nothing.
	inHelper bool
	// set sets the driver up; it returns the helper starts to expect from
	// one stop, one start and one template build, and how to count them.
	set func(t *testing.T, d *Driver) (starts *atomic.Int32, stop, start, template int32)
}

var snapshotIOModes = []snapshotIOMode{
	{name: "off", off: true, set: func(t *testing.T, d *Driver) (*atomic.Int32, int32, int32, int32) {
		// Off is the default. Nothing of the helper may run: no start, no
		// cgroup made, and the in-process path is the one before it.
		if d.snapIO != nil {
			t.Fatal("snapIO set with the setting off")
		}
		root := t.TempDir()
		cmdFn, startFn, rootWas := snapshotIOCommand, snapshotIOStart, snapshotIOCgroupRoot
		t.Cleanup(func() {
			snapshotIOCommand, snapshotIOStart, snapshotIOCgroupRoot = cmdFn, startFn, rootWas
			if entries, _ := os.ReadDir(root); len(entries) != 0 {
				t.Errorf("the cgroup root holds %d entries with the setting off", len(entries))
			}
		})
		snapshotIOCgroupRoot = root
		snapshotIOCommand = func() (*exec.Cmd, error) {
			t.Error("the helper's command was built with the setting off")
			return nil, errors.New("off")
		}
		snapshotIOStart = func(*exec.Cmd) error {
			t.Error("a helper started with the setting off")
			return errors.New("off")
		}
		return new(atomic.Int32), 0, 0, 0
	}},
	{name: "on", inHelper: true, set: func(t *testing.T, d *Driver) (*atomic.Int32, int32, int32, int32) {
		d.snapIO = &snapshotIO{cgroup: &fakeIOCgroup{}}
		// One start each: a stop's memory, state, rootfs and overlay; a
		// start's verify and two disks; a template build's memory and
		// state.
		return testHelper(t, "1"), 1, 1, 1
	}},
	{name: "on, but the helper cannot start", set: func(t *testing.T, d *Driver) (*atomic.Int32, int32, int32, int32) {
		d.snapIO = &snapshotIO{cgroup: &fakeIOCgroup{}}
		testHelper(t, "1")
		tries := new(atomic.Int32)
		snapshotIOStart = func(*exec.Cmd) error { tries.Add(1); return errors.New("clone3: function not implemented") }
		// One try, the first one's (a stop's, or a template build's), and
		// the work in process from then on.
		return tries, 1, 0, 1
	}},
}

// A stop and a start give the same files and digests whether the work is
// done in process (off, or a helper that cannot start) or in the helper,
// and a changed byte is still corrupt. Without the jailer the VMM writes
// its snapshot in place and sandboxd hashes it, and the stop's helper
// start (its disks) is writeStopDir's own.
//
// Off, the work is also done in the order it was before the setting (the
// strace check counts syscalls, not their order): a stop copies memory,
// state, rootfs, overlay; a start verifies before it makes the VM's jail.
func TestSnapshotIOStopStart(t *testing.T) {
	for _, mode := range snapshotIOModes {
		for _, jailer := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, jailer %v", mode.name, jailer), func(t *testing.T) {
				testSnapshotIOStopStart(t, mode, jailer)
			})
		}
	}
}

func testSnapshotIOStopStart(t *testing.T, mode snapshotIOMode, jailer bool) {
	f := newDriverFixture(t)
	f.driver.cfg.UseJailer = jailer
	f.driver.cfg.SnapshotVerifyOnLoad = true
	starts, perStop, perStart, _ := mode.set(t, f.driver)
	client := &sparseSnapshotClient{fakeClient: f.client}
	f.driver.SetClientFactory(func(string) VMMClient { return client })
	ctx := context.Background()
	const id = "sb-snapio"
	if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, OverlaySizeGB: 1,
	}, id, "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if n := starts.Load(); n != 0 {
		t.Fatalf("a create started %d helpers", n)
	}
	_, memPath, statePath, rootfsPath, overlayPath, _ := f.driver.sandboxSnapshotPaths(id)
	content, _ := sparseContent(vmMemorySize, vmMemoryRuns)
	// The files sandboxd itself copies, in order, and the jails it makes.
	var copied []string
	openDst := copyFileOpenDst
	t.Cleanup(func() { copyFileOpenDst = openDst })
	copyFileOpenDst = func(path string, perm os.FileMode) (copyFileDest, error) {
		copied = append(copied, filepath.Base(path))
		return openDst(path, perm)
	}
	jails := 0
	spawn := f.driver.spawn
	f.driver.spawn = func(cfg Config, id string) (VMMHandle, error) {
		jails++
		return spawn(cfg, id)
	}
	inOrder := func(op string, want ...string) {
		t.Helper()
		if mode.off && !slices.Equal(copied, want) {
			t.Fatalf("off: a %s copied %q, want %q: the order from before the setting", op, copied, want)
		}
		// A copy sandboxd makes itself lands in its own cgroup's page cache.
		if mode.inHelper && len(copied) != 0 {
			t.Fatalf("on: sandboxd copied %q itself in a %s, want every copy in the helper", copied, op)
		}
		copied = nil
	}

	if err := f.driver.Stop(ctx, id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if jailer {
		inOrder("stop", sandboxSnapshotMemoryFileName, sandboxSnapshotStateFileName, sandboxSnapshotRootfsFileName, sandboxSnapshotOverlayFileName)
	} else {
		inOrder("stop", sandboxSnapshotRootfsFileName, sandboxSnapshotOverlayFileName)
	}
	if fileDigest(t, memPath) != sha256.Sum256(content) {
		t.Fatal("the stopped memory file's bytes differ from the VM's")
	}
	for _, p := range []string{rootfsPath, overlayPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("stopped disk: %v", err)
		}
	}
	m, err := f.driver.readSandboxSnapshotManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if want := plainChecksum(t, memPath, statePath); m.SnapshotChecksum != want {
		t.Fatalf("manifest checksum %s, want a plain read's %s", m.SnapshotChecksum, want)
	}
	if !m.HasOverlay {
		t.Fatal("the manifest does not say the stop kept an overlay")
	}
	if n := starts.Load(); n != perStop {
		t.Fatalf("a stop started %d helpers, want %d", n, perStop)
	}
	if _, err := f.driver.StartWithIdentity(ctx, id, id, "tok"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	inOrder("start", rootfsFileName, overlayFileName)
	if n := starts.Load(); n != perStop+perStart {
		t.Fatalf("a start started %d helpers, want %d", n-perStop, perStart)
	}
	for _, p := range []string{rootfsFileName, overlayFileName} {
		if _, err := os.Stat(filepath.Join(stageDirOf(f.vmm), p)); err != nil {
			t.Fatalf("started disk: %v", err)
		}
	}

	if err := f.driver.Stop(ctx, id); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	mem, err := os.OpenFile(memPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mem.WriteAt([]byte{1}, vmMemorySize-1)
	if cerr := mem.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	jails, f.vmm.cleaned = 0, false
	if _, err := f.driver.StartWithIdentity(ctx, id, id, "tok"); !errors.Is(err, models.ErrSnapshotCorrupt) {
		t.Fatalf("Start of a changed memory file: err = %v, want ErrSnapshotCorrupt", err)
	}
	// On, the helper verifies with the disk copies, after the jail is made
	// (restoreFiles), and the start's cleanup removes it.
	wantJails := 1
	if mode.off {
		wantJails = 0
	}
	if jails != wantJails || f.vmm.cleaned != (wantJails == 1) {
		t.Fatalf("a start of a corrupt snapshot made %d jails (cleaned up: %v), want %d", jails, f.vmm.cleaned, wantJails)
	}
}

// A template build's digests are a plain read's in every mode.
func TestSnapshotIOTemplateBuild(t *testing.T) {
	for _, mode := range snapshotIOModes {
		t.Run(mode.name, func(t *testing.T) {
			f := newDriverFixture(t)
			f.driver.cfg.UseJailer = true
			starts, _, _, perTemplate := mode.set(t, f.driver)
			client := &sparseSnapshotClient{fakeClient: f.client}
			f.driver.SetClientFactory(func(string) VMMClient { return client })
			chrootRoot := filepath.Join(t.TempDir(), "jailer", "firecracker", "tpl-snap-tpl-snapio", "root")
			f.driver.SetSpawner(func(_ Config, sandboxID string) (VMMHandle, error) {
				f.vmm.id = sandboxID
				f.vmm.runDir = chrootRoot
				f.vmm.apiSocket = filepath.Join(chrootRoot, "api.sock")
				f.client.snapshotBase = chrootRoot
				return f.vmm, nil
			})
			tplDir := t.TempDir()
			rootfs := filepath.Join(tplDir, rootfsFileName)
			if err := os.WriteFile(rootfs, []byte("rootfs"), 0o644); err != nil {
				t.Fatal(err)
			}
			memOut, stateOut := filepath.Join(tplDir, "snapshot.memory"), filepath.Join(tplDir, "snapshot.state")
			res, err := f.driver.SnapshotTemplate(context.Background(), TemplateSnapshotRequest{
				TemplateID: "tpl-snapio", RootfsPath: rootfs, OutMemoryPath: memOut, OutStatePath: stateOut,
				GuestCID: 200, MemoryMB: 512, VCPU: 1,
			})
			if err != nil {
				t.Fatalf("SnapshotTemplate: %v", err)
			}
			if want := plainChecksum(t, memOut, stateOut); res.Checksum != want || res.MemorySizeBytes != vmMemorySize {
				t.Fatalf("checksum %s, memory %d bytes; want a plain read's %s, %d", res.Checksum, res.MemorySizeBytes, want, vmMemorySize)
			}
			if n := starts.Load(); n != perTemplate {
				t.Fatalf("a template build started %d helpers, want %d", n, perTemplate)
			}
		})
	}
}

// noMemoryClient's VMM writes its snapshot's state but no memory file.
type noMemoryClient struct{ *sparseSnapshotClient }

func (c noMemoryClient) CreateSnapshot(ctx context.Context, req firecracker.SnapshotCreate) error {
	if err := c.sparseSnapshotClient.CreateSnapshot(ctx, req); err != nil {
		return err
	}
	path := req.MemFilePath
	if !filepath.IsAbs(path) && c.snapshotBase != "" {
		path = filepath.Join(c.snapshotBase, path)
	}
	return os.Remove(path)
}

const snapshotIOSandboxID = "sb-snapio"

// snapshotIOSandbox is a created KVM sandbox, under the jailer unless
// noJailer, with its snapshot file work in process (on false) or in the
// helper.
func snapshotIOSandbox(t *testing.T, on, noMemory, noJailer bool) *driverFixture {
	t.Helper()
	f := newDriverFixture(t)
	f.driver.cfg.UseJailer = !noJailer
	f.driver.cfg.SnapshotVerifyOnLoad = true
	if on {
		testHelper(t, "1")
		f.driver.snapIO = &snapshotIO{cgroup: &fakeIOCgroup{}}
	}
	var client VMMClient = &sparseSnapshotClient{fakeClient: f.client}
	if noMemory {
		client = noMemoryClient{client.(*sparseSnapshotClient)}
	}
	f.driver.SetClientFactory(func(string) VMMClient { return client })
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, OverlaySizeGB: 1,
	}, snapshotIOSandboxID, "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return f
}

// Damage to a sandbox's files: path names the file in f.
type snapshotIODamage func(t *testing.T, path string)

func removeFile(t *testing.T, path string) {
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

// fileToDir puts a folder where the file was: a stat finds it, a copy
// cannot read it.
func fileToDir(t *testing.T, path string) {
	removeFile(t, path)
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

// selfLink puts a link to itself where the file was: a stat cannot get
// past it, and the error is not a missing file.
func selfLink(t *testing.T, path string) {
	removeFile(t, path)
	if err := os.Symlink(path, path); err != nil {
		t.Fatal(err)
	}
}

// linkElsewhere puts a link to a regular file elsewhere where the file
// was: a copy out of the jailer chroot must not follow it.
func linkElsewhere(t *testing.T, path string) {
	removeFile(t, path)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("not the VM's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func flipFirstByte(t *testing.T, path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{b[0] ^ 0xff}, 0); err != nil {
		t.Fatal(err)
	}
}

// Through the helper, a stop's and a start's errors read as in process:
// the same damage gives the same words and names the same file, a missing
// file is still fs.ErrNotExist and a changed one ErrSnapshotCorrupt.
func TestSnapshotIOErrorsReadAsInProcess(t *testing.T) {
	runDisk := func(name string) func(*driverFixture) string {
		return func(f *driverFixture) string { return filepath.Join(f.vmm.runDir, name) }
	}
	stopped := func(pick func(dir, mem, state, rootfs, overlay string) string) func(*driverFixture) string {
		return func(f *driverFixture) string {
			dir, mem, state, rootfs, overlay, _ := f.driver.sandboxSnapshotPaths(snapshotIOSandboxID)
			return pick(dir, mem, state, rootfs, overlay)
		}
	}
	mem := stopped(func(_, mem, _, _, _ string) string { return mem })
	state := stopped(func(_, _, state, _, _ string) string { return state })
	rootfs := stopped(func(_, _, _, rootfs, _ string) string { return rootfs })
	overlay := stopped(func(_, _, _, _, overlay string) string { return overlay })
	// hurt is damage done to one file.
	hurt := func(file func(*driverFixture) string, how snapshotIODamage) func(*testing.T, *driverFixture) {
		return func(t *testing.T, f *driverFixture) { how(t, file(f)) }
	}
	type damage = func(*testing.T, *driverFixture)
	for _, tc := range []struct {
		name     string
		noMemory bool // the VMM writes no memory file
		noJailer bool // the VMM writes its snapshot in place
		// damage is done before the stop, or, with start, after it, and
		// the sandbox started.
		damage            []damage
		start             bool
		want              string
		notExist, corrupt bool
	}{
		{name: "stop: the VMM wrote no memory", noMemory: true,
			want: "firecracker runtime: stop sb-snapio: copy snapshot memory out of jailer chroot: open ", notExist: true},
		{name: "stop: no rootfs", damage: []damage{hurt(runDisk(rootfsFileName), removeFile)},
			want: "firecracker runtime: stop sb-snapio: copy rootfs: open ", notExist: true},
		// Under the jailer the disks are opened without following a link, in
		// the helper too (opCopyChroot).
		{name: "stop: the rootfs is a link", damage: []damage{hurt(runDisk(rootfsFileName), linkElsewhere)},
			want: "firecracker runtime: stop sb-snapio: copy rootfs: open "},
		{name: "stop: the overlay cannot be read", damage: []damage{hurt(runDisk(overlayFileName), fileToDir)},
			want: "firecracker runtime: stop sb-snapio: copy overlay: "},
		{name: "stop: the overlay cannot be looked at", damage: []damage{hurt(runDisk(overlayFileName), selfLink)},
			want: "firecracker runtime: stop sb-snapio: stat overlay: stat "},
		// Two faults: in process the memory is copied before the disks, so the
		// memory's error wins; the helper runs the disks last (addLast).
		{name: "stop: the VMM wrote no memory, and no rootfs", noMemory: true, damage: []damage{hurt(runDisk(rootfsFileName), removeFile)},
			want: "firecracker runtime: stop sb-snapio: copy snapshot memory out of jailer chroot: open ", notExist: true},
		// The overlay's error comes after the rest, as in process.
		{name: "stop: no rootfs, and the overlay cannot be looked at",
			damage: []damage{hurt(runDisk(rootfsFileName), removeFile), hurt(runDisk(overlayFileName), selfLink)},
			want:   "firecracker runtime: stop sb-snapio: copy rootfs: open ", notExist: true},
		// Without the jailer the disks are the batch's only work: writeStopDir
		// runs it.
		{name: "stop without the jailer: no rootfs", noJailer: true, damage: []damage{hurt(runDisk(rootfsFileName), removeFile)},
			want: "firecracker runtime: stop sb-snapio: copy rootfs: stat ", notExist: true},
		{name: "start: no memory", damage: []damage{hurt(mem, removeFile)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: hash memory: open ", notExist: true},
		{name: "start: no state", damage: []damage{hurt(state, removeFile)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: hash state: open ", notExist: true},
		{name: "start: the memory changed", damage: []damage{hurt(mem, flipFirstByte)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: memory file ", corrupt: true},
		{name: "start: the state changed", damage: []damage{hurt(state, flipFirstByte)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: state file ", corrupt: true},
		{name: "start: the rootfs cannot be read", damage: []damage{hurt(rootfs, fileToDir)}, start: true,
			want: "firecracker runtime: start sb-snapio: stage rootfs from "},
		{name: "start: the overlay cannot be read", damage: []damage{hurt(overlay, fileToDir)}, start: true,
			want: "firecracker runtime: start sb-snapio: stage overlay from "},
		// In process the verify runs first; the helper copies before the
		// comparison, but the integrity error still wins.
		{name: "start: the state changed and the rootfs cannot be read", damage: []damage{hurt(state, flipFirstByte), hurt(rootfs, fileToDir)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: state file ", corrupt: true},
		// A missing disk is found before the jail is made; in process the
		// verify ran before that, and with the helper it runs first there too
		// (verifyFirst).
		{name: "start: the memory changed and the rootfs is gone", damage: []damage{hurt(mem, flipFirstByte), hurt(rootfs, removeFile)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: memory file ", corrupt: true},
		{name: "start: the memory changed and the overlay is gone", damage: []damage{hurt(mem, flipFirstByte), hurt(overlay, removeFile)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot integrity: memory file ", corrupt: true},
		{name: "start: the rootfs is gone", damage: []damage{hurt(rootfs, removeFile)}, start: true,
			want: "firecracker runtime: start sb-snapio: snapshot rootfs missing: stat ", notExist: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got [2]string
			for i, on := range []bool{false, true} {
				f := snapshotIOSandbox(t, on, tc.noMemory, tc.noJailer)
				ctx := context.Background()
				var err error
				if tc.start {
					if err := f.driver.Stop(ctx, snapshotIOSandboxID); err != nil {
						t.Fatalf("Stop: %v", err)
					}
				}
				for _, d := range tc.damage {
					d(t, f)
				}
				if tc.start {
					_, err = f.driver.StartWithIdentity(ctx, snapshotIOSandboxID, snapshotIOSandboxID, "tok")
				} else {
					err = f.driver.Stop(ctx, snapshotIOSandboxID)
				}
				if err == nil {
					t.Fatalf("helper %v: no error", on)
				}
				if errors.Is(err, fs.ErrNotExist) != tc.notExist || errors.Is(err, models.ErrSnapshotCorrupt) != tc.corrupt {
					t.Errorf("helper %v: not exist %v, corrupt %v; want %v, %v (%v)", on,
						errors.Is(err, fs.ErrNotExist), errors.Is(err, models.ErrSnapshotCorrupt), tc.notExist, tc.corrupt, err)
				}
				got[i] = strings.ReplaceAll(err.Error(), f.runDir, "<run>")
			}
			if got[0] != got[1] {
				t.Fatalf("errors differ:\n in process: %s\n helper:     %s", got[0], got[1])
			}
			if !strings.HasPrefix(got[0], tc.want) {
				t.Fatalf("err = %q, want it to start %q", got[0], tc.want)
			}
		})
	}

	// The helper's own failure fails the operation, named as such.
	t.Run("the helper dies", func(t *testing.T) {
		ctx := context.Background()
		f := snapshotIOSandbox(t, true, false, false)
		testHelper(t, "die")
		err := f.driver.Stop(ctx, snapshotIOSandboxID)
		if want := "firecracker runtime: stop sb-snapio: snapshot I/O helper: helper boom (exit status 3)"; err == nil || err.Error() != want {
			t.Fatalf("Stop: err = %v, want %q", err, want)
		}
		testHelper(t, "1")
		if err := f.driver.Stop(ctx, snapshotIOSandboxID); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		testHelper(t, "die")
		_, err = f.driver.StartWithIdentity(ctx, snapshotIOSandboxID, snapshotIOSandboxID, "tok")
		if want := "firecracker runtime: start sb-snapio: snapshot I/O helper: helper boom (exit status 3)"; err == nil || err.Error() != want {
			t.Fatalf("Start: err = %v, want %q", err, want)
		}
	})
}

// A batch names an op's error as its caller does in process, leaves an
// unnamed op's bare, runs in process when the helper cannot start, and
// gives the helper's own error as it is.
func TestRunFileBatch(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	cannotStart := func(*exec.Cmd) error { return errors.New("clone3: operation not permitted") }
	for _, tc := range []struct {
		name     string
		mode     string                // the helper's (testHelper)
		start    func(*exec.Cmd) error // replaces its start, when set
		names    []string
		ops      []fileOp
		sums     int
		index    int    // opIndex of the error; -1 none or the helper's
		want     string // the error's start; "" no error
		notExist bool
	}{
		{name: "every op runs", mode: "1", names: []string{"hash a", "copy b"},
			ops:  []fileOp{{Op: opHash, Src: src}, {Op: opCopy, Src: src, Dst: filepath.Join(dir, "b")}},
			sums: 2, index: -1},
		{name: "a named op fails", mode: "1", names: []string{"hash a", "copy b"},
			ops:  []fileOp{{Op: opHash, Src: src}, {Op: opCopy, Src: missing, Dst: filepath.Join(dir, "x")}},
			sums: 1, index: 1, want: "copy b: stat " + missing, notExist: true},
		{name: "an unnamed op fails", mode: "1", names: []string{""},
			ops:   []fileOp{{Op: opHash, Src: missing}},
			index: 0, want: "open " + missing, notExist: true},
		{name: "in process, when the helper cannot start", mode: "1", start: cannotStart, names: []string{"hash a", "copy b"},
			ops:  []fileOp{{Op: opHash, Src: src}, {Op: opCopy, Src: missing, Dst: filepath.Join(dir, "x")}},
			sums: 1, index: 1, want: "copy b: stat " + missing, notExist: true},
		{name: "the helper dies", mode: "die", names: []string{"hash a"},
			ops:   []fileOp{{Op: opHash, Src: src}},
			index: -1, want: "snapshot I/O helper: helper boom (exit status 3)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testHelper(t, tc.mode)
			if tc.start != nil {
				snapshotIOStart = tc.start
			}
			d := &Driver{snapIO: &snapshotIO{cgroup: &fakeIOCgroup{}}}
			b := d.newFileBatch()
			for i, op := range tc.ops {
				if got := b.add(tc.names[i], op); got != i {
					t.Fatalf("add gave index %d, want %d", got, i)
				}
			}
			sums, err := d.runFileBatch(b)
			if !b.ran {
				t.Error("the batch is not marked as run")
			}
			if len(sums) != tc.sums {
				t.Errorf("%d sums, want %d", len(sums), tc.sums)
			}
			if got := opIndex(err); got != tc.index {
				t.Errorf("op index %d, want %d (%v)", got, tc.index, err)
			}
			if errors.Is(err, fs.ErrNotExist) != tc.notExist {
				t.Errorf("not exist %v, want %v (%v)", !tc.notExist, tc.notExist, err)
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to start %q", err, tc.want)
			}
		})
	}
	if b := (&Driver{}).newFileBatch(); b != nil {
		t.Fatalf("a batch with the setting off: %+v", b)
	}
}

// The helper is sandboxd itself with the flag, started from "/" with an
// empty environment: no token, key or credential of sandboxd's reaches it.
// It is the binary this process runs, /proc/self/exe, not whatever file
// is at its path now.
func TestSnapshotIOCommand(t *testing.T) {
	cmd, err := snapshotIOCommand()
	if err != nil {
		t.Fatal(err)
	}
	if len(cmd.Args) != 2 || cmd.Path != "/proc/self/exe" || cmd.Args[1] != SnapshotIOFlag || cmd.Err != nil {
		t.Fatalf("command %s %q (%v), want /proc/self/exe %s", cmd.Path, cmd.Args, cmd.Err, SnapshotIOFlag)
	}
	if cmd.Env == nil || len(cmd.Env) != 0 || cmd.Dir != "/" {
		t.Fatalf("env %q (nil: %v), dir %q; want an empty env and /", cmd.Env, cmd.Env == nil, cmd.Dir)
	}
	// snapshotIOStart starts it; here a run of no tests stands in.
	run := exec.Command(os.Args[0], "-test.run=^$")
	if err := snapshotIOStart(run); err != nil {
		t.Fatal(err)
	}
	if err := run.Wait(); err != nil {
		t.Fatal(err)
	}
}

// The setting turns the helper on; privilege mode split turns it off.
func TestSnapshotIOSetting(t *testing.T) {
	if d := New(Config{}, nil); d.snapIO != nil {
		t.Fatal("snapIO set by default")
	}
	d := New(Config{SnapshotIOCgroup: true, SnapshotIOMemoryHighMB: 512}, nil)
	if d.snapIO == nil {
		t.Fatal("snapIO not set with the setting on")
	}
	d.SetSplit(nil)
	if d.snapIO != nil {
		t.Fatal("snapIO still set in privilege mode split")
	}
}

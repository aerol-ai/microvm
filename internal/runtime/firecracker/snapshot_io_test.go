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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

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
			if sums[2] != (fileSum{}) {
				t.Errorf("copy: sum %+v, want none", sums[2])
			}
			for _, copied := range []string{"copy-hash", "copy"} {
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
	// set sets the driver up; it returns the helper starts to expect from
	// one stop, one start and one template build, and how to count them.
	set func(t *testing.T, d *Driver) (starts *atomic.Int32, stop, start, template int32)
}

var snapshotIOModes = []snapshotIOMode{
	{name: "off", set: func(t *testing.T, d *Driver) (*atomic.Int32, int32, int32, int32) {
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
	{name: "on", set: func(t *testing.T, d *Driver) (*atomic.Int32, int32, int32, int32) {
		d.snapIO = &snapshotIO{cgroup: &fakeIOCgroup{}}
		// A stop: memory and state in one start, then the rootfs and the
		// overlay. A start: the verify, then the two disks. A template
		// build: memory and state.
		return testHelper(t, "1"), 3, 3, 1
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
// and a changed byte is still corrupt.
func TestSnapshotIOStopStart(t *testing.T) {
	for _, mode := range snapshotIOModes {
		t.Run(mode.name, func(t *testing.T) {
			f := newDriverFixture(t)
			f.driver.cfg.UseJailer = true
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

			if err := f.driver.Stop(ctx, id); err != nil {
				t.Fatalf("Stop: %v", err)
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
			if n := starts.Load(); n != perStop {
				t.Fatalf("a stop started %d helpers, want %d", n, perStop)
			}
			if _, err := f.driver.StartWithIdentity(ctx, id, id, "tok"); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if n := starts.Load(); n != perStop+perStart {
				t.Fatalf("a start started %d helpers, want %d", n-perStop, perStart)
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
			if _, err := f.driver.StartWithIdentity(ctx, id, id, "tok"); !errors.Is(err, models.ErrSnapshotCorrupt) {
				t.Fatalf("Start of a changed memory file: err = %v, want ErrSnapshotCorrupt", err)
			}
		})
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

// Through the helper, a stop's and a start's errors read as in process:
// the same words, the same file named, corruption still ErrSnapshotCorrupt.
func TestSnapshotIOErrorsReadAsInProcess(t *testing.T) {
	dir := t.TempDir()
	mem, state := filepath.Join(dir, "snapshot.memory"), filepath.Join(dir, "snapshot.state")
	for path, body := range map[string]string{mem: "memory", state: "state"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(dir, "missing")
	good := plainChecksum(t, mem, state)
	otherState := plainChecksum(t, mem, mem)
	for _, tc := range []struct {
		name, mode string
		run        func(d *Driver) error
		want       string
		corrupt    bool
	}{
		{name: "copy out: memory missing", mode: "1", run: func(d *Driver) error {
			_, _, err := d.copySnapshotOut(missing, filepath.Join(dir, "m"), state, filepath.Join(dir, "s"))
			return err
		}, want: "copy snapshot memory out of jailer chroot: stat " + missing},
		{name: "copy out: state missing", mode: "1", run: func(d *Driver) error {
			_, _, err := d.copySnapshotOut(mem, filepath.Join(dir, "m"), missing, filepath.Join(dir, "s"))
			return err
		}, want: "copy snapshot state out of jailer chroot: stat " + missing},
		{name: "copy out: the helper dies", mode: "die", run: func(d *Driver) error {
			_, _, err := d.copySnapshotOut(mem, filepath.Join(dir, "m"), state, filepath.Join(dir, "s"))
			return err
		}, want: "copy snapshot memory and state out of jailer chroot: snapshot I/O helper: helper boom"},
		{name: "verify: good", mode: "1", run: func(d *Driver) error { return d.verifySnapshotFiles(mem, state, good) }},
		{name: "verify: memory missing", mode: "1", run: func(d *Driver) error { return d.verifySnapshotFiles(missing, state, good) },
			want: "hash memory: open " + missing},
		{name: "verify: state missing", mode: "1", run: func(d *Driver) error { return d.verifySnapshotFiles(mem, missing, good) },
			want: "hash state: open " + missing},
		{name: "verify: state changed", mode: "1", run: func(d *Driver) error { return d.verifySnapshotFiles(mem, state, otherState) },
			want: "state file " + state, corrupt: true},
		{name: "verify: the helper dies", mode: "die", run: func(d *Driver) error { return d.verifySnapshotFiles(mem, state, good) },
			want: "hash memory: snapshot I/O helper: helper boom"},
		{name: "copy a disk: missing", mode: "1", run: func(d *Driver) error { return d.copySnapshotFile(missing, filepath.Join(dir, "d")) },
			want: "stat " + missing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testHelper(t, tc.mode)
			d := &Driver{snapIO: &snapshotIO{cgroup: &fakeIOCgroup{}}}
			err := tc.run(d)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if errors.Is(err, models.ErrSnapshotCorrupt) != tc.corrupt {
				t.Fatalf("corrupt = %v, want %v", !tc.corrupt, tc.corrupt)
			}
		})
	}
}

// The helper is sandboxd itself with the flag, started from "/" with an
// empty environment: no token, key or credential of sandboxd's reaches it.
func TestSnapshotIOCommand(t *testing.T) {
	cmd, err := snapshotIOCommand()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if len(cmd.Args) != 2 || cmd.Path != exe || cmd.Args[1] != SnapshotIOFlag {
		t.Fatalf("command %s %q, want %s %s", cmd.Path, cmd.Args, exe, SnapshotIOFlag)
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

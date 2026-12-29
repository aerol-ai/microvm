package proc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/codeinterp"
	"github.com/aerol-ai/microvm/internal/codeinterp/drivers"
	"golang.org/x/sys/unix"
)

func TestExecuteOnExitedKernelAndClosedRequestPipe(t *testing.T) {
	k := launchFake(t, "")
	if err := syscall.Kill(-k.pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, k.Done(), "driver exit")
	// Close has not run, so this is the exited case, not the closing one.
	out, err := k.Execute(codeinterp.Request{Code: "x"}, nil)
	if err != nil || !out.Died {
		t.Fatalf("execute after exit = %+v %v", out, err)
	}

	live := launchFake(t, "")
	if err := live.reqW.Close(); err != nil {
		t.Fatal(err)
	}
	out, err = live.Execute(codeinterp.Request{Code: "x", Env: map[string]string{"A": "b"}}, nil)
	if err != nil || !out.Died {
		t.Fatalf("execute with a closed request pipe = %+v %v", out, err)
	}
}

func TestIdleStderrTailIsCapped(t *testing.T) {
	k := launchFake(t, "stderr-flood")
	deadline := time.Now().Add(5 * time.Second)
	n := 0
	for time.Now().Before(deadline) {
		k.mu.Lock()
		n = len(k.tail)
		k.mu.Unlock()
		if n == tailBytes {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("stderr tail = %d bytes, want %d", n, tailBytes)
}

func TestEventReaderDropsAFrameWhenClosing(t *testing.T) {
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer evW.Close()
	k := &kernel{
		evR:     evR,
		frames:  make(chan frame),
		closing: make(chan struct{}),
		drained: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	go k.readEvents()
	// Close first, while the reader is still blocked in Read. The frame
	// then arrives with closing already closed and nobody receiving, so
	// the select has only one ready case.
	close(k.closing)
	if err := codeinterp.WriteFrame(evW, "COUNT", []byte("1")); err != nil {
		t.Fatal(err)
	}
	// The reader closes the event pipe on the way out. A later write fails
	// only after that, and nothing receives the frame, so the send case
	// is never ready.
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := evW.Write([]byte{0})
		if err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("event reader did not stop")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDoneFrameStopsADrainTimer(t *testing.T) {
	k := &kernel{
		frames:  make(chan frame),
		exited:  make(chan struct{}),
		closing: make(chan struct{}),
		pipes:   [2]*pipe{{eof: make(chan struct{})}, {eof: make(chan struct{})}},
	}
	close(k.exited)
	// The first select can only see the closed exited channel. Wait until
	// that pass has armed the drain timer, then deliver DONE so Stop runs.
	go func() {
		time.Sleep(200 * time.Millisecond)
		k.frames <- frame{kind: "DONE", payload: []byte("ok")}
	}()
	x := &execution{k: k, sink: func(codeinterp.Event) {}, exited: k.exited, run: &activeRun{
		out:  [2]chan []byte{make(chan []byte), make(chan []byte)},
		done: make(chan struct{}),
	}}
	out := x.loop()
	if out.Status != "ok" || out.Died {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestMarkerDrainGivesUp(t *testing.T) {
	k := launchFake(t, "")
	out, _ := execute(t, k, "holdsync", nil)
	if !out.Died {
		t.Fatalf("outcome = %+v, want died", out)
	}
}

func TestLaunchStartAndScriptFailures(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "not-a-binary")
	if err := os.WriteFile(bin, []byte("not a program"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := drivers.Driver{
		Language: codeinterp.LangPython,
		Programs: []string{"not-a-binary"},
		FileName: "f.txt",
		Script:   []byte("x"),
		Args:     func(program, script string) []string { return []string{program, script} },
	}
	prev := lookupDriver
	lookupDriver = func(string) (drivers.Driver, bool) { return d, true }
	t.Cleanup(func() { lookupDriver = prev })
	// No Start func: the default one must report the exec failure itself.
	_, err := New(Config{
		DriverDir: t.TempDir(),
		Env:       func() []string { return []string{"PATH=" + dir} },
	}).Launch(context.Background(), codeinterp.Spec{Language: codeinterp.LangPython})
	if err == nil || !strings.Contains(err.Error(), "start") {
		t.Fatalf("default start = %v", err)
	}

	useFakeDriver(t, "")
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", filepath.Join(blocker, "tmp"))
	_, err = New(Config{DriverDir: filepath.Join(blocker, "sub")}).Launch(context.Background(), codeinterp.Spec{Language: codeinterp.LangPython})
	if err == nil || !strings.Contains(err.Error(), "driver") {
		t.Fatalf("script failure = %v", err)
	}
}

// TestCheckCwdPermission: a stat error that is not "does not exist" is
// reported as such. A file in the way gives ENOTDIR for every user; a
// mode-000 parent would not fail as root, who ignores modes (#2383).
func TestCheckCwdPermission(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkCwd(filepath.Join(parent, "child"))
	if err == nil || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "cwd") {
		t.Fatalf("checkCwd = %v", err)
	}
}

func TestScriptWriteFailures(t *testing.T) {
	root := filepath.Join(t.TempDir(), "drivers")
	l := New(Config{DriverDir: root})
	d := drivers.Driver{FileName: "x.py", Script: []byte("print(1)\n")}
	path, err := l.script(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	delete(l.written, path)
	// Rename onto a directory fails, and the temp file is removed.
	if _, err := l.script(d); err == nil || !strings.Contains(err.Error(), "write driver") {
		t.Fatalf("rename onto a directory = %v", err)
	}

	// The folder is private (ours, mode 0700), so it is used, and
	// CreateTemp cannot write in it: its path leaves no room for a name.
	full := New(Config{DriverDir: pathNearMax(t, t.TempDir())})
	if _, err := full.script(d); err == nil || !strings.Contains(err.Error(), "write driver") {
		t.Fatalf("a folder with no room for a name = %v", err)
	}
}

// pathNearMax makes a private folder (0700) under base whose path is
// PathMax-9 or PathMax-8 bytes long. The folder itself opens, but a file
// in it ("/.driver-" and at least one digit) passes PATH_MAX, so creating
// one fails with ENAMETOOLONG. This needs no privilege on Linux or macOS,
// unlike an immutable flag: chflags is macOS-only, and Linux's chattr +i
// needs root.
func pathNearMax(t *testing.T, base string) string {
	t.Helper()
	want := unix.PathMax - 8
	dir := base
	for len(dir)+2 <= want {
		dir = filepath.Join(dir, strings.Repeat("d", min(200, want-len(dir)-1)))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestClaimDirChmodRefused(t *testing.T) {
	dir := chmodRefusedDir(t)
	// The folder is ours and not 0700, so claimDir tightens it to 0700,
	// and that chmod is refused.
	if err := claimDir(dir); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("claimDir(%s) = %v, want the chmod refused", dir, err)
	}
}

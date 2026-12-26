//go:build unix

package worker

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// hungOpens stands in an open that hangs in the kernel for each FIFO in
// fifos (an open of a FIFO for reading waits for a writer, as an open on a
// stalled NFS or FUSE mount waits for its server), and counts the opens
// stuck there right now.
//
// The open is tried again when a signal ends it with EINTR, as walkOpen's
// openatRetry and os.Open do. macOS ends a FIFO open that waits for a
// writer whenever a signal lands on its thread, even under SA_RESTART, and
// the Go runtime's own signals are enough: the bare open failed
// TestOpenGrantCapsOpensInFlight about one run in 20 there.
func hungOpens(t *testing.T, fifos ...string) *atomic.Int32 {
	t.Helper()
	var stuck atomic.Int32
	hung := map[string]bool{}
	for _, f := range fifos {
		if err := syscall.Mkfifo(f, 0o600); err != nil {
			t.Fatal(err)
		}
		hung[f] = true
	}
	prev := grantOpener
	// In a cleanup of its own, registered first so it runs last: a release
	// below that fails (t.Fatalf) ends its own cleanup there, and the tests
	// after this one must not keep the stand-in (#2323).
	t.Cleanup(func() { grantOpener = prev })
	grantOpener = func(path string, strict bool) (*os.File, error) {
		if !hung[path] {
			return openGrantPath(path, strict)
		}
		stuck.Add(1)
		defer stuck.Add(-1)
		fd, err := openatRetry(unix.AT_FDCWD, path, unix.O_RDONLY|unix.O_CLOEXEC)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), path), nil
	}
	t.Cleanup(func() {
		// Let every stuck open return before the next test.
		for _, f := range fifos {
			defer releaseFIFO(t, f)()
		}
		waitFor(t, "the stuck opens to return", func() bool { return stuck.Load() == 0 })
	})
	return &stuck
}

// hungOpensChildEnv runs TestHungOpensRestoresTheOpener as the child it
// starts.
const hungOpensChildEnv = "AEROL_TEST_HUNG_OPENS_CHILD"

// #2323 (P3-a): hungOpens puts the real opener back even when its release
// fails. A failing test cannot be run in this process without failing it,
// so the test runs itself again as a child, where a subtest's FIFO is gone
// before its cleanup releases it, and the child reports whether the opener
// came back.
func TestHungOpensRestoresTheOpener(t *testing.T) {
	if os.Getenv(hungOpensChildEnv) == "1" {
		t.Run("release fails", func(t *testing.T) {
			fifo := filepath.Join(t.TempDir(), "gone")
			hungOpens(t, fifo)
			if err := os.Remove(fifo); err != nil {
				t.Fatal(err)
			}
		})
		if reflect.ValueOf(grantOpener).Pointer() == reflect.ValueOf(openGrantPath).Pointer() {
			fmt.Println("child: opener restored")
		} else {
			fmt.Println("child: opener NOT restored")
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHungOpensRestoresTheOpener$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), hungOpensChildEnv+"=1")
	out, _ := cmd.CombinedOutput() // the child fails on purpose
	if !strings.Contains(string(out), "release ") || !strings.Contains(string(out), "--- FAIL: TestHungOpensRestoresTheOpener/release_fails") {
		t.Fatalf("the child's release did not fail as planned:\n%s", out)
	}
	if !strings.Contains(string(out), "child: opener restored") {
		t.Fatalf("hungOpens left its stand-in opener after a failed release:\n%s", out)
	}
}

// releaseFIFO lets every open of fifo for reading return, until the
// returned func closes it. It holds fifo open for reading and writing,
// which needs no reader. A write-only open would need a reader in the
// kernel at that very moment, and a reader between two tries (a signal
// ended its open: macOS gives EINTR, and Linux leaves the open to run the
// handler, then restarts it) is not there: the open fails with ENXIO, and
// the next try waits for good.
func releaseFIFO(t *testing.T, fifo string) (closeIt func()) {
	t.Helper()
	fd, err := syscall.Open(fifo, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("release %s: %v", fifo, err)
	}
	return func() { _ = syscall.Close(fd) }
}

// An open stuck on a stalled mount holds one of sandboxd's threads until it
// returns. Every message that names the path again (each exec, instantiate,
// set-capability and restore names the sandbox's mounts) must not start
// another: that would grow sandboxd's threads without bound.
func TestOpenGrantStuckPathOpensOnce(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "stalled-mount")
	stuck := hungOpens(t, fifo)
	if _, err := openGrant(fifo, 20*time.Millisecond, false); !errors.Is(err, errGrantTimeout) {
		t.Fatalf("first open = %v, want a timeout", err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f, err := openGrant(fifo, 20*time.Millisecond, false); err == nil {
				_ = f.Close()
				t.Error("a stuck path opened")
			}
		}()
	}
	wg.Wait()
	if n := stuck.Load(); n != 1 {
		t.Fatalf("%d opens of the stalled path are stuck, want 1", n)
	}
}

// A grant's open is bounded: one that hangs in the kernel (a stalled
// mount) times out, the message goes without that grant, and the path is
// not opened again until the stuck open returns, when its file is closed.
func TestOpenGrantTimesOut(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// A FIFO itself is refused at once: the open does not wait for a
	// writer (O_NONBLOCK), and it is not a folder or a regular file.
	if f, err := openGrant(fifo, 5*time.Second, false); err == nil || errors.Is(err, errGrantTimeout) {
		_ = f
		t.Fatalf("FIFO grant = %v, want refused at once", err)
	}
	hung := filepath.Join(dir, "stalled-mount")
	stuck := hungOpens(t, hung)
	start := time.Now()
	if _, err := openGrant(hung, 50*time.Millisecond, false); !errors.Is(err, errGrantTimeout) {
		t.Fatalf("hung open = %v, want a timeout", err)
	}
	if took := time.Since(start); took > 5*time.Second || stuck.Load() != 1 {
		t.Fatalf("hung open gave up after %v with %d stuck", took, stuck.Load())
	}
	if _, err := openGrant(hung, 5*time.Second, false); !errors.Is(err, errGrantStuck) {
		t.Fatalf("second open of the stuck path = %v, want refused at once", err)
	}
	// Other paths open as before, and a message naming both goes with the
	// one that opened.
	files, names := openGrants([]string{hung, dir})
	closeFiles(files)
	if len(names) != 1 || names[0] != dir {
		t.Fatalf("granted %v, want only %s", names, dir)
	}
	// The mount answers: the stuck open returns, its file is closed, and
	// the path opens again.
	release := releaseFIFO(t, hung)
	waitFor(t, "the stuck open to return", func() bool {
		grantOpensMu.Lock()
		defer grantOpensMu.Unlock()
		_, still := grantStuck[hung]
		return !still && stuck.Load() == 0
	})
	release()
}

// At most maxGrantOpens opens run at once, stuck ones included: stalled
// mounts cannot take sandboxd's threads up to the runtime's limit.
func TestOpenGrantCapsOpensInFlight(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	stuck := hungOpens(t, a, b)
	prev := maxGrantOpens
	maxGrantOpens = 2
	t.Cleanup(func() { maxGrantOpens = prev })
	for _, p := range []string{a, b} {
		if _, err := openGrant(p, 20*time.Millisecond, false); !errors.Is(err, errGrantTimeout) {
			t.Fatalf("%s = %v", p, err)
		}
	}
	if _, err := openGrant(dir, 5*time.Second, false); !errors.Is(err, errGrantBusy) {
		t.Fatalf("open past the cap = %v, want refused at once", err)
	}
	if stuck.Load() != 2 {
		t.Fatalf("%d stuck, want 2", stuck.Load())
	}
	for _, p := range []string{a, b} {
		defer releaseFIFO(t, p)()
	}
	waitFor(t, "the stuck opens to end", func() bool {
		grantOpensMu.Lock()
		defer grantOpensMu.Unlock()
		return len(grantStuck) == 0
	})
	f, err := openGrant(dir, 5*time.Second, false)
	if err != nil {
		t.Fatalf("open once the stuck ones ended = %v", err)
	}
	_ = f.Close()
}

//go:build linux

package isolate

import (
	"errors"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// moveOffThisThread lets the Go scheduler move the calling goroutine to
// another OS thread, as it may at any time unless the goroutine is locked
// to its thread. With one P, a goroutine that blocks in a system call
// while another is runnable loses the P: sysmon hands it to another
// thread, which runs the other goroutine. When the call returns, its
// thread finds no P free and parks, and the goroutine runs next on the
// thread that holds the P. A locked goroutine instead waits for the P to
// come back to its own thread.
func moveOffThisThread() {
	stop := make(chan struct{})
	go func() {
		// Spins on purpose (staticcheck SA5004): a runnable goroutine is
		// what makes sysmon hand the P to another thread.
		for {
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	// Long enough for sysmon, which looks at least every 10 ms, to hand
	// the P off.
	ts := unix.NsecToTimespec(50e6)
	_ = unix.Nanosleep(&ts, nil)
	close(stop)
}

var errShimTestExec = errors.New("exec stopped by the test")

// TestJailShimDropsAndFiltersOnOneThread (#2374): the shim drops its
// privileges, which sets no_new_privs on one thread, and loads the filter,
// which the kernel allows only from a thread with no_new_privs. Both, and
// the exec, must run on one thread. The drop step here hands the goroutine
// to the scheduler (moveOffThisThread), as a busy host can. An unlocked
// shim then loads the filter from another thread, which the kernel refused
// with EACCES ("seccomp(SET_MODE_FILTER): permission denied"), and no
// group started.
func TestJailShimDropsAndFiltersOnOneThread(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for _, tc := range []struct {
		name    string
		seccomp []bpfInsn
	}{
		{"with a filter", []bpfInsn{{Code: 0x06, K: 0x7fff0000}}},
		{"without a filter", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tids := map[string]int{}
			steps := jailShimSteps{
				dropSafe: func() error { return nil },
				chroot:   func(string) error { return nil },
				chdir:    func(string) error { return nil },
				umask:    func(int) int { return 0 },
				drop: func(int, int) error {
					tids["drop"] = unix.Gettid()
					moveOffThisThread()
					return nil
				},
				install: func([]bpfInsn) error {
					tids["install"] = unix.Gettid()
					return nil
				},
				exec: func(string, []string, []string) error {
					tids["exec"] = unix.Gettid()
					return errShimTestExec
				},
			}
			spec := jailShimSpec{Chroot: "/jail", Cwd: "/run", UID: 1, GID: 1, Argv: []string{"/workerd"}, Seccomp: tc.seccomp}
			// Its own goroutine: the shim never unlocks its thread, and a
			// goroutine that ends locked takes its thread with it.
			done := make(chan error)
			go func() { done <- runJailShim(spec, steps) }()
			if err := <-done; !errors.Is(err, errShimTestExec) {
				t.Fatalf("runJailShim = %v, want it to reach the exec", err)
			}
			if tc.seccomp != nil && tids["install"] != tids["drop"] {
				t.Fatalf("dropped on thread %d, loaded the filter on thread %d: the kernel refuses a filter from a thread without no_new_privs", tids["drop"], tids["install"])
			}
			if tids["exec"] != tids["drop"] {
				t.Fatalf("dropped on thread %d, exec'd on thread %d", tids["drop"], tids["exec"])
			}
		})
	}
}

//go:build linux

package isolate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestJailShimStepsInOrder: the shim runs its steps in one order and stops
// at the first that fails, with an error that names it. No step after a
// failed one runs: a drop that failed must not be followed by the filter
// load or the exec, and a failed load must not be followed by the exec. The
// umask is set only when the spec has one, before the drop.
func TestJailShimStepsInOrder(t *testing.T) {
	boom := errors.New("boom")
	mask := uint32(0o027)
	all := "dropSafe chroot chdir drop install exec"
	for _, tc := range []struct {
		name    string
		umask   *uint32
		seccomp []bpfInsn
		failAt  string
		calls   string // the steps run, in order
		err     string // the start of runJailShim's error
	}{
		{"every step, no umask", nil, []bpfInsn{{Code: 0x06, K: 0x7fff0000}}, "", all, "isolate jail shim: exec /workerd: "},
		{"the umask, before the drop", &mask, []bpfInsn{{Code: 0x06, K: 0x7fff0000}}, "", "dropSafe chroot chdir umask:27 drop install exec", "isolate jail shim: exec /workerd: "},
		{"no filter, no load", nil, nil, "", "dropSafe chroot chdir drop exec", "isolate jail shim: exec /workerd: "},
		{"the chroot fails", nil, nil, "chroot", "dropSafe chroot", "isolate jail shim: chroot /jail: boom"},
		{"the chdir fails", nil, nil, "chdir", "dropSafe chroot chdir", "isolate jail shim: chdir /run: boom"},
		{"the drop fails", &mask, []bpfInsn{{Code: 0x06, K: 0x7fff0000}}, "drop", "dropSafe chroot chdir umask:27 drop", "isolate jail shim: boom"},
		{"the filter load fails", nil, []bpfInsn{{Code: 0x06, K: 0x7fff0000}}, "install", "dropSafe chroot chdir drop install", "isolate jail shim: boom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			step := func(name string) error {
				calls = append(calls, name)
				if name == tc.failAt {
					return boom
				}
				return nil
			}
			steps := jailShimSteps{
				dropSafe: func() error { return step("dropSafe") },
				chroot:   func(string) error { return step("chroot") },
				chdir:    func(string) error { return step("chdir") },
				umask: func(m int) int {
					calls = append(calls, fmt.Sprintf("umask:%o", m))
					return 0
				},
				drop:    func(int, int) error { return step("drop") },
				install: func([]bpfInsn) error { return step("install") },
				exec: func(string, []string, []string) error {
					calls = append(calls, "exec")
					return boom
				},
			}
			spec := jailShimSpec{Chroot: "/jail", Cwd: "/run", UID: 1, GID: 1, Argv: []string{"/workerd"}, Umask: tc.umask, Seccomp: tc.seccomp}
			// Its own goroutine: the shim locks its thread for good.
			done := make(chan error)
			go func() { done <- runJailShim(spec, steps) }()
			err := <-done
			if got := strings.Join(calls, " "); got != tc.calls {
				t.Errorf("steps run: %q, want %q", got, tc.calls)
			}
			if !errors.Is(err, boom) || !strings.HasPrefix(err.Error(), tc.err) {
				t.Errorf("runJailShim = %v, want an error that starts %q and wraps the step's", err, tc.err)
			}
		})
	}
}

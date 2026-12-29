//go:build linux

package isolate

import (
	"fmt"
	"os"
	"runtime"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"golang.org/x/sys/unix"
)

// RunJailShim is the child half of the jail: sandboxd re-exec'd as
// `sandboxd --isolate-jail-exec` with the spec in SB_ISOLATE_JAIL_SPEC. It
// runs as root inside the group's cgroup (the parent cloned it there) and,
// in this order, chroots, changes into the run dir, drops every privilege
// and forbids regaining any (hostproc.DropPrivileges, shared with the WASM
// workers), installs the seccomp filter, and execs workerd.
// The order matters: chroot needs root; the filter must be in place before
// execve so the dynamic loader already runs under it; and no_new_privs must
// precede seccomp for an unprivileged process (we are root by then anyway,
// but the kernel requires it and it is what makes the filter inescapable).
//
// Every failure is fatal and reported on stderr with a distinct exit code so
// the parent's "workerd exited during startup" has a cause next to it.
func RunJailShim(args []string) error {
	raw := os.Getenv(jailShimSpecEnv)
	if raw == "" {
		return fmt.Errorf("isolate jail shim: %s is not set", jailShimSpecEnv)
	}
	spec, err := decodeJailShimSpec(raw)
	if err != nil {
		return err
	}
	return runJailShim(spec, jailShimOS)
}

// jailShimSteps are the calls the shim makes, in runJailShim's order. Tests
// swap them; jailShimOS is the real set.
type jailShimSteps struct {
	dropSafe func() error
	chroot   func(dir string) error
	chdir    func(dir string) error
	umask    func(mask int) int
	drop     func(uid, gid int) error
	install  func(prog []bpfInsn) error
	exec     func(argv0 string, argv, env []string) error
}

var jailShimOS = jailShimSteps{
	dropSafe: func() error { return jailDropSafe() },
	chroot:   unix.Chroot,
	chdir:    unix.Chdir,
	umask:    unix.Umask,
	drop:     hostproc.DropPrivileges,
	install:  hostproc.InstallSeccomp,
	exec:     unix.Exec,
}

func runJailShim(spec jailShimSpec, step jailShimSteps) error {
	// One OS thread from here to the exec, and never let go (#2374).
	// no_new_privs is a thread attribute: DropPrivileges sets it on the
	// thread it runs on. The kernel loads a filter for a thread without
	// CAP_SYS_ADMIN only if that thread has it. A goroutine the scheduler
	// moved after the drop loaded from a thread without it, and the kernel
	// refused with EACCES, so the group did not start. With no filter, the
	// exec on such a thread would start workerd without no_new_privs. The
	// thread ends at the exec, so it is never unlocked.
	runtime.LockOSThread()
	// The last read before workerd: the parent's may be from before a
	// change, and in split the parent is the root helper. Before the
	// chroot, which hides /proc/sys and would make every read fail.
	if err := step.dropSafe(); err != nil {
		return fmt.Errorf("isolate jail shim: no V8 group starts: %w", err)
	}
	if err := step.chroot(spec.Chroot); err != nil {
		return fmt.Errorf("isolate jail shim: chroot %s: %w", spec.Chroot, err)
	}
	if err := step.chdir(spec.Cwd); err != nil {
		return fmt.Errorf("isolate jail shim: chdir %s: %w", spec.Cwd, err)
	}
	if spec.Umask != nil {
		step.umask(int(*spec.Umask))
	}
	if err := step.drop(spec.UID, spec.GID); err != nil {
		return fmt.Errorf("isolate jail shim: %w", err)
	}
	if len(spec.Seccomp) > 0 {
		if err := step.install(spec.Seccomp); err != nil {
			return fmt.Errorf("isolate jail shim: %w", err)
		}
	}
	env := spec.Env
	if env == nil {
		env = []string{}
	}
	if err := step.exec(spec.Argv[0], spec.Argv, env); err != nil {
		return fmt.Errorf("isolate jail shim: exec %s: %w", spec.Argv[0], err)
	}
	return nil // unreachable
}

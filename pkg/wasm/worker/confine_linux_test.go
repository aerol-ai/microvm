//go:build linux

package worker

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/hostproc"
)

func assertOwnPIDNamespace(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Cloneflags&syscall.CLONE_NEWPID == 0 {
		t.Fatalf("worker not given a PID namespace: %+v", cmd.SysProcAttr)
	}
}

// The worker checks fs.suid_dumpable itself, before it drops: a sysctl
// changed after the launcher's check still stops it, with the reason.
func TestApplyConfinementRefusesAnUnsafeDrop(t *testing.T) {
	old := checkDropSafe
	t.Cleanup(func() { checkDropSafe = old })
	checkDropSafe = func() error { return fmt.Errorf("%w: set it to 0", hostproc.ErrSuidDumpable) }
	// Taken before the call: as root, a drop would leave the euid 4242.
	root := os.Geteuid() == 0
	err := applyConfinement(Confinement{UID: 4242, GID: 4242})
	if !errors.Is(err, hostproc.ErrSuidDumpable) {
		t.Fatalf("applyConfinement with suid_dumpable 1 = %v", err)
	}
	if root && os.Geteuid() != 0 {
		t.Fatal("the test process dropped")
	}
}

//go:build linux

package isolate

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// TestRunJailShimRefusesADumpableHost: the shim reads fs.suid_dumpable once
// more, the last read before workerd, and before its chroot: after it
// /proc/sys is gone and every read would fail. The spec's chroot does not
// exist, so a read moved after the chroot would never be reached.
func TestRunJailShimRefusesADumpableHost(t *testing.T) {
	raw, err := encodeJailShimSpec(jailShimSpec{Chroot: filepath.Join(t.TempDir(), "no-such-root"), Cwd: "/run", UID: 1, GID: 1, Argv: []string{"/workerd"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(jailShimSpecEnv, raw)
	reads := stubJailDropSafe(t, fmt.Errorf("%w: set it to 0", hostproc.ErrSuidDumpable))
	err = RunJailShim(nil)
	if !errors.Is(err, hostproc.ErrSuidDumpable) || !strings.HasPrefix(err.Error(), "isolate jail shim: no V8 group starts: ") || *reads != 1 {
		t.Fatalf("shim with fs.suid_dumpable at 1: %v after %d reads", err, *reads)
	}
	// Safe, it goes on to the chroot, which fails here.
	reads = stubJailDropSafe(t, nil)
	if err := RunJailShim(nil); err == nil || !strings.Contains(err.Error(), "chroot") || *reads != 1 {
		t.Fatalf("shim with a safe sysctl: %v after %d reads", err, *reads)
	}
}

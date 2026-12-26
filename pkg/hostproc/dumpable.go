package hostproc

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// suidDumpablePath is the sysctl fs.suid_dumpable. Tests point it elsewhere.
var suidDumpablePath = "/proc/sys/fs/suid_dumpable"

// ErrSuidDumpable: fs.suid_dumpable is 1, so a drop leaves the process
// open to every other process of its new uid for a moment (CheckDropSafe).
var ErrSuidDumpable = errors.New("fs.suid_dumpable is 1")

// CheckDropSafe reports whether DropPrivileges can keep the dropped
// process shut to the other processes of its new uid, which is what keeps
// one tenant's WASM worker out of another's: they all share one uid.
//
// When a process's uid or gid changes, the kernel sets its dumpability to
// fs.suid_dumpable (commit_creds, kernel/cred.c), whatever it was before.
// DropPrivileges sets it to 0 right after setresuid, but in between the
// process runs as the worker uid with that value. With 1 it is dumpable
// as its own user: another worker may open the folders it holds through
// /proc/<pid>/fd, and with Yama's ptrace_scope at 0 also reach its memory
// through /proc/<pid>/mem (ptrace_may_access lets a same-uid caller in
// only at 1). With 0 or 2 nobody without CAP_SYS_PTRACE gets in, and with
// 2 /proc stays root's.
// So 1 fails closed, and so does a value that cannot be read.
//
// Off Linux there is no drop (DropPrivileges refuses), so nothing to check.
func CheckDropSafe() error {
	if !dropChecked {
		return nil
	}
	return checkDropSafeAt(suidDumpablePath)
}

func checkDropSafeAt(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read %s, so a dropped worker may be open to other workers for a moment: %w", path, err)
	}
	switch v := strings.TrimSpace(string(raw)); v {
	case "0", "2":
		return nil
	case "1":
		return fmt.Errorf("%w: a WASM worker would be open to every other worker for a moment after it drops to the worker user. Set fs.suid_dumpable to 0 (sysctl -w fs.suid_dumpable=0, and in /etc/sysctl.d to keep it) or 2", ErrSuidDumpable)
	default:
		return fmt.Errorf("%s is %q, which is not 0, 1 or 2, so a dropped worker may be open to other workers for a moment", path, v)
	}
}

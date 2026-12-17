package proc

import (
	"os"
	"syscall"
	"testing"
)

// chmodRefusedDir returns a folder claimDir accepts up to its chmod, which
// is then refused. /proc/self/fd is ours and mode 0500 (no one else can
// write to it), and procfs refuses every chmod with EPERM, even root's.
// Linux's immutable flag (chattr +i) would need root.
func chmodRefusedDir(t *testing.T) string {
	t.Helper()
	const dir = "/proc/self/fd"
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o777 == 0o700 || st.Mode&0o022 != 0 || int(st.Uid) != os.Geteuid() {
		t.Fatalf("%s is mode %#o, uid %d: claimDir would not reach its chmod", dir, st.Mode&0o777, st.Uid)
	}
	return dir
}

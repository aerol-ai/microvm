package rootd

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// checkOpenDirOfAnotherDevice: on Linux openDir opens the folder through
// the entry's O_PATH handle, so no name can be swapped in between and the
// device it is given is not checked. It opens the very folder the entry
// holds.
func checkOpenDirOfAnotherDevice(t *testing.T, ed *entry) {
	t.Helper()
	sub, err := ed.openDir(uint64(ed.st.Dev) ^ 1)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sub)
	var st unix.Stat_t
	if err := unix.Fstat(sub, &st); err != nil {
		t.Fatal(err)
	}
	if st.Ino != ed.st.Ino || st.Dev != ed.st.Dev {
		t.Fatalf("openDir opened inode %d on %d, want the entry's %d on %d", st.Ino, st.Dev, ed.st.Ino, ed.st.Dev)
	}
}

// otherFilesystem is a folder on another filesystem than the test's temp
// folders: /dev/shm, a tmpfs on Linux hosts and in containers alike, so a
// link from one to the other fails with EXDEV. No mount is needed, so no
// root.
func otherFilesystem(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "cov98")
	if err != nil {
		t.Skipf("no /dev/shm for a second filesystem: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	var shm, tmp unix.Stat_t
	if err := unix.Stat(dir, &shm); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(t.TempDir(), &tmp); err != nil {
		t.Fatal(err)
	}
	if shm.Dev == tmp.Dev {
		t.Skipf("/dev/shm and %s are one filesystem", os.TempDir())
	}
	return dir
}

// kernelThatCannotBeCopied: /proc/self/mem is on procfs, so its link into
// the chroot fails with EXDEV and stageKernel copies it instead; a read at
// offset 0 fails (EIO: nothing is mapped there), so the copy fails. That
// holds for root too, where a chroot no one can write in (chattr +i)
// would need root.
func kernelThatCannotBeCopied(t *testing.T, _ string) (string, int) {
	t.Helper()
	rfd, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(rfd) })
	return "/proc/self/mem", rfd
}

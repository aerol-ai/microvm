//go:build !linux

package rootd

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
)

// TestCoverage98Stubs calls the stubs in the *_other.go files, which refuse
// or do nothing off Linux. On Linux the same names are the real helpers
// (cgroups, mounts, nftables, netlink), which the *_linux_test.go files
// test; these stubs are not built there.
func TestCoverage98Stubs(t *testing.T) {
	if err := startInGroup(exec.Command("true"), "group"); err == nil {
		t.Fatal("startInGroup")
	}
	setOwnPIDNamespace(exec.Command("true"))
	if _, err := readImageFiles("", "", nil); err == nil {
		t.Fatal("readImageFiles")
	}
	if _, err := openFirewall(Config{}, nil); err == nil {
		t.Fatal("openFirewall")
	}
	if _, err := openGuestFirewall(Config{}, nil); err == nil {
		t.Fatal("openGuestFirewall")
	}
	if _, err := openHostPorts(); err == nil {
		t.Fatal("openHostPorts")
	}
	if _, err := openNetwork(Config{}); err == nil {
		t.Fatal("openNetwork")
	}
	eg := newEgressHost()
	if _, _, err := eg.ProbeSetup(context.Background(), 0, "", netip.Addr{}, netip.Prefix{}); err == nil {
		t.Fatal("ProbeSetup")
	}
	if err := eg.ProbeSend(context.Background(), 0); err == nil {
		t.Fatal("ProbeSend")
	}
	if err := eg.ProbeClose(0); err != nil {
		t.Fatal(err)
	}
	if _, err := eg.ProcCgroup(0); err == nil {
		t.Fatal("ProcCgroup")
	}
	if _, _, err := eg.Match(rootpolicy.ProcessMatch{}); err == nil {
		t.Fatal("Match")
	}
}

// otherFilesystem is a folder on another filesystem than the test's temp
// folders, so a link from one to the other fails with EXDEV: a RAM disk.
func otherFilesystem(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("hdiutil", "attach", "-nomount", "ram://4096").Output()
	if err != nil {
		t.Fatal(err)
	}
	dev := strings.TrimSpace(string(out))
	vol := "/Volumes/cov98rd"
	if err := exec.Command("diskutil", "erasevolume", "HFS+", "cov98rd", dev).Run(); err != nil {
		_ = exec.Command("hdiutil", "detach", dev).Run()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("diskutil", "eject", vol).Run() })
	return vol
}

// kernelThatCannotBeCopied puts a kernel on vol, another filesystem, so
// its link into the chroot fails with EXDEV and it is copied; the chroot
// root is immutable, so the copy fails.
func kernelThatCannotBeCopied(t *testing.T, vol string) (string, int) {
	t.Helper()
	kernel := filepath.Join(vol, "kernel")
	if err := os.WriteFile(kernel, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp("", "kr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	rfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(rfd) })
	if err := fileflag.Set(root, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fileflag.Set(root, false) })
	return kernel, rfd
}

// checkOpenDirOfAnotherDevice: off Linux openDir opens the folder by name
// again, so a different device means the name was swapped for a mount, and
// the walk must not enter it.
func checkOpenDirOfAnotherDevice(t *testing.T, ed *entry) {
	t.Helper()
	if sub, err := ed.openDir(uint64(ed.st.Dev) ^ 1); err != nil || sub >= 0 {
		t.Fatalf("openDir swapped sub=%d err=%v", sub, err)
	}
}

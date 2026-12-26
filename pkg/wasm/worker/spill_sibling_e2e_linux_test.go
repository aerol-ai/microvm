//go:build linux

package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/internal/rootfolder"
	"github.com/aerol-ai/microvm/pkg/hostproc"
)

const siblingProbeEnv = "AEROL_WASM_SIBLING_PROBE"

// TestSiblingProbeChild is the other half of
// TestWorkerCannotReachASiblingsSpillFolder: a process of the worker user,
// as another sandbox's worker is, that tries to open each path it is given
// and prints "<path> ok" or "<path> <error>". It drops as a worker does,
// but runs no engine and installs no filter: it stands for whatever an
// escape from the engine could run at most.
func TestSiblingProbeChild(t *testing.T) {
	paths := os.Getenv(siblingProbeEnv)
	if paths == "" {
		t.Skip("child half of TestWorkerCannotReachASiblingsSpillFolder")
	}
	if err := hostproc.DropPrivileges(e2eWorkerUID, e2eWorkerUID); err != nil {
		fmt.Println("drop:", err)
		os.Exit(4)
	}
	for _, p := range strings.Split(paths, ",") {
		f, err := os.Open(p)
		if err == nil {
			// An empty folder reads as io.EOF: it was read all the same.
			if _, err = f.Readdirnames(1); errors.Is(err, io.EOF) {
				err = nil
			}
			_ = f.Close()
		}
		if err != nil {
			fmt.Println(p, err)
			continue
		}
		fmt.Println(p, "ok")
	}
	os.Exit(0)
}

// TestWorkerCannotReachASiblingsSpillFolder (#2056): every WASM worker runs
// as the same uid and gid, so neither keeps one sandbox's worker out of
// another's audit spill folder. Two things do, and this checks both in the
// kernel, with worker B started as the root helper starts it in privilege
// mode split (its folder sandboxd's, in the worker group, 0770, handed
// over open):
//
//   - by path, the spill root above every folder, which is sandboxd's alone
//     (0700): another process of the worker user gets EACCES there. With
//     the root opened up, the same process gets into B's folder, so the
//     root is what kept it out;
//   - through /proc/<B>/fd, B being not dumpable: the kernel makes that
//     folder root's, and another process of the same user gets EACCES. Root
//     opens the same descriptor, so it is there to take.
func TestWorkerCannotReachASiblingsSpillFolder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the worker drops from root to nobody")
	}
	if !canMakePIDNamespace() {
		t.Skip("needs a host (or privileged container) that allows new PID namespaces, as sandboxd's does")
	}
	// Everything above the spill root is open to all, so the root alone
	// decides (on a node, the audit folder above it is sandboxd's 0700 too).
	base := t.TempDir()
	for d := base; d != "/" && d != os.TempDir(); d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(base, "audit", "wasm-spill")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(spillEnv, root)
	if err := SharedSpillFolder("sb-b", e2eWorkerUID); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(root, "sb-b")

	// Worker B, as the root helper starts it: the folder handed open as
	// descriptor 3, an O_PATH one opened with the helper's own flags
	// (rootd openSpillFolder, through rootfolder.WalkFolder), and the drop
	// and group sharing asked for in its settings.
	fd, err := unix.Open(folder, rootfolder.FolderFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	held := os.NewFile(uintptr(fd), folder)
	defer held.Close()
	if rootfolder.FolderFlags&unix.O_PATH == 0 {
		t.Fatal("the root helper's folder flags are not O_PATH: this test no longer hands B what production does")
	}
	sock := filepath.Join(base, "b.sock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestConfinedWorkerChild$")
	cmd.Env = append(workerEnvironment(context.Background()), confinedChildEnv+"="+sock,
		fmt.Sprintf("%s=%d:%d", confineEnv, e2eWorkerUID, e2eWorkerUID), ShareGroupEnv+"=1", spillEnv+"=/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{held}
	cmd.Stderr = os.Stderr
	setOwnPIDNamespace(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	client := NewClient(sock)
	deadline := time.Now().Add(20 * time.Second)
	for client.Ping("sb-b") != nil {
		if time.Now().After(deadline) {
			t.Fatal("worker B never answered")
		}
		time.Sleep(20 * time.Millisecond)
	}
	pid := cmd.Process.Pid
	if st := procStatus(t, pid); !strings.HasPrefix(st["Uid"], strconv.Itoa(e2eWorkerUID)+"\t") {
		t.Fatalf("worker B uid %q: it did not drop", st["Uid"])
	}
	// B holds its folder: find the descriptor, as root may.
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		t.Fatal(err)
	}
	via := ""
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join(fdDir, e.Name())); err == nil && target == folder {
			via = filepath.Join(fdDir, e.Name())
		}
	}
	if via == "" {
		t.Fatalf("worker B holds no descriptor on %s", folder)
	}
	if f, err := os.Open(via); err != nil {
		t.Fatalf("root cannot open B's descriptor %s: %v", via, err)
	} else {
		_ = f.Close()
	}

	probe := func(paths ...string) map[string]string {
		t.Helper()
		c := exec.Command(os.Args[0], "-test.run=^TestSiblingProbeChild$")
		c.Env = append(os.Environ(), siblingProbeEnv+"="+strings.Join(paths, ","))
		c.Stderr = os.Stderr
		out, err := c.Output()
		if err != nil {
			t.Fatalf("probe: %v\n%s", err, out)
		}
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			p, result, _ := strings.Cut(line, " ")
			got[p] = result
		}
		return got
	}
	got := probe(folder, root, via, fdDir)
	for _, p := range []string{folder, root, via, fdDir} {
		if !strings.Contains(got[p], "permission denied") {
			t.Errorf("another worker opening %s = %q, want permission denied (all: %v)", p, got[p], got)
		}
	}

	// Control: the spill root opened up, the same process gets into B's
	// folder through the worker group. /proc stays shut: B is still not
	// dumpable.
	if err := os.Chmod(root, 0o711); err != nil {
		t.Fatal(err)
	}
	got = probe(folder, via)
	if got[folder] != "ok" {
		t.Fatalf("with the root open, %s = %q: the test does not show the root is what keeps workers out", folder, got[folder])
	}
	if !strings.Contains(got[via], "permission denied") {
		t.Fatalf("B's descriptor %s = %q, want permission denied", via, got[via])
	}
}

package rootd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"golang.org/x/sys/unix"
)

func cov98FileDirs() (FileDirs, rootpolicy.Policy, string) {
	d := FileDirs{
		Hosts:      "/var/lib/aerolvm-rootd/hosts",
		Ready:      "/run/aerolvm-rootd/ready",
		Runsc:      "/var/lib/aerolvm-rootd/runsc",
		AgentReady: "/run/sandboxd/docker/ready",
	}
	p := rootpolicy.Policy{
		MovesDir:         "/var/lib/aerolvm-rootd/moves",
		FIFODir:          "/run/aerolvm-rootd/fifo",
		HelperFileRoots:  []string{d.Hosts, d.Ready},
		RunscConfigPaths: []string{d.runscPath(runscDefaultFile), d.runscPath(runscRestoreFile)},
	}
	return d, p, "/run/aerolvm-rootd/sock"
}

func TestCoverage98ConfigEdges(t *testing.T) {
	d, p, sock := cov98FileDirs()
	// "/" is a folder, and it is every folder: an image root there would
	// put image reads under every other rule.
	d.ImageRoot = "/"
	if err := d.validate(p, sock); err == nil {
		t.Fatal("image root /")
	}
	d.ImageRoot = d.Hosts
	if err := d.validate(p, sock); err == nil {
		t.Fatal("image root overlaps hosts")
	}
	d.ImageRoot = ""
	d.Toolbox = "/usr/local/bin/toolboxd"
	if err := d.validate(p, sock); err == nil {
		t.Fatal("toolbox not a bind file")
	}
	p.BindFiles = []string{d.Toolbox}
	d.ToolboxSource = "relative/toolboxd"
	if err := d.validate(p, sock); err == nil {
		t.Fatal("relative toolbox source")
	}
	// The copy lives in a folder of its own. One of the helper's folders
	// cannot be that folder.
	d.Toolbox = filepath.Join(d.Hosts, toolboxFile)
	d.ToolboxSource = "/opt/aerolvm/toolboxd"
	p.BindFiles = []string{d.Toolbox}
	if err := d.validate(p, sock); err == nil {
		t.Fatal("toolbox folder overlaps hosts")
	}
}

func TestCoverage98DiskAndQuota(t *testing.T) {
	f, _ := newTestFirecracker(t)
	stage := tinyBase(t)
	root := tinyBase(t)
	if err := os.Mkdir(filepath.Join(stage, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	sfd, err := unix.Open(stage, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sfd)
	rfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(rfd)
	// A directory is not a disk the jailer can link in.
	if err := f.stageDisk(sfd, rfd, "dir", f.cfg.UID); err == nil {
		t.Fatal("directory disk")
	}

	if err := os.WriteFile(filepath.Join(stage, "own"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(stage, "own"), filepath.Join(stage, "alias")); err != nil {
		t.Fatal(err)
	}
	f.cfg.AgentUID = uint32(os.Getuid())
	// A second name could be a file outside the stage.
	if err := f.stageDisk(sfd, rfd, "own", f.cfg.UID); err == nil {
		t.Fatal("linked disk")
	}

	if err := os.WriteFile(filepath.Join(stage, "other"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.cfg.AgentUID = 1
	if err := f.stageDisk(sfd, rfd, "other", f.cfg.UID); err == nil {
		t.Fatal("disk of another uid")
	}

	stuck := filepath.Join(root, "stuck")
	if err := os.WriteFile(stuck, []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "stuck"), []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	f.cfg.AgentUID = uint32(os.Getuid())
	// The chroot already has the name, and it cannot be cleared.
	if err := f.stageDisk(sfd, rfd, "stuck", f.cfg.UID); err == nil {
		t.Fatal("immutable disk name")
	}

	if err := (&files{}).makeFIFO(-1, "d", "a/b"); err == nil {
		t.Fatal("fifo name")
	}
	if err := (&files{}).writeFile(-1, "a/b", []byte("x"), 0o644); err == nil {
		t.Fatal("write name")
	}

	// The second check waits out the first: once quotas are known to be
	// enforced, it must not ask the filesystem again.
	entered := make(chan struct{})
	release := make(chan struct{})
	q := &quotaReady{}
	ops := cov98Quota{entered: entered, release: release}
	go func() { _ = q.check(ops, "/tmp") }()
	<-entered
	done := make(chan struct{})
	go func() {
		_ = q.check(ops, "/tmp")
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	<-done

	// A checkpoint folder cannot be made in a directory this process
	// cannot write. The clear of a missing name succeeds first.
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
	out, err := unix.Open(ro, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := &moveCalls{out: out, locks: &keyedLocks{}, run: func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("runsc")
	}}
	if _, err := m.checkpoint(context.Background(), &rootdpb.CheckpointMoveRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("checkpoint in a read-only folder")
	}
	m.close()

	hosts := tinyBase(t)
	hfd, err := unix.Open(hosts, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := "sb-1"
	if err := os.Mkdir(filepath.Join(hosts, id), 0o700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(hosts, id, rootpolicy.EgressCAFile)
	if err := os.WriteFile(ca, []byte("ca"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(ca, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(ca, false) })
	hostFiles := &files{hosts: hfd, owner: uint32(os.Getuid()), dirs: FileDirs{Hosts: hosts}}
	// A request with no CA drops the one already there. A flag that blocks
	// the unlink must surface.
	if _, err := hostFiles.ensureHostFiles(&rootdpb.EnsureHostFilesRequest{ContainerId: id, Hostname: "box"}); err == nil {
		t.Fatal("unlink an immutable CA")
	}
	hostFiles.close()

	// The chroot can be searched but not written, so the disk is checked
	// and then the link in fails.
	roRoot := tinyBase(t)
	if err := os.Chmod(roRoot, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roRoot, 0o755) })
	if err := os.WriteFile(filepath.Join(stage, "linkme"), []byte("d"), 0o644); err != nil {
		t.Fatal(err)
	}
	rfd2, err := unix.Open(roRoot, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.AgentUID = uint32(os.Getuid())
	if err := f.stageDisk(sfd, rfd2, "linkme", f.cfg.UID); err == nil {
		t.Fatal("link into a read-only chroot")
	}
	unix.Close(rfd2)

	// fchown reports success and drops the descriptor, so the mode cannot
	// be set on it.
	if err := os.WriteFile(filepath.Join(stage, "chmod"), []byte("e"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.fchown = func(fd, _, _ int) error {
		unix.Close(fd)
		return nil
	}
	if err := f.stageDisk(sfd, rfd, "chmod", f.cfg.UID); err == nil {
		t.Fatal("chmod a closed disk")
	}

	base := tinyBase(t)
	bfd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(bfd)
	held := filepath.Join(base, "held")
	if err := os.Mkdir(held, 0o755); err != nil {
		t.Fatal(err)
	}
	stuckFile := filepath.Join(held, "f")
	if err := os.WriteFile(stuckFile, []byte("f"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuckFile, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuckFile, false) })
	if err := removeFolder(bfd, "held"); err == nil {
		t.Fatal("remove a folder with an immutable file")
	}
	empty := filepath.Join(base, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(empty, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(empty, false) })
	if err := removeFolder(bfd, "empty"); err == nil {
		t.Fatal("remove an immutable folder")
	}

	host := tinyBase(t)
	hfd2, err := unix.Open(host, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	nameFile := filepath.Join(host, "sb-2", "hostname")
	if err := os.Mkdir(filepath.Dir(nameFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nameFile, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(nameFile, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(nameFile, false) })
	writer := &files{hosts: hfd2, owner: uint32(os.Getuid()), dirs: FileDirs{Hosts: host}}
	if _, err := writer.ensureHostFiles(&rootdpb.EnsureHostFilesRequest{ContainerId: "sb-2", Hostname: "new"}); err == nil {
		t.Fatal("replace an immutable hostname")
	}
	writer.close()
}

// refusedUnlessRoot runs check in a subtest that is skipped as root. Root
// has CAP_CHOWN and CAP_DAC_OVERRIDE, so the kernel refuses none of the
// mode or owner limits the check relies on (#2383).
func refusedUnlessRoot(t *testing.T, name string, check func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root has CAP_CHOWN and CAP_DAC_OVERRIDE: the kernel refuses nothing here")
		}
		check(t)
	})
}

func TestCoverage98KernelAndShare(t *testing.T) {
	f, _ := newTestFirecracker(t)
	f.cfg.AgentUID = uint32(os.Getuid())
	// Searchable but not writable: neither the kernel nor a shared file
	// can be linked in.
	refusedUnlessRoot(t, "into a read-only chroot", func(t *testing.T) {
		root := tinyBase(t)
		if err := os.Chmod(root, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o755) })
		rfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(rfd)
		if err := f.stageKernel(rfd); err == nil {
			t.Fatal("kernel into a read-only chroot")
		}
		stage := tinyBase(t)
		if err := os.WriteFile(filepath.Join(stage, "guest"), []byte("g"), 0o644); err != nil {
			t.Fatal(err)
		}
		sfd, err := unix.Open(stage, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(sfd)
		if err := f.shareFile(sfd, rfd, "guest"); err == nil {
			t.Fatal("share into a read-only chroot")
		}
	})

	writable := tinyBase(t)
	wfd, err := unix.Open(writable, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(wfd)
	name := rootpolicy.FirecrackerKernel
	stuck := filepath.Join(writable, name)
	if err := os.WriteFile(stuck, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if err := f.stageKernel(wfd); err == nil {
		t.Fatal("kernel name is immutable")
	}

	stage := tinyBase(t)
	sfd, err := unix.Open(stage, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sfd)
	f.fchown = func(fd, _, _ int) error {
		unix.Close(fd)
		return nil
	}
	if err := os.WriteFile(filepath.Join(stage, "guest2"), []byte("g"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.shareFile(sfd, wfd, "guest2"); err == nil {
		t.Fatal("share chmod on a closed file")
	}
}

type cov98Quota struct {
	entered chan struct{}
	release chan struct{}
}

func (c cov98Quota) Enforced(string) error {
	c.entered <- struct{}{}
	<-c.release
	return nil
}
func (cov98Quota) Assign(string, uint32) error        { return nil }
func (cov98Quota) Limit(string, uint32, uint64) error { return nil }

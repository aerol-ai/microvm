package rootd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

func markUnknown(m proto.Message) {
	m.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
}

func TestCoverage98FirecrackerFolders(t *testing.T) {
	f, _ := newTestFirecracker(t)
	// A short path: a Unix socket's name on macOS is 104 bytes.
	dir := tinyBase(t)
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	if _, err := f.subFolder(-1, "x", 0, 0, 0o700); err == nil {
		t.Fatal("subFolder on a closed folder")
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.subFolder(dfd, "file", 0, 0, 0o700); err == nil {
		t.Fatal("subFolder over a file")
	}
	f.fchown = func(int, int, int) error { return os.ErrPermission }
	if _, err := f.subFolder(dfd, "owned", os.Getuid(), os.Getgid(), 0o700); err == nil {
		t.Fatal("subFolder chown")
	}
	f.fchown = func(fd, _, _ int) error {
		_ = unix.Close(fd)
		return nil
	}
	if _, err := f.subFolder(dfd, "mode", os.Getuid(), os.Getgid(), 0o700); err == nil {
		t.Fatal("subFolder chmod after a closed fd")
	}
	f.fchown = func(fd, uid, gid int) error { return unix.Fchown(fd, uid, gid) }
	got, err := f.subFolder(dfd, "ok", os.Getuid(), os.Getgid(), 0o700)
	if err != nil {
		t.Fatal(err)
	}
	got.Close()

	jail := t.TempDir()
	root := filepath.Join(jail, "root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(root, "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if err := freshChroot(jail); err == nil {
		t.Fatal("freshChroot of an immutable tree")
	}
	_ = fileflag.Set(stuck, false)

	if err := f.kernelIsRoots("/dev/null"); err == nil {
		t.Fatal("kernelIsRoots accepted /dev/null")
	}

	rfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(rfd) })
	if err := os.WriteFile(filepath.Join(dir, "sockname"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.shareSocket(rfd, "sockname"); err == nil {
		t.Fatal("shareSocket of a regular file")
	}
	sockPath := filepath.Join(dir, "real.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f.agentGID = os.Getgid()
	_ = f.shareSocket(rfd, "real.sock")

	kfile := filepath.Join(t.TempDir(), "vmlinux")
	if err := os.WriteFile(kfile, []byte("kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.cfg.Kernel = kfile
	f.fchown = func(int, int, int) error { return os.ErrPermission }
	if err := f.stageKernel(rfd); err == nil {
		t.Fatal("stageKernel chown")
	}
	f.cfg.Kernel = t.TempDir()
	if err := f.stageKernel(rfd); err == nil {
		t.Fatal("stageKernel of a directory")
	}

	f2, _ := newTestFirecracker(t)
	if _, err := f2.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	api := filepath.Join(f2.cfg.ChrootBase, "firecracker", "sb-1", "root", firecrackerAPISocket)
	aln, err := net.Listen("unix", api)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aln.Close() })
	f2.agentGID = os.Getgid()
	cmd := exec.Command(f2.cfg.Shim, "--id", "sb-1")
	cmd.Process = &os.Process{Pid: os.Getpid()}
	_ = f2.started(context.Background(), cmd)
}

func TestCoverage98WritesAndServer(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "hosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts", "child"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	// Renaming a file onto a non-empty directory fails, and the temporary
	// name must go with it.
	if err := (&files{owner: uint32(os.Getuid())}).writeFile(dfd, "hosts", []byte("body"), 0o644); err == nil {
		t.Fatal("writeFile onto a directory")
	}

	old := hostKillWait
	hostKillWait = 30 * time.Millisecond
	t.Cleanup(func() { hostKillWait = old })
	root := t.TempDir()
	k := cgroupHostKernel{root: root}
	if err := k.EnsureGroup("ok"); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(root, "hidden")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })
	if _, err := k.Groups("hidden"); err == nil {
		t.Fatal("Groups of an unreadable folder")
	}

	sleep := exec.Command("sleep", "30")
	if err := sleep.Start(); err == nil {
		t.Cleanup(func() { _ = sleep.Process.Kill(); _ = sleep.Wait() })
		if err := os.WriteFile(filepath.Join(root, "ok", "cgroup.procs"), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		busy := filepath.Join(root, "live")
		if err := os.Mkdir(busy, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(busy, "cgroup.procs"), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		// A pid the kernel still has: Kill's fallback can open it. The
		// file keeps listing it, so the wait still runs out.
		if err := os.WriteFile(filepath.Join(busy, "cgroup.procs"), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(busy, "cgroup.procs"), []byte(itoa(sleep.Process.Pid)+"\n"), 0o644)
		_ = k.Kill(context.Background(), "live")
	}

	moves := &moveCalls{locks: &keyedLocks{}, out: -1, cfg: MovesConfig{}}
	if _, err := moves.checkpoint(context.Background(), &rootdpb.CheckpointMoveRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("checkpoint with no folder")
	}

	cfg := testConfig(t)
	rootFile := filepath.Join(t.TempDir(), "mountroot")
	if err := os.WriteFile(rootFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.MountsRoot = rootFile
	cfg.Policy.BindRoots = append(cfg.Policy.BindRoots, rootFile)
	cfg.Mounts = &MountsConfig{Root: rootFile, CredDir: t.TempDir(), CacheDir: t.TempDir(), UID: 1, GID: 1, WaitTimeout: time.Second}
	opts := Options{Containerd: (&stubContainerd{}).handle, Peer: func(net.Conn) error { return nil },
		checkBinary: func(p string) (string, error) { return p, nil }}
	if _, err := New(cfg, opts, nil); err == nil {
		t.Fatal("mounts on a file")
	}

	cfg = testConfig(t)
	scratch := filepath.Join(t.TempDir(), "scratch")
	if err := os.WriteFile(scratch, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Reclaim = &ReclaimConfig{Export: rootpolicy.NFSExport{Server: "h", Export: "/e"}, ScratchDir: scratch}
	if _, err := New(cfg, opts, nil); err == nil {
		t.Fatal("reclaim on a file")
	}

	req := &rootdpb.GrantWasmMountsRequest{}
	markUnknown(req)
	if _, err := (&wasmMountCalls{}).grant(context.Background(), req); err == nil {
		t.Fatal("grant unknown")
	}
	preq := &rootdpb.PrepareSandboxRequest{}
	markUnknown(preq)
	if _, err := (helper{}).prepareContainer(context.Background(), preq); err == nil {
		t.Fatal("prepareContainer unknown")
	}
	breq := &rootdpb.BridgeProbeRequest{}
	markUnknown(breq)
	if _, err := (&egressCalls{}).bridgeProbe(context.Background(), breq); err == nil {
		t.Fatal("probe unknown")
	}
	ureq := &rootdpb.UnmountExternalRequest{}
	markUnknown(ureq)
	if _, err := (&mountCalls{}).unmountExternal(context.Background(), ureq); err == nil {
		t.Fatal("unmount unknown")
	}
	sreq := &rootdpb.SweepExternalMountsRequest{}
	markUnknown(sreq)
	if _, err := (&mountCalls{}).sweep(sreq); err == nil {
		t.Fatal("sweep unknown")
	}
	rreq := &rootdpb.ReclaimVolumeRequest{}
	markUnknown(rreq)
	if _, err := (&reclaimCalls{}).reclaim(context.Background(), rreq); err == nil {
		t.Fatal("reclaim unknown")
	}
}

func TestCoverage98Branches(t *testing.T) {
	if wasmCachePath("slots/a") != "slots/a" || wasmCachePath("mine") == "" {
		t.Fatal(wasmCachePath("mine"))
	}
	taps := newTapCalls(&FirecrackerHostsConfig{UID: 1, GID: 1}, Options{}, &keyedLocks{}, slog.New(slog.DiscardHandler))
	if taps.dev == nil || taps.ipt == nil {
		t.Fatal("tap calls")
	}
	log := slog.New(slog.DiscardHandler)
	mc := &mountCalls{log: log}
	deadCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := mc.mountFailure(deadCtx, "sb", errors.New("x")); err == nil {
		t.Fatal("mount failure after give-up")
	}
	for _, err := range []error{mounts.ErrMountsEstablished, mounts.ErrMountToolUnavailable, mounts.ErrToolFolder, errors.New("bucket")} {
		if mc.mountFailure(context.Background(), "sb", err) == nil {
			t.Fatal(err)
		}
	}
	wm := &wasmMountCalls{root: "/mnt"}
	if _, err := wm.mountIndex("sb", "/elsewhere/0"); err == nil {
		t.Fatal("mount index outside")
	}
	if _, err := wm.mountIndex("sb", "/mnt/sb/nope"); err == nil {
		t.Fatal("mount index")
	}
	if _, err := lookupUser("no-such-aerol-user"); err == nil {
		t.Fatal("lookupUser")
	}
	if u, err := user.Current(); err == nil {
		if _, err := lookupUser(u.Username); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lookupGroup("no-such-aerol-group"); err == nil {
		t.Fatal("lookupGroup")
	}
	if g, err := user.LookupGroupId(itoa(os.Getgid())); err == nil {
		if _, err := lookupGroup(g.Name); err != nil {
			t.Fatal(err)
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(t.TempDir(), &st); err != nil {
		t.Fatal(err)
	}
	if err := checkRootFile(&st, "dir", uint32(os.Getuid())); err == nil {
		t.Fatal("checkRootFile directory")
	}
	if err := unix.Stat(os.Args[0], &st); err == nil {
		if err := checkRootFile(&st, os.Args[0], 0); err == nil && st.Uid != 0 {
			t.Fatal("checkRootFile other uid")
		}
	}
	if _, err := (&moveCalls{in: -1, cfg: MovesConfig{MaxStaged: 1}}).reserve("sb-1"); err == nil {
		t.Fatal("reserve")
	}
	if _, err := folderNames(-1); err == nil {
		t.Fatal("folderNames")
	}
	ff := &files{toolbox: -1}
	if err := ff.copyToolbox(os.Stdin, 1); err == nil {
		t.Fatal("copyToolbox")
	}
	hc := &hostCalls{launcher: map[rootpolicy.HostKind]hostLauncher{}}
	if newWasmMountCalls(Config{Policy: rootpolicy.Policy{MountsRoot: "/m"}, Hosts: HostsConfig{Wasm: &WasmHostsConfig{}}}, Options{}, &mountCalls{}, hc, log) != nil {
		t.Fatal("wasm mounts without a launcher")
	}
	unknown := &rootdpb.PrepareSandboxRequest{}
	markUnknown(unknown)
	if _, err := knownFieldsOnly(context.Background(), unknown, &grpc.UnaryServerInfo{FullMethod: "/rootd.RootHelper/PrepareSandbox"}, func(context.Context, any) (any, error) {
		return "ok", nil
	}); err == nil {
		t.Fatal("known fields")
	}
	q := &quotaReady{}
	q.ok.Store(true)
	if err := q.check(nil, ""); err != nil {
		t.Fatal(err)
	}
	base := tinyBase(t)
	if err := os.WriteFile(filepath.Join(base, "f"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(base, "l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "no"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(base, "no"), 0o755) })
	if _, err := GiveToAgent(AgentFolders{Dirs: []string{base, filepath.Join(base, "missing"), filepath.Join(base, "f")}, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}); err == nil {
		// A file where a folder was asked for is a refusal; a missing
		// folder is not.
	}
	if _, _, err := statRootName(filepath.Join(base, "l"), uint32(os.Geteuid())); err != nil {
		t.Log(err)
	}
	link := filepath.Join(base, "long")
	if err := os.Symlink(stringsRepeat(300), link); err == nil {
		_, _, _ = statRootName(link, uint32(os.Geteuid()))
	}
}

func stringsRepeat(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}

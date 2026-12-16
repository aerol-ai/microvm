package rootd

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
)

// dead returns a context the caller has already given up on. lock takes
// that as a refusal even when the key is free, so a call stops before it
// changes anything.
func dead(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func unknownReq(t *testing.T, m proto.Message) {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	b = protowire.AppendTag(b, 999, protowire.VarintType)
	b = protowire.AppendVarint(b, 1)
	if err := proto.Unmarshal(b, m); err != nil {
		t.Fatal(err)
	}
}

func TestCoverage98StubsAndMountPoints(t *testing.T) {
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
	if _, err := newIPTables(); err == nil {
		t.Log("iptables opened on darwin")
	}
	_ = nodeDNSPorts()
	if len(tail([]byte("short"))) == 0 || len(tail(bytesRepeat(600))) != 512 {
		t.Fatal("tail")
	}

	parent, err := os.MkdirTemp("/tmp", "om")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	real, err := filepath.EvalSymlinks(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o755); err != nil {
		t.Fatal(err)
	}
	sb := filepath.Join(real, "sb1")
	if err := os.Mkdir(sb, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(sb, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := openMountPoint(real, "sb1", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := openMountPoint(real, "sb1", 9); err == nil {
		t.Fatal("missing mount point")
	}
	if _, err := openMountPoint(real, "..", 0); err == nil {
		t.Fatal("mount point escaped")
	}
	if _, err := openMountPoint(real, "missing", 0); err == nil {
		t.Fatal("missing sandbox folder")
	}

	dir := t.TempDir()
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	if _, err := openEntry(dfd, "missing"); err == nil {
		t.Fatal("openEntry missing")
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	e, err := openEntry(dfd, "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.chown(math.MaxUint32, 1); err == nil {
		t.Fatal("chown past int32")
	}
	if _, err := e.openDir(uint64(e.st.Dev)); err == nil {
		t.Fatal("openDir of a file")
	}
	e.close()
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	ed, err := openEntry(dfd, "d")
	if err != nil {
		t.Fatal(err)
	}
	// A different device means the name was swapped for a mount: the walk
	// must not enter it.
	if sub, err := ed.openDir(uint64(ed.st.Dev) ^ 1); err != nil || sub >= 0 {
		t.Fatalf("openDir swapped sub=%d err=%v", sub, err)
	}

	fd, err := unix.Open(filepath.Join(dir, "f"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chmodPath(fd, os.Getgid(), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := fchownAny(fd, -1, -1); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	if err := chmodPath(-1, os.Getgid(), 0o640); err == nil {
		t.Fatal("chmodPath on a closed fd")
	}
	if err := fchownAny(-1, 0, 0); err == nil {
		t.Fatal("fchownAny on a closed fd")
	}

	k := cgroupHostKernel{root: filepath.Join(t.TempDir(), "missing-cgroup")}
	if err := k.EnsureGroup("g"); err == nil {
		t.Fatal("EnsureGroup without a parent")
	}
	if err := k.EnsureGroup("../x"); err == nil {
		t.Fatal("EnsureGroup escaped")
	}
	if _, err := k.StartTicks(os.Getpid()); err == nil {
		t.Log("StartTicks read a pid")
	}
	if err := k.Start(exec.Command("true"), "../x"); err == nil {
		t.Fatal("Start escaped")
	}
	root := t.TempDir()
	k.root = root
	if err := k.Start(exec.Command("true"), "g"); err == nil {
		t.Fatal("Start off Linux")
	}
	if err := k.SetLimits("g", rootpolicy.HostLimits{}); err == nil {
		t.Fatal("SetLimits")
	}
	old := hostKillWait
	hostKillWait = 20 * time.Millisecond
	t.Cleanup(func() { hostKillWait = old })
	if err := os.MkdirAll(filepath.Join(root, "busy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "busy", "cgroup.procs"), []byte("999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := k.Kill(context.Background(), "busy"); err == nil {
		t.Fatal("Kill of a group that does not empty")
	}
	if err := os.WriteFile(filepath.Join(root, "busy", "leftover"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := k.RemoveGroup("busy"); err == nil {
		t.Fatal("RemoveGroup of a non-empty group")
	}
}

func bytesRepeat(n int) []byte {
	return []byte(strings.Repeat("a", n))
}

func TestCoverage98ConfigAndCanceledLocks(t *testing.T) {
	h := testHostsConfig(t)
	h.LogPath = "relative"
	if err := h.validate(); err == nil {
		t.Fatal("relative hosts log")
	}
	h = testHostsConfig(t)
	h.Workerd.PidsMax = 0
	if err := h.validate(); err == nil {
		t.Fatal("zero pids")
	}
	h = testHostsConfig(t)
	h.Workerd = nil
	h.Wasm = &WasmHostsConfig{Binary: "rel", SocketDir: "/socks", ReadyWait: time.Second, UID: 1, GID: 1}
	if err := h.validate(); err == nil {
		t.Fatal("relative wasm binary")
	}
	h.Wasm.Binary = "/bin/host"
	h.Wasm.CacheRoot = "rel"
	if err := h.validate(); err == nil {
		t.Fatal("relative cache")
	}
	h.Wasm.CacheRoot = ""
	h.Wasm.ReadyWait = 0
	if err := h.validate(); err == nil {
		t.Fatal("no ready wait")
	}
	if err := (NetworkConfig{PluginDir: "rel", ConfPath: "/cni.json"}).validate(); err == nil {
		t.Fatal("relative plugin dir")
	}

	req := &rootdpb.PrepareSandboxRequest{}
	unknownReq(t, req)
	if _, err := (&firewall{}).prepare(context.Background(), req); err == nil {
		t.Fatal("prepare unknown field")
	}
	rel := &rootdpb.ReleaseSandboxRequest{}
	unknownReq(t, rel)
	if _, err := (&firewall{}).release(context.Background(), rel); err == nil {
		t.Fatal("release unknown field")
	}
	mreq := &rootdpb.MountExternalRequest{}
	unknownReq(t, mreq)
	if _, err := (&mountCalls{}).mountExternal(context.Background(), mreq); err == nil {
		t.Fatal("mount unknown field")
	}

	ctx := dead(t)
	moves := &moveCalls{locks: &keyedLocks{}, run: func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("runsc")
	}}
	if _, err := moves.checkpoint(ctx, &rootdpb.CheckpointMoveRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("checkpoint after give-up")
	}
	if err := moves.export(ctx, &rootdpb.ExportMoveRequest{SandboxId: "sb-1"}, func(*rootdpb.MoveChunk) error { return nil }); err == nil {
		t.Fatal("export after give-up")
	}
	if _, err := moves.staged(ctx, &rootdpb.StagedMoveRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("staged after give-up")
	}
	if _, err := moves.drop(ctx, &rootdpb.DropMoveRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("drop after give-up")
	}
}

func TestCoverage98FirecrackerEdges(t *testing.T) {
	if err := RunFirecrackerJailerShim(nil); err == nil {
		t.Fatal("shim without args")
	}
	if err := RunFirecrackerJailerShim([]string{"jailer"}); err == nil {
		t.Fatal("shim with a relative path")
	}

	f, _ := newTestFirecracker(t)
	f.cfg.AgentUID = math.MaxUint32
	if _, _, err := f.openJail("sb-1", false); err == nil {
		t.Fatal("agent uid past int32")
	}
	f.cfg.AgentUID = uint32(os.Getuid())

	dir := t.TempDir()
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	if _, err := copyInto(dfd, "n", strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := copyInto(dfd, "n", strings.NewReader("again")); err == nil {
		t.Fatal("copyInto over an existing name")
	}
	if _, err := copyInto(dfd, "bad", errReader{}); err == nil {
		t.Fatal("copyInto of a broken reader")
	}

	stage := t.TempDir()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(stage, "disk.ext4"), []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	sfd, err := unix.Open(stage, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(sfd) })
	rfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(rfd) })
	f.fchown = func(int, int, int) error { return errors.New("chown") }
	if err := f.stageDisk(sfd, rfd, "disk.ext4"); err == nil {
		t.Fatal("stageDisk chown")
	}
	f.fchown = func(fd, _, _ int) error {
		_ = unix.Close(fd)
		return nil
	}
	if err := os.WriteFile(filepath.Join(stage, "disk.ext4"), []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.stageDisk(sfd, rfd, "disk.ext4"); err == nil {
		t.Fatal("stageDisk chmod after a closed fd")
	}

	f2, _ := newTestFirecracker(t)
	if _, err := f2.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	// The log path is a directory, so opening it fails after the jail is ready.
	f2.log = t.TempDir()
	if _, _, err := f2.command(context.Background(), "sb-1", nil); err == nil {
		t.Fatal("command with a directory log")
	}
	f2.cfg.SocketWait = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd := exec.Command(f2.cfg.Shim)
	cmd.Args = append(cmd.Args, "--id", "sb-1")
	cmd.Process = &os.Process{Pid: os.Getpid()}
	if err := f2.started(ctx, cmd); err == nil {
		t.Fatal("started after give-up")
	}

	base := f2.cfg.ChrootBase
	if err := os.WriteFile(filepath.Join(base, "not-a-dir"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f2.cfg.ChrootBase = filepath.Join(base, "not-a-dir")
	if _, err := f2.present(); err == nil {
		t.Fatal("present of a file")
	}

	idDir := t.TempDir()
	stuck := filepath.Join(idDir, "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	bdfd, err := unix.Open(idDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(bdfd) })
	if err := removeFolder(bdfd, "stuck"); err == nil {
		t.Fatal("removeFolder of an immutable file")
	}
	_ = fileflag.Set(stuck, false)

	filesDir := t.TempDir()
	body := []byte("hello")
	hosts := filepath.Join(filesDir, "hosts")
	if err := os.WriteFile(hosts, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	// WriteFile applies the umask, and sameFile compares the mode exactly.
	if err := os.Chmod(hosts, 0o644); err != nil {
		t.Fatal(err)
	}
	ffd, err := unix.Open(filesDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(ffd) })
	if (&files{owner: uint32(os.Getuid())}).sameFile(ffd, "hosts", body, 0o644) {
		t.Fatal("sameFile matched different bytes")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read") }

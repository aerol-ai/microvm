package rootd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"google.golang.org/grpc"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/network/tap/taphost"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/internal/runtime/movebundle"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/isolate"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

func cov98Env(extra map[string]string) func(string) string {
	gid := strconv.Itoa(os.Getgid())
	return func(k string) string {
		if v, ok := extra[k]; ok {
			return v
		}
		if k == "SB_ROOTD_SOCKET_GROUP" {
			return gid
		}
		return ""
	}
}

func cov98FW(limitN, waitN int) (*firewall, *fakeNet, *fakeFirewall, *keyedLocks) {
	fn, host := newFakeNet(), newFakeFirewall()
	net := &network{policy: testPolicy(), limit: newCallLimit(limitN, waitN)}
	net.host = fn
	net.ready.Store(true)
	locks := &keyedLocks{}
	return newFirewall(Config{}, net, host, locks, time.Second), fn, host, locks
}

func TestCoverage98RootEnv(t *testing.T) {
	stubHost(t, 8192, nil)
	for _, tc := range []struct{ name, key, val, want string }{
		{"mount user", "SB_ROOTD_MOUNT_USER", "no-such-user-aerolvm", "MOUNT_USER"},
		{"moves bool", "SB_GVISOR_CHECKPOINT_MOVES", "maybe", "CHECKPOINT_MOVES"},
		{"wasm bool", "SB_ENABLE_WASM", "maybe", "SB_ENABLE_WASM"},
		{"jailer bool", "SB_FIRECRACKER_USE_JAILER", "maybe", "JAILER"},
		{"worker uid", "SB_WASM_WORKER_UID", "abc", "WORKER_UID"},
		{"dns port", "SB_EGRESS_DNS_PORT", "abc", "DNS_PORT"},
		{"port range", "SB_L4_PORT_RANGE_START", "abc", "PORT_RANGE_START"},
	} {
		env := map[string]string{tc.key: tc.val}
		if tc.key == "SB_FIRECRACKER_USE_JAILER" {
			env["SB_ENABLE_FIRECRACKER"] = "true"
		}
		if tc.key == "SB_WASM_WORKER_UID" {
			env["SB_ENABLE_WASM"] = "true"
		}
		_, err := ConfigFromEnv(cov98Env(env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	path := func(_, def string) string { return def }
	if _, err := hostsFromEnv(cov98Env(map[string]string{"SB_ENABLE_ISOLATE": "maybe"}), path, t.TempDir(), 1, 1, false, nil, nil); err == nil || !strings.Contains(err.Error(), "ISOLATE") {
		t.Fatal(err)
	}
	if _, err := hostsFromEnv(cov98Env(map[string]string{"SB_ENABLE_FIRECRACKER": "maybe"}), path, t.TempDir(), 1, 1, false, nil, nil); err == nil || !strings.Contains(err.Error(), "FIRECRACKER") {
		t.Fatal(err)
	}
	if _, err := hostsFromEnv(cov98Env(map[string]string{"SB_ENABLE_WASM": "maybe"}), path, t.TempDir(), 1, 1, false, nil, nil); err == nil || !strings.Contains(err.Error(), "WASM") {
		t.Fatal(err)
	}
	if _, err := hostsFromEnv(cov98Env(map[string]string{"SB_ENABLE_ISOLATE": "true", "SB_ISOLATE_JAIL_UID": "abc"}), path, t.TempDir(), 1, 1, false, nil, nil); err == nil || !strings.Contains(err.Error(), "JAIL_UID") {
		t.Fatal(err)
	}
}

func TestCoverage98RootFirewall(t *testing.T) {
	ctx := context.Background()
	prep := &rootdpb.PrepareSandboxRequest{NetnsName: "sb-1", Parts: []string{rootdpb.PartNetns, rootdpb.PartFirewall},
		Firewall: &rootdpb.SandboxFirewall{BlockAllEgress: true, AllowCidrs: []string{"1.2.3.4/32"}}}
	rel := &rootdpb.ReleaseSandboxRequest{NetnsName: "sb-1", Parts: []string{rootdpb.PartNetns, rootdpb.PartFirewall}, ContainerIp: "10.88.0.2"}

	full, _, _, _ := cov98FW(0, 0)
	if _, err := full.prepare(ctx, prep); err == nil {
		t.Fatal("prepare saturated")
	}
	if _, err := full.release(ctx, rel); err == nil {
		t.Fatal("release saturated")
	}

	down := &network{policy: testPolicy(), limit: newCallLimit(2, 2), open: func(Config) (NetworkHost, error) { return nil, errors.New("down") }}
	closed := newFirewall(Config{}, down, nil, &keyedLocks{}, time.Second)
	if _, err := closed.prepare(ctx, prep); err == nil {
		t.Fatal("prepare not opened")
	}
	if _, err := closed.release(ctx, rel); err == nil {
		t.Fatal("release not opened")
	}

	fw, fn, host, locks := cov98FW(2, 2)
	fn.fail["realize"] = errors.New("cni")
	if _, err := fw.prepare(ctx, prep); err == nil {
		t.Fatal("realize")
	}
	delete(fn.fail, "realize")
	if _, err := fw.prepare(ctx, &rootdpb.PrepareSandboxRequest{NetnsName: "sb-1", Parts: []string{rootdpb.PartNetns}}); err != nil {
		t.Fatal(err)
	}

	host.fail[rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS.String()] = errors.New("xtables")
	if _, err := fw.prepare(ctx, prep); err == nil {
		t.Fatal("block")
	}
	delete(host.fail, rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS.String())
	fw.budget.total = maxNodePolicyRules
	if _, err := fw.prepare(ctx, prep); err == nil {
		t.Fatal("budget")
	}
	fw.budget.total = 0

	held, err := locks.lock(ctx, netnsKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	if _, err := fw.prepare(short, prep); err == nil {
		t.Fatal("netns lock")
	}
	cancel()
	held()

	fn.ipFor["sb-lock"] = "10.88.0.9"
	held, err = locks.lock(ctx, addrKey("10.88.0.9"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
	if _, err := fw.prepare(short, &rootdpb.PrepareSandboxRequest{NetnsName: "sb-lock", Parts: both,
		Firewall: &rootdpb.SandboxFirewall{BlockAllEgress: true}}); err == nil {
		t.Fatal("addr lock")
	}
	cancel()
	held()

	if _, err := fw.release(ctx, &rootdpb.ReleaseSandboxRequest{}); err == nil {
		t.Fatal("release parts")
	}
	if _, err := fw.release(ctx, &rootdpb.ReleaseSandboxRequest{NetnsName: "../sb", Parts: []string{rootdpb.PartNetns}}); err == nil {
		t.Fatal("release name")
	}
	fn.fail["inspect"] = errors.New("netlink")
	if _, err := fw.release(ctx, rel); err == nil {
		t.Fatal("inspect")
	}
	delete(fn.fail, "inspect")
	fn.fail["remove"] = errors.New("busy")
	if _, err := fw.release(ctx, rel); err == nil {
		t.Fatal("remove")
	}
	delete(fn.fail, "remove")
	if _, err := fw.release(ctx, &rootdpb.ReleaseSandboxRequest{NetnsName: "sb-1", ContainerIp: "nope", Parts: []string{rootdpb.PartFirewall}}); err == nil {
		t.Fatal("release address")
	}
	held, err = locks.lock(ctx, netnsKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 40*time.Millisecond)
	if _, err := fw.release(short, rel); err == nil {
		t.Fatal("release lock")
	}
	cancel()
	held()
	path, err := fw.net.path("sb-1")
	if err != nil {
		t.Fatal(err)
	}
	fn.set(path, NetnsState{Exists: true})
	fn.fail["leaseof"] = errors.New("lease")
	if _, err := fw.release(ctx, rel); err == nil {
		t.Fatal("lease")
	}
	delete(fn.fail, "leaseof")
	fn.leases["10.88.0.2"] = "sb-1"
	host.fail["clear"] = errors.New("clear")
	if _, err := fw.release(ctx, rel); err == nil {
		t.Fatal("clear")
	}
}

func TestCoverage98RootFirecracker(t *testing.T) {
	f, _ := newTestFirecracker(t)
	f.checkKernel = func(string) error { return errors.New("kernel") }
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := f.stageKernel(fd); err == nil {
		t.Fatal("check kernel")
	}
	f.checkKernel = func(string) error { return nil }
	f.cfg.Kernel = filepath.Join(t.TempDir(), "missing")
	if err := f.stageKernel(fd); err == nil {
		t.Fatal("open kernel")
	}
	kernel := filepath.Join(t.TempDir(), "vmlinux")
	if err := os.WriteFile(kernel, []byte("kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.cfg.Kernel = kernel
	frozen := t.TempDir()
	if err := fileflag.Set(frozen, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(frozen, false) })
	ffd, err := unix.Open(frozen, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(ffd)
	if err := f.stageKernel(ffd); err == nil {
		t.Fatal("link kernel")
	}

	own := newFirecrackerHosts(testFirecrackerConfig(t), filepath.Join(t.TempDir(), "hosts.log"), os.Getgid())
	own.checkKernel = func(string) error { return nil }
	writable := t.TempDir()
	wfd, err := unix.Open(writable, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(wfd)
	if err := own.stageKernel(wfd); err == nil {
		t.Fatal("chown kernel")
	}

	f.cfg.AgentUID = math.MaxUint32
	if _, _, _, err := f.openJail("sb", true); err == nil {
		t.Fatal("agent uid")
	}
	f.cfg.AgentUID = uint32(os.Getuid())
	base := filepath.Join(tinyBase(t), "notdir")
	if err := os.WriteFile(base, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.cfg.ChrootBase = base
	if _, _, _, err := f.openJail("sb", true); err == nil {
		t.Fatal("jail parent")
	}

	live, _ := newTestFirecracker(t)
	if _, err := live.prepare("sb", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	jail := filepath.Join(live.cfg.ChrootBase, "firecracker", "sb", "root")
	stuck := filepath.Join(jail, "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if _, _, _, err := live.openJail("sb", true); err == nil {
		t.Fatal("fresh chroot")
	}

	sockDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sockDir, "api.sock"), []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	sfd, err := unix.Open(sockDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sfd)
	if err := live.shareSocket(sfd, "api.sock"); err == nil {
		t.Fatal("not a socket")
	}
}

func TestCoverage98RootFiles(t *testing.T) {
	cfg := testConfig(t)
	cfg.Files.AgentReady = filepath.Join(t.TempDir(), "missing-ready")
	files, err := openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-1"}); err == nil {
		t.Fatal("ready folder")
	}

	cfg = testConfig(t)
	if err := os.MkdirAll(cfg.Files.AgentReady, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cfg.Files.AgentReady, "sb-1.sock"), 0o755); err != nil {
		t.Fatal(err)
	}
	files, err = openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-1"}); err == nil {
		t.Fatal("ready dir link")
	}
	if err := os.WriteFile(filepath.Join(cfg.Files.AgentReady, "sb-2.sock"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-2"}); err == nil {
		t.Fatal("ready not socket")
	}
	sockPath := filepath.Join(cfg.Files.AgentReady, "sb-4.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	files.agentUID = 1
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-4"}); err == nil {
		t.Fatal("ready uid")
	}

	src := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(src, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg = testConfig(t)
	cfg.Files.ToolboxSource = src
	copied, err := openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(copied.close)
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := copied.copyToolbox(in, 99); err == nil {
		t.Fatal("toolbox size")
	}

	// realTemp, not t.TempDir: on macOS that is under the /var link, which
	// the walk refuses before it reaches the folder named, so all three
	// would fail there for the same reason.
	give := AgentFolders{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
	asFile := filepath.Join(realTemp(t), "notafile")
	give.Dirs = []string{asFile}
	if res, err := GiveToAgent(give); err != nil || len(res.Missing) != 1 || res.Missing[0] != asFile {
		t.Fatalf("give missing = %+v, %v; want it listed as missing", res, err)
	}
	if err := os.WriteFile(asFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := GiveToAgent(give); err == nil {
		t.Fatal("give file")
	}
	// A file no one may read, and not root's: looked at and left as it is.
	// "Root" is another uid here, so the test's files are not root's even
	// when the suite runs as root (#2383).
	oldUID := movedFromUID
	movedFromUID = uint32(os.Getuid()) + 1
	t.Cleanup(func() { movedFromUID = oldUID })
	tree := realTemp(t)
	hidden := filepath.Join(tree, "hidden")
	if err := os.WriteFile(hidden, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o644) })
	give.Dirs = []string{tree}
	if res, err := GiveToAgent(give); err != nil || res.Walked != 2 || res.Changed != 0 {
		t.Fatalf("give unreadable = %+v, %v; want it walked and left", res, err)
	}
}

func TestCoverage98RootNet(t *testing.T) {
	ctx := context.Background()
	fn := newFakeNet()
	net := &network{policy: testPolicy(), limit: newCallLimit(0, 0), locks: &keyedLocks{}}
	net.host = fn
	net.ready.Store(true)
	if _, err := net.realize(ctx, &rootdpb.RealizeNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("realize saturated")
	}
	if _, err := net.remove(ctx, &rootdpb.RemoveNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("remove saturated")
	}
	if _, err := net.disableIPv6(ctx, &rootdpb.DisableNetnsIPv6Request{NetnsName: "sb-1"}); err == nil {
		t.Fatal("ipv6 saturated")
	}
	down := &network{policy: testPolicy(), limit: newCallLimit(2, 2), locks: &keyedLocks{},
		open: func(Config) (NetworkHost, error) { return nil, errors.New("down") }}
	if _, err := down.ensureHost(); err == nil {
		t.Fatal("ensure closed")
	}
	if _, err := down.realize(ctx, &rootdpb.RealizeNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("realize closed")
	}
	fn.fail["ensure"] = errors.New("sysctl")
	if _, err := net.ensureHost(); err == nil {
		t.Fatal("ensure host")
	}
	net.limit = newCallLimit(2, 2)
	fn.fail["inspect"] = errors.New("netlink")
	if _, err := net.realize(ctx, &rootdpb.RealizeNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("realize inspect")
	}
	fn.set("x", NetnsState{Exists: true})
	delete(fn.fail, "inspect")
	fn.fail["remove"] = errors.New("busy")
	// A namespace that exists with no sandbox address is cleared before it is built again.
	path, err := net.path("sb-1")
	if err != nil {
		t.Fatal(err)
	}
	fn.set(path, NetnsState{Exists: true})
	if _, err := net.realize(ctx, &rootdpb.RealizeNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("realize clear")
	}
	delete(fn.fail, "remove")
	fn.ipFor["sb-1"] = "not-an-ip"
	if _, err := net.realize(ctx, &rootdpb.RealizeNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("realize address")
	}
	if _, err := net.remove(ctx, &rootdpb.RemoveNetnsRequest{NetnsName: "sb-1", ContainerIp: "nope"}); err == nil {
		t.Fatal("remove address")
	}
	fn.fail["ipv6"] = errors.New("readonly")
	fn.set(path, NetnsState{Exists: true, IPv4: []string{"10.88.0.2"}})
	if _, err := net.disableIPv6(ctx, &rootdpb.DisableNetnsIPv6Request{NetnsName: "sb-1"}); err == nil {
		t.Fatal("ipv6")
	}
	held, err := net.locks.lock(ctx, netnsKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	if _, err := net.realize(short, &rootdpb.RealizeNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("realize lock")
	}
	cancel()
	held()
}

func TestCoverage98RootMoves(t *testing.T) {
	ctx := context.Background()
	out, in := t.TempDir(), t.TempDir()
	ofd, err := unix.Open(out, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifd, err := unix.Open(in, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(ofd); unix.Close(ifd) })
	m := &moveCalls{cfg: MovesConfig{Runsc: "/bin/false", StateRoot: out, MaxBundleBytes: 1 << 20, MaxStaged: 2},
		policy: testPolicy(), locks: &keyedLocks{}, out: ofd, in: ifd, outDir: "", inDir: in,
		run: func(context.Context, string, ...string) ([]byte, error) { return []byte("no"), errors.New("runsc") }}
	if _, err := m.checkpoint(ctx, &rootdpb.CheckpointMoveRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("checkpoint inside")
	}
	idDir := filepath.Join(out, "sb-1")
	if err := os.MkdirAll(idDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(idDir, "checkpoint.img"), []byte("img"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.export(ctx, &rootdpb.ExportMoveRequest{SandboxId: "sb-1"}, func(*rootdpb.MoveChunk) error { return nil }); err == nil {
		t.Fatal("export inside")
	}
	m.outDir = out
	if err := m.export(ctx, &rootdpb.ExportMoveRequest{SandboxId: "sb-1"}, func(*rootdpb.MoveChunk) error { return errors.New("send") }); err == nil {
		t.Fatal("export send")
	}
	if _, err := m.importBundle(ctx, func() (*rootdpb.ImportMoveRequest, error) { return nil, errors.New("stream") }); err == nil {
		t.Fatal("import stream")
	}
	m.inDir = ""
	once := true
	if _, err := m.importBundle(ctx, func() (*rootdpb.ImportMoveRequest, error) {
		if !once {
			return nil, io.EOF
		}
		once = false
		return &rootdpb.ImportMoveRequest{SandboxId: "sb-1"}, nil
	}); err == nil {
		t.Fatal("import inside")
	}
	if err := fileflag.Set(in, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(in, false) })
	m.inDir = in
	if _, err := m.importBundle(ctx, func() (*rootdpb.ImportMoveRequest, error) {
		return &rootdpb.ImportMoveRequest{SandboxId: "sb-2"}, nil
	}); err == nil {
		t.Fatal("import folder")
	}
}

func TestCoverage98RootWasmCommand(t *testing.T) {
	w := newWasmHosts(&WasmHostsConfig{Binary: "/bin/true", UID: 1, GID: 1, SocketDir: t.TempDir(), SocketGID: os.Getgid()},
		rootpolicy.HostWasmWorker, nil, filepath.Join(t.TempDir(), "hosts.log"))
	w.listen = func(string, int) (*os.File, error) { return nil, errors.New("listen") }
	if _, _, err := w.command(context.Background(), "sb-1", &rootdpb.SpawnHostRequest{}); err == nil {
		t.Fatal("listen")
	}
	parent := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.log = filepath.Join(parent, "hosts.log")
	w.listen = func(string, int) (*os.File, error) { return os.CreateTemp(t.TempDir(), "sock") }
	if _, _, err := w.command(context.Background(), "sb-1", &rootdpb.SpawnHostRequest{}); err == nil {
		t.Fatal("log")
	}
}

func TestCoverage98RootToolbox(t *testing.T) {
	cfg := testConfig(t)
	src := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(src, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Files.ToolboxSource = filepath.Join(t.TempDir(), "missing-toolbox")
	f, err := openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	if _, err := f.toolboxPath(); err == nil {
		t.Fatal("missing toolbox")
	}
	cfg.Files.ToolboxSource = src
	f.dirs.ToolboxSource = src
	f.agentUID = 1
	if _, err := f.toolboxPath(); err == nil {
		t.Fatal("toolbox uid")
	}
	f.agentUID = uint32(os.Getuid())
	if err := fileflag.Set(filepath.Dir(cfg.Files.Toolbox), true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(filepath.Dir(cfg.Files.Toolbox), false) })
	if _, err := f.toolboxPath(); err == nil {
		t.Fatal("toolbox copy")
	}
}

func TestCoverage98RootHostsAndRules(t *testing.T) {
	ctx := context.Background()
	k := newFakeHostKernel()
	l := newFakeLauncher()
	locks := &keyedLocks{}
	h := &hostCalls{kernel: k, locks: locks, log: slog.Default(), launcher: map[rootpolicy.HostKind]hostLauncher{
		rootpolicy.HostWasmWorker: l,
	}}
	if _, err := h.prepareHost(ctx, &rootdpb.PrepareHostRequest{Kind: wasmWorker, Id: "sb-1", Firecracker: &rootdpb.FirecrackerHostSpec{}}); err == nil {
		t.Fatal("firecracker spec")
	}
	if _, err := h.listHosts(&rootdpb.ListHostsRequest{Kind: rootdpb.HostKind_HOST_KIND_WORKERD}); err == nil {
		t.Fatal("unserved kind")
	}
	held, err := locks.lock(ctx, hostKey(rootpolicy.HostWasmWorker, "sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	if _, err := h.prepareHost(short, &rootdpb.PrepareHostRequest{Kind: wasmWorker, Id: "sb-1"}); err == nil {
		t.Fatal("prepare lock")
	}
	if _, err := h.spawnHost(short, &rootdpb.SpawnHostRequest{Kind: wasmWorker, Id: "sb-1"}); err == nil {
		t.Fatal("spawn lock")
	}
	if _, err := h.stopHost(short, &rootdpb.StopHostRequest{Kind: wasmWorker, Id: "sb-1"}); err == nil {
		t.Fatal("stop lock")
	}
	if _, err := h.setHostLimits(short, &rootdpb.SetHostLimitsRequest{Kind: wasmWorker, Id: "sb-1", Limits: &rootdpb.HostLimits{Pids: 10}}); err == nil {
		t.Fatal("limits lock")
	}
	cancel()
	held()

	fw, fn, host, fl := cov98FW(0, 0)
	if _, err := fw.sandboxRules(ctx, &rootdpb.SandboxRulesRequest{Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS, ContainerIp: "10.88.0.2"}); err == nil {
		t.Fatal("rules saturated")
	}
	closed := newFirewall(Config{}, &network{policy: testPolicy(), open: func(Config) (NetworkHost, error) { return nil, errors.New("down") }, limit: newCallLimit(2, 2)}, nil, &keyedLocks{}, time.Second)
	if _, err := closed.ensureHost(ctx); err == nil {
		t.Fatal("ensure firewall")
	}
	if _, err := closed.setNodeGuard(ctx, &rootdpb.SetNodeGuardRequest{}); err == nil {
		t.Fatal("guard closed")
	}
	if _, err := closed.setFloor(ctx, &rootdpb.SetEgressFloorRequest{}); err == nil {
		t.Fatal("floor closed")
	}
	if _, err := closed.sandboxRules(ctx, &rootdpb.SandboxRulesRequest{Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS, ContainerIp: "10.88.0.2"}); err == nil {
		t.Fatal("rules closed")
	}

	fw.whole.Firewall.NodePorts = []rootpolicy.NodePort{{Proto: "tcp", Port: 80}}
	fw.net.limit = newCallLimit(2, 2)
	host.fail["guard"] = errors.New("nft")
	if _, err := fw.setNodeGuard(ctx, &rootdpb.SetNodeGuardRequest{Allow: []*rootdpb.NodePort{{Proto: "tcp", Port: 80}}}); err == nil {
		t.Fatal("guard")
	}
	host.fail["floor"] = errors.New("nft")
	if _, err := fw.setFloor(ctx, &rootdpb.SetEgressFloorRequest{Cidrs: []string{"10.0.0.0/8"}}); err == nil {
		t.Fatal("floor")
	}
	fn.leases["10.88.0.2"] = "sb-1"
	fw.budget.total = maxNodePolicyRules
	if _, err := fw.sandboxRules(ctx, &rootdpb.SandboxRulesRequest{Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_APPLY_EGRESS_POLICY, ContainerIp: "10.88.0.2", AllowCidrs: []string{"1.2.3.4/32"}}); err == nil {
		t.Fatal("policy budget")
	}
	held, err = fl.lock(ctx, addrKey("10.88.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 40*time.Millisecond)
	if _, err := fw.sandboxRules(short, &rootdpb.SandboxRulesRequest{Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS, ContainerIp: "10.88.0.2"}); err == nil {
		t.Fatal("rules lock")
	}
	cancel()
	held()

	prep := &rootdpb.PrepareSandboxRequest{ContainerId: "sb-1"}
	unknownReq(t, prep)
	if _, err := (helper{}).prepareSandbox(ctx, prep); err == nil {
		t.Fatal("unknown container")
	}
	cg := &rootdpb.PrepareSandboxRequest{Parts: []string{rootdpb.PartCgroup}}
	unknownReq(t, cg)
	if _, err := (helper{}).prepareSandbox(ctx, cg); err == nil {
		t.Fatal("unknown cgroup")
	}
	rel := &rootdpb.ReleaseSandboxRequest{ContainerId: "sb-1"}
	unknownReq(t, rel)
	if _, err := (helper{}).releaseSandbox(ctx, rel); err == nil {
		t.Fatal("unknown release id")
	}
	bare := &rootdpb.ReleaseSandboxRequest{NetnsName: "sb-1"}
	unknownReq(t, bare)
	if _, err := (helper{}).releaseSandbox(ctx, bare); err == nil {
		t.Fatal("unknown release")
	}
	openFW, _, _, _ := cov98FW(2, 2)
	if _, err := (helper{fw: openFW}).prepareContainer(ctx, &rootdpb.PrepareSandboxRequest{Parts: []string{rootdpb.PartFiles, rootdpb.PartNetns}, ContainerId: "sb-1", Setup: &rootdpb.ContainerSetup{}}); err == nil {
		t.Fatal("mixed parts")
	}
}

type cov98Lister struct{ err error }

func (l cov98Lister) ContainerIDs(context.Context) (map[string]bool, error) {
	if l.err != nil {
		return nil, l.err
	}
	return map[string]bool{}, nil
}

func TestCoverage98RootSweep(t *testing.T) {
	cfg := testConfig(t)
	f, err := openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	if err := os.Mkdir(filepath.Join(cfg.Files.Hosts, "sb-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(cfg.Files.Hosts, "sb-1", "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	s := &Server{files: f, locks: &keyedLocks{}, log: slog.Default()}
	if _, err := s.SweepContainerFiles(context.Background(), cov98Lister{}, -time.Hour); err != nil {
		t.Fatal(err)
	}
	held, err := s.locks.lock(context.Background(), containerKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	if _, err := s.SweepContainerFiles(short, cov98Lister{}, time.Hour); err == nil {
		t.Fatal("sweep lock")
	}
	cancel()
	held()
	unix.Close(f.hosts)
	if _, err := s.SweepContainerFiles(context.Background(), cov98Lister{}, time.Hour); err == nil {
		t.Fatal("sweep ids")
	}
	s.moves = &moveCalls{}
	prev := sweepFirst
	sweepFirst = time.Millisecond
	t.Cleanup(func() { sweepFirst = prev })
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.sweepLoop(ctx, cov98Lister{err: errors.New("list")})
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("sweep loop returned")
	case <-time.After(200 * time.Millisecond):
		stop()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sweep loop did not stop")
	}
}

func TestCoverage98RootGuest(t *testing.T) {
	ctx := context.Background()
	_, fn, host, locks := cov98FW(2, 2)
	net := &network{policy: testPolicy(), limit: newCallLimit(2, 2)}
	net.host = fn
	net.ready.Store(true)
	g := &guestFirewall{firewall: newFirewall(Config{}, net, host, locks, time.Second),
		fc: &FirecrackerHostsConfig{TapBase: "172.16.0.0/20", TapPoolSize: 256}, limit: newCallLimit(0, 0)}
	if _, err := g.rules(ctx, &rootdpb.GuestRulesRequest{GuestIp: "172.16.0.14", Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS}); err == nil {
		t.Fatal("guest saturated")
	}
	g.limit = newCallLimit(2, 2)
	held, err := locks.lock(ctx, guestAddrKey("172.16.0.14"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	if _, err := g.rules(short, &rootdpb.GuestRulesRequest{GuestIp: "172.16.0.14", Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS}); err == nil {
		t.Fatal("guest lock")
	}
	cancel()
	held()

	down := &network{policy: testPolicy(), limit: newCallLimit(2, 2), open: func(Config) (NetworkHost, error) { return nil, errors.New("down") }}
	e := newEgressCalls(Config{}, down, nil, &keyedLocks{})
	if _, err := e.bridgeProbe(ctx, &rootdpb.BridgeProbeRequest{Op: rootdpb.BridgeProbeOp_BRIDGE_PROBE_OP_SETUP, Slot: 1}); err == nil {
		t.Fatal("probe closed")
	}
}

func TestCoverage98RootEdges(t *testing.T) {
	ctx := context.Background()
	w := newWasmHosts(&WasmHostsConfig{SocketDir: filepath.Join(t.TempDir(), "notdir"), UID: 1, GID: 1, ReadyWait: time.Hour},
		rootpolicy.HostWasmWorker, nil, filepath.Join(t.TempDir(), "hosts.log"))
	if err := os.WriteFile(w.cfg.SocketDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.present(); err == nil {
		t.Fatal("present")
	}
	if err := w.teardown("sb-1"); err == nil {
		t.Fatal("teardown")
	}
	r, wp, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = wp.Close()
	cmd := exec.Command("true")
	w.ready.Store(cmd, r)
	short, cancel := context.WithTimeout(ctx, time.Millisecond)
	defer cancel()
	if err := w.started(short, cmd); err == nil {
		t.Fatal("started")
	}

	op := filepath.Join(t.TempDir(), "op.yaml")
	if err := os.WriteFile(op, []byte("version: 1\ndeny_cidrs: [203.0.113.0/24]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fence := &wasmFence{cfg: &WasmHostsConfig{UID: 1, OperatorFile: op}, readResolv: func() ([]byte, error) {
		return []byte("nameserver 1.1.1.1\n"), nil
	}}
	if _, err := fence.spec(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(egresspolicy.FloorFileEnv, filepath.Join(t.TempDir(), "no-floor"))
	if _, err := fence.spec(); err == nil {
		t.Fatal("floor file")
	}

	down := &network{policy: testPolicy(), open: func(Config) (NetworkHost, error) { return nil, errors.New("down") }}
	if _, err := (&Server{net: down}).NetnsBound(ctx, "sb-1", ""); err == nil {
		t.Fatal("netns bound")
	}

	tmp := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(tmp, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	if _, err := resolveImageUser(ctx, UserFiles{}, "root"); err == nil {
		t.Fatal("image user tmp")
	}
	t.Setenv("TMPDIR", t.TempDir())

	out := t.TempDir()
	ofd, err := unix.Open(out, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(ofd) })
	m := &moveCalls{locks: &keyedLocks{}, out: ofd, in: ofd, policy: testPolicy()}
	if _, err := m.drop(ctx, &rootdpb.DropMoveRequest{SandboxId: "sb-1", Sides: []rootdpb.MoveSide{9}}); err == nil {
		t.Fatal("drop side")
	}
	held, err := m.locks.lock(ctx, moveKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	locked, stop := context.WithTimeout(ctx, 40*time.Millisecond)
	if _, err := m.drop(locked, &rootdpb.DropMoveRequest{SandboxId: "sb-1", Sides: []rootdpb.MoveSide{rootdpb.MoveSide_MOVE_SIDE_OUT}}); err == nil {
		t.Fatal("drop lock")
	}
	stop()
	held()
	stuck := filepath.Join(out, "sb-2")
	if err := os.Mkdir(stuck, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(stuck, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(keep, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(keep, false) })
	if _, err := m.drop(ctx, &rootdpb.DropMoveRequest{SandboxId: "sb-2", Sides: []rootdpb.MoveSide{rootdpb.MoveSide_MOVE_SIDE_OUT}}); err == nil {
		t.Fatal("drop busy")
	}

	root := t.TempDir()
	if err := fileflag.Set(root, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(root, false) })
	if err := (cgroupHostKernel{root: root}).EnsureGroup("g"); err == nil {
		t.Fatal("cgroup mkdir")
	}
	live := t.TempDir()
	if err := os.MkdirAll(filepath.Join(live, "g", "cgroup.procs"), 0o755); err != nil {
		t.Fatal(err)
	}
	prevWait := hostKillWait
	hostKillWait = time.Millisecond
	t.Cleanup(func() { hostKillWait = prevWait })
	if err := (cgroupHostKernel{root: live}).Kill(ctx, "g"); err == nil {
		t.Fatal("cgroup kill")
	}
}

func TestCoverage98RootLocks(t *testing.T) {
	ctx := context.Background()
	fw, fn, _, locks := cov98FW(2, 2)
	held, err := locks.lock(ctx, fw.key+"firewall")
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := fw.ensureHost(short); err == nil {
		t.Fatal("ensure lock")
	}
	cancel()
	held()

	fw.whole.Firewall.NodePorts = []rootpolicy.NodePort{{Proto: "tcp", Port: 80}}
	held, err = locks.lock(ctx, fw.key+"node-guard")
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := fw.setNodeGuard(short, &rootdpb.SetNodeGuardRequest{Allow: []*rootdpb.NodePort{{Proto: "tcp", Port: 80}}}); err == nil {
		t.Fatal("guard lock")
	}
	cancel()
	held()
	held, err = locks.lock(ctx, fw.key+"floor")
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := fw.setFloor(short, &rootdpb.SetEgressFloorRequest{Cidrs: []string{"10.0.0.0/8"}}); err == nil {
		t.Fatal("floor lock")
	}
	cancel()
	held()
	if _, err := fw.sandboxRules(ctx, &rootdpb.SandboxRulesRequest{Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS, ContainerIp: "10.88.0.8"}); err == nil {
		t.Fatal("unleased")
	}
	fn.fail["lease"] = errors.New("lease")
	if _, err := fw.sandboxRules(ctx, &rootdpb.SandboxRulesRequest{Op: rootdpb.SandboxRulesOp_SANDBOX_RULES_OP_BLOCK_EGRESS, ContainerIp: "10.88.0.8"}); err == nil {
		t.Fatal("leaseholder")
	}
	held, err = locks.lock(ctx, addrKey("10.88.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := fw.release(short, &rootdpb.ReleaseSandboxRequest{NetnsName: "sb-1", ContainerIp: "10.88.0.2", Parts: []string{rootdpb.PartFirewall}}); err == nil {
		t.Fatal("release addr")
	}
	cancel()
	held()

	down := &network{policy: testPolicy(), limit: newCallLimit(2, 2), locks: &keyedLocks{}, open: func(Config) (NetworkHost, error) { return nil, errors.New("down") }}
	if _, err := down.remove(ctx, &rootdpb.RemoveNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("remove closed")
	}
	if _, err := down.disableIPv6(ctx, &rootdpb.DisableNetnsIPv6Request{NetnsName: "sb-1"}); err == nil {
		t.Fatal("ipv6 closed")
	}
	if _, err := down.addrs(ctx, &rootdpb.NetnsAddrsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("addrs closed")
	}
	live := fw.net
	live.locks = locks
	held, err = live.locks.lock(ctx, netnsKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := live.remove(short, &rootdpb.RemoveNetnsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("remove lock")
	}
	if _, err := live.disableIPv6(short, &rootdpb.DisableNetnsIPv6Request{NetnsName: "sb-1"}); err == nil {
		t.Fatal("ipv6 lock")
	}
	if _, err := live.addrs(short, &rootdpb.NetnsAddrsRequest{NetnsName: "sb-1"}); err == nil {
		t.Fatal("addrs lock")
	}
	cancel()
	held()

	ports := &hostPortCalls{net: down, bounds: rootpolicy.HostPortBounds{RangeStart: 22000, RangeEnd: 23000, RedirectPort: 21215}, locks: &keyedLocks{}}
	if _, err := ports.hostPort(ctx, &rootdpb.HostPortRequest{Op: rootdpb.HostPortOp_HOST_PORT_OP_RECONCILE}); err == nil {
		t.Fatal("ports closed")
	}
	ports.net = live
	ports.host = &fakeHostPorts{}
	held, err = ports.locks.lock(ctx, hostPortsKey)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := ports.hostPort(short, &rootdpb.HostPortRequest{Op: rootdpb.HostPortOp_HOST_PORT_OP_RECONCILE}); err == nil {
		t.Fatal("ports lock")
	}
	cancel()
	held()

	e := newEgressCalls(Config{}, live, nil, &keyedLocks{})
	held, err = e.locks.lock(ctx, probeKey(1))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := e.bridgeProbe(short, &rootdpb.BridgeProbeRequest{Op: rootdpb.BridgeProbeOp_BRIDGE_PROBE_OP_CLOSE, Slot: 1}); err == nil {
		t.Fatal("probe lock")
	}
	cancel()
	held()

	cfg := testConfig(t)
	files, err := openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	cl := &keyedLocks{}
	box := helper{files: files, locks: cl}
	held, err = cl.lock(ctx, containerKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := box.releaseContainer(short, &rootdpb.ReleaseSandboxRequest{Parts: []string{rootdpb.PartFiles}, ContainerId: "sb-1"}); err == nil {
		t.Fatal("files lock")
	}
	cancel()
	held()
	dir := filepath.Join(cfg.Files.Hosts, "sb-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(dir, "stuck")
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if _, err := box.releaseContainer(ctx, &rootdpb.ReleaseSandboxRequest{Parts: []string{rootdpb.PartFiles}, ContainerId: "sb-1"}); err == nil {
		t.Fatal("files busy")
	}
}

func TestCoverage98RootMore(t *testing.T) {
	ctx := context.Background()
	stubHost(t, 8192, nil)
	if _, err := ConfigFromEnv(cov98Env(map[string]string{"SB_ENABLE_WASM": "true", "SB_WASM_WORKER_UID": "61001"})); err == nil || !strings.Contains(err.Error(), "V8 jail") {
		t.Fatal(err)
	}
	fn := newFakeNet()
	net := &network{}
	net.host = fn
	if _, err := net.opened(); err != nil {
		t.Fatal(err)
	}
	fw, _, host, _ := cov98FW(2, 2)
	fw.ready.Store(false)
	fw.host = host
	if _, _, err := fw.opened(); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig(t)
	asFile := filepath.Join(t.TempDir(), "imageroot")
	if err := os.WriteFile(asFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Files.ImageRoot = asFile
	if _, err := openFiles(cfg); err == nil {
		t.Fatal("image root")
	}
	cfg = testConfig(t)
	files, err := openFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	// A folder where the FIFO goes: the rename onto it fails (EISDIR). Not
	// a fifoDir that is a file: Linux makes the FIFO through the folder's
	// handle, and never looks at fifoDir.
	if err := os.MkdirAll(filepath.Join(files.fifoDir, "sb-1", stdoutFIFO), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := files.ensureTaskFIFOs(&rootdpb.EnsureTaskFIFOsRequest{ContainerId: "sb-1"}); err == nil || !strings.Contains(err.Error(), "FIFO") {
		t.Fatalf("FIFO over a folder = %v", err)
	}
	// The failures below are made with a file where a folder must be, or
	// a folder where a file must be: they fail on every OS and for root
	// too. An immutable flag would need chflags (macOS only) or chattr +i
	// (Linux, root only).
	notDir, err := os.Open(asFile)
	if err != nil {
		t.Fatal(err)
	}
	defer notDir.Close()
	if err := files.writeFile(int(notDir.Fd()), "ca.pem", []byte("x"), 0o644); err == nil {
		t.Fatal("write in a file")
	}
	keep := filepath.Join(cfg.Files.Hosts, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// keep/x is not a folder (ENOTDIR), so its name alone goes, and that
	// unlink fails with ENOTDIR too.
	if err := removeFolder(files.hosts, "keep/x"); err == nil {
		t.Fatal("unlink")
	}

	live := t.TempDir()
	group := filepath.Join(live, "g")
	if err := os.Mkdir(group, 0o755); err != nil {
		t.Fatal(err)
	}
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	if err := os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.Itoa(child.Process.Pid)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := hostKillWait
	hostKillWait = -time.Second
	t.Cleanup(func() { hostKillWait = prev })
	if err := (cgroupHostKernel{root: live}).Kill(ctx, "g"); err == nil {
		t.Fatal("kill pid")
	}

	ca := testCert(t, true)
	got, err := files.ensureHostFiles(&rootdpb.EnsureHostFilesRequest{ContainerId: "sb-ca", Hostname: "box", EgressCaDer: ca.Raw})
	if err != nil {
		t.Fatal(err)
	}
	// A folder where the CA was: a new CA cannot be renamed onto it, and it
	// cannot be unlinked as a file.
	if err := os.Remove(got.GetEgressCaPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(got.GetEgressCaPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := files.ensureHostFiles(&rootdpb.EnsureHostFilesRequest{ContainerId: "sb-ca", Hostname: "box", EgressCaDer: testCert(t, true).Raw}); err == nil {
		t.Fatal("ca write")
	}
	if _, err := files.ensureHostFiles(&rootdpb.EnsureHostFilesRequest{ContainerId: "sb-ca", Hostname: "box"}); err == nil {
		t.Fatal("ca unlink")
	}

	wdir := shortDir(t)
	built := newHostCalls(Config{Hosts: HostsConfig{Wasm: testWasmHostsConfig(t, wdir), LogPath: filepath.Join(wdir, "h.log"), CgroupParent: "aerolvm"}},
		Options{CgroupRoot: wdir}, &keyedLocks{}, slog.Default())
	if built == nil || built.fence == nil {
		t.Fatal("host calls")
	}
	t.Cleanup(built.close)

	k := newFakeHostKernel()
	groupName := rootpolicy.HostGroup(rootpolicy.HostWasmWorker, "sb-1")
	k.groups[groupName] = []int{123}
	k.ticks[123] = 1
	hc := &hostCalls{kernel: k, locks: &keyedLocks{}, log: slog.Default(), launcher: map[rootpolicy.HostKind]hostLauncher{
		rootpolicy.HostWasmWorker: newFakeLauncher(),
	}}
	root := filepath.Join(wdir, "m")
	if err := os.MkdirAll(filepath.Join(root, "sb-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	point := filepath.Join(root, "sb-1", "0")
	c := &wasmMountCalls{
		mounts:  &mountCalls{locks: &keyedLocks{}, mgr: &fakeMounts{binds: []mounts.ContainerBind{{HostPath: point}}}},
		hosts:   hc,
		root:    root,
		sockets: wdir,
		log:     slog.Default(),
		openPoint: func(string, string, int) (*os.File, error) {
			return nil, errors.New("open")
		},
		lend: func(context.Context, string, string, []string, []*os.File) error {
			return errors.New("lend")
		},
	}
	greq := &rootdpb.GrantWasmMountsRequest{SandboxId: "sb-1", Kind: wasmWorker, HostId: "sb-1"}
	k.fail["Procs"] = errors.New("procs")
	if _, err := c.grant(ctx, greq); err == nil {
		t.Fatal("grant procs")
	}
	delete(k.fail, "Procs")
	delete(k.ticks, 123)
	if _, err := c.grant(ctx, greq); err == nil {
		t.Fatal("grant idle")
	}
	k.ticks[123] = 1
	if _, err := c.grant(ctx, greq); err == nil {
		t.Fatal("grant open")
	}
	c.mounts.mgr.(*fakeMounts).binds = []mounts.ContainerBind{{HostPath: filepath.Join(root, "sb-1", "nope")}}
	if _, err := c.grant(ctx, greq); err == nil {
		t.Fatal("grant index")
	}
	c.mounts.mgr.(*fakeMounts).binds = []mounts.ContainerBind{{HostPath: point}}
	c.openPoint = func(string, string, int) (*os.File, error) { return os.CreateTemp(t.TempDir(), "pt") }
	if _, err := c.grant(ctx, greq); err == nil {
		t.Fatal("grant lend")
	}
	held, err := c.mounts.locks.lock(ctx, mountKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := c.grant(short, greq); err == nil {
		t.Fatal("grant lock")
	}
	cancel()
	held()

	lim := &rootdpb.SetHostLimitsRequest{Kind: wasmWorker, Id: "sb-1", Limits: &rootdpb.HostLimits{Pids: 10}}
	k.fail["Procs"] = errors.New("procs")
	if _, err := hc.setHostLimits(ctx, lim); err == nil {
		t.Fatal("limits procs")
	}
	delete(k.fail, "Procs")
	delete(k.ticks, 123)
	if _, err := hc.setHostLimits(ctx, lim); err == nil {
		t.Fatal("limits idle")
	}
	k.ticks[123] = 1
	k.fail["SetLimits"] = errors.New("limits")
	if _, err := hc.setHostLimits(ctx, lim); err == nil {
		t.Fatal("set limits")
	}
}

func TestCoverage98RootGrant(t *testing.T) {
	r, loans, _, _ := wasmMountsRig(t)
	loans.err = errors.New("connection refused")
	if _, err := rootdpb.NewRootHelperClient(r.conn).GrantWasmMounts(context.Background(),
		&rootdpb.GrantWasmMountsRequest{SandboxId: "sb-1", Kind: wasmWorker, HostId: "sb-1"}); err == nil {
		t.Fatal("grant")
	}
}

// cov98Iso makes NAT succeed and the guests' isolation chain fail, which
// is the only way ensureNetwork reports the isolation error on its own.
type cov98Iso struct{ *fakeTables }

func (cov98Iso) ChainExists(string, string) (bool, error) {
	return false, errors.New("chain")
}

// cov98IsoLater lets the first isolation check pass and fails the one the
// refresh goroutine runs.
type cov98IsoLater struct {
	*fakeTables
	n int
}

func (f *cov98IsoLater) ChainExists(string, string) (bool, error) {
	f.n++
	if f.n > 1 {
		return false, errors.New("chain")
	}
	return true, nil
}

func TestCoverage98RootReach(t *testing.T) {
	ctx := context.Background()
	fn := newFakeNet()
	if _, err := address(fn, "not-an-ip", true, ""); err == nil {
		t.Fatal("address")
	}

	cfg := testConfig(t)
	root, cred, cache := t.TempDir(), t.TempDir(), t.TempDir()
	cfg.Policy.MountsRoot = root
	cfg.Mounts = &MountsConfig{Root: root, CredDir: cred, CacheDir: cache, UID: 1, GID: 1, WaitTimeout: time.Second}
	cfg.Hosts.Workerd = &WorkerdHostsConfig{}
	if err := cfg.Mounts.validate(cfg); err != nil {
		t.Fatal(err)
	}
	fc := testFirecrackerConfig(t)
	fc.Kernel = "relative"
	if err := (HostsConfig{Firecracker: fc, LogPath: "/var/log/aerolvm-hosts.log"}).validate(); err == nil {
		t.Fatal("fc validate")
	}

	tables := &cov98Iso{fakeTables: &fakeTables{}}
	badNet := &tapCalls{cfg: fc, dev: &fakeTaps{}, locks: &keyedLocks{}, log: slog.Default(), reTick: time.Millisecond,
		sysctls: func() error { return nil },
		ipt:     func() (taphost.IsolationBackend, error) { return tables, nil }}
	fc.Kernel = "/usr/local/bin/vmlinux"
	if _, err := badNet.ensureTap(ctx, &rootdpb.EnsureTapRequest{Name: "fctap0"}); err == nil {
		t.Fatal("isolation")
	}
	later := &cov98IsoLater{fakeTables: &fakeTables{}}
	live := &tapCalls{cfg: testFirecrackerConfig(t), dev: &fakeTaps{}, locks: &keyedLocks{}, log: slog.Default(), reTick: 20 * time.Millisecond,
		sysctls: func() error { return nil },
		ipt:     func() (taphost.IsolationBackend, error) { return later, nil }}
	if _, err := live.ensureTap(ctx, &rootdpb.EnsureTapRequest{Name: "fctap0"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(live.close)
	time.Sleep(40 * time.Millisecond)
	live.close()
	held, err := live.locks.lock(ctx, "tap/fctap0")
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := live.ensureTap(short, &rootdpb.EnsureTapRequest{Name: "fctap0"}); err == nil {
		t.Fatal("tap lock")
	}
	if _, err := live.removeTap(short, &rootdpb.RemoveTapRequest{Name: "fctap0"}); err == nil {
		t.Fatal("remove tap")
	}
	cancel()
	held()

	files, err := openFiles(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	if _, err := files.checkSetup(nil); err == nil {
		t.Fatal("setup nil")
	}
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "tb"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	files.dirs.ToolboxSource = filepath.Join(srcDir, "missing")
	if _, err := files.toolboxPath(); err == nil {
		t.Fatal("toolbox missing")
	}
	files.dirs.ToolboxSource = filepath.Join(srcDir, "tb")
	files.agentUID = 1
	if _, err := files.toolboxPath(); err == nil {
		t.Fatal("toolbox uid")
	}
	files.agentUID = uint32(os.Getuid())
	tbDir := filepath.Dir(files.dirs.Toolbox)
	if err := os.MkdirAll(tbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(tbDir, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(tbDir, false) })
	if _, err := files.setup("sb-1", setupPlan{toolbox: true}); err == nil {
		t.Fatal("toolbox copy")
	}
	_ = fileflag.Set(tbDir, false)
	hostsDir := files.dirs.Hosts
	if err := fileflag.Set(hostsDir, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(hostsDir, false) })
	if _, err := files.setup("sb-1", setupPlan{naming: &rootdpb.EnsureHostFilesRequest{Hostname: "box"}}); err == nil {
		t.Fatal("naming")
	}
	_ = fileflag.Set(hostsDir, false)
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := os.WriteFile(fifo, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	files.fifoDir = fifo
	if _, err := files.setup("sb-1", setupPlan{fifos: true}); err == nil {
		t.Fatal("fifos")
	}
	if err := fileflag.Set(files.dirs.Runsc, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(files.dirs.Runsc, false) })
	if _, err := files.setup("sb-1", setupPlan{runsc: rootdpb.RunscConfig_RUNSC_CONFIG_DEFAULT}); err == nil {
		t.Fatal("runsc")
	}
	_ = fileflag.Set(files.dirs.Runsc, false)
	locks := &keyedLocks{}
	box := helper{files: files, locks: locks}
	held, err = locks.lock(ctx, containerKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := box.prepareContainer(short, &rootdpb.PrepareSandboxRequest{Parts: []string{rootdpb.PartFiles}, ContainerId: "sb-1",
		Setup: &rootdpb.ContainerSetup{Naming: &rootdpb.HostNaming{Hostname: "box"}}}); err == nil {
		t.Fatal("prepare lock")
	}
	cancel()
	held()
	rel := &rootdpb.ReleaseSandboxRequest{Parts: []string{rootdpb.PartFiles}, ContainerId: "sb-1"}
	unknownReq(t, rel)
	if _, err := box.releaseContainer(ctx, rel); err == nil {
		t.Fatal("release unknown")
	}

	out := t.TempDir()
	ofd, err := unix.Open(out, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(ofd) })
	moves := &moveCalls{locks: &keyedLocks{}, out: ofd, in: ofd, outDir: out, inDir: out, policy: testPolicy(), cfg: MovesConfig{MaxBundleBytes: 1 << 20, MaxStaged: 4}}
	if err := os.MkdirAll(filepath.Join(out, "sb-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "sb-1", "checkpoint.img"), []byte("img"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := moves.export(ctx, &rootdpb.ExportMoveRequest{SandboxId: "sb-1"}, func(*rootdpb.MoveChunk) error { return errors.New("send") }); err == nil {
		t.Fatal("export send")
	}
	held, err = moves.locks.lock(ctx, moveKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := moves.importBundle(short, func() (*rootdpb.ImportMoveRequest, error) {
		return &rootdpb.ImportMoveRequest{SandboxId: "sb-1"}, nil
	}); err == nil {
		t.Fatal("import lock")
	}
	cancel()
	held()
	if err := (&importReader{recv: func() (*rootdpb.ImportMoveRequest, error) { return nil, errors.New("stream") }}).next(); err == nil {
		t.Fatal("import next")
	}
	closed := &moveCalls{locks: &keyedLocks{}, out: -1, in: -1}
	closed.sweep(ctx, nil, time.Minute)
	held, err = moves.locks.lock(ctx, moveKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	moves.sweep(short, map[string]bool{}, -time.Hour)
	cancel()
	held()

	k := newFakeHostKernel()
	hc := &hostCalls{kernel: k, locks: &keyedLocks{}, log: slog.Default()}
	if _, err := hc.setHostLimits(ctx, &rootdpb.SetHostLimitsRequest{Kind: rootdpb.HostKind_HOST_KIND_WORKERD, Id: "sb-1"}); err == nil {
		t.Fatal("limits kind")
	}
	freq := &rootdpb.FirecrackerFilesRequest{Id: "sb-1", Names: []string{rootpolicy.FirecrackerRootfs}}
	held, err = hc.locks.lock(ctx, hostKey(rootpolicy.HostFirecracker, "sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, _, err := hc.firecrackerFiles(short, freq, rootpolicy.CheckFirecrackerShare); err == nil {
		t.Fatal("fc files lock")
	}
	cancel()
	held()
	k.fail["Procs"] = errors.New("procs")
	if _, _, err := hc.firecrackerFiles(ctx, freq, rootpolicy.CheckFirecrackerShare); err == nil {
		t.Fatal("fc files procs")
	}

	base := tinyBase(t)
	fcc := testFirecrackerConfig(t)
	fcc.ChrootBase = base
	fh := newFirecrackerHosts(fcc, filepath.Join(base, "h.log"), os.Getgid())
	_, rootPath, _, err := fh.jail("sb")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rootPath, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(rootPath, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(keep, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(keep, false) })
	if _, _, err := fh.command(ctx, "sb", nil); err == nil || strings.Contains(err.Error(), "has no jail") {
		t.Fatal(err)
	}
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	if err := fh.started(ctx, child); err == nil {
		t.Fatal("started")
	}
	if _, err := fh.makeFilesystem(ctx, &rootdpb.MakeFilesystemRequest{Id: "no-such-id", Name: rootpolicy.FirecrackerRootfs}); err == nil {
		t.Fatal("mkfs")
	}

	asFile := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(asFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := (&sandboxCgroups{root: asFile}).markWhole(ctx, "g"); err == nil {
		t.Fatal("cgroup")
	}
	if _, err := listenHostSocket(filepath.Join(t.TempDir(), "gone", "h.sock"), os.Getgid()); err == nil {
		t.Fatal("listen")
	}

	wdir := shortDir(t)
	wf := newWasmFence(testWasmHostsConfig(t, wdir), &memWorkerFence{}, slog.Default())
	t.Cleanup(wf.close)
	op := filepath.Join(wdir, "op.yaml")
	if err := os.WriteFile(op, []byte("version: 1\nupstream_proxy:\n  url: http://proxy.example:8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	floor := filepath.Join(wdir, "floor")
	if err := os.WriteFile(floor, []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wf.cfg.OperatorFile = op
	t.Setenv(egresspolicy.FloorFileEnv, floor)
	if _, err := wf.spec(); err != nil {
		t.Fatal(err)
	}

	block := make(chan struct{})
	fe := &fakeEgress{block: block}
	e := &egressCalls{host: fe, matches: newCallLimit(2, 2)}
	gone, stop := context.WithCancel(ctx)
	go func() {
		time.Sleep(20 * time.Millisecond)
		stop()
	}()
	if _, _, err := e.boundedMatch(gone, rootpolicy.ProcessMatch{PID: 1}); err == nil {
		t.Fatal("match")
	}
	close(block)
	req := &rootdpb.MatchProcessRequest{Pid: 1, Local: "10.88.0.5:1", Remote: "1.2.3.4:443", Paths: []string{"/bin/sh"}}
	unknownReq(t, req)
	if _, err := e.matchProcess(ctx, req); err == nil {
		t.Fatal("match unknown")
	}

	mc := &mountCalls{mgr: &fakeMounts{}, locks: &keyedLocks{}, limit: newCallLimit(0, 0), log: slog.Default()}
	mreq := &rootdpb.MountExternalRequest{SandboxId: "sb-1", Mode: rootdpb.MountExternalMode_MOUNT_EXTERNAL_MODE_CREATE, Mounts: goodWireMounts()}
	if _, err := mc.mountExternal(ctx, mreq); err == nil {
		t.Fatal("mount limit")
	}
	mc.limit = newCallLimit(2, 2)
	held, err = mc.locks.lock(ctx, mountKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := mc.mountExternal(short, mreq); err == nil {
		t.Fatal("mount lock")
	}
	if _, err := mc.unmountExternal(short, &rootdpb.UnmountExternalRequest{SandboxId: "sb-1"}); err == nil {
		t.Fatal("unmount lock")
	}
	cancel()
	held()

	rc := &reclaimCalls{cfg: ReclaimConfig{Export: rootpolicy.NFSExport{Server: "10.0.0.9", Export: "/exports/vols"}}, locks: &keyedLocks{}, log: slog.Default()}
	const vol = "10.0.0.9:/exports/vols/t-0123/data"
	held, err = rc.locks.lock(ctx, "reclaim/"+vol)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := rc.reclaim(short, &rootdpb.ReclaimVolumeRequest{Source: vol}); err == nil {
		t.Fatal("reclaim lock")
	}
	cancel()
	held()

	k2 := newFakeHostKernel()
	k2.groups[rootpolicy.HostGroup(rootpolicy.HostWasmWorker, "sb-1")] = []int{7}
	k2.ticks[7] = 1
	grantHost := &hostCalls{kernel: k2, locks: &keyedLocks{}, log: slog.Default(), launcher: map[rootpolicy.HostKind]hostLauncher{
		rootpolicy.HostWasmWorker: newFakeLauncher(),
	}}
	wc := &wasmMountCalls{mounts: &mountCalls{locks: &keyedLocks{}, mgr: &fakeMounts{}}, hosts: grantHost, root: wdir, sockets: "/", log: slog.Default(),
		openPoint: func(string, string, int) (*os.File, error) { return nil, errors.New("open") },
		lend:      func(context.Context, string, string, []string, []*os.File) error { return nil }}
	if _, err := wc.grant(ctx, &rootdpb.GrantWasmMountsRequest{SandboxId: "sb-1", Kind: wasmWorker, HostId: "sb-1"}); err == nil {
		t.Fatal("socket dir")
	}

	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "99", "cgroup"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (&sandboxCgroups{proc: proc}).markProcess("99", "group", "100"); err == nil {
		t.Fatal("mark process")
	}

	vf, _ := newTestFirecracker(t)
	if _, err := vf.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	jailRoot := filepath.Join(vf.cfg.ChrootBase, "firecracker", "sb-1", "root")
	if err := os.WriteFile(filepath.Join(jailRoot, firecrackerAPISocket), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := vf.prepare("sb-1", true, &rootdpb.PrepareHostRequest{}); err == nil {
		t.Fatal("socket file")
	}
	vf.cfg.AgentUID = math.MaxUint32
	if _, err := vf.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err == nil {
		t.Fatal("agent uid")
	}

	sf, _ := newTestFirecracker(t)
	if _, err := sf.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	sroot := filepath.Join(sf.cfg.ChrootBase, "firecracker", "sb-1", "root")
	sstage := filepath.Join(sf.cfg.ChrootBase, "firecracker", "sb-1", "stage")
	if err := os.WriteFile(filepath.Join(sstage, rootpolicy.FirecrackerRootfs), []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(sroot, rootpolicy.FirecrackerRootfs)
	if err := os.WriteFile(stuck, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	sf.cfg.AgentUID = uint32(os.Getuid())
	if err := sf.share("sb-1", []string{rootpolicy.FirecrackerRootfs}); err == nil {
		t.Fatal("share unlink")
	}

	hf := testFirecrackerConfig(t)
	hf.ChrootBase = tinyBase(t)
	hf.UID = os.Getuid()
	real := newFirecrackerHosts(hf, filepath.Join(hf.ChrootBase, "h.log"), 1)
	_, handRoot, _, err := real.jail("sb-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(handRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(handRoot, rootpolicy.FirecrackerRootfs), []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := real.handOut("sb-1", []string{rootpolicy.FirecrackerRootfs}); err == nil {
		t.Fatal("hand out")
	}
	owner := newFakeHostKernel()
	owner.groups[rootpolicy.HostGroup(rootpolicy.HostFirecracker, "sb-1")] = []int{os.Getpid()}
	owner.ticks[os.Getpid()] = 1
	calls := &hostCalls{kernel: owner, locks: &keyedLocks{}, log: slog.Default(), launcher: map[rootpolicy.HostKind]hostLauncher{
		rootpolicy.HostFirecracker: real,
	}}
	if _, err := calls.shareFirecrackerFiles(ctx, &rootdpb.FirecrackerFilesRequest{Id: "sb-1", Names: []string{rootpolicy.FirecrackerRootfs}}); err == nil {
		t.Fatal("share running")
	}
	delete(owner.groups, rootpolicy.HostGroup(rootpolicy.HostFirecracker, "sb-1"))
	if _, err := calls.shareFirecrackerFiles(ctx, &rootdpb.FirecrackerFilesRequest{Id: "sb-1", Names: []string{rootpolicy.FirecrackerRootfs}}); err == nil {
		t.Fatal("share idle")
	}
	if _, err := calls.handOutFirecrackerFiles(ctx, &rootdpb.FirecrackerFilesRequest{Id: "sb-1", Names: []string{rootpolicy.FirecrackerRootfs}}); err == nil {
		t.Fatal("hand out call")
	}

	started, _ := newTestFirecracker(t)
	if _, err := started.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(started.cfg.ChrootBase, "firecracker", "sb-1", "root", firecrackerAPISocket)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	started.cfg.AgentUID = math.MaxUint32
	started.cfg.SocketWait = time.Second
	vm := exec.Command("sleep", "30", "--id", "sb-1")
	if err := vm.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vm.Process.Kill(); _ = vm.Wait() })
	if err := started.started(ctx, vm); err == nil {
		t.Fatal("started socket")
	}

	baseFile := filepath.Join(t.TempDir(), "chroot-file")
	if err := os.WriteFile(baseFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	mk := testFirecrackerConfig(t)
	mk.ChrootBase = baseFile
	if _, err := newFirecrackerHosts(mk, filepath.Join(t.TempDir(), "h.log"), os.Getgid()).makeFilesystem(ctx, &rootdpb.MakeFilesystemRequest{Id: "sb-1", Name: rootpolicy.FirecrackerRootfs}); err == nil {
		t.Fatal("mkfs jail")
	}

	bundleDir := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "checkpoint.img"), []byte("img"), 0o644); err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	if err := movebundle.WriteDir(ctx, &raw, bundleDir, "sb-9"); err != nil {
		t.Fatal(err)
	}
	heldDir := filepath.Join(out, "sb-9")
	if err := os.Mkdir(heldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	frozen := filepath.Join(heldDir, "keep")
	if err := os.WriteFile(frozen, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(frozen, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(frozen, false) })
	sent := false
	if _, err := moves.importBundle(ctx, func() (*rootdpb.ImportMoveRequest, error) {
		if sent {
			return nil, io.EOF
		}
		sent = true
		return &rootdpb.ImportMoveRequest{SandboxId: "sb-9", Data: raw.Bytes()}, nil
	}); err == nil || !strings.Contains(err.Error(), "clear") {
		t.Fatal(err)
	}

	if err := (&importReader{buf: []byte{1}}).rest(); err == nil {
		t.Fatal("import rest")
	}
	big := filepath.Join(out, "sb-big")
	if err := os.Mkdir(big, 0o755); err != nil {
		t.Fatal(err)
	}
	img, err := os.Create(filepath.Join(big, "checkpoint.img"))
	if err != nil {
		t.Fatal(err)
	}
	if err := img.Truncate(int64(moveChunk) + 1); err != nil {
		t.Fatal(err)
	}
	img.Close()
	if err := moves.export(ctx, &rootdpb.ExportMoveRequest{SandboxId: "sb-big"}, func(*rootdpb.MoveChunk) error { return errors.New("send") }); err == nil {
		t.Fatal("export chunk")
	}

	cg := &sandboxCgroups{parent: "/aerolvm", locks: &keyedLocks{}}
	cg.selfOnce.Do(func() { cg.self = "/helper" })
	held, err = cg.locks.lock(ctx, containerKey("sb-1"))
	if err != nil {
		t.Fatal(err)
	}
	short, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
	if _, err := cg.prepare(short, &rootdpb.PrepareSandboxRequest{Cgroup: &rootdpb.SandboxCgroup{ContainerId: "sb-1"}}); err == nil {
		t.Fatal("cgroup lock")
	}
	cancel()
	held()

	q := &containerCalls{policy: testPolicy(), snaps: newFakeSnapshots(), quota: &cov98LimitQuota{}, ready: quotaReady{}}
	if err := q.diskQuota(ctx, "sb-1", 1<<30); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatal(err)
	}
	q.readImageFiles = func(string, string, []string) (UserFiles, error) { return UserFiles{}, errors.New("unreadable") }
	if _, err := q.imageUser(ctx, "sb-1", "root"); err == nil || !strings.Contains(err.Error(), "read the image") {
		t.Fatal(err)
	}

	if err := os.MkdirAll(files.dirs.AgentReady, 0o755); err != nil {
		t.Fatal(err)
	}
	agentSock := filepath.Join(files.dirs.AgentReady, "sb-1.sock")
	uln, err := net.Listen("unix", agentSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uln.Close() })
	readyDir := filepath.Join(files.dirs.Ready, "sb-1")
	if err := os.MkdirAll(readyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	parked := filepath.Join(readyDir, rootpolicy.ParkSocketFile)
	if err := os.WriteFile(parked, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(parked, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(parked, false) })
	files.agentUID = uint32(os.Getuid())
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-1"}); err == nil {
		t.Fatal("ready rename")
	}

	bare := testFirecrackerConfig(t)
	bare.ChrootBase = "/"
	if err := newFirecrackerHosts(bare, "/var/log/h.log", os.Getgid()).handOut("sb-1", []string{rootpolicy.FirecrackerRootfs}); err == nil {
		t.Fatal("hand jail")
	}
	tbase := tinyBase(t)
	if err := os.WriteFile(filepath.Join(tbase, "firecracker"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	torn := testFirecrackerConfig(t)
	torn.ChrootBase = tbase
	if err := newFirecrackerHosts(torn, filepath.Join(tbase, "h.log"), os.Getgid()).teardown("sb-1"); err == nil {
		t.Fatal("teardown")
	}

	okFC, _ := newTestFirecracker(t)
	if _, err := okFC.prepare("sb-1", false, &rootdpb.PrepareHostRequest{}); err != nil {
		t.Fatal(err)
	}
	api := filepath.Join(okFC.cfg.ChrootBase, "firecracker", "sb-1", "root", firecrackerAPISocket)
	apiLn, err := net.Listen("unix", api)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apiLn.Close() })
	okFC.prepare("sb-1", true, &rootdpb.PrepareHostRequest{})
	okFC.cfg.SocketWait = time.Second
	vm2 := exec.Command("sleep", "30", "--id", "sb-1")
	if err := vm2.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vm2.Process.Kill(); _ = vm2.Wait() })
	_ = okFC.started(ctx, vm2)
	stageDisk := filepath.Join(okFC.cfg.ChrootBase, "firecracker", "sb-1", "stage", rootpolicy.FirecrackerRootfs)
	if err := os.WriteFile(stageDisk, []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	okFC.cfg.AgentUID = uint32(os.Getuid())
	runner := newFakeHostKernel()
	runner.groups[rootpolicy.HostGroup(rootpolicy.HostFirecracker, "sb-1")] = []int{os.Getpid()}
	runner.ticks[os.Getpid()] = 1
	shared := &hostCalls{kernel: runner, locks: &keyedLocks{}, log: slog.Default(), launcher: map[rootpolicy.HostKind]hostLauncher{
		rootpolicy.HostFirecracker: okFC,
	}}
	if _, err := shared.shareFirecrackerFiles(ctx, &rootdpb.FirecrackerFilesRequest{Id: "sb-1", Names: []string{rootpolicy.FirecrackerRootfs}}); err != nil {
		t.Fatal(err)
	}
	_ = nodeDNSPorts()
}

// cov98LimitQuota accepts the project and refuses the byte limit.
type cov98LimitQuota struct{ fakeQuota }

func (*cov98LimitQuota) Limit(string, uint32, uint64) error { return errors.New("limit") }

func TestCoverage98RootAgent(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	f := AgentFolders{}
	res := &AgentFolderResult{}
	if err := giveFolder(-1, dir, f, res); err == nil {
		t.Fatal("give folder")
	}
	if err := walkInto(fd, dir, uint64(st.Dev), f, res, maxAgentFolderDepth); err == nil {
		t.Fatal("walk depth")
	}
	if err := giveEntry(fd, "missing", dir+"/missing", uint64(st.Dev), f, res, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := giveEntry(fd, "file", dir+"/file", 0, f, res, 0); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("n", 300)
	if err := giveEntry(fd, long, dir+"/"+long, uint64(st.Dev), f, res, 0); err == nil {
		t.Fatal("long name")
	}
	e, err := openEntry(fd, "file")
	if err != nil {
		t.Fatal(err)
	}
	forgetWasmCache(e, dir+"/file", uint64(st.Dev), res)
	if err := emptyFolder(-1, dir, uint64(st.Dev), 0); err == nil {
		t.Fatal("empty")
	}
	if _, err := readNames(-1); err == nil {
		t.Fatal("names")
	}
	if err := removeEntry(fd, "missing", dir+"/missing", uint64(st.Dev), 0); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := removeEntry(fd, "sub", dir+"/sub", 0, 0); err == nil {
		t.Fatal("other dev")
	}
	gone := filepath.Join(dir, "gone")
	if err := os.Mkdir(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(gone, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(gone, false) })
	if err := removeEntry(fd, "gone", dir+"/gone", uint64(st.Dev), 0); err == nil {
		t.Fatal("rmdir")
	}

	sockDir := shortDir(t)
	ln, err := net.Listen("unix", filepath.Join(sockDir, "api.socket"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sfd, err := unix.Open(sockDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(sfd) })
	fc, _ := newTestFirecracker(t)
	_ = fc.shareSocket(sfd, "api.socket")

	prevUID := movedFromUID
	movedFromUID = uint32(os.Getuid())
	t.Cleanup(func() { movedFromUID = prevUID })
	owned := AgentFolders{UID: 0, GID: 1}
	if err := giveFolder(fd, dir, owned, res); err == nil {
		t.Fatal("chown folder")
	}
	if err := giveEntry(fd, "file", dir+"/file", uint64(st.Dev), owned, res, 0); err == nil {
		t.Fatal("chown file")
	}
	movedFromUID = prevUID
	if err := walkInto(-1, dir, uint64(st.Dev), f, res, 0); err == nil {
		t.Fatal("walk list")
	}
	if err := removeEntry(fd, long, dir+"/"+long, uint64(st.Dev), 0); err == nil {
		t.Fatal("remove long")
	}
	fileEntry, err := openEntry(fd, "file")
	if err != nil {
		t.Fatal(err)
	}
	forgetWasmCache(fileEntry, dir+"/file", 0, res)
	if err := (&importReader{recv: func() (*rootdpb.ImportMoveRequest, error) {
		return nil, errors.New("stream")
	}}).rest(); err == nil {
		t.Fatal("rest")
	}

	prevTmp := tmpName
	tmpName = func(string) (string, error) { return "", errors.New("rand") }
	t.Cleanup(func() { tmpName = prevTmp })
	files, err := openFiles(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	if err := os.MkdirAll(files.dirs.AgentReady, 0o755); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(files.dirs.Hosts, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	if err := files.makeFIFO(dfd, files.fifoDir, "out"); err == nil {
		t.Fatal("fifo tmp")
	}
	if err := files.writeFile(dfd, "note", []byte("x"), 0o644); err == nil {
		t.Fatal("write tmp")
	}
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-1"}); err == nil {
		t.Fatal("ready tmp")
	}
	tmpName = prevTmp
}

func TestCoverage98RootLast(t *testing.T) {
	// A cancelled context is already done when Shutdown starts, so the
	// stop races the graceful drain and the hard stop runs.
	dir, err := os.MkdirTemp("/tmp", "j")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := openFiles(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{srv: grpc.NewServer(), ln: ln.(*net.UnixListener), stopSweep: func() {}, files: files, log: slog.Default()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Shutdown(ctx)

	base := t.TempDir()
	w := &workerdHosts{based: true, jail: isolate.RootJail{ChrootBase: base}, maxJails: 2, making: map[string]bool{},
		groups: func() ([]string, error) { return nil, nil }}
	if _, err := w.prepare("../x", false, nil); err == nil {
		t.Fatal("jail teardown")
	}

	gone := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	gfd, err := unix.Open(gone, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	_, _ = folderNames(gfd)
	unix.Close(gfd)

	files, err = openFiles(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(files.close)
	if err := os.MkdirAll(filepath.Join(files.dirs.Ready, "sb-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(files.dirs.AgentReady, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(files.dirs.Ready, "sb-1", rootpolicy.ParkSocketFile), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(files.dirs.AgentReady, "sb-1.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	files.agentUID = uint32(os.Getuid())
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-1"}); err == nil {
		t.Fatal("ready link")
	}

	fc, _ := newTestFirecracker(t)
	// Resolve the name first: where coreutils is the uutils multicall
	// binary (Ubuntu runners), /usr/bin/true is a link to it, and
	// kernelIsRoots rightly refuses a link. The file it names is still
	// root's own regular file.
	trueBin, err := filepath.EvalSymlinks("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := fc.kernelIsRoots(trueBin); err != nil {
		t.Fatal(err)
	}
	if err := fc.kernelIsRoots("/usr/bin/no-such-kernel-cov98"); err == nil {
		t.Fatal("missing kernel")
	}

	// The kernel cannot be linked into the chroot (EXDEV), and the copy
	// made instead fails. How each OS makes that is in
	// coverage98_linux_test.go and coverage98_other_test.go.
	vol := otherFilesystem(t)
	kernel, rfd := kernelThatCannotBeCopied(t, vol)
	fc.cfg.Kernel = kernel
	if err := fc.stageKernel(rfd); err == nil {
		t.Fatal("cross-device kernel")
	}
	if err := os.Mkdir(filepath.Join(vol, "agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	al, err := net.Listen("unix", filepath.Join(vol, "agent", "sb-1.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	files.dirs.AgentReady = filepath.Join(vol, "agent")
	if _, err := files.ensureReadySocket(&rootdpb.EnsureReadySocketRequest{ContainerId: "sb-1"}); err == nil {
		t.Fatal("cross-device ready")
	}
}

package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

func TestParseConfinement(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want Confinement
		ok   bool
	}{
		{"61000:61000", Confinement{UID: 61000, GID: 61000}, true},
		{" 7:8 ", Confinement{UID: 7, GID: 8}, true},
		{"61000", Confinement{}, false},
		{"x:1", Confinement{}, false},
		{"1:y", Confinement{}, false},
		{"0:1", Confinement{}, false},
		{"1:0", Confinement{}, false},
		{"", Confinement{}, false},
	} {
		got, err := parseConfinement(tc.raw)
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("parseConfinement(%q) = %+v, %v; want %+v ok=%v", tc.raw, got, err, tc.want, tc.ok)
		}
	}
}

func TestConfinementFor(t *testing.T) {
	prev := geteuid
	t.Cleanup(func() { geteuid = prev })
	for _, tc := range []struct {
		name string
		drop bool
		euid int
		want bool
	}{
		{"drop off", false, 0, false},
		{"not root", true, 1000, false},
		{"root", true, 0, confinementSupported},
	} {
		geteuid = func() int { return tc.euid }
		c := ConfinementFor(tc.drop, 61000, 61001)
		if c.Enabled() != tc.want {
			t.Fatalf("%s: ConfinementFor = %+v, want enabled=%v", tc.name, c, tc.want)
		}
		if c.Enabled() && (c.UID != 61000 || c.GID != 61001) {
			t.Fatalf("%s: ids = %+v", tc.name, c)
		}
	}
}

func TestConfineSpawner(t *testing.T) {
	base := func(context.Context, string) (*exec.Cmd, error) { return exec.Command("true"), nil }
	if got := Confine(base, Confinement{}); got == nil {
		t.Fatal("disabled Confine dropped the spawner")
	}
	if Confine(nil, Confinement{UID: 1, GID: 1}) != nil {
		t.Fatal("Confine invented a spawner")
	}
	spawn := Confine(base, Confinement{UID: 61000, GID: 61000})
	cmd, err := spawn(context.Background(), "/tmp/x.sock")
	if err != nil {
		t.Fatal(err)
	}
	// An inherited environment is kept, with the drop added.
	if !slices.Contains(cmd.Env, confineEnv+"=61000:61000") || len(cmd.Env) < 2 {
		t.Fatalf("env = %v", cmd.Env)
	}
	assertOwnPIDNamespace(t, cmd)
	failing := Confine(func(context.Context, string) (*exec.Cmd, error) { return nil, errors.New("boom") }, Confinement{UID: 1, GID: 1})
	if _, err := failing(context.Background(), "s"); err == nil {
		t.Fatal("spawn error lost")
	}
	// The default spawners carry the explicit environment through.
	cmd, err = Confine(DefaultSpawner, Confinement{UID: 5, GID: 6})(WithCompileCache(context.Background(), "/cache/o1"), "/tmp/y.sock")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cmd.Env, confineEnv+"=5:6") || !slices.Contains(cmd.Env, cacheDirEnv+"=/cache/o1") {
		t.Fatalf("default spawner env = %v", cmd.Env)
	}
}

func TestCompileCacheOnContext(t *testing.T) {
	if CompileCacheOf(nil) != "" || CompileCacheOf(context.Background()) != "" {
		t.Fatal("cache without one set")
	}
	ctx := WithCompileCache(nil, " /c/o ")
	if CompileCacheOf(ctx) != "/c/o" {
		t.Fatalf("cache = %q", CompileCacheOf(ctx))
	}
	// The node-wide cache never reaches a worker; its owner's does.
	t.Setenv("AEROL_WASM_COMPILE_CACHE_DIR", "/shared")
	env := workerEnvironment(ctx)
	if slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, "AEROL_WASM_COMPILE_CACHE_DIR=") }) {
		t.Fatalf("shared cache passed to a worker: %v", env)
	}
	if !slices.Contains(env, cacheDirEnv+"=/c/o") {
		t.Fatalf("owner cache missing: %v", env)
	}
	if slices.ContainsFunc(workerEnvironment(context.Background()), func(e string) bool { return strings.HasPrefix(e, cacheDirEnv+"=") }) {
		t.Fatal("a worker without an owner got a cache")
	}
}

// A crashed worker comes back with the cache it was started with.
func TestSupervisorRespawnKeepsCompileCache(t *testing.T) {
	var caches []string
	s := NewSupervisor(func(ctx context.Context, _ string) (*exec.Cmd, error) {
		caches = append(caches, CompileCacheOf(ctx))
		return exec.Command("true"), nil
	})
	if err := s.Ensure(WithCompileCache(context.Background(), "/c/owner-1"), "sb-cache", filepath.Join(t.TempDir(), "w.sock")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.SpawnCount("sb-cache") < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	_ = s.Stop("sb-cache")
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(caches) < 2 || caches[0] != "/c/owner-1" || caches[1] != "/c/owner-1" {
		t.Fatalf("caches = %v", caches)
	}
}

func TestHeldDirAndOpenWorkerDirs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", filepath.Join(dir, "missing"), file} {
		if got := heldDir(p); got != "" {
			t.Fatalf("heldDir(%q) = %q", p, got)
		}
	}
	via := heldDir(dir)
	if runtime.GOOS == "linux" {
		if !strings.HasPrefix(via, "/proc/self/fd/") {
			t.Fatalf("heldDir = %q", via)
		}
	} else if via != dir {
		t.Fatalf("heldDir off linux = %q", via)
	}
	if _, err := os.Stat(via); err != nil {
		t.Fatalf("held dir unreachable: %v", err)
	}

	cache, spill := t.TempDir(), t.TempDir()
	t.Setenv(cacheDirEnv, cache)
	t.Setenv("SB_AUDIT_SPILL_DIR", spill)
	t.Cleanup(func() {
		spillDirOverride.Store(nil)
		wasmengine.SetCompileCacheDir("")
	})
	openWorkerDirs()
	if got := workerEgressSpillDir(); got == spill && runtime.GOOS == "linux" || got == "" {
		t.Fatalf("spill dir = %q", got)
	}
	if st, err := os.Stat(workerEgressSpillDir()); err != nil || !st.IsDir() {
		t.Fatalf("spill dir unreachable: %v", err)
	}
}

func TestConfineFromEnv(t *testing.T) {
	t.Setenv(confineEnv, "")
	if err := confineFromEnv(); err != nil {
		t.Fatalf("no confinement asked: %v", err)
	}
	t.Setenv(confineEnv, "nope")
	if err := confineFromEnv(); err == nil {
		t.Fatal("bad confinement accepted")
	}
	if runtime.GOOS != "linux" {
		t.Setenv(confineEnv, "61000:61000")
		if err := confineFromEnv(); err == nil {
			t.Fatal("a worker off linux served after it was asked to drop")
		}
	}
}

// The filter allows what a Go worker needs, kills the escape primitives,
// and every name it uses exists on the architecture (or is a legacy
// x86-64 name absent on arm64).
func TestWorkerSeccompPolicy(t *testing.T) {
	p := workerSeccompPolicy()
	allowed := map[string]bool{}
	for _, name := range p.Allow {
		if allowed[name] {
			t.Fatalf("%s allowed twice", name)
		}
		allowed[name] = true
	}
	for _, name := range workerSeccompKill {
		if allowed[name] {
			t.Fatalf("%s is both allowed and killed", name)
		}
		if p.Actions[name] != hostproc.SeccompRetKillProcess {
			t.Fatalf("%s is not killed", name)
		}
	}
	for _, must := range []string{"ptrace", "mount", "bpf", "execve", "setuid", "unshare", "setns", "io_uring_setup", "process_vm_writev"} {
		if p.Actions[must] != hostproc.SeccompRetKillProcess {
			t.Fatalf("%s not on the kill list", must)
		}
	}
	for _, must := range []string{"mmap", "mprotect", "futex", "clone", "openat", "recvmsg", "sendmsg", "connect", "tgkill", "kill"} {
		if !allowed[must] {
			t.Fatalf("%s not allowed", must)
		}
	}
	if p.Actions["clone3"] != hostproc.SeccompRetErrno(errnoENOSYS) || p.Default != hostproc.SeccompRetErrno(errnoEPERM) || p.RuleDeny != hostproc.SeccompRetKillProcess {
		t.Fatalf("clone3/default/rule deny = %#x %#x %#x", p.Actions["clone3"], p.Default, p.RuleDeny)
	}
	if len(p.Rules) != 3 || p.Rules[0].Syscall != "clone" || p.Rules[0].DenyIfAll[0].Mask&0x10000000 == 0 {
		t.Fatalf("clone rule = %+v", p.Rules)
	}
	if r := p.Rules[2]; r.Syscall != "setsockopt" || len(r.DenyIfEq) != 2 || r.DenyIfEq[1].Value != linuxSOLinger || r.Deny != hostproc.SeccompRetErrno(errnoEPERM) {
		t.Fatalf("setsockopt rule = %+v", r)
	}
	if allowed["socketpair"] {
		t.Fatal("socketpair allowed")
	}
	// socket keeps TCP and UDP over IPv4 and IPv6 and route netlink only,
	// each by family, type (flags masked off) and protocol together;
	// anything else fails with EAFNOSUPPORT, not a kill (the Go runtime
	// probes families, and asks for MPTCP before TCP).
	sock := p.Rules[1]
	if sock.Syscall != "socket" || sock.Deny != hostproc.SeccompRetErrno(errnoEAFNOSUPPORT) {
		t.Fatalf("socket rule = %+v", sock)
	}
	type triple struct{ family, typ, proto uint32 }
	allowedSockets := map[triple]bool{}
	for _, entry := range sock.AllowIfAny {
		if len(entry) != 3 || entry[0].Arg != 0 || entry[0].Mask != 0 || entry[1].Arg != 1 || entry[1].Mask != ^uint32(linuxSockFlags) || entry[2].Arg != 2 || entry[2].Mask != 0 {
			t.Fatalf("socket entry is not family, masked type and protocol: %+v", entry)
		}
		allowedSockets[triple{entry[0].Value, entry[1].Value, entry[2].Value}] = true
	}
	want := map[triple]bool{}
	for _, f := range []uint32{linuxAFInet, linuxAFInet6} {
		for _, tp := range []triple{{0, 1, 0}, {0, 1, 6}, {0, 2, 0}, {0, 2, 17}} {
			want[triple{f, tp.typ, tp.proto}] = true
		}
	}
	want[triple{linuxAFNetlink, linuxSockRaw, linuxNetlinkRoute}] = true
	want[triple{linuxAFNetlink, linuxSockDgram, linuxNetlinkRoute}] = true
	if !maps.Equal(allowedSockets, want) {
		t.Fatalf("socket allows %v, want %v", allowedSockets, want)
	}
	// What the review found reachable, or never needed: SCTP by protocol
	// (132) or by SOCK_SEQPACKET, raw and ping sockets, MPTCP (262).
	for _, bad := range []triple{{linuxAFInet, 1, 132}, {linuxAFInet, 5, 0}, {linuxAFInet6, 5, 0}, {linuxAFInet, 3, 0}, {linuxAFInet, 2, 1}, {linuxAFInet, 1, 262}, {1, 1, 0}, {17, 3, 0}} {
		if allowedSockets[bad] {
			t.Fatalf("socket %+v allowed", bad)
		}
	}
	for _, arch := range []uint32{hostproc.AuditArchX86_64, hostproc.AuditArchAARCH64} {
		if _, _, err := hostproc.BuildSeccomp(arch, map[string]int{"read": 0}, p); err != nil {
			t.Fatal(err)
		}
	}
	if table := hostproc.SyscallTable(); table != nil {
		_, unknown, err := hostproc.BuildSeccomp(hostproc.SeccompArch(), table, p)
		if err != nil {
			t.Fatal(err)
		}
		legacy := map[string]bool{"open": true, "stat": true, "lstat": true, "poll": true, "select": true, "dup2": true, "pipe": true,
			"eventfd": true, "getdents": true, "readlink": true, "access": true, "epoll_wait": true, "arch_prctl": true, "pause": true,
			"getpgrp": true, "mkdir": true, "rmdir": true, "unlink": true, "rename": true, "link": true, "symlink": true, "chmod": true,
			"iopl": true, "ioperm": true, "mknod": true}
		for _, name := range unknown {
			if runtime.GOARCH != "arm64" || !legacy[name] {
				t.Fatalf("%s is not in the %s syscall table", name, runtime.GOARCH)
			}
		}
	}
}

// runWorker without a drop: it reads its guards, listens, opens its dirs,
// builds its mediator and serves until its listener closes.
func TestRunWorkerServesAndStops(t *testing.T) {
	t.Setenv(confineEnv, "")
	t.Setenv(cacheDirEnv, "")
	t.Setenv(egresspolicy.DenyFloorEnv, "")
	t.Setenv(egresspolicy.PrivateRangesEnv, "")
	t.Setenv(egresspolicy.FloorFileEnv, "")
	t.Cleanup(func() { wasmengine.SetCompileCacheDir("") })
	prev := listenWorker
	t.Cleanup(func() { listenWorker = prev })
	prevGo := net.DefaultResolver.PreferGo
	t.Cleanup(func() { net.DefaultResolver.PreferGo = prevGo })
	lns := make(chan net.Listener, 1)
	listenWorker = func(path string) (net.Listener, error) {
		ln, err := prev(path)
		if err == nil {
			lns <- ln
		}
		return ln, err
	}
	sock := filepath.Join(shortTempDir(t), "w.sock")
	done := make(chan error, 1)
	go func() { done <- RunCLI([]string{sock}) }()
	ln := <-lns
	if err := NewClient(sock).Ping("sb"); err != nil {
		t.Fatalf("ping: %v", err)
	}
	// Item 3: the worker resolves names with Go's own resolver, so no C
	// library name-service code runs under its syscall filter.
	if !net.DefaultResolver.PreferGo {
		t.Fatal("worker resolves names through the C library")
	}
	_ = ln.Close()
	if err := <-done; err == nil {
		t.Fatal("runWorker returned nil after its listener closed")
	}
	// A worker asked to drop that cannot (not root, or not Linux) never serves.
	t.Setenv(confineEnv, "61000:61000")
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		err := RunCLIResident([]string{filepath.Join(shortTempDir(t), "r.sock")})
		if err == nil {
			t.Fatal("a worker served after failing to drop")
		}
	}
}

// inProcessWorker readies a runWorker in this process, with no drop and a
// ready pipe: it returns sandboxd's end of that pipe, the socket path, and
// the worker's listener once it listens.
func inProcessWorker(t *testing.T) (ready *os.File, sock string, lns chan net.Listener) {
	t.Helper()
	stopDrainState(t)
	workerEgressSpill.Store(nil)
	t.Setenv(confineEnv, "")
	t.Setenv(cacheDirEnv, "")
	t.Setenv(egresspolicy.DenyFloorEnv, "")
	t.Setenv(egresspolicy.PrivateRangesEnv, "")
	t.Setenv(egresspolicy.FloorFileEnv, "")
	t.Cleanup(func() { wasmengine.SetCompileCacheDir("") })
	prevGo := net.DefaultResolver.PreferGo
	t.Cleanup(func() { net.DefaultResolver.PreferGo = prevGo })
	prev := listenWorker
	t.Cleanup(func() { listenWorker = prev })
	lns = make(chan net.Listener, 1)
	listenWorker = func(path string) (net.Listener, error) {
		ln, err := prev(path)
		if err == nil {
			lns <- ln
		}
		return ln, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	fd, err := syscall.Dup(int(w.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	t.Setenv(ReadyFDEnv, strconv.Itoa(fd))
	// A worker run in this process by another test may have left its
	// handler: only this one must see the signal.
	signal.Reset(syscall.SIGTERM)
	return r, filepath.Join(shortTempDir(t), "w.sock"), lns
}

// readReadyPipe reads sandboxd's end of the ready pipe to its end, within a
// bound: a worker that keeps its end open after a stop would otherwise
// hang the read, and the whole package with it.
func readReadyPipe(t *testing.T, r *os.File) []byte {
	t.Helper()
	if err := r.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the ready pipe did not end (read %q): the worker kept its end open", got)
	}
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// awaitStoppedWorker waits for a runWorker stopped before its ready step
// to return errStoppedBeforeReady. One that serves instead has its
// listener closed, so it returns; one that never returns is left behind.
func awaitStoppedWorker(t *testing.T, done <-chan error, lns <-chan net.Listener) {
	t.Helper()
	select {
	case err := <-done:
		if !errors.Is(err, errStoppedBeforeReady) {
			t.Fatalf("runWorker returned %v, want errStoppedBeforeReady", err)
		}
	case <-time.After(20 * time.Second):
		_ = (<-lns).Close()
		t.Fatal("runWorker did not return after its stop's exit: it serves, or it never saw the exit")
	}
}

// A stop that begins before runWorker's ready step: the worker tells
// sandboxd it never served (its ready pipe ends with no byte), so it must
// not serve after that. It waits for its stop to exit it instead.
func TestRunWorkerStoppedBeforeReadyDoesNotServe(t *testing.T) {
	r, sock, lns := inProcessWorker(t)
	codes := make(chan int, 1)
	workerExit = func(code int) { codes <- code }
	t.Cleanup(func() { workerExit = os.Exit })
	beforeReadyStep = func() {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Error(err)
			return
		}
		// The stop drains and exits before the ready step runs.
		select {
		case code := <-codes:
			if code != 0 {
				t.Errorf("exit status %d, want 0", code)
			}
		case <-time.After(10 * time.Second):
			t.Error("SIGTERM did not stop the worker")
		}
	}
	t.Cleanup(func() { beforeReadyStep = nil })
	done := make(chan error, 1)
	go func() { done <- RunCLI([]string{sock}) }()
	awaitStoppedWorker(t, done, lns)
	if got := readReadyPipe(t, r); len(got) != 0 {
		t.Fatalf("sandboxd read %q, want the end of the pipe (never served)", got)
	}
}

// A stop that began before the ready step is still in its drain when the
// ready step runs. runWorker must wait for the stop's exit: a return
// before it lets main exit the worker first, with status 1, while its stop
// still drains. The stop is held in its drain, then in its exit, and
// runWorker must not return at either point.
func TestRunWorkerWaitsForItsStopToExit(t *testing.T) {
	r, sock, lns := inProcessWorker(t)
	var mu sync.Mutex
	var order []string
	note := func(s string) {
		mu.Lock()
		order = append(order, s)
		mu.Unlock()
	}
	stopBegan, drain, exit := make(chan struct{}), make(chan struct{}), make(chan struct{})
	exitEntered, exited := make(chan int, 1), make(chan struct{})
	var drainOnce, exitOnce sync.Once
	letDrain := func() { drainOnce.Do(func() { close(drain) }) }
	letExit := func() { exitOnce.Do(func() { close(exit) }) }
	workerStopRefused = func(workerServer) {
		close(stopBegan)
		<-drain
	}
	workerExit = func(code int) {
		exitEntered <- code
		<-exit
		note("exit")
		close(exited)
	}
	keepStandIn := false
	t.Cleanup(func() {
		workerStopRefused = nil
		if !keepStandIn {
			workerExit = os.Exit
		}
	})
	// Runs first: let the stop end, and wait for its stood-in exit, before
	// workerExit is os.Exit again. After an early return the stop still
	// runs, and must not reach the real os.Exit.
	t.Cleanup(func() {
		letDrain()
		letExit()
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			keepStandIn = true
			t.Error("the stop never reached its exit")
		}
	})
	beforeReadyStep = func() {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Error(err)
			return
		}
		select {
		case <-stopBegan:
		case <-time.After(10 * time.Second):
			t.Error("SIGTERM did not start the stop")
		}
	}
	t.Cleanup(func() { beforeReadyStep = nil })
	done := make(chan error, 1)
	go func() {
		err := RunCLI([]string{sock})
		note("return")
		done <- err
	}()
	// The ready step is over once the pipe ends, with no byte.
	if got := readReadyPipe(t, r); len(got) != 0 {
		t.Fatalf("sandboxd read %q, want the end of the pipe (never served)", got)
	}
	// Nothing can end runWorker's wait while the stop is held, so a return
	// within the bound is an early one.
	returnsEarly := func(while string) {
		select {
		case err := <-done:
			t.Fatalf("runWorker returned %v while its stop %s", err, while)
		case <-time.After(100 * time.Millisecond):
		}
	}
	returnsEarly("was still draining")
	letDrain()
	select {
	case code := <-exitEntered:
		if code != 0 {
			t.Fatalf("exit status %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stop never reached its exit")
	}
	returnsEarly("was in its exit")
	letExit()
	awaitStoppedWorker(t, done, lns)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(order, []string{"exit", "return"}) {
		t.Fatalf("order %v, want the stop's exit, then runWorker's return", order)
	}
}

// shortTempDir keeps socket paths under sun_path's limit on macOS.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "aw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// R3: a confined worker spills into a folder of its own, made by sandboxd
// inside the shared one and owned by the worker uid; the shared folder is
// never in its environment.
func TestConfinePrivateSpillFolder(t *testing.T) {
	root := t.TempDir()
	c := Confinement{UID: os.Getuid(), GID: os.Getgid()}
	if os.Geteuid() == 0 {
		c = Confinement{UID: 65534, GID: 65534}
	}
	base := func(context.Context, string) (*exec.Cmd, error) {
		cmd := exec.Command("true")
		cmd.Env = []string{"PATH=/bin", spillEnv + "=" + root}
		return cmd, nil
	}
	spawn := Confine(base, c)
	cmd, err := spawn(WithSpillLabel(context.Background(), "sb-alpha"), "/run/x/.sockets/sb-alpha.sock")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "sb-alpha")
	if !slices.Contains(cmd.Env, spillEnv+"="+want) || slices.Contains(cmd.Env, spillEnv+"="+root) {
		t.Fatalf("env = %v", cmd.Env)
	}
	if st, err := os.Stat(want); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("spill folder = %v, %v", st, err)
	}
	// Without a label (a warm or resident worker) the folder is named for
	// its socket; a bad label is not used.
	cmd, _ = spawn(WithSpillLabel(context.Background(), "../escape"), "/run/x/pool/1/worker.sock")
	var got string
	for _, e := range cmd.Env {
		if v, ok := strings.CutPrefix(e, spillEnv+"="); ok {
			got = v
		}
	}
	if filepath.Dir(got) != root || !strings.HasPrefix(filepath.Base(got), "w-") {
		t.Fatalf("unlabelled spill folder = %q", got)
	}
	// A folder that cannot be made leaves the worker without one, never
	// with the shared folder.
	blocked := Confine(func(context.Context, string) (*exec.Cmd, error) {
		cmd := exec.Command("true")
		cmd.Env = []string{spillEnv + "=" + filepath.Join(root, "sb-alpha", "nested", "deeper")}
		return cmd, nil
	}, c)
	cmd, _ = blocked(context.Background(), "s")
	if slices.ContainsFunc(cmd.Env, func(e string) bool { return strings.HasPrefix(e, spillEnv+"=") }) {
		t.Fatalf("worker got a spill folder it could not have: %v", cmd.Env)
	}
	// A sandbox kept root (its mounts predate the drop) is not confined.
	cmd, _ = spawn(WithoutConfinement(context.Background()), "s")
	if slices.ContainsFunc(cmd.Env, func(e string) bool { return strings.HasPrefix(e, confineEnv+"=") }) || cmd.SysProcAttr != nil {
		t.Fatalf("root-only worker confined: %v", cmd.Env)
	}

	// The folder goes with its sandbox once nothing is left to drain.
	t.Setenv(spillEnv, root)
	if err := os.WriteFile(filepath.Join(want, "secrets.jsonl.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(want, "secrets.spill.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Records left to drain stay, under a name no new worker gets.
	RemoveSpillFolder("sb-alpha")
	retired := filepath.Join(root, "gone-sb-alpha")
	if _, err := os.Stat(filepath.Join(retired, "secrets.spill.jsonl")); err != nil {
		t.Fatalf("records left to drain not kept for the drain: %v", err)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Fatalf("the live name stayed: %v", err)
	}
	if err := os.Mkdir(want, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(want, "secrets.jsonl.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	RemoveSpillFolder("bad/label")
	RemoveSpillFolder("sb-alpha")
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Fatalf("drained folder kept: %v", err)
	}
	// Anything else the worker left keeps the folder from emptying: it is
	// retired all the same, for the drain to empty, never walked here.
	beta := filepath.Join(root, "sb-beta")
	if err := os.MkdirAll(filepath.Join(beta, "left"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(beta, "secrets.jsonl.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	RemoveSpillFolder("sb-beta")
	if _, err := os.Stat(filepath.Join(root, "gone-sb-beta", "left")); err != nil {
		t.Fatalf("a folder with leftovers was not retired: %v", err)
	}
	if _, err := os.Stat(beta); !os.IsNotExist(err) {
		t.Fatalf("the live name stayed: %v", err)
	}
	// A name that is not a folder there is left alone.
	notFolder := filepath.Join(root, "sb-gamma")
	if err := os.WriteFile(notFolder, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	RemoveSpillFolder("sb-gamma")
	if _, err := os.Stat(notFolder); err != nil {
		t.Fatalf("a file under a folder's name was touched: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "gone-sb-gamma")); !os.IsNotExist(err) {
		t.Fatalf("a file under a folder's name was retired: %v", err)
	}
	t.Setenv(spillEnv, "")
	RemoveSpillFolder("sb-alpha") // no spill root: nothing to do
}

// A worker stopped for good takes its spill folder with it: warm-pool
// slots and resident hosts must not each leave one behind.
func TestSupervisorStopRemovesSpillFolder(t *testing.T) {
	root := t.TempDir()
	t.Setenv(spillEnv, root)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		gone bool
	}{
		{"warm slot", context.Background(), true},
		{"sandbox", WithSpillLabel(context.Background(), "sb-one"), true},
		{"kept root", WithoutConfinement(WithSpillLabel(context.Background(), "sb-two")), false},
	} {
		sock := filepath.Join(t.TempDir(), "w.sock")
		label := spillLabel(specFrom(tc.ctx), sock)
		dir := filepath.Join(root, label)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		s := NewSupervisor(func(context.Context, string) (*exec.Cmd, error) { return exec.Command("sleep", "60"), nil })
		if err := s.Ensure(tc.ctx, "k", sock); err != nil {
			t.Fatal(err)
		}
		if err := s.Stop("k"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); os.IsNotExist(err) != tc.gone {
			t.Fatalf("%s: folder after stop = %v, want gone=%v", tc.name, err, tc.gone)
		}
	}
}

// What sandboxd decided for a worker survives a respawn after a crash.
func TestSupervisorRespawnKeepsSpawnSpec(t *testing.T) {
	var specs []spawnSpec
	s := NewSupervisor(func(ctx context.Context, _ string) (*exec.Cmd, error) {
		specs = append(specs, specFrom(ctx))
		return exec.Command("true"), nil
	})
	ctx := WithoutConfinement(WithSpillLabel(WithCompileCache(context.Background(), "/c"), "sb-x"))
	if err := s.Ensure(ctx, "sb-x", filepath.Join(t.TempDir(), "w.sock")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.SpawnCount("sb-x") < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	_ = s.Stop("sb-x")
	s.mu.Lock()
	defer s.mu.Unlock()
	want := spawnSpec{cacheDir: "/c", spillLabel: "sb-x", rootOnly: true}
	if len(specs) < 2 || specs[0] != want || specs[1] != want {
		t.Fatalf("specs = %+v", specs)
	}
}

// A folder heldDir opened stays reachable after garbage collections: the
// *os.File behind it must not be left to its finalizer.
func TestHeldDirSurvivesGC(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "marker"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	via := heldDir(dir)
	for range 3 {
		runtime.GC()
	}
	time.Sleep(10 * time.Millisecond)
	runtime.GC()
	if _, err := os.Stat(filepath.Join(via, "marker")); err != nil {
		t.Fatalf("held folder lost after GC: %v", err)
	}
}

// A worker that would drop is not started while the confine gate refuses
// (the WASM worker fence is not in); one kept root is not asked.
func TestConfineGate(t *testing.T) {
	t.Cleanup(func() { SetConfineGate(nil) })
	starts := 0
	base := func(context.Context, string) (*exec.Cmd, error) {
		starts++
		return exec.Command("true"), nil
	}
	spawn := Confine(base, Confinement{UID: 4242, GID: 4242})
	refusal := errors.New("wasm worker fence: not installed")
	SetConfineGate(func() error { return refusal })
	if _, err := spawn(context.Background(), "s"); !errors.Is(err, refusal) || starts != 0 {
		t.Fatalf("spawn past a closed gate = %v, starts=%d", err, starts)
	}
	if _, err := spawn(WithoutConfinement(context.Background()), "s"); err != nil || starts != 1 {
		t.Fatalf("root-only spawn = %v, starts=%d", err, starts)
	}
	SetConfineGate(func() error { return nil })
	if _, err := spawn(context.Background(), "s"); err != nil || starts != 2 {
		t.Fatalf("spawn past an open gate = %v", err)
	}
	SetConfineGate(nil)
	if _, err := spawn(context.Background(), "s"); err != nil || starts != 3 {
		t.Fatalf("spawn with no gate = %v", err)
	}
}

// With fs.suid_dumpable 1 a dropped worker is open to every other worker
// for a moment (hostproc.CheckDropSafe): none that would drop is started,
// and the error names the sysctl. One kept root is not asked.
func TestConfineRefusesAnUnsafeDrop(t *testing.T) {
	old := checkDropSafe
	t.Cleanup(func() { checkDropSafe = old })
	starts := 0
	base := func(context.Context, string) (*exec.Cmd, error) {
		starts++
		return exec.Command("true"), nil
	}
	spawn := Confine(base, Confinement{UID: 4242, GID: 4242})
	checkDropSafe = func() error { return fmt.Errorf("%w: set it to 0", hostproc.ErrSuidDumpable) }
	_, err := spawn(context.Background(), "s")
	if !errors.Is(err, hostproc.ErrSuidDumpable) || !strings.Contains(err.Error(), "fs.suid_dumpable") || starts != 0 {
		t.Fatalf("spawn with suid_dumpable 1 = %v, starts=%d", err, starts)
	}
	if _, err := spawn(WithoutConfinement(context.Background()), "s"); err != nil || starts != 1 {
		t.Fatalf("root-only spawn = %v, starts=%d", err, starts)
	}
	checkDropSafe = func() error { return nil }
	if _, err := spawn(context.Background(), "s"); err != nil || starts != 2 {
		t.Fatalf("spawn with a safe drop = %v, starts=%d", err, starts)
	}
}

// The worker's own check is hostproc's, not a stand-in left from a test:
// a nil or no-op here would let a worker drop with fs.suid_dumpable 1.
func TestCheckDropSafeIsHostprocs(t *testing.T) {
	if reflect.ValueOf(checkDropSafe).Pointer() != reflect.ValueOf(hostproc.CheckDropSafe).Pointer() {
		t.Fatal("checkDropSafe is not hostproc.CheckDropSafe")
	}
}

// TestSharedSpillFolder: in privilege mode split sandboxd makes each
// worker's spill folder itself, in the folder SB_AUDIT_SPILL_DIR names. It
// is sandboxd's, in the worker group, 0770: the worker writes through the
// group, and the root helper hands it over only in that shape. A name it
// does not make, and a folder that is not its own, are refused.
func TestSharedSpillFolder(t *testing.T) {
	// Without root a folder can go only to one of the user's own groups;
	// root's gid 0 is never a worker group (CI runs this as root too).
	gid := os.Getgid()
	if os.Geteuid() == 0 {
		gid = 65534
	}
	t.Setenv(spillEnv, "")
	if err := SharedSpillFolder("sb-a", gid); !errors.Is(err, ErrNoSpillRoot) {
		t.Fatalf("no spill root: %v", err)
	}
	root := t.TempDir()
	t.Setenv(spillEnv, root)
	for _, tc := range []struct {
		name  string
		label string
		gid   int
	}{
		{"up the tree", "../a", gid},
		{"a path", "sb-a/b", gid},
		{"empty", "", gid},
		{"a retired folder's name", auditlog.WorkerSpillRetiredPrefix + "sb-a", gid},
		{"no worker group", "sb-a", 0},
	} {
		if err := SharedSpillFolder(tc.label, tc.gid); err == nil {
			t.Errorf("%s: %q/%d made", tc.name, tc.label, tc.gid)
		}
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("refused names left %v", entries)
	}

	dir := filepath.Join(root, "sb-a")
	check := func() {
		t.Helper()
		st, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		sys := st.Sys().(*syscall.Stat_t)
		if !st.IsDir() || st.Mode().Perm() != 0o770 || int(sys.Uid) != os.Geteuid() || int(sys.Gid) != gid {
			t.Fatalf("folder %v uid %d gid %d, want a folder 0770 of uid %d gid %d", st.Mode(), sys.Uid, sys.Gid, os.Geteuid(), gid)
		}
	}
	if err := SharedSpillFolder("sb-a", gid); err != nil {
		t.Fatal(err)
	}
	check()
	// A respawn finds it with a worker's records in it: kept, and put back
	// in shape if its mode moved.
	if err := os.WriteFile(filepath.Join(dir, auditlog.SpillFileName), []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SharedSpillFolder("sb-a", gid); err != nil {
		t.Fatal(err)
	}
	check()
	if _, err := os.Stat(filepath.Join(dir, auditlog.SpillFileName)); err != nil {
		t.Fatalf("records lost on respawn: %v", err)
	}
	// Not a folder: a file, or a link to one.
	if err := os.WriteFile(filepath.Join(root, "sb-file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "sb-link")); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"sb-file", "sb-link"} {
		if err := SharedSpillFolder(label, gid); err == nil || !strings.Contains(err.Error(), "not a folder") {
			t.Errorf("%s: %v, want not a folder", label, err)
		}
	}
	// A spill root that is gone: nothing is made.
	t.Setenv(spillEnv, filepath.Join(root, "gone"))
	if err := SharedSpillFolder("sb-a", gid); err == nil {
		t.Error("made a folder under a spill root that is gone")
	}
	t.Setenv(spillEnv, root)
	// A worker group sandboxd cannot give the folder to (not root, not one
	// of its groups): an error, never a folder left open to another group.
	if os.Geteuid() != 0 {
		other := 1
		if groups, _ := os.Getgroups(); slices.Contains(groups, other) {
			other = 64999
		}
		if err := SharedSpillFolder("sb-other", other); err == nil {
			t.Errorf("gave a folder to group %d", other)
		}
	}
	// Not this sandboxd's (single mode gave it to the worker's user): left
	// as it is. Without root no folder of another user can be made, so the
	// test points the spill root at / and names /usr, root's.
	if os.Geteuid() == 0 {
		foreign := filepath.Join(root, "sb-single")
		if err := os.Mkdir(foreign, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(foreign, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := SharedSpillFolder("sb-single", gid); err == nil || !strings.Contains(err.Error(), "not this sandboxd's") {
			t.Fatalf("a folder of uid 65534: %v", err)
		}
		if st, _ := os.Stat(foreign); st.Mode().Perm() != 0o700 {
			t.Fatalf("a refused folder was changed: %v", st.Mode())
		}
	} else {
		t.Setenv(spillEnv, "/")
		before, err := os.Stat("/usr")
		if err != nil {
			t.Skip("no /usr")
		}
		if err := SharedSpillFolder("usr", gid); err == nil || !strings.Contains(err.Error(), "not this sandboxd's") {
			t.Fatalf("root's /usr: %v", err)
		}
		if after, _ := os.Stat("/usr"); after.Mode() != before.Mode() {
			t.Fatalf("/usr changed: %v -> %v", before.Mode(), after.Mode())
		}
	}
}

// SpillLabel is the name the launcher passes to the root helper: the
// sandbox's own, or one named for the socket.
func TestSpillLabel(t *testing.T) {
	if got := SpillLabel(WithSpillLabel(context.Background(), "sb-x"), "/s"); got != "sb-x" {
		t.Fatalf("labelled = %q", got)
	}
	got := SpillLabel(context.Background(), "/run/w-1.sock")
	if got != spillLabel(spawnSpec{}, "/run/w-1.sock") || !strings.HasPrefix(got, "w-") || len(got) != 18 {
		t.Fatalf("unlabelled = %q", got)
	}
}

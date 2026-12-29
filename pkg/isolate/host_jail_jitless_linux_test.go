//go:build linux && integration

package isolate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
)

// jitlessJailID is the jail user of the jitless tests, and jitlessAgentID
// the split agent's: ids nothing else on a test host runs as.
const (
	jitlessJailID  = 61998
	jitlessAgentID = 61997
)

// jitlessProbeJS runs a hot loop (enough for V8 to tier it up when it can
// compile), a regular expression (irregexp compiles those to machine code
// when it can), and says whether WebAssembly exists. V8 has no WebAssembly
// with --jitless, so "undefined" proves the flag reached V8.
const jitlessProbeJS = `export default { async fetch(r) {
  let sum = 0;
  for (let i = 0; i < 200000; i++) sum += i % 7;
  const m = /^(\w+)-(\d+)$/.exec("probe-" + sum);
  return new Response(typeof WebAssembly + " " + (m ? m[2] : "no match"));
} };`

func jitlessProbeWant(wasm string) string {
	sum := 0
	for i := 0; i < 200000; i++ {
		sum += i % 7
	}
	return wasm + " " + strconv.Itoa(sum)
}

// invokeProbe loads the probe bundle in a started host and answers its
// response body.
func invokeProbe(t *testing.T, h *Host) string {
	t.Helper()
	bundle, err := jsbundle.BuildFromSource("m.js", jitlessProbeJS, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Load("sb-1", bundle); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ctrl/", nil)
	resp, err := h.Invoke(ctx, "sb-1", req)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Invoke = %d %q, want 200", resp.StatusCode, body)
	}
	return string(body)
}

// withoutSyscall answers a copy of allow without name.
func withoutSyscall(allow []string, name string) []string {
	out := make([]string, 0, len(allow))
	for _, n := range allow {
		if n != name {
			out = append(out, n)
		}
	}
	return out
}

// drainsCleanly sends workerd SIGTERM and requires that it drain and exit
// by itself, not by a signal. workerd tears V8 down before it exits
// (V8System's destructor deletes the platform). On x86-64, when the CPU
// has memory protection keys, the platform's DefaultThreadIsolatedAllocator
// holds one and then calls pkey_free: a filter without pkey_free kills it
// here with SIGSYS (#2490). AerolVM's own stop paths send SIGKILL, so
// without this check nothing would see that. A SIGTERM still reaches
// workerd at host shutdown or from an operator.
func drainsCleanly(t *testing.T, proc *os.Process, done <-chan struct{}, exitErr func() error) {
	t.Helper()
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM workerd: %v", err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("workerd did not exit within 30 s of SIGTERM")
	}
	err := exitErr()
	if err == nil {
		t.Log("workerd drained on SIGTERM and exited 0")
		return
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("workerd exit after SIGTERM = %v", err)
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Exited() {
		t.Fatalf("workerd exit after SIGTERM = %v; want a normal exit (a filter without pkey_free kills it with SIGSYS on x86-64, #2490)", err)
	}
	t.Logf("workerd drained on SIGTERM and exited with %v", err)
}

// v8UsesPKU reports whether V8 holds a memory protection key on this host
// (pku_test.go): the CPU has the keys, the kernel turned them on, and the
// kernel has the PKRU fix V8 checks for.
func v8UsesPKU(t *testing.T) bool {
	t.Helper()
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		t.Fatal(err)
	}
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	var release []byte
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		release = append(release, byte(c))
	}
	cpu, fix := cpuinfoHasPKU(string(raw)), kernelHasPkruFix(string(release))
	t.Logf("CPU has memory protection keys: %v; kernel %s has the PKRU fix: %v", cpu, release, fix)
	return cpu && fix
}

// jitlessWorkerd reports whether this workerd starts under --jitless
// (JitlessMinWorkerd). An older one must fail closed instead.
func jitlessWorkerd(t *testing.T, workerd string) bool {
	t.Helper()
	date, err := WorkerdVersion(context.Background(), workerd)
	if err != nil {
		t.Fatal(err)
	}
	ok := WorkerdRunsJitless(date)
	t.Logf("workerd %s runs jitless: %v", date, ok)
	return ok
}

// oldWorkerdAbort is what a workerd older than JitlessMinWorkerd prints
// when it stops itself under --jitless: it needs the WebAssembly global,
// which V8 has none of then (cloudflare/workerd#7907).
const oldWorkerdAbort = `expected lock.global().get(lock, "WebAssembly")`

// oldWorkerdFailsClosed checks a jitless start on a workerd too old for
// it: the start fails because workerd stopped itself on the missing
// WebAssembly global (its output says so), not by the filter and not for
// any other reason, so no group serves. A start that fails for another
// reason (no cgroup, a mount the container refuses) proves nothing about
// jitless, so it fails the test.
func oldWorkerdFailsClosed(t *testing.T, err error, out string) {
	t.Helper()
	if err == nil {
		t.Fatal("a workerd older than " + JitlessMinWorkerd + " started under --jitless")
	}
	if !strings.Contains(out, oldWorkerdAbort) {
		t.Fatalf("Start: %v; workerd's output lacks %q, so it did not stop for the missing WebAssembly global. Output:\n%s", err, oldWorkerdAbort, out)
	}
	if strings.Contains(err.Error(), "bad system call") {
		t.Fatalf("Start: %v; an old workerd aborts on its own under --jitless, so the filter should not be what stopped it", err)
	}
	t.Logf("workerd older than %s fails closed, as it should: %v", JitlessMinWorkerd, err)
}

// startCatchingStderr runs h.Start with this process's fd 2 pointed at a
// file, and answers what was written there and its error. In privilege
// mode single, workerd writes to sandboxd's stderr, which it takes at exec
// (Host.Start), so this is its output. Only for a start expected to fail:
// a workerd that kept running would keep writing to the file.
func startCatchingStderr(t *testing.T, ctx context.Context, h *Host) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "workerd-out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	saved, err := syscall.Dup(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Dup3(int(f.Fd()), 2, 0); err != nil {
		_ = syscall.Close(saved)
		t.Fatal(err)
	}
	startErr := h.Start(ctx)
	if err := syscall.Dup3(saved, 2, 0); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Close(saved)
	out, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out), startErr
}

// TestJitlessWorkerdUnderTheFilter runs a real workerd in the jail, as
// root, under each seccomp profile, enforced (#2358). With --jitless in
// its config, V8 never makes a page executable, so it serves under the
// jitless filter, which refuses PROT_EXEC on mprotect and on anonymous
// mmap. Without the flag V8 compiles code, and the same filter kills it;
// the JIT allowlist with the PROT_EXEC rules added, less pkey_mprotect,
// kills it too, so those rules and that name are what stop a JIT. On an
// x86-64 CPU with memory protection keys (v8UsesPKU), V8 makes code pages
// executable with pkey_mprotect, which the rules do not cover: there the
// JIT allowlist with the rules alone lets it run (CI run 52265078441), so
// pkey_mprotect must stay out of the jitless allowlist. Elsewhere V8 uses
// mprotect, and the rules kill it. The JIT profile is the control: it
// serves, with WebAssembly. A workerd older than JitlessMinWorkerd cannot
// run jitless at all; with one, the jitless row checks that it fails
// closed.
//
// On x86-64, workerd calls pkey_alloc as it starts, even with --jitless,
// so the jitless row is also the regression test for #2490.
//
// Needs root, cgroup v2 and a real workerd (SB_ISOLATE_WORKERD_PATH). CI
// runs it on x86-64 (test.yml isolate-jail-x86).
func TestJitlessWorkerdUnderTheFilter(t *testing.T) {
	workerd := realWorkerd(t)
	canJitless := jitlessWorkerd(t, workerd)
	cgRoot := jailE2ECgroupRoot(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(t.TempDir(), "jail")
	if err := PrepareJailBase(base, workerd); err != nil {
		t.Fatalf("PrepareJailBase: %v", err)
	}
	// With memory protection keys, the PROT_EXEC rules alone do not stop
	// V8's JIT: it serves, with WebAssembly.
	rulesAloneServe := ""
	if v8UsesPKU(t) {
		rulesAloneServe = "object"
	}
	t.Logf("V8 uses memory protection keys: %v", rulesAloneServe != "")
	for _, tc := range []struct {
		name     string
		jitless  bool // --jitless in workerd's config
		allow    []string
		rules    []SeccompArgRule
		wantWasm string // "" = workerd must die of the filter
	}{
		{"jitless, the jitless filter", true, SeccompAllowlist(true), SeccompArgRules(true), "undefined"},
		{"JIT, the jitless filter", false, SeccompAllowlist(true), SeccompArgRules(true), ""},
		{"JIT, the JIT filter less pkey_mprotect, and the PROT_EXEC rules", false, withoutSyscall(SeccompAllowlist(false), "pkey_mprotect"), SeccompArgRules(true), ""},
		{"JIT, the JIT filter and the PROT_EXEC rules", false, SeccompAllowlist(false), SeccompArgRules(true), rulesAloneServe},
		{"JIT, the JIT filter", false, SeccompAllowlist(false), SeccompArgRules(false), "object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := fmt.Sprintf("jitless-%t-%d-%d", tc.jitless, len(tc.allow), len(tc.rules))
			chroot := filepath.Join(base, group)
			h, err := NewHost(HostConfig{
				WorkerdPath:  workerd,
				GroupKey:     group,
				RunDir:       filepath.Join(chroot, JailRunDirName),
				StartTimeout: 30 * time.Second,
				Jail: JailConfig{
					Require: true, ChrootDir: chroot, UID: jitlessJailID, GID: jitlessJailID,
					CgroupRoot: cgRoot, CgroupName: "aerolvm-isolate-" + group,
					Jitless:     tc.jitless,
					SeccompMode: SeccompEnforce, SeccompAllow: tc.allow,
					SeccompArgRules: tc.rules, ShimPath: self,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if tc.jitless && !canJitless {
				out, err := startCatchingStderr(t, ctx, h)
				oldWorkerdFailsClosed(t, err, out)
				return
			}
			err = h.Start(ctx)
			if tc.wantWasm == "" {
				if err == nil {
					_ = h.Stop()
					t.Fatal("workerd started; want the filter to kill it")
				}
				if !strings.Contains(err.Error(), "bad system call") {
					t.Fatalf("Start: %v; want workerd killed by the filter (bad system call)", err)
				}
				t.Logf("refused as it should be: %v", err)
				return
			}
			if err != nil {
				t.Fatalf("jailed Start: %v", err)
			}
			defer h.Stop()
			raw, err := os.ReadFile(filepath.Join(chroot, JailRunDirName, "config.capnp"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(raw), `v8Flags = ["--jitless"]`); got != tc.jitless {
				t.Fatalf("config has --jitless: %v, want %v", got, tc.jitless)
			}
			if got, want := invokeProbe(t, h), jitlessProbeWant(tc.wantWasm); got != want {
				t.Fatalf("probe = %q, want %q", got, want)
			}
			h.mu.Lock()
			cmd, exited := h.cmd, h.exited
			h.mu.Unlock()
			drainsCleanly(t, cmd.Process, exited, func() error {
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.exitErr
			})
		})
	}
}

// rootJailLauncher is the helper's side of privilege mode split for the
// test: RootJail prepares the jail and builds the shim command, as the
// root helper does (internal/rootd hosts_workerd.go), with no cgroup.
type rootJailLauncher struct {
	r     RootJail
	mu    sync.Mutex
	procs map[string]*shimProcess
}

// shimProcess is a started shim. err is its Wait result once done closes.
type shimProcess struct {
	cmd  *exec.Cmd
	out  bytes.Buffer
	done chan struct{}
	err  error
}

func (p *shimProcess) Pid() int                        { return p.cmd.Process.Pid }
func (p *shimProcess) Signal(sig syscall.Signal) error { return p.cmd.Process.Signal(sig) }
func (p *shimProcess) Done() <-chan struct{}           { return p.done }
func (p *shimProcess) Close() error                    { return nil }
func (l *rootJailLauncher) Prepare(_ context.Context, g string) (string, error) {
	return l.r.Prepare(g)
}

func (l *rootJailLauncher) Start(_ context.Context, g string, _ Limits) (hostproc.Process, error) {
	cmd, err := l.r.Command(g)
	if err != nil {
		return nil, err
	}
	p := &shimProcess{cmd: cmd, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &p.out, &p.out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	l.mu.Lock()
	l.procs[g] = p
	l.mu.Unlock()
	return p, nil
}

func (l *rootJailLauncher) SetLimits(context.Context, string, Limits) error { return nil }

func (l *rootJailLauncher) Stop(_ context.Context, g string) error {
	l.mu.Lock()
	p := l.procs[g]
	l.mu.Unlock()
	if p != nil {
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	return l.r.Teardown(g)
}

func (l *rootJailLauncher) Open(context.Context, string, int, uint64) (hostproc.Process, error) {
	return nil, errors.New("not held")
}

func (l *rootJailLauncher) Groups(context.Context) ([]string, error) { return l.r.Groups() }

// TestJitlessWorkerdSplit is the privilege mode split half: the agent
// writes the config (Host, with a launcher) and the root helper builds the
// filter from its own SB_ISOLATE_JITLESS (RootJail.Jitless). Both on, the
// group serves with no WebAssembly. An agent that leaves the flag out
// under a helper that has it on fails closed: the filter kills workerd.
func TestJitlessWorkerdSplit(t *testing.T) {
	workerd := realWorkerd(t)
	canJitless := jitlessWorkerd(t, workerd)
	if os.Geteuid() != 0 {
		t.Skip("needs root: mounts and device nodes")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	r := RootJail{ChrootBase: base, WorkerdPath: workerd, UID: jitlessJailID, GID: jitlessJailID,
		AgentUID: jitlessAgentID, Jitless: true, SeccompMode: SeccompEnforce, ShimPath: self}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := r.PrepareBase(); err != nil {
		t.Fatalf("PrepareBase: %v", err)
	}
	for _, tc := range []struct {
		name         string
		agentJitless bool
		serves       bool
	}{
		{"both jitless", true, true},
		{"agent JIT, helper jitless", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := "split-" + strconv.FormatBool(tc.agentJitless)
			l := &rootJailLauncher{r: r, procs: map[string]*shimProcess{}}
			h, err := NewHost(HostConfig{
				WorkerdPath:  workerd,
				GroupKey:     group,
				RunDir:       r.RunDir(group),
				StartTimeout: 30 * time.Second,
				Launcher:     l,
				Jail: JailConfig{
					Require: true, ChrootDir: r.GroupDir(group), UID: jitlessJailID, GID: jitlessJailID,
					Jitless: tc.agentJitless,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			err = h.Start(ctx)
			if tc.agentJitless && !canJitless {
				l.mu.Lock()
				p := l.procs[group]
				l.mu.Unlock()
				if p == nil {
					t.Fatalf("Start: %v, and no workerd was started", err)
				}
				select {
				case <-p.done:
				case <-time.After(30 * time.Second):
					t.Fatalf("Start: %v, and workerd still runs", err)
				}
				oldWorkerdFailsClosed(t, err, p.out.String())
				return
			}
			if !tc.serves {
				if err == nil {
					_ = h.Stop()
					t.Fatal("workerd started; want the helper's filter to kill it")
				}
				l.mu.Lock()
				p := l.procs[group]
				l.mu.Unlock()
				if p == nil {
					t.Fatalf("Start: %v, and no workerd was started", err)
				}
				<-p.done
				var exit *exec.ExitError
				if !errors.As(p.err, &exit) {
					t.Fatalf("workerd exit = %v; want killed by the filter", p.err)
				}
				ws, ok := exit.Sys().(syscall.WaitStatus)
				if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGSYS {
					t.Fatalf("workerd exit = %v; want SIGSYS (killed by the filter)", p.err)
				}
				t.Logf("refused as it should be: %v; workerd %v", err, p.err)
				return
			}
			if err != nil {
				l.mu.Lock()
				p := l.procs[group]
				l.mu.Unlock()
				if p != nil {
					t.Logf("workerd output: %s", p.out.String())
				}
				t.Fatalf("Start: %v", err)
			}
			defer h.Stop()
			if got, want := invokeProbe(t, h), jitlessProbeWant("undefined"); got != want {
				t.Fatalf("probe = %q, want %q", got, want)
			}
			l.mu.Lock()
			p := l.procs[group]
			l.mu.Unlock()
			drainsCleanly(t, p.cmd.Process, p.done, func() error { return p.err })
		})
	}
}

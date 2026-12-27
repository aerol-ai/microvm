//go:build linux && integration

package isolate

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
)

// jailDumpableID is the jail user of TestJailedWorkerdIsNotDumpable: an id
// nothing else on a test host runs as.
const jailDumpableID = 61999

// TestJailedWorkerdIsNotDumpable runs a real workerd in the jail, as root,
// and checks the kernel rule jailWorkerdMode relies on. The shim's drop
// makes it not dumpable, but execve makes it dumpable by its own user again
// unless it cannot read the binary: with the execute-only /workerd, another
// process of the jail uid and gid can open neither workerd's /proc/<pid>/fd
// nor its environ, and those /proc files are root's (task_dump_owner; the
// /proc/<pid> folder itself keeps the process's uid, for ps). The control
// run with the binary readable (0755) shows the same probe getting in, so
// the test can see the hole it closes. Both runs serve a request under the
// production seccomp profile, enforced: workerd does not need to read its
// own binary. At 0711 it prints that it cannot open its executable to look
// for a compiled-in config, and goes on; sandboxd always passes a config.
//
// Needs root, cgroup v2, a real workerd (SB_ISOLATE_WORKERD_PATH) and
// fs.suid_dumpable at 0 or 2, which sandboxd itself requires for a jail.
func TestJailedWorkerdIsNotDumpable(t *testing.T) {
	workerd := os.Getenv("SB_ISOLATE_WORKERD_PATH")
	if workerd == "" {
		workerd = "/usr/local/bin/workerd"
	}
	if _, err := os.Stat(workerd); err != nil {
		t.Skipf("workerd not available at %s (set SB_ISOLATE_WORKERD_PATH): %v", workerd, err)
	}
	cgRoot := jailE2ECgroupRoot(t)
	if err := hostproc.CheckDropSafe(); err != nil {
		t.Skipf("sandboxd refuses a jail on this host: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	probeBin := copyForAnyUser(t, self)
	base := filepath.Join(t.TempDir(), "jail")
	if err := PrepareJailBase(base, workerd); err != nil {
		t.Fatalf("PrepareJailBase: %v", err)
	}
	staged := filepath.Join(base, jailBaseName, JailWorkerdPath)
	var st syscall.Stat_t
	if err := syscall.Stat(staged, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o777 != 0o711 || st.Uid != 0 {
		t.Fatalf("staged workerd is %o, owned by %d; want 0711, root's", st.Mode&0o777, st.Uid)
	}
	bundle, err := jsbundle.BuildFromSource("m.js", `export default { async fetch(r) { return new Response("jailed"); } };`, "")
	if err != nil {
		t.Fatal(err)
	}
	// The same profile production passes (internal/runtime/isolate
	// SeccompAllowlistFor wraps it; that package imports this one, so the
	// test cannot call it). An empty allowlist sends every syscall to the
	// kill action, and workerd dies before this test can check anything.
	allow, argRules := SeccompAllowlist(false), SeccompArgRules(false)
	if len(allow) == 0 {
		t.Fatal("SeccompAllowlist(false) is empty")
	}

	for _, tc := range []struct {
		name     string
		mode     os.FileMode
		dumpable bool
	}{
		{"execute-only", 0o711, false},
		{"control, readable", 0o755, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Groups hard-link the base's inode, so this is the mode the
			// group's /workerd has.
			if err := os.Chmod(staged, tc.mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(staged, jailWorkerdMode) })
			group := "dump-" + strconv.Itoa(int(tc.mode))
			chroot := filepath.Join(base, group)
			h, err := NewHost(HostConfig{
				WorkerdPath:  workerd,
				GroupKey:     group,
				RunDir:       filepath.Join(chroot, JailRunDirName),
				StartTimeout: 30 * time.Second,
				Jail: JailConfig{
					Require: true, ChrootDir: chroot, UID: jailDumpableID, GID: jailDumpableID,
					CgroupRoot: cgRoot, CgroupName: "aerolvm-isolate-" + group,
					SeccompMode: SeccompEnforce, SeccompAllow: allow,
					SeccompArgRules: argRules, ShimPath: self,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := h.Start(ctx); err != nil {
				t.Fatalf("jailed Start: %v", err)
			}
			defer h.Stop()
			if err := h.Load("sb-1", bundle); err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ctrl/", nil)
			resp, err := h.Invoke(ctx, "sb-1", req)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != "jailed" {
				t.Fatalf("Invoke = %d %q, want 200 jailed", resp.StatusCode, body)
			}

			pid := strconv.Itoa(h.PID())
			var pst syscall.Stat_t
			if err := syscall.Stat("/proc/"+pid+"/environ", &pst); err != nil {
				t.Fatal(err)
			}
			wantOwner := uint32(0)
			if tc.dumpable {
				wantOwner = jailDumpableID
			}
			if pst.Uid != wantOwner {
				t.Errorf("/proc/%s/environ is owned by %d, want %d", pid, pst.Uid, wantOwner)
			}

			probe := exec.Command(probeBin, dumpableProbeFlag, pid)
			probe.Env = []string{}
			probe.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: jailDumpableID, Gid: jailDumpableID, Groups: []uint32{}}}
			out, err := probe.CombinedOutput()
			if err != nil {
				t.Fatalf("probe: %v: %s", err, out)
			}
			got := string(out)
			t.Logf("probe as %d:%d on workerd %s: %s", jailDumpableID, jailDumpableID, pid, strings.ReplaceAll(strings.TrimSpace(got), "\n", "; "))
			lines := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					lines[k] = v
				}
			}
			for _, what := range []string{"fd", "environ"} {
				opened := lines[what] == "ok"
				denied := strings.HasSuffix(lines[what], "permission denied")
				switch {
				case tc.dumpable && !opened:
					t.Errorf("control: a process of the jail user could not open workerd's %s, so the test cannot see the hole: %s", what, got)
				case !tc.dumpable && (opened || !denied):
					t.Errorf("a process of the jail user opened workerd's %s (want permission denied): %s", what, got)
				}
			}
		})
	}
}

// copyForAnyUser copies the test binary into a new folder under the
// system temp folder that any user may pass through, for the probe: it
// runs as the jail user, outside the jail. `sudo go test` builds the
// binary in go's work folder, which is root's and 0700, so the jail user
// cannot exec it there; a binary built with -c and run from a folder like
// /usr/local/bin can, which is why a hand run never saw it.
func copyForAnyUser(t *testing.T, bin string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "isolate-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	dst := filepath.Join(dir, filepath.Base(bin))
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	// The umask may have taken bits off the mode OpenFile asked for.
	if err := os.Chmod(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	return dst
}

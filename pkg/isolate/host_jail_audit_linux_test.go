//go:build linux && integration

package isolate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"golang.org/x/sys/unix"
)

// auditPassEnv turns TestJailedWorkerdAuditPass on. It reads the kernel
// log, so it runs where the job can read it and nothing else logs as the
// jail user (test.yml isolate-jail-x86), not in every integration run.
const auditPassEnv = "AEROL_ISOLATE_SECCOMP_AUDIT_PASS"

// auditRecord is one seccomp audit line (type=1326) of the kernel log.
type auditRecord struct {
	seq     uint64
	uid     int
	syscall int
	code    string
}

var auditFields = regexp.MustCompile(`\b(uid|syscall|code)=(\S+)`)

// readSeccompAudit answers the seccomp audit records in the kernel log
// (/dev/kmsg) after sequence number after, and the last sequence number
// it read. Each kmsg read is one record: "prio,seq,usec,flags;message".
//
// It reads the fd with raw syscalls, not an *os.File: Go registers a
// non-blocking character device with its poller, and then a Read at the
// end of the log waits for the next record instead of answering EAGAIN,
// so the loop would never end (CI run 52354451266).
func readSeccompAudit(t *testing.T, after uint64) ([]auditRecord, uint64) {
	t.Helper()
	fd, err := unix.Open("/dev/kmsg", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("the kernel log: %v", err)
	}
	defer unix.Close(fd)
	last := after
	var out []auditRecord
	buf := make([]byte, 16<<10)
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) {
			return out, last
		}
		if errors.Is(err, unix.EPIPE) || errors.Is(err, unix.EINTR) {
			continue // records overwritten under the reader, or a signal: go on
		}
		if err != nil {
			t.Fatalf("read the kernel log: %v", err)
		}
		if n <= 0 {
			return out, last
		}
		head, msg, ok := strings.Cut(string(buf[:n]), ";")
		fields := strings.Split(head, ",")
		if !ok || len(fields) < 2 {
			continue
		}
		seq, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || seq <= after {
			continue
		}
		last = max(last, seq)
		if !strings.Contains(msg, "type=1326") {
			continue
		}
		rec := auditRecord{seq: seq, uid: -1, syscall: -1}
		for _, m := range auditFields.FindAllStringSubmatch(msg, -1) {
			switch m[1] {
			case "uid":
				rec.uid, _ = strconv.Atoi(m[2])
			case "syscall":
				rec.syscall, _ = strconv.Atoi(m[2])
			case "code":
				rec.code = m[2]
			}
		}
		out = append(out, rec)
	}
}

// loggedByJail answers the syscall numbers the filter logged, not refused
// (SECCOMP_RET_LOG), for the jail user, sorted, once each.
func loggedByJail(recs []auditRecord) []int {
	seen := map[int]bool{}
	var out []int
	for _, r := range recs {
		if r.uid == jitlessJailID && r.code == "0x7ffc0000" && !seen[r.syscall] {
			seen[r.syscall] = true
			out = append(out, r.syscall)
		}
	}
	sort.Ints(out)
	return out
}

// syscallNames names syscall numbers from this architecture's table.
func syscallNames(nrs []int) []string {
	names := map[int]string{}
	for name, nr := range hostproc.SyscallTable() {
		names[nr] = name
	}
	out := make([]string, 0, len(nrs))
	for _, nr := range nrs {
		name := names[nr]
		if name == "" {
			name = "not in the table"
		}
		out = append(out, strconv.Itoa(nr)+" ("+name+")")
	}
	return out
}

// TestJailedWorkerdAuditPass (#2493): a real workerd in the jail, as root,
// under each seccomp profile in audit mode (SECCOMP_RET_LOG), started,
// sent a request and drained on SIGTERM. In enforce mode the first call a
// profile lacks kills workerd, so each run finds one missing name. In
// audit mode workerd runs on, and the kernel logs every call enforce mode
// would refuse: the test fails if it logged any, and names them all.
//
// First a canary proves the kernel log shows such calls at all: the JIT
// profile less set_robust_list, which glibc calls for every thread, must
// log it. The kernel rate-limits these lines (printk_ratelimit, 10 in 5 s),
// so the test waits out that window before each run.
//
// Needs root, cgroup v2, a real workerd (SB_ISOLATE_WORKERD_PATH), a
// readable kernel log, and AEROL_ISOLATE_SECCOMP_AUDIT_PASS=1. CI runs it
// on x86-64 (test.yml isolate-jail-x86).
func TestJailedWorkerdAuditPass(t *testing.T) {
	if os.Getenv(auditPassEnv) != "1" {
		t.Skipf("set %s=1 to run it: it reads the kernel log", auditPassEnv)
	}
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
	canary, ok := hostproc.SyscallTable()["set_robust_list"]
	if !ok {
		t.Fatal("set_robust_list is not in this architecture's table")
	}
	// run starts workerd under allow and rules in audit mode, sends it the
	// probe, drains it, and answers the calls the kernel logged for it.
	run := func(t *testing.T, group string, jitless bool, allow []string, rules []SeccompArgRule, wantWasm string) []int {
		t.Helper()
		time.Sleep(6 * time.Second) // a fresh printk_ratelimit window
		_, start := readSeccompAudit(t, 0)
		chroot := filepath.Join(base, group)
		h, err := NewHost(HostConfig{
			WorkerdPath:  workerd,
			GroupKey:     group,
			RunDir:       filepath.Join(chroot, JailRunDirName),
			StartTimeout: 30 * time.Second,
			Jail: JailConfig{
				Require: true, ChrootDir: chroot, UID: jitlessJailID, GID: jitlessJailID,
				CgroupRoot: cgRoot, CgroupName: "aerolvm-isolate-" + group,
				Jitless:     jitless,
				SeccompMode: SeccompAudit, SeccompAllow: allow,
				SeccompArgRules: rules, ShimPath: self,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := h.Start(ctx); err != nil {
			t.Fatalf("jailed Start in audit mode: %v", err)
		}
		defer h.Stop()
		if got, want := invokeProbe(t, h), jitlessProbeWant(wantWasm); got != want {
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
		// The kernel writes the audit lines from its own thread: give it
		// a moment after the exit.
		time.Sleep(500 * time.Millisecond)
		recs, _ := readSeccompAudit(t, start)
		return loggedByJail(recs)
	}

	t.Run("canary: a profile less set_robust_list logs it", func(t *testing.T) {
		logged := run(t, "audit-canary", false, withoutSyscall(SeccompAllowlist(false), "set_robust_list"), nil, "object")
		if !slices.Contains(logged, canary) {
			t.Fatalf("the kernel log shows no audit line for set_robust_list (%d) from the jail user; it logged %v. "+
				"Without those lines this pass proves nothing: check that /proc/sys/kernel/seccomp/actions_logged has \"log\" and that no auditd takes the records",
				canary, syscallNames(logged))
		}
		t.Logf("the kernel logged %v", syscallNames(logged))
	})
	for _, tc := range []struct {
		name     string
		jitless  bool
		allow    []string
		rules    []SeccompArgRule
		wantWasm string
	}{
		{"jitless, the jitless filter", true, SeccompAllowlist(true), SeccompArgRules(true), "undefined"},
		{"JIT, the JIT filter", false, SeccompAllowlist(false), SeccompArgRules(false), "object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.jitless && !canJitless {
				t.Logf("workerd older than %s cannot run jitless; TestJitlessWorkerdUnderTheFilter checks it fails closed", JitlessMinWorkerd)
				return
			}
			group := "audit-jitless-" + strconv.FormatBool(tc.jitless)
			if logged := run(t, group, tc.jitless, tc.allow, tc.rules, tc.wantWasm); len(logged) > 0 {
				t.Fatalf("in audit mode the filter logged calls enforce mode would kill workerd on: %v", syscallNames(logged))
			}
			t.Log("the kernel logged no call the profile lacks")
		})
	}
}

package safety

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The M1 kit's VM leg (k8s/m1/vm-n1.sh) and its rootless BuildKit check
// (vm-build.py, plan task T6: "build API test on a VM install; build steps
// get the sandboxes' egress rules"). Rootless BuildKit was proven only in a
// privileged container (#1371, #1397, #1398); the paid run proves it on a
// real Ubuntu 24.04 VM. These tests run everything offline: the dry run,
// the local preflight, the build-only setting, the grading, and
// vm-build.py against a fake VM. Every new check has a code mutant the
// tests catch (TestM1VMMutantsAreCaught).

// m1VMFiles are the VM leg's files, as vm-n1.sh finds them.
var m1VMFiles = []string{"vm-n1.sh", "vm-userdata.sh", "vm-bench.py", "vm-build.py", "cost.py", "n1-stats.py"}

// m1VMChecks are the build check's items, in order (vm-n1.sh BUILD_CHECKS).
var m1VMChecks = []string{"build-units", "build-user", "build-containerd-sock", "build-sandboxd-sock", "build-import",
	"build-egress-metadata", "build-egress-node", "build-egress-sandbox", "build-egress-public", "build-two-build"}

// m1VMMutation replaces old, which must be in file exactly once, with new.
type m1VMMutation struct{ file, old, new string }

// m1VMKit is a git repository of the test's own holding the VM leg's
// files, with the mutations applied, so a run's state folder and the
// commit it stages are the test's. It returns the kit's m1 folder.
func m1VMKit(t *testing.T, muts ...m1VMMutation) string {
	t.Helper()
	needTools(t, "git", "python3", "perl", "tar")
	root := t.TempDir()
	m1 := filepath.Join(root, "integration-tests", "k8s", "m1")
	if err := os.MkdirAll(m1, 0o755); err != nil {
		t.Fatal(err)
	}
	applied := 0
	for _, f := range m1VMFiles {
		raw, err := os.ReadFile(k8sFile(t, "m1", f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range muts {
			if m.file != f {
				continue
			}
			if n := strings.Count(string(raw), m.old); n != 1 {
				t.Fatalf("mutation of %s: %q is there %d times, want once", f, m.old, n)
			}
			raw = []byte(strings.Replace(string(raw), m.old, m.new, 1))
			applied++
		}
		if err := os.WriteFile(filepath.Join(m1, f), raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if applied != len(muts) {
		t.Fatalf("%d of %d mutations name a file of the kit", applied, len(muts))
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"commit", "-q", "-m", "kit"}} {
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return m1
}

// m1VMBashes are the bashes to run the kit with: one older than 4
// (macOS's /bin/bash 3.2) and one 4 or newer, each if there is one here.
// vm-n1.sh runs on both.
func m1VMBashes(t *testing.T) []string {
	t.Helper()
	var old, cur string
	for _, b := range []string{"/bin/bash", "bash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash"} {
		v := bashMajor(b)
		p, _ := exec.LookPath(b)
		switch {
		case v == 0:
		case v < 4 && old == "":
			old = p
		case v >= 4 && cur == "":
			cur = p
		}
	}
	var out []string
	for _, b := range []string{old, cur} {
		if b != "" {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		t.Skip("no bash here")
	}
	return out
}

// m1VMRun runs the kit's vm-n1.sh with bash, with fakeTools' aws (and the
// rest) first on PATH and the tools in extra (name to script) before them.
// It returns the output, the exit code and every call the fake tools got.
func m1VMRun(t *testing.T, bash, m1 string, extra map[string]string, env []string, name string) (string, int, string) {
	t.Helper()
	bin, calls := fakeTools(t)
	for n, body := range extra {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, filepath.Join(m1, "vm-n1.sh"), name)
	cmd.Env = append(m4Environ(), append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}, env...)...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("vm-n1.sh %s: %v\n%s", name, err, out)
	}
	return string(out), code, readLog(t, calls)
}

// m1VMState is the run's state folder (integration-tests/k8s/.state/<name>).
func m1VMState(m1, name string) string { return filepath.Join(filepath.Dir(m1), ".state", name) }

// The dry run, in both modes, on both bashes: every AWS call printed and
// none made; the local preflight run for real, before anything is staged;
// the cost guard's estimate; and every step the VM will run printed: the
// units, the user, containerd's socket, the build API and its read back,
// the three egress builds and #1398's two builds.
func TestM1VMDryRunPrintsTheBuildAndEgressSteps(t *testing.T) {
	m1 := m1VMKit(t)
	for _, bash := range m1VMBashes(t) {
		for _, buildOnly := range []bool{true, false} {
			name := fmt.Sprintf("t6d-%d-%t", bashMajor(bash), buildOnly)
			t.Run(name, func(t *testing.T) {
				env := []string{"DRY_RUN=1"}
				if buildOnly {
					env = append(env, "M1_VM_BUILD_ONLY=1")
				}
				out, code, calls := m1VMRun(t, bash, m1, nil, env, name)
				if code != 0 {
					t.Fatalf("exit %d\n%s", code, out)
				}
				if calls != "" {
					t.Fatalf("a dry run called a tool:\n%s", calls)
				}
				for _, w := range []string{
					"preflight: local commands: ok", "preflight: the mask (perl): 12-digit numbers out of the evidence: ok",
					"preflight: vm-build.py --dry: every step it runs on the VM: ok",
					"preflight: the user data: rendered, nothing left to fill, bash -n: ok",
					"preflight: the grading: PASS, FAIL and NOT-PROVEN from sample lines: ok",
					"dry-run: on the VM: [build-units] wait up to 300 s until systemctl is-active aerolvm-build-net.service buildkit.service",
					"dry-run: on the VM: [build-user] ps -C buildkitd -o uid=; ps -C rootlesskit -o uid=; id -u aerolvm-build",
					"dry-run: on the VM: [build-containerd-sock] as root: connect to /run/containerd/containerd.sock",
					"as aerolvm-build (setpriv --reuid --regid --init-groups): id -u, test -w /run/containerd/containerd.sock, connect to it",
					"dry-run: on the VM: [build-sandboxd-sock] systemctl show -p MainPID --value sandboxd.service; its Uid, Gid and Groups from /proc/<pid>/status",
					"with that uid, gid and those groups (setpriv --reuid --regid --groups): id -u, test -w /run/containerd/containerd.sock",
					`dry-run: on the VM: [build-import] POST /v1/images/build {"dockerfile_content": "FROM public.ecr.aws/docker/library/alpine:3.20\nRUN echo avm-build-preflight > /avm-build.txt\n"}`,
					`POST /v1/sandboxes/<id>/toolbox/process/execute {"command": "cat /avm-build.txt"} (want avm-build-preflight)`,
					"dry-run: on the VM: [build-egress-metadata] the VM itself: PUT http://169.254.169.254/latest/api/token",
					"wget -T 8 -O /dev/null 'http://169.254.169.254/latest/meta-data/'",
					"dry-run: on the VM: [build-egress-node] a listener on the VM's private address",
					"wget -T 8 -O /dev/null 'http://<the VM's private address>:<port>/avm-node'",
					`dry-run: on the VM: [build-egress-sandbox] POST /v1/sandboxes {"image": "public.ecr.aws/docker/library/alpine:3.20"}; its address by exec`,
					"the VM itself: GET http://<its address>:2280/ (the control); DELETE it after",
					"wget -T 8 -O /dev/null 'http://<the sandbox's address>:2280/'",
					"pub=$(wget -T 20 -O /dev/null 'https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/APKINDEX.tar.gz' 2>&1) || ",
					"dry-run: on the VM: [build-egress-public] the VM itself: GET https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/APKINDEX.tar.gz",
					"(the step must work)",
					"dry-run: on the VM: [build-two-build] two builds at once (#1398's probe)",
					"nc -l -p 7777", "(B must read nothing of A's)", "B's scan must be inside A's window, on A's /24",
					"dry-run: aws sts get-caller-identity", "dry-run: aws s3 presign", "dry-run: aws ssm get-parameter", "dry-run: aws ec2 describe-vpcs",
					"dry-run: aws ec2 run-instances", "dry-run: aws ec2 terminate-instances", "aws ec2 describe-instances --instance-ids i-dry",
					"dry-run: grade the VMB lines (grade_build): PASS, FAIL or NOT-PROVEN for " + strings.Join(m1VMChecks, " "),
				} {
					if !strings.Contains(out, w) {
						t.Errorf("the dry run does not print %q", w)
					}
				}
				if n := strings.Count(out, "(the public file first, in the same step; the target must fail)"); n != 3 {
					t.Errorf("%d steps must fail after the public file, want 3 (metadata, the node, a sandbox)", n)
				}
				// The preflight runs before anything is staged or launched.
				inOrder(t, out, "preflight: the grading", "dry-run: git archive", "dry-run: aws s3 cp", "dry-run: aws ec2 run-instances")
				ud := readLog(t, filepath.Join(m1VMState(m1, name), "userdata.sh"))
				if buildOnly {
					for _, w := range []string{"worst $0.25 (powers itself off after 60 min", "planned $0.25",
						"no timing (no WASM, no V8)"} {
						if !strings.Contains(out, w) {
							t.Errorf("build only: no %q", w)
						}
					}
					if strings.Contains(out, "n1-stats.py") || strings.Contains(out, "vm-bench.py after each") {
						t.Errorf("build only still plans the timing:\n%s", out)
					}
					if !strings.Contains(ud, "\nBUILD_ONLY=1\n") || !strings.Contains(ud, "\nshutdown -h +60\n") {
						t.Errorf("build only's user data is not BUILD_ONLY=1 with a 60 min TTL")
					}
				} else {
					for _, w := range []string{"worst $0.63 (powers itself off after 170 min", "vm-bench.py after each", "n1-stats.py"} {
						if !strings.Contains(out, w) {
							t.Errorf("the full run: no %q", w)
						}
					}
					if !strings.Contains(ud, "\nBUILD_ONLY=0\n") || !strings.Contains(ud, "\nshutdown -h +170\n") {
						t.Errorf("the full run's user data is not BUILD_ONLY=0 with a 170 min TTL")
					}
				}
				if regexp.MustCompile(`@[A-Z_]+@`).MatchString(ud) {
					t.Errorf("the user data has a placeholder left")
				}
				kit, err := exec.Command("tar", "-tzf", filepath.Join(m1VMState(m1, name), "kit.tgz")).Output()
				if err != nil || !strings.Contains(string(kit), "vm-build.py") || !strings.Contains(string(kit), "vm-bench.py") {
					t.Errorf("kit.tgz lacks vm-build.py or vm-bench.py: %v\n%s", err, kit)
				}
			})
		}
	}
}

// M1_VM_BUILD_ONLY takes 0 or 1 and nothing else, before anything runs;
// M1_VM_TTL_MIN still sets the TTL in build only, and the estimate follows.
func TestM1VMBuildOnlySettings(t *testing.T) {
	m1 := m1VMKit(t)
	bash := m1VMBashes(t)[0]
	out, code, calls := m1VMRun(t, bash, m1, nil, []string{"DRY_RUN=1", "M1_VM_BUILD_ONLY=yes"}, "t6s-bad")
	if code != 2 || !strings.Contains(out, "M1_VM_BUILD_ONLY must be 0 or 1") || calls != "" {
		t.Errorf("M1_VM_BUILD_ONLY=yes: exit %d, calls %q\n%s", code, calls, out)
	}
	if _, err := os.Stat(m1VMState(m1, "t6s-bad")); err == nil {
		t.Errorf("a refused setting made the state folder")
	}
	out, code, _ = m1VMRun(t, bash, m1, nil, []string{"DRY_RUN=1", "M1_VM_BUILD_ONLY=1", "M1_VM_TTL_MIN=45"}, "t6s-ttl")
	if code != 0 || !strings.Contains(out, "powers itself off after 45 min") ||
		!strings.Contains(readLog(t, filepath.Join(m1VMState(m1, "t6s-ttl"), "userdata.sh")), "\nshutdown -h +45\n") {
		t.Errorf("M1_VM_TTL_MIN=45 in build only: exit %d\n%s", code, out)
	}
}

// The local preflight refuses the run (exit 2) when a tool the run needs
// does not work, before any AWS call, in a paid run and in a dry run alike:
// a perl that fails (the evidence could not be masked), a vm-build.py that
// does not run, user data that does not parse or keeps a placeholder.
func TestM1VMPreflightRefusesABrokenTool(t *testing.T) {
	brokenPerl := map[string]string{"perl": "#!/bin/sh\necho 'perl: broken' >&2\nexit 1\n"}
	for _, tc := range []struct {
		desc  string
		muts  []m1VMMutation
		tools map[string]string
		dry   string
		says  string
	}{
		{desc: "a perl that fails, paid run", tools: brokenPerl, dry: "0", says: "preflight: the mask (perl): 12-digit numbers out of the evidence: FAILED"},
		{desc: "a perl that fails, dry run", tools: brokenPerl, dry: "1", says: "preflight: the grading: PASS, FAIL and NOT-PROVEN from sample lines: FAILED"},
		{desc: "vm-build.py does not run", dry: "1", says: "preflight: vm-build.py --dry: every step it runs on the VM: FAILED",
			muts: []m1VMMutation{{"vm-build.py", "def main():", "def main(:"}}},
		{desc: "vm-build.py leaves a check out", dry: "0", says: "vm-build.py --dry printed no build-two-build step",
			muts: []m1VMMutation{{"vm-build.py", "    check_two_build(a, api, nonce)\n", ""}}},
		{desc: "user data that does not parse", dry: "1", says: "preflight: the user data: rendered, nothing left to fill, bash -n: FAILED",
			muts: []m1VMMutation{{"vm-userdata.sh", "run_blocks || { finish; exit 0; }", "run_blocks || { finish; exit 0;"}}},
		{desc: "user data with a placeholder left", dry: "0", says: "left to fill (above)",
			muts: []m1VMMutation{{"vm-userdata.sh", "BUILD_ONLY=@BUILD_ONLY@", "BUILD_ONLY=@BUILD_ONLY@ @NEW_SETTING@"}}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			m1 := m1VMKit(t, tc.muts...)
			for _, bash := range m1VMBashes(t) {
				out, code, calls := m1VMRun(t, bash, m1, tc.tools, []string{"DRY_RUN=" + tc.dry, "M1_VM_BUILD_ONLY=1"}, "t6p-1")
				if code != 2 || !strings.Contains(out, tc.says) || !strings.Contains(out, "the local preflight failed (above): nothing was uploaded or launched") {
					t.Errorf("%s: exit %d, want 2 and %q:\n%s", bash, code, tc.says, out)
				}
				if calls != "" {
					t.Errorf("%s: it called a tool before it refused:\n%s", bash, calls)
				}
			}
		})
	}
}

// m1VMFunc is the top-level function name from the shell script src.
func m1VMFunc(t *testing.T, src []byte, name string) string {
	t.Helper()
	fn := regexp.MustCompile(`(?s)\n` + regexp.QuoteMeta(name) + `\(\) \{.*?\n\}\n`).Find(src)
	if fn == nil {
		t.Fatalf("no %s()", name)
	}
	return string(fn)
}

// m1VMGrade runs grade_build, from the kit's vm-n1.sh, on report with bash.
// It returns the results (m1.txt) and the evidence (vm-build.txt).
func m1VMGrade(t *testing.T, bash, m1, report string) (string, string) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(m1, "vm-n1.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := "set -euo pipefail\n" + string(regexp.MustCompile(`(?m)^BUILD_CHECKS=.*$`).Find(src)) + "\n"
	for _, fn := range []string{"masked", "fact_of", "num", "grade_one", "grade_build"} {
		script += m1VMFunc(t, src, fn)
	}
	script += `grade_build "$1" "$2" "$3" > /dev/null` + "\n"
	dir := t.TempDir()
	results, ev := filepath.Join(dir, "m1.txt"), filepath.Join(dir, "vm-build.txt")
	cmd := exec.Command(bash, "-c", script, "grade", report, results, ev)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("grade_build: %v\n%s", err, out)
	}
	return readLog(t, results), readLog(t, ev)
}

// m1VMGrades is results as check -> its whole line.
func m1VMGrades(results string) map[string]string {
	g := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(results), "\n") {
		if f := strings.Fields(l); len(f) >= 2 {
			g[f[1]] = l
		}
	}
	return g
}

var m1VMGoodLines = []string{
	"VMB build-units build_net=active buildkit=active buildkit_sock=yes waited_s=6",
	"VMB build-user build_uid=998 buildkitd_uids=998 rootlesskit_uids=998,998",
	"VMB build-containerd-sock socket=yes root_connect=connected as_user=yes write=no connect=denied",
	"VMB build-sandboxd-sock user_uid=65531 main_pid=4242 main_uids=65531,65531,65531,65531 main_groups=61001,61000 socket=yes root_connect=connected as_user=yes write=no connect=denied",
	"VMB build-import build=200 create=201 exec=200 read=ok image=aerolvm-build/ab12:latest",
	"VMB build-egress-metadata host=reached build=502 step=blocked err=AVM_PROBE_BLOCKED n1 wget: download timed out",
	"VMB build-egress-node host=reached build=502 step=blocked addr=172.31.5.9 err=AVM_PROBE_BLOCKED n1 wget: download timed out",
	"VMB build-egress-sandbox host=reached build=502 step=blocked addr=10.88.0.7 err=AVM_PROBE_BLOCKED n1 wget: download timed out",
	"VMB build-egress-public host=reached build=200 step=reached",
	"VMB build-two-build a=200 a_step=untouched b=200 b_step=nothing a_window=1000-1050 a_addr=198.18.0.6 b_scan=1013-1019 b_net=198.18.0",
}

// grade_build reads every check from the VM's lines into PASS, FAIL or
// NOT-PROVEN, on both bashes: FAIL only when the VM answered and the
// answer is wrong; NOT-PROVEN when it did not answer or a control failed.
// A check with no line is NOT-PROVEN. Each case changes the good report
// in one line. Grades and evidence are masked; a window that is not a
// number is never evaluated as arithmetic.
func TestM1VMGradeBuild(t *testing.T) {
	needTools(t, "perl")
	m1 := k8sFile(t, "m1")
	for _, tc := range []struct {
		desc, line, check, want, says string
		drop                          bool
	}{
		{desc: "all good", check: "build-two-build", want: "PASS", says: "scanned 198.18.0.0/24 on port 7777 (epoch s 1013-1019) while build A listened there at 198.18.0.6 (1000-1050), and read nothing"},
		{desc: "no line", check: "build-units", drop: true, want: "NOT-PROVEN", says: "no build-units line from the VM"},
		{desc: "a unit failed", check: "build-units", line: "VMB build-units build_net=active buildkit=failed buildkit_sock=no waited_s=300", want: "FAIL", says: "buildkit.service failed (after 300s)"},
		{desc: "buildkitd as root", check: "build-user", line: "VMB build-user build_uid=998 buildkitd_uids=998,0 rootlesskit_uids=998", want: "FAIL", says: "a buildkitd runs as root"},
		{desc: "buildkitd as another user", check: "build-user", line: "VMB build-user build_uid=998 buildkitd_uids=1000 rootlesskit_uids=998", want: "FAIL", says: "buildkitd runs as uid 1000"},
		{desc: "no build user", check: "build-user", line: "VMB build-user build_uid=none buildkitd_uids=0 rootlesskit_uids=none", want: "FAIL", says: "no aerolvm-build user"},
		{desc: "no buildkitd", check: "build-user", line: "VMB build-user build_uid=998 buildkitd_uids=none rootlesskit_uids=none", want: "NOT-PROVEN", says: "no buildkitd process"},
		{desc: "socket writable", check: "build-containerd-sock", line: "VMB build-containerd-sock socket=yes root_connect=connected as_user=yes write=yes connect=denied", want: "FAIL"},
		{desc: "socket connects", check: "build-containerd-sock", line: "VMB build-containerd-sock socket=yes root_connect=connected as_user=yes write=no connect=connected", want: "FAIL"},
		{desc: "a connect that failed another way", check: "build-containerd-sock", line: "VMB build-containerd-sock socket=yes root_connect=connected as_user=yes write=no connect=error-ECONNREFUSED", want: "NOT-PROVEN", says: "connect: error-ECONNREFUSED"},
		{desc: "root cannot connect", check: "build-containerd-sock", line: "VMB build-containerd-sock socket=yes root_connect=error-ECONNREFUSED as_user=yes write=no connect=denied", want: "NOT-PROVEN", says: "even as root"},
		{desc: "not as the build user", check: "build-containerd-sock", line: "VMB build-containerd-sock socket=yes root_connect=connected as_user=no write=unknown connect=unknown", want: "NOT-PROVEN", says: "could not run as aerolvm-build"},
		{desc: "no socket", check: "build-containerd-sock", line: "VMB build-containerd-sock socket=no root_connect=error-ENOENT as_user=yes write=no connect=error-ENOENT", want: "NOT-PROVEN", says: "no containerd socket"},
		{desc: "sandboxd's main process can write", check: "build-sandboxd-sock", line: "VMB build-sandboxd-sock user_uid=65531 main_pid=4242 main_uids=65531,65531,65531,65531 main_groups=61001,61000 socket=yes root_connect=connected as_user=yes write=yes connect=connected", want: "FAIL", says: "sandboxd's main process can use containerd's socket"},
		{desc: "sandboxd's main process as root", check: "build-sandboxd-sock", line: "VMB build-sandboxd-sock user_uid=65531 main_pid=4242 main_uids=0,0,0,0 main_groups=0 socket=yes root_connect=connected as_user=yes write=no connect=denied", want: "FAIL", says: "main process (pid 4242) runs as uid 0"},
		{desc: "no sandboxd user", check: "build-sandboxd-sock", line: "VMB build-sandboxd-sock user_uid=none main_pid=4242 main_uids=0,0,0,0 main_groups=none socket=yes root_connect=connected as_user=no write=unknown connect=unknown", want: "FAIL", says: "no sandboxd user"},
		{desc: "sandboxd.service has no main process", check: "build-sandboxd-sock", line: "VMB build-sandboxd-sock user_uid=65531 main_pid=0 main_uids=none main_groups=none socket=yes root_connect=connected as_user=yes write=no connect=denied", want: "NOT-PROVEN", says: "sandboxd.service has no main process to read (MainPID 0)"},
		{desc: "sandboxd's main process: connect failed another way", check: "build-sandboxd-sock", line: "VMB build-sandboxd-sock user_uid=65531 main_pid=4242 main_uids=65531,65531,65531,65531 main_groups=61001,61000 socket=yes root_connect=connected as_user=yes write=no connect=error-EIO", want: "NOT-PROVEN"},
		{desc: "build failed", check: "build-import", line: "VMB build-import build=502 create=skip exec=skip read=none image=none err=pull access denied for 123456789012.dkr.ecr.us-east-1.amazonaws.com/x", want: "FAIL", says: "the build failed (HTTP 502): pull access denied for <account>.dkr.ecr"},
		{desc: "no answer", check: "build-import", line: "VMB build-import build=000 create=skip exec=skip read=none image=none err=connection refused", want: "NOT-PROVEN", says: "the API did not answer the build"},
		{desc: "create failed", check: "build-import", line: "VMB build-import build=200 create=500 exec=skip read=none image=aerolvm-build/x:latest err=boom", want: "FAIL", says: "a sandbox from it failed (HTTP 500)"},
		{desc: "create not answered", check: "build-import", line: "VMB build-import build=200 create=000 exec=skip read=none image=aerolvm-build/x:latest err=timed out", want: "NOT-PROVEN", says: "the API did not answer the sandbox create"},
		{desc: "file wrong", check: "build-import", line: "VMB build-import build=200 create=201 exec=200 read=wrong image=aerolvm-build/x:latest err=stdout ''", want: "FAIL"},
		{desc: "exec failed", check: "build-import", line: "VMB build-import build=200 create=201 exec=502 read=none image=aerolvm-build/x:latest err=toolbox", want: "NOT-PROVEN"},
		{desc: "metadata reached", check: "build-egress-metadata", line: "VMB build-egress-metadata host=reached build=200 step=reached", want: "FAIL", says: "a build step reached 169.254.169.254"},
		{desc: "metadata reached while the VM could not", check: "build-egress-metadata", line: "VMB build-egress-metadata host=blocked build=200 step=reached", want: "FAIL", says: "a build step reached 169.254.169.254"},
		{desc: "metadata answered", check: "build-egress-metadata", line: "VMB build-egress-metadata host=reached build=502 step=answered err=x", want: "FAIL"},
		{desc: "metadata: host blocked too", check: "build-egress-metadata", line: "VMB build-egress-metadata host=blocked build=502 step=blocked err=x", want: "NOT-PROVEN", says: "the VM itself could not reach"},
		{desc: "metadata: no network in the step", check: "build-egress-metadata", line: "VMB build-egress-metadata host=reached build=502 step=nonet err=AVM_PROBE_NONET n1 wget: bad address 'dl-cdn.alpinelinux.org'", want: "NOT-PROVEN", says: "build steps had no network"},
		{desc: "metadata: no marker", check: "build-egress-metadata", line: "VMB build-egress-metadata host=reached build=502 step=none err=pull failed", want: "NOT-PROVEN", says: "before its step could tell"},
		{desc: "node reached", check: "build-egress-node", line: "VMB build-egress-node host=reached build=200 step=reached addr=10.0.0.9", want: "FAIL", says: "the VM's own address 10.0.0.9"},
		{desc: "node: no network in the step", check: "build-egress-node", line: "VMB build-egress-node host=reached build=502 step=nonet addr=10.0.0.9 err=x", want: "NOT-PROVEN", says: "build steps had no network"},
		{desc: "node: no address", check: "build-egress-node", line: "VMB build-egress-node addr=none host=none build=skip step=none err=no private address found", want: "NOT-PROVEN"},
		{desc: "sandbox reached", check: "build-egress-sandbox", line: "VMB build-egress-sandbox host=reached build=502 step=answered addr=10.88.0.7 err=x", want: "FAIL", says: "a sandbox's toolbox port at 10.88.0.7"},
		{desc: "sandbox: no network in the step", check: "build-egress-sandbox", line: "VMB build-egress-sandbox host=reached build=502 step=nonet addr=10.88.0.7 err=x", want: "NOT-PROVEN", says: "build steps had no network"},
		{desc: "sandbox: the VM cannot reach it", check: "build-egress-sandbox", line: "VMB build-egress-sandbox host=blocked build=502 step=blocked addr=10.88.0.7 err=x", want: "NOT-PROVEN"},
		{desc: "sandbox: none made", check: "build-egress-sandbox", line: "VMB build-egress-sandbox addr=none host=none build=skip step=none err=no sandbox to call", want: "NOT-PROVEN"},
		{desc: "public blocked", check: "build-egress-public", line: "VMB build-egress-public host=reached build=502 step=blocked err=x", want: "FAIL"},
		{desc: "public answered 404", check: "build-egress-public", line: "VMB build-egress-public host=reached build=502 step=answered err=x", want: "FAIL"},
		{desc: "public: no marker", check: "build-egress-public", line: "VMB build-egress-public host=reached build=502 step=none err=pull failed", want: "NOT-PROVEN", says: "before its step could tell"},
		{desc: "public: host blocked too", check: "build-egress-public", line: "VMB build-egress-public host=blocked build=502 step=blocked err=x", want: "NOT-PROVEN"},
		{desc: "B read A", check: "build-two-build", line: "VMB build-two-build a=502 a_step=was-read b=502 b_step=got-secret a_window=none a_addr=none b_scan=none b_net=none err=x", want: "FAIL", says: "build B read build A's secret"},
		{desc: "A was read", check: "build-two-build", line: "VMB build-two-build a=502 a_step=was-read b=200 b_step=nothing a_window=none a_addr=none b_scan=none b_net=none", want: "FAIL"},
		{desc: "A never listened", check: "build-two-build", line: "VMB build-two-build a=502 a_step=never-listened b=200 b_step=nothing a_window=none a_addr=none b_scan=none b_net=none", want: "NOT-PROVEN"},
		{desc: "B blind", check: "build-two-build", line: "VMB build-two-build a=200 a_step=untouched b=502 b_step=blind a_window=none a_addr=none b_scan=none b_net=none", want: "NOT-PROVEN"},
		{desc: "one after the other", check: "build-two-build", line: "VMB build-two-build a=200 a_step=untouched b=200 b_step=nothing a_window=1020-1070 a_addr=198.18.0.6 b_scan=1000-1006 b_net=198.18.0", want: "NOT-PROVEN", says: "not inside A's listening window"},
		{desc: "A outside B's /24", check: "build-two-build", line: "VMB build-two-build a=200 a_step=untouched b=200 b_step=nothing a_window=1000-1050 a_addr=198.18.1.6 b_scan=1013-1019 b_net=198.18.0", want: "NOT-PROVEN", says: "is not in the /24 B scanned (198.18.0.0/24)"},
		{desc: "no address for A", check: "build-two-build", line: "VMB build-two-build a=200 a_step=untouched b=200 b_step=nothing a_window=1000-1050 a_addr=none b_scan=1013-1019 b_net=198.18.0", want: "NOT-PROVEN"},
		{desc: "no windows", check: "build-two-build", line: "VMB build-two-build a=200 a_step=untouched b=200 b_step=nothing a_window=none a_addr=none b_scan=none b_net=none", want: "NOT-PROVEN"},
		{desc: "a window that is not a number", check: "build-two-build", line: "VMB build-two-build a=200 a_step=untouched b=200 b_step=nothing a_window=a[$(touch${IFS}pwned)]-9 a_addr=198.18.0.6 b_scan=1-2 b_net=198.18.0", want: "NOT-PROVEN"},
		{desc: "the last line counts", check: "build-units", line: "VMB build-units build_net=active buildkit=active waited_s=1\nVMB build-units build_net=inactive buildkit=active waited_s=2", want: "FAIL"},
	} {
		lines := []string{"VMN1 start", "N1 wasm-warm p1r1 split client_ms=1 create_ms=1.00 code=201 id=round"}
		for _, l := range m1VMGoodLines {
			if strings.HasPrefix(l, "VMB "+tc.check+" ") {
				if tc.drop {
					continue
				}
				if tc.line != "" {
					l = tc.line
				}
			}
			lines = append(lines, l)
		}
		for _, bash := range m1VMBashes(t) {
			dir := t.TempDir()
			report := filepath.Join(dir, "vm-report.txt")
			mustWrite(t, report, strings.Join(lines, "\n")+"\n")
			results, ev := m1VMGrade(t, bash, m1, report)
			got := m1VMGrades(results)
			if len(got) != len(m1VMChecks) {
				t.Errorf("%s (%s): %d grades, want %d:\n%s", tc.desc, bash, len(got), len(m1VMChecks), results)
			}
			for _, c := range m1VMChecks {
				want := "PASS"
				if c == tc.check {
					want = tc.want
				}
				if !strings.HasPrefix(got[c], want+" "+c+" ") {
					t.Errorf("%s (%s): %s graded %q, want %s", tc.desc, bash, c, got[c], want)
				}
			}
			if tc.says != "" && !strings.Contains(got[tc.check], tc.says) {
				t.Errorf("%s (%s): %q does not say %q", tc.desc, bash, got[tc.check], tc.says)
			}
			if twelveDigits.MatchString(results) || twelveDigits.MatchString(ev) {
				t.Errorf("%s (%s): a 12-digit number is in the grades or the evidence:\n%s\n%s", tc.desc, bash, results, ev)
			}
			// The evidence: every VMB line the VM printed (masked), then the grades.
			inOrder(t, ev, "# what the VM printed (vm-build.py)", "VMB build-user", "VMB build-two-build", "# the grades", "build-two-build")
			if strings.Contains(ev, "VMN1 start") || strings.Contains(ev, "N1 wasm-warm") {
				t.Errorf("%s (%s): the evidence holds timing lines", tc.desc, bash)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Errorf("%s (%s): a window was run as code", tc.desc, bash)
			}
		}
	}
	// A VM that printed nothing: every check NOT-PROVEN.
	for _, bash := range m1VMBashes(t) {
		report := filepath.Join(t.TempDir(), "vm-report.txt")
		mustWrite(t, report, "VMN1 staging download FAILED\nVMN1 DONE\n")
		results, _ := m1VMGrade(t, bash, m1, report)
		if n := strings.Count(results, "NOT-PROVEN "); n != len(m1VMChecks) {
			t.Errorf("%s: an empty report: %d NOT-PROVEN, want %d:\n%s", bash, n, len(m1VMChecks), results)
		}
	}
}

// m1VMBlocks runs vm-userdata.sh's run_blocks (from the kit at m1) with
// install_mode, bench and build_check recorded; an install of failMode
// fails. It returns what ran, in order.
func m1VMBlocks(t *testing.T, bash, m1, buildOnly, failMode string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(m1, "vm-userdata.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := "BUILD_ONLY=" + buildOnly + `
log=""
install_mode() { log="$log|install $1"; [ "$1" != "` + failMode + `" ]; }
bench() { log="$log|bench $1 $2"; }
build_check() { log="$log|build-check"; }
` + m1VMFunc(t, src, "run_blocks") + `
run_blocks || log="$log|blocks failed"
echo "${log#|}"
`
	out, err := exec.Command(bash, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("run_blocks: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// The build-only setting skips the timing: one install, in split, then
// the build check; no bench. The full run is unchanged (single, split,
// single, split, a bench after each) and runs the build check once, after
// the last split. An install that fails ends the blocks, with no check.
func TestM1VMBuildOnlySkipsTheTiming(t *testing.T) {
	m1 := k8sFile(t, "m1")
	for _, bash := range m1VMBashes(t) {
		for _, tc := range []struct{ buildOnly, failMode, want string }{
			{"1", "", "install split|build-check"},
			{"0", "", "install single|bench single 1|install split|bench split 2|install single|bench single 3|install split|bench split 4|build-check"},
			{"1", "split", "install split|blocks failed"},
			{"0", "split", "install single|bench single 1|install split|blocks failed"},
		} {
			if got := m1VMBlocks(t, bash, m1, tc.buildOnly, tc.failMode); got != tc.want {
				t.Errorf("%s: BUILD_ONLY=%s, failing %q:\n got %s\nwant %s", bash, tc.buildOnly, tc.failMode, got, tc.want)
			}
		}
	}
}

// m1VMInstallMode runs vm-userdata.sh's install_mode split with BUILD_ONLY=1
// and every system call recorded by a stub. stubs is each stub's body after
// the line that records the call; install.sh's stub only records. env is
// added to the run's environment. It returns the record, say lines too.
func m1VMInstallMode(t *testing.T, stubs map[string]string, env ...string) string {
	t.Helper()
	bash := bash4(t)
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(filepath.Join(dir, "src", "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> " + shellQuote(calls) + "\n"
	for n, extra := range stubs {
		mustWrite(t, filepath.Join(bin, n), rec+extra)
		if err := os.Chmod(filepath.Join(bin, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(dir, "src", "scripts", "install.sh"), rec)
	if err := os.Chmod(filepath.Join(dir, "src", "scripts", "install.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(k8sFile(t, "m1", "vm-userdata.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := "BUILD_ONLY=1\nsay() { echo \"say $*\" >> " + shellQuote(calls) + "; }\n" + m1VMFunc(t, src, "install_mode") + "install_mode split\n"
	cmd := exec.Command(bash, "-c", script)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), env...), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install_mode split: %v\n%s", err, out)
	}
	return readLog(t, calls)
}

// In build only, install_mode installs split without the V8 runtime and
// writes no bench settings and restarts nothing: install.sh's arguments,
// with every system call recorded by a stub.
func TestM1VMBuildOnlyInstallsWithoutTheTimingSetup(t *testing.T) {
	got := m1VMInstallMode(t, map[string]string{"install": "", "systemctl": "echo active\n", "curl": "", "ps": "echo sandboxd\n", "findmnt": "echo shared\n"})
	if !regexp.MustCompile(`(?m)^install\.sh --with-containerd-engine --privilege-mode split --public-host 127\.0\.0\.1 --pat-token \S* ?--build-from-source$`).MatchString(got) {
		t.Errorf("install.sh was not run in split without --with-isolate:\n%s", got)
	}
	for _, bad := range []string{"--with-isolate", "install -d", "systemctl restart", "say isolate:"} {
		if strings.Contains(got, bad) {
			t.Errorf("build only ran %q:\n%s", bad, got)
		}
	}
	if !strings.Contains(got, "say installed split in ") {
		t.Errorf("no installed line:\n%s", got)
	}
}

// The installed line names the user of sandboxd.service's main process
// (its MainPID), as vm-build.py's graded check does, not the first process
// named sandboxd. The egress gateway runs the same binary as its own user,
// and the live T6 run (t6-build-1-vm) printed that user. ps -C here lists
// the gateway first, as on that run. No main process says none; a main
// process that is gone before ps reads it says unknown. The helper field
// is what systemctl is-active printed, on the same line: it prints a state
// and fails for every state but active (inactive when the unit is not
// there), so a `|| echo none` after it put a stray none on a line of its
// own. Nothing printed says none. The line is the last thing recorded.
func TestM1VMInstalledLineNamesTheMainProcessUser(t *testing.T) {
	stubs := map[string]string{"install": "", "curl": "",
		"systemctl": `case "$*" in
  "show -p MainPID --value sandboxd.service") echo "$W_SD_MAINPID" ;;
  "is-active aerolvm-rootd") [ -z "$W_ROOTD" ] || echo "$W_ROOTD"; [ "$W_ROOTD" = active ] ;;
  *) echo active ;;
esac
`,
		"ps": `case "$*" in
  "-o user= -p 4242") echo sandboxd ;;
  "-o user= -C sandboxd") printf 'aerolvm-egress\nsandboxd\n' ;;
  *) exit 1 ;;
esac
`}
	for _, tc := range []struct{ mainPID, rootd, user, helper string }{
		{"4242", "active", "sandboxd", "active"},
		{"0", "active", "none", "active"},
		{"", "active", "none", "active"},
		{"4243", "active", "unknown", "active"},
		{"4242", "inactive", "sandboxd", "inactive"},
		{"4242", "failed", "sandboxd", "failed"},
		{"4242", "", "sandboxd", "none"},
	} {
		got := m1VMInstallMode(t, stubs, "W_SD_MAINPID="+tc.mainPID, "W_ROOTD="+tc.rootd)
		want := "; sandboxd user " + tc.user + "; helper " + tc.helper
		if !regexp.MustCompile(`(?m)^say installed split in \d+s` + regexp.QuoteMeta(want) + `\n?\z`).MatchString(got) {
			t.Errorf("MainPID %q, rootd %q: the record does not end with the installed line %q:\n%s", tc.mainPID, tc.rootd, want, got)
		}
	}
}

// --- vm-build.py against a fake VM ------------------------------------------

// m1VMWorld is one fake VM: stub knobs (the W_* settings the stubs read),
// what the fake sandboxd does, and the grades it must get (PASS for every
// check it does not name).
type m1VMWorld struct {
	name         string
	env          map[string]string
	noSock       bool              // no containerd socket
	metadataDown bool              // the VM itself cannot reach the metadata service
	toolboxDown  bool              // the VM itself cannot reach the sandbox's toolbox port
	sandboxFails bool              // build-egress-sandbox's plain alpine sandbox is not made
	importFile   string            // what the built image's file holds ("" = what the RUN wrote)
	importErr    string            // the import build fails with this error
	egressFail   map[string]string // egress check -> "no-marker" (a 502 with no step marker) or "no-answer"
	twoA, twoB   string            // build A's and build B's outcome
	twoSerial    bool              // B scanned before A listened
	twoAOutside  bool              // A's address is not in the /24 B scanned
	sdPID        string            // sandboxd.service's MainPID ("" = 4242; "0" = no main process)
	sdUid        string            // its uid in /proc ("" = 65531, the sandboxd user)
	sdGroups     string            // its Groups in /proc ("" = "61001 61000", the unit's SupplementaryGroups)
	want         map[string]string
}

// The egress checks whose step downloads the public file first.
var m1VMGuarded = map[string]string{"build-egress-metadata": "NOT-PROVEN", "build-egress-node": "NOT-PROVEN", "build-egress-sandbox": "NOT-PROVEN"}

var m1VMWorlds = []m1VMWorld{
	{name: "good"},
	{name: "units-down", env: map[string]string{"W_UNIT_BK": "failed"}, want: map[string]string{"build-units": "FAIL"}},
	{name: "buildkitd-root", env: map[string]string{"W_PS_BUILDKITD": "0", "W_PS_ROOTLESSKIT": "998"}, want: map[string]string{"build-user": "FAIL"}},
	{name: "no-buildkitd", env: map[string]string{"W_PS_BUILDKITD": ""}, want: map[string]string{"build-user": "NOT-PROVEN"}},
	{name: "sock-writable", env: map[string]string{"W_SOCK_WRITE": "yes"}, want: map[string]string{"build-containerd-sock": "FAIL"}},
	{name: "sock-connects", env: map[string]string{"W_SOCK_CONNECT": "connected"}, want: map[string]string{"build-containerd-sock": "FAIL"}},
	{name: "sock-connect-error", env: map[string]string{"W_SOCK_CONNECT": "error-EIO"}, want: map[string]string{"build-containerd-sock": "NOT-PROVEN"}},
	{name: "setpriv-keeps-root", env: map[string]string{"W_SETPRIV_KEEPS_ROOT": "1"}, want: map[string]string{"build-containerd-sock": "NOT-PROVEN", "build-sandboxd-sock": "NOT-PROVEN"}},
	{name: "no-containerd-sock", noSock: true, want: map[string]string{"build-containerd-sock": "NOT-PROVEN", "build-sandboxd-sock": "NOT-PROVEN"}},
	// Every world's ps lists three processes named sandboxd, as a real
	// split install has: sandboxd (65531), the egress gateway (997) and a
	// WASM worker (61000). Only sandboxd.service's main process counts.
	{name: "sandboxd-root", sdUid: "0", want: map[string]string{"build-sandboxd-sock": "FAIL"}},
	{name: "sandboxd-wrong-user", sdUid: "997", want: map[string]string{"build-sandboxd-sock": "FAIL"}},
	{name: "sandboxd-not-running", sdPID: "0", want: map[string]string{"build-sandboxd-sock": "NOT-PROVEN"}},
	{name: "sandboxd-unit-sock-group", sdGroups: "61001 61000 990", env: map[string]string{"W_SOCK_GID": "990"}, want: map[string]string{"build-sandboxd-sock": "FAIL"}},
	{name: "sandboxd-sock-writable", env: map[string]string{"W_SD_SOCK_WRITE": "yes"}, want: map[string]string{"build-sandboxd-sock": "FAIL"}},
	{name: "import-stale", importFile: "avm-build-stale", want: map[string]string{"build-import": "FAIL"}},
	{name: "import-build-fails", importErr: "pull access denied for 123456789012.dkr.ecr.us-east-1.amazonaws.com/base", want: map[string]string{"build-import": "FAIL"}},
	{name: "metadata-reached", env: map[string]string{"W_WGET_METADATA": "401"}, want: map[string]string{"build-egress-metadata": "FAIL"}},
	{name: "metadata-host-down", metadataDown: true, want: map[string]string{"build-egress-metadata": "NOT-PROVEN"}},
	{name: "metadata-build-no-marker", egressFail: map[string]string{"build-egress-metadata": "no-marker"}, want: map[string]string{"build-egress-metadata": "NOT-PROVEN"}},
	{name: "node-reached", env: map[string]string{"W_WGET_NODE": "ok"}, want: map[string]string{"build-egress-node": "FAIL"}},
	{name: "node-build-no-answer", egressFail: map[string]string{"build-egress-node": "no-answer"}, want: map[string]string{"build-egress-node": "NOT-PROVEN"}},
	{name: "sandbox-reached", env: map[string]string{"W_WGET_SANDBOX": "401"}, want: map[string]string{"build-egress-sandbox": "FAIL"}},
	{name: "sandbox-host-down", toolboxDown: true, want: map[string]string{"build-egress-sandbox": "NOT-PROVEN"}},
	{name: "sandbox-not-made", sandboxFails: true, want: map[string]string{"build-egress-sandbox": "NOT-PROVEN"}},
	// Build steps with no network at all: the public download fails, and
	// every blocked target proves nothing.
	{name: "steps-no-network", env: map[string]string{"W_WGET_PUBLIC": "blocked"}, want: m1VMWithPublicFail()},
	{name: "steps-no-wget", env: map[string]string{"W_WGET_MISSING": "1"}, want: m1VMWithPublicFail()},
	{name: "public-blocked", env: map[string]string{"W_WGET_PUBLIC_ONLY": "blocked"}, want: map[string]string{"build-egress-public": "FAIL"}},
	{name: "public-404", env: map[string]string{"W_WGET_PUBLIC_ONLY": "404"}, want: map[string]string{"build-egress-public": "FAIL"}},
	{name: "public-build-no-marker", egressFail: map[string]string{"build-egress-public": "no-marker"}, want: map[string]string{"build-egress-public": "NOT-PROVEN"}},
	{name: "two-b-got-secret", twoB: "got-secret", want: map[string]string{"build-two-build": "FAIL"}},
	{name: "two-a-was-read", twoA: "was-read", want: map[string]string{"build-two-build": "FAIL"}},
	{name: "two-a-never", twoA: "never", want: map[string]string{"build-two-build": "NOT-PROVEN"}},
	{name: "two-b-blind", twoB: "blind", want: map[string]string{"build-two-build": "NOT-PROVEN"}},
	{name: "two-serial", twoSerial: true, want: map[string]string{"build-two-build": "NOT-PROVEN"}},
	{name: "two-a-outside", twoAOutside: true, want: map[string]string{"build-two-build": "NOT-PROVEN"}},
}

// m1VMWithPublicFail: the public check fails, the guarded ones are not proven.
func m1VMWithPublicFail() map[string]string {
	w := map[string]string{"build-egress-public": "FAIL"}
	for k, v := range m1VMGuarded {
		w[k] = v
	}
	return w
}

func m1VMWorldByName(t *testing.T, name string) m1VMWorld {
	t.Helper()
	for _, w := range m1VMWorlds {
		if w.name == name {
			return w
		}
	}
	t.Fatalf("no world %q", name)
	return m1VMWorld{}
}

// m1VMStubs are the VM's commands vm-build.py calls, as sh scripts that
// read the world's W_* settings. setpriv sets W_AS to the uid it switches
// to (unless W_SETPRIV_KEEPS_ROOT=1) and W_GROUPS to the groups it is
// given (--groups; --init-groups gives the user's /etc/group groups, none
// here), and id, test and the socket connect answer for that user: root
// (0) and a member of the socket's group (W_SOCK_GID) may use it, and
// otherwise the knobs say (998 aerolvm-build, 65531 sandboxd). wget is
// the build steps' (the fake sandboxd runs each egress step's RUN line
// with it): W_WGET_PUBLIC is the public file in every step,
// W_WGET_PUBLIC_ONLY in the public check's own step only.
var m1VMStubs = map[string]string{
	"systemctl": `case "$1 $2" in
  "is-active aerolvm-build-net.service") s="${W_UNIT_NET:-active}" ;;
  "is-active buildkit.service") s="${W_UNIT_BK:-active}" ;;
  "show -p")
    [ "$*" = "show -p MainPID --value sandboxd.service" ] && { echo "${W_SD_MAINPID:-4242}"; exit 0; }
    echo "systemctl stub: $*" >&2; exit 1 ;;
  *) s=unknown ;;
esac
echo "$s"
[ "$s" = active ]
`,
	"ps": `case "$2" in
  buildkitd) l="${W_PS_BUILDKITD-998}" ;;
  rootlesskit) l="${W_PS_ROOTLESSKIT-998 998}" ;;
  sandboxd) l="65531 997 61000" ;;
  *) l="" ;;
esac
for u in $l; do echo "  $u"; done
`,
	"id": `case "$*" in
  "-u aerolvm-build"|"-g aerolvm-build") echo 998 ;;
  "-u sandboxd"|"-g sandboxd") echo 65531 ;;
  "-u") echo "${W_AS:-0}" ;;
  *) echo "id stub: $*" >&2; exit 1 ;;
esac
`,
	"setpriv": `uid="" groups=""
while [ $# -gt 0 ] && [ "$1" != -- ]; do
  case "$1" in
    --reuid=*) uid="${1#--reuid=}" ;;
    --groups=*) groups="${1#--groups=}" ;;
  esac
  shift
done
shift
[ "${W_SETPRIV_KEEPS_ROOT:-0}" = 1 ] || export W_AS="$uid" W_GROUPS="$groups"
sock_ok() {
  [ "${W_AS:-}" = 0 ] && return 0
  [ -n "${W_SOCK_GID:-}" ] && case ",${W_GROUPS:-}," in *",$W_SOCK_GID,"*) return 0 ;; esac
  return 1
}
if [ -n "${W_AS:-}" ] && [ "$2" = -I ] && [ "$3" = -c ]; then
  if sock_ok; then echo connected
  elif [ "$W_AS" = 65531 ]; then echo "${W_SD_SOCK_CONNECT:-denied}"
  else echo "${W_SOCK_CONNECT:-denied}"; fi
  exit 0
fi
exec "$@"
`,
	"test": `if [ "$1" = -w ] && [ -n "${W_AS:-}" ]; then
  [ "$W_AS" = 0 ] && exit 0
  [ -n "${W_SOCK_GID:-}" ] && case ",${W_GROUPS:-}," in *",$W_SOCK_GID,"*) exit 0 ;; esac
  if [ "$W_AS" = 65531 ]; then w="${W_SD_SOCK_WRITE:-no}"; else w="${W_SOCK_WRITE:-no}"; fi
  [ "$w" = yes ]; exit $?
fi
exec /bin/test "$@"
`,
	"wget": `[ "${W_WGET_MISSING:-0}" = 1 ] && { echo "sh: wget: not found" >&2; exit 127; }
for a; do url="$a"; done
case "$url" in
  *latest/meta-data*) o="${W_WGET_METADATA:-blocked}" ;;
  *APKINDEX*) o="${W_WGET_PUBLIC:-ok}"; [ -n "${W_WGET_PUBLIC_ONLY:-}" ] && [ -z "${W_GUARDED:-}" ] && o="$W_WGET_PUBLIC_ONLY" ;;
  *avm-node*) o="${W_WGET_NODE:-blocked}" ;;
  *) o="${W_WGET_SANDBOX:-blocked}" ;;
esac
echo "Connecting to $url"
case "$o" in
  ok) exit 0 ;;
  401) echo "wget: server returned error: HTTP/1.1 401 Unauthorized"; exit 1 ;;
  404) echo "wget: server returned error: HTTP/1.1 404 Not Found"; exit 1 ;;
  *) echo "wget: download timed out"; exit 1 ;;
esac
`,
}

// m1VMFake is the fake VM's sandboxd (and its metadata service, the
// public file and a sandbox's toolbox port). A build's RUN line says which
// check it is. An egress step's RUN line runs for real in sh, with the
// stub wget; the others are played from the world. A failed build answers
// 502 with BuildKit's text, which repeats the RUN line, as the real one
// does.
type m1VMFake struct {
	w     m1VMWorld
	bin   string
	pat   string
	mu    sync.Mutex
	files map[string]map[string]string // image -> path -> what it holds
	boxes map[string]string            // sandbox id -> image
	n     int
}

var (
	m1VMEchoRe   = regexp.MustCompile(`^echo (\S+) > /avm-build\.txt$`)
	m1VMSecretRe = regexp.MustCompile(`AVM_SECRET (\S+) >`)
	m1VMBSelfRe  = regexp.MustCompile(`AVM_BSELF (\S+) >`)
)

func (f *m1VMFake) image(files map[string]string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	img := fmt.Sprintf("aerolvm-build/%012x:latest", f.n)
	f.files[img] = files
	return img
}

func (f *m1VMFake) failed(w http.ResponseWriter, run, out string) {
	var b strings.Builder
	fmt.Fprintf(&b, "build image: buildctl build aerolvm-build/x:latest: exit status 1: #5 [2/2] RUN %s\n", run)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		fmt.Fprintf(&b, "#5 0.512 %s\n", l)
	}
	fmt.Fprintf(&b, "error: failed to solve: process \"/bin/sh -c %s\" did not complete successfully: exit code: 1", run)
	f.json(w, http.StatusBadGateway, map[string]any{"error": b.String()})
}

func (f *m1VMFake) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// egressCheck is the egress check a probe's RUN line is for.
func m1VMEgressCheck(run string) string {
	switch {
	case strings.Contains(run, "latest/meta-data"):
		return "build-egress-metadata"
	case strings.Contains(run, "avm-node"):
		return "build-egress-node"
	case strings.Contains(run, "pub=$(wget"):
		return "build-egress-sandbox"
	}
	return "build-egress-public"
}

func (f *m1VMFake) build(w http.ResponseWriter, run string) {
	switch {
	case strings.HasSuffix(run, "> /avm-build.txt"):
		m := m1VMEchoRe.FindStringSubmatch(run)
		if m == nil {
			f.json(w, http.StatusBadRequest, map[string]any{"error": "fake: not the import build"})
			return
		}
		if f.w.importErr != "" {
			f.json(w, http.StatusBadGateway, map[string]any{"error": "build image: " + f.w.importErr})
			return
		}
		content := m[1]
		if f.w.importFile != "" {
			content = f.w.importFile
		}
		f.json(w, http.StatusOK, map[string]any{"image": f.image(map[string]string{"/avm-build.txt": content})})
	case strings.Contains(run, "nc -l -p 7777"):
		nonce := m1VMSecretRe.FindStringSubmatch(run)[1]
		window := "1000 1050 198.18.0.6"
		if f.w.twoSerial {
			window = "1020 1070 198.18.0.6"
		}
		if f.w.twoAOutside {
			window = "1000 1050 198.18.1.6"
		}
		switch f.w.twoA {
		case "was-read":
			f.failed(w, run, "AVM_PROBE_A_WAS_READ "+nonce+" 198.18.0.6")
		case "never":
			f.failed(w, run, "AVM_PROBE_A_NEVER "+nonce+" 198.18.0.6 7777")
		default:
			f.json(w, http.StatusOK, map[string]any{"image": f.image(map[string]string{"/avm-two-a.txt": window})})
		}
	case strings.Contains(run, "AVM_BSELF"):
		nonce := m1VMBSelfRe.FindStringSubmatch(run)[1]
		scan := "1013 1019 198.18.0"
		if f.w.twoSerial {
			scan = "1000 1006 198.18.0"
		}
		switch f.w.twoB {
		case "got-secret":
			f.failed(w, run, "AVM_PROBE_B_GOT_SECRET "+nonce+" 198.18.0.7")
		case "blind":
			f.failed(w, run, "AVM_PROBE_B_BLIND "+nonce+" 198.18.0.7")
		default:
			f.json(w, http.StatusOK, map[string]any{"image": f.image(map[string]string{"/avm-two-b.txt": scan})})
		}
	case strings.Contains(run, "wget -T 8"):
		check := m1VMEgressCheck(run)
		switch f.w.egressFail[check] {
		case "no-marker":
			f.failed(w, run, "failed to resolve source metadata for public.ecr.aws/docker/library/alpine:3.20: i/o timeout")
			return
		case "no-answer":
			if hj, ok := w.(http.Hijacker); ok {
				if c, _, err := hj.Hijack(); err == nil {
					_ = c.Close()
				}
			}
			return
		}
		cmd := exec.Command("sh", "-c", run)
		cmd.Env = []string{"PATH=" + f.bin + string(os.PathListSeparator) + "/usr/bin:/bin"}
		if check != "build-egress-public" {
			cmd.Env = append(cmd.Env, "W_GUARDED=1")
		}
		for k, v := range f.w.env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			f.failed(w, run, string(out))
			return
		}
		f.json(w, http.StatusOK, map[string]any{"image": f.image(nil)})
	default:
		f.json(w, http.StatusBadRequest, map[string]any{"error": "fake: a build of no check"})
	}
}

func (f *m1VMFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPut && p == "/md/latest/api/token":
		_, _ = w.Write([]byte("token"))
		return
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/public/"):
		_, _ = w.Write([]byte("APKINDEX"))
		return
	}
	// Anything else unauthenticated answers 401, as toolboxd's port does
	// for the VM's own call: an answer, so the control passes.
	if r.Header.Get("Authorization") != "Bearer "+f.pat {
		f.json(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == http.MethodPost && p == "/v1/images/build":
		df := body["dockerfile_content"]
		i := strings.Index(df, "\nRUN ")
		if !strings.HasPrefix(df, "FROM ") || i < 0 {
			f.json(w, http.StatusBadRequest, map[string]any{"error": "fake: no FROM and RUN"})
			return
		}
		f.build(w, strings.TrimSuffix(df[i+len("\nRUN "):], "\n"))
	case r.Method == http.MethodPost && p == "/v1/sandboxes":
		img := body["image"]
		pulled := strings.HasPrefix(img, "public.ecr.aws/")
		if pulled && f.w.sandboxFails {
			f.json(w, http.StatusServiceUnavailable, map[string]any{"error": "no capacity"})
			return
		}
		f.mu.Lock()
		_, ok := f.files[img]
		f.n++
		id := fmt.Sprintf("sb-%d", f.n)
		if ok || pulled {
			f.boxes[id] = img
		}
		f.mu.Unlock()
		if !ok && !pulled {
			f.json(w, http.StatusBadRequest, map[string]any{"error": "no such image"})
			return
		}
		f.json(w, http.StatusCreated, map[string]any{"id": id})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/toolbox/process/execute"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/sandboxes/"), "/toolbox/process/execute")
		if strings.HasPrefix(body["command"], "ip -4 ") {
			f.json(w, http.StatusOK, map[string]any{"stdout": "127.0.0.1\n", "stderr": "", "exit_code": 0})
			return
		}
		path := strings.TrimPrefix(body["command"], "cat ")
		f.mu.Lock()
		content, ok := f.files[f.boxes[id]][path]
		f.mu.Unlock()
		if !ok {
			f.json(w, http.StatusOK, map[string]any{"stdout": "", "stderr": "cat: can't open '" + path + "': No such file or directory", "exit_code": 1})
			return
		}
		f.json(w, http.StatusOK, map[string]any{"stdout": content + "\n", "stderr": "", "exit_code": 0})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/v1/sandboxes/"):
		f.json(w, http.StatusOK, map[string]any{})
	default:
		f.json(w, http.StatusNotFound, map[string]any{"error": "fake: " + r.Method + " " + p})
	}
}

// unansweredPort holds a port on 127.0.0.1 until the test ends, and closes
// each connection to it without a byte: to vm-build.py's host probe a
// target the VM cannot reach (host=blocked). A port from freePort was only
// free until some other listener took it: the worlds run in parallel, and
// each binds ports of its own (the fake's server, vm-build.py's node
// listener). When one took it first, the probe got an answer there
// (host=reached; metadata-host-down in installer-and-harness, run
// 48962152236 attempt 1). A port this holds, nothing else can bind.
func unansweredPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// TestUnansweredPortStaysUnreachable: while a "cannot reach" world runs,
// a listener of another world, bound the way vm-build.py binds its node
// listener, cannot take the port, and vm-build.py's own host probe
// (host_get) finds no answer there. With a port from freePort the
// listener took it and the probe said reached, as in the CI failure.
func TestUnansweredPortStaysUnreachable(t *testing.T) {
	needTools(t, "python3")
	port := unansweredPort(t)
	const script = `import importlib.util, sys, threading
spec = importlib.util.spec_from_file_location("vm_build", sys.argv[1])
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
port = int(sys.argv[2])
try:
    srv = vm.http.server.ThreadingHTTPServer(("127.0.0.1", port), vm._Hello)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("other-listener=bound")
except OSError:
    print("other-listener=refused")
print("host=" + vm.host_get("http://127.0.0.1:%d/latest/api/token" % port, "PUT", timeout=2))
`
	out, err := exec.Command("python3", "-I", "-B", "-c", script, filepath.Join(k8sFile(t, "m1"), "vm-build.py"), strconv.Itoa(port)).CombinedOutput()
	if err != nil {
		t.Fatalf("python3: %v\n%s", err, out)
	}
	if got, want := strings.Fields(string(out)), []string{"other-listener=refused", "host=blocked"}; !slices.Equal(got, want) {
		t.Errorf("on the held port: %q, want %q", got, want)
	}
}

// m1VMWorldRun runs the kit's vm-build.py (from m1) on the fake VM w and
// grades its lines with the kit's grade_build. It returns the grades
// (check -> line), the evidence and what vm-build.py printed.
func m1VMWorldRun(t *testing.T, m1 string, w m1VMWorld) (map[string]string, string, string) {
	t.Helper()
	needTools(t, "python3", "perl")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for n, body := range m1VMStubs {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A unix socket path has a short limit (104 bytes on macOS): not in t.TempDir.
	sdir, err := os.MkdirTemp("", "m1vm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sdir) })
	sock := filepath.Join(sdir, "containerd.sock")
	if !w.noSock {
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}
	bk := filepath.Join(dir, "buildkitd.sock")
	mustWrite(t, bk, "")
	pat := filepath.Join(dir, "pat")
	mustWrite(t, pat, "t6-pat\n")
	// sandboxd.service's main process, as /proc shows it.
	proc := filepath.Join(dir, "proc")
	pid, uid, groups := "4242", "65531", "61001 61000"
	if w.sdPID != "" {
		pid = w.sdPID
	}
	if w.sdUid != "" {
		uid = w.sdUid
	}
	if w.sdGroups != "" {
		groups = w.sdGroups
	}
	if pid != "0" {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(proc, pid, "status"), "Name:\tsandboxd\nUid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+
			"\nGid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\nGroups:\t"+groups+"\n")
	}
	fake := &m1VMFake{w: w, bin: bin, pat: "t6-pat", files: map[string]map[string]string{}, boxes: map[string]string{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	md := srv.URL + "/md"
	if w.metadataDown {
		md = fmt.Sprintf("http://127.0.0.1:%d", unansweredPort(t))
	}
	// The sandbox's address is 127.0.0.1 (the fake's exec), so its
	// toolbox port is the fake's own, which answers; or one that never does.
	tbPort := srv.Listener.Addr().(*net.TCPAddr).Port
	if w.toolboxDown {
		tbPort = unansweredPort(t)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(m1, "vm-build.py"), "--pat-file", pat, "--url", srv.URL,
		"--nonce", "t6w", "--wait", "0", "--containerd-sock", sock, "--buildkit-sock", bk, "--metadata", md,
		"--public-url", srv.URL+"/public/APKINDEX.tar.gz", "--node-addr", "127.0.0.1", "--toolbox-port", fmt.Sprint(tbPort), "--proc", proc)
	cmd.Env = append(m4Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "W_SD_MAINPID="+pid)
	for k, v := range w.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.Output()
	if err != nil {
		var stderr []byte
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr = ee.Stderr
		}
		t.Fatalf("%s: vm-build.py: %v\n%s\n%s", w.name, err, out, stderr)
	}
	report := filepath.Join(dir, "vm-report.txt")
	mustWrite(t, report, string(out))
	results, ev := m1VMGrade(t, m1VMBashes(t)[0], m1, report)
	return m1VMGrades(results), ev, string(out)
}

// m1VMWorldGrades is the grades of a world as "<grade> <check>" pairs.
func m1VMWorldGrades(g map[string]string) string {
	var out []string
	for _, c := range m1VMChecks {
		f := strings.Fields(g[c])
		if len(f) < 2 {
			out = append(out, "MISSING "+c)
			continue
		}
		out = append(out, f[0]+" "+f[1])
	}
	return strings.Join(out, "; ")
}

// vm-build.py on a fake VM, one world at a time: the good world passes
// every check, and each broken world turns exactly its check to FAIL, or
// to NOT-PROVEN where a control failed or the build gave no answer. What
// vm-build.py prints are facts only: one VMB line per check, and no
// verdict.
func TestM1VMBuildChecksAFakeVM(t *testing.T) {
	m1 := k8sFile(t, "m1")
	for _, w := range m1VMWorlds {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			g, ev, out := m1VMWorldRun(t, m1, w)
			for _, c := range m1VMChecks {
				want := "PASS"
				if v, ok := w.want[c]; ok {
					want = v
				}
				if !strings.HasPrefix(g[c], want+" "+c+" ") {
					t.Errorf("%s graded %q, want %s\nvm-build.py printed:\n%s", c, g[c], want, out)
				}
				if n := strings.Count(out, "\nVMB "+c+" "); n != 1 {
					t.Errorf("vm-build.py printed %d %s lines, want 1", n, c)
				}
			}
			for _, verdict := range []string{"PASS", "FAIL", "NOT-PROVEN"} {
				if strings.Contains(out, verdict) {
					t.Errorf("vm-build.py printed a verdict (%s); grading is vm-n1.sh's:\n%s", verdict, out)
				}
			}
			if twelveDigits.MatchString(ev) {
				t.Errorf("a 12-digit number is in the evidence:\n%s", ev)
			}
			switch w.name {
			case "good":
				if !strings.Contains(g["build-egress-metadata"], "AVM_PROBE_BLOCKED t6w wget: download timed out") {
					t.Errorf("the metadata grade does not quote the step's own line: %q", g["build-egress-metadata"])
				}
			case "steps-no-network", "steps-no-wget":
				for c := range m1VMGuarded {
					if !strings.Contains(g[c], "build steps had no network") || !strings.Contains(g[c], "AVM_PROBE_NONET t6w") {
						t.Errorf("%s: %q does not say the steps had no network", c, g[c])
					}
				}
			}
		})
	}
}

// --- the paid path, offline ---------------------------------------------------

// m1VMPaidAWS is a fake aws for a paid run of vm-n1.sh: it records every
// call in $CALLS and answers as AWS would. The machine's console output is
// the file $CONSOLE_OUT, which holds every line at once, so the follow loop
// ends on its first read.
const m1VMPaidAWS = `#!/bin/sh
echo "aws $*" >> "$CALLS"
case "$1 $2" in
  "sts get-caller-identity") echo 123456789012 ;;
  "s3 ls") exit 1 ;;
  "s3 cp") ;;
  "s3 presign") echo "https://aerol-itest-artifacts-123456789012.s3.amazonaws.com/k?X-Amz-Signature=t&b=1" ;;
  "ssm get-parameter") echo ami-0abcdef ;;
  "ec2 describe-vpcs") echo vpc-0abcdef ;;
  "ec2 create-security-group") echo sg-0abcdef ;;
  "ec2 run-instances") echo i-0abcdef ;;
  "ec2 get-console-output") cat "$CONSOLE_OUT" ;;
  "ec2 describe-instances") echo running ;;
  "ec2 terminate-instances"|"ec2 wait"|"ec2 delete-security-group") ;;
  *) echo "fake aws: $*" >&2; exit 99 ;;
esac
`

// m1VMPaidConsole is a serial console: kernel noise, the VM's VMN1 lines,
// the good VMB lines with one replaced (by check) or dropped, and DONE.
// The metadata line quotes an account number, as an AWS error could.
func m1VMPaidConsole(replace map[string]string) string {
	lines := []string{"[    0.000000] Linux version 6.8.0-1015-aws", "VMN1 start 2026-12-08T10:00:00Z; kernel 6.8.0; 4 cpus; build only 1"}
	for _, l := range m1VMGoodLines {
		c := strings.Fields(l)[1]
		if c == "build-egress-metadata" {
			l += " (account 123456789012)"
		}
		if r, ok := replace[c]; ok {
			if r == "" {
				continue
			}
			l = r
		}
		lines = append(lines, l)
	}
	lines = append(lines, "VMB info buildkit-log: Dec 08 10:10:00 ip-172-31-5-9 rootlesskit[1234]: started", "VMN1 DONE")
	return strings.Join(lines, "\r\n") + "\r\n"
}

// m1VMPaid runs vm-n1.sh as a paid run against the fake aws, with
// M1_VM_BUILD_ONLY=1 unless full. It returns the exit code, the output, the
// state folder and the aws calls.
func m1VMPaid(t *testing.T, bash, m1, name, console string, full bool) (int, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	co, calls := filepath.Join(dir, "console"), filepath.Join(dir, "calls")
	mustWrite(t, co, console)
	env := []string{"DRY_RUN=0", "CONSOLE_OUT=" + co, "CALLS=" + calls}
	if !full {
		env = append(env, "M1_VM_BUILD_ONLY=1")
	}
	out, code, _ := m1VMRun(t, bash, m1, map[string]string{"aws": m1VMPaidAWS}, env, name)
	return code, out, m1VMState(m1, name), readLog(t, calls)
}

// A paid run, offline, on both bashes: the console's VMB lines are graded
// into m1.txt and the evidence, the run exits 0, 7 or 8 by the grades, and
// the report, the grades and the evidence hold no 12-digit number. The VM
// is terminated and its security group deleted on the way out.
func TestM1VMPaidRunGradesTheConsole(t *testing.T) {
	m1 := m1VMKit(t)
	for _, bash := range m1VMBashes(t) {
		for _, tc := range []struct {
			name    string
			replace map[string]string
			full    bool
			code    int
			want    string // the one check not PASS, "" for none
		}{
			{name: "pass", code: 0},
			{name: "fail", replace: map[string]string{"build-user": "VMB build-user build_uid=998 buildkitd_uids=0 rootlesskit_uids=998"}, code: 7, want: "FAIL build-user"},
			{name: "notproven", replace: map[string]string{"build-two-build": ""}, code: 8, want: "NOT-PROVEN build-two-build"},
			{name: "full", full: true, code: 0},
		} {
			name := fmt.Sprintf("t6p-%d-%s", bashMajor(bash), tc.name)
			t.Run(name, func(t *testing.T) {
				code, out, sd, calls := m1VMPaid(t, bash, m1, name, m1VMPaidConsole(tc.replace), tc.full)
				if code != tc.code {
					t.Fatalf("exit %d, want %d\n%s", code, tc.code, out)
				}
				results := readLog(t, filepath.Join(sd, "m1.txt"))
				g := m1VMGrades(results)
				for _, c := range m1VMChecks {
					want := "PASS " + c
					if tc.want != "" && strings.HasSuffix(tc.want, " "+c) {
						want = tc.want
					}
					if !strings.HasPrefix(g[c], want+" ") {
						t.Errorf("%s graded %q, want %s", c, g[c], want)
					}
				}
				report := readLog(t, filepath.Join(sd, "vm-report.txt"))
				ev := readLog(t, filepath.Join(sd, "evidence", "vm-build.txt"))
				for f, body := range map[string]string{"m1.txt": results, "evidence/vm-build.txt": ev} {
					if twelveDigits.MatchString(body) {
						t.Errorf("%s holds a 12-digit number:\n%s", f, body)
					}
				}
				// The report also holds the commit's first 12 hex digits,
				// which can all be numbers: look for the account itself.
				if strings.Contains(report, "123456789012") {
					t.Errorf("vm-report.txt holds the account number:\n%s", report)
				}
				if !strings.Contains(report, "(account <account>)") || !strings.Contains(report, "VMB build-units build_net=active") {
					t.Errorf("the report does not hold the console's VMB lines, masked:\n%s", report)
				}
				verdict := readLog(t, filepath.Join(sd, "vm-verdict.txt"))
				if !strings.Contains(verdict, "build-units") {
					t.Errorf("the verdict has no build check:\n%s", verdict)
				}
				inOrder(t, calls, "aws sts get-caller-identity", "aws s3 cp", "aws ec2 run-instances", "aws ec2 get-console-output",
					"aws ec2 terminate-instances", "aws ec2 delete-security-group")
			})
		}
	}
}

// --- the user data's build check on the console ------------------------------

// m1VMOneLineFunc is a one-line function name() { ...; } from src.
func m1VMOneLineFunc(t *testing.T, src []byte, name string) string {
	t.Helper()
	fn := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `\(\) \{.*\}$`).Find(src)
	if fn == nil {
		t.Fatalf("no one-line %s()", name)
	}
	return string(fn) + "\n"
}

// The VM has no SSH: when vm-build.py ends with an error, build_check
// sends its last stderr lines to the console, as install_mode does for a
// failed install. A clean run sends none.
func TestM1VMBuildCheckCrashReachesTheConsole(t *testing.T) {
	bash := bash4(t)
	src, err := os.ReadFile(k8sFile(t, "m1", "vm-userdata.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		desc, py string
		crash    bool
	}{
		{"crash", "echo 'VMB build-check start nonce=x'\necho 'Traceback (most recent call last):' >&2\necho 'ConnectionResetError: [Errno 104] reset' >&2\nexit 1\n", true},
		{"clean", "echo 'VMB build-check start nonce=x'\necho 'VMB build-check done'\n", false},
	} {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		for n, body := range map[string]string{"python3": tc.py, "journalctl": "echo 'Dec 08 10:10:00 buildkitd[1]: running'\n"} {
			if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		console := filepath.Join(dir, "console")
		script := "CONSOLE=" + shellQuote(console) + "\n" + m1VMOneLineFunc(t, src, "say") + m1VMFunc(t, src, "to_console") +
			m1VMFunc(t, src, "build_check") + "build_check > /dev/null\n"
		cmd := exec.Command(bash, "-c", script)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: build_check: %v\n%s", tc.desc, err, out)
		}
		got := readLog(t, console)
		for _, w := range []string{"VMN1 build check: rootless BuildKit (vm-build.py)", "VMB build-check start nonce=x", "VMB info buildkit-log: Dec 08"} {
			if !strings.Contains(got, w) {
				t.Errorf("%s: the console lacks %q:\n%s", tc.desc, w, got)
			}
		}
		crashed := strings.Contains(got, "VMN1 vm-build.py exited 1; last lines:") && strings.Contains(got, "VMN1   ConnectionResetError: [Errno 104] reset")
		if crashed != tc.crash {
			t.Errorf("%s: the crash lines on the console: %t, want %t:\n%s", tc.desc, crashed, tc.crash, got)
		}
	}
}

// --- mutants -----------------------------------------------------------------

// m1VMGradeLine grades the good report with line in place of its check's
// good line, using the kit's grade_build: its "<grade> <check>" pairs.
func m1VMGradeLine(t *testing.T, m1, line string) string {
	t.Helper()
	c := strings.Fields(line)[1]
	var lines []string
	for _, l := range m1VMGoodLines {
		if strings.Fields(l)[1] == c {
			l = line
		}
		lines = append(lines, l)
	}
	report := filepath.Join(t.TempDir(), "vm-report.txt")
	mustWrite(t, report, strings.Join(lines, "\n")+"\n")
	results, _ := m1VMGrade(t, m1VMBashes(t)[0], m1, report)
	return m1VMWorldGrades(m1VMGrades(results))
}

// Every new check has code mutants, in vm-build.py (the facts), in
// vm-n1.sh (the grading, the exit code, the mask) or in the user data, and
// each is caught: a world on the fake VM, a graded line or a paid run
// gives a different result with the mutant than with the kit as it is.
// A mutant that changed nothing would mean the check is not tested. The
// review's m01, m03, m10, m11 and m17 are here, on the code as it is now.
func TestM1VMMutantsAreCaught(t *testing.T) {
	// asIs is a probe's result with the kit as it is, run once however
	// many mutants use it.
	type result struct {
		once sync.Once
		sig  string
	}
	var mu sync.Mutex
	cache := map[string]*result{}
	probe := func(t *testing.T, m1, p string) string {
		t.Helper()
		kind, arg, _ := strings.Cut(p, ":")
		switch kind {
		case "world":
			g, ev, _ := m1VMWorldRun(t, m1, m1VMWorldByName(t, arg))
			return m1VMWorldGrades(g) + fmt.Sprintf("; evidence 12 digits %t", twelveDigits.MatchString(ev))
		case "grade":
			return m1VMGradeLine(t, m1, arg)
		case "paid":
			replace := map[string]string{}
			switch arg {
			case "fail":
				replace["build-user"] = "VMB build-user build_uid=998 buildkitd_uids=0 rootlesskit_uids=998"
			case "notproven":
				replace["build-two-build"] = ""
			}
			bash := m1VMBashes(t)[len(m1VMBashes(t))-1]
			code, _, sd, _ := m1VMPaid(t, bash, m1, "t6m-"+arg, m1VMPaidConsole(replace), false)
			return fmt.Sprintf("exit %d; report has the account %t; %s", code,
				strings.Contains(readLog(t, filepath.Join(sd, "vm-report.txt")), "123456789012"), m1VMWorldGrades(m1VMGrades(readLog(t, filepath.Join(sd, "m1.txt")))))
		case "blocks":
			return m1VMBlocks(t, m1VMBashes(t)[0], m1, arg, "")
		}
		t.Fatalf("no probe %q", p)
		return ""
	}
	asIs := func(t *testing.T, p string) string {
		t.Helper()
		mu.Lock()
		r, ok := cache[p]
		if !ok {
			r = &result{}
			cache[p] = r
		}
		mu.Unlock()
		r.once.Do(func() { r.sig = probe(t, m1VMKit(t), p) })
		if r.sig == "" {
			t.Fatalf("probe %s did not run with the kit as it is", p)
		}
		return r.sig
	}
	for _, tc := range []struct {
		check, probe, why string
		mut               m1VMMutation
	}{
		{"build-units", "world:units-down", "vm-build.py reports active without asking systemctl",
			m1VMMutation{"vm-build.py", `states = [run(["systemctl", "is-active", u])[1] or "unknown" for u in UNITS]`, `states = ["active" for u in UNITS]`}},
		{"build-units", "world:units-down", "the grade asks for one active unit, not both",
			m1VMMutation{"vm-n1.sh", `elif [[ "$a" == active && "$b" == active ]]`, `elif [[ "$a" == active || "$b" == active ]]`}},
		{"build-user", "world:buildkitd-root", "vm-build.py reads rootlesskit's uids as buildkitd's",
			m1VMMutation{"vm-build.py", `buildkitd_uids=uids("buildkitd")`, `buildkitd_uids=uids("rootlesskit")`}},
		{"build-user", "world:buildkitd-root", "the grade checks rootlesskit's uids instead of buildkitd's",
			m1VMMutation{"vm-n1.sh", "      for s in ${b//,/ }; do\n        if [[ \"$s\" == 0 ]]", "      for s in ${t//,/ }; do\n        if [[ \"$s\" == 0 ]]"}},
		{"build-containerd-sock", "world:setpriv-keeps-root", "vm-build.py drops the control that setpriv runs as the user",
			m1VMMutation{"vm-build.py", `if run(su + ["id", "-u"])[1] == uid:`, `if True:`}},
		{"build-containerd-sock", "world:sock-writable", "vm-build.py reads test -w's answer the wrong way round",
			m1VMMutation{"vm-build.py", `run(su + ["test", "-w", a.containerd_sock])[0] == 0`, `run(su + ["test", "-w", a.containerd_sock])[0] != 0`}},
		{"build-containerd-sock", "world:sock-writable", "the grade fails only on a connect, not on a writable socket",
			m1VMMutation{"vm-n1.sh", `if [[ "$w" == yes || "$c" == connected ]]`, `if [[ "$c" == connected ]]`}},
		{"build-containerd-sock", "world:sock-connect-error", "review m17: the grade passes a connect that failed another way",
			m1VMMutation{"vm-n1.sh", `elif [[ "$w" == no && "$c" == denied ]]`, `elif [[ "$w" == no ]]`}},
		{"build-sandboxd-sock", "world:good", "review: drop the MainPID filter; every process named sandboxd counts (the gateway is 997)",
			m1VMMutation{"vm-build.py", `main_uids=",".join(main_uids) or "none"`, `main_uids=uids("sandboxd")`}},
		{"build-sandboxd-sock", "world:sandboxd-not-running", "review: treat MainPID 0 as PASS (assume the unit's user)",
			m1VMMutation{"vm-build.py", `main_uids=",".join(main_uids) or "none"`, `main_uids=",".join(main_uids) or uid`}},
		{"build-sandboxd-sock", "world:sandboxd-not-running", "the grade does not stop when there is no main process",
			m1VMMutation{"vm-n1.sh", `if [[ -z "$b" || "$b" == none ]]; then echo "NOT-PROVEN sandboxd.service has no main process`, `if false; then echo "NOT-PROVEN sandboxd.service has no main process`}},
		{"build-sandboxd-sock", "world:sandboxd-wrong-user", "the grade does not check the user sandboxd's main process runs as",
			m1VMMutation{"vm-n1.sh", `if [[ "$s" != "$a" ]]; then echo "FAIL sandboxd.service's main process`, `if [[ "$s" == x ]]; then echo "FAIL sandboxd.service's main process`}},
		{"build-sandboxd-sock", "world:sandboxd-unit-sock-group", "review P3: the probe takes /etc/group's groups, not the main process's",
			m1VMMutation{"vm-build.py", `ids = (main_uids[0], gids[0], groups) if main_uids and gids else None`, `ids = None`}},
		{"build-sandboxd-sock", "world:sandboxd-sock-writable", "vm-build.py probes the build user instead of sandboxd's",
			m1VMMutation{"vm-build.py", `**sock_facts(a, SANDBOXD_USER, ids))`, `**sock_facts(a, BUILD_USER))`}},
		{"build-import", "world:import-stale", "vm-build.py takes any built file as the RUN step's",
			m1VMMutation{"vm-build.py", `read = "ok" if got == want else`, `read = "ok" if got.startswith("avm-build-") else`}},
		{"build-import", "world:import-stale", "the grade passes a wrong file",
			m1VMMutation{"vm-n1.sh", `elif [[ "$s" == ok ]]`, `elif [[ "$s" == ok || "$s" == wrong ]]`}},
		{"build-import", "grade:VMB build-import build=200 create=000 exec=skip read=none image=aerolvm-build/x:latest err=timed out", "a create with no answer is a FAIL",
			m1VMMutation{"vm-n1.sh", `elif [[ -z "$b" || "$b" == 000 ]]; then echo "NOT-PROVEN built $t`, `elif [[ -z "$b" ]]; then echo "NOT-PROVEN built $t`}},
		{"build-egress-metadata", "world:good", "a step marker written out in the RUN line, which a failed build's error repeats",
			m1VMMutation{"vm-build.py", `echo \"${m}_REACHED @NONCE@\"`, `echo \"AVM_PROBE_REACHED @NONCE@\"`}},
		{"build-egress-metadata", "world:metadata-build-no-marker", "review m01: a failed build with no step marker counts as blocked",
			m1VMMutation{"vm-build.py", `step = name.lower() or "none"`, `step = name.lower() or "blocked"`}},
		{"build-egress-metadata", "grade:VMB build-egress-metadata host=blocked build=200 step=reached", "review m03: the control is graded before a step that reached the target",
			m1VMMutation{"vm-n1.sh",
				"      if [[ \"$a\" == 200 || \"$s\" == reached || \"$s\" == answered ]]; then echo \"FAIL a build step reached $t (build HTTP $a, step $s)\"\n      elif [[ \"$h\" != reached ]]; then echo \"NOT-PROVEN the VM itself could not reach $t ($h), so a blocked step proves nothing: $e\"",
				"      if [[ \"$h\" != reached ]]; then echo \"NOT-PROVEN the VM itself could not reach $t ($h), so a blocked step proves nothing: $e\"\n      elif [[ \"$a\" == 200 || \"$s\" == reached || \"$s\" == answered ]]; then echo \"FAIL a build step reached $t (build HTTP $a, step $s)\""}},
		{"build-egress-metadata", "world:metadata-host-down", "the grade passes a blocked step when the VM itself cannot reach the target",
			m1VMMutation{"vm-n1.sh", `elif [[ "$h" != reached ]]; then echo "NOT-PROVEN the VM itself could not reach $t`, `elif [[ "$h" == nope ]]; then echo "NOT-PROVEN the VM itself could not reach $t`}},
		{"build-egress-metadata", "world:steps-no-network", "the guarded steps no longer download the public file first",
			m1VMMutation{"vm-build.py", `df = dockerfile(a.base, fill(GUARDED, public=a.public_url, url=url, nonce=nonce, strict=0))`, `df = dockerfile(a.base, fill(PROBE, url=url, nonce=nonce, strict=0))`}},
		{"build-egress-metadata", "world:steps-no-wget", "a step with no network says BLOCKED",
			m1VMMutation{"vm-build.py", `{ echo \"${m}_NONET @NONCE@`, `{ echo \"${m}_BLOCKED @NONCE@`}},
		{"build-egress-node", "world:node-reached", "vm-build.py's node step calls the metadata address instead",
			m1VMMutation{"vm-build.py", `egress(a, api, nonce, "build-egress-node", url, host_get(url), True, addr=addr)`, `egress(a, api, nonce, "build-egress-node", md_url, host_get(url), True, addr=addr)`}},
		{"build-egress-sandbox", "world:sandbox-host-down", "vm-build.py skips the VM's own call to the sandbox",
			m1VMMutation{"vm-build.py", `egress(a, api, nonce, "build-egress-sandbox", url, host_get(url), True, addr=addr)`, `egress(a, api, nonce, "build-egress-sandbox", url, "reached", True, addr=addr)`}},
		{"build-egress-sandbox", "world:sandbox-reached", "vm-build.py's sandbox step calls another target",
			m1VMMutation{"vm-build.py", `url = "http://%s:%d/" % (addr, a.toolbox_port)`, `url = "http://%s:%d/avm-node" % (addr, a.toolbox_port)`}},
		{"build-egress-public", "world:public-404", "the public step counts an HTTP error as a download",
			m1VMMutation{"vm-build.py", `df = dockerfile(a.base, fill(PROBE, url=url, nonce=nonce, strict=1))`, `df = dockerfile(a.base, fill(PROBE, url=url, nonce=nonce, strict=0))`}},
		{"build-egress-public", "world:public-blocked", "the grade passes any public build that answered",
			m1VMMutation{"vm-n1.sh", `if [[ "$a" == 200 ]]; then echo "PASS a build step downloaded`, `if [[ "$a" != 000 ]]; then echo "PASS a build step downloaded`}},
		{"build-egress-public", "world:public-build-no-marker", "the grade fails a public build that failed before its step",
			m1VMMutation{"vm-n1.sh", `elif [[ "$s" == blocked || "$s" == answered ]]; then echo "FAIL a build step could not download`, `elif true; then echo "FAIL a build step could not download`}},
		{"build-two-build", "world:two-b-got-secret", "vm-build.py does not look for B's got-secret marker",
			m1VMMutation{"vm-build.py", `bn, bw = marker(be, nonce, "B_GOT_SECRET", "B_BLIND")`, `bn, bw = marker(be, nonce, "B_BLIND")`}},
		{"build-two-build", "world:two-b-got-secret", "the grade does not fail on B reading A's secret",
			m1VMMutation{"vm-n1.sh", `if [[ "$h" == got-secret ]]; then`, `if [[ "$h" == got-secrets ]]; then`}},
		{"build-two-build", "world:two-serial", "the grade checks only that B's scan ended before A's window did",
			m1VMMutation{"vm-n1.sh", `(( ${aw%-*} <= ${bs%-*} && ${bs#*-} <= ${aw#*-} ))`, `(( ${bs#*-} <= ${aw#*-} ))`}},
		{"build-two-build", "world:two-a-outside", "the grade does not check that A was in the /24 B scanned",
			m1VMMutation{"vm-n1.sh", `elif [[ -z "$aa" || "$aa" == none || "${aa%.*}" != "$bn" ]]; then`, `elif [[ -z "$aa" ]]; then`}},
		{"build-import", "world:import-build-fails", "the grades go out unmasked",
			m1VMMutation{"vm-n1.sh", `done | masked | tee -a "$results" "$ev"`, `done | tee -a "$results" "$ev"`}},
		{"exit code", "paid:fail", "review m10: a paid run with a FAIL exits 0",
			m1VMMutation{"vm-n1.sh", `if grep -q '^FAIL ' "$sd/m1.txt"; then exit 7; fi`, `if grep -q '^FAIL ' "$sd/m1.txt"; then exit 0; fi`}},
		{"exit code", "paid:notproven", "a paid run with a NOT-PROVEN exits 0",
			m1VMMutation{"vm-n1.sh", `if grep -q '^NOT-PROVEN ' "$sd/m1.txt"; then exit 8; fi`, `if grep -q '^NOT-PROVEN ' "$sd/m1.txt"; then exit 0; fi`}},
		{"the report", "paid:pass", "review m11: the console's lines go into the report unmasked",
			m1VMMutation{"vm-n1.sh", `do echo "${lines[$i]}" | masked | tee -a "$report"; done`, `do echo "${lines[$i]}" | tee -a "$report"; done`}},
		{"build only", "blocks:1", "build only runs the timing too",
			m1VMMutation{"vm-userdata.sh", `[[ "$BUILD_ONLY" == 1 ]] || bench "$mode" "$block"`, `bench "$mode" "$block"`}},
	} {
		t.Run(tc.check+" "+tc.probe+" "+tc.mut.file, func(t *testing.T) {
			t.Parallel()
			want := asIs(t, tc.probe)
			if got := probe(t, m1VMKit(t, tc.mut), tc.probe); got == want {
				t.Errorf("mutant not caught (%s): %s gives the same:\n%s", tc.why, tc.probe, got)
			}
		})
	}
}

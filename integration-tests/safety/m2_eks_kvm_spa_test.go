package safety

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The m2-eks kit's kvm-n1-spa step (step_kvm_n1) reads each KVM worker's
// agent and runtime CPU counters before and after SP-A's bench, and its
// cgroup setup after it (../fckind/spa.sh's spa_cpu and spa_cgroup, ported
// to EKS), and relays the bench's INFO line as kvm-n1-spa-split. On EKS the
// warm create p50 was 98-102 ms against the 100 ms bar, 86 ms on kind; the
// cluster's steps and a throttled 500m agent were the two suspects, and no
// run said which. These run the kit's real functions, and the real in-pod
// scripts against fake cgroup trees, with kubectl stubbed. No AWS, no
// network.

// cpuBefore and cpuAfter are worker_cpu readings 600 periods apart: 30 of
// them throttled, 450 ms in all, 3 s of CPU.
const (
	cpuBefore = "id=0123456789ab max=50000/100000 usage_usec=1000000 nr_periods=100 nr_throttled=5 throttled_usec=20000"
	cpuAfter  = "id=0123456789ab max=50000/100000 usage_usec=4000000 nr_periods=700 nr_throttled=35 throttled_usec=470000"
	cpuBrief  = "throttled 30 of 600 periods (5.0%), 450 ms throttled, 3000 ms of CPU, limit 50000/100000"
)

// worker_cpu reads the container's own group: PID 1's cgroup line, under
// the cgroup mount, less a trailing /supervisor (the runtime's PID 1). It
// works with a cgroup namespace of the container's own ("0::/") and
// without one (the full path), and says unknown for a group with no
// cpu.max (the root, as split mode's agent would see it) and for an exec
// that fails. The script runs in sh, as in the images.
func TestM2EKSWorkerCPUReadsTheContainersGroup(t *testing.T) {
	needTools(t, "sh")
	const stat = "usage_usec 4000000\nuser_usec 3000000\nsystem_usec 1000000\nnr_periods 700\nnr_throttled 35\nthrottled_usec 470000\nnr_bursts 0\n"
	for _, tc := range []struct {
		name, container, cgroupLine, group string
		cpuMax                             bool
		fail                               bool
		want                               string
	}{
		{"its own namespace", "agent", "0::/", "", true, false, "id=0123456789ab max=50000/100000 usage_usec=4000000 nr_periods=700 nr_throttled=35 throttled_usec=470000"},
		{"the runtime's supervisor", "runtime", "0::/supervisor", "", true, false, "id=0123456789ab max=50000/100000 usage_usec=4000000"},
		{"the node's namespace", "agent", "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-0123.scope",
			"kubepods.slice/kubepods-pod1.slice/cri-containerd-0123.scope", true, false, "id=0123456789ab max=50000/100000 usage_usec=4000000"},
		{"the root: no cpu.max", "agent", "0::/", "", false, false, "unknown"},
		{"the exec fails", "agent", "0::/", "", true, true, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cg := filepath.Join(dir, "cg")
			grp := filepath.Join(cg, tc.group)
			if err := os.MkdirAll(grp, 0o755); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(grp, "cpu.stat"), stat)
			if tc.cpuMax {
				mustWrite(t, filepath.Join(grp, "cpu.max"), "50000 100000\n")
			}
			mustWrite(t, filepath.Join(dir, "proc-1-cgroup"), tc.cgroupLine+"\n")
			fail := "0"
			if tc.fail {
				fail = "1"
			}
			// kubectl's exec runs the script in sh, on the fake tree, once it
			// has checked the paths the kit asks for.
			pre := "sd=" + shellQuote(dir) + "\ndry=0\nworkers=aerolvm-workers\nFAKE=" + shellQuote(dir) + "\nFAIL=" + fail + `
kr() { echo "containerd://0123456789abcdef0123456789abcdef"; }
bounded() { shift; "$@"; }
kubectl() {
  [[ "$FAIL" == 1 ]] && return 1
  [[ "$5 $7 $9 ${10} ${11} ${14} ${15}" == "exec -c -- sh -c /proc/1/cgroup /sys/fs/cgroup" ]] || { echo "kubectl called as: $*" >&2; return 1; }
  sh -c "${12}" sh "$FAKE/proc-1-cgroup" "$FAKE/cg"
}`
			out, code := m2eFuncs(t, pre, []string{"worker_cpu"}, "worker_cpu aerolvm-worker-a "+tc.container)
			if code != 0 || !strings.HasPrefix(out, tc.want) || strings.Count(out, "\n") != 1 {
				t.Errorf("exit %d, %q, want one line starting %q", code, out, tc.want)
			}
		})
	}
	// A dry run reads nothing and says what it would read.
	out, code := m2eFuncs(t, "dry=1", []string{"worker_cpu"}, "worker_cpu aerolvm-worker-a agent")
	if code != 0 || !strings.Contains(out, "dry-run: kubectl exec aerolvm-worker-a -c agent -- sh: its cgroup's cpu.max and cpu.stat\nunknown\n") {
		t.Errorf("dry run: exit %d, %q", code, out)
	}
}

// cpu_delta is the second reading less the first, the limit as it is; a
// counter too long for the mask still subtracts; a new container between
// the readings (a restart, its counters from 0) gives no delta. cpu_brief
// puts the throttling in short for the result line.
func TestM2EKSCPUDelta(t *testing.T) {
	for _, tc := range []struct {
		name, before, after, delta, brief string
	}{
		{"over the bench", cpuBefore, cpuAfter,
			"max=50000/100000 usage_usec=3000000 nr_periods=600 nr_throttled=30 throttled_usec=450000", cpuBrief},
		{"no limit, long counters",
			"id=a max=max/100000 usage_usec=1234567890123 nr_periods=0 nr_throttled=0 throttled_usec=0",
			"id=a max=max/100000 usage_usec=1234567990123 nr_periods=0 nr_throttled=0 throttled_usec=0",
			"max=max/100000 usage_usec=100000 nr_periods=0 nr_throttled=0 throttled_usec=0",
			"throttled 0 of 0 periods (0.0%), 0 ms throttled, 100 ms of CPU, limit max/100000"},
		{"a restart", cpuBefore, strings.Replace(cpuAfter, "id=0123456789ab", "id=ba9876543210", 1),
			"unknown: a new container since the first reading (a restart)", "unknown: a new container since the first reading (a restart)"},
		{"no first reading", "unknown", cpuAfter, "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code := m2eFuncs(t, "", []string{"cpu_delta", "cpu_brief"},
				`d="$(cpu_delta `+shellQuote(tc.before)+" "+shellQuote(tc.after)+`)"; echo "$d"; cpu_brief "$d"`)
			if want := tc.delta + "\n" + tc.brief + "\n"; code != 0 || out != want {
				t.Errorf("exit %d:\ngot  %q\nwant %q", code, out, want)
			}
		})
	}
}

// worker_cgroup gives the cgroup2 mount as the agent sees it, with
// favordynmods on or off (the hierarchy's option, so the node's), and the
// VMs' cgroup: groups, VM processes, live and dying groups. Its in-pod
// script runs for real on a fake tree. A worker that does not answer says
// so, and the step goes on.
func TestM2EKSWorkerCgroup(t *testing.T) {
	needTools(t, "sh", "find", "wc", "grep", "tr")
	const mount = "35 24 0:30 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot"
	for _, tc := range []struct {
		name, opts string
		fail       bool
		want       []string
	}{
		{"favordynmods on", ",favordynmods", false, []string{
			"w1: cgroup2 in the agent container: " + mount + ",favordynmods; favordynmods: on\n",
			"w1: VMs' cgroup after the bench: ", "/kubepods.slice/runtime.scope/sandboxes/aerolvm-vmm: 2 groups, 3 VM processes, nr_descendants 2 nr_dying_descendants 1 \n"}},
		{"favordynmods off", "", false, []string{"; favordynmods: off\n", "2 groups, 3 VM processes"}},
		{"no answer", "", true, []string{"w1: cgroup2 in the agent container: not found; favordynmods: unknown\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			vmm := filepath.Join(dir, "cg", "kubepods.slice", "runtime.scope", "sandboxes", "aerolvm-vmm")
			for g, procs := range map[string]string{"sb-1": "101\n", "slot-2": "102\n103\n"} {
				if err := os.MkdirAll(filepath.Join(vmm, g), 0o755); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, filepath.Join(vmm, g, "cgroup.procs"), procs)
			}
			mustWrite(t, filepath.Join(vmm, "cgroup.stat"), "nr_descendants 2\nnr_dying_descendants 1\n")
			fail := "0"
			if tc.fail {
				fail = "1"
			}
			pre := "sd=" + shellQuote(dir) + "\ndry=0\nworkers=aerolvm-workers\nCG=" + shellQuote(filepath.Join(dir, "cg")) +
				"\nMOUNT=" + shellQuote("1 0 0:1 / / rw - overlay overlay rw\n"+mount+tc.opts) + "\nFAIL=" + fail + `
bounded() { shift; "$@"; }
kubectl() {
  [[ "$FAIL" == 1 ]] && return 1
  if [[ "$*" == *"cat /proc/self/mountinfo" ]]; then printf '%s\n' "$MOUNT"; return 0; fi
  [[ "$5 $6 $7 $8 $9 ${10} ${11}" == "exec w1 -c agent -- sh -c" ]] || { echo "kubectl called as: $*" >&2; return 1; }
  sh -c "${12//\/sys\/fs\/cgroup/$CG}"
}`
			out, code := m2eFuncs(t, pre, []string{"worker_cgroup"}, "worker_cgroup w1")
			if code != 0 {
				t.Fatalf("exit %d: %s", code, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("no %q in:\n%s", w, out)
				}
			}
		})
	}
}

// step_kvm_n1 keeps the bench's pass/fail as spa-pod.sh's exit says, puts
// both verdicts and each worker's agent throttling on the kvm-n1-spa line,
// relays the bench's INFO line as kvm-n1-spa-split (or says there was
// none), and writes cpu.txt (both containers, before, after, over the
// bench) and cgroup.txt.
func TestM2EKSKVMSpaSplitAndCPU(t *testing.T) {
	const verdicts = "SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
		"SPA VERDICT warm create p50 101.9 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n"
	const info = "SPA INFO warm create p50 101.9 ms, end to end: worker time p50 84.0 ms, cluster cost p50 18.2 ms\n"
	agents := "agent cpu over the bench: w1 " + cpuBrief + "; w2 " + cpuBrief
	for _, tc := range []struct {
		name, spa, rc string
		want          []string
	}{
		{"a warm miss", "SPA warm stage create p50=84.0 p90=90.0 n=20\n" + verdicts + info + "SPA-POD FAIL: 2 verdicts, 1 not PASS\n", "1", []string{
			"RESULT FAIL kvm-n1-spa spa-pod.sh exited 1: " + strings.ReplaceAll(verdicts, "\n", ";") + "SPA-POD FAIL: 2 verdicts, 1 not PASS;" + agents + "\n",
			"RESULT INFO kvm-n1-spa-split warm create p50 101.9 ms, end to end: worker time p50 84.0 ms, cluster cost p50 18.2 ms\n"}},
		{"a pass", strings.ReplaceAll(verdicts, "-> FAIL", "-> PASS") + info, "0", []string{
			"RESULT PASS kvm-n1-spa " + strings.ReplaceAll(strings.ReplaceAll(verdicts, "-> FAIL", "-> PASS"), "\n", ";") + agents + "\n",
			"RESULT INFO kvm-n1-spa-split warm create p50 101.9 ms"}},
		{"an older bench: no INFO line", verdicts, "1", []string{"RESULT INFO kvm-n1-spa-split the bench printed no INFO line\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			// worker_cpu's first reading of a container is before the bench,
			// its second after.
			pre := "sd=" + shellQuote(sd) + "\ndry=0\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nSPA=" + shellQuote(tc.spa) + "\nRC=" + tc.rc + `
gate() { :; }; bench_up() { :; }; bench() { :; }; n1_stats() { :; }
result() { echo "RESULT $*"; }; masked() { cat; }; ev() { masked > "$1"; }
worker_pods() { echo w1 w2; }
worker_cpu() {
  local f="$sd/read-$1-$2"
  if [[ -f "$f" ]]; then echo ` + shellQuote(cpuAfter) + `; else : > "$f"; echo ` + shellQuote(cpuBefore) + `; fi
}
worker_cgroup() { echo "$1: cgroup2 in the agent container: x; favordynmods: on"; }
bounded() { shift; [[ "$*" == *"/k8s/m2/spa-pod.sh --api http://aerolvm-gateway.aerolvm-system:21212 "* ]] || return 99; printf '%s' "$SPA"; return "$RC"; }`
			out, code := m2eFuncs(t, pre, []string{"workers_cpu", "cpu_delta", "cpu_brief", "cpu_over_bench", "step_kvm_n1"}, "step_kvm_n1")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("no %q in:\n%s", w, out)
				}
			}
			cpu := readLog(t, filepath.Join(sd, "evidence", "kvm-n1", "cpu.txt"))
			for _, w := range []string{"== before the bench\nw1 agent " + cpuBefore, "== after the bench\n", "w2 runtime " + cpuAfter,
				"== over the bench\nw1 agent max=50000/100000 usage_usec=3000000 nr_periods=600 nr_throttled=30 throttled_usec=450000\n",
				"w2 runtime max=50000/100000 usage_usec=3000000"} {
				if !strings.Contains(cpu, w) {
					t.Errorf("cpu.txt lacks %q:\n%s", w, cpu)
				}
			}
			if cg := readLog(t, filepath.Join(sd, "evidence", "kvm-n1", "cgroup.txt")); !strings.Contains(cg, "w2: cgroup2 in the agent container") {
				t.Errorf("cgroup.txt: %q", cg)
			}
		})
	}
}

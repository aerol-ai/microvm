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

// worker_cpu reads the group of the shell kubectl execs in the container
// (/proc/self/cgroup), never PID 1's: a KVM worker in single mode shares
// one process namespace across the pod, so its PID 1 is the pause
// process, whose group has no limit and never throttles (review of
// #1681). It reads the group only when its path ends in the container's
// own scope, cri-containerd-<ID from kubectl>.scope, less a trailing
// /supervisor (the runtime's exec may join its supervisor's group), and
// says unknown for any other: a cgroup namespace of the container's own
// ("/"), another container's scope, no ID, no cpu.max, a failed exec. Only
// the first line of the exec's answer counts. The fake kubectl runs the
// kit's real script in sh, as in the images, with each path it is given
// moved into a fake tree: PID 1's file names the pause scope, so a kit
// that read PID 1 would get the pause group, or unknown.
func TestM2EKSWorkerCPUReadsTheContainersGroup(t *testing.T) {
	needTools(t, "sh")
	const (
		id    = "0123456789abcdef0123456789abcdef"
		pods  = "kubepods.slice/kubepods-pod1.slice/"
		own   = pods + "cri-containerd-" + id + ".scope"
		pause = pods + "cri-containerd-feedfacefeedfacefeedfacefeedface.scope"
		read  = "id=0123456789ab max=50000/100000 usage_usec=4000000 nr_periods=700 nr_throttled=35 throttled_usec=470000\n"
	)
	for _, tc := range []struct {
		name, container, self, pid1, krID, mode string
		noMax                                   bool
		want                                    string
	}{
		{"its own scope", "agent", "0::/" + own, "0::/" + own, id, "", false, read},
		{"PID 1 is the pod's pause process", "agent", "0::/" + own, "0::/" + pause, id, "", false, read},
		{"the runtime's supervisor", "runtime", "0::/" + own + "/supervisor", "0::/" + pause, id, "", false, read},
		{"a cgroup namespace of its own", "agent", "0::/", "0::/", id, "", false, "unknown\n"},
		{"another container's scope", "agent", "0::/" + pause, "0::/" + pause, id, "", false, "unknown\n"},
		{"no container ID from kubectl", "agent", "0::/" + own, "0::/" + pause, "", "", false, "unknown\n"},
		{"no cpu.max", "agent", "0::/" + own, "0::/" + pause, id, "", true, "unknown\n"},
		{"the exec fails", "agent", "0::/" + own, "0::/" + pause, id, "fail", false, "unknown\n"},
		{"the exec prints two lines", "agent", "0::/" + own, "0::/" + pause, id, "two", false, "id=0123456789ab max=1/2 usage_usec=3\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cg := filepath.Join(dir, "cg")
			// The container's own scope: 500m, throttled. The pause scope: no
			// limit, never throttled. The root: a full set too, so only the
			// scope check keeps "/" from being read.
			for grp, files := range map[string][2]string{
				own:   {"50000 100000\n", "usage_usec 4000000\nuser_usec 3000000\nsystem_usec 1000000\nnr_periods 700\nnr_throttled 35\nthrottled_usec 470000\nnr_bursts 0\n"},
				pause: {"max 100000\n", "usage_usec 10\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\n"},
				"":    {"max 100000\n", "usage_usec 99\nnr_periods 1\nnr_throttled 1\nthrottled_usec 1\n"},
			} {
				if err := os.MkdirAll(filepath.Join(cg, grp), 0o755); err != nil {
					t.Fatal(err)
				}
				if !(tc.noMax && grp == own) {
					mustWrite(t, filepath.Join(cg, grp, "cpu.max"), files[0])
				}
				mustWrite(t, filepath.Join(cg, grp, "cpu.stat"), files[1])
			}
			mustWrite(t, filepath.Join(dir, "self"), tc.self+"\n")
			mustWrite(t, filepath.Join(dir, "pid1"), tc.pid1+"\n")
			pre := "sd=" + shellQuote(dir) + "\ndry=0\nworkers=aerolvm-workers\nFAKE=" + shellQuote(dir) + "\nKRID=" + tc.krID + "\nMODE=" + tc.mode + `
kr() { [[ -z "$KRID" ]] || echo "containerd://$KRID"; }
bounded() { shift; "$@"; }
kubectl() {
  case "$MODE" in fail) return 1 ;; two) printf 'max=1/2 usage_usec=3\nmax=9/9 usage_usec=9\n'; return 0 ;; esac
  [[ "$5 $7 $9 ${10} ${11}" == "exec -c -- sh -c" ]] || { echo "kubectl called as: $*" >&2; return 1; }
  local script="${12}" a args=()
  shift 13
  for a in "$@"; do
    case "$a" in /proc/self/cgroup) a="$FAKE/self" ;; /proc/1/cgroup) a="$FAKE/pid1" ;; /sys/fs/cgroup) a="$FAKE/cg" ;; esac
    args+=("$a")
  done
  sh -c "$script" sh "${args[@]}"
}`
			out, code := m2eFuncs(t, pre, []string{"worker_cpu"}, "worker_cpu aerolvm-worker-a "+tc.container)
			if code != 0 || out != tc.want {
				t.Errorf("exit %d:\ngot  %q\nwant %q", code, out, tc.want)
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
	const info = "SPA INFO warm create p50 101.9 ms, end to end: worker time p50 84.0 ms, cluster cost p50 18.2 ms (the two overlap by cluster_promote)\n"
	// The runtime's readings differ from the agent's: the line must give the
	// agent's.
	const (
		rtBefore = "id=fedcba987654 max=200000/100000 usage_usec=0 nr_periods=0 nr_throttled=0 throttled_usec=0"
		rtAfter  = "id=fedcba987654 max=200000/100000 usage_usec=9000000 nr_periods=900 nr_throttled=90 throttled_usec=900000"
		rtBrief  = "throttled 90 of 900 periods (10.0%), 900 ms throttled, 9000 ms of CPU, limit 200000/100000"
	)
	agents := "agent cpu over the bench: w1 " + cpuBrief + "; w2 " + cpuBrief
	for _, tc := range []struct {
		name, spa, rc string
		want          []string
	}{
		{"a warm miss", "SPA warm stage create p50=84.0 p90=90.0 n=20\n" + verdicts + info + "SPA-POD FAIL: 2 verdicts, 1 not PASS\n", "1", []string{
			"RESULT FAIL kvm-n1-spa spa-pod.sh exited 1: " + strings.ReplaceAll(verdicts, "\n", ";") + "SPA-POD FAIL: 2 verdicts, 1 not PASS;" + agents + "\n",
			"RESULT INFO kvm-n1-spa-split warm create p50 101.9 ms, end to end: worker time p50 84.0 ms, cluster cost p50 18.2 ms (the two overlap by cluster_promote)\n"}},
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
  if [[ "$2" == agent ]]; then
    if [[ -f "$f" ]]; then echo ` + shellQuote(cpuAfter) + `; else : > "$f"; echo ` + shellQuote(cpuBefore) + `; fi
  elif [[ -f "$f" ]]; then echo ` + shellQuote(rtAfter) + `; else : > "$f"; echo ` + shellQuote(rtBefore) + `; fi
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
			if strings.Contains(out, rtBrief) {
				t.Errorf("the kvm-n1-spa line gives the runtime's CPU, not the agent's:\n%s", out)
			}
			cpu := readLog(t, filepath.Join(sd, "evidence", "kvm-n1", "cpu.txt"))
			for _, w := range []string{"== before the bench\nw1 agent " + cpuBefore, "== after the bench\n", "w2 runtime " + rtAfter,
				"== over the bench\nw1 agent max=50000/100000 usage_usec=3000000 nr_periods=600 nr_throttled=30 throttled_usec=450000\n",
				"w2 runtime max=200000/100000 usage_usec=9000000 nr_periods=900 nr_throttled=90 throttled_usec=900000\n"} {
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

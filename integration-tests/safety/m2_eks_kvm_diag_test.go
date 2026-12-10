package safety

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The m2-eks kit's opt-in diagnostics for the warm insert wait (live run
// m2e-1209b: a warm KVM create's row insert at 7.1 ms p50, a cold one at
// 0.4 ms; m2e-1210a: the graded warm p50 at 103.8 ms, against 95.9 ms
// before pause/resume). M2E_SPA_DIAG=1 runs a warm phase before
// pause/resume too (spa-pod.sh --phase-control 1, "SPA EARLY") and samples
// each worker's disk, page cache, memory, disk reads and throttling every
// second (IO_SAMPLER), cut into the bench's phases by its MARK lines
// (io_phase_table); M2E_SPA_WAL_WARM=1 adds a warm phase after the graded
// one ("SPA WALWARM") with each worker's WAL read into memory first. With
// either, walcore goes into each worker (walcore_ship) and warm-wal.sh
// (WAL_LOOK) counts the WAL's cached bytes at each warm phase, and only
// looks for the graded one. All INFO, off by default; the graded phases
// run as before. These run the kit's real functions with kubectl stubbed.
// No AWS, no network.

// diagKit is a snippet that sources the kit's diagnostics variables:
// IO_SAMPLER, WAL_LOOK, WAL_READ and WALCORE_POD.
func diagKit(t *testing.T) string {
	kit := shellQuote(k8sFile(t, "m2-eks", "m2-eks.sh"))
	return `source <(sed -n "/^IO_SAMPLER=/,/^done.\$/p" ` + kit + ")\n" +
		`source <(sed -n "/^WAL_LOOK=/,/^exit 0.\$/p" ` + kit + ")\n" +
		`source <(grep -E "^(WAL_READ|WALCORE_POD)=" ` + kit + ")\n"
}

// diagFns are the functions step_kvm_n1's diagnostics call.
var diagFns = []string{"phase_order_brief", "io_phase_table", "phase_labels", "io_brief", "io_phase_brief", "warm_wal_script", "step_kvm_n1"}

// diagStepPre stubs step_kvm_n1's helpers: the bench call records its
// arguments, one a line, to $sd/spa-args, prints SPA and exits RC; the
// samplers and walcore_ship record their calls, and the graded checks
// after the bench (bench_up, bench, n1_stats) theirs in $sd/graded; io_sampler_stop writes a
// sample a second from 1796852095 to 1796852175 for w1 (its disk reads
// count up one a second), so each marked phase has samples.
func diagStepPre(sd, spa, rc string) string {
	return "sd=" + shellQuote(sd) + "\ndry=0\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nworkers=aerolvm-workers\nWAL_LOOK=look\nWAL_READ=read\nWALCORE_POD=/tmp/aerolvm-walcore\nSPA=" + shellQuote(spa) + "\nRC=" + rc + `
gate() { :; }
bench_up() { echo "bench_up $*" >> "$sd/graded"; }; bench() { echo "bench $1" >> "$sd/graded"; }; n1_stats() { echo "n1_stats $1" >> "$sd/graded"; }
result() { echo "RESULT $*"; }; masked() { cat; }; ev() { masked > "$1"; }
worker_pods() { echo w1 w2; }
workers_cpu() { echo "w1 agent unknown"; }
cpu_over_bench() { echo "agent cpu over the bench: unknown"; }
worker_cgroup() { :; }
walcore_ship() { echo "walcore_ship $*" >> "$sd/ship"; echo "w1: walcore to /tmp/aerolvm-walcore: x res=1 size=1"; }
io_sampler_start() { echo "io_sampler_start $*" >> "$sd/calls"; }
io_sampler_stop() { echo "io_sampler_stop $*" >> "$sd/calls"
  awk 'BEGIN { for (t = 1796852095; t <= 1796852175; t++) printf "%d dirty_kb=10 agent_rios=%d agent_workingset_refault_file=%d agent_throttled_usec=%d wal_size=100 wal_res=%d\n", t, t - 1796852095, 2 * (t - 1796852095), 1000 * (t - 1796852095), (t > 1796852150 ? 100 : 50) }' > "$1/io-w1.txt"; }
bounded() { shift; printf '%s\n' "$@" > "$sd/spa-args"; printf '%s' "$SPA"; return "$RC"; }`
}

// diagSPA is a run with every comparison phase and its MARK lines: EARLY
// and WALWARM fail their (ungraded) bars, the graded warm phase fails at
// 100.7 ms.
const diagSPA = "SPA MARK creates start 1796852090.100\nSPA MARK creates end 1796852099.000\n" +
	"SPA EARLY MARK warm start 1796852099.500\n" +
	"SPA EARLY MARK warm-creates start 1796852100.200\n" +
	"SPA EARLY warm client round trip p50=102.1 p90=105.0 n=20\n" +
	"SPA EARLY warm stage svc_persist_insert p50=0.4 p90=0.5 n=20\n" +
	"SPA-POD before-warm (EARLY): w1: 4124152 of 4124152 bytes cached w2: 4124152 of 4124152 bytes cached\n" +
	"SPA EARLY MARK warm-creates end 1796852110.900 n=20\n" +
	"SPA EARLY VERDICT warm create p50 102.1 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA MARK cycles start 1796852120.000\nSPA MARK cycles end 1796852130.000\n" +
	"SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
	"SPA MARK warm-creates start 1796852140.500\n" +
	"SPA warm client round trip p50=100.7 p90=106.8 n=20\n" +
	"SPA warm stage svc_persist_insert p50=7.1 p90=8.0 n=20\n" +
	"SPA warm stage store_insert_wait p50=0.0 p90=0.0 n=20\n" +
	"SPA warm stage store_insert_exec p50=0.3 p90=0.4 n=20\n" +
	"SPA warm stage store_insert_commit p50=6.8 p90=7.5 n=20\n" +
	"SPA-POD before-warm (MAIN): w1: 0 of 4124152 bytes cached w2: 0 of 4124152 bytes cached\n" +
	"SPA MARK warm-creates end 1796852150.100 n=20\n" +
	"SPA VERDICT warm create p50 100.7 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA-POD before-warm (WALWARM): w1: before the read: 4124152 of 4124152 bytes cached; after: 4124152 of 4124152 bytes cached\n" +
	"SPA WALWARM MARK warm-creates start 1796852160.000\n" +
	"SPA WALWARM warm client round trip p50=94.0 p90=96.0 n=20\n" +
	"SPA WALWARM warm stage svc_persist_insert p50=0.5 p90=0.6 n=20\n" +
	"SPA WALWARM MARK warm-creates end 1796852170.000 n=20\n" +
	"SPA WALWARM VERDICT warm create p50 94.0 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA-POD FAIL: 2 verdicts, 1 not PASS\n"

// diagBenchArgs is the bench call with neither switch on: exactly the
// arguments it had before the diagnostics.
var diagBenchArgs = []string{"bash", "/k8s/m2/spa-pod.sh", "--api", "http://aerolvm-gateway.aerolvm-system:21212",
	"--token", "aerolvm-system/aerolvm-admin/token", "--samples", "20", "--cycles", "40", "--idle-cycles", "20",
	"--depth", "4", "--leg", "eks-kvm", "--timeout-min", "90"}

// diagPhases are the INFO lines a run with M2E_SPA_DIAG gives, one a phase
// the bench marked.
var diagPhases = []string{"kvm-n1-diag-early", "kvm-n1-diag-cycles", "kvm-n1-diag-graded", "kvm-n1-diag-after"}

// Off by default: the bench is called with exactly its old arguments, no
// sampler runs, walcore goes nowhere and no diag line is written. On: each
// switch adds its own options and lines. No tagged line (EARLY, WALWARM)
// reaches the kvm-n1-spa line, whether the step passes or fails.
func TestM2EKSKVMDiagIsOptIn(t *testing.T) {
	warm := "--before-warm\n" // followed by the script's path
	for _, tc := range []struct {
		name, env, rc string
		extra         []string
		samplers      bool
		lines         []string // INFO lines that must be there
		noLines       []string // and must not
	}{
		{name: "off", rc: "1", noLines: append([]string{"kvm-n1-diag-order", "kvm-n1-diag-wal", "kvm-n1-diag-io", "kvm-n1-diag-whole"}, diagPhases...)},
		{name: "off, a pass", rc: "0", noLines: []string{"kvm-n1-diag-order"}},
		{name: "diag", env: "M2E_SPA_DIAG=1", rc: "1", extra: []string{"--phase-control", "1"}, samplers: true,
			lines: append([]string{"kvm-n1-diag-order", "kvm-n1-diag-wal", "kvm-n1-diag-io"}, diagPhases...), noLines: []string{"kvm-n1-diag-whole"}},
		{name: "WAL warm", env: "M2E_SPA_WAL_WARM=1", rc: "1", extra: []string{"--walwarm-phase", "1"},
			lines: []string{"kvm-n1-diag-order", "kvm-n1-diag-wal"}, noLines: append([]string{"kvm-n1-diag-io"}, diagPhases...)},
		{name: "both, a pass", env: "M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1", rc: "0", extra: []string{"--phase-control", "1", "--walwarm-phase", "1"},
			samplers: true, lines: append([]string{"kvm-n1-diag-order", "kvm-n1-diag-wal", "kvm-n1-diag-io"}, diagPhases...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			spa := diagSPA
			if tc.rc == "0" {
				spa = strings.ReplaceAll(strings.ReplaceAll(spa, "SPA VERDICT warm create p50 100.7 ms over 20 hits of 20 (go: under 100 ms) -> FAIL",
					"SPA VERDICT warm create p50 92.7 ms over 20 hits of 20 (go: under 100 ms) -> PASS"), "SPA-POD FAIL: 2 verdicts, 1 not PASS", "SPA-POD PASS: 2 verdicts, all PASS")
			}
			pre := diagStepPre(sd, spa, tc.rc)
			if tc.env != "" {
				pre = "export " + tc.env + "\n" + pre
			}
			out, code := m2eFuncs(t, pre, diagFns, "step_kvm_n1")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			args := readLog(t, filepath.Join(sd, "spa-args"))
			want := strings.Join(diagBenchArgs, "\n") + "\n"
			if len(tc.extra) > 0 {
				want += strings.Join(tc.extra, "\n") + "\n" + warm + filepath.Join(sd, "warm-wal.sh") + "\n"
			}
			if args != want {
				t.Errorf("bench arguments:\ngot  %q\nwant %q", args, want)
			}
			if _, err := os.Stat(filepath.Join(sd, "warm-wal.sh")); (err == nil) != (len(tc.extra) > 0) {
				t.Errorf("warm-wal.sh written: %v, want %v", err == nil, len(tc.extra) > 0)
			}
			ship, _ := os.ReadFile(filepath.Join(sd, "ship"))
			if wantShip := map[bool]string{true: "walcore_ship w1 w2\n", false: ""}[len(tc.extra) > 0]; string(ship) != wantShip {
				t.Errorf("walcore_ship calls %q, want %q", ship, wantShip)
			}
			if len(tc.extra) > 0 {
				if ev := readLog(t, filepath.Join(sd, "evidence", "kvm-n1", "walcore.txt")); !strings.Contains(ev, "w1: walcore to /tmp/aerolvm-walcore") {
					t.Errorf("walcore.txt: %q", ev)
				}
			}
			calls, _ := os.ReadFile(filepath.Join(sd, "calls"))
			wantCalls := ""
			if tc.samplers {
				wantCalls = "io_sampler_start 5700\nio_sampler_stop " + filepath.Join(sd, "evidence", "kvm-n1") + "\n"
			}
			if string(calls) != wantCalls {
				t.Errorf("sampler calls %q, want %q", calls, wantCalls)
			}
			for _, l := range tc.lines {
				if !strings.Contains(out, "RESULT INFO "+l+" ") {
					t.Errorf("no INFO %s:\n%s", l, out)
				}
			}
			for _, l := range tc.noLines {
				if strings.Contains(out, " "+l+" ") {
					t.Errorf("an INFO %s that should not be there:\n%s", l, out)
				}
			}
			// The graded phase's line has the graded window's own reads:
			// w1's counter goes up one a second, and the change runs
			// from 1796852139 (the last sample before the second the
			// start mark, 1796852140.500, falls in) to 1796852151 (the
			// end mark, 1796852150.100, rounded up): 12, over 20 creates.
			if tc.samplers && !strings.Contains(out, "RESULT INFO kvm-n1-diag-graded graded, after pause/resume: disk reads charged to sandboxd 12, 0.6 per warm create of 20 (w1 12);") {
				t.Errorf("the graded phase's reads are not its own:\n%s", out)
			}
			if g := readLog(t, filepath.Join(sd, "graded")); g != diagGraded {
				t.Errorf("the graded checks after the bench: %q, want %q", g, diagGraded)
			}
			spaLine := ""
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, " kvm-n1-spa ") {
					spaLine = l
				}
			}
			verdict := map[string]string{"0": "RESULT PASS kvm-n1-spa ", "1": "RESULT FAIL kvm-n1-spa "}[tc.rc]
			if !strings.HasPrefix(spaLine, verdict) {
				t.Fatalf("kvm-n1-spa line %q, want it to start %q", spaLine, verdict)
			}
			if strings.Contains(spaLine, "EARLY") || strings.Contains(spaLine, "WALWARM") || strings.Contains(spaLine, "MARK") || strings.Count(spaLine, "SPA VERDICT ") != 2 {
				t.Errorf("the kvm-n1-spa line is not the two graded verdicts: %s", spaLine)
			}
		})
	}
}

// diagGraded is the graded checks step_kvm_n1 runs after the bench, as the
// diagStepPre stubs record them.
const diagGraded = "bench_up firecracker\nbench cold\nbench burst\nbench exec\nn1_stats kvm\n"

// The diagnostics are INFO and must never end the step: with every brief
// failing part-way through its line (under the kit's errexit, as in a
// run), no line is written for a phase, and the graded checks after the
// bench (bench_up, the cold, burst and exec benches, n1_stats) all run.
func TestM2EKSKVMDiagBriefFailureKeepsTheGradedChecks(t *testing.T) {
	sd := t.TempDir()
	pre := "export M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1\n" + diagStepPre(sd, diagSPA, "1")
	out, code := m2eFuncs(t, pre, diagFns, `io_phase_brief() { echo "half a phase line"; return 1; }
io_brief() { echo "half an io line"; return 1; }
phase_order_brief() { echo "half an order line"; return 1; }
step_kvm_n1
echo "the step ended"`)
	if code != 0 || !strings.HasSuffix(out, "the step ended\n") {
		t.Fatalf("a failing brief ended the step: exit %d:\n%s", code, out)
	}
	if g := readLog(t, filepath.Join(sd, "graded")); g != diagGraded {
		t.Errorf("the graded checks after the bench: %q, want %q", g, diagGraded)
	}
	if !strings.Contains(out, "RESULT FAIL kvm-n1-spa ") {
		t.Errorf("no kvm-n1-spa verdict:\n%s", out)
	}
	for _, bad := range append([]string{"half a phase line", "kvm-n1-diag-whole"}, diagPhases...) {
		if strings.Contains(out, bad) {
			t.Errorf("a failed brief left %q:\n%s", bad, out)
		}
	}
}

// A dry run says what each opt-in would do and runs none of it.
func TestM2EKSKVMDiagDryRun(t *testing.T) {
	sd := t.TempDir()
	pre := "export M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1\nsd=" + shellQuote(sd) + "\ndry=1\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nworkers=aerolvm-workers\nWAL_LOOK=look\nWAL_READ=read\nWALCORE_POD=/tmp/aerolvm-walcore" + `
gate() { :; }; bench_up() { :; }; bench() { :; }; n1_stats() { :; }
workers_cpu() { :; }; worker_cgroup() { :; }
worker_pods() { echo w1 w2; }
` + shellFunc(t, "m1/m1-lib.sh", "x") + shellFunc(t, "m1/m1-lib.sh", "masked") + shellFunc(t, "m1/m1-lib.sh", "bounded") + shellFunc(t, "m2-eks/proof.sh", "ev")
	out, code := m2eFuncs(t, pre, []string{"io_sampler_start", "walcore_ship", "warm_wal_script", "step_kvm_n1"}, "step_kvm_n1")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, w := range []string{
		"dry-run: kubectl exec -i w1 -c runtime -- sh: " + filepath.Join(sd, "walcore") + " to /tmp/aerolvm-walcore, then run once on the store's WAL",
		"dry-run: kubectl exec -i w2 -c runtime -- sh: " + filepath.Join(sd, "walcore") + " to /tmp/aerolvm-walcore",
		"dry-run: kubectl exec w1 -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"dry-run: kubectl exec w2 -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"io reads and throttling, the WAL's size and cached bytes by walcore",
		"--phase-control 1 --walwarm-phase 1 --before-warm " + filepath.Join(sd, "warm-wal.sh"),
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
}

// walcore_ship copies the preflight's walcore into each worker's runtime
// container on kubectl exec's stdin (the very bytes), to WALCORE_POD, and
// runs it there once; a line a pod for the evidence. A pod whose exec
// fails, or no walcore built, stops neither the others nor the step.
func TestM2EKSWalcoreShip(t *testing.T) {
	sd := t.TempDir()
	bin := t.TempDir()
	got := filepath.Join(t.TempDir(), "got")
	// kubectl: records its arguments, keeps what came on stdin, and answers
	// as the container's sh would; w2's exec fails.
	mustWrite(t, filepath.Join(bin, "kubectl"), `#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$*" in
  *" exec -i w2 "*) echo "error: container not found" >&2; exit 1 ;;
esac
cat > "$GOT"
echo "/var/lib/sandboxd/state.db-wal res=4096 size=4124152"
`)
	if err := os.Chmod(filepath.Join(bin, "kubectl"), 0o755); err != nil {
		t.Fatal(err)
	}
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nworkers=aerolvm-workers\nWALCORE_POD=/tmp/aerolvm-walcore\nexport PATH=" + shellQuote(bin) + ":$PATH CALLS=" +
		shellQuote(filepath.Join(sd, "calls")) + " GOT=" + shellQuote(got) + "\n" + shellFunc(t, "m1/m1-lib.sh", "bounded")

	out, code := m2eFuncs(t, pre, []string{"walcore_ship"}, `walcore_ship w1; echo "the step goes on"`)
	if code != 0 || out != "w1: no "+filepath.Join(sd, "walcore")+" (the local preflight builds it): WAL residency not counted\nthe step goes on\n" {
		t.Errorf("no walcore built: exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(sd, "calls")); err == nil {
		t.Error("kubectl ran with no walcore to copy")
	}

	payload := "\x7fELF the walcore bytes\n"
	mustWrite(t, filepath.Join(sd, "walcore"), payload)
	if err := os.Chmod(filepath.Join(sd, "walcore"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code = m2eFuncs(t, pre, []string{"walcore_ship"}, `walcore_ship w1 w2; echo "the step goes on"`)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, w := range []string{
		"w1: walcore to /tmp/aerolvm-walcore: /var/lib/sandboxd/state.db-wal res=4096 size=4124152",
		"w2: walcore to /tmp/aerolvm-walcore: error: container not found",
		"the step goes on",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
	if b := string(mustRead(t, got)); b != payload {
		t.Errorf("the container got %q, want the walcore file's bytes", b)
	}
	calls := readLog(t, filepath.Join(sd, "calls"))
	want := "--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec -i w1 -c runtime -- sh -c " +
		`cat > "$1.part" && chmod 0755 "$1.part" && mv -f "$1.part" "$1" && "$1" /var/lib/sandboxd/state.db-wal sh /tmp/aerolvm-walcore` + "\n"
	if !strings.HasPrefix(calls, want) {
		t.Errorf("kubectl calls:\n%s\nwant first:\n%s", calls, want)
	}
	if strings.Contains(calls, "-c agent") || strings.Contains(calls, "scp") {
		t.Errorf("walcore went somewhere other than the runtime container:\n%s", calls)
	}
}

// io_sampler_start runs IO_SAMPLER in each worker's runtime container
// (never the agent, whose CPU is measured), with that worker's agent
// container ID and walcore's path in the pod; io_sampler_stop ends the
// kit's own kubectl, writes each worker's lines masked (a 12-digit number
// becomes <account>) to io-<pod>.txt and removes the raw file. A kubectl
// that fails stops neither the sampler's other workers nor the kit.
func TestM2EKSIOSamplerStartStop(t *testing.T) {
	sd := t.TempDir()
	out := filepath.Join(sd, "evidence", "kvm-n1")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nworkers=aerolvm-workers\nIO_SAMPLER=the-sampler-script\nWALCORE_POD=/tmp/aerolvm-walcore\n" +
		shellFunc(t, "m1/m1-lib.sh", "masked") + shellFunc(t, "m2-eks/proof.sh", "ev") + `
worker_pods() { echo w1 w2; }
kr() { case "$*" in *" w1 "*) echo "containerd://0123456789abcdef0123456789abcdef" ;; *) echo "containerd://fedcba9876543210" ;; esac; }
kubectl() {
  echo "$*" >> "$sd/kubectl-calls"
  case " $* " in
    *" exec w1 "*) echo "1796813456 dirty_kb=10 acct=123456789012 agent_mem=4096" ;;
    *" exec w2 "*) echo "w2 says no"; return 1 ;;
  esac
}`
	got, code := m2eFuncs(t, pre, []string{"io_sampler_start", "io_sampler_stop"},
		`io_sampler_start 5700; wait; io_sampler_stop `+shellQuote(out)+`; echo "the kit goes on"`)
	if code != 0 || !strings.Contains(got, "the kit goes on") {
		t.Fatalf("exit %d:\n%s", code, got)
	}
	calls := readLog(t, filepath.Join(sd, "kubectl-calls"))
	for _, w := range []string{
		"--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec w1 -c runtime -- sh -c the-sampler-script sh 5700 0123456789abcdef0123456789abcdef  /tmp/aerolvm-walcore\n",
		"--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec w2 -c runtime -- sh -c the-sampler-script sh 5700 fedcba9876543210  /tmp/aerolvm-walcore\n",
	} {
		if !strings.Contains(calls, w) {
			t.Errorf("no kubectl call %q in:\n%s", w, calls)
		}
	}
	if strings.Contains(calls, "-c agent") {
		t.Errorf("a sampler ran in the agent container:\n%s", calls)
	}
	w1 := readLog(t, filepath.Join(out, "io-w1.txt"))
	if !strings.Contains(w1, "acct=<account>") || strings.Contains(w1, "123456789012") {
		t.Errorf("io-w1.txt is not masked: %q", w1)
	}
	if w2 := readLog(t, filepath.Join(out, "io-w2.txt")); !strings.Contains(w2, "w2 says no") {
		t.Errorf("io-w2.txt lost the failed exec's output: %q", w2)
	}
	for _, p := range []string{"w1", "w2"} {
		if _, err := os.Stat(filepath.Join(sd, "io-"+p+".raw")); !os.IsNotExist(err) {
			t.Errorf("io-%s.raw was not removed: %v", p, err)
		}
	}
}

// io_sampler_stop ends a sampler that is still running (a real kubectl
// exec runs until its loop's own end, 95 minutes out): it kills the kit's
// own kubectl rather than wait for it, and keeps what it wrote so far.
func TestM2EKSIOSamplerStopEndsARunningSampler(t *testing.T) {
	sd := t.TempDir()
	out := filepath.Join(sd, "evidence", "kvm-n1")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	// A sample, then 20 s more, as a sampler mid-run.
	mustWrite(t, filepath.Join(bin, "kubectl"), "#!/usr/bin/env bash\necho \"1796813456 dirty_kb=10\"\nexec sleep 20\n")
	if err := os.Chmod(filepath.Join(bin, "kubectl"), 0o755); err != nil {
		t.Fatal(err)
	}
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nworkers=aerolvm-workers\nIO_SAMPLER=the-sampler-script\nWALCORE_POD=/tmp/aerolvm-walcore\nexport PATH=" +
		shellQuote(bin) + ":$PATH\n" + shellFunc(t, "m1/m1-lib.sh", "masked") + shellFunc(t, "m2-eks/proof.sh", "ev") + `
worker_pods() { echo w1; }
kr() { echo "containerd://0123456789abcdef"; }`
	got, code := m2eFuncs(t, pre, []string{"io_sampler_start", "io_sampler_stop"}, `io_sampler_start 5700
for _ in $(seq 1 100); do [[ -s "$sd/io-w1.raw" ]] && break; sleep 0.1; done
s=$SECONDS; io_sampler_stop `+shellQuote(out)+`; echo "stop took $((SECONDS - s)) s"`)
	if code != 0 || (!strings.Contains(got, "stop took 0 s") && !strings.Contains(got, "stop took 1 s")) {
		t.Fatalf("io_sampler_stop waited for a running sampler: exit %d:\n%s", code, got)
	}
	if w1 := readLog(t, filepath.Join(out, "io-w1.txt")); w1 != "1796813456 dirty_kb=10\n" {
		t.Errorf("io-w1.txt: %q, want the sample written before the stop", w1)
	}
}

// IO_SAMPLER, run for real in sh on a fake tree ($3 roots every path) with
// the real walcore ($4, this machine's build): one header line, then a
// line at once and one a second, with the node's dirty and writeback
// memory, its io pressure, the state volume's disk (found from mountinfo),
// the agent cgroup (found by its container ID): memory.stat's anon, file
// and the rest, io.stat's reads summed over its devices (bytes in KiB, so
// never 12 digits the mask would hide), cpu.stat's throttling, and the
// WAL's size and cached bytes.
func TestM2EKSIOSampler(t *testing.T) {
	needTools(t, "sh", "awk", "stat")
	const id = "0123456789abcdef"
	root := t.TempDir()
	scope := filepath.Join(root, "sys", "fs", "cgroup", "kubepods.slice", "cri-containerd-"+id+".scope")
	for _, d := range []string{filepath.Join(root, "proc", "self"), filepath.Join(root, "proc", "pressure"), scope,
		filepath.Join(root, "var", "lib", "sandboxd")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(root, "proc", "self", "mountinfo"),
		"1 0 259:2 / / rw - overlay overlay rw\n748 747 259:1 /pods/x/volumes/state /var/lib/sandboxd rw,relatime - xfs /dev/nvme0n1p1 rw\n")
	mustWrite(t, filepath.Join(root, "proc", "meminfo"), "MemTotal: 16000000 kB\nDirty:  91234 kB\nWriteback:   56 kB\n")
	mustWrite(t, filepath.Join(root, "proc", "pressure", "io"), "some avg10=12.50 avg60=1.00 avg300=0.10 total=9\nfull avg10=7.25 avg60=0.10 avg300=0.00 total=8\n")
	mustWrite(t, filepath.Join(root, "proc", "diskstats"),
		" 259       1 nvme0n1p1 90 0 700 35 190 0 1500 80 2 45 115\n 259       2 nvme0n1p2 9 0 70 3 19 0 150 8 0 4 11\n")
	mustWrite(t, filepath.Join(scope, "memory.stat"), "anon 43016192\nfile 1038090240\nkernel 100\nactive_file 52428800\ninactive_file 985661440\n"+
		"file_dirty 5242880\nfile_writeback 0\nworkingset_refault_anon 7\nworkingset_refault_file 939\n")
	// Two devices, one with 900 GB read: 12 digits as bytes, not as KiB
	// (written with _ here, so this file has no 12-digit run either).
	mustWrite(t, filepath.Join(scope, "io.stat"), fmt.Sprintf("259:1 rbytes=3846144 wbytes=1 rios=939 wios=2 dbytes=0 dios=0\n259:0 rbytes=%d wbytes=0 rios=61 wios=0 dbytes=0 dios=0\n", int64(900_000_000_000)))
	mustWrite(t, filepath.Join(scope, "cpu.stat"), "usage_usec 9\nuser_usec 5\nnr_periods 700\nnr_throttled 35\nthrottled_usec 470000\n")
	mustWrite(t, filepath.Join(scope, "memory.current"), "1073000000\n")
	mustWrite(t, filepath.Join(scope, "memory.max"), "1073741824\n")
	mustWrite(t, filepath.Join(scope, "memory.pressure"), "some avg10=4.75 avg60=0 avg300=0 total=1\nfull avg10=1.00 avg60=0 avg300=0 total=1\n")
	// walcore first: its build (once a package run) is heavy enough on a
	// loaded Mac to push a file written before it out of the cache. The
	// WAL is written, and read, just before the sampler counts it.
	walcore := filepath.Join(m2ePrebuilt(t), "walcore-host")
	wal := filepath.Join(root, "var", "lib", "sandboxd", "state.db-wal")
	mustWrite(t, wal, strings.Repeat("w", 3*4096+100))
	_ = mustRead(t, wal)

	script, code := m2eFuncs(t, "", nil, diagKit(t)+`printf '%s' "$IO_SAMPLER"`)
	if code != 0 || !strings.HasPrefix(script, "secs=$1") {
		t.Fatalf("IO_SAMPLER not found (exit %d): %q", code, script)
	}
	// 0 seconds: the first sample comes all the same.
	for _, secs := range []string{"0", "2"} {
		out, err := exec.Command("sh", "-c", script, "sh", secs, id, root, walcore).CombinedOutput()
		if err != nil {
			t.Fatalf("IO_SAMPLER %s s: %v\n%s", secs, err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) < 2 || !strings.HasPrefix(lines[0], "# each second:") || !strings.Contains(lines[0], "state volume disk (259:1)") ||
			!strings.Contains(lines[0], "(walcore "+walcore+")") {
			t.Fatalf("%s s: no header naming the state volume's disk and walcore, or no sample:\n%s", secs, out)
		}
		for _, w := range []string{" dirty_kb=91234 writeback_kb=56 ", "io_some_avg10=12.50 io_full_avg10=7.25",
			"disk=nvme0n1p1 reads=90 read_ms=35 writes=190 write_ms=80 inflight=2",
			"agent_mem=1073000000 agent_max=1073741824 agent_anon=43016192 agent_file=1038090240 agent_active_file=52428800 agent_inactive_file=985661440 " +
				"agent_file_dirty=5242880 agent_file_writeback=0 agent_workingset_refault_file=939 agent_rios=1000 agent_rkb=878910006 " +
				"agent_nr_throttled=35 agent_throttled_usec=470000 agent_mem_some_avg10=4.75",
			// Just written, so cached; walcore counts it a whole page at
			// most past the end, which it cuts to the size.
			" wal_size=12388 wal_res="} {
			if !strings.Contains(lines[1], w) {
				t.Errorf("%s s: sample lacks %q:\n%s", secs, w, lines[1])
			}
		}
		if strings.Contains(lines[1], "nvme0n1p2") || strings.Contains(lines[1], "workingset_refault_anon") || strings.Contains(lines[1], "kernel") {
			t.Errorf("sample reads another disk or another memory.stat key:\n%s", lines[1])
		}
		if res := lines[1][strings.LastIndex(lines[1], "wal_res=")+len("wal_res="):]; res == "0" || res == "unknown" || res == "no-walcore" {
			t.Errorf("%s s: walcore counted %q of a file just written", secs, res)
		}
		if twelveDigits.MatchString(lines[1]) {
			t.Errorf("a sample has a 12-digit number the kit's mask would hide:\n%s", lines[1])
		}
	}

	// No agent ID, no pressure file, no walcore: the line says unknown,
	// none and no-walcore, and goes on; no io.stat or cpu.stat: none.
	for _, f := range []string{filepath.Join(root, "proc", "pressure", "io"), filepath.Join(scope, "io.stat"), filepath.Join(scope, "cpu.stat")} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("sh", "-c", script, "sh", "0", "", root).CombinedOutput()
	for _, w := range []string{"io_psi=none", "agent_cgroup=unknown", "wal_size=12388 wal_res=no-walcore"} {
		if err != nil || !strings.Contains(string(out), w) {
			t.Errorf("without an ID, io pressure or walcore: no %q (%v)\n%s", w, err, out)
		}
	}
	out, err = exec.Command("sh", "-c", script, "sh", "0", id, root, "/no/such/walcore").CombinedOutput()
	if err != nil || !strings.Contains(string(out), " agent_rios=none ") || strings.Contains(string(out), "throttled") || !strings.Contains(string(out), "wal_res=no-walcore") {
		t.Errorf("without io.stat, cpu.stat or a walcore there: %v\n%s", err, out)
	}
	// An io.stat with no line yet: no read, not unknown.
	mustWrite(t, filepath.Join(scope, "io.stat"), "")
	if out, err := exec.Command("sh", "-c", script, "sh", "0", id, root).CombinedOutput(); err != nil || !strings.Contains(string(out), " agent_rios=0 agent_rkb=0 ") {
		t.Errorf("an empty io.stat: %v\n%s", err, out)
	}
	// No WAL yet: a size and count of 0.
	if err := os.Remove(wal); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command("sh", "-c", script, "sh", "0", id, root, walcore).CombinedOutput()
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), " wal_size=0 wal_res=0") {
		t.Errorf("no WAL: %v\n%s", err, out)
	}
}

// ioSamples writes a worker's io file: a sample a second from at to at+30
// (offsets 0-30), in the sampler's format, with values each test reads:
//   - dirty_kb: 454032 in the cycles (offsets 4-6), 2000 elsewhere: the
//     node's Dirty is the snapshots' writes, and its peak is not the graded
//     phase's;
//   - the agent at its limit (agent_mem 1073741824) with 41 MiB anon and
//     990 MiB file in the graded phase (offsets 10-20): page cache, not heap;
//   - agent_rios 47 a second over offsets 10-20 (470 in all), then flat;
//     refaults the same; 5 ms throttled a second;
//   - the state volume's disk (diskstats) read twice as often, 0.5 ms a
//     read: 940 reads in 470 ms over offsets 10-20;
//   - the WAL 2% cached at offset 10, all of it from offset 20 on;
//   - at offset 25, a masked read count (<account>).
func ioSamples(at int) string {
	var b strings.Builder
	b.WriteString("# each second: time, ...\n")
	for off := 0; off <= 30; off++ {
		dirty, file := 2000, 20
		if off >= 4 && off <= 6 {
			dirty = 454032
		}
		if off >= 10 && off <= 20 {
			file = 990
		}
		rios := 47 * (min(max(off, 10), 20) - 10)
		wal := 82483 // 2%
		if off >= 20 {
			wal = 4124152
		}
		rkb := fmt.Sprint(rios * 4)
		if off == 25 {
			rkb = "<account>"
		}
		fmt.Fprintf(&b, "%d dirty_kb=%d writeback_kb=0 io_some_avg10=0.50 io_full_avg10=0.00 disk=nvme1n1 reads=%d read_ms=%d writes=9 write_ms=9 inflight=0 agent_mem=1073741824 agent_max=1073741824 "+
			"agent_anon=%d agent_file=%d agent_file_dirty=%d agent_workingset_refault_file=%d agent_rios=%d agent_rkb=%s agent_nr_throttled=%d agent_throttled_usec=%d "+
			"agent_mem_some_avg10=0.00 wal_size=4124152 wal_res=%d\n",
			at+off, dirty, 100+2*rios, rios, 41<<20, file<<20, off*1024, rios, rios, rkb, off, off*5000, wal)
		if off == 15 {
			b.WriteString("error: an exec line that is no sample\n")
		}
	}
	return b.String()
}

// phaseRows runs io_phase_table and returns its rows by "pod phase", each a
// map of its fields.
func phaseRows(t *testing.T, spa, dir string) map[string]map[string]string {
	t.Helper()
	out, code := m2eFuncs(t, "", []string{"io_phase_table"}, "io_phase_table "+shellQuote(spa)+" "+shellQuote(dir))
	if code != 0 {
		t.Fatalf("io_phase_table: exit %d:\n%s", code, out)
	}
	rows := map[string]map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			t.Fatalf("a row with no fields: %q", l)
		}
		m := map[string]string{}
		for _, kv := range f[2:] {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		rows[f[0]+" "+f[1]] = m
	}
	return rows
}

// io_phase_table cuts each worker's samples by the bench's MARK lines:
// early, cycles, graded and after, the warm ones their counted creates
// only. Counters are the change across the phase (from the last sample
// before the second its start falls in, as a sample in that second can
// come after the mark, to the first in or after the second its end falls
// in); most-of values are over its own samples; the WAL's share is at its
// first and last sample. A phase with no samples, a masked value, an end
// mark that never came, and a phase the samples do not reach past both
// edges all say so, and with no mark at all there is one phase of every
// sample.
func TestM2EKSIOPhaseTable(t *testing.T) {
	needTools(t, "awk")
	const at = 1796852700
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "io-w1.txt"), ioSamples(at))
	// w2 sampled nothing: its exec failed.
	mustWrite(t, filepath.Join(dir, "io-w2.txt"), "error: container not found\n")
	spa := filepath.Join(dir, "spa.txt")
	mustWrite(t, spa, fmt.Sprintf("SPA MARK creates start %d.000\n"+
		"SPA EARLY MARK warm-creates start %d.200\nSPA EARLY MARK warm-creates end %d.900 n=20\n"+
		"SPA MARK cycles start %d.000\nSPA MARK cycles end %d.000\n"+
		"SPA MARK warm start %d.100\nSPA MARK warm-creates start %d.400\nSPA warm client round trip p50=103.8 p90=110.0 n=10\nSPA MARK warm-creates end %d.600 n=10\n"+
		"SPA WALWARM MARK warm-creates start %d.000\n"+
		"SPA B MARK warm-creates start %d.000\n",
		at-30, at-20, at-15, at+3, at+7, at+9, at+10, at+19, at+24, at+1))
	rows := phaseRows(t, spa, dir)

	want := map[string]map[string]string{
		// Before the first sample: nothing to say.
		"w1 early": {"samples": "0", "creates": "20", "dirty_kb": "?", "rios": "?", "wal_first": "?"},
		// Samples at offsets 3-7: the snapshots' Dirty peak is here.
		// Counters from offset 2 to 7: 5 s throttled 5 ms a second.
		"w1 cycles": {"samples": "5", "creates": "?", "dirty_kb": "454032", "rios": "0", "disk_reads": "0", "throttled": "5", "throttled_ms": "25"},
		// Offsets 10-20: its own reads (470, 47 for each of 10
		// creates), the disk's 940 in 470 ms, the cgroup at its limit
		// with 990 MiB of page cache and 41 MiB of anon, Dirty only 2000
		// kB, the WAL 2% -> 100%. Counters from offset 9 to 20.
		"w1 graded": {"samples": "11", "creates": "10", "dirty_kb": "2000", "agent_dirty_kb": "20", "io_psi": "0.50",
			"anon_mib": "41", "file_mib": "990", "max_mib": "1024", "rios": "470", "rkb": "1880", "disk_reads": "940", "disk_read_ms": "470",
			"refaults": "470", "throttled": "11", "throttled_ms": "55", "wal_first": "2%", "wal_last": "100%", "wal_size": "4124152"},
		// No end mark: to the last sample. The masked rkb at offset 25 is
		// inside, not at an end, so the change is still known.
		"w1 after":  {"samples": "7", "creates": "?", "dirty_kb": "2000", "file_mib": "20", "rios": "0", "rkb": "0", "disk_reads": "0", "wal_first": "100%", "wal_last": "100%"},
		"w2 early":  {"samples": "0", "rios": "?", "anon_mib": "?", "max_mib": "?", "wal_size": "?"},
		"w2 graded": {"samples": "0", "creates": "10"},
	}
	for key, fields := range want {
		row, ok := rows[key]
		if !ok {
			t.Errorf("no row %q in %v", key, rows)
			continue
		}
		for k, v := range fields {
			if row[k] != v {
				t.Errorf("%s: %s=%q, want %q (row %v)", key, k, row[k], v, row)
			}
		}
	}
	for key := range rows {
		if strings.HasSuffix(key, " whole") || strings.HasSuffix(key, " B") || strings.HasSuffix(key, " creates") || strings.HasSuffix(key, " warm") {
			t.Errorf("a row for a phase that is not cut: %q", key)
		}
	}
	if len(rows) != 8 {
		t.Errorf("want 4 phases for each of 2 workers, got %d: %v", len(rows), rows)
	}

	// A masked value at a phase's edge: that counter is unknown.
	mustWrite(t, spa, fmt.Sprintf("SPA MARK warm-creates start %d.000\nSPA MARK warm-creates end %d.000 n=5\n", at+22, at+25))
	if r := phaseRows(t, spa, dir)["w1 graded"]; r["rkb"] != "?" || r["rios"] != "0" || r["samples"] != "4" {
		t.Errorf("a masked value at the end: %v", r)
	}

	// Samples that do not reach past a marked edge: the counters are
	// unknown, not the part of the phase the samples saw. An end after the
	// last sample (the sampler stopped first), and a start in the second
	// of the first sample (it may have come after the mark).
	for _, tc := range []struct{ name, spa, dirty string }{
		{"the end after the last sample", fmt.Sprintf("SPA MARK warm-creates start %d.000\nSPA MARK warm-creates end %d.000 n=5\n", at+25, at+40), "2000"},
		{"the start in the first sample's second", fmt.Sprintf("SPA MARK warm-creates start %d.500\nSPA MARK warm-creates end %d.000 n=5\n", at, at+5), "454032"},
	} {
		mustWrite(t, spa, tc.spa)
		r := phaseRows(t, spa, dir)["w1 graded"]
		for _, k := range []string{"rios", "rkb", "disk_reads", "disk_read_ms", "refaults", "throttled", "throttled_ms"} {
			if r[k] != "?" {
				t.Errorf("%s: %s=%q, want ? (row %v)", tc.name, k, r[k], r)
			}
		}
		if r["samples"] != "6" || r["dirty_kb"] != tc.dirty {
			t.Errorf("%s: its own samples still count: %v", tc.name, r)
		}
	}

	// No marks (a bench from before them): one phase of every sample.
	for _, s := range []string{filepath.Join(dir, "no-such-spa.txt"), filepath.Join(dir, "io-w2.txt")} {
		r := phaseRows(t, s, dir)["w1 whole"]
		if r["samples"] != "31" || r["dirty_kb"] != "454032" || r["rios"] != "470" || r["disk_reads"] != "940" || r["wal_first"] != "2%" || r["creates"] != "?" {
			t.Errorf("no marks (%s): %v", filepath.Base(s), r)
		}
	}
}

// io_brief (kvm-n1-diag-io) gives each worker's samples phase by phase:
// the node's Dirty per phase, so the snapshots' 454032 kB in the cycles is
// not read as the graded phase's (m2e-1210a's line said "most Dirty
// 454032 kB" over the whole bench); and sandboxd's anon and page cache
// against its limit, never "agent memory up to" the limit (m2e-1210a said
// 1024 MiB: the limit, reached during pause/resume, nearly all of it page
// cache). io_phase_brief (kvm-n1-diag-<phase>) gives a phase across the
// workers: its disk reads charged to sandboxd (io.stat) and per warm
// create, beside all reads of the state volume's disk and their time
// (diskstats: the count m2e-1210a's report gave, which is not the
// cgroup's), refaults, throttling and the WAL's share in the page cache.
// A worker with no count makes the sum a floor ("at least") with no per
// create figure, as the sum of the others is not the phase's.
func TestM2EKSIOBriefPerPhase(t *testing.T) {
	needTools(t, "awk")
	const at = 1796852700
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "io-w1.txt"), ioSamples(at))
	mustWrite(t, filepath.Join(dir, "io-w2.txt"), ioSamples(at))
	spa := filepath.Join(dir, "spa.txt")
	mustWrite(t, spa, fmt.Sprintf("SPA MARK cycles start %d.000\nSPA MARK cycles end %d.000\nSPA MARK warm-creates start %d.400\nSPA MARK warm-creates end %d.600 n=10\n",
		at+3, at+7, at+10, at+19))
	fns := []string{"io_phase_table", "phase_labels", "io_brief", "io_phase_brief"}

	brief, code := m2eFuncs(t, "", fns, "io_brief "+shellQuote(dir)+" "+shellQuote(spa))
	want := "w1: pause/resume cycles: 5 samples, node Dirty up to 454032 kB (sandboxd's 7 kB), io some avg10 up to 0.50; sandboxd anon up to 41 MiB, page cache up to 20 MiB, limit 1024 MiB; " +
		"graded, after pause/resume: 11 samples, node Dirty up to 2000 kB (sandboxd's 20 kB), io some avg10 up to 0.50; sandboxd anon up to 41 MiB, page cache up to 990 MiB, limit 1024 MiB | w2: "
	if code != 0 || !strings.HasPrefix(brief, want) {
		t.Errorf("io_brief: exit %d:\ngot  %q\nwant it to start %q", code, brief, want)
	}
	for _, bad := range []string{"most Dirty", "agent memory up to", "1024 MiB, WAL"} {
		if strings.Contains(brief, bad) {
			t.Errorf("io_brief says %q:\n%s", bad, brief)
		}
	}

	graded, code := m2eFuncs(t, "", fns, "io_phase_brief "+shellQuote(dir)+" "+shellQuote(spa)+" graded")
	want = "graded, after pause/resume: disk reads charged to sandboxd 940, 94.0 per warm create of 10 (w1 470, w2 470); " +
		"state volume disk reads by all readers (diskstats) 1880, 940 ms in all (w1 940 in 470 ms, w2 940 in 470 ms); " +
		"file pages read back after reclaim 940 (w1 470, w2 470); throttled 110 ms (w1 55, w2 55); " +
		"WAL in the page cache, first -> last sample: w1 2% -> 100% of 4124152 bytes, w2 2% -> 100% of 4124152 bytes\n"
	if code != 0 || graded != want {
		t.Errorf("io_phase_brief graded: exit %d:\ngot  %q\nwant %q", code, graded, want)
	}
	// w2 with no io.stat: the sum is the floor, and no per create figure.
	mustWrite(t, filepath.Join(dir, "io-w2.txt"), strings.ReplaceAll(ioSamples(at), "agent_rios=", "agent_rios_x="))
	graded, code = m2eFuncs(t, "", fns, "io_phase_brief "+shellQuote(dir)+" "+shellQuote(spa)+" graded")
	if want := "graded, after pause/resume: disk reads charged to sandboxd at least 470 (w1 470, w2 ?); state volume disk reads by all readers (diskstats) 1880, 940 ms in all ("; code != 0 || !strings.HasPrefix(graded, want) {
		t.Errorf("io_phase_brief graded, w2 unknown: exit %d:\ngot  %q\nwant it to start %q", code, graded, want)
	}
	cycles, _ := m2eFuncs(t, "", fns, "io_phase_brief "+shellQuote(dir)+" "+shellQuote(spa)+" cycles")
	if !strings.HasPrefix(cycles, "pause/resume cycles: disk reads charged to sandboxd at least 0 (w1 0, w2 ?);") || strings.Contains(cycles, "per warm create") {
		t.Errorf("io_phase_brief cycles: %q", cycles)
	}
	// A phase the bench did not mark: nothing, so the step writes no line.
	if after, code := m2eFuncs(t, "", fns, "io_phase_brief "+shellQuote(dir)+" "+shellQuote(spa)+" after"); code != 0 || after != "" {
		t.Errorf("io_phase_brief for an unmarked phase: exit %d: %q", code, after)
	}
	// No worker with io.stat: unknown, not 0.
	mustWrite(t, filepath.Join(dir, "io-w1.txt"), strings.ReplaceAll(ioSamples(at), "agent_rios=", "agent_rios_x="))
	if g, _ := m2eFuncs(t, "", fns, "io_phase_brief "+shellQuote(dir)+" "+shellQuote(spa)+" graded"); !strings.HasPrefix(g, "graded, after pause/resume: disk reads charged to sandboxd unknown (w1 ?, w2 ?);") {
		t.Errorf("no io.stat anywhere: %q", g)
	}
}

// warm_wal_script writes a script that, for each given pod at once, runs
// WAL_LOOK in its runtime container (with walcore's path in the pod) and,
// for WALWARM only, WAL_READ in its agent container (sandboxd's own
// cgroup) between two looks. bounded, copied in, kills a look at 8 s and
// the read at 10 s, so WALWARM's three calls end inside its 30 s settle.
func TestM2EKSWarmWALScript(t *testing.T) {
	sd := t.TempDir()
	script := filepath.Join(sd, "warm-wal.sh")
	out, code := m2eFuncs(t, "sd="+shellQuote(sd)+"\nworkers=aerolvm-workers\nWAL_LOOK=the-look-script\nWAL_READ=the-read-script\nWALCORE_POD=/tmp/aerolvm-walcore\n"+
		shellFunc(t, "m1/m1-lib.sh", "bounded"), []string{"warm_wal_script"}, "warm_wal_script "+shellQuote(script)+" w1 w2")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	text := string(mustRead(t, script))
	for _, w := range []string{"\nbounded () \n", `k 8 exec "$1" -c runtime -- sh -c "$s" sh /tmp/aerolvm-walcore`, `k 10 exec "$1" -c agent -- sh -c "$rd"`} {
		if !strings.Contains(text, w) {
			t.Errorf("warm-wal.sh lacks %q:\n%s", w, text)
		}
	}
	bin := t.TempDir()
	// The second look of a pod (after its read) finds all of it cached;
	// w2's read fails, or with HANG set, never ends.
	mustWrite(t, filepath.Join(bin, "kubectl"), `#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$*" in
  *" exec w2 -c agent "*) [[ -n "${HANG:-}" ]] && exec sleep 30; exit 1 ;;
  *" -c agent "*) : > "$CALLS.$6.read" ;;
  *) if [[ -f "$CALLS.$6.read" ]]; then echo '4124152 of 4124152 bytes cached'; else echo '0 of 4124152 bytes cached'; fi ;;
esac
`)
	if err := os.Chmod(filepath.Join(bin, "kubectl"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tag, hang string
		want            []string
	}{
		{"MAIN", "MAIN", "", []string{"w1: 0 of 4124152 bytes cached\n", "w2: 0 of 4124152 bytes cached\n"}},
		{"EARLY", "EARLY", "", []string{"w1: 0 of 4124152 bytes cached\n"}},
		{"WALWARM", "WALWARM", "", []string{"w1: before the read: 0 of 4124152 bytes cached; after: 4124152 of 4124152 bytes cached\n",
			"w2: the read failed or took over 10 s; before the read: 0 of 4124152 bytes cached; after: 0 of 4124152 bytes cached\n"}},
		{"WALWARM, a read that hangs", "WALWARM", "1", []string{"w1: before the read: 0 of 4124152 bytes cached; after: 4124152 of 4124152 bytes cached\n",
			"w2: the read failed or took over 10 s; before the read: 0 of 4124152 bytes cached; after: 0 of 4124152 bytes cached\n"}},
	} {
		calls := filepath.Join(t.TempDir(), "calls")
		cmd := exec.Command("bash", script, tc.tag)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CALLS="+calls, "HANG="+tc.hang)
		start := time.Now()
		got, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("warm-wal.sh %s: %v\n%s", tc.name, err, got)
		}
		// Within the 30 s settle: the hung read is cut at 10 s.
		if took := time.Since(start); took > 20*time.Second || (tc.hang != "" && took < 9*time.Second) {
			t.Errorf("%s: took %v", tc.name, took)
		}
		for _, w := range tc.want {
			if !strings.Contains(string(got), w) {
				t.Errorf("%s: no %q in:\n%s", tc.name, w, got)
			}
		}
		c := readLog(t, calls)
		for _, p := range []string{"w1", "w2"} {
			look := "--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec " + p + " -c runtime -- sh -c the-look-script sh /tmp/aerolvm-walcore\n"
			read := "--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec " + p + " -c agent -- sh -c the-read-script\n"
			if n := strings.Count(c, look); n != map[bool]int{true: 2, false: 1}[tc.tag == "WALWARM"] {
				t.Errorf("%s: %d looks of %s in:\n%s", tc.name, n, p, c)
			}
			if strings.Contains(c, read) != (tc.tag == "WALWARM") {
				t.Errorf("%s: the read of %s's WAL ran: %v, want %v:\n%s", tc.name, p, strings.Contains(c, read), tc.tag == "WALWARM", c)
			}
		}
	}
}

// WAL_LOOK, run for real in sh with its WAL path rooted in a temp folder
// ($2) and the real walcore ($1): the cached bytes of the WAL, which it
// never reads. With no walcore there, or no WAL, it says so. WAL_READ reads
// the whole WAL, and only it.
func TestM2EKSWALLook(t *testing.T) {
	needTools(t, "sh", "awk")
	vars, code := m2eFuncs(t, "", nil, diagKit(t)+`printf '%s\n--\n%s' "$WAL_LOOK" "$WAL_READ"`)
	look, read, ok := strings.Cut(vars, "\n--\n")
	if code != 0 || !ok || !strings.Contains(look, "state.db-wal") || read != "cat /var/lib/sandboxd/state.db-wal > /dev/null" {
		t.Fatalf("WAL_LOOK or WAL_READ not found (exit %d): %q", code, vars)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var", "lib", "sandboxd"), 0o755); err != nil {
		t.Fatal(err)
	}
	walcore := filepath.Join(m2ePrebuilt(t), "walcore-host") // before the WAL: see TestM2EKSIOSampler
	wal := filepath.Join(root, "var", "lib", "sandboxd", "state.db-wal")
	mustWrite(t, wal, strings.Repeat("f", 8192))
	_ = mustRead(t, wal)
	got, err := exec.Command("sh", "-c", look, "sh", walcore, root).CombinedOutput()
	if err != nil || !strings.HasSuffix(string(got), " of 8192 bytes cached\n") || strings.HasPrefix(string(got), "0 ") {
		t.Errorf("a WAL just written: %q (%v)", got, err)
	}
	// A walcore that misreads says so in its own words.
	fake := filepath.Join(t.TempDir(), "walcore")
	mustWrite(t, fake, "#!/bin/sh\necho \"$1 res=unknown size=8192 err=no mincore\"\nexit 1\n")
	if err := os.Chmod(fake, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, walcore, want string }{
		{"no walcore there", "/no/such/walcore", "no walcore at /no/such/walcore\n"},
		{"walcore cannot count", fake, "unknown of 8192 bytes cached\n"},
	} {
		if got, err := exec.Command("sh", "-c", look, "sh", tc.walcore, root).CombinedOutput(); err != nil || string(got) != tc.want {
			t.Errorf("%s: %q (%v), want %q", tc.name, got, err, tc.want)
		}
	}
	if err := os.Remove(wal); err != nil {
		t.Fatal(err)
	}
	if got, _ := exec.Command("sh", "-c", look, "sh", walcore, root).CombinedOutput(); string(got) != "no WAL\n" {
		t.Errorf("no WAL: %q", got)
	}
}

// phase_order_brief gives each comparison warm phase that ran, with names
// that say when it ran and nothing about why it was fast or slow (it said
// "after a WAL read" for the phase after the graded one, though the slow
// reads had ended before that read); a stage the bench did not print is
// "?", and the template phase's stages and the MARK lines are not taken
// for any.
func TestM2EKSPhaseOrderBrief(t *testing.T) {
	for _, tc := range []struct {
		name, spa, want string
	}{
		{"all three", "SPA template stage svc_persist_insert p50=9.9 p90=9.9 n=20\n" + diagSPA,
			"warm phase before pause/resume (ungraded): client p50 102.1 ms, insert p50 0.4 ms (wait ?, exec ?, commit ?); " +
				"graded, after pause/resume: client p50 100.7 ms, insert p50 7.1 ms (wait 0.0, exec 0.3, commit 6.8); " +
				"after the graded phase (ungraded): client p50 94.0 ms, insert p50 0.5 ms (wait ?, exec ?, commit ?)\n"},
		{"graded only", "SPA warm stage svc_persist_insert p50=7.1 p90=8.0 n=20\n",
			"warm phase graded, after pause/resume: client p50 ? ms, insert p50 7.1 ms (wait ?, exec ?, commit ?)\n"},
		{"none", "SPA template stage svc_persist_insert p50=9.9 p90=9.9 n=20\nSPA MARK warm-creates start 1.0\n", "no warm phase lines\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "spa.txt")
			mustWrite(t, f, tc.spa)
			out, code := m2eFuncs(t, "", []string{"phase_order_brief"}, "phase_order_brief "+shellQuote(f))
			if code != 0 || out != tc.want {
				t.Errorf("exit %d:\ngot  %q\nwant %q", code, out, tc.want)
			}
			if strings.Contains(out, "WAL read") {
				t.Errorf("a phase is named for a WAL read: %q", out)
			}
		})
	}
}

// walcore's own tests (integration-tests/k8s/m2-eks/walcore: a missing or
// empty file, the cut at the file's size, the output and exit codes, and on
// Linux a dropped page seen as gone), which CI reaches only from here: its
// safety job's package list does not name the tool. On GitHub's Linux
// runner none may skip: walcore's eviction tests skip only when the kernel
// gives them no real drop to check against, and a quiet skip there would
// leave the false-count check unrun on every push.
func TestM2EKSWalcoreTool(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a Go package")
	}
	cmd := exec.Command("go", "test", "-count=1", "-v", "./integration-tests/k8s/m2-eks/walcore/")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("walcore's tests: %v\n%s", err, out)
	}
	for _, w := range []string{"--- PASS: TestResident", "--- PASS: TestRun"} {
		if !strings.Contains(string(out), w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
	if runtime.GOOS == "linux" && os.Getenv("GITHUB_ACTIONS") == "true" && strings.Contains(string(out), "--- SKIP") {
		t.Errorf("walcore's tests skipped on the CI runner:\n%s", out)
	}
}

// The whole kit, dry, with both diagnostics on and the kvm phase planned:
// the preflight runs walcore and the diagnostics for real; the plan says
// walcore goes into each worker's runtime container on kubectl exec's
// stdin, and what the samplers read; nothing is called (no AWS, no
// cluster), and nothing goes by scp or into the agent container.
func TestM2EKSKVMDiagFullDryRun(t *testing.T) {
	root := m2eKit(t)
	out, code, calls := m2eRun(t, root, nil, []string{"DRY_RUN=1", "M2E_SPA_DIAG=1", "M2E_SPA_WAL_WARM=1"}, "m2t-diag", "kvm")
	if code != 0 || calls != "" {
		t.Fatalf("exit %d, calls %q:\n%s", code, calls, out)
	}
	for _, w := range []string{
		"preflight: kvm-n1's diagnostics (M2E_SPA_DIAG, M2E_SPA_WAL_WARM): ok (walcore ran here on a real file (",
		"dry-run: kubectl exec -i aerolvm-worker-a -c runtime -- sh: ",
		"/walcore to /tmp/aerolvm-walcore, then run once on the store's WAL",
		"dry-run: kubectl exec aerolvm-worker-c -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"--phase-control 1 --walwarm-phase 1 --before-warm ",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("the dry run lacks %q", w)
		}
	}
	for _, bad := range []string{"scp ", "fincore", "exec -i aerolvm-worker-a -c agent"} {
		if strings.Contains(out, bad) {
			t.Errorf("the dry run plans %q:\n%s", bad, out)
		}
	}
}

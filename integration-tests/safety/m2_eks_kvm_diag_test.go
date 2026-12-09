package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The m2-eks kit's opt-in diagnostics for the warm insert wait (live run
// m2e-1209b: a warm KVM create's row insert at 7.1 ms p50, a cold one at
// 0.4 ms, about 0.5 ms for each WAL frame it wrote, and only after the
// pause/resume phase). M2E_SPA_DIAG=1 runs a warm phase before
// pause/resume too (spa-pod.sh --phase-control 1, "SPA EARLY") and samples
// each worker's disk, page cache and memory every second (IO_SAMPLER);
// M2E_SPA_WAL_WARM=1 adds a warm phase after the graded one ("SPA
// WALWARM") with each worker's WAL read into memory first. With either,
// warm-wal.sh (WAL_LOOK) counts the WAL's cached bytes at each warm phase,
// and only looks for the graded one. All INFO, off by default; the graded
// phases run as before. These run the kit's real functions with kubectl
// stubbed. No AWS, no network.

// diagStepPre stubs step_kvm_n1's helpers: the bench call records its
// arguments, one a line, to $sd/spa-args, prints SPA and exits RC; the
// samplers record their calls.
func diagStepPre(sd, spa, rc string) string {
	return "sd=" + shellQuote(sd) + "\ndry=0\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nworkers=aerolvm-workers\nWAL_LOOK=look\nSPA=" + shellQuote(spa) + "\nRC=" + rc + `
gate() { :; }; bench_up() { :; }; bench() { :; }; n1_stats() { :; }
result() { echo "RESULT $*"; }; masked() { cat; }; ev() { masked > "$1"; }
worker_pods() { echo w1 w2; }
workers_cpu() { echo "w1 agent unknown"; }
cpu_over_bench() { echo "agent cpu over the bench: unknown"; }
worker_cgroup() { :; }
io_sampler_start() { echo "io_sampler_start $*" >> "$sd/calls"; }
io_sampler_stop() { echo "io_sampler_stop $*" >> "$sd/calls"; printf 'x 1 dirty_kb=10\n' > "$1/io-w1.txt"; }
bounded() { shift; printf '%s\n' "$@" > "$sd/spa-args"; printf '%s' "$SPA"; return "$RC"; }`
}

// diagSPA is a run with every comparison phase: EARLY and WALWARM fail
// their (ungraded) bars, the graded warm phase fails at 100.7 ms.
const diagSPA = "SPA EARLY warm client round trip p50=102.1 p90=105.0 n=20\n" +
	"SPA EARLY warm stage svc_persist_insert p50=0.4 p90=0.5 n=20\n" +
	"SPA-POD before-warm (EARLY): w1: 4124152 of 4124152 bytes cached w2: 4124152 of 4124152 bytes cached\n" +
	"SPA EARLY VERDICT warm create p50 102.1 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
	"SPA warm client round trip p50=100.7 p90=106.8 n=20\n" +
	"SPA warm stage svc_persist_insert p50=7.1 p90=8.0 n=20\n" +
	"SPA warm stage store_insert_wait p50=0.0 p90=0.0 n=20\n" +
	"SPA warm stage store_insert_exec p50=0.3 p90=0.4 n=20\n" +
	"SPA warm stage store_insert_commit p50=6.8 p90=7.5 n=20\n" +
	"SPA-POD before-warm (MAIN): w1: 0 of 4124152 bytes cached w2: 0 of 4124152 bytes cached\n" +
	"SPA VERDICT warm create p50 100.7 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA-POD before-warm (WALWARM): w1: before the read: 0 of 4124152 bytes cached; after: 4124152 of 4124152 bytes cached\n" +
	"SPA WALWARM warm client round trip p50=94.0 p90=96.0 n=20\n" +
	"SPA WALWARM warm stage svc_persist_insert p50=0.5 p90=0.6 n=20\n" +
	"SPA WALWARM VERDICT warm create p50 94.0 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA-POD FAIL: 2 verdicts, 1 not PASS\n"

// diagBenchArgs is the bench call with neither switch on: exactly the
// arguments it had before the diagnostics.
var diagBenchArgs = []string{"bash", "/k8s/m2/spa-pod.sh", "--api", "http://aerolvm-gateway.aerolvm-system:21212",
	"--token", "aerolvm-system/aerolvm-admin/token", "--samples", "20", "--cycles", "40", "--idle-cycles", "20",
	"--depth", "4", "--leg", "eks-kvm", "--timeout-min", "90"}

// Off by default: the bench is called with exactly its old arguments, no
// sampler runs, and no diag line is written. On: each switch adds its own
// options and lines. No tagged line (EARLY, WALWARM) reaches the
// kvm-n1-spa line, whether the step passes or fails.
func TestM2EKSKVMDiagIsOptIn(t *testing.T) {
	warm := "--before-warm\n" // followed by the script's path
	for _, tc := range []struct {
		name, env, rc string
		extra         []string
		samplers      bool
		lines         []string // INFO lines that must be there
		noLines       []string // and must not
	}{
		{name: "off", rc: "1", noLines: []string{"kvm-n1-diag-order", "kvm-n1-diag-wal", "kvm-n1-diag-io"}},
		{name: "off, a pass", rc: "0", noLines: []string{"kvm-n1-diag-order"}},
		{name: "diag", env: "M2E_SPA_DIAG=1", rc: "1", extra: []string{"--phase-control", "1"}, samplers: true,
			lines: []string{"kvm-n1-diag-order", "kvm-n1-diag-wal", "kvm-n1-diag-io"}},
		{name: "WAL warm", env: "M2E_SPA_WAL_WARM=1", rc: "1", extra: []string{"--walwarm-phase", "1"},
			lines: []string{"kvm-n1-diag-order", "kvm-n1-diag-wal"}, noLines: []string{"kvm-n1-diag-io"}},
		{name: "both, a pass", env: "M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1", rc: "0", extra: []string{"--phase-control", "1", "--walwarm-phase", "1"},
			samplers: true, lines: []string{"kvm-n1-diag-order", "kvm-n1-diag-wal", "kvm-n1-diag-io"}},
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
			out, code := m2eFuncs(t, pre, []string{"phase_order_brief", "io_brief", "warm_wal_script", "step_kvm_n1"}, "step_kvm_n1")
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
					t.Errorf("an INFO %s with the switch off:\n%s", l, out)
				}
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
			if strings.Contains(spaLine, "EARLY") || strings.Contains(spaLine, "WALWARM") || strings.Count(spaLine, "SPA VERDICT ") != 2 {
				t.Errorf("the kvm-n1-spa line is not the two graded verdicts: %s", spaLine)
			}
		})
	}
}

// A dry run says what each opt-in would do and runs none of it.
func TestM2EKSKVMDiagDryRun(t *testing.T) {
	sd := t.TempDir()
	pre := "export M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1\nsd=" + shellQuote(sd) + "\ndry=1\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nworkers=aerolvm-workers\nWAL_LOOK=look" + `
gate() { :; }; bench_up() { :; }; bench() { :; }; n1_stats() { :; }
workers_cpu() { :; }; worker_cgroup() { :; }
worker_pods() { echo w1 w2; }
` + shellFunc(t, "m1/m1-lib.sh", "x")
	out, code := m2eFuncs(t, pre, []string{"io_sampler_start", "warm_wal_script", "step_kvm_n1"}, "step_kvm_n1")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, w := range []string{
		"dry-run: kubectl exec w1 -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"dry-run: kubectl exec w2 -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"--phase-control 1 --walwarm-phase 1 --before-warm " + filepath.Join(sd, "warm-wal.sh"),
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
}

// io_sampler_start runs IO_SAMPLER in each worker's runtime container
// (never the agent, whose CPU is measured), with that worker's agent
// container ID; io_sampler_stop ends the kit's own kubectl, writes each
// worker's lines masked (a 12-digit number becomes <account>) to
// io-<pod>.txt and removes the raw file. A kubectl that fails stops
// neither the sampler's other workers nor the kit.
func TestM2EKSIOSamplerStartStop(t *testing.T) {
	sd := t.TempDir()
	out := filepath.Join(sd, "evidence", "kvm-n1")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nworkers=aerolvm-workers\nIO_SAMPLER=the-sampler-script\n" +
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
		"--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec w1 -c runtime -- sh -c the-sampler-script sh 5700 0123456789abcdef0123456789abcdef\n",
		"--kubeconfig " + filepath.Join(sd, "kubeconfig") + " -n aerolvm-workers exec w2 -c runtime -- sh -c the-sampler-script sh 5700 fedcba9876543210\n",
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

// IO_SAMPLER, run for real in sh on a fake tree ($3 roots every path): one
// header line, then a line at once and one a second, with the node's dirty
// and writeback memory, its io pressure, the state volume's disk (found
// from mountinfo), the agent cgroup's memory (found by its container ID)
// and the WAL's cached bytes. io_brief puts each worker's file in short.
func TestM2EKSIOSampler(t *testing.T) {
	needTools(t, "sh", "awk")
	const id = "0123456789abcdef"
	root := t.TempDir()
	scope := filepath.Join(root, "sys", "fs", "cgroup", "kubepods.slice", "cri-containerd-"+id+".scope")
	for _, d := range []string{filepath.Join(root, "proc", "self"), filepath.Join(root, "proc", "pressure"), scope} {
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
	mustWrite(t, filepath.Join(scope, "memory.stat"), "anon 100\nfile 734003200\nfile_dirty 5242880\nfile_writeback 0\n")
	mustWrite(t, filepath.Join(scope, "memory.current"), "1060000000\n")
	mustWrite(t, filepath.Join(scope, "memory.max"), "1073741824\n")
	mustWrite(t, filepath.Join(scope, "memory.pressure"), "some avg10=4.75 avg60=0 avg300=0 total=1\nfull avg10=1.00 avg60=0 avg300=0 total=1\n")

	script, code := m2eFuncs(t, "", nil, `source <(sed -n "/^IO_SAMPLER=/,/^done.\$/p" `+shellQuote(k8sFile(t, "m2-eks", "m2-eks.sh"))+`); printf '%s' "$IO_SAMPLER"`)
	if code != 0 || !strings.HasPrefix(script, "secs=$1") {
		t.Fatalf("IO_SAMPLER not found (exit %d): %q", code, script)
	}
	// 0 seconds: the first sample comes all the same.
	for _, secs := range []string{"0", "2"} {
		out, err := exec.Command("sh", "-c", script, "sh", secs, id, root).CombinedOutput()
		if err != nil {
			t.Fatalf("IO_SAMPLER %s s: %v\n%s", secs, err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) < 2 || !strings.HasPrefix(lines[0], "# each second:") || !strings.Contains(lines[0], "state volume disk (259:1)") {
			t.Fatalf("%s s: no header naming the state volume's disk, or no sample:\n%s", secs, out)
		}
		for _, w := range []string{" dirty_kb=91234 writeback_kb=56 ", "io_some_avg10=12.50 io_full_avg10=7.25",
			"disk=nvme0n1p1 reads=90 read_ms=35 writes=190 write_ms=80 inflight=2",
			"agent_mem=1060000000 agent_max=1073741824 agent_file=734003200 agent_file_dirty=5242880 agent_file_writeback=0 agent_mem_some_avg10=4.75",
			" wal_res="} {
			if !strings.Contains(lines[1], w) {
				t.Errorf("%s s: sample lacks %q:\n%s", secs, w, lines[1])
			}
		}
		if strings.Contains(lines[1], "nvme0n1p2") {
			t.Errorf("sample reads another disk:\n%s", lines[1])
		}
		if secs == "2" {
			ev := t.TempDir()
			mustWrite(t, filepath.Join(ev, "io-w1.txt"), lines[0]+"\n"+lines[1]+"\n"+strings.Replace(lines[1], "dirty_kb=91234", "dirty_kb=95000", 1)+"\n")
			brief, code := m2eFuncs(t, "", []string{"io_brief"}, "io_brief "+shellQuote(ev))
			if want := "w1: 2 samples, most Dirty 95000 kB, most io some avg10 12.50, agent memory up to 1010 MiB, WAL in cache at least "; code != 0 || !strings.HasPrefix(brief, want) {
				t.Errorf("io_brief: exit %d: %q, want it to start %q", code, brief, want)
			}
		}
	}

	// No agent ID, no pressure file: the line says unknown and none, and
	// goes on.
	if err := os.Remove(filepath.Join(root, "proc", "pressure", "io")); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-c", script, "sh", "0", "", root).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "io_psi=none") || !strings.Contains(string(out), "agent_cgroup=unknown") {
		t.Errorf("without an ID or io pressure: %v\n%s", err, out)
	}
}

// warm_wal_script writes a script that runs WAL_LOOK in each given pod's
// agent container (sandboxd's own cgroup), all at once, with the warm
// phase's tag, each call cut at 8 s (20 s for WALWARM).
func TestM2EKSWarmWALScript(t *testing.T) {
	sd := t.TempDir()
	out, code := m2eFuncs(t, "sd="+shellQuote(sd)+"\nworkers=aerolvm-workers\nWAL_LOOK=the-look-script", []string{"warm_wal_script"},
		"warm_wal_script "+shellQuote(filepath.Join(sd, "warm-wal.sh"))+" w1 w2")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	bin := t.TempDir()
	mustWrite(t, filepath.Join(bin, "kubectl"), "#!/usr/bin/env bash\necho \"$*\" >> \"$CALLS\"\necho '4124152 of 4124152 bytes cached'\n")
	if err := os.Chmod(filepath.Join(bin, "kubectl"), 0o755); err != nil {
		t.Fatal(err)
	}
	for tag, timeout := range map[string]string{"MAIN": "8s", "EARLY": "8s", "WALWARM": "20s"} {
		calls := filepath.Join(sd, "calls-"+tag)
		cmd := exec.Command("bash", filepath.Join(sd, "warm-wal.sh"), tag)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CALLS="+calls)
		got, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("warm-wal.sh %s: %v\n%s", tag, err, got)
		}
		for _, w := range []string{"w1: 4124152 of 4124152 bytes cached", "w2: 4124152 of 4124152 bytes cached"} {
			if !strings.Contains(string(got), w) {
				t.Errorf("%s: no %q in:\n%s", tag, w, got)
			}
		}
		c := readLog(t, calls)
		for _, p := range []string{"w1", "w2"} {
			want := "--kubeconfig " + filepath.Join(sd, "kubeconfig") + " --request-timeout=" + timeout + " -n aerolvm-workers exec " + p + " -c agent -- sh -c the-look-script sh " + tag + "\n"
			if !strings.Contains(c, want) {
				t.Errorf("%s: no call %q in:\n%s", tag, want, c)
			}
		}
	}
}

// WAL_LOOK, run for real in sh with its WAL path moved to a temp file and
// fincore and cat stubbed: for a graded (MAIN) or EARLY phase it only
// counts the cached bytes and never reads the WAL; for WALWARM it counts,
// reads the whole WAL and counts again. With no fincore it says so, and
// WALWARM still reads. With no WAL it says so.
func TestM2EKSWALLook(t *testing.T) {
	needTools(t, "sh", "awk")
	look, code := m2eFuncs(t, "", nil, `source <(sed -n "/^WAL_LOOK=/,/fi.\$/p" `+shellQuote(k8sFile(t, "m2-eks", "m2-eks.sh"))+`); printf '%s' "$WAL_LOOK"`)
	if code != 0 || !strings.Contains(look, "state.db-wal") {
		t.Fatalf("WAL_LOOK not found (exit %d): %q", code, look)
	}
	dir := t.TempDir()
	wal := filepath.Join(dir, "state.db-wal")
	mustWrite(t, wal, "frames")
	look = strings.ReplaceAll(look, "/var/lib/sandboxd/state.db-wal", wal)
	withFincore, noFincore := t.TempDir(), t.TempDir()
	for _, bin := range []string{withFincore, noFincore} {
		mustWrite(t, filepath.Join(bin, "cat"), "#!/bin/sh\necho \"cat $*\" >> \"$READS\"\n")
		if err := os.Chmod(filepath.Join(bin, "cat"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(withFincore, "fincore"), "#!/bin/sh\n[ -f \"$READS\" ] && echo '4096 4096' || echo '0 4096'\n")
	if err := os.Chmod(filepath.Join(withFincore, "fincore"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The PATH keeps sh and awk, never a real fincore.
	base := t.TempDir()
	for _, tool := range []string{"sh", "awk"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p, filepath.Join(base, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, bin, tag, want string
		read                 bool
	}{
		{"graded: look only", withFincore, "MAIN", "0 of 4096 bytes cached\n", false},
		{"early: look only", withFincore, "EARLY", "0 of 4096 bytes cached\n", false},
		{"walwarm: read", withFincore, "WALWARM", "before the read: 0 of 4096 bytes cached; after: 4096 of 4096 bytes cached\n", true},
		{"no fincore, graded", noFincore, "MAIN", "no fincore\n", false},
		{"no fincore, walwarm", noFincore, "WALWARM", "no fincore; the WAL read\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := filepath.Join(t.TempDir(), "reads")
			cmd := exec.Command(filepath.Join(base, "sh"), "-c", look, "sh", tc.tag)
			cmd.Env = []string{"PATH=" + tc.bin + string(os.PathListSeparator) + base, "READS=" + reads}
			got, err := cmd.CombinedOutput()
			if err != nil || string(got) != tc.want {
				t.Errorf("got %q (%v), want %q", got, err, tc.want)
			}
			_, statErr := os.Stat(reads)
			if read := statErr == nil; read != tc.read {
				t.Errorf("the WAL read: %v, want %v", read, tc.read)
			}
		})
	}
	if err := os.Remove(wal); err != nil {
		t.Fatal(err)
	}
	got, _ := exec.Command("sh", "-c", look, "sh", "WALWARM").CombinedOutput()
	if string(got) != "no WAL\n" {
		t.Errorf("no WAL: %q", got)
	}
}

// phase_order_brief gives each comparison warm phase that ran; a stage the
// bench did not print is "?", and the template phase's stages are not
// taken for any.
func TestM2EKSPhaseOrderBrief(t *testing.T) {
	for _, tc := range []struct {
		name, spa, want string
	}{
		{"all three", "SPA template stage svc_persist_insert p50=9.9 p90=9.9 n=20\n" + diagSPA,
			"warm phase before pause/resume: client p50 102.1 ms, insert p50 0.4 ms (wait ?, exec ?, commit ?); " +
				"graded, after pause/resume: client p50 100.7 ms, insert p50 7.1 ms (wait 0.0, exec 0.3, commit 6.8); " +
				"after a WAL read (ungraded): client p50 94.0 ms, insert p50 0.5 ms (wait ?, exec ?, commit ?)\n"},
		{"graded only", "SPA warm stage svc_persist_insert p50=7.1 p90=8.0 n=20\n",
			"warm phase graded, after pause/resume: client p50 ? ms, insert p50 7.1 ms (wait ?, exec ?, commit ?)\n"},
		{"none", "SPA template stage svc_persist_insert p50=9.9 p90=9.9 n=20\n", "no warm phase lines\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "spa.txt")
			mustWrite(t, f, tc.spa)
			out, code := m2eFuncs(t, "", []string{"phase_order_brief"}, "phase_order_brief "+shellQuote(f))
			if code != 0 || out != tc.want {
				t.Errorf("exit %d:\ngot  %q\nwant %q", code, out, tc.want)
			}
		})
	}
}

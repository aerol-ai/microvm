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
// pause/resume phase). M2E_SPA_DIAG=1 runs the warm phase before
// pause/resume too (spa-pod.sh --phase-control 1) and samples each
// worker's disk, page cache and memory every second (IO_SAMPLER);
// M2E_SPA_WAL_WARM=1 reads each worker's WAL just before each warm phase
// (spa-pod.sh --before-warm). Both are INFO only and off by default. These
// run the kit's real functions with kubectl stubbed. No AWS, no network.

// diagStepPre stubs step_kvm_n1's helpers: the bench call records its
// arguments to $sd/spa-args and prints SPA; the samplers record their calls.
func diagStepPre(sd, spa string) string {
	return "sd=" + shellQuote(sd) + "\ndry=0\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nworkers=aerolvm-workers\nSPA=" + shellQuote(spa) + `
gate() { :; }; bench_up() { :; }; bench() { :; }; n1_stats() { :; }
result() { echo "RESULT $*"; }; masked() { cat; }; ev() { masked > "$1"; }
worker_pods() { echo w1 w2; }
workers_cpu() { echo "w1 agent unknown"; }
cpu_over_bench() { echo "agent cpu over the bench: unknown"; }
worker_cgroup() { :; }
io_sampler_start() { echo "io_sampler_start $*" >> "$sd/calls"; }
io_sampler_stop() { echo "io_sampler_stop $*" >> "$sd/calls"; printf 'x 1 dirty_kb=10\n' > "$1/io-w1.txt"; }
bounded() { shift; printf '%s\n' "$@" > "$sd/spa-args"; printf '%s' "$SPA"; return 1; }`
}

const diagSPA = "SPA EARLY warm client round trip p50=92.1 p90=95.0 n=20\n" +
	"SPA EARLY warm stage svc_persist_insert p50=0.4 p90=0.5 n=20\n" +
	"SPA EARLY VERDICT warm create p50 102.1 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA-POD before-warm (SPA EARLY warm): w1: 4124152 bytes read w2: 4124152 bytes read\n" +
	"SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
	"SPA warm client round trip p50=100.7 p90=106.8 n=20\n" +
	"SPA warm stage svc_persist_insert p50=7.1 p90=8.0 n=20\n" +
	"SPA warm stage store_insert_wait p50=0.0 p90=0.0 n=20\n" +
	"SPA warm stage store_insert_exec p50=0.3 p90=0.4 n=20\n" +
	"SPA warm stage store_insert_commit p50=6.8 p90=7.5 n=20\n" +
	"SPA-POD before-warm (SPA warm): w1: 4124152 bytes read w2: 4124152 bytes read\n" +
	"SPA VERDICT warm create p50 100.7 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" +
	"SPA-POD FAIL: 2 verdicts, 1 not PASS\n"

// Off by default: the bench is called as before, no sampler runs, and no
// diag line is written. On: the bench gets --phase-control 1 and the WAL
// script, the samplers start before the bench and stop after it, and three
// INFO lines say what they found. The early phase's verdict never reaches
// the kvm-n1-spa line.
func TestM2EKSKVMDiagIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		diag      bool
		wal       bool
	}{
		{name: "off", env: ""},
		{name: "diag", env: "M2E_SPA_DIAG=1", diag: true},
		{name: "WAL warm", env: "M2E_SPA_WAL_WARM=1", wal: true},
		{name: "both", env: "M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1", diag: true, wal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			pre := diagStepPre(sd, diagSPA)
			if tc.env != "" {
				pre = "export " + tc.env + "\n" + pre
			}
			out, code := m2eFuncs(t, pre, []string{"phase_order_brief", "io_brief", "warm_wal_script", "step_kvm_n1"}, "step_kvm_n1")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			args := readLog(t, filepath.Join(sd, "spa-args"))
			calls, _ := os.ReadFile(filepath.Join(sd, "calls"))
			if got := strings.Contains(args, "--phase-control\n1\n"); got != tc.diag {
				t.Errorf("--phase-control 1 passed: %v, want %v:\n%s", got, tc.diag, args)
			}
			if got := strings.Contains(args, "--before-warm\n"+filepath.Join(sd, "warm-wal.sh")+"\n"); got != tc.wal {
				t.Errorf("--before-warm passed: %v, want %v:\n%s", got, tc.wal, args)
			}
			if _, err := os.Stat(filepath.Join(sd, "warm-wal.sh")); (err == nil) != tc.wal {
				t.Errorf("warm-wal.sh written: %v, want %v", err == nil, tc.wal)
			}
			wantCalls := ""
			if tc.diag {
				wantCalls = "io_sampler_start 5700\nio_sampler_stop " + filepath.Join(sd, "evidence", "kvm-n1") + "\n"
			}
			if string(calls) != wantCalls {
				t.Errorf("sampler calls %q, want %q", calls, wantCalls)
			}
			for _, line := range []struct {
				want string
				on   bool
			}{
				{"RESULT INFO kvm-n1-diag-order warm phase before pause/resume: client p50 92.1 ms, insert p50 0.4 ms (wait ?, exec ?, commit ?); " +
					"after pause/resume: client p50 100.7 ms, insert p50 7.1 ms (wait 0.0, exec 0.3, commit 6.8)\n", tc.diag},
				{"RESULT INFO kvm-n1-diag-io w1: 1 samples, most Dirty 10 kB", tc.diag},
				{"RESULT INFO kvm-n1-wal-warm SPA-POD before-warm (SPA EARLY warm): w1: 4124152 bytes read w2: 4124152 bytes read;SPA-POD before-warm (SPA warm)", tc.wal},
			} {
				if got := strings.Contains(out, line.want); got != line.on {
					t.Errorf("%q in the output: %v, want %v:\n%s", line.want, got, line.on, out)
				}
			}
			if !strings.Contains(out, "RESULT FAIL kvm-n1-spa spa-pod.sh exited") && !strings.Contains(out, "RESULT PASS kvm-n1-spa") {
				t.Fatalf("no kvm-n1-spa line:\n%s", out)
			}
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, " kvm-n1-spa ") && strings.Contains(l, "SPA EARLY") {
					t.Errorf("the early phase's lines reached the kvm-n1-spa line: %s", l)
				}
			}
		})
	}
}

// A dry run says what each opt-in would do and runs none of it.
func TestM2EKSKVMDiagDryRun(t *testing.T) {
	sd := t.TempDir()
	pre := "export M2E_SPA_DIAG=1 M2E_SPA_WAL_WARM=1\nsd=" + shellQuote(sd) + "\ndry=1\nscope=all\nK8S=/k8s\nns=aerolvm-system\ncname=aerolvm\nworkers=aerolvm-workers" + `
gate() { :; }; bench_up() { :; }; bench() { :; }; n1_stats() { :; }
workers_cpu() { :; }; worker_cgroup() { :; }
worker_pods() { echo w1 w2; }`
	pre += "\n" + shellFunc(t, "m1/m1-lib.sh", "x")
	out, code := m2eFuncs(t, pre, []string{"io_sampler_start", "warm_wal_script", "step_kvm_n1"}, "step_kvm_n1")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, w := range []string{
		"dry-run: kubectl exec w1 -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"dry-run: kubectl exec w2 -c runtime -- sh: IO_SAMPLER for up to 5700 s",
		"--phase-control 1 --before-warm " + filepath.Join(sd, "warm-wal.sh"),
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
}

// IO_SAMPLER, run for real in sh on a fake tree ($3 roots every path): one
// header line, then one line a second with the node's dirty and writeback
// memory, its io pressure, the state volume's disk (found from mountinfo),
// the agent cgroup's memory (found by its container ID) and the WAL's
// cached bytes. io_brief puts each worker's file in short.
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
	out, err := exec.Command("sh", "-c", script, "sh", "1", id, root).CombinedOutput()
	if err != nil {
		t.Fatalf("IO_SAMPLER: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "# each second:") || !strings.Contains(lines[0], "state volume disk (259:1)") {
		t.Fatalf("no header naming the state volume's disk:\n%s", out)
	}
	for _, w := range []string{" dirty_kb=91234 writeback_kb=56 ", "io_some_avg10=12.50 io_full_avg10=7.25",
		"disk=nvme0n1p1 reads=90 read_ms=35 writes=190 write_ms=80 inflight=2",
		"agent_mem=1060000000 agent_max=1073741824 agent_file=734003200 agent_file_dirty=5242880 agent_file_writeback=0 agent_mem_some_avg10=4.75",
		" wal_res="} {
		if !strings.Contains(lines[1], w) {
			t.Errorf("sample lacks %q:\n%s", w, lines[1])
		}
	}
	if strings.Contains(lines[1], "nvme0n1p2") {
		t.Errorf("sample reads another disk:\n%s", lines[1])
	}

	// No agent ID, no pressure file: the line says unknown and none, and
	// goes on.
	if err := os.Remove(filepath.Join(root, "proc", "pressure", "io")); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command("sh", "-c", script, "sh", "1", "", root).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "io_psi=none") || !strings.Contains(string(out), "agent_cgroup=unknown") {
		t.Errorf("without an ID or io pressure: %v\n%s", err, out)
	}

	ev := t.TempDir()
	mustWrite(t, filepath.Join(ev, "io-w1.txt"), lines[0]+"\n"+lines[1]+"\n"+strings.Replace(lines[1], "dirty_kb=91234", "dirty_kb=95000", 1)+"\n")
	brief, code := m2eFuncs(t, "", []string{"io_brief"}, "io_brief "+shellQuote(ev))
	if want := "w1: 2 samples, most Dirty 95000 kB, most io some avg10 12.50, agent memory up to 1010 MiB, WAL in cache at least "; code != 0 || !strings.HasPrefix(brief, want) {
		t.Errorf("io_brief: exit %d: %q, want it to start %q", code, brief, want)
	}
}

// warm_wal_script writes a script that reads each worker's WAL in its
// agent container (sandboxd's own cgroup), every worker at once, each call
// cut at 20 s by kubectl, with the run's kubeconfig.
func TestM2EKSWarmWALScript(t *testing.T) {
	sd := t.TempDir()
	out, code := m2eFuncs(t, "sd="+shellQuote(sd)+"\nworkers=aerolvm-workers\nworker_pods() { echo w1 w2; }", []string{"warm_wal_script"},
		"warm_wal_script "+shellQuote(filepath.Join(sd, "warm-wal.sh")))
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	bin := t.TempDir()
	mustWrite(t, filepath.Join(bin, "kubectl"), "#!/usr/bin/env bash\necho \"$*\" >> \"$CALLS\"\necho '4124152 bytes read'\n")
	if err := os.Chmod(filepath.Join(bin, "kubectl"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(sd, "warm-wal.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CALLS="+filepath.Join(sd, "calls"))
	got, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("warm-wal.sh: %v\n%s", err, got)
	}
	for _, w := range []string{"w1: 4124152 bytes read", "w2: 4124152 bytes read"} {
		if !strings.Contains(string(got), w) {
			t.Errorf("no %q in:\n%s", w, got)
		}
	}
	calls := readLog(t, filepath.Join(sd, "calls"))
	for _, p := range []string{"w1", "w2"} {
		want := "--kubeconfig " + filepath.Join(sd, "kubeconfig") + " --request-timeout=20s -n aerolvm-workers exec " + p + " -c agent -- sh -c f=/var/lib/sandboxd/state.db-wal;"
		if !strings.Contains(calls, want) {
			t.Errorf("no call %q in:\n%s", want, calls)
		}
	}
}

// phase_order_brief reads both warm phases' p50s; a stage the bench did not
// print is "?", and the template phase's stages are not taken for either.
func TestM2EKSPhaseOrderBrief(t *testing.T) {
	f := filepath.Join(t.TempDir(), "spa.txt")
	mustWrite(t, f, "SPA template stage svc_persist_insert p50=9.9 p90=9.9 n=20\n"+diagSPA)
	out, code := m2eFuncs(t, "", []string{"phase_order_brief"}, "phase_order_brief "+shellQuote(f))
	want := "warm phase before pause/resume: client p50 92.1 ms, insert p50 0.4 ms (wait ?, exec ?, commit ?); " +
		"after pause/resume: client p50 100.7 ms, insert p50 7.1 ms (wait 0.0, exec 0.3, commit 6.8)\n"
	if code != 0 || out != want {
		t.Errorf("exit %d:\ngot  %q\nwant %q", code, out, want)
	}
}

package safety

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The M2-on-EKS kit's exit path (k8s/m2-eks/m2-eks.sh), run for real
// around stubs, as m1_eks_exit_test.go runs M1's: a phase run (`kvm`,
// `nitro`, `confidential`, `all`) tears itself down whatever stops it, a
// run of hand-picked steps does not, and a check that fails lets the run
// go on to its end. The cluster is never made: every step is a stub.

// m2Harness is m2-eks.sh's real step_up, stop_run and its whole "running
// steps" section (is_check, run_check, check_exit, stop_check, on_exit, the
// traps and the step loop) around stubs that log to $OUT/log. The step
// list comes from the real cost.py. Each stubbed step logs "start <step>";
// the one FAIL_STEP names fails as FAIL_HOW says: cmd (a command that
// fails), return (return 1), sleep (sleeps, for a signal), or notproven
// (writes NOT-PROVEN lines for two must items, one of them twice, a
// should item and one with no matrix row; notproven-fail adds a FAIL).
// x (what runs cluster.sh up) fails for FAIL_STEP=up FAIL_HOW=cmd.
// cost_check returns 4 after the step COST_STOP names; REFUSE=1 makes the
// estimate refuse. PRE_RESULTS is an older run's lines, in m2.txt before
// this run starts.
func m2Harness(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile(k8sFile(t, "m2-eks", "m2-eks.sh"))
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), "\n# --- running steps")
	if i < 0 {
		t.Fatal(`m2-eks.sh has no "# --- running steps" section`)
	}
	var b strings.Builder
	b.WriteString(`set -euo pipefail
SELF="$0"
sd="$OUT"; dry=0; name=m2t-1; HERE="$KIT_DIR"; K8S="$OUT/k8s"; refused=0; gated=0; made_here=0
ns=aerolvm-system; workers=aerolvm-workers; release=aerolvm
scope=all; needs_guest=0; nsystem=2; system_type=m7i.xlarge; kvm_type=m8i.xlarge; nitro_type=m7i.xlarge
# The KMS helpers' python: one with boto3 unless KIT_PY_STUB names another.
KIT_PY="${KIT_PY_STUB:-true}"
# on_exit's teardown runs this file again as m2-eks.sh does: <name> <step>.
if [[ "${1:-}" == "$name" ]]; then shift; fi
[[ -z "${PRE_RESULTS:-}" || -f "$sd/.pre" ]] || { printf '%s\n' "$PRE_RESULTS" >> "$sd/m2.txt"; : > "$sd/.pre"; }
run_all=0
case "${1:-}" in
  all) run_all=1; phases=kvm,nitro,confidential ;;
  kvm|nitro|confidential) run_all=1; phases="$1" ;;
  *) phases=kvm,nitro,confidential ;;
esac
if [[ "$run_all" == 1 ]]; then mapfile -t steps < <(python3 -I "$KIT_DIR/cost.py" --phases "$phases" --list-steps); else steps=("$@"); fi
log() { echo "$*" >> "$OUT/log"; }
say() { log "say $*"; }
result() { log "result $1 $2"; echo "$1 $2 ${3:-}" >> "$sd/m2.txt"; }
bad() { log "bad $*"; exit 2; }
diag() { log "diag $1"; }
masked() { cat; }
mask_tree() { :; }
gw_keeper_start() { :; }
gw_keeper_stop() { log keeper-stop; }
gate() { gated=1; }
cost_check() { [[ "${COST_STOP:-}" != "$1" ]] || return 4; }
record_ids() { :; }
continue_agent() { :; }
drop_made() { :; }
lift_cordons() { :; }
guest_check() { :; }
local_preflight() { log preflight; }
plan() { :; }
has() { case ",$phases," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
ttl_hours() { echo 9; }
x() { log "x $*"; [[ "${FAIL_STEP:-}:${FAIL_HOW:-}" != up:cmd ]]; }
step_estimate() { log "start estimate"; [[ -z "${REFUSE:-}" ]] || return 3; }
# step_down runs the real down_kms (with the real step_kms_down and
# kms_aws on KIT_PY), so its exit 6 for KMS pieces left is the kit's own.
step_down() { log down-start; down_kms; command sleep 1; log down-done; }
same_account() { :; }
REGION=us-east-1
behave() {
  log "start $1"
  if [[ "${FAIL_STEP:-}" == "$1" ]]; then
    case "${FAIL_HOW:-}" in
      cmd) false; log "after-false $1" ;;
      return) return 1 ;;
      sleep) command sleep 20 ;;
      notproven|notproven-fail)
        result NOT-PROVEN kvm-pause-resume "no counter ran"
        result NOT-PROVEN kvm-egress-imds "the control did not reach out"
        result NOT-PROVEN nitro-cap "no refusal"
        result NOT-PROVEN kvm-pause-resume "again"
        result NOT-PROVEN kvm-brand-new-check "a check with no matrix row"
        [[ "$FAIL_HOW" != notproven-fail ]] || result FAIL kvm-snapshot "no image" ;;
    esac
  fi
  log "end $1"
}
`)
	out, err := exec.Command("python3", "-I", k8sFile(t, "m2-eks", "cost.py"), "--phases", "kvm,nitro,confidential", "--list-steps").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range strings.Fields(string(out)) {
		if s == "up" || s == "down" {
			continue
		}
		b.WriteString("step_" + strings.ReplaceAll(s, "-", "_") + "() { behave " + s + "; }\n")
	}
	b.WriteString(shellFunc(t, "m2-eks/m2-eks.sh", "step_up"))
	for _, fn := range []string{"down_kms", "step_kms_down", "kms_aws"} {
		b.WriteString(shellFunc(t, "m2-eks/m2-eks.sh", fn))
	}
	b.WriteString(m2eLine(t, "stop_run") + "\n")
	// child_pids: kill_tree's child lookup (in the running steps below).
	for _, fn := range []string{"bounded", "refresh_credentials", "detach", "teardown_detached", "cluster_up", "child_pids"} {
		b.WriteString(shellFunc(t, "m1/m1-lib.sh", fn))
	}
	b.WriteString(string(src[i:]))
	return b.String()
}

// startM2 runs the harness in a process group of its own, with a Terraform
// state in $OUT as cluster.sh up leaves one, a fake aws first on PATH (the
// real one never runs) and a leak check whose --cli-check passes.
func startM2(t *testing.T, args []string, env ...string) m1Run {
	t.Helper()
	return startM2WithState(t, args, nil, env...)
}

// startM2WithState is startM2 with files already in the run's state folder
// (name to content), as an earlier run left them: kms-made, for example.
func startM2WithState(t *testing.T, args []string, state map[string]string, env ...string) m1Run {
	t.Helper()
	needTools(t, "python3", "perl")
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "terraform.tfstate"), `{"resources": [{"type": "aws_eks_cluster"}]}`+"\n")
	for f, body := range state {
		mustWrite(t, filepath.Join(dir, f), body)
	}
	for f, body := range map[string]string{
		filepath.Join(dir, "k8s", "m1", "leak-check.sh"): "#!/bin/sh\nexit 0\n",
		filepath.Join(dir, "bin", "aws"):                 "#!/bin/sh\necho \"aws $*\" >> \"$OUT/log\"\necho 111122223333\n",
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { out.Close() })
	harness := writeHarness(t, dir, "m2-eks.sh", m2Harness(t))
	cmd := exec.Command(bash4(t), append([]string{harness}, args...)...)
	var env0 []string
	for _, e := range m2eEnviron() {
		if !strings.HasPrefix(e, "PATH=") {
			env0 = append(env0, e)
		}
	}
	cmd.Env = append(append(env0, "PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"OUT="+dir, "KIT_DIR="+k8sFile(t, "m2-eks")), env...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	return m1Run{dir: dir, cmd: cmd}
}

// A phase run that stops part way tears the cluster down, whatever stopped
// it, and only a run this process made; a run of hand-picked steps, a kept
// run, or a refused estimate is not torn down.
func TestM2ExitTearsDownWhatAPhaseRunMade(t *testing.T) {
	for _, tc := range []struct {
		desc     string
		args     []string
		env      []string
		code     int
		teardown bool
		has, not []string
	}{
		{desc: "cluster.sh up fails inside step_up", args: []string{"all"}, env: []string{"FAIL_STEP=up", "FAIL_HOW=cmd"},
			teardown: true, has: []string{"x " + "$OUT/k8s/cluster.sh up m2t-1 --karpenter"}, not: []string{"start build"}},
		{desc: "a command fails inside a core step", args: []string{"kvm"}, env: []string{"FAIL_STEP=kvm-install", "FAIL_HOW=cmd"},
			teardown: true, has: []string{"result FAIL kvm-install"}, not: []string{"after-false kvm-install", "start kvm-verify"}},
		{desc: "between kvm-off and nitro-nodes", args: []string{"all"}, env: []string{"FAIL_STEP=nitro-nodes", "FAIL_HOW=return"},
			teardown: true, has: []string{"end kvm-off", "start nitro-nodes", "result FAIL nitro-nodes"}, not: []string{"start nitro-install"}},
		{desc: "kms-up fails in a confidential run", args: []string{"confidential"}, env: []string{"FAIL_STEP=kms-up", "FAIL_HOW=cmd"},
			teardown: true, not: []string{"start conf-install"}},
		{desc: "the stop passed after a check", args: []string{"kvm"}, env: []string{"COST_STOP=kvm-n1"}, code: 5,
			teardown: true, has: []string{"result FAIL run-stopped"}, not: []string{"start kvm-features"}},
		{desc: "hand-picked steps that fail", args: []string{"kvm-install"}, env: []string{"FAIL_STEP=kvm-install", "FAIL_HOW=cmd"},
			teardown: false},
		{desc: "M2E_KEEP=1 keeps it", args: []string{"all"}, env: []string{"FAIL_STEP=build", "FAIL_HOW=return", "M2E_KEEP=1"},
			teardown: false},
		{desc: "a refused estimate", args: []string{"all"}, env: []string{"REFUSE=1"}, code: 3,
			teardown: false, not: []string{"cluster.sh up"}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			r := startM2(t, tc.args, tc.env...)
			code := r.end(t)
			if code == 0 || (tc.code != 0 && code != tc.code) {
				t.Errorf("exit %d, want %d (any non-zero when 0):\n%s", code, tc.code, r.log(t))
			}
			log := strings.ReplaceAll(r.log(t), r.dir, "$OUT")
			if got := strings.Contains(log, "down-done"); got != tc.teardown {
				t.Errorf("torn down: %v, want %v:\n%s\n%s", got, tc.teardown, log, readLog(t, filepath.Join(r.dir, "out")))
			}
			for _, s := range tc.has {
				if !strings.Contains(log, s) {
					t.Errorf("no %q:\n%s", s, log)
				}
			}
			for _, s := range tc.not {
				if strings.Contains(log, s) {
					t.Errorf("%q, which must not run:\n%s", s, log)
				}
			}
		})
	}
}

// A check that fails is a FAIL line and the run goes on: every later step
// runs, down runs once (as a step, never again on exit), and the run exits 7.
func TestM2FailedCheckRunsToTheEnd(t *testing.T) {
	r := startM2(t, []string{"kvm"}, "FAIL_STEP=kvm-verify", "FAIL_HOW=cmd")
	if code := r.end(t); code != 7 {
		t.Errorf("exit %d, want 7:\n%s", code, r.log(t))
	}
	log := r.log(t)
	for _, s := range []string{"result FAIL kvm-verify", "start kvm-n1", "end kvm-off", "start final"} {
		if !strings.Contains(log, s) {
			t.Errorf("no %q:\n%s", s, log)
		}
	}
	if n := strings.Count(log, "down-done"); n != 1 {
		t.Errorf("down ran %d times, want once:\n%s", n, log)
	}
}

// NOT-PROVEN lines change no exit code (0 is no FAIL, 7 a FAIL), but the
// end names this run's must items among them, once each, in m2.txt and on
// screen, and any item the matrix has no row for: not a should item
// (nitro-cap), and not an older run's line.
func TestM2NotProvenMustItemsAreNamed(t *testing.T) {
	for _, tc := range []struct {
		how  string
		code int
	}{
		{"notproven", 0},
		{"notproven-fail", 7},
	} {
		t.Run(tc.how, func(t *testing.T) {
			r := startM2(t, []string{"kvm"}, "FAIL_STEP=kvm-features", "FAIL_HOW="+tc.how, "PRE_RESULTS=NOT-PROVEN kvm-zones an older run")
			if code := r.end(t); code != tc.code {
				t.Errorf("exit %d, want %d:\n%s", code, tc.code, r.log(t))
			}
			want := "3 must item(s) NOT-PROVEN: kvm-pause-resume kvm-egress-imds kvm-brand-new-check(no-row)"
			results, _ := os.ReadFile(filepath.Join(r.dir, "m2.txt"))
			if !strings.Contains(string(results), "INFO not-proven-must "+want+"\n") {
				t.Errorf("m2.txt lacks %q:\n%s", want, results)
			}
			if log := r.log(t); !strings.Contains(log, "say "+want+". That changes no exit code") {
				t.Errorf("the end does not name them:\n%s", log)
			}
		})
	}
	// A run with none says nothing about them.
	r := startM2(t, []string{"kvm"})
	if code := r.end(t); code != 0 {
		t.Errorf("exit %d, want 0", code)
	}
	if strings.Contains(r.log(t), "not-proven-must") {
		t.Errorf("a run with no NOT-PROVEN line named some:\n%s", r.log(t))
	}
}

// must_items reads the matrix's tags: a row tagged must, or "must (...)" or
// "must, info", gives each item it names (some are patterns); should rows
// and the settings and cost tables give none.
func TestM2MustItemsComeFromTheMatrix(t *testing.T) {
	out, code := m2eFuncs(t, "HERE="+shellQuote(k8sFile(t, "m2-eks")), []string{"matrix_items", "must_items"}, `must_items | tr '\n' ' '`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	items := " " + out + " "
	for _, w := range []string{"kvm-node-setup", "nitro-node-setup", "*-zones", "*-egress-imds", "kvm-pause-resume", "kvm-move-memory",
		"kvm-devshm", "nitro-devshm", "conf-devshm", "kvm-n1-spa", "nitro-drain-no-policy", "nitro-recreate-refused", "kvm-failover", "leak-check-kms", "cost",
		"nitro-n1-parked", "*-drain", "*-egress", "conf-role-tag", "conf-image", "kms-down", "run-stopped", "*-features"} {
		if !strings.Contains(items, " "+w+" ") {
			t.Errorf("must_items lacks %s: %s", w, out)
		}
	}
	for _, w := range []string{"nitro-cap", "kvm-node-room-stack", "*-lost-worker", "*-lease-fence", "*-lease", "*-lease-agent", "not-proven-must", "kvm", "all", "M2E_SCOPE", "must"} {
		if strings.Contains(items, " "+w+" ") {
			t.Errorf("must_items has %s: %s", w, out)
		}
	}
	// With no tag: every row of the scenario matrix, and nothing from the
	// cost and settings tables after it (an item named like a setting
	// would count as having a row).
	out, code = m2eFuncs(t, "HERE="+shellQuote(k8sFile(t, "m2-eks")), []string{"matrix_items"}, `matrix_items | tr '\n' ' '`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	all := " " + out + " "
	for _, w := range []string{"nitro-cap", "*-lease-agent", "not-proven-must", "kvm-node-setup", "run-stopped"} {
		if !strings.Contains(all, " "+w+" ") {
			t.Errorf("matrix_items lacks %s: %s", w, out)
		}
	}
	for _, w := range []string{"kvm", "all", "M2E_SCOPE", "M2E_CEILING"} {
		if strings.Contains(all, " "+w+" ") {
			t.Errorf("matrix_items has %s, from outside the scenario matrix: %s", w, out)
		}
	}
}

// Every result line the M2-on-EKS kit can write has a row in README.md's
// scenario matrix, so its tag is known: the end names a NOT-PROVEN must
// item, and the owner reads what each line is for. The items come from
// the code: each result, wants, refused, audited, disk_kept and
// devshm_result call in m2-eks.sh, proof.sh and m1-lib.sh (a phase
// variable, $p or $1, is any of kvm, nitro and conf), and each step name
// (a step that fails writes a line with its own name).
func TestM2EveryResultItemHasARow(t *testing.T) {
	out, code := m2eFuncs(t, "HERE="+shellQuote(k8sFile(t, "m2-eks")), []string{"matrix_items"}, `matrix_items`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	rows := strings.Fields(out)
	hasRow := func(item string) bool {
		for _, p := range rows {
			if ok, _ := path.Match(p, item); ok {
				return true
			}
		}
		return false
	}
	// A call after the start of a line, ; { ( ! && || $( then else do.
	call := regexp.MustCompile(`(?:^|[;{(!]|&&|\|\||\bthen|\belse|\bdo)\s*(?:result (?:PASS|FAIL|NOT-PROVEN|INFO|SKIP)|wants|refused|audited|disk_kept|devshm_result)\s+"?([a-z0-9${}_-]+)"?(?:\s|$)`)
	literal := 0
	for _, f := range [][]string{{"m2-eks", "m2-eks.sh"}, {"m2-eks", "proof.sh"}, {"m1", "m1-lib.sh"}} {
		raw, err := os.ReadFile(k8sFile(t, f...))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range call.FindAllStringSubmatch(line, -1) {
				item := m[1]
				switch {
				case item == "$1" || item == "$item" || item == "$s" || item == "$core_step":
					continue // a name passed through (a helper's item, a step's name)
				case !strings.Contains(item, "$"):
					literal++
					if !hasRow(item) {
						t.Errorf("%s:%d: %s has no row in README.md's scenario matrix", f[1], i+1, item)
					}
				default:
					found := false
					for _, phase := range []string{"kvm", "nitro", "conf"} {
						concrete := strings.NewReplacer("${p}", phase, "$p", phase, "$1", phase).Replace(item)
						if strings.Contains(concrete, "$") {
							t.Errorf("%s:%d: an item of a form this test does not know: %s", f[1], i+1, item)
							break
						}
						found = found || hasRow(concrete)
					}
					if !found {
						t.Errorf("%s:%d: %s has no row in README.md's scenario matrix for kvm, nitro or conf", f[1], i+1, item)
					}
				}
			}
		}
	}
	if literal < 20 {
		t.Errorf("found %d items by name; the pattern no longer matches how the kit writes its lines", literal)
	}
	steps, err := exec.Command("python3", "-I", k8sFile(t, "m2-eks", "cost.py"), "--phases", "kvm,nitro,confidential", "--list-steps").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range strings.Fields(string(steps)) {
		if !hasRow(s) {
			t.Errorf("step %s has no row in README.md's scenario matrix (a step that fails writes a FAIL line with its name)", s)
		}
	}
}

// down and teardown always run, boto3 or not: they tear the cluster down.
// With KMS pieces made and not removed, and a python without boto3, they
// reach step_down, write kms-down's loud FAIL, and exit 6 (review of
// #1667: boto3_check refused them, and the teardown on exit would have
// refused too, leaving the cluster to bill until its TTL). An estimate
// makes no AWS call and never needs boto3. And a run whose boto3 goes
// missing after its start (as m2e-1207b's did) still tears down on exit.
func TestM2DownRunsWithoutBoto3(t *testing.T) {
	dir := t.TempDir()
	nob := filepath.Join(dir, "python-without-boto3")
	if err := os.WriteFile(nob, []byte("#!/bin/sh\necho \"$*\" >> \"$OUT/py.log\"\ncase \"$*\" in *'import boto3'*) exit 1 ;; esac\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"down", "teardown"} {
		t.Run(step, func(t *testing.T) {
			r := startM2WithState(t, []string{step}, map[string]string{"kms-made": ""}, "KIT_PY_STUB="+nob)
			if code := r.end(t); code != 6 {
				t.Errorf("exit %d, want 6 (KMS pieces may be left):\n%s", code, r.log(t))
			}
			log := r.log(t)
			for _, want := range []string{"down-start", "down-done", "result FAIL kms-down"} {
				if !strings.Contains(log, want) {
					t.Errorf("no %q:\n%s", want, log)
				}
			}
			if strings.Contains(log, "bad ") {
				t.Errorf("%s was refused:\n%s", step, log)
			}
			results, _ := os.ReadFile(filepath.Join(r.dir, "m2.txt"))
			if !strings.Contains(string(results), "did NOT run: "+nob+" has no boto3, so the run's KMS pieces may be LEFT") ||
				!strings.Contains(string(results), "./m2-eks.sh m2t-1 down") {
				t.Errorf("no loud kms-down FAIL naming the fix:\n%s", results)
			}
		})
	}
	t.Run("estimate", func(t *testing.T) {
		r := startM2(t, []string{"estimate"}, "KIT_PY_STUB="+nob)
		if code := r.end(t); code != 0 || strings.Contains(r.log(t), "bad ") {
			t.Errorf("an estimate without boto3: exit %d:\n%s", code, r.log(t))
		}
	})
	t.Run("boto3 lost after the start, teardown on exit", func(t *testing.T) {
		// The first boto3 check passes; every later one fails.
		lost := filepath.Join(dir, "python-loses-boto3")
		if err := os.WriteFile(lost, []byte("#!/bin/sh\ncase \"$*\" in *'import boto3'*) [ -e \"$OUT/had-boto3\" ] && exit 1; : > \"$OUT/had-boto3\" ;; esac\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		r := startM2(t, []string{"confidential"}, "FAIL_STEP=kms-up", "FAIL_HOW=cmd", "KIT_PY_STUB="+lost)
		r.end(t)
		log := r.log(t)
		if !strings.Contains(log, "down-done") || strings.Contains(log, "bad ") {
			t.Errorf("the teardown on exit did not run, or was refused:\n%s", log)
		}
	})
}

// A run whose phases need the KMS helpers refuses to start, before up and
// before any AWS call, when their python (KIT_PY: AEROL_PYTHON, else
// python3) has no boto3 (run m2e-1207b: kms-up failed after 2.1 h of
// spend). A KVM-only run does not need it.
func TestM2RefusesAPythonWithoutBoto3(t *testing.T) {
	py := filepath.Join(t.TempDir(), "python-without-boto3")
	if err := os.WriteFile(py, []byte("#!/bin/sh\necho \"ModuleNotFoundError: No module named 'boto3'\" >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := startM2(t, []string{"all"}, "KIT_PY_STUB="+py)
	if code := r.end(t); code != 2 {
		t.Errorf("exit %d, want 2 (refused):\n%s", code, r.log(t))
	}
	log := r.log(t)
	if !strings.Contains(log, "bad the confidential phase's KMS helpers run on "+py+", which has no boto3: install it for that python ("+py+" -m pip install boto3), or set AEROL_PYTHON") {
		t.Errorf("no refusal naming the python and the fix:\n%s", log)
	}
	for _, not := range []string{"start up", "cluster.sh up", "\naws ", "start estimate"} {
		if strings.Contains("\n"+log, not) {
			t.Errorf("%q after the refusal (nothing may run, no AWS call):\n%s", not, log)
		}
	}
	// A run of conf-proof alone (no kms-up in its steps) uses the presigned
	// link, so it needs boto3 too.
	r = startM2(t, []string{"conf-proof"}, "KIT_PY_STUB="+py)
	if code := r.end(t); code != 2 || !strings.Contains(r.log(t), "bad the confidential phase's KMS helpers run on "+py+", which has no boto3") {
		t.Errorf("a conf-proof run without boto3: exit %d, want 2 (refused):\n%s", code, r.log(t))
	}
	r = startM2(t, []string{"kvm"}, "KIT_PY_STUB="+py)
	if code := r.end(t); code != 0 || strings.Contains(r.log(t), "boto3") {
		t.Errorf("a KVM-only run: exit %d, want 0 with no boto3 check:\n%s", code, r.log(t))
	}
}

// kms-down on a python without boto3 runs nothing and says loudly that the
// KMS pieces may be left (a FAIL line), never a silent pass.
func TestM2KMSDownSaysBoto3IsMissing(t *testing.T) {
	dir := t.TempDir()
	py := filepath.Join(dir, "python-without-boto3")
	if err := os.WriteFile(py, []byte("#!/bin/sh\necho \"$*\" >> \""+dir+"/py.log\"\ncase \"$*\" in *'import boto3'*) exit 1 ;; esac\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sd := t.TempDir()
	mustWrite(t, filepath.Join(sd, "kms-made"), "")
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nname=m2t\nREGION=us-east-1\nK8S=/k8s\nKIT_PY=" + shellQuote(py) + `
same_account() { :; }
masked() { cat; }
result() { echo "RESULT $*"; }
say() { echo "SAY $*"; }`
	out, code := m2eFuncs(t, pre, []string{"kit_py_fix", "kms_aws", "step_kms_down"}, "step_kms_down")
	if code != 0 || !strings.Contains(out, "RESULT FAIL kms-down spb_kms_aws.py down did NOT run: "+py+" has no boto3, so the run's KMS pieces may be LEFT") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "py.log"))
	if strings.Contains(string(calls), "spb_kms_aws.py") {
		t.Errorf("spb_kms_aws.py ran on a python without boto3:\n%s", calls)
	}
	if _, err := os.Stat(filepath.Join(sd, "kms-done")); err == nil {
		t.Error("kms-done written though nothing was removed")
	}
	// With boto3, spb_kms_aws.py runs on that same python, never on
	// another python3.
	good := filepath.Join(dir, "python-with-boto3")
	if err := os.WriteFile(good, []byte("#!/bin/sh\necho \"$*\" >> \""+dir+"/good.log\"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pre = strings.Replace(pre, "KIT_PY="+shellQuote(py), "KIT_PY="+shellQuote(good), 1)
	if out, code := m2eFuncs(t, pre, []string{"kit_py_fix", "kms_aws", "step_kms_down"}, "step_kms_down"); code != 0 || strings.Contains(out, "RESULT FAIL") {
		t.Errorf("kms-down with boto3: exit %d:\n%s", code, out)
	}
	if ran, _ := os.ReadFile(filepath.Join(dir, "good.log")); !strings.Contains(string(ran), "-I /k8s/m2/spb_kms_aws.py down --run m2t") {
		t.Errorf("spb_kms_aws.py did not run on KIT_PY:\n%s", ran)
	}
}

// A Ctrl-C (SIGINT to the whole group) during a core step and during a
// check tears a phase run down; a second Ctrl-C and a TERM while down runs
// do not stop it (it runs in a session of its own). The teardown starts in
// a new bash that reads the whole kit again, after the exit handler's
// credential refresh and evidence mask: about 2 s alone, and past
// waitLog's 20 s once under the whole safety suite with bash 3.2 (review
// of #1670), so down-start has 60 s.
func TestM2CtrlCInAPhaseRunTearsDownWhole(t *testing.T) {
	needSIGINT(t)
	for _, step := range []string{"nitro-nodes", "kvm-cluster"} {
		t.Run(step, func(t *testing.T) {
			r := startM2(t, []string{"all"}, "FAIL_STEP="+step, "FAIL_HOW=sleep")
			r.waitLog(t, "start "+step)
			if step == "nitro-nodes" { // a core step (see m1Run.waitCommand)
				r.waitCommand(t, "sleep 20")
			}
			_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGINT)
			waitLogWithin(t, r, "down-start", time.Minute)
			_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGINT)
			_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGTERM)
			if code := r.end(t); code != 130 {
				t.Errorf("exit %d, want 130", code)
			}
			log := r.log(t)
			if !strings.Contains(log, "down-done") {
				t.Errorf("a second Ctrl-C stopped the teardown:\n%s", log)
			}
			if strings.Contains(log, "end "+step) {
				t.Errorf("the step went on after the Ctrl-C:\n%s", log)
			}
		})
	}
}

// A run stopped while conf-wall's verify runs leaves neither the run's ECR
// login nor verify's output before the mask behind: on_exit removes both
// (proof.sh conf_wall removes them itself when verify ends).
func TestM2StoppedRunLeavesNoECRLogin(t *testing.T) {
	files := []string{"ecr-auth.json", "conf-wall.raw.json", "conf-wall.raw.err"}
	state := map[string]string{}
	for _, f := range files {
		state[f] = `{"server":"reg.example","username":"AWS","password":"ECR-PASS-NEVER-LEFT"}` + "\n"
	}
	r := startM2WithState(t, []string{"conf-proof"}, state, "FAIL_STEP=conf-proof", "FAIL_HOW=sleep")
	r.waitLog(t, "start conf-proof")
	_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGTERM)
	if code := r.end(t); code != 143 {
		t.Errorf("exit %d, want 143", code)
	}
	for _, f := range files {
		if _, err := os.Stat(filepath.Join(r.dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s is still there after the run stopped (%v)", f, err)
		}
	}
}

// waitLogWithin is m1Run.waitLog with a deadline of its own.
func waitLogWithin(t *testing.T, r m1Run, line string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !strings.Contains(r.log(t), line) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the log after %s:\n%s\n%s", line, d, r.log(t), readLog(t, filepath.Join(r.dir, "out")))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

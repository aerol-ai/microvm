// Offline tests for the BYOC lab (byoc-lab/lab.sh, #2227): they source the
// script with a state folder and no step, put stand-ins for kind, kubectl
// and docker on PATH, and call its helpers. Nothing touches a cluster,
// Docker or the network.
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func byocLabScript(t *testing.T) string {
	return filepath.Join(integrationDir(t), "byoc-lab", "lab.sh")
}

// byocLabEnv puts logging stand-ins for kind, kubectl and docker on PATH
// and returns the environment and the log they write. They answer from
// the environment:
//
//	kind get clusters      $KIND_CLUSTERS, one per line
//	kind get nodes         $KIND_NODES, one per line
//	kind get kubeconfig    a kubeconfig that names nothing real
//	kubectl get node ...   $OWNER_LABEL, or "<no value>" when unset;
//	                       fails when $KUBECTL_FAIL is set (no API)
//	docker buildx inspect  Name and Driver: the builder named (or
//	                       $BX_CURRENT), its driver from $BX_DRIVER_<name>
//	docker image inspect   not found
//	docker run ... df -Pk /  busybox df's lines with $DOCKER_DF_KIB KiB
//	                       available; fails when it is unset
//	anything else          logged, exit 0
//
// The caller's BYOC_LAB_*, BUILDX_BUILDER and AEROL_BUILDKIT_SYNTAX are
// dropped, so a value exported for a real run changes no test.
func byocLabEnv(t *testing.T, extra ...string) ([]string, string) {
	t.Helper()
	needTools(t, "perl", "ps")
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	for name, body := range map[string]string{
		"kind": `echo "kind $*" >> "$STUB_LOG"
case "$1 $2" in
  "get clusters") for c in $KIND_CLUSTERS; do echo "$c"; done ;;
  "get nodes") for n in $KIND_NODES; do echo "$n"; done ;;
  "get kubeconfig") echo "apiVersion: v1" ;;
esac
exit 0`,
		"kubectl": `echo "kubectl $*" >> "$STUB_LOG"
case " $* " in *" get node "*) [ -z "${KUBECTL_FAIL:-}" ] || exit 1; echo "${OWNER_LABEL:-<no value>}" ;; esac
exit 0`,
		"docker": `echo "docker $*" >> "$STUB_LOG"
case "$*" in
  "run "*" df -Pk /")
    [ -n "${DOCKER_DF_KIB:-}" ] || exit 1
    printf 'Filesystem           1024-blocks    Used Available Capacity Mounted on\noverlay               263174212 1000 %s  1%% /\n' "$DOCKER_DF_KIB"
    exit 0 ;;
esac
case "$1 $2" in
  "buildx inspect")
    name="${3:-$BX_CURRENT}"
    eval "driver=\${BX_DRIVER_$name:-}"
    [ -n "$driver" ] || exit 1
    printf 'Name:   %s\nDriver: %s\n' "$name" "$driver" ;;
  "image inspect") exit 1 ;;
esac
exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var env []string
	for _, e := range cleanEnviron() {
		if strings.HasPrefix(e, "BYOC_LAB_") || strings.HasPrefix(e, "BUILDX_BUILDER=") || strings.HasPrefix(e, "AEROL_BUILDKIT_SYNTAX=") {
			continue
		}
		env = append(env, e)
	}
	env = append(env, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log)
	return append(env, extra...), log
}

// withForwarder puts a kubectl first on env's PATH whose port-forward
// runs body (a bash script) and whose other calls do nothing. The real
// kubectl's port-forward keeps running; the stand-in on byocLabEnv's
// PATH ends at once.
func withForwarder(t *testing.T, env []string, body string) []string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/bash\ncase \" $* \" in *\" port-forward \"*) " + body + " ;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(env))
	for _, e := range env {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			e = "PATH=" + dir + string(os.PathListSeparator) + p
		}
		out = append(out, e)
	}
	return out
}

// byocLab sources lab.sh with the state folder sd and no step, then runs
// body in the same shell, with args as $2, $3 and on. Its EXIT trap runs
// when body ends. It returns the output and the exit code.
func byocLab(t *testing.T, env []string, sd, body string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"-c", `source "$0" "$1"` + "\n" + body, byocLabScript(t), sd}, args...)...)
	cmd.Env = env
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

// l: what the lab keeps from a pod goes through redact (log lines) or
// redact_tokens (JSON). SB_PAT_TOKEN_PREVIOUS, the old operator token a
// rotation keeps, ends in "previous", and was kept before.
func TestByocLabRedaction(t *testing.T) {
	env, _ := byocLabEnv(t)
	for _, tc := range []struct {
		name, fn, in, want string
	}{
		{"operator token", "redact", "SB_PAT_TOKEN=0123456789abcdef", "SB_PAT_TOKEN=[redacted]"},
		{"previous operator token", "redact", "SB_PAT_TOKEN_PREVIOUS=0123456789abcdef", "SB_PAT_TOKEN_PREVIOUS=[redacted]"},
		{"previous, lower case and quoted", "redact", "x sb_pat_token_previous='0123456789abcdef' y", "x sb_pat_token_previous=[redacted] y"},
		{"previous secret", "redact", "client_secret_previous=hunter2hunter2", "client_secret_previous=[redacted]"},
		{"previous in JSON", "redact_tokens", `{"pat_token_previous":"0123456789abcdef"}`, `{"pat_token_previous":"[redacted]"}`},
		{"previous in escaped JSON", "redact_tokens", `"{\"SB_PAT_TOKEN_PREVIOUS\":\"0123456789abcdef\"}"`, `"{\"SB_PAT_TOKEN_PREVIOUS\":\"[redacted]\"}"`},
		{"bearer", "redact", "Authorization: Bearer abc.def-ghi", "Authorization: Bearer [redacted]"},
		{"sandbox token", "redact", "got avmst_12.abcdefghij", "got avmst_[redacted]"},
		{"JWT", "redact", "id eyJhbGciOi.eyJzdWIiOi.c2ln", "id [jwt redacted]"},
		{"a name that is no secret stays", "redact", "previous=3 token_count=5", "previous=3 token_count=5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code := byocLab(t, env, t.TempDir(), `printf '%s\n' "$2" | `+tc.fn, tc.in)
			if code != 0 || strings.TrimSpace(out) != tc.want {
				t.Fatalf("%s(%q) = %q (exit %d), want %q", tc.fn, tc.in, strings.TrimSpace(out), code, tc.want)
			}
		})
	}
}

// g and k: up writes its start into the state folder after its tool and
// port checks, before anything is built, and needs perl. logs reads that
// start, so a logs run alone keeps every pod's log since up; with no up in
// this folder it uses its own start, as before.
func TestByocLabUpStartAndLogs(t *testing.T) {
	env, _ := byocLabEnv(t)
	helm := filepath.Join(t.TempDir(), "helm")
	if err := os.WriteFile(helm, []byte("#!/bin/sh\necho v3.22.1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sd := t.TempDir()
	out, code := byocLab(t, append(env, "HELM="+helm), sd, `
need() { echo "need $1" >>"$sd/order"; }
ports_free() { echo ports_free >>"$sd/order"; }
check_owner() { echo "check_owner $1" >>"$sd/order"; }
disk_room() { echo "disk_room $1 $2" >>"$sd/order"; }
build_images() { echo build >>"$sd/order"; exit 7; }
up`)
	if code != 7 {
		t.Fatalf("up did not reach build_images: exit %d %s", code, out)
	}
	order := readLog(t, filepath.Join(sd, "order"))
	if !strings.Contains(order, "need perl\n") {
		t.Errorf("up does not need perl:\n%s", order)
	}
	// The port, owner and disk checks come before the build, so a refusal
	// costs seconds, not a build.
	if !strings.HasSuffix(order, "ports_free\ncheck_owner aerolvm-byoc-a\ncheck_owner aerolvm-byoc-b\ndisk_room 36 BYOC_LAB_DISK_GB\nbuild\n") {
		t.Errorf("up does not check the ports, both clusters' owner and Docker's free disk right before the build:\n%s", order)
	}
	start := strings.TrimSpace(readLog(t, filepath.Join(sd, "run-start")))
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(start) {
		t.Fatalf("up wrote run-start %q", start)
	}

	for _, tc := range []struct {
		name, runStart, want string
	}{
		{"after up: up's start", "2026-01-02T03:04:05Z", "2026-01-02T03:04:05Z"},
		{"no up in this folder: this process's start", "", "own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			if tc.runStart != "" {
				if err := os.WriteFile(filepath.Join(sd, "run-start"), []byte(tc.runStart+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, code := byocLab(t, env, sd, `
counters() { :; }
cell_pins() { :; }
evidence() { echo "since=$2"; }
logs
echo "own=$run_start"`)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, out)
			}
			m := regexp.MustCompile(`since=(\S+)\nown=(\S+)`).FindStringSubmatch(out)
			if m == nil {
				t.Fatalf("no since line: %s", out)
			}
			want := tc.want
			if want == "own" {
				want = m[2]
			}
			if m[1] != want {
				t.Fatalf("logs kept logs since %s, want %s", m[1], want)
			}
		})
	}
}

// h: the EXIT trap signals only PIDs that are still the lab's kubectl
// port-forwards; a PID the system gave to another process since is left
// alone. pod_done takes its own PID out of pf.pids.
func TestByocLabStopsOnlyItsOwnPortForwards(t *testing.T) {
	env, _ := byocLabEnv(t)
	start := func(name string, args ...string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command("bash", append([]string{"-c", `exec -a "$0" sleep 300`, name}, args...)...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		// Wait for exec -a to give it its name: a loaded machine can take
		// a while to run it.
		pid := strconv.Itoa(cmd.Process.Pid)
		if !waitFor(30*time.Second, func() bool {
			out, _ := exec.Command("ps", "-p", pid, "-o", "command=").Output()
			return strings.HasPrefix(string(out), name)
		}) {
			t.Fatalf("%s never took its name", name)
		}
		return cmd
	}
	stranger := start("some-other-program")
	forward := start("kubectl -n aerolvm-system port-forward svc/aerolvm-api 31521:21212")
	sd := t.TempDir()
	pids := strconv.Itoa(stranger.Process.Pid) + "\n" + strconv.Itoa(forward.Process.Pid) + "\n"
	if err := os.WriteFile(filepath.Join(sd, "pf.pids"), []byte(pids), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := byocLab(t, env, sd, `:`); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	done := make(chan error, 1)
	go func() { _, err := forward.Process.Wait(); done <- err }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Error("the trap left the lab's own port-forward running")
	}
	// A killed child stays a zombie until waited for, and a zombie still
	// takes signal 0: so wait for it. The trap has run by now, so a
	// signal it sent has arrived; the wait only lets Wait see it.
	strangerEnded := make(chan struct{})
	go func() { _, _ = stranger.Process.Wait(); close(strangerEnded) }()
	select {
	case <-strangerEnded:
		t.Error("the trap signalled a process that is not a port-forward")
	case <-time.After(2 * time.Second):
	}
	if got := readLog(t, filepath.Join(sd, "pf.pids")); got != "" {
		t.Errorf("pf.pids after the trap: %q", got)
	}

	sd = t.TempDir()
	if err := os.WriteFile(filepath.Join(sd, "pf.pids"), []byte("4000001\n4000002\n4000003\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := byocLab(t, env, sd, `pod_pf=4000002; pod_done; cp "$sd/pf.pids" "$sd/after"; : >"$sd/pf.pids"`); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := readLog(t, filepath.Join(sd, "after")); got != "4000001\n4000003\n" {
		t.Errorf("pf.pids after pod_done = %q, want its PID gone and the others kept", got)
	}
}

// h, as people run it: a port-forward lab.sh starts ends with the run, or
// when the function that started it is done with it, from the main shell
// (up's auth b and dex_reach, previews' edge_forward) and from $(...)
// (vars). lab.sh runs from a script file here, not under bash -c as
// byocLab runs it: under bash -c, bash 5 runs a backgrounded function's
// last command in place of its subshell, so the kill reaches kubectl and
// a leak does not show. In a script file, and always on bash 3, $! of a
// backgrounded function is a bash that waits on kubectl, and killing it
// leaves kubectl on the port. /bin/bash runs it too when it is bash 3.
func TestByocLabForwardsEndWithTheRun(t *testing.T) {
	shells := []string{"bash"}
	if out, err := exec.Command("/bin/bash", "-c", "echo ${BASH_VERSINFO[0]}").Output(); err == nil && strings.TrimSpace(string(out)) == "3" {
		shells = append(shells, "/bin/bash")
	}
	for _, tc := range []struct{ name, body string }{
		{"forward, from the main shell", `curl() { [[ -s "$KPIDS" ]]; }
like_up() { forward b aerolvm-gateways 21212 "$port_b"; }
like_up`},
		{"edge_forward, from the main shell", `b_edge_answers() { [[ -s "$KPIDS" ]]; }
edge_forward`},
		{"vars, inside $(...): ended by vars", `auth() { :; }
curl() { [[ -s "$KPIDS" ]]; }
out="$(vars b pod-x)"
ended`},
		{"at_pod: ended by pod_done", `at_pod b ns pod-x 443
pod_done
ended`},
		{"at_pod: the run ends while it forwards", `at_pod b ns pod-x 443`},
	} {
		for _, sh := range shells {
			t.Run(tc.name+"/"+sh, func(t *testing.T) {
				env, _ := byocLabEnv(t)
				env = withForwarder(t, env, `echo $$ >>"$KPIDS"; echo "Forwarding from 127.0.0.1:1 -> 2"; exec -a "kubectl port-forward fake" sleep 300`)
				dir := t.TempDir()
				kpids := filepath.Join(dir, "kpids")
				script := filepath.Join(dir, "step.sh")
				// ended: each port-forward started so far has ended (its
				// starter waits for it), or a still-up line.
				if err := os.WriteFile(script, []byte(`source "$1" "$2"
ended() {
  local p i
  for p in $(cat "$KPIDS"); do
    for i in $(seq 1 50); do kill -0 "$p" 2>/dev/null || continue 2; sleep 0.1; done
    echo "still-up $p"
  done
}
`+tc.body+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(sh, script, byocLabScript(t), t.TempDir())
				cmd.Env = append(env, "KPIDS="+kpids)
				out, err := cmd.CombinedOutput()
				b, _ := os.ReadFile(kpids)
				var pids []int
				for _, f := range strings.Fields(string(b)) {
					pid, _ := strconv.Atoi(f)
					pids = append(pids, pid)
					t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
				}
				if err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				if len(pids) == 0 {
					t.Fatalf("no port-forward started: %s", out)
				}
				if strings.Contains(string(out), "still-up") {
					t.Errorf("a port-forward outlived the function done with it:\n%s", out)
				}
				for _, pid := range pids {
					// Reaped by init once the run's shell is gone; polled,
					// as a loaded machine reaps late.
					if !waitFor(10*time.Second, func() bool { return syscall.Kill(pid, 0) != nil }) {
						t.Errorf("the port-forward (pid %d) still runs after the run ended: the next up's ports_free stops on it", pid)
					}
				}
			})
		}
	}
}

// vars' own port-forward is in pf.pids while it runs, so a run stopped
// inside vars does not leave it on port_vars (where the next up's
// ports_free would stop), and leaves pf.pids when vars ends it.
func TestByocLabVarsRecordsItsForward(t *testing.T) {
	env, _ := byocLabEnv(t)
	env = withForwarder(t, env, `exec sleep 30`)
	sd := t.TempDir()
	out, code := byocLab(t, env, sd, `
auth() { :; }
curl() { cp "$sd/pf.pids" "$sd/during"; }
vars b pod-x
echo "after=$(tr '\n' ' ' <"$sd/pf.pids")."`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if during := strings.TrimSpace(readLog(t, filepath.Join(sd, "during"))); !regexp.MustCompile(`^\d+$`).MatchString(during) {
		t.Errorf("pf.pids while vars ran = %q, want its port-forward's PID", during)
	}
	if !strings.Contains(out, "after=.") {
		t.Errorf("vars left its PID in pf.pids: %s", out)
	}
}

// i: at_pod waits for this port-forward's own "Forwarding from" line, not
// the one the last call left in pf-pod.log. The race itself (the
// background shell truncating the log a moment after the first read)
// cannot be made to happen on demand, so the order is pinned in the text
// too: port_forward empties the log before kubectl starts, kubectl
// appends, and at_pod passes it pf-pod.log.
func TestByocLabAtPodWaitsForItsOwnForward(t *testing.T) {
	lab := readLog(t, byocLabScript(t))
	fn := func(name string) string {
		body := lab[strings.Index(lab, "\n"+name+"() {"):]
		return body[:strings.Index(body, "\n}\n")]
	}
	pf := fn("port_forward")
	empty := strings.Index(pf, `: >"$2"`)
	fwd := strings.Index(pf, `>>"$2" 2>&1 &`)
	if empty < 0 || fwd < 0 || empty > fwd {
		t.Fatalf("port_forward must empty its log, then start kubectl appending to it:\n%s", pf)
	}
	if body := fn("at_pod"); !strings.Contains(body, `port_forward "$1" "$sd/pf-pod.log" `) {
		t.Fatalf("at_pod must start its port-forward through port_forward, with pf-pod.log:\n%s", body)
	}

	env, _ := byocLabEnv(t)
	env = withForwarder(t, env, `sleep 0.5; echo "Forwarding from 127.0.0.1:31526 -> 443 (this call)"; exec sleep 30`)
	sd := t.TempDir()
	if err := os.WriteFile(filepath.Join(sd, "pf-pod.log"), []byte("Forwarding from 127.0.0.1:31526 -> 21212 (the last call)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code := byocLab(t, env, sd, `
at_pod b ns pod-x 443
cat "$sd/pf-pod.log"
pod_done`)
	if code != 0 {
		t.Fatalf("at_pod failed: exit %d %s", code, out)
	}
	if strings.Contains(out, "(the last call)") || !strings.Contains(out, "(this call)") {
		t.Fatalf("at_pod went on before its own port-forward listened:\n%s", out)
	}
}

// s: up stops before it builds anything when another process listens on
// one of the lab's ports, and names that port.
func TestByocLabPortsFree(t *testing.T) {
	names := []string{"A", "B", "EDGE", "VARS", "DEX", "DEX2", "POD"}
	taken := regexp.MustCompile(`port (\d+) on 127\.0\.0\.1 is already taken`)
	for _, take := range append([]string{""}, names...) {
		name := "all free"
		if take != "" {
			name = take + " taken"
		}
		t.Run(name, func(t *testing.T) {
			// A free port is one freePort let go of, and on a busy machine
			// another process can take it before ports_free looks. A row
			// that finds a port taken that it did not take runs again with
			// new ports, up to three times.
			for attempt := 1; ; attempt++ {
				var extra []string
				takenPort := 0
				for _, n := range names {
					p := freePort(t)
					if n == take {
						l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { l.Close() })
						takenPort = p
					}
					extra = append(extra, "BYOC_LAB_PORT_"+n+"="+strconv.Itoa(p))
				}
				env, _ := byocLabEnv(t, extra...)
				out, code := byocLab(t, env, t.TempDir(), `ports_free; echo ports-ok`)
				if m := taken.FindStringSubmatch(out); m != nil && m[1] != strconv.Itoa(takenPort) && attempt < 3 {
					t.Logf("attempt %d: port %s was taken by another process; again with new ports", attempt, m[1])
					continue
				}
				if take == "" {
					if code != 0 || !strings.Contains(out, "ports-ok") {
						t.Fatalf("free ports refused: exit %d %s", code, out)
					}
					return
				}
				if code == 0 || !strings.Contains(out, "port "+strconv.Itoa(takenPort)+" on 127.0.0.1 is already taken") {
					t.Fatalf("a taken port %d (%s) was not refused: exit %d %s", takenPort, take, code, out)
				}
				return
			}
		})
	}
}

// #2495: up and upgrade read Docker's free disk inside Docker before they
// build. With too little, up stops and upgrade fails its first row, each
// naming what it found and what it needs, and neither builds. Each need
// can be changed, and 0 skips the read.
func TestByocLabDiskRoom(t *testing.T) {
	const gib = 1 << 20 // in df's KiB
	helm := filepath.Join(t.TempDir(), "helm")
	if err := os.WriteFile(helm, []byte("#!/bin/sh\necho v3.22.1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stubs := "need() { :; }; ports_free() { :; }; check_owner() { :; }\n" +
		`build_images() { echo "built $1"; exit 7; }` + "\n"
	upNeeds := "the lab (its upgrade step takes about 26 GiB at its peak) needs about "
	upgradeNeeds := "upgrade's second build needs about "
	for _, tc := range []struct {
		name    string
		step    string // up or check_upgrade
		env     []string
		freeKiB int // what df in Docker shows; 0: the df container fails
		built   bool
		says    string // in the output (up) or the FAIL row (upgrade)
		noDF    bool   // no df ran at all
	}{
		{name: "up with 40 GiB free: the build starts", step: "up", freeKiB: 40 * gib, built: true},
		{name: "up with exactly 36 GiB free: the build starts", step: "up", freeKiB: 36 * gib, built: true},
		{name: "up with 29 GiB free: up stops", step: "up", freeKiB: 29 * gib, says: "Docker has 29 GiB of free disk; " + upNeeds + "36 GiB. Free some space in Docker first, or set BYOC_LAB_DISK_GB"},
		{name: "up with 1 KiB short of 36 GiB: up stops", step: "up", freeKiB: 36*gib - 1, says: "Docker has 35 GiB of free disk; " + upNeeds + "36 GiB."},
		{name: "up with 29 GiB free and BYOC_LAB_DISK_GB=20: the build starts", step: "up", env: []string{"BYOC_LAB_DISK_GB=20"}, freeKiB: 29 * gib, built: true},
		{name: "up with BYOC_LAB_DISK_GB=0: no read, the build starts", step: "up", env: []string{"BYOC_LAB_DISK_GB=0"}, built: true, noDF: true},
		{name: "up when the free disk cannot be read: up stops", step: "up", says: "could not read Docker's free disk (df in a public.ecr.aws/docker/library/alpine:3.20 container); " + upNeeds + "36 GiB. Set BYOC_LAB_DISK_GB=0 to skip this check"},
		{name: "BYOC_LAB_DISK_GB=36G: nothing runs", step: "up", env: []string{"BYOC_LAB_DISK_GB=36G"}, freeKiB: 40 * gib, says: "BYOC_LAB_DISK_GB is a whole number of GiB, got 36G", noDF: true},
		{name: "BYOC_LAB_UPGRADE_DISK_GB=08: nothing runs", step: "check_upgrade", env: []string{"BYOC_LAB_UPGRADE_DISK_GB=08"}, freeKiB: 40 * gib, says: "BYOC_LAB_UPGRADE_DISK_GB is a whole number of GiB, got 08", noDF: true},
		{name: "upgrade with 25 GiB free: the build starts", step: "check_upgrade", freeKiB: 25 * gib, built: true},
		{name: "upgrade with 21 GiB free: a FAIL row, no build", step: "check_upgrade", freeKiB: 21 * gib, says: "Docker has 21 GiB of free disk; " + upgradeNeeds + "22 GiB. Free some space in Docker first, or set BYOC_LAB_UPGRADE_DISK_GB"},
		{name: "upgrade with 21 GiB free and BYOC_LAB_UPGRADE_DISK_GB=10: the build starts", step: "check_upgrade", env: []string{"BYOC_LAB_UPGRADE_DISK_GB=10"}, freeKiB: 21 * gib, built: true},
		{name: "upgrade with BYOC_LAB_UPGRADE_DISK_GB=0: no read, the build starts", step: "check_upgrade", env: []string{"BYOC_LAB_UPGRADE_DISK_GB=0"}, built: true, noDF: true},
		{name: "upgrade when the free disk cannot be read: a FAIL row, no build", step: "check_upgrade", says: "could not read Docker's free disk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := append([]string{"HELM=" + helm}, tc.env...)
			if tc.freeKiB > 0 {
				extra = append(extra, "DOCKER_DF_KIB="+strconv.Itoa(tc.freeKiB))
			}
			env, log := byocLabEnv(t, extra...)
			sd := t.TempDir()
			out, code := byocLab(t, env, sd, stubs+tc.step+"\necho \"failed=$failed\"")
			calls := readLog(t, log)
			if df := strings.Contains(calls, " df -Pk /"); df == tc.noDF {
				t.Errorf("df in Docker ran: %v, want %v:\n%s", df, !tc.noDF, calls)
			}
			if tc.built {
				if code != 7 || !strings.Contains(out, "built v0.0.0-byoc.") {
					t.Fatalf("the build did not start: exit %d\n%s", code, out)
				}
				return
			}
			if strings.Contains(out, "built ") {
				t.Fatalf("built with too little free disk:\n%s", out)
			}
			if tc.step == "up" || tc.noDF {
				// A refusal before the build stops the run.
				if code != 1 || !strings.Contains(out, tc.says) {
					t.Fatalf("exit %d, want 1 and %q:\n%s", code, tc.says, out)
				}
				return
			}
			report, _ := os.ReadFile(filepath.Join(sd, "lab.txt"))
			if !strings.Contains(string(report), "FAIL upgrade: Docker has room for a second build | "+tc.says) || !strings.Contains(out, "failed=1") {
				t.Fatalf("no FAIL row with %q:\n%s\n%s", tc.says, report, out)
			}
		})
	}
}

// m: the build runs on a buildx builder with the docker driver, which
// reads Docker's own image store (where local_base puts the debian base):
// the current one, else the default builder, else the run stops.
func TestByocLabBuildxBuilder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     []string
		want    string
		refused bool
	}{
		{"current builder on the docker driver", []string{"BX_CURRENT=desktop", "BX_DRIVER_desktop=docker", "BX_DRIVER_default=docker"}, "desktop", false},
		{"a docker-container builder in use: the default builder", []string{"BX_CURRENT=ctr", "BX_DRIVER_ctr=docker-container", "BX_DRIVER_default=docker"}, "default", false},
		{"BUILDX_BUILDER names a docker-driver builder", []string{"BUILDX_BUILDER=mine", "BX_DRIVER_mine=docker", "BX_DRIVER_default=docker"}, "mine", false},
		{"no docker-driver builder at all", []string{"BX_CURRENT=ctr", "BX_DRIVER_ctr=docker-container", "BX_DRIVER_default=docker-container"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := byocLabEnv(t, tc.env...)
			out, code := byocLab(t, env, t.TempDir(), `b="$(buildx_builder)" || exit 1; echo "builder=$b"`)
			if tc.refused {
				if code == 0 || !strings.Contains(out, "not on the docker driver") {
					t.Fatalf("no docker-driver builder, yet the build would go on: exit %d %s", code, out)
				}
				return
			}
			if code != 0 || !strings.Contains(out, "builder="+tc.want+"\n") {
				t.Fatalf("exit %d %q, want builder=%s", code, out, tc.want)
			}
		})
	}
}

// m and j: build_images hands k8s-dev.sh the builder buildx_builder chose
// and the mirror's frontend, and builds nothing when no builder fits. A
// stand-in k8s-dev.sh under a stand-in ROOT prints what it was given.
func TestByocLabBuildImagesHandsOn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     []string
		builder string // "" when the run must stop before the build
	}{
		{"a docker-container builder in use: default goes to the build", []string{"BX_CURRENT=ctr", "BX_DRIVER_ctr=docker-container", "BX_DRIVER_default=docker"}, "default"},
		{"the current builder fits: it goes to the build", []string{"BX_CURRENT=desktop", "BX_DRIVER_desktop=docker"}, "desktop"},
		{"no docker-driver builder: no build", []string{"BX_CURRENT=ctr", "BX_DRIVER_ctr=docker-container", "BX_DRIVER_default=docker-container"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "scripts"), 0o755); err != nil {
				t.Fatal(err)
			}
			stub := `#!/bin/sh
echo "k8s-dev BUILDX_BUILDER=$BUILDX_BUILDER AEROL_BUILDKIT_SYNTAX=$AEROL_BUILDKIT_SYNTAX AEROL_K8S_BUILD_ONLY=$AEROL_K8S_BUILD_ONLY AEROL_K8S_VERSION=$AEROL_K8S_VERSION"
`
			if err := os.WriteFile(filepath.Join(root, "scripts", "k8s-dev.sh"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			env, _ := byocLabEnv(t, tc.env...)
			out, code := byocLab(t, env, t.TempDir(), `local_base() { :; }; ROOT="$2"; build_images v9.9.9`, root)
			if tc.builder == "" {
				if code == 0 || strings.Contains(out, "k8s-dev ") {
					t.Fatalf("built with no docker-driver builder: exit %d %s", code, out)
				}
				return
			}
			want := "k8s-dev BUILDX_BUILDER=" + tc.builder +
				" AEROL_BUILDKIT_SYNTAX=mirror.gcr.io/docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183" +
				" AEROL_K8S_BUILD_ONLY=1 AEROL_K8S_VERSION=v9.9.9"
			if code != 0 || !strings.Contains(out, want) {
				t.Fatalf("exit %d:\n%s\nwant %q", code, out, want)
			}
		})
	}
}

// lab.sh sourced with a state folder and no step defines its functions and
// runs nothing, so the tests here can call them. Run as a script, it still
// wants a state folder and a step.
func TestByocLabSourcedRunsNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string // after the script
		run   bool     // run as a script, not sourced
		usage bool
	}{
		{name: "sourced with a state folder", args: []string{"STATE"}},
		{name: "run with a state folder and no step", args: []string{"STATE"}, run: true, usage: true},
		{name: "run with nothing", run: true, usage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, log := byocLabEnv(t)
			sd := t.TempDir()
			var args []string
			for _, a := range tc.args {
				args = append(args, strings.ReplaceAll(a, "STATE", sd))
			}
			var cmd *exec.Cmd
			if tc.run {
				cmd = exec.Command("bash", append([]string{byocLabScript(t)}, args...)...)
			} else {
				cmd = exec.Command("bash", append([]string{"-c", `source "$0" "$@"; echo sourced-ok`, byocLabScript(t)}, args...)...)
			}
			cmd.Env = env
			out, _ := cmd.CombinedOutput()
			code := cmd.ProcessState.ExitCode()
			if tc.usage {
				if code != 2 || !strings.Contains(string(out), "lab.sh: the BYOC split on one machine") {
					t.Fatalf("exit %d, want the usage and exit 2:\n%s", code, out)
				}
			} else if code != 0 || !strings.Contains(string(out), "sourced-ok") {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			if calls := readLog(t, log); calls != "" {
				t.Fatalf("called tools:\n%s", calls)
			}
		})
	}
}

// waitFor polls cond until it holds or d passes.
func waitFor(d time.Duration, cond func() bool) bool {
	for end := time.Now().Add(d); ; time.Sleep(50 * time.Millisecond) {
		if cond() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// j: the lab builds with the Dockerfiles' frontend from the mirror, pinned
// by digest. build-images.sh passes it as BUILDKIT_SYNTAX only when it is
// set, and refuses it on a pushed (release) build; the Dockerfiles keep
// their own "# syntax" line, and no workflow sets it.
func TestByocLabDockerfileFrontendIsLabOnly(t *testing.T) {
	root := filepath.Join(integrationDir(t), "..")
	lab := readLog(t, byocLabScript(t))
	if !regexp.MustCompile(`(?m)^dockerfile_frontend=mirror\.gcr\.io/docker/dockerfile:1@sha256:[0-9a-f]{64}$`).MatchString(lab) {
		t.Error("lab.sh's dockerfile_frontend is not the mirror's docker/dockerfile:1 pinned by digest")
	}
	if !strings.Contains(lab, `AEROL_BUILDKIT_SYNTAX="$dockerfile_frontend"`) {
		t.Error("build_images does not hand the frontend to k8s-dev.sh")
	}
	files, err := filepath.Glob(filepath.Join(root, "packaging", "images", "*.Dockerfile"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Dockerfiles: %v", err)
	}
	for _, f := range files {
		if first, _, _ := strings.Cut(readLog(t, f), "\n"); first != "# syntax=docker/dockerfile:1" {
			t.Errorf("%s starts with %q, want the release frontend line", filepath.Base(f), first)
		}
	}
	workflows, _ := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.y*ml"))
	for _, f := range workflows {
		if strings.Contains(readLog(t, f), "AEROL_BUILDKIT_SYNTAX") {
			t.Errorf("%s sets AEROL_BUILDKIT_SYNTAX: release builds must use the Dockerfiles' own frontend", filepath.Base(f))
		}
	}

	needTools(t, "git", "install")
	const ref = "mirror.gcr.io/docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183"
	for _, tc := range []struct {
		name    string
		syntax  string
		push    bool
		wantArg bool
		refused bool
	}{
		{"unset: no build arg", "", false, false, false},
		{"set by the lab: passed on", ref, false, true, false},
		{"unset on a push: no build arg", "", true, false, false},
		{"set on a push: refused", ref, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dist := t.TempDir()
			for _, bin := range []string{"sandboxd", "toolboxd", "aerolvm-supervisor"} {
				if err := os.WriteFile(filepath.Join(dist, bin+"_linux_amd64"), []byte("x"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			extra := []string{}
			if tc.syntax != "" {
				extra = append(extra, "AEROL_BUILDKIT_SYNTAX="+tc.syntax)
			}
			env, log := byocLabEnv(t, extra...)
			args := []string{filepath.Join(root, "scripts", "build-images.sh"), "--dist", dist, "--version", "v0.0.0-test",
				"--platforms", "linux/amd64", "--images", "aerolvm-runtime"}
			if tc.push {
				args = append(args, "--push", "--metadata-dir", t.TempDir())
			}
			cmd := exec.Command("bash", args...)
			cmd.Dir = root
			cmd.Env = env
			out, _ := cmd.CombinedOutput()
			code := cmd.ProcessState.ExitCode()
			calls := readLog(t, log)
			if tc.refused {
				if code != 2 || !strings.Contains(string(out), "AEROL_BUILDKIT_SYNTAX is for local builds") || strings.Contains(calls, "buildx build") {
					t.Fatalf("a pushed build took the lab's frontend: exit %d %s\n%s", code, out, calls)
				}
				return
			}
			if code != 0 || !strings.Contains(calls, "docker buildx build") {
				t.Fatalf("build-images.sh: exit %d %s\n%s", code, out, calls)
			}
			if got := strings.Contains(calls, "--build-arg BUILDKIT_SYNTAX="+ref+" "); got != tc.wantArg {
				t.Fatalf("BUILDKIT_SYNTAX passed = %v, want %v:\n%s", got, tc.wantArg, calls)
			}
			if !tc.wantArg && strings.Contains(calls, "BUILDKIT_SYNTAX") {
				t.Fatalf("a build with no AEROL_BUILDKIT_SYNTAX passed a frontend:\n%s", calls)
			}
		})
	}
}

// n: each cluster carries the owner id of the state folder that made it.
// up uses an existing cluster only when its id is this folder's, and down
// deletes only this folder's clusters (and one with no id, made before
// the lab kept one); the forwarders stay with cell A's run. An id that
// cannot be read (the API does not answer) is never taken for "no id":
// up says to try again, and down keeps the cluster, whoever made it.
func TestByocLabClusterOwner(t *testing.T) {
	const name = "aerolvm-byoc-a"
	for _, tc := range []struct {
		name     string
		exists   bool
		mine     string // <state-dir>/owner-id
		label    string // the cluster's byoc-lab-owner
		refused  string // up's message, when it refuses
		created  bool
		reused   bool
		deleted  bool
		edgeGone bool
		noAPI    bool // the cluster's API does not answer
	}{
		{name: "no cluster: made, with a new owner id", created: true},
		{name: "no cluster, an id already: made with it", mine: "1111222233334444", created: true},
		{name: "this folder's cluster: used again", exists: true, mine: "1111222233334444", label: "1111222233334444", reused: true, deleted: true, edgeGone: true},
		{name: "another folder's cluster: refused and kept", exists: true, mine: "1111222233334444", label: "9999888877776666", refused: "the state folder with owner id 9999888877776666 did"},
		{name: "a folder with no id: refused and kept", exists: true, label: "9999888877776666", refused: "the state folder with owner id 9999888877776666 did"},
		{name: "a cluster with no id: refused by up, deleted by down", exists: true, mine: "1111222233334444", refused: "it carries no owner id", deleted: true, edgeGone: true},
		{name: "no id in the folder nor on the cluster: refused by up, deleted by down", exists: true, refused: "it carries no owner id", deleted: true, edgeGone: true},
		{name: "this folder's cluster, its API not answering: try again, and down keeps it", exists: true, mine: "1111222233334444", label: "1111222233334444", noAPI: true, refused: "could not read the owner id of kind cluster " + name},
		{name: "another folder's cluster, its API not answering: refused and kept", exists: true, mine: "1111222233334444", label: "9999888877776666", noAPI: true, refused: "could not read the owner id of kind cluster " + name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := []string{"OWNER_LABEL=" + tc.label}
			if tc.exists {
				extra = append(extra, "KIND_CLUSTERS="+name)
			}
			if tc.noAPI {
				extra = append(extra, "KUBECTL_FAIL=1")
			}
			env, log := byocLabEnv(t, extra...)
			sd := t.TempDir()
			if tc.mine != "" {
				if err := os.WriteFile(filepath.Join(sd, "owner-id"), []byte(tc.mine+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, code := byocLab(t, env, sd, `make_cluster "$2" 0`, name)
			calls := readLog(t, log)
			_, kcErr := os.Stat(filepath.Join(sd, "kubeconfig-"+name))
			switch {
			case tc.refused != "":
				if code == 0 || !strings.Contains(out, tc.refused) || !tc.noAPI && !strings.Contains(out, sd) {
					t.Fatalf("up used a cluster another run made: exit %d %s", code, out)
				}
				if kcErr == nil || strings.Contains(calls, "create cluster") {
					t.Fatalf("a refused cluster's kubeconfig was kept, or a cluster made:\n%s", calls)
				}
			case tc.reused:
				if code != 0 || kcErr != nil || strings.Contains(calls, "create cluster") {
					t.Fatalf("this folder's cluster was not used again: exit %d %s\n%s", code, out, calls)
				}
			case tc.created:
				id := strings.TrimSpace(readLog(t, filepath.Join(sd, "owner-id")))
				if code != 0 || !strings.Contains(calls, "kind create cluster --name "+name) {
					t.Fatalf("no cluster made: exit %d %s\n%s", code, out, calls)
				}
				if tc.mine != "" && id != tc.mine || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) {
					t.Fatalf("owner-id %q (had %q)", id, tc.mine)
				}
				if cfg := readLog(t, filepath.Join(sd, "kind-"+name+".yaml")); !strings.Contains(cfg, `byoc-lab-owner: "`+id+`"`) {
					t.Fatalf("the control-plane node carries no owner id:\n%s", cfg)
				}
			}
			if !tc.exists {
				return
			}
			if err := os.WriteFile(log, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			out, code = byocLab(t, env, sd, `down`)
			// A cluster down could not read may be this folder's: down did
			// not finish, and says so in its exit code too.
			if (code != 0) != tc.noAPI {
				t.Fatalf("down: exit %d, want non-zero only when it kept a cluster it could not read: %s", code, out)
			}
			if tc.noAPI && !strings.Contains(out, "kept kind cluster "+name+": could not read its owner id") {
				t.Errorf("down kept a cluster it could not read without saying why:\n%s", out)
			}
			calls = readLog(t, log)
			if got := strings.Contains(calls, "kind delete cluster --name "+name); got != tc.deleted {
				t.Errorf("down deleted %s = %v, want %v:\n%s", name, got, tc.deleted, calls)
			}
			if got := strings.Contains(calls, "docker rm -f byoc-edge-link"); got != tc.edgeGone {
				t.Errorf("down removed the forwarders = %v, want %v:\n%s", got, tc.edgeGone, calls)
			}
		})
	}
}

// q, r and t: a lab.sh process's EXIT trap takes off only the cut it put
// on, puts back only the agent its agentcut took down, and deletes only
// the S1 and S2 it made; the files in the state folder are every
// process's, so a logs run in a second terminal acts on none of them. With BYOC_LAB_KEEP=1, podcut keeps S1 and S2, and says so.
func TestByocLabCutAndPodcutSandboxesAreTheirMakers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keep      bool
		body      string
		cutOff    bool
		agentBack bool // agent_back ran: the worker pod's image and the operator put back
		agentRuns int  // when set, how many times agent_back patched the worker pod
		agentLeft bool // agent_back failed: agentcut.on kept, and the exit says what to run
		deletes   []string
		bounded   bool   // each delete bounded at 20 s (the trap's: a cut-off A must not hold the exit)
		kept      string // in the output or lab.txt
		filesGo   bool   // cut.on and podcut-sandboxes gone after
		fileKept  bool
	}{
		{name: "agentcut with agentcut.on there: refused, as another may be running",
			body: `echo "w-pod img deploy/op 1" >"$sd/agentcut.on"; b_mode() { echo pod; }; check_agentcut`,
			kept: "an agentcut is running on this state folder, or a killed one left an agent down"},
		{name: "another process's cut, agent and sandboxes: left alone",
			body: `echo reject >"$sd/cut.on"; echo "w-pod img deploy/op 1" >"$sd/agentcut.on"; echo "sb-1 sb-2" >"$sd/podcut-sandboxes"`, fileKept: true},
		{name: "its own agentcut: the agent and the operator put back",
			body: `agent_taken w-pod img deploy/op 1`, agentBack: true},
		// check_agentcut itself, stopped right after it took the agent:
		// it must note that through agent_taken, so its exit puts it back.
		{name: "agentcut stopped once the agent is taken: put back by its exit",
			body: `b_mode() { echo pod; }; step() { :; }; note() { :; }
create() { if [[ -n "${1:-}" ]]; then echo sb-1; else echo sb-2; fi; }
sb_worker() { echo w-pod; }; run() { echo marked-42; }; sb_pods() { :; }
field() { case "$3" in 2) echo uid ;; 4) if [[ "$2" == sb-1 ]]; then echo 60000; else echo -; fi ;; esac; }
kb() {
  echo "kubectl $*" >>"$STUB_LOG"
  case "$*" in
    *"get pod w-pod"*) echo img ;;
    *"get deploy -l"*) echo deploy/op ;;
    *"get deploy/op"*) echo 1 ;;
    *"--replicas=0"*) exit 130 ;;
  esac
}
check_agentcut`, agentBack: true, agentRuns: 1},
		// A put-back that fails leaves agent_mine set: the exit tries again.
		{name: "its own agentcut, its put-back failed: the exit tries again and says what to run",
			body: `kb() { echo "kubectl $*" >>"$STUB_LOG"; [[ "$*" != *"patch pod"* ]]; }
agent_taken w-pod img deploy/op 1
agent_back || true`, agentBack: true, agentRuns: 2, agentLeft: true},
		{name: "its own cut: taken off",
			body: `node_ip() { echo 172.18.0.9; }; cut_on reject`, cutOff: true, filesGo: true},
		{name: "its own sandboxes, a signal mid-podcut: deleted",
			body: `podcut_ids="sb-1 sb-2"; echo "$podcut_ids" >"$sd/podcut-sandboxes"; kill -TERM $$`, deletes: []string{"sb-1", "sb-2"}, bounded: true, filesGo: true},
		{name: "its own sandboxes with BYOC_LAB_KEEP=1: kept",
			keep: true, body: `podcut_ids="sb-1 sb-2"; echo "$podcut_ids" >"$sd/podcut-sandboxes"`, kept: "kept podcut's sandboxes (sb-1 sb-2)", fileKept: true},
		{name: "podcut's end: deleted",
			body: `podcut_ids="sb-1 sb-2"; echo "$podcut_ids" >"$sd/podcut-sandboxes"; podcut_end`, deletes: []string{"sb-1", "sb-2"}, filesGo: true},
		{name: "podcut's end with BYOC_LAB_KEEP=1: kept, in a NOTE",
			keep: true, body: `podcut_ids="sb-1 sb-2"; echo "$podcut_ids" >"$sd/podcut-sandboxes"; podcut_end`, kept: "NOTE podcut: kept S1 (sb-1) and S2 (sb-2), as BYOC_LAB_KEEP=1 asks", fileKept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := []string{"KIND_NODES=aerolvm-byoc-b-worker"}
			if tc.keep {
				extra = append(extra, "BYOC_LAB_KEEP=1")
			}
			env, log := byocLabEnv(t, extra...)
			sd := t.TempDir()
			out, _ := byocLab(t, env, sd, `api() { echo "api $*" >>"$STUB_LOG"; [[ -z "${api_max:-}" ]] || echo "api_max=$api_max" >>"$STUB_LOG"; }
stop_forwards() { echo stop_forwards >>"$STUB_LOG"; }
`+tc.body)
			calls := readLog(t, log)
			// The delete goes through a B port-forward, which reach may
			// start: the forwards stop after it, or that one outlives the run.
			if !strings.HasSuffix(calls, "\nstop_forwards\n") && calls != "stop_forwards\n" {
				t.Errorf("the trap did not stop the port-forwards last:\n%s", calls)
			}
			if got := strings.Contains(calls, "patch pod w-pod") && strings.Contains(calls, "scale deploy/op --replicas=1"); got != tc.agentBack {
				t.Errorf("agent_back ran = %v, want %v:\n%s", got, tc.agentBack, calls)
			}
			_, agentErr := os.Stat(filepath.Join(sd, "agentcut.on"))
			if tc.agentBack && !tc.agentLeft && agentErr == nil {
				t.Errorf("agentcut.on left after its maker put the agent back")
			}
			if got := strings.Count(calls, "patch pod w-pod"); tc.agentRuns > 0 && got != tc.agentRuns {
				t.Errorf("agent_back patched the worker pod %d times, want %d:\n%s", got, tc.agentRuns, calls)
			}
			if tc.agentLeft && (agentErr != nil || !strings.Contains(out, "run lab.sh "+sd+" agentback")) {
				t.Errorf("a failed put-back must keep agentcut.on and say to run agentback:\n%s", out)
			}
			if got := strings.Contains(calls, "-S BYOC-LAB"); got != tc.cutOff {
				t.Errorf("cut_off ran = %v, want %v:\n%s", got, tc.cutOff, calls)
			}
			var deleted []string
			for _, line := range strings.Split(calls, "\n") {
				if rest, ok := strings.CutPrefix(line, "api b DELETE /sandboxes/"); ok {
					deleted = append(deleted, rest)
				}
			}
			if strings.Join(deleted, " ") != strings.Join(tc.deletes, " ") {
				t.Errorf("deleted %v, want %v:\n%s", deleted, tc.deletes, calls)
			}
			if tc.bounded && strings.Count(calls, "api_max=20\n") != len(tc.deletes) {
				t.Errorf("the trap's deletes are not each bounded at 20 s:\n%s", calls)
			}
			if tc.kept != "" && !strings.Contains(out+readLog(t, filepath.Join(sd, "lab.txt")), tc.kept) {
				t.Errorf("no %q in:\n%s", tc.kept, out)
			}
			_, cutErr := os.Stat(filepath.Join(sd, "cut.on"))
			_, sbErr := os.Stat(filepath.Join(sd, "podcut-sandboxes"))
			if tc.filesGo && (cutErr == nil || sbErr == nil) {
				t.Errorf("cut.on or podcut-sandboxes left after its maker ended")
			}
			if tc.fileKept && sbErr != nil {
				t.Errorf("podcut-sandboxes gone, but its maker did not delete the sandboxes")
			}
		})
	}
}

// byocLabFakeCell stands in for the two cells in check_upgrade. It keeps
// the rules of a managed cell's upgrade (7fe37dfac) that the lab's rows
// lean on, each one switched off by a FAKE_* variable:
//   - A's operator starts nothing without controlOnly.upgradeFromMin, and
//     says so in an UpgradeNotStarted event on its AerolCluster aerolvm
//     (FAKE_NO_FLOOR_GATE: it starts the servers anyway, done at once, or
//     still running with A's status.version not moved yet when it is
//     "running"; FAKE_SILENT: it sends no event; FAKE_OTHER_REASON: the
//     event names another reason; FAKE_EVENT_KIND and FAKE_EVENT_NAME: the
//     event is on another object; FAKE_OLD_EVENT: the only event naming
//     the floor is from long before the patch, and it sends none now). The
//     leader refuses a floor above the release B's data plane runs.
//   - A's leader answers GET /cluster/upgrade with A's rollout, or 404
//     when there is none (FAKE_UNREAD: it does not answer api_code's read).
//   - A's operator starts a servers-only rollout (FAKE_SCOPE=all: one of
//     every node, as before 7fe37dfac, which moves B's nodes too). It
//     moves A's servers only (FAKE_B_FOLLOWS: B's nodes too), and ServersOnlyUpgrade is True once it can start
//     (FAKE_COND: another value).
//   - The leader finalizes a done rollout (FAKE_NO_FINALIZE: it does not),
//     and takes a data-plane rollout only with ?driver=operator, source
//     images, scope data-plane and the servers' release, once the
//     servers-only one is finalized (FAKE_SKEW: it refuses it as an
//     operator too old). B's operator carries it out (FAKE_DIRECTION: as
//     a rollback).
const byocLabFakeCell = `fk="$sd/fake"; mkdir -p "$fk"
echo "$tag" >"$fk/a"; echo "$tag" >"$fk/b"; : >"$fk/events"; echo none >"$fk/ro"
[[ -z "${FAKE_OLD_EVENT:-}" ]] || printf 'AerolCluster\taerolvm\t2020-01-02T03:04:05Z\tthe upgrade from %s to %s waits for spec.orchestrator.controlOnly.upgradeFromMin\n' "$tag" "$tag2" >"$fk/events"
build_images() { :; }; load_images() { :; }; create_within() { :; }
# fake_event <message>: an event as kubectl's jsonpath in
# upgrade_floor_event_text prints it, now.
fake_event() { printf '%s\t%s\t%s\t%s\n' "${FAKE_EVENT_KIND:-AerolCluster}" "${FAKE_EVENT_NAME:-aerolvm}" "$(date -u +%FT%TZ)" "$1" >>"$fk/events"; }
fake_a() {
  local spec floor
  spec="$(cat "$fk/spec" 2>/dev/null || true)"; floor="$(cat "$fk/floor" 2>/dev/null || true)"
  [[ -n "$spec" && "$spec" != "$(cat "$fk/a")" ]] || return 0
  if [[ -z "$floor" ]]; then
    if [[ -n "${FAKE_OTHER_REASON:-}" ]]; then
      fake_event "the upgrade from $(cat "$fk/a") to $spec waits until $spec's release images are pinned by digest (condition ImagesPinned)"
    elif [[ -z "${FAKE_SILENT:-}${FAKE_OLD_EVENT:-}" ]]; then
      fake_event "the upgrade from $(cat "$fk/a") to $spec waits for spec.orchestrator.controlOnly.upgradeFromMin"
    fi
    [[ -n "${FAKE_NO_FLOOR_GATE:-}" ]] || return 0
    if [[ "$FAKE_NO_FLOOR_GATE" == running ]]; then echo "servers running upgrade $spec" >"$fk/ro"; return 0; fi
  fi
  if [[ -n "$floor" && "$floor" > "$(cat "$fk/b")" ]]; then
    fake_event "the upgrade from $(cat "$fk/a") to $spec did not start: skew"
    return 0
  fi
  echo "$spec" >"$fk/a"; echo "${FAKE_SCOPE:-servers} done upgrade $spec" >"$fk/ro"
  [[ -z "${FAKE_B_FOLLOWS:-}${FAKE_SCOPE:-}" ]] || echo "$spec" >"$fk/b"
}
# api_code as lab.sh's: the status, the body in $sd/last-body.
api_code() {
  echo "api_code $*" >>"$STUB_LOG"
  [[ -z "${FAKE_UNREAD:-}" ]] || { echo 000; return 0; }
  local out
  out="$(api "$@")"
  if [[ -n "$out" ]]; then printf '%s\n' "$out" >"$sd/last-body"; echo 200; else echo '{"code":"not_found"}' >"$sd/last-body"; echo 404; fi
}
ka() {
  echo "ka $*" >>"$STUB_LOG"
  local p="${*: -1}" v
  case "$*" in
    *" patch "*)
      if [[ "$p" == *'"version":"'* ]]; then v="${p#*\"version\":\"}"; echo "${v%%\"*}" >"$fk/spec"; fi
      if [[ "$p" == *'"upgradeFromMin":"'* ]]; then v="${p#*\"upgradeFromMin\":\"}"; echo "${v%%\"*}" >"$fk/floor"; fi
      fake_a ;;
    *"get events"*) cat "$fk/events" ;;
    *ServersOnlyUpgrade*) [[ ! -s "$fk/floor" ]] || echo "${FAKE_COND:-True}" ;;
    *"{.status.version}"*) cat "$fk/a" ;;
  esac
}
kb() {
  echo "kb $*" >>"$STUB_LOG"
  case "$*" in
    *"{.status.version}"*) cat "$fk/b" ;;
    *"{.spec.version}"*) echo "$tag" ;;
  esac
}
api() {
  echo "api $*" >>"$STUB_LOG"
  local ro
  read -r -a ro <"$fk/ro"
  case "$1 $2 $3" in
    "a GET /cluster/upgrade")
      [[ "${ro[0]}" == none ]] || printf '{"scope":"%s","state":"%s","direction":"%s","target_version":"%s"}\n' "${ro[0]/all/}" "${ro[1]}" "${ro[2]}" "${ro[3]}" ;;
    "a POST /cluster/upgrade/finalize")
      [[ -n "${FAKE_NO_FINALIZE:-}" || "${ro[1]}" != done ]] || echo "${ro[0]} finalized ${ro[2]} ${ro[3]}" >"$fk/ro" ;;
    "a POST /cluster/upgrade?driver=operator")
      if [[ -n "${FAKE_SKEW:-}" ]]; then echo '{"code":"operator_skew"}'; return 0; fi
      if [[ "${ro[0]} ${ro[1]}" != "servers finalized" ]]; then echo '{"code":"rollout_conflict"}'; return 0; fi
      if [[ "$4" != *'"scope":"data-plane"'* || "$4" != *'"source":"images"'* || "$4" != *"\"version\":\"${ro[3]}\""* ]]; then echo '{"code":"bad_request"}'; return 0; fi
      echo "data-plane done ${FAKE_DIRECTION:-upgrade} ${ro[3]}" >"$fk/ro"; echo "${ro[3]}" >"$fk/b"; echo '{"id":"r2"}' ;;
    "a POST /cluster/upgrade")
      echo '{"code":"kubernetes_managed"}' ;;
  esac
}
`

// The upgrade of a managed cell: check_upgrade drives the two rollouts the
// way a managed cell takes them (byocLabFakeCell has the rules), and each
// row fails when the rule it guards breaks.
func TestByocLabUpgradeIsTwoRollouts(t *testing.T) {
	needTools(t, "python3")
	rows := []string{
		"upgrade: with no controlOnly.upgradeFromMin A's servers stay on",
		"upgrade: A's servers run",
		"upgrade: A's ServersOnlyUpgrade condition is True",
		"upgrade: B's gateways and workers stay on",
		"upgrade: the servers-only rollout is finalized",
		"upgrade: a data-plane rollout to",
		"upgrade: B's gateways and workers follow the data-plane rollout",
		"upgrade: B, still asking for",
	}
	for _, tc := range []struct {
		name string
		fake string // a FAKE_* setting for byocLabFakeCell
		fail []int  // the rows that fail; every other row passes
		says string // in the failing rows' words
	}{
		{name: "the cell as a managed cell takes it: every row passes"},
		{name: "A's operator starts the servers with no floor", fake: "FAKE_NO_FLOOR_GATE=1", fail: []int{0}, says: "A at v0.0.0-byoc.2;"},
		// A's status.version moves only when a rollout ends: a rollout
		// started with no floor shows only in A's leader's answer.
		{name: "A's operator starts the servers with no floor, and A has not moved yet", fake: "FAKE_NO_FLOOR_GATE=running", fail: []int{0}, says: "A at v0.0.0-byoc.1; rollout to: v0.0.0-byoc.2;"},
		{name: "A's leader does not answer the rollout read", fake: "FAKE_UNREAD=1", fail: []int{0}, says: "rollout to: no answer;"},
		{name: "A's operator waits with no floor but says nothing", fake: "FAKE_SILENT=1", fail: []int{0}, says: "event: none"},
		{name: "A's operator waits, for another reason", fake: "FAKE_OTHER_REASON=1", fail: []int{0}, says: "event: none"},
		{name: "the floor event is on another kind of object", fake: "FAKE_EVENT_KIND=AerolNode", fail: []int{0}, says: "event: none"},
		{name: "the floor event is on another AerolCluster", fake: "FAKE_EVENT_NAME=aerolvm-old", fail: []int{0}, says: "event: none"},
		{name: "the only floor event is from before the patch", fake: "FAKE_OLD_EVENT=1", fail: []int{0}, says: "event: none"},
		{name: "the servers-only rollout takes B's nodes too", fake: "FAKE_B_FOLLOWS=1", fail: []int{3}},
		{name: "A's operator starts a rollout of every node, as before", fake: "FAKE_SCOPE=all", fail: []int{1, 3, 4, 5}, says: "rollout: all done upgrade"},
		{name: "ServersOnlyUpgrade is not True", fake: "FAKE_COND=False", fail: []int{2}},
		{name: "the finalize does not land", fake: "FAKE_NO_FINALIZE=1", fail: []int{4, 5, 6}, says: "rollout_conflict"},
		{name: "the leader refuses the data-plane rollout", fake: "FAKE_SKEW=1", fail: []int{5, 6}, says: "operator_skew"},
		{name: "the data-plane rollout is a rollback", fake: "FAKE_DIRECTION=rollback", fail: []int{7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The disk check before the build has its own test
			// (TestByocLabDiskRoom).
			extra := []string{"BYOC_LAB_UPGRADE_WAIT=0", "BYOC_LAB_UPGRADE_DISK_GB=0"}
			if tc.fake != "" {
				extra = append(extra, tc.fake)
			}
			env, log := byocLabEnv(t, extra...)
			sd := t.TempDir()
			out, _ := byocLab(t, env, sd, byocLabFakeCell+"check_upgrade")
			report := readLog(t, filepath.Join(sd, "lab.txt"))
			for i, row := range rows {
				want := "PASS "
				for _, f := range tc.fail {
					if f == i {
						want = "FAIL "
					}
				}
				if !strings.Contains(report, "\n"+want+row) && !strings.HasPrefix(report, want+row) {
					t.Errorf("want %q%s in lab.txt:\n%s\n%s", want, row, report, out)
				}
			}
			if tc.says != "" && !strings.Contains(report, tc.says) {
				t.Errorf("no %q in lab.txt:\n%s", tc.says, report)
			}
			calls := readLog(t, log)
			// B's own spec.version moves nothing on a remote cell: the lab
			// never patches B.
			if strings.Contains(calls, "kb -n aerolvm-system patch") {
				t.Errorf("the upgrade patched B:\n%s", calls)
			}
			if tc.fake != "" {
				return
			}
			// The floor comes after the version (the negative row first),
			// and is the release B runs; the finalize comes before the
			// data-plane apply, which is the operator's own kind of call.
			ver := strings.Index(calls, `"version":"v0.0.0-byoc.2"}}`)
			floor := strings.Index(calls, `"upgradeFromMin":"v0.0.0-byoc.1"`)
			fin := strings.Index(calls, "api a POST /cluster/upgrade/finalize\n")
			apply := strings.Index(calls, `api a POST /cluster/upgrade?driver=operator {"version":"v0.0.0-byoc.2","source":"images","scope":"data-plane",`)
			if ver < 0 || floor < ver || fin < floor || apply < fin {
				t.Errorf("version patch at %d, floor patch at %d, finalize at %d, data-plane apply at %d: want them in that order:\n%s", ver, floor, fin, apply, calls)
			}
		})
	}
}

// The lab's operator reports its release, as a released one does: a remote
// cell refuses a data-plane rollout while the customer's operator reports
// a build it cannot order ("dev"), so the upgrade step needs the stamp.
func TestK8sDevStampsTheOperator(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(integrationDir(t), "..", "scripts", "k8s-dev.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !strings.Contains(src, `ldflags="-X github.com/aerol-ai/microvm/internal/version.Version=$tag"`) {
		t.Fatal("k8s-dev.sh no longer sets ldflags to stamp internal/version")
	}
	for _, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "./cmd/aerolvm-operator") && strings.Contains(line, "go build") {
			if !strings.Contains(line, `-ldflags "$ldflags"`) {
				t.Errorf("the operator's build takes no -ldflags \"$ldflags\": %s", strings.TrimSpace(line))
			}
			return
		}
	}
	t.Fatal("no operator build in k8s-dev.sh")
}

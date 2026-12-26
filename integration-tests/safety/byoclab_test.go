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
//	kubectl get node ...   $OWNER_LABEL, or "<no value>" when unset
//	docker buildx inspect  Name and Driver: the builder named (or
//	                       $BX_CURRENT), its driver from $BX_DRIVER_<name>
//	docker image inspect   not found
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
case " $* " in *" get node "*) echo "${OWNER_LABEL:-<no value>}" ;; esac
exit 0`,
		"docker": `echo "docker $*" >> "$STUB_LOG"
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
build_images() { echo build >>"$sd/order"; exit 7; }
up`)
	if code != 7 {
		t.Fatalf("up did not reach build_images: exit %d %s", code, out)
	}
	order := readLog(t, filepath.Join(sd, "order"))
	if !strings.Contains(order, "need perl\n") {
		t.Errorf("up does not need perl:\n%s", order)
	}
	// The port and owner checks come before the build, so a refusal
	// costs seconds, not a build.
	if !strings.HasSuffix(order, "ports_free\ncheck_owner aerolvm-byoc-a\ncheck_owner aerolvm-byoc-b\nbuild\n") {
		t.Errorf("up does not check the ports and both clusters' owner right before the build:\n%s", order)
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
		return cmd
	}
	stranger := start("some-other-program")
	forward := start("kubectl -n aerolvm-system port-forward svc/aerolvm-api 31521:21212")
	time.Sleep(200 * time.Millisecond)
	sd := t.TempDir()
	pids := strconv.Itoa(stranger.Process.Pid) + "\n" + strconv.Itoa(forward.Process.Pid) + "\n"
	if err := os.WriteFile(filepath.Join(sd, "pf.pids"), []byte(pids), 0o644); err != nil {
		t.Fatal(err)
	}
	// A child of the shell itself: under bash 3, $! of a backgrounded
	// function is the subshell that runs kubectl, not kubectl.
	out, code := byocLab(t, env, sd, `sleep 300 >/dev/null 2>&1 & echo $! >>"$sd/pf.pids"; echo "child=$!"`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	m := regexp.MustCompile(`child=(\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no child pid: %s", out)
	}
	child, _ := strconv.Atoi(m[1])
	t.Cleanup(func() { _ = syscall.Kill(child, syscall.SIGKILL) })
	childGone := false
	for i := 0; i < 50 && !childGone; i++ {
		childGone = syscall.Kill(child, 0) != nil
		time.Sleep(100 * time.Millisecond)
	}
	if !childGone {
		t.Error("the trap left a port-forward the shell itself started running")
	}
	done := make(chan error, 1)
	go func() { _, err := forward.Process.Wait(); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the trap left the lab's own port-forward running")
	}
	// A killed child stays a zombie until waited for, and a zombie still
	// takes signal 0: so wait for it, a while.
	strangerEnded := make(chan struct{})
	go func() { _, _ = stranger.Process.Wait(); close(strangerEnded) }()
	select {
	case <-strangerEnded:
		t.Error("the trap signalled a process that is not a port-forward")
	case <-time.After(time.Second):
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

// i: at_pod waits for this port-forward's own "Forwarding from" line, not
// the one the last call left in pf-pod.log. The race itself (the
// background shell truncating the log a moment after the first read)
// cannot be made to happen on demand, so the order is pinned in the text
// too: the log is emptied before kubectl starts, and kubectl appends.
func TestByocLabAtPodWaitsForItsOwnForward(t *testing.T) {
	lab := readLog(t, byocLabScript(t))
	body := lab[strings.Index(lab, "\nat_pod() {"):]
	body = body[:strings.Index(body, "\n}\n")]
	empty := strings.Index(body, `: >"$sd/pf-pod.log"`)
	fwd := strings.Index(body, `port-forward "pod/$3" "$port_pod:$4" >>"$sd/pf-pod.log"`)
	if empty < 0 || fwd < 0 || empty > fwd {
		t.Fatalf("at_pod must empty pf-pod.log, then start kubectl appending to it:\n%s", body)
	}

	env, _ := byocLabEnv(t)
	sd := t.TempDir()
	if err := os.WriteFile(filepath.Join(sd, "pf-pod.log"), []byte("Forwarding from 127.0.0.1:31526 -> 21212 (the last call)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code := byocLab(t, env, sd, `
kb() { sleep 0.5; echo "Forwarding from 127.0.0.1:31526 -> 443 (this call)"; exec sleep 30; }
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
	names := []string{"A", "B", "EDGE", "VARS", "DEX", "POD"}
	for _, taken := range append([]string{""}, names...) {
		name := "all free"
		if taken != "" {
			name = taken + " taken"
		}
		t.Run(name, func(t *testing.T) {
			var extra []string
			takenPort := 0
			for _, n := range names {
				p := freePort(t)
				if n == taken {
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
			if taken == "" {
				if code != 0 || !strings.Contains(out, "ports-ok") {
					t.Fatalf("free ports refused: exit %d %s", code, out)
				}
				return
			}
			if code == 0 || !strings.Contains(out, "port "+strconv.Itoa(takenPort)+" on 127.0.0.1 is already taken") {
				t.Fatalf("a taken port %d (%s) was not refused: exit %d %s", takenPort, taken, code, out)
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
// the lab kept one); the forwarders stay with cell A's run.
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
	}{
		{name: "no cluster: made, with a new owner id", created: true},
		{name: "no cluster, an id already: made with it", mine: "1111222233334444", created: true},
		{name: "this folder's cluster: used again", exists: true, mine: "1111222233334444", label: "1111222233334444", reused: true, deleted: true, edgeGone: true},
		{name: "another folder's cluster: refused and kept", exists: true, mine: "1111222233334444", label: "9999888877776666", refused: "the state folder with owner id 9999888877776666 did"},
		{name: "a folder with no id: refused and kept", exists: true, label: "9999888877776666", refused: "the state folder with owner id 9999888877776666 did"},
		{name: "a cluster with no id: refused by up, deleted by down", exists: true, mine: "1111222233334444", refused: "it carries no owner id", deleted: true, edgeGone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := []string{"OWNER_LABEL=" + tc.label}
			if tc.exists {
				extra = append(extra, "KIND_CLUSTERS="+name)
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
				if code == 0 || !strings.Contains(out, tc.refused) || !strings.Contains(out, sd) {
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
			if out, code := byocLab(t, env, sd, `down`); code != 0 {
				t.Fatalf("down: exit %d %s", code, out)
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
// on and deletes only the S1 and S2 it made; the files in the state folder
// are every process's, so a logs run in a second terminal acts on none of
// them. With BYOC_LAB_KEEP=1, podcut keeps S1 and S2, and says so.
func TestByocLabCutAndPodcutSandboxesAreTheirMakers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		keep     bool
		body     string
		cutOff   bool
		deletes  []string
		kept     string // in the output or lab.txt
		filesGo  bool   // cut.on and podcut-sandboxes gone after
		fileKept bool
	}{
		{name: "another process's cut and sandboxes: left alone",
			body: `echo reject >"$sd/cut.on"; echo "sb-1 sb-2" >"$sd/podcut-sandboxes"`, fileKept: true},
		{name: "its own cut: taken off",
			body: `node_ip() { echo 172.18.0.9; }; cut_on reject`, cutOff: true, filesGo: true},
		{name: "its own sandboxes, a signal mid-podcut: deleted",
			body: `podcut_ids="sb-1 sb-2"; echo "$podcut_ids" >"$sd/podcut-sandboxes"; kill -TERM $$`, deletes: []string{"sb-1", "sb-2"}, filesGo: true},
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
			out, _ := byocLab(t, env, sd, `api() { echo "api $*" >>"$STUB_LOG"; }
stop_forwards() { echo stop_forwards >>"$STUB_LOG"; }
`+tc.body)
			calls := readLog(t, log)
			// The delete goes through a B port-forward, which reach may
			// start: the forwards stop after it, or that one outlives the run.
			if !strings.HasSuffix(calls, "\nstop_forwards\n") && calls != "stop_forwards\n" {
				t.Errorf("the trap did not stop the port-forwards last:\n%s", calls)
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

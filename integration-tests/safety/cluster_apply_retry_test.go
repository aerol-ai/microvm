package safety

import (
	"bytes"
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

// cluster.sh up runs terraform apply once more when an AWS request got no
// answer for a network error that may not come again. Run m2e-1209a lost
// its whole run at the first step: the CloudWatch Logs log group's create
// failed with "dial tcp: lookup logs.us-east-1.amazonaws.com: no such
// host", one bad DNS lookup on the laptop, and the kit tore everything
// down. Terraform keeps its state, so the second apply makes only what the
// first did not. Any other failure, a second one, a tainted resource in
// the state, or Ctrl-C stops up, as before. These run the real cluster.sh
// up against runClusterUp's stubs, with a terraform whose apply fails as
// each case says.

// applyFails is a stub terraform apply body: its first `first` applies
// print errs on stderr and fail; the rest succeed.
func applyFails(first int, errs string) string {
	return `n=$(( $(cat "$STUB_DIR/applies" 2>/dev/null || echo 0) + 1 )); echo $n > "$STUB_DIR/applies"
if [ "$n" -le ` + strconv.Itoa(first) + ` ]; then printf '%s\n' '` + errs + `' >&2; exit 1; fi`
}

// applies counts the terraform applies a run made.
func applies(r apiProbeResult) int { return strings.Count(r.log, " apply -state=") }

// sdkNoAnswer is how the AWS provider reports a request that got no
// answer: the SDK's StatusCode 0 and "request send failed", then the
// network's own error.
func sdkNoAnswer(what, netErr string) string {
	return `Error: ` + what + `: https response error StatusCode: 0, RequestID: , request send failed, Post "https://eks.us-east-1.amazonaws.com/": ` + netErr
}

const (
	// The error of run m2e-1209a, as Terraform prints such a failure.
	m2e1209a = `Error: creating CloudWatch Logs Log Group (/aws/eks/bank-1/cluster): operation error CloudWatch Logs: CreateLogGroup, https response error StatusCode: 0, RequestID: , request send failed, Post "https://logs.us-east-1.amazonaws.com/": dial tcp: lookup logs.us-east-1.amazonaws.com: no such host`
	// A real failure: a second apply would meet it again.
	accessDenied = `Error: creating EKS Cluster (bank-1): operation error EKS: CreateCluster, https response error StatusCode: 403, RequestID: 0f0f, AccessDeniedException: not authorized to perform eks:CreateCluster`
)

// applyWorld is a cluster whose one API address answers at once, and a
// retry with no wait.
func applyWorld() apiProbe {
	const a = "198.51.100.1"
	return apiProbe{dns: "1 " + a, tcp: a + " 1", api: a + " 1", env: []string{"CLUSTER_APPLY_RETRY_WAIT=0"}}
}

func TestClusterUpRetriesATransientApplyFailureOnce(t *testing.T) {
	for _, tc := range []struct {
		name, errs string
	}{
		{"no such host (run m2e-1209a)", m2e1209a},
		{"an i/o timeout", sdkNoAnswer("reading EC2 VPC", "dial tcp 3.5.0.1:443: i/o timeout")},
		{"a connection reset", sdkNoAnswer("creating IAM Role", "read tcp 10.0.0.2:51234->52.94.225.1:443: read: connection reset by peer")},
		{"a TLS handshake timeout", sdkNoAnswer("creating EKS Node Group", "net/http: TLS handshake timeout")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := applyWorld()
			p.apply = applyFails(1, tc.errs)
			r := runClusterUp(t, p)
			if r.code != 0 || applies(r) != 2 || !helmInstalled(t, r) {
				t.Fatalf("exit %d, %d applies, want up to go on after a second apply\n%s\n%s", r.code, applies(r), r.out, r.log)
			}
			if !strings.Contains(r.out, "up: terraform apply failed with a network error that may not come again (") ||
				!strings.Contains(r.out, "Terraform keeps its state, so it applies once more in 0s") {
				t.Errorf("the retry is not logged:\n%s", r.out)
			}
			// The first apply's error still reached the terminal, and the
			// second apply had the same arguments.
			if !strings.Contains(r.out, tc.errs) {
				t.Errorf("the first apply's error was not shown:\n%s", r.out)
			}
			var lines []string
			for _, l := range strings.Split(r.log, "\n") {
				if strings.Contains(l, " apply -state=") {
					lines = append(lines, l)
				}
			}
			if len(lines) != 2 || lines[0] != lines[1] || !strings.Contains(lines[0], "-state=") || !strings.Contains(lines[0], "-var-file=") {
				t.Errorf("the second apply is not the first one again: %q", lines)
			}
			// The errors were kept in the run's own folder, and are gone.
			if left, _ := filepath.Glob(filepath.Join(filepath.Dir(r.tfvarsPath), ".apply-errors.*")); len(left) != 0 {
				t.Errorf("error files left behind: %v", left)
			}
		})
	}
	// The wait is the one set, and said.
	p := applyWorld()
	p.env = []string{"CLUSTER_APPLY_RETRY_WAIT=1"}
	p.apply = applyFails(1, m2e1209a)
	if r := runClusterUp(t, p); r.code != 0 || !strings.Contains(r.out, "(no such host); Terraform keeps its state, so it applies once more in 1s") {
		t.Fatalf("a 1 s wait: exit %d\n%s", r.code, r.out)
	}
	// While the apply runs, its errors go to a file in the run's state
	// folder, never in $TMPDIR.
	p = applyWorld()
	p.apply = `s=$(echo "$*" | sed -n 's/.*-state=\([^ ]*\).*/\1/p')
ls -a "$(dirname "$s")" > "$STUB_DIR/statedir"
` + applyFails(1, m2e1209a)
	r := runClusterUp(t, p)
	listing, _ := os.ReadFile(filepath.Join(r.world, "statedir"))
	if r.code != 0 || !strings.Contains(string(listing), ".apply-errors.") {
		t.Fatalf("exit %d; the state folder during the apply:\n%s\n%s", r.code, listing, r.out)
	}
}

// interruptOnce starts the run in a process group of its own and, once the
// stub has made the file mark in its world, waits after, then sends SIGINT
// to the whole group, as a terminal's Ctrl-C does.
func interruptOnce(mark string, after time.Duration) func(t *testing.T, cmd *exec.Cmd, world string) {
	return func(t *testing.T, cmd *exec.Cmd, world string) {
		needSIGINT(t)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(world, mark)); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no %s in the stubs' world", mark)
			}
		}
		time.Sleep(after)
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
	}
}

// Ctrl-C during the wait before the second apply: up stops there, and the
// second apply never starts.
func TestClusterUpStopsAfterCtrlCInTheWait(t *testing.T) {
	p := applyWorld()
	p.env = []string{"CLUSTER_APPLY_RETRY_WAIT=20"}
	p.apply = applyFails(1, m2e1209a)
	// The first apply has failed by then, and up waits its 20 s.
	p.start = interruptOnce("applies", 2*time.Second)
	r := runClusterUp(t, p)
	if r.code == 0 || applies(r) != 1 || !strings.Contains(r.out, "applies once more in 20s") ||
		!strings.Contains(r.out, "up: stopped by Ctrl-C during terraform apply; it is not applied again") {
		t.Fatalf("exit %d, %d applies, want a stop in the wait\n%s\n%s", r.code, applies(r), r.out, r.log)
	}
}

func TestClusterUpStopsOnARealApplyFailure(t *testing.T) {
	// A tainted resource in the state: made, then failed its wait.
	tainted := `s=$(echo "$*" | sed -n 's/.*-state=\([^ ]*\).*/\1/p')
printf '%s\n' '{"version":4,"resources":[{"type":"aws_eks_cluster","name":"this","instances":[{"status":"tainted"}]}]}' > "$s"
`
	for _, tc := range []struct {
		name    string
		apply   string
		applies int
		want    string
	}{
		{"a real error stops at once", applyFails(1, accessDenied), 1, "AccessDeniedException"},
		{"a network error twice stops after the second", applyFails(2, m2e1209a), 2,
			"up: terraform apply failed again (no such host) after one more try; stopping"},
		{"a real error after a network error stops", `n=$(( $(cat "$STUB_DIR/applies" 2>/dev/null || echo 0) + 1 )); echo $n > "$STUB_DIR/applies"
[ "$n" = 1 ] && { echo '` + m2e1209a + `' >&2; exit 1; }
echo '` + accessDenied + `' >&2; exit 1`, 2, "AccessDeniedException"},
		// The phrase alone is not enough: no AWS request went unanswered
		// (a provider download, say), so it is not retried.
		{"a network error with no unanswered AWS request", applyFails(1, `Error: Failed to install provider: could not query provider registry: dial tcp: lookup registry.terraform.io: no such host`), 1,
			"lookup registry.terraform.io: no such host"},
		{"a network error with a tainted resource", tainted + applyFails(1, m2e1209a), 1,
			"up: terraform apply failed with a network error (no such host), but its state holds 1 tainted resource(s), which a second apply would delete and make again; stopping"},
		// One real error beside a network error: the real one would come
		// again, so no retry.
		{"a network error and a real error in one apply", applyFails(1, m2e1209a+"\n"+accessDenied), 1, "AccessDeniedException"},
		// A state Terraform could not save, beside a network error: a
		// second apply would make again what the first made.
		{"a network error and a state not saved", applyFails(1, m2e1209a+"\nError: Failed to save state: open terraform.tfstate: permission denied"), 1,
			"Error: Failed to save state"},
		// One error over two lines (joined errors): a network error first,
		// then a real answer from AWS. Any real HTTP status stops the retry.
		{"one error with a network error and a real answer on a later line", applyFails(1, m2e1209a+"\n  operation error EKS: CreateCluster, https response error StatusCode: 403, RequestID: 0f0f, AccessDeniedException: not authorized"), 1,
			"StatusCode: 403"},
		// A crash log: no "Error: " line, though a mark and a phrase are
		// there. Not a network error Terraform reported, so no retry.
		{"a crash log with no Error line", applyFails(1, `panic: runtime error: request send failed, StatusCode: 0, dial tcp: lookup sts.us-east-1.amazonaws.com: no such host`), 1,
			"panic: runtime error"},
		// A state that cannot be read: tainted resources cannot be ruled
		// out, so no retry.
		{"a network error and a state that cannot be read", `s=$(echo "$*" | sed -n 's/.*-state=\([^ ]*\).*/\1/p')
printf '%s\n' '{"version":4,"resources":[' > "$s"
` + applyFails(1, m2e1209a), 1,
			"up: terraform apply failed with a network error (no such host), but its state could not be read, so a second apply might make again what the first made; stopping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := applyWorld()
			p.apply = tc.apply
			r := runClusterUp(t, p)
			if r.code == 0 || applies(r) != tc.applies || !strings.Contains(r.out, tc.want) {
				t.Fatalf("exit %d, %d applies (want %d), want a stop naming %q\n%s\n%s", r.code, applies(r), tc.applies, tc.want, r.out, r.log)
			}
			// Nothing after the apply ran: no kubeconfig, no probe, no Helm.
			if strings.Contains(r.log, "eks update-kubeconfig") || strings.Contains(r.log, "helm ") {
				t.Errorf("up went on after a failed apply:\n%s", r.log)
			}
			if tc.applies == 1 && strings.Contains(r.out, "applies once more") {
				t.Errorf("an apply that must stop was retried:\n%s", r.out)
			}
		})
	}
	// The wait is whole seconds; anything else is refused before anything
	// is made.
	p := applyWorld()
	p.env = []string{"CLUSTER_APPLY_RETRY_WAIT=soon"}
	if r := runClusterUp(t, p); r.code == 0 || !strings.Contains(r.out, "CLUSTER_APPLY_RETRY_WAIT=soon: want whole seconds") || strings.Contains(r.log, "terraform") {
		t.Fatalf("a bad wait: exit %d\n%s\n%s", r.code, r.out, r.log)
	}
}

// Ctrl-C during an apply reaches the whole terminal group: Terraform stops
// in its own time and saves its state, and up stops after it, without a
// second apply, even when the error Terraform prints names a network
// error. Here a stub terraform that, on SIGINT, prints such an error and
// exits 1 after it saved its state (the m2e-1209a error, as an apply cut
// short can print one).
func TestClusterUpStopsAfterCtrlCInAnApply(t *testing.T) {
	p := applyWorld()
	p.apply = `n=$(( $(cat "$STUB_DIR/applies" 2>/dev/null || echo 0) + 1 )); echo $n > "$STUB_DIR/applies"
cat > "$STUB_DIR/interrupt-errs" <<'ERRS'
` + m2e1209a + `
ERRS
sleep 20 >/dev/null 2>&1 &
sp=$!
trap 'kill $sp 2>/dev/null; sleep 1; echo "Interrupt received. Gracefully shutting down..." >&2; cat "$STUB_DIR/interrupt-errs" >&2; echo saved > "$STUB_DIR/saved"; exit 1' INT
: > "$STUB_DIR/applying"
wait`
	p.start = interruptOnce("applying", 0)
	r := runClusterUp(t, p)
	if r.code == 0 || applies(r) != 1 || strings.Contains(r.out, "applies once more") ||
		!strings.Contains(r.out, "up: stopped by Ctrl-C during terraform apply; it is not applied again") {
		t.Fatalf("exit %d, %d applies, want a stop after the one apply\n%s\n%s", r.code, applies(r), r.out, r.log)
	}
	// Terraform ended in its own time (its state saved), and its errors
	// were shown.
	if _, err := os.Stat(filepath.Join(r.world, "saved")); err != nil || !strings.Contains(r.out, "Interrupt received") {
		t.Errorf("terraform did not end on its own, or its errors were not shown:\n%s", r.out)
	}
	if strings.Contains(r.log, "eks update-kubeconfig") {
		t.Errorf("up went on after Ctrl-C:\n%s", r.log)
	}
}

// The kits (M1, M2 on EKS, M4) bring their cluster up through m1-lib.sh's
// cluster_up, whose dry run says what up does on a network error: the
// errors and the wait it names are cluster.sh's own, and the wait is the
// one CLUSTER_APPLY_RETRY_WAIT sets. The dry run makes no call.
func TestKitsSayTheApplyRetry(t *testing.T) {
	cluster := readRepoFile(t, "integration-tests", "k8s", "cluster.sh")
	lib := readRepoFile(t, "integration-tests", "k8s", "m1", "m1-lib.sh")
	pat := regexp.MustCompile(`(?m)^TF_TRANSIENT='([^']+)'$`).FindStringSubmatch(cluster)
	wait := regexp.MustCompile(`(?m)^apply_retry_wait="\$\{CLUSTER_APPLY_RETRY_WAIT:-(\d+)\}"$`).FindStringSubmatch(cluster)
	if pat == nil || wait == nil {
		t.Fatal("cluster.sh has no TF_TRANSIENT or apply_retry_wait")
	}
	note := regexp.MustCompile(`echo "dry-run: \(cluster\.sh up runs terraform apply once more, \$\{CLUSTER_APPLY_RETRY_WAIT:-(\d+)\}s later, if an AWS request got no answer for a network error: ([^)]+)\)"`).FindStringSubmatch(lib)
	if note == nil || note[1] != wait[1] || note[2] != strings.ReplaceAll(pat[1], "|", ", ") {
		t.Fatalf("m1-lib.sh's dry-run note %q does not say cluster.sh's rule (%ss, %s)", note, wait[1], pat[1])
	}
	for _, kit := range [][]string{{"m1", "m1-eks.sh"}, {"m2-eks", "m2-eks.sh"}, {"m4", "m4-eks.sh"}} {
		src := readRepoFile(t, append([]string{"integration-tests", "k8s"}, kit...)...)
		if !strings.Contains(src, `cluster_up "$name" `) || strings.Contains(src, `x "$K8S/cluster.sh" up`) {
			t.Errorf("%s does not bring its cluster up through cluster_up", kit[1])
		}
	}
	// cluster_up in a dry run: the note, then the call x prints, and no call made.
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	mustWrite(t, filepath.Join(bin, "cluster.sh"), "#!/bin/sh\necho \"cluster.sh $*\" >> "+strconv.Quote(calls)+"\n")
	if err := os.Chmod(filepath.Join(bin, "cluster.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "dry=1; sd=" + strconv.Quote(t.TempDir()) + "; K8S=" + strconv.Quote(bin) + "\nsource " + strconv.Quote(k8sFile(t, "m1", "m1-lib.sh")) +
		"\ncluster_up m1t-1 --zones 2 --teardown\n"
	run := func(env ...string) string {
		t.Helper()
		cmd := exec.Command(bash4(t), "-c", script)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	line := func(wait string) string {
		return "dry-run: (cluster.sh up runs terraform apply once more, " + wait + "s later, if an AWS request got no answer for a network error: " + note[2] + ")\n" +
			"dry-run: " + filepath.Join(bin, "cluster.sh") + " up m1t-1 --zones 2 --teardown\n"
	}
	if out := run("CLUSTER_APPLY_RETRY_WAIT="); out != line(wait[1]) {
		t.Fatalf("dry run:\n%s\nwant:\n%s", out, line(wait[1]))
	}
	if out := run("CLUSTER_APPLY_RETRY_WAIT=7"); out != line("7") {
		t.Fatalf("dry run with a 7 s wait:\n%s\nwant:\n%s", out, line("7"))
	}
	if b, _ := os.ReadFile(calls); len(b) != 0 {
		t.Fatalf("a dry run called cluster.sh: %s", b)
	}
	// And for real, it calls cluster.sh up with the flags as given.
	cmd := exec.Command(bash4(t), "-c", strings.Replace(script, "dry=1", "dry=0", 1))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if b, _ := os.ReadFile(calls); err != nil || string(b) != "cluster.sh up m1t-1 --zones 2 --teardown\n" {
		t.Fatalf("not a dry run: %v %q\n%s", err, b, out.String())
	}
}

package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// cluster.sh up runs terraform apply once more when it fails with a
// network error that may not come again. Run m2e-1209a lost its whole run
// at the first step: the CloudWatch Logs log group's create failed with
// "dial tcp: lookup logs.us-east-1.amazonaws.com: no such host", one bad
// DNS lookup on the laptop, and the kit tore everything down. Terraform
// keeps its state, so the second apply makes only what the first did not.
// Any other failure stops up at once, as before. These run the real
// cluster.sh up against runClusterUp's stubs, with a terraform whose apply
// fails as each case says.

// applyFails is a stub terraform apply body: its first `first` applies
// print errs on stderr and fail; the rest succeed.
func applyFails(first int, errs string) string {
	return `n=$(( $(cat "$STUB_DIR/applies" 2>/dev/null || echo 0) + 1 )); echo $n > "$STUB_DIR/applies"
if [ "$n" -le ` + strconv.Itoa(first) + ` ]; then printf '%s\n' '` + errs + `' >&2; exit 1; fi`
}

// applies counts the terraform applies a run made.
func applies(r apiProbeResult) int { return strings.Count(r.log, " apply -input=false") }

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
		{"an i/o timeout", `Error: reading EC2 VPC: dial tcp 3.5.0.1:443: i/o timeout`},
		{"a connection reset", `Error: creating IAM Role: read tcp 10.0.0.2:51234->52.94.225.1:443: read: connection reset by peer`},
		{"a TLS handshake timeout", `Error: creating EKS Node Group: Post "https://eks.us-east-1.amazonaws.com/": net/http: TLS handshake timeout`},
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
				if strings.Contains(l, " apply -input=false") {
					lines = append(lines, l)
				}
			}
			if len(lines) != 2 || lines[0] != lines[1] || !strings.Contains(lines[0], "-state=") || !strings.Contains(lines[0], "-var-file=") {
				t.Errorf("the second apply is not the first one again: %q", lines)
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
}

func TestClusterUpStopsOnARealApplyFailure(t *testing.T) {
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
[ "$n" = 1 ] && { echo 'dial tcp: lookup sts.us-east-1.amazonaws.com: no such host' >&2; exit 1; }
echo '` + accessDenied + `' >&2; exit 1`, 2, "AccessDeniedException"},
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
				t.Errorf("a real error was retried:\n%s", r.out)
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

// The kits (M1, M2 on EKS, M4) bring their cluster up through m1-lib.sh's
// cluster_up, whose dry run says what up does on a network error: the
// errors and the wait it names are cluster.sh's own. The dry run makes no
// call.
func TestKitsSayTheApplyRetry(t *testing.T) {
	cluster := readRepoFile(t, "integration-tests", "k8s", "cluster.sh")
	lib := readRepoFile(t, "integration-tests", "k8s", "m1", "m1-lib.sh")
	pat := regexp.MustCompile(`(?m)^TF_TRANSIENT='([^']+)'$`).FindStringSubmatch(cluster)
	wait := regexp.MustCompile(`(?m)^apply_retry_wait="\$\{CLUSTER_APPLY_RETRY_WAIT:-(\d+)\}"$`).FindStringSubmatch(cluster)
	if pat == nil || wait == nil {
		t.Fatal("cluster.sh has no TF_TRANSIENT or apply_retry_wait")
	}
	note := regexp.MustCompile(`echo "(dry-run: \(cluster\.sh up runs terraform apply once more, (\d+)s later, if it fails with a network error: ([^)]+)\))"`).FindStringSubmatch(lib)
	if note == nil || note[2] != wait[1] || note[3] != strings.ReplaceAll(pat[1], "|", ", ") {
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
	out, err := exec.Command(bash4(t), "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := note[1] + "\ndry-run: " + filepath.Join(bin, "cluster.sh") + " up m1t-1 --zones 2 --teardown\n"
	if string(out) != want {
		t.Fatalf("dry run:\n%s\nwant:\n%s", out, want)
	}
	if b, _ := os.ReadFile(calls); len(b) != 0 {
		t.Fatalf("a dry run called cluster.sh: %s", b)
	}
	// And for real, it calls cluster.sh up with the flags as given.
	out, err = exec.Command(bash4(t), "-c", strings.Replace(script, "dry=1", "dry=0", 1)).CombinedOutput()
	if b, _ := os.ReadFile(calls); err != nil || string(b) != "cluster.sh up m1t-1 --zones 2 --teardown\n" {
		t.Fatalf("not a dry run: %v %q\n%s", err, b, out)
	}
}

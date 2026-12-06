package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Run m4p-1205f: every gateway isolation check was NOT PROVEN, though the
// other worker ran a sandbox, because each read of its pods failed with
// bash's "ctx: unbound variable". isolation_checks had a local "ctx" (its
// counts text), and bash looks a name up through its callers, so k(),
// which reads the global ctx (the kubectl context), saw the unset local
// under set -u. The stub tests replaced k(), so they never saw it. These
// run the real k() against a fake kubectl, with the script's own options,
// from the real call sites.

// podsKubectl is a folder holding a kubectl that records its arguments in
// calls and prints one running sandbox pod.
func podsKubectl(t *testing.T) (bin, calls string) {
	t.Helper()
	bin = t.TempDir()
	calls = filepath.Join(t.TempDir(), "calls")
	body := "#!/bin/sh\necho \"$*\" >> \"" + calls + "\"\n" +
		`printf '%s' '{"items":[{"metadata":{"name":"sb-6a43b505c24be717-0"},"status":{"phase":"Running"}}]}'` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, calls
}

// From both call sites, the first sandbox's check and the one after the
// failover, with the real k(): each read reaches kubectl with the run's
// own context, finds the sandbox there, and the timeouts PASS.
func TestPodmodeClusterIsolationReadsWithTheRealK(t *testing.T) {
	needTools(t, "python3")
	const kctx = "arn:aws:eks:us-east-1:111122223333:cluster/m4t-1"
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	curlRC := ""
	for _, l := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(l, "curl_rc() {") {
			curlRC = l
		}
	}
	script := podmodeHarness(t, `kc=/dev/null ctx="`+kctx+`" sns=aerolvm-sandboxes allowed_host=example.com
first_id=sb-1 first_ip=10.0.0.1 workers="w1 us-east-1a 10.0.0.1
w2 us-east-1b 10.0.0.2"
fid=sb-2 new_owner=w3
run() {
  case "$2" in
    *"-x http://10.0.0.1:15080"*) echo "code=200" ;;
    *nslookup*) echo ";; connection timed out; no servers could be reached"; echo "rc=1" ;;
    *telnet*) echo "curl: (28) Connection timed out after 8001 milliseconds"; echo "connect=0.000000"; echo "rc=28" ;;
    *) echo "curl: (28) Connection timed out after 8001 milliseconds"; echo "code=000 connect=0.000000"; echo "rc=28" ;;
  esac
}
pod_of_wait() { echo "$1-0 w1 u1"; }
policy_evidence() { :; }
serving_workers() { printf 'w3 us-east-1a 10.0.0.3\nw2 us-east-1b 10.0.0.2\n'; }
`+curlRC, []string{"k", "iso", "sandbox_pods_on", "probe_line", "isolation_checks", "cross_worker_step", "failover_isolation_step"},
		`cross_worker_step; failover_isolation_step; echo "failed=$failed"`)
	bin, calls := podsKubectl(t)
	got := runPodmodeHarness(t, script, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if strings.Contains(got, "unbound variable") || strings.Contains(got, "NOT PROVEN") || !strings.HasSuffix(got, "failed=0\n") {
		t.Errorf("a read failed, or a check was not proven:\n%s", got)
	}
	// Unique pod names (since #1634): none shares the checking pod's prefix.
	const counts = "sandbox pods on w2: 1, then 1; peers by name prefix: 0, then 0"
	for _, w := range []string{
		"PASS sandbox sb-1 cannot use worker w2's gateway as its proxy (10.0.0.2:15080; curl 28; " + counts + ")",
		"PASS after the failover, sandbox sb-2 cannot reach worker w2's DNS port over UDP (10.0.0.2:53; nslookup timed out; " + counts + ")",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks %q:\n%s", w, got)
		}
	}
	if n := strings.Count("\n"+got, "\nPASS "); n != 9 {
		t.Errorf("%d PASS lines, want 9 (its own proxy, then four checks from each sandbox):\n%s", n, got)
	}
	// Four reads (before and after, from each call site), each with the
	// run's own kubeconfig and context.
	log := readLog(t, calls)
	want := "--kubeconfig /dev/null --context " + kctx + " -n aerolvm-sandboxes get pods -l aerolvm.io/node=w2,app.kubernetes.io/component=sandbox,aerolvm.io/warm-pool!=true -o json --request-timeout=10s\n"
	if log != strings.Repeat(want, 4) {
		t.Errorf("kubectl calls:\n%s\nwant four of:\n%s", log, want)
	}
}

// No function's local may take the name of a global that a helper used
// everywhere reads or sets: bash would hand the local to the helper
// whenever it is called below that function. Run m4p-1205f: a local "ctx"
// hid k()'s kubectl context. The helpers: k (kubectl), run (the sandbox
// exec), step and skip (the verdict), and cleanup (the EXIT trap, which
// can run from inside any function). The names are read from their own
// bodies, so a helper that starts to use a new global is covered; and
// never fewer than the ones they use today (review of #1636: a local
// "auth" in isolation_checks, which run() reads, passed the old test).
func TestPodmodeClusterNoLocalHidesKubectlsGlobals(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	quoted := regexp.MustCompile(`"[^"]*"|'[^']*'`)
	// localsOf: the names a "local" line declares, past any quoted value.
	localsOf := func(line string) []string {
		var out []string
		for _, w := range strings.Fields(quoted.ReplaceAllString(line, `""`))[1:] {
			if n, _, _ := strings.Cut(w, "="); name.MatchString(n) {
				out = append(out, n)
			}
		}
		return out
	}
	used := regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)|(?:^|[\s;{(])([A-Za-z_][A-Za-z0-9_]*)=`)
	loopVar := regexp.MustCompile(`\bfor ([A-Za-z_][A-Za-z0-9_]*) in\b`)
	watched := map[string]string{}
	for _, h := range []string{"k", "run", "step", "skip", "cleanup"} {
		body := shellFunc(t, "podmode-cluster.sh", h)
		own := map[string]bool{}
		for _, l := range strings.Split(body, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "local ") {
				for _, n := range localsOf(strings.TrimSpace(l)) {
					own[n] = true
				}
			}
		}
		for _, m := range loopVar.FindAllStringSubmatch(body, -1) {
			own[m[1]] = true
		}
		for _, m := range used.FindAllStringSubmatch(body, -1) {
			n := m[1] + m[2]
			if own[n] || strings.Contains(watched[n], h+"()") {
				continue
			}
			if watched[n] != "" {
				watched[n] += " and "
			}
			watched[n] += h + "()"
		}
	}
	for _, n := range []string{"kc", "ctx", "auth", "api", "failed", "cut_tried", "pf", "made"} {
		if watched[n] == "" {
			t.Errorf("the helpers no longer read or set %q, or this test no longer sees it: check what it reads", n)
		}
	}
	for i, l := range strings.Split(string(src), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "local ") {
			continue
		}
		for _, n := range localsOf(strings.TrimSpace(l)) {
			if h := watched[n]; h != "" {
				t.Errorf("podmode-cluster.sh:%d: a local %q hides the global that %s use: %s", i+1, n, h, strings.TrimSpace(l))
			}
		}
	}
}

// trimpath cuts a leading absolute path off each line down to its file
// name, after mask and before a cut; anything else stays as it is.
func TestPodmodeClusterTrimpath(t *testing.T) {
	needTools(t, "python3", "sed")
	script := podmodeHarness(t, "", nil, `printf '%s\n' "$IN" | mask | trimpath | tr -s ' ' | cut -c1-100`)
	for _, c := range []struct{ name, in, want string }{
		{"bash's error, a long path", "/Users/sumansaurabh/Documents/startup-3/sandbox-library/.claude/worktrees/m4-eks-run/integration-tests/k8s/podmode-cluster.sh: line 161: ctx: unbound variable",
			"podmode-cluster.sh: line 161: ctx: unbound variable\n"},
		// Masked first: an account ID in the path goes either way, never cut in two.
		{"an account ID in the path", "/private/tmp/s/111122223333/scratch/repro.sh: line 3: ctx: unbound variable", "repro.sh: line 3: ctx: unbound variable\n"},
		{"kubectl's error, no path", "error: the server doesn't have a resource type \"policyendpoints\"", "error: the server doesn't have a resource type \"policyendpoints\"\n"},
		{"a path later in the line", "error: open /Users/x/kubeconfig: no such file or directory", "error: open /Users/x/kubeconfig: no such file or directory\n"},
		{"a relative path", "integration-tests/k8s/podmode-cluster.sh: line 1: x", "integration-tests/k8s/podmode-cluster.sh: line 1: x\n"},
		// Review of #1636: only bash's own shape, a path then ": line N: ".
		// An API's path is the message.
		{"an API path, not bash's error", "/v1/sandboxes/sb-1: not found", "/v1/sandboxes/sb-1: not found\n"},
		{"a path, then no line number", "/Users/x/podmode-cluster.sh: cannot execute binary file", "/Users/x/podmode-cluster.sh: cannot execute binary file\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := runPodmodeHarness(t, script, "IN="+c.in); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// podmode-cluster.sh's verdicts, from its own functions around stubs: what
// a create that gave no sandbox says (run m4p-1205b's create in us-east-1b
// left only an empty answer and a cascade of empty-name kubectl errors),
// how the fenced sandbox's old pod ended (that run read one failed kubectl
// call as "gone"), and a cut-off worker that EKS never cut off (NOT
// PROVEN there, not a FAIL that hides the rest).

// podmodeHarness writes a script holding podmode-cluster.sh's functions
// fns and its one-line helpers (step, skip, not_proven), after pre, and
// then body. It returns the script's path.
func podmodeHarness(t *testing.T, pre string, fns []string, body string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("set -uo pipefail\nfailed=0\n" + pre + "\n")
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(src), "\n") {
		for _, one := range []string{"step() {", "skip() {", "not_proven() {", "mask() {"} {
			if strings.HasPrefix(l, one) {
				b.WriteString(l + "\n")
			}
		}
	}
	for _, fn := range fns {
		b.WriteString(shellFunc(t, "podmode-cluster.sh", fn))
	}
	b.WriteString(body + "\n")
	p := filepath.Join(t.TempDir(), "harness.sh")
	if err := os.WriteFile(p, []byte(b.String()), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func runPodmodeHarness(t *testing.T, script string, env ...string) string {
	t.Helper()
	cmd := exec.Command("bash", script)
	cmd.Env = append(m4Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// A create that gives no sandbox returns 1 with why: the HTTP status,
// curl's exit, the time and the answer, masked and cut; and prints what
// the sandbox namespace was waiting for (on EKS, the NodeClaims too). One
// that gives an id keeps it for the clean-up and reads nothing more.
func TestPodmodeClusterCreateSaysWhy(t *testing.T) {
	needTools(t, "python3")
	bin := t.TempDir()
	curl := "#!/bin/sh\nprintf '%s\\n%s' \"$STUB_BODY\" \"$STUB_CODE\"\nexit \"$STUB_RC\"\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(curl), 0o755); err != nil {
		t.Fatal(err)
	}
	script := podmodeHarness(t, `sns=aerolvm-sandboxes create_max=5 api=http://api.invalid/v1 auth=/dev/null eks="$STUB_EKS"
made=()
now_ms() { python3 -c 'import time; print(int(time.time()*1000))'; }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
k() { echo "k $*" >> "$OUT/calls"; echo "from the API: arn:aws:eks:us-east-1:111122223333:cluster/x"; }`,
		[]string{"create", "waiting_for"},
		`if create '{"image":"x"}'; then echo "made id=$id kept=${made[*]}"; else echo "why=$why"; fi`)
	long := `{"error":"` + strings.Repeat("x", 400) + `"}`
	for _, c := range []struct {
		name, body, code, rc, eks string
		want                      []string
		reads                     bool // waiting_for read the cluster
	}{
		{"curl gave up", "", "000", "28", "1",
			[]string{"why=HTTP 000, curl exit 28, after 0 s: no answer", "   | pods not running in aerolvm-sandboxes:",
				"   | latest events in aerolvm-sandboxes:", "   | NodeClaims:", "   | from the API: arn:aws:eks:us-east-1:<account>:cluster/x"}, true},
		{"the worker refused", `{"error":"no room in us-east-1b for account 111122223333"}`, "503", "0", "0",
			[]string{`why=HTTP 503, curl exit 0, after 0 s: {"error":"no room in us-east-1b for account <account>"}`}, true},
		{"a long answer is cut", long, "500", "0", "0", []string{"why=HTTP 500, curl exit 0, after 0 s: " + long[:300] + "\n"}, true},
		{"made", `{"id":"sb-1"}`, "201", "0", "1", []string{"made id=sb-1 kept=sb-1"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			got := runPodmodeHarness(t, script, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "OUT="+out,
				"STUB_BODY="+c.body, "STUB_CODE="+c.code, "STUB_RC="+c.rc, "STUB_EKS="+c.eks)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "111122223333") {
				t.Errorf("the account ID shows:\n%s", got)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if (calls != "") != c.reads {
				t.Errorf("reads of the cluster: %q, want some: %v", calls, c.reads)
			}
			if nc := strings.Contains(calls, "get nodeclaims.karpenter.sh"); c.reads && nc != (c.eks == "1") {
				t.Errorf("NodeClaims read: %v on EKS=%s:\n%s", nc, c.eks, calls)
			}
		})
	}
}

// How the fenced sandbox's old pod ended: exit 75 with an "aerolvm:"
// message is its lease (a PASS, even after a delete); a delete or a
// removal before that is NOT PROVEN, with who asked; any other end, or
// none, is a FAIL; and an owner (garbage collection could remove it) is a
// FAIL of its own. NOT PROVEN never sets failed.
func TestPodmodeClusterLeaseVerdict(t *testing.T) {
	script := podmodeHarness(t, "", []string{"lease_verdict"},
		`lease_verdict "$@"; echo "failed=$failed"`)
	for _, c := range []struct {
		name string
		args []string // s ended del gone errs owners who
		want []string
	}{
		{"its lease", []string{"18", "75 aerolvm: the lease ran out", "", "", "0", "0", ""},
			[]string{"PASS the fenced sandbox's old pod ends by its lease, 18 s after its worker went (exit 75 aerolvm: the lease ran out; delete asked at none seen", "failed=0"}},
		{"its lease, after a delete", []string{"18", "75 aerolvm: x", "12", "", "0", "0", ""},
			[]string{"PASS the fenced sandbox's old pod ends by its lease", "delete asked at 12, ", "failed=0"}},
		{"deleted first", []string{"30", "", "12", "30", "2", "0", "worker w2 taking the sandbox over"},
			[]string{"NOT PROVEN the fenced sandbox's old pod ends by its lease: it was deleted first, 12 s after its worker went (asked by worker w2 taking the sandbox over), then gone;",
				"2 failed reads, 0 owners", "failed=0"}},
		{"deleted, then ended", []string{"20", "143 -", "12", "", "0", "0", ""},
			[]string{"NOT PROVEN", "(asked by no log line names it), then exit 143 -;", "failed=0"}},
		{"removed at once", []string{"20", "", "", "20", "0", "0", ""},
			[]string{"NOT PROVEN the fenced sandbox's old pod ends by its lease: it was removed at once, gone 20 s after its worker went", "failed=0"}},
		{"another end", []string{"20", "1 -", "", "", "0", "0", ""},
			[]string{"FAIL the fenced sandbox's old pod ends by its lease, 20 s after its worker went: it ended another way: exit 1 -", "failed=1"}},
		{"no end", []string{"120", "", "", "", "3", "0", ""},
			[]string{"FAIL the fenced sandbox's old pod ends by its lease, 120 s after its worker went: it did not end;", "failed=1"}},
		{"an owner", []string{"18", "75 aerolvm: x", "", "", "0", "1", ""},
			[]string{"FAIL the fenced sandbox's old pod has no owner, so no garbage collector removes it: 1 ownerReferences", "PASS the fenced", "failed=1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command("bash", append([]string{script}, c.args...)...)
			cmd.Env = m4Environ()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, w := range c.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

// A cut-off worker seen as not serving passes on to the "not swept" check.
// One still Serving is NOT PROVEN on EKS (twice: the cut, and the sweep it
// could not test), with the policies in force, and failed stays 0; on kind
// it is a FAIL, and the sweep check a SKIP.
func TestPodmodeClusterCutVerdict(t *testing.T) {
	script := podmodeHarness(t, `pw=aerolvm-general-zlpf2 eks="$STUB_EKS"`, []string{"cut_verdict"},
		`cut_verdict "$STUB_SEEN" 196 "aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];"; echo "rc=$? failed=$failed"`)
	for _, c := range []struct {
		name, eks, seen string
		want            []string
	}{
		{"seen cut off", "1", "Suspect", []string{"PASS the cut-off worker aerolvm-general-zlpf2 is seen as not serving (Suspect), 196 s after the cut", "rc=0 failed=0"}},
		{"EKS kept it", "1", "Serving", []string{
			"NOT PROVEN the cut-off worker aerolvm-general-zlpf2 is seen as not serving: on EKS it stayed Serving 196 s after the deny-all policy (aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];)",
			"NOT PROVEN 90 s cut off: its sandbox pod is still there: the worker was never seen cut off", "rc=1 failed=0"}},
		{"kind kept it", "0", "Serving", []string{"FAIL the cut-off worker aerolvm-general-zlpf2 is seen as not serving, 196 s after the cut: Serving; policy:",
			"SKIP 90 s cut off: its sandbox pod is still there: the worker was never seen cut off", "rc=1 failed=1"}},
		{"no state read", "1", "", []string{"FAIL the cut-off worker aerolvm-general-zlpf2 is seen as not serving, 196 s after the cut: no state read", "rc=1 failed=1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := runPodmodeHarness(t, script, "STUB_EKS="+c.eks, "STUB_SEEN="+c.seen)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			if c.name != "EKS kept it" && strings.Contains(got, "NOT PROVEN") {
				t.Errorf("NOT PROVEN off EKS or with a state seen:\n%s", got)
			}
		})
	}
}

// pod_state reads the old pod by UID: there (with its deletionTimestamp,
// owners and its container's end), gone (NotFound, or a new pod of the
// name), or an error that proves nothing (run m4p-1205b read one as gone).
func TestPodmodeClusterPodState(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `sns=aerolvm-sandboxes
k() { [ -n "$STUB_ERR" ] && { echo "$STUB_ERR" >&2; return 1; }; echo "$STUB_POD"; }`, []string{"pod_state"},
		`pod_state sb-1 u1`)
	running := `{"metadata":{"uid":"u1"},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}`
	ended := `{"metadata":{"uid":"u1","deletionTimestamp":"2026-12-05T05:09:00Z","ownerReferences":[{"name":"x"}]},"status":{"phase":"Running","containerStatuses":[{"state":{"terminated":{"exitCode":75,"message":"aerolvm: the lease ran out\nmore"}}}]}}`
	for _, c := range []struct {
		name, pod, err, want string
	}{
		{"running", running, "", "there Running - 0 - -\n"},
		{"ended by its lease, being deleted", ended, "", "there Running 2026-12-05T05:09:00Z 1 75 aerolvm: the lease ran out\n"},
		{"a new pod of the name", strings.Replace(running, "u1", "u2", 1), "", "gone\n"},
		{"NotFound", "", `Error from server (NotFound): pods "sb-1" not found`, "gone\n"},
		{"another error", "", "Unable to connect to the server: net/http: TLS handshake timeout", "error Unable to connect to the server: net/http: TLS handshake timeout\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := runPodmodeHarness(t, script, "STUB_POD="+c.pod, "STUB_ERR="+c.err); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// watch_cut waits for the cut-off worker to stop serving. A read that
// fails, or gives no state, is counted and the wait goes on: it is not a
// state (a failed read once ended the wait with no state, as one ended the
// old pod's wait in run m4p-1205b). The state kept is the last one read.
func TestPodmodeClusterWatchCut(t *testing.T) {
	script := podmodeHarness(t, `ns=aerolvm-system pw=aerolvm-general-zlpf2
k() {
  echo x >> "$OUT/n"
  local n a
  n=$(wc -l < "$OUT/n")
  a="$(sed -n "${n}p" "$OUT/answers")"
  [ -n "$a" ] || a="$(tail -n 1 "$OUT/answers")"
  [ "$a" = ERR ] && { echo "Unable to connect to the server" >&2; return 1; }
  [ "$a" = EMPTY ] && return 0
  printf '%s' "$a"
}
forget_flows() { echo flows >> "$OUT/flows"; }
sleep() { :; }`, []string{"watch_cut"},
		`watch_cut; echo "seen=$seen errs=$cut_errs reads=$(wc -l < "$OUT/n" | tr -d ' ')"`)
	for _, c := range []struct {
		name, answers, want string
		flows               int
	}{
		{"Serving, a failed read, then Suspect", "Serving\nERR\nSuspect", "seen=Suspect errs=1 reads=3", 1},
		{"an empty read is not a state", "Serving\nEMPTY\nServing\nServing\nServing\nServing\nRemoved", "seen=Removed errs=1 reads=7", 2},
		{"Serving to the end", "Serving", "seen=Serving errs=0 reads=60", 2},
		{"Serving, then only failed reads", "Serving\nERR", "seen=Serving errs=59 reads=60", 2},
		{"no read works", "ERR", "seen= errs=60 reads=60", 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			if err := os.WriteFile(filepath.Join(out, "answers"), []byte(c.answers+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			got := runPodmodeHarness(t, script, "OUT="+out)
			if strings.TrimSpace(got) != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if f := strings.Count(readLog(t, filepath.Join(out, "flows")), "flows"); f != c.flows {
				t.Errorf("forget_flows ran %d times, want %d", f, c.flows)
			}
		})
	}
}

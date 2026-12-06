package safety

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// podmode-cluster.sh's verdicts, from its own functions around stubs: what
// a create that gave no sandbox says (run m4p-1205b's create in us-east-1b
// left only an empty answer and a cascade of empty-name kubectl errors),
// how the fenced sandbox's old pod ended (that run read one failed kubectl
// call as "gone"), and a cut-off worker that EKS never cut off (NOT
// PROVEN there, not a FAIL that hides the rest); and how the cut is made,
// lifted and read back.

// podmodeHarness writes a script holding podmode-cluster.sh's functions
// fns and its one-line helpers (step, skip, not_proven, mask, trimpath), after pre, and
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
		for _, one := range []string{"step() {", "skip() {", "not_proven() {", "mask() {", "trimpath() {"} {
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
	// The clock is the test's: each read is 3 s after the one before, so
	// "after 3 s" holds however slow the machine is.
	script := podmodeHarness(t, `sns=aerolvm-sandboxes create_max=5 api=http://api.invalid/v1 auth=/dev/null eks="$STUB_EKS"
made=()
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; echo $((n + 1)) > "$OUT/clock"; echo $((1764910000000 + n * 3000)); }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
k() { echo "k $*" >> "$OUT/calls"; echo "from the API: arn:aws:eks:us-east-1:111122223333:cluster/x"; }`,
		[]string{"create", "waiting_for"},
		`if create '{"image":"x"}'; then echo "made id=$id kept=${made[*]}"; else echo "why=$why"; fi`)
	long := `{"error":"` + strings.Repeat("x", 400) + `"}`
	// The account ID across the 300-character cut: masked first, the cut
	// leaves "<account"; cut first, it would leave 8 of its digits, too
	// few for the mask to see.
	across := `{"error":"` + strings.Repeat("x", 282) + `111122223333"}`
	for _, c := range []struct {
		name, body, code, rc, eks string
		want                      []string
		reads                     bool // waiting_for read the cluster
	}{
		{"curl gave up", "", "000", "28", "1",
			[]string{"why=HTTP 000, curl exit 28, after 3 s: no answer", "   | pods not running in aerolvm-sandboxes:",
				"   | latest events in aerolvm-sandboxes:", "   | NodeClaims:", "   | from the API: arn:aws:eks:us-east-1:<account>:cluster/x"}, true},
		{"the worker refused", `{"error":"no room in us-east-1b for account 111122223333"}`, "503", "0", "0",
			[]string{`why=HTTP 503, curl exit 0, after 3 s: {"error":"no room in us-east-1b for account <account>"}`}, true},
		{"a long answer is cut", long, "500", "0", "0", []string{"why=HTTP 500, curl exit 0, after 3 s: " + long[:300] + "\n"}, true},
		{"the account ID across the cut", across, "500", "0", "0", []string{"why=HTTP 500, curl exit 0, after 3 s: " + across[:292] + "<account\n"}, true},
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
			if strings.Contains(got, "111122223333") || strings.Contains(got, "11112222") {
				t.Errorf("the account ID, or part of it, shows:\n%s", got)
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

// How the fenced sandbox's old pod ended after the failover, read by the
// function the cut-off check uses too (lease_end): exit 75 with an
// "aerolvm:" message is its lease, a PASS that names who asked for a
// delete, if one was seen; a delete or a removal before that is NOT
// PROVEN, with who asked; any other end, or none, is a FAIL; and an owner
// (garbage collection could remove it) is a FAIL of its own. A worker
// taking the sandbox over is never a FAIL here, even when it asked to
// delete the pod while it still ran: the operator's node delete moves the
// sandbox at once, so its new owner's retire may well win the race with
// the operator's sweep (review of #1623: a FAIL there was false). Only the
// cut-off check FAILs a takeover. NOT PROVEN never sets failed.
func TestPodmodeClusterLeaseVerdict(t *testing.T) {
	script := podmodeHarness(t, "", []string{"lease_end", "lease_verdict"},
		`lease_verdict "$@"; echo "failed=$failed"`)
	const (
		name     = "the fenced sandbox's old pod ends by its lease"
		takeover = "worker w2 taking the sandbox over"
		sweep    = "the operator sweeping w1's pods"
	)
	for _, c := range []struct {
		name string
		args []string // s ended alive del gone errs owners who
		want []string
	}{
		{"its lease", []string{"18", "75 aerolvm: the lease ran out", "16", "", "", "0", "0", ""},
			[]string{"PASS " + name + ", 18 s after its worker went (exit 75 aerolvm: the lease ran out; last seen running at 16, delete asked at none seen, gone at not seen, 0 failed reads, 0 owners)\n", "failed=0"}},
		// Asked to delete it at 12 s, it still ran at 14 s, then its lease
		// ended it.
		{"its lease, after a takeover's delete", []string{"18", "75 aerolvm: x", "14", "12", "", "0", "0", takeover},
			[]string{"PASS " + name + ", 18 s after its worker went (exit 75 aerolvm: x; last seen running at 14, delete asked at 12, gone at not seen, 0 failed reads, 0 owners; the delete asked by " + takeover + ")\n", "failed=0"}},
		// The delete first seen in the read that found the lease's end.
		{"its lease, a takeover's delete seen with it", []string{"18", "75 aerolvm: x", "14", "18", "", "0", "0", takeover},
			[]string{"PASS " + name + ", 18 s after its worker went (exit 75 aerolvm: x; last seen running at 14, delete asked at 18, gone at not seen, 0 failed reads, 0 owners; the delete asked by " + takeover + ")\n", "failed=0"}},
		{"its lease, after the operator's delete", []string{"18", "75 aerolvm: x", "14", "12", "", "0", "0", sweep},
			[]string{"PASS " + name + ", 18 s after its worker went (exit 75 aerolvm: x; last seen running at 14, delete asked at 12, gone at not seen, 0 failed reads, 0 owners; the delete asked by " + sweep + ")\n", "failed=0"}},
		{"its lease, after a delete no log line names", []string{"18", "75 aerolvm: x", "14", "12", "", "0", "0", ""},
			[]string{"PASS " + name + ", 18 s after its worker went (exit 75 aerolvm: x; last seen running at 14, delete asked at 12, gone at not seen, 0 failed reads, 0 owners; the delete asked by no log line names it)\n", "failed=0"}},
		// No lease end at all: the takeover stopped it.
		{"deleted first, by a takeover", []string{"30", "", "10", "12", "30", "2", "0", takeover},
			[]string{"NOT PROVEN " + name + ": it was deleted first, 12 s after its worker went (asked by " + takeover + "), then gone;", "2 failed reads, 0 owners", "failed=0"}},
		// The retire's delete of a pod still running, as the sweep's would be.
		{"deleted while it ran, by a takeover", []string{"14", "", "12", "12", "14", "0", "0", takeover},
			[]string{"NOT PROVEN " + name + ": it was deleted first, 12 s after its worker went (asked by " + takeover + "), then gone; last seen running at 12,", "failed=0"}},
		// Another end after a takeover's delete: as after anyone's delete.
		{"deleted by a takeover, then ended", []string{"20", "143 -", "12", "12", "", "0", "0", takeover},
			[]string{"NOT PROVEN", "(asked by " + takeover + "), then exit 143 -;", "failed=0"}},
		// Review of #1623 (X4): exit 75 alone is not the lease's end; only
		// toolboxd's "aerolvm:" message is. After a takeover's delete it is
		// NOT PROVEN, never a PASS.
		{"deleted by a takeover, then exit 75 with no aerolvm: message", []string{"20", "75 -", "12", "12", "", "0", "0", takeover},
			[]string{"NOT PROVEN " + name + ": it was deleted first, 12 s after its worker went (asked by " + takeover + "), then exit 75 -; last seen running at 12,", "failed=0"}},
		{"deleted first, by the operator", []string{"30", "", "10", "12", "30", "2", "0", sweep},
			[]string{"NOT PROVEN " + name + ": it was deleted first, 12 s after its worker went (asked by " + sweep + "), then gone;", "2 failed reads, 0 owners", "failed=0"}},
		{"deleted, then ended", []string{"20", "143 -", "10", "12", "", "0", "0", ""},
			[]string{"NOT PROVEN", "(asked by no log line names it), then exit 143 -;", "failed=0"}},
		{"removed at once", []string{"20", "", "18", "", "20", "0", "0", ""},
			[]string{"NOT PROVEN " + name + ": it was removed at once, gone 20 s after its worker went", "failed=0"}},
		{"removed at once, by a takeover", []string{"20", "", "18", "", "20", "0", "0", takeover},
			[]string{"NOT PROVEN " + name + ": it was removed at once, gone 20 s after its worker went, never seen being deleted or ending (asked by " + takeover + ")", "failed=0"}},
		{"another end", []string{"20", "1 -", "18", "", "", "0", "0", ""},
			[]string{"FAIL " + name + ", 20 s after its worker went: it ended another way: exit 1 -", "failed=1"}},
		{"no end", []string{"120", "", "120", "", "", "3", "0", ""},
			[]string{"FAIL " + name + ", 120 s after its worker went: it did not end;", "failed=1"}},
		{"an owner", []string{"18", "75 aerolvm: x", "", "", "", "0", "1", ""},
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

// failover_lease_step, the failover's lease check, with watch_lease,
// watch_old_pod and the verdict as they are: who asked is read whenever a
// delete or a removal was seen, a lease end after it too, and the time
// the pod was last seen running reaches the verdict (review of #1623). A
// delete of a running pod, then its lease's end, is a PASS that names who
// asked: a takeover, the operator, or no log line. A takeover's delete
// with no lease end after it (its retire won the race with the operator's
// sweep) is NOT PROVEN, never a FAIL. The clock moves 2 s at each read of
// it.
func TestPodmodeClusterFailoverLeaseStep(t *testing.T) {
	script := podmodeHarness(t, `fpod=sb-f fuid=u-f wa=w1 sns=aerolvm-sandboxes
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; n=$((n + 1)); echo "$n" > "$OUT/clock"; echo $((n * 2000)); }
sleep() { :; }
who_deleted() { echo "who_deleted $1 $2" >> "$OUT/calls"; printf '%s' "$STUB_WHO"; }
k() { printf '%s' "$STUB_PHASE"; }
`+answersStub("pod_state"), []string{"lease_end", "lease_verdict", "watch_old_pod", "watch_lease", "failover_lease_step"},
		`failover_lease_step 0; echo "failed=$failed"`)
	const (
		name     = "the fenced sandbox's old pod ends by its lease"
		running  = "there Running - 0 - -\n"
		deleting = "there Running 2026-12-06T01:50:00Z 0 - -\n"
		takeover = "worker w2 taking the sandbox over"
		sweep    = "the operator sweeping w1's pods"
		asked    = "who_deleted sb-f w1\n"
	)
	// Running at 2-10 s, the delete seen at 12 s while it ran, its lease's
	// end at 14 s; the clock's next read, 16 s, is when the watch ended.
	deletedThenLease := strings.Repeat(running, 5) + deleting + "there Failed 2026-12-06T01:50:00Z 0 75 aerolvm: the lease ran out"
	const rec = "last seen running at 12, delete asked at 12, gone at not seen, 0 failed reads, 0 owners"
	for _, c := range []struct{ name, answers, who, phase, want, calls string }{
		{"a takeover's delete, then its lease", deletedThenLease, takeover, "Failed",
			"   the old pod: then Failed\nPASS " + name + ", 16 s after its worker went (exit 75 aerolvm: the lease ran out; " + rec + "; the delete asked by " + takeover + ")\nfailed=0\n", asked},
		// The new owner's retire deletes it at 12 s while its lease still
		// runs; it is gone at 14 s.
		{"a takeover's delete, then gone", strings.Repeat(running, 5) + deleting + "gone", takeover, "",
			"   the old pod: then gone\nNOT PROVEN " + name + ": it was deleted first, 12 s after its worker went (asked by " + takeover + "), then gone; last seen running at 12, delete asked at 12, gone at 14, 0 failed reads, 0 owners\nfailed=0\n", asked},
		{"the operator's delete, then its lease", deletedThenLease, sweep, "Failed",
			"   the old pod: then Failed\nPASS " + name + ", 16 s after its worker went (exit 75 aerolvm: the lease ran out; " + rec + "; the delete asked by " + sweep + ")\nfailed=0\n", asked},
		{"a delete no log line names, then its lease", deletedThenLease, "", "Failed",
			"   the old pod: then Failed\nPASS " + name + ", 16 s after its worker went (exit 75 aerolvm: the lease ran out; " + rec + "; the delete asked by no log line names it)\nfailed=0\n", asked},
		// No delete seen: no one is asked.
		{"its lease, no delete", strings.Repeat(running, 5) + "there Failed - 0 75 aerolvm: the lease ran out", takeover, "Failed",
			"   the old pod: then Failed\nPASS " + name + ", 14 s after its worker went (exit 75 aerolvm: the lease ran out; last seen running at 10, delete asked at none seen, gone at not seen, 0 failed reads, 0 owners)\nfailed=0\n", ""},
		{"swept at once", running + "gone", sweep, "",
			"   the old pod: then gone\nNOT PROVEN " + name + ": it was removed at once, gone 4 s after its worker went, never seen being deleted or ending (asked by " + sweep + "); last seen running at 2, delete asked at none seen, gone at 4, 0 failed reads, 0 owners\nfailed=0\n", asked},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "pod_state", c.answers)
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_WHO="+c.who, "STUB_PHASE="+c.phase)
			if got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			if calls := readLog(t, filepath.Join(out, "calls")); calls != c.calls {
				t.Errorf("calls:\n%s\nwant:\n%s", calls, c.calls)
			}
		})
	}
}

// The failover's own steps, as the script runs them. They are top-level
// code, not a function, so the test cuts them out of the script, from the
// "losing worker" line up to t_new. t_lost is read before the worker's pod
// is deleted; then failover_lease_step reads the old pod's end from
// t_lost; then watch_recreate waits for the new pod with no deadline,
// only its 240 reads (only the cut-off check, which waits in a window
// after the worker was seen cut off, takes one). Review of #1623: the
// lease step left out, or a deadline on this watch, passed every test.
func TestPodmodeClusterFailoverFlow(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	from := strings.Index(text, `  echo "   losing worker $wa`)
	to := strings.Index(text, "  t_new=$(now_ms)\n")
	if from < 0 || to < from {
		t.Fatalf("the failover's steps moved: from %d, to %d", from, to)
	}
	script := podmodeHarness(t, `wns=aerolvm-workers wa=w1 fid=sb-f fuid=u-f
now_ms() { echo now_ms >> "$OUT/calls"; echo 5000; }
k() { echo "k $*" >> "$OUT/calls"; }
failover_lease_step() { echo "failover_lease_step $*" >> "$OUT/calls"; }
watch_recreate() { echo "watch_recreate $*" >> "$OUT/calls"; }`, nil, text[from:to])
	out := t.TempDir()
	if got := runPodmodeHarness(t, script, "OUT="+out); got != "   losing worker w1 (its pod deleted past the delete guard)\n" {
		t.Errorf("got:\n%s", got)
	}
	const want = "k -n aerolvm-workers annotate pod w1 aerolvm.io/force-delete=true --overwrite\n" +
		"now_ms\n" +
		"k -n aerolvm-workers delete pod w1 --wait=false\n" +
		"failover_lease_step 5000\n" +
		"watch_recreate sb-f u-f 240\n"
	if calls := readLog(t, filepath.Join(out, "calls")); calls != want {
		t.Errorf("calls:\n%s\nwant:\n%s", calls, want)
	}
}

// A cut-off worker seen as not serving passes on to the "not swept" check.
// One still Serving is a FAIL, and the sweep check a SKIP: on kind, and on
// EKS when the cut was its ClusterNetworkPolicy, which does cut it off. Only
// an EKS cluster without that resource, where the cut could only be a
// NetworkPolicy, is NOT PROVEN (twice: the cut, and the sweep it could not
// test), with the policies in force, and failed stays 0. The FAIL of a
// ClusterNetworkPolicy cut also says what EKS's controller made of it
// (cut_endpoints, here a stub that fails: a note never changes the
// verdict); no other line reads it. With a fenced sandbox on the worker
// (cfuid), its lease check follows the sweep check's lead: NOT PROVEN, or
// a SKIP, never a line where there is no fenced sandbox.
func TestPodmodeClusterCutVerdict(t *testing.T) {
	script := podmodeHarness(t, `pw=aerolvm-general-zlpf2 eks="$STUB_EKS" cut_by="$STUB_CUT" cfuid="$STUB_CFUID"
cut_endpoints() { echo cut_endpoints >> "$OUT/calls"; echo "endpoints: podcluster-partition-x7k2p: pods aerolvm-general-zlpf2, 1 ingress, 2 egress"; return 1; }`, []string{"cut_verdict", "cut_lease_name"},
		`cut_verdict "$STUB_SEEN" 196 "aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];" "1 of 60 reads of its state worked"; echo "rc=$? failed=$failed"`)
	const endpoints = "; endpoints: podcluster-partition-x7k2p: pods aerolvm-general-zlpf2, 1 ingress, 2 egress\n"
	const lease = "the fenced sandbox's pod on cut-off worker aerolvm-general-zlpf2 ends by its lease"
	for _, c := range []struct {
		name, eks, cut, seen, cfuid string
		notProven, endpoints        bool
		want                        []string
	}{
		{"seen cut off", "1", "ClusterNetworkPolicy", "Suspect", "", false, false, []string{"PASS the cut-off worker aerolvm-general-zlpf2 is seen as not serving (Suspect), 196 s after the cut", "rc=0 failed=0"}},
		{"seen cut off, with a fenced sandbox", "1", "ClusterNetworkPolicy", "Joining", "u-cf", false, false, []string{"PASS the cut-off worker aerolvm-general-zlpf2 is seen as not serving (Joining), 196 s after the cut\nrc=0 failed=0\n"}},
		{"EKS, no cluster policy, kept it", "1", "NetworkPolicy", "Serving", "", true, false, []string{
			"NOT PROVEN the cut-off worker aerolvm-general-zlpf2 is seen as not serving: on EKS it was Serving at every read that worked (1 of 60 reads of its state worked), over 196 s after the deny-all policy (aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];): this cluster has no ClusterNetworkPolicy",
			"NOT PROVEN 90 s cut off: its sandbox pod is still there: the worker was never seen cut off", "rc=1 failed=0"}},
		{"EKS, no cluster policy, kept it, with a fenced sandbox", "1", "NetworkPolicy", "Serving", "u-cf", true, false, []string{
			"NOT PROVEN " + lease + ": the worker was never seen cut off, so whether a cut-off worker's fenced pod ends by its lease was not tested\nNOT PROVEN 90 s cut off:",
			"rc=1 failed=0"}},
		{"EKS, cluster policy, kept it", "1", "ClusterNetworkPolicy", "Serving", "", false, true, []string{"FAIL the cut-off worker aerolvm-general-zlpf2 is seen as not serving, 196 s after the cut: Serving; 1 of 60 reads of its state worked; policy: aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];" + endpoints,
			"SKIP 90 s cut off: its sandbox pod is still there: the worker was never seen cut off", "rc=1 failed=1"}},
		{"EKS, cluster policy, kept it, with a fenced sandbox", "1", "ClusterNetworkPolicy", "Serving", "u-cf", false, true, []string{endpoints +
			"SKIP " + lease + ": the worker was never seen cut off\nSKIP 90 s cut off: its sandbox pod is still there: the worker was never seen cut off\nrc=1 failed=1\n"}},
		{"kind kept it", "0", "NetworkPolicy", "Serving", "", false, false, []string{"FAIL the cut-off worker aerolvm-general-zlpf2 is seen as not serving, 196 s after the cut: Serving; 1 of 60 reads of its state worked; policy: aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];\n",
			"SKIP 90 s cut off: its sandbox pod is still there: the worker was never seen cut off", "rc=1 failed=1"}},
		{"no state read", "1", "ClusterNetworkPolicy", "", "", false, true, []string{"FAIL the cut-off worker aerolvm-general-zlpf2 is seen as not serving, 196 s after the cut: no state read; 1 of 60 reads of its state worked; policy: aerolvm-worker-ingress [Ingress]; podcluster-partition [Ingress,Egress];" + endpoints, "rc=1 failed=1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+dir, "STUB_EKS="+c.eks, "STUB_CUT="+c.cut, "STUB_SEEN="+c.seen, "STUB_CFUID="+c.cfuid)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			if !c.notProven && strings.Contains(got, "NOT PROVEN") {
				t.Errorf("NOT PROVEN where the cut could be made, or with a state seen:\n%s", got)
			}
			if strings.Contains(got, lease) != (c.cfuid != "" && c.seen == "Serving") {
				t.Errorf("a lease line: %v, with cfuid %q and the worker %q:\n%s", strings.Contains(got, lease), c.cfuid, c.seen, got)
			}
			if n := strings.Count(readLog(t, filepath.Join(dir, "calls")), "cut_endpoints"); n != map[bool]int{false: 0, true: 1}[c.endpoints] {
				t.Errorf("cut_endpoints ran %d times, want it: %v", n, c.endpoints)
			}
		})
	}
}

// cutOnHarness runs cut_on and then cut_off_end around a k that records
// each call (and what apply was given). The read of EKS's
// ClusterNetworkPolicy resource finds it when STUB_CRD is set, prints
// STUB_CRD_WARN on stderr, and fails with STUB_CRD_ERR; apply fails with
// STUB_APPLY_ERR. Each delete works and each read after it finds nothing.
func cutOnHarness(t *testing.T) string {
	return podmodeHarness(t, `pw=aerolvm-general-zlpf2 wns=aerolvm-workers partition=podcluster-partition eks="$STUB_EKS" cut_by="" cut_err="" cut_tried=""
sleep() { :; }
k() {
  echo "k $*" >> "$OUT/calls"
  case "$*" in
    "get crd clusternetworkpolicies.networking.k8s.aws --ignore-not-found -o name")
      [ -z "${STUB_CRD_WARN:-}" ] || echo "$STUB_CRD_WARN" >&2
      if [ -n "${STUB_CRD_ERR:-}" ]; then echo "$STUB_CRD_ERR" >&2; return 1; fi
      [ -z "${STUB_CRD:-}" ] || echo customresourcedefinition.apiextensions.k8s.io/clusternetworkpolicies.networking.k8s.aws ;;
    *"apply -f -") cat > "$OUT/applied"; if [ -n "${STUB_APPLY_ERR:-}" ]; then echo "$STUB_APPLY_ERR" >&2; return 1; fi ;;
  esac
}`, []string{"cut_on", "lift_cut", "cut_off_end"},
		`cut_on; echo "rc=$? by=$cut_by tried=$cut_tried err=$cut_err"; cut_off_end "at the step's end"; echo "after: tried=$cut_tried failed=$failed"`)
}

// On kind, and on an EKS cluster without the ClusterNetworkPolicy
// resource, the cut is the deny-all NetworkPolicy on the worker's pod. On
// EKS with it, the cut is one ClusterNetworkPolicy: Admin tier, a Deny
// rule each way, from and to every pod and (out) every address, on the
// worker's pod alone; no NetworkPolicy. The end removes what was made, or
// what cut_on began to make, and reads it back. A policy that is not made
// says why, masked. A read of the resource that fails is not "no
// resource": nothing is applied, and cut_on says why (review of #1618: it
// fell back to the NetworkPolicy, and the run gave two NOT PROVEN lines
// that said the cluster had no ClusterNetworkPolicy).
func TestPodmodeClusterCutOn(t *testing.T) {
	needTools(t, "python3")
	script := cutOnHarness(t)
	const crdRead = "k get crd clusternetworkpolicies.networking.k8s.aws --ignore-not-found -o name"
	liftNP := strings.Split(strings.TrimSpace(liftCalls("-n aerolvm-workers ", "networkpolicy", "dg")), "\n")
	liftCNP := strings.Split(strings.TrimSpace(liftCalls("", "clusternetworkpolicy", "dg")), "\n")
	const forbidden = `Error from server (Forbidden): user "arn:aws:sts::111122223333:assumed-role/x" cannot create`
	const forbiddenMasked = `Error from server (Forbidden): user "arn:aws:sts::<account>:assumed-role/x" cannot create`
	for _, c := range []struct {
		name, eks, crd, crdWarn, crdErr, applyErr string
		rc                                        string // cut_on's line
		calls                                     []string
		applied                                   string // the policy's kind, or nothing
	}{
		{"kind", "0", "", "", "", "", "rc=0 by=NetworkPolicy tried=NetworkPolicy err=\n",
			append([]string{"k -n aerolvm-workers apply -f -"}, liftNP...), "NetworkPolicy"},
		{"EKS without ClusterNetworkPolicy", "1", "", "", "", "", "rc=0 by=NetworkPolicy tried=NetworkPolicy err=\n",
			append([]string{crdRead, "k -n aerolvm-workers apply -f -"}, liftNP...), "NetworkPolicy"},
		{"EKS without it, a warning on stderr", "1", "", "W1205 an exec plugin's warning", "", "", "rc=0 by=NetworkPolicy tried=NetworkPolicy err=\n",
			append([]string{crdRead, "k -n aerolvm-workers apply -f -"}, liftNP...), "NetworkPolicy"},
		{"EKS with ClusterNetworkPolicy", "1", "1", "", "", "", "rc=0 by=ClusterNetworkPolicy tried=ClusterNetworkPolicy err=\n",
			append([]string{crdRead, "k apply -f -"}, liftCNP...), "ClusterNetworkPolicy"},
		{"EKS with it, a warning on stderr", "1", "1", "W1205 an exec plugin's warning", "", "", "rc=0 by=ClusterNetworkPolicy tried=ClusterNetworkPolicy err=\n",
			append([]string{crdRead, "k apply -f -"}, liftCNP...), "ClusterNetworkPolicy"},
		// Refused: nothing is known to be made, but cut_tried keeps the kind,
		// so the end (and the exit) still delete it and read it back. What
		// kubectl said is masked.
		{"EKS, apply refused", "1", "1", "", "", forbidden,
			"rc=1 by= tried=ClusterNetworkPolicy err=" + forbiddenMasked,
			append([]string{crdRead, "k apply -f -"}, liftCNP...), "ClusterNetworkPolicy"},
		{"kind, apply refused", "0", "", "", "", forbidden,
			"rc=1 by= tried=NetworkPolicy err=" + forbiddenMasked,
			append([]string{"k -n aerolvm-workers apply -f -"}, liftNP...), "NetworkPolicy"},
		{"EKS, the read of the resource fails", "1", "", "", "Unable to connect to the server: net/http: TLS handshake timeout (arn:aws:eks:us-east-1:111122223333:cluster/x)", "",
			"rc=1 by= tried= err=could not read whether this cluster has ClusterNetworkPolicy: Unable to connect to the server: net/http: TLS handshake timeout (arn:aws:eks:us-east-1:<account>:cluster/x)",
			[]string{crdRead}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+dir, "STUB_EKS="+c.eks, "STUB_CRD="+c.crd, "STUB_CRD_WARN="+c.crdWarn,
				"STUB_CRD_ERR="+c.crdErr, "STUB_APPLY_ERR="+c.applyErr)
			if !strings.Contains(got, c.rc) {
				t.Errorf("want %q:\n%s", c.rc, got)
			}
			if !strings.Contains(got, "after: tried= failed=0\n") {
				t.Errorf("the end left the cut, or failed:\n%s", got)
			}
			if strings.Contains(got, "111122223333") || strings.Contains(got, "NOT PROVEN") {
				t.Errorf("the account id is not masked, or a NOT PROVEN line:\n%s", got)
			}
			calls := strings.Split(strings.TrimSpace(readLog(t, filepath.Join(dir, "calls"))), "\n")
			if strings.Join(calls, "\n") != strings.Join(c.calls, "\n") {
				t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(c.calls, "\n"))
			}
			applied := readLog(t, filepath.Join(dir, "applied"))
			if c.applied == "" {
				if applied != "" {
					t.Errorf("a policy was applied:\n%s", applied)
				}
				return
			}
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(applied), &doc); err != nil {
				t.Fatalf("what was applied is not YAML: %v", err)
			}
			if c.applied == "NetworkPolicy" {
				checkCutNetworkPolicy(t, doc)
			} else {
				checkCutClusterPolicy(t, doc)
			}
		})
	}
}

func checkCutNetworkPolicy(t *testing.T, doc map[string]any) {
	t.Helper()
	want := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   map[string]any{"name": "podcluster-partition", "namespace": "aerolvm-workers"},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{"aerolvm.io/node": "aerolvm-general-zlpf2"}},
			"policyTypes": []any{"Ingress", "Egress"},
		},
	}
	if !reflect.DeepEqual(doc, want) {
		t.Errorf("the NetworkPolicy:\n%#v\nwant:\n%#v", doc, want)
	}
}

// checkCutClusterPolicy holds the ClusterNetworkPolicy to the shape EKS's
// CRD takes (aws/amazon-network-policy-controller-k8s,
// api/v1alpha1/clusternetworkpolicy_types.go): a peer names exactly one of
// namespaces, pods or networks; an empty namespace selector means every
// namespace.
func checkCutClusterPolicy(t *testing.T, doc map[string]any) {
	t.Helper()
	all := map[string]any{"namespaces": map[string]any{"matchLabels": map[string]any{}}}
	want := map[string]any{
		"apiVersion": "networking.k8s.aws/v1alpha1",
		"kind":       "ClusterNetworkPolicy",
		"metadata":   map[string]any{"name": "podcluster-partition"},
		"spec": map[string]any{
			"tier":     "Admin",
			"priority": 0,
			"subject": map[string]any{"pods": map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "aerolvm-workers"}},
				"podSelector":       map[string]any{"matchLabels": map[string]any{"aerolvm.io/node": "aerolvm-general-zlpf2"}},
			}},
			"ingress": []any{map[string]any{"name": "cut-off", "action": "Deny", "from": []any{all}}},
			"egress": []any{map[string]any{"name": "cut-off", "action": "Deny", "to": []any{all,
				map[string]any{"networks": []any{"0.0.0.0/0"}}}}},
		},
	}
	if !reflect.DeepEqual(doc, want) {
		t.Errorf("the ClusterNetworkPolicy:\n%#v\nwant:\n%#v", doc, want)
	}
}

// runPodmodeHarnessRC is runPodmodeHarness for a script that may exit
// non-zero (cleanup exits with failed): its output and its exit code.
func runPodmodeHarnessRC(t *testing.T, script string, env ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", script)
	cmd.Env = append(m4Environ(), env...)
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return string(out), ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out), 0
}

// liftCalls spells lift_cut's kubectl calls, as a k stub records them: d
// a delete, g a read. ns is "" or "-n <namespace> ".
func liftCalls(ns, kind, calls string) string {
	del := "k " + ns + "delete " + kind + " podcluster-partition --ignore-not-found --wait=false --request-timeout=10s\n"
	read := "k " + ns + "get " + kind + ` podcluster-partition --ignore-not-found --request-timeout=10s -o jsonpath={"policy="}{.metadata.name}{" deleting="}{.metadata.deletionTimestamp}{" end"}` + "\n"
	var b strings.Builder
	for _, c := range calls {
		if c == 'd' {
			b.WriteString(del)
		} else {
			b.WriteString(read)
		}
	}
	return b.String()
}

// liftStub is a k for lift_cut: it records each call; a delete fails with
// STUB_DEL_ERR when set; each read (get) answers with the next line of
// $OUT/get.answers (the last again once they run out), as kubectl's
// jsonpath does: GONE (nothing), WARN (a warning on stderr, nothing on
// stdout), THERE (the policy, with no deletionTimestamp), DELETING (the
// policy, with one: a finalizer holds it) or "ERR <words>" (those words
// on stderr, and exit 1).
const liftStub = `sleep() { echo sleep >> "$OUT/sleeps"; }
k() {
  echo "k $*" >> "$OUT/calls"
  local n a
  case "$*" in
    *"delete "*) if [ -n "${STUB_DEL_ERR:-}" ]; then echo "$STUB_DEL_ERR" >&2; return 1; fi ;;
    *"get "*)
      echo x >> "$OUT/get.n"
      n=$(wc -l < "$OUT/get.n")
      a="$(sed -n "${n}p" "$OUT/get.answers")"
      [ -n "$a" ] || a="$(tail -n 1 "$OUT/get.answers")"
      case "$a" in
        WARN) echo "W1205 an exec plugin's warning" >&2 ;;
        THERE) printf 'policy=podcluster-partition deleting= end' ;;
        DELETING) printf 'policy=podcluster-partition deleting=2026-12-05T10:00:00Z end' ;;
        ERR*) echo "${a#ERR }" >&2; return 1 ;;
      esac ;;
  esac
}`

// lift_cut deletes the cut's policy and reads it back until the API says
// it is gone, 2 s apart. One still there with no deletionTimestamp (5
// tries), or 5 reads that fail, is a FAIL line that fails the run, with
// kubectl's last words, masked (review of #1618: a delete that failed went
// unseen, and the run passed with the worker still cut off). One being
// deleted is waited for, with no new delete, up to 30 reads: EKS's
// finalizer holds a ClusterNetworkPolicy for a while (second review of
// #1618: with 5 reads that was a FAIL that stuck). A warning on stderr is
// not the policy.
func TestPodmodeClusterLiftCut(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `wns=aerolvm-workers partition=podcluster-partition
`+liftStub, []string{"lift_cut"}, `lift_cut "at the step's end" $STUB_ARGS; echo "rc=$? failed=$failed"`)
	const unauth = "error: You must be logged in to the server (Unauthorized) arn:aws:sts::111122223333:assumed-role/x"
	const unauthMasked = "error: You must be logged in to the server (Unauthorized) arn:aws:sts::<account>:assumed-role/x"
	const fail = "FAIL the cut is lifted at the step's end: "
	for _, c := range []struct {
		name, args, delErr, answers, want string
		calls                             string // d a delete, g a read
	}{
		{"gone at the first read", "clusternetworkpolicy", "", "GONE", "rc=0 failed=0\n", "dg"},
		{"gone, with a warning", "networkpolicy -n aerolvm-workers", "", "WARN", "rc=0 failed=0\n", "dg"},
		{"a failed read, still there, then gone", "clusternetworkpolicy", "", "ERR Unable to connect to the server\nTHERE\nGONE", "rc=0 failed=0\n", "dgdgdg"},
		{"being deleted for 6 reads, then gone", "clusternetworkpolicy", "", strings.Repeat("DELETING\n", 6) + "GONE", "rc=0 failed=0\n", "dggggggg"},
		// A failed read is not "being deleted": the delete is sent again.
		{"being deleted, a failed read, then gone", "clusternetworkpolicy", "", "DELETING\nERR Unable to connect to the server\nGONE", "rc=0 failed=0\n", "dggdg"},
		{"being deleted for 29 reads, then gone", "clusternetworkpolicy", "", strings.Repeat("DELETING\n", 29) + "GONE", "rc=0 failed=0\n", "d" + strings.Repeat("g", 30)},
		{"still being deleted after 30 reads", "clusternetworkpolicy", "", "DELETING",
			fail + "clusternetworkpolicy podcluster-partition: it was still being deleted after 30 reads, 2 s apart (a finalizer holds it). " +
				"The last delete said: nothing; the last read: policy=podcluster-partition deleting=2026-12-05T10:00:00Z end\nrc=1 failed=1\n",
			"d" + strings.Repeat("g", 30)},
		// The 30th read fails: the reason does not blame a finalizer.
		{"being deleted for 29 reads, then a failed read", "clusternetworkpolicy", "", strings.Repeat("DELETING\n", 29) + "ERR Unable to connect to the server",
			fail + "clusternetworkpolicy podcluster-partition: it did not go in 30 reads, 2 s apart. " +
				"The last delete said: nothing; the last read: Unable to connect to the server\nrc=1 failed=1\n",
			"d" + strings.Repeat("g", 30)},
		{"still there, and not being deleted", "clusternetworkpolicy", "", "THERE",
			fail + "clusternetworkpolicy podcluster-partition: it is still there, and not being deleted, after 5 deletes, 2 s apart. " +
				"The last delete said: nothing; the last read: policy=podcluster-partition deleting= end\nrc=1 failed=1\n",
			strings.Repeat("dg", 5)},
		// Being deleted does not reset the count of the times it was there.
		{"there, being deleted, there again", "clusternetworkpolicy", "", "THERE\nTHERE\nDELETING\nTHERE",
			fail + "clusternetworkpolicy podcluster-partition: it is still there, and not being deleted, after 5 deletes, 2 s apart. " +
				"The last delete said: nothing; the last read: policy=podcluster-partition deleting= end\nrc=1 failed=1\n",
			"dgdgdggdgdg"},
		{"the login is lost", "networkpolicy -n aerolvm-workers", unauth, "ERR " + unauth,
			fail + "networkpolicy podcluster-partition: 5 reads of it failed. " +
				"The last delete said: " + unauthMasked + "; the last read: " + unauthMasked + "\nrc=1 failed=1\n",
			strings.Repeat("dg", 5)},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeAnswers(t, dir, "get", c.answers)
			if got := runPodmodeHarness(t, script, "OUT="+dir, "STUB_ARGS="+c.args, "STUB_DEL_ERR="+c.delErr); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			kind, ns, _ := strings.Cut(c.args, " ")
			if ns != "" {
				ns += " "
			}
			if calls, want := readLog(t, filepath.Join(dir, "calls")), liftCalls(ns, kind, c.calls); calls != want {
				t.Errorf("calls:\n%s\nwant (%s):\n%s", calls, c.calls, want)
			}
			reads := strings.Count(c.calls, "g")
			if n := strings.Count(readLog(t, filepath.Join(dir, "sleeps")), "sleep"); n != reads-1 {
				t.Errorf("%d sleeps, want %d: one between reads, none after the last", n, reads-1)
			}
		})
	}
}

// The second review of #1618, in its own shape: the cut is lifted at the
// step's end, then the exit lifts whatever is left. A ClusterNetworkPolicy
// that EKS's finalizer holds for a while is waited for, and neither lift
// FAILs. One held past the bound, or one the delete did not reach, FAILs
// at the step's end and again on exit, and the run exits 1.
func TestPodmodeClusterLiftWaitsForTheFinalizer(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `wns=aerolvm-workers partition=podcluster-partition cut_tried=ClusterNetworkPolicy pf="" auth="" made=()
`+liftStub, []string{"cleanup", "lift_cut", "cut_off_end"},
		`cut_off_end "at the step's end"; echo "after the step: tried=$cut_tried failed=$failed"; cleanup`)
	held := func(when, reads string) string {
		return "FAIL the cut is lifted " + when + ": clusternetworkpolicy podcluster-partition: it was still being deleted after " + reads +
			" reads, 2 s apart (a finalizer holds it). The last delete said: nothing; the last read: policy=podcluster-partition deleting=2026-12-05T10:00:00Z end\n"
	}
	there := func(when string) string {
		return "FAIL the cut is lifted " + when + ": clusternetworkpolicy podcluster-partition: it is still there, and not being deleted, after 5 deletes, 2 s apart. " +
			"The last delete said: nothing; the last read: policy=podcluster-partition deleting= end\n"
	}
	for _, c := range []struct {
		name, answers, want, calls string
		rc                         int
	}{
		{"held for 6 reads, then gone", strings.Repeat("DELETING\n", 6) + "GONE",
			"after the step: tried= failed=0\n== podmode-cluster.sh: no step FAILed\n", "dggggggg", 0},
		{"held past the bound", "DELETING",
			held("at the step's end", "30") + "after the step: tried=ClusterNetworkPolicy failed=1\n" + held("on exit", "30") +
				"== podmode-cluster.sh: some steps FAILED\n",
			"d" + strings.Repeat("g", 30) + "d" + strings.Repeat("g", 30), 1},
		{"never marked for deletion", "THERE",
			there("at the step's end") + "after the step: tried=ClusterNetworkPolicy failed=1\n" + there("on exit") +
				"== podmode-cluster.sh: some steps FAILED\n",
			strings.Repeat("dg", 10), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeAnswers(t, dir, "get", c.answers)
			got, rc := runPodmodeHarnessRC(t, script, "OUT="+dir)
			if got != c.want || rc != c.rc {
				t.Errorf("exit %d, output:\n%s\nwant exit %d:\n%s", rc, got, c.rc, c.want)
			}
			if calls, want := readLog(t, filepath.Join(dir, "calls")), liftCalls("", "clusternetworkpolicy", c.calls); calls != want {
				t.Errorf("calls:\n%s\nwant (%s):\n%s", calls, c.calls, want)
			}
		})
	}
}

// The clean-up on exit lifts the cut this run made, or began to make
// (cut_tried is set before the apply, so a run stopped during it is
// covered), and reads it back. One left on is a FAIL, and the run exits
// 1 (review of #1618: both deletes failed with "You must be logged in to
// the server", and the run said "no step FAILed" and exited 0). With no
// cut tried it reads nothing.
func TestPodmodeClusterCleanupEndsTheCut(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `wns=aerolvm-workers partition=podcluster-partition cut_tried="$STUB_TRIED" pf="" auth="" made=()
`+liftStub, []string{"cleanup", "lift_cut", "cut_off_end"}, `cleanup`)
	np := func(calls string) string { return liftCalls("-n aerolvm-workers ", "networkpolicy", calls) }
	cnp := func(calls string) string { return liftCalls("", "clusternetworkpolicy", calls) }
	const unauth = "error: You must be logged in to the server (Unauthorized)"
	for _, c := range []struct {
		name, tried, delErr, answers, calls, want string
		rc                                        int
	}{
		{"no cut tried", "", "", "GONE", "", "== podmode-cluster.sh: no step FAILed\n", 0},
		{"the NetworkPolicy", "NetworkPolicy", "", "GONE", np("dg"), "== podmode-cluster.sh: no step FAILed\n", 0},
		{"the ClusterNetworkPolicy", "ClusterNetworkPolicy", "", "GONE", cnp("dg"), "== podmode-cluster.sh: no step FAILed\n", 0},
		{"the login is lost", "ClusterNetworkPolicy", unauth, "ERR " + unauth, cnp(strings.Repeat("dg", 5)),
			"FAIL the cut is lifted on exit: clusternetworkpolicy podcluster-partition: 5 reads of it failed. The last delete said: " + unauth +
				"; the last read: " + unauth + "\n== podmode-cluster.sh: some steps FAILED\n", 1},
		{"a NetworkPolicy that stays", "NetworkPolicy", "", "THERE", np(strings.Repeat("dg", 5)),
			"FAIL the cut is lifted on exit: networkpolicy podcluster-partition: it is still there, and not being deleted, after 5 deletes, 2 s apart. " +
				"The last delete said: nothing; the last read: policy=podcluster-partition deleting= end\n== podmode-cluster.sh: some steps FAILED\n", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeAnswers(t, dir, "get", c.answers)
			got, rc := runPodmodeHarnessRC(t, script, "OUT="+dir, "STUB_TRIED="+c.tried, "STUB_DEL_ERR="+c.delErr)
			if got != c.want || rc != c.rc {
				t.Errorf("exit %d, output:\n%s\nwant exit %d:\n%s", rc, got, c.rc, c.want)
			}
			if calls := readLog(t, filepath.Join(dir, "calls")); calls != c.calls {
				t.Errorf("calls:\n%s\nwant:\n%s", calls, c.calls)
			}
		})
	}
}

// cut_endpoints, a note in the FAIL line of a ClusterNetworkPolicy cut:
// the ClusterPolicyEndpoints made from the cut (by policyRef.name), each
// with its pods and how many ingress and egress entries it has; none; or
// a read that failed, masked. A warning on stderr is not part of the JSON.
func TestPodmodeClusterCutEndpoints(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `partition=podcluster-partition
k() {
  echo "k $*" >> "$OUT/calls"
  [ -z "${STUB_WARN:-}" ] || echo "$STUB_WARN" >&2
  if [ -n "${STUB_ERR:-}" ]; then echo "$STUB_ERR" >&2; return 1; fi
  printf '%s' "$STUB_JSON"
}`, []string{"cut_endpoints"}, `echo "$(cut_endpoints)"`)
	two := `{"items":[
 {"metadata":{"name":"podcluster-partition-x7k2p"},"spec":{"policyRef":{"name":"podcluster-partition"},"tier":"Admin",
  "podSelectorEndpoints":[{"name":"aerolvm-general-zlpf2","namespace":"aerolvm-workers","podIP":"10.0.1.9","hostIP":"10.0.1.5"}],
  "ingress":[{"cidr":"0.0.0.0/0","action":"Deny"}],"egress":[{"cidr":"0.0.0.0/0","action":"Deny"},{"cidr":"::/0","action":"Deny"}]}},
 {"metadata":{"name":"other-abcde"},"spec":{"policyRef":{"name":"other"},"podSelectorEndpoints":[{"name":"x"}],"ingress":[{"action":"Accept"}]}},
 {"metadata":{"name":"podcluster-partition-q2w3e"},"spec":{"policyRef":{"name":"podcluster-partition"}}}]}`
	for _, c := range []struct{ name, json, warn, err, want string }{
		{"made", two, "", "", "endpoints: podcluster-partition-x7k2p: pods aerolvm-general-zlpf2, 1 ingress, 2 egress; podcluster-partition-q2w3e: pods no pods, 0 ingress, 0 egress\n"},
		{"none made", `{"items":[]}`, "W1205 an exec plugin's warning", "", "endpoints: none for podcluster-partition\n"},
		{"the read fails", "", "", `Error from server (Forbidden): User "arn:aws:sts::111122223333:assumed-role/x" cannot list`,
			`endpoints: the read failed: Error from server (Forbidden): User "arn:aws:sts::<account>:assumed-role/x" cannot list ` + "\n"},
		{"not JSON", "<html>", "", "", "endpoints: the answer was not JSON\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if got := runPodmodeHarness(t, script, "OUT="+dir, "STUB_JSON="+c.json, "STUB_WARN="+c.warn, "STUB_ERR="+c.err); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if calls := readLog(t, filepath.Join(dir, "calls")); calls != "k get clusterpolicyendpoints.networking.k8s.aws -o json --request-timeout=20s\n" {
				t.Errorf("calls: %q", calls)
			}
		})
	}
	// The error is masked whole, then cut (review of #1623). Where cut -c
	// counts characters (macOS's cut, in a UTF-8 locale), 300 bytes of
	// two-byte letters are fewer than 200 characters, so an account ID cut
	// at byte 300 before the mask would show 5 of its digits. GNU's cut
	// counts bytes: there the 200 keep only the letters.
	t.Run("an account ID at byte 300 of the error", func(t *testing.T) {
		got := runPodmodeHarness(t, script, "OUT="+t.TempDir(), "STUB_ERR="+strings.Repeat("é", 100)+strings.Repeat("x", 95)+"111122223333 more")
		if !strings.HasPrefix(got, "endpoints: the read failed: "+strings.Repeat("é", 100)) || strings.Contains(got, "11112") {
			t.Errorf("got %q", got)
		}
	})
}

// cut_off_step, the cut-off step's main flow: with no sandbox pod it is a
// SKIP; a policy not made is a FAIL of its own (the SKIP after it is not
// one), and nothing is lifted (cleanup does it on exit); a cut is always
// lifted at the step's end, whatever the verdict; on EKS the worker pods
// the cut may reach are read before it (cut_mates), a NOTE names them,
// their states are read during the 90 s (mates_read), and mates_verdict
// says whether the cut reached the worker alone; on kind no one is asked.
func TestPodmodeClusterCutOffStep(t *testing.T) {
	script := podmodeHarness(t, `pw=aerolvm-general-zlpf2 pid=sb-p puid="$STUB_PUID" cfuid="$STUB_CFUID" eks="$STUB_EKS" ns=aerolvm-system wns=aerolvm-workers failed="$STUB_FAILED" cut_by="" cut_err="" cut_tried=""
cut_on() { echo cut_on >> "$OUT/calls"; if [ -n "$STUB_REFUSED" ]; then cut_err="$STUB_REFUSED"; return 1; fi; cut_by="$STUB_BY" cut_tried="$STUB_BY"; }
policies_in_force() { printf '%s' "podcluster-partition Admin in:Deny out:Deny;"; }
cut_mates() { echo cut_mates >> "$OUT/calls"; mates="$STUB_MATES" mates_err="${STUB_MATES_ERR:-}"; }
mates_read() { [ -n "$mates" ] || return 0; echo "mates_read $1" >> "$OUT/calls"; mates_reads=$((mates_reads + 1)); mates_off="${STUB_MATE_OFF:-}" mates_last="${STUB_MATE_LAST:-95}"; }
cut_endpoints() { echo "endpoints: none for podcluster-partition"; }
k() { case "$*" in *podIP*) echo 10.0.1.9 ;; *"get aerolnode"*) echo "$STUB_STATE" ;; esac; }
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; echo $((n + 1)) > "$OUT/clock"; echo $((n * 30000)); }
watch_cut() { echo watch_cut >> "$OUT/calls"; seen="$STUB_SEEN" cut_reads=3 cut_errs=1; }
cut_lease_step() { echo "cut_lease_step $1 $2" >> "$OUT/calls"; echo "PASS the lease check (stub)"; }
pod_of_wait() { echo "sb-p aerolvm-general-zlpf2 $STUB_UID_NOW"; }
sleep() { :; }
cut_off_end() { echo "cut_off_end $1" >> "$OUT/calls"; }`, []string{"cut_verdict", "cut_lease_name", "mates_verdict", "cut_off_step"}, `cut_off_step; echo "failed=$failed"`)
	const w = "aerolvm-general-zlpf2"
	const lease = "the fenced sandbox's pod on cut-off worker " + w + " ends by its lease"
	const note = "NOTE the cut (ClusterNetworkPolicy) may also reach aerolvm-general-qafyx: worker pods named like " + w +
		" (the same name before the last \"-\"), on any node, Serving before the cut\n"
	// The clock's reads: the cut at 0, seen at 30 s, then the 90 s wait
	// reads it at 60 s and 90 s after the cut (two mate reads) and stops at
	// 120 s; one mate read comes before the wait, and one after it (review
	// of #1636).
	const mateReads = "mates_read 0\nmates_read 0\nmates_read 0\nmates_read 0\n"
	for _, c := range []struct {
		name, puid, cfuid, failed, eks, refused, by, seen, mates, matesErr, mateOff, mateLast, uidNow, want, calls string
	}{
		{name: "no sandbox pod, behind a FAIL", failed: "1", eks: "1",
			want: "SKIP a cut-off worker is not swept: no sandbox pod on a worker to cut off\nfailed=1\n"},
		{name: "the policy was not made", puid: "u1", failed: "0", eks: "1", refused: "could not read whether this cluster has ClusterNetworkPolicy: Unable to connect to the server",
			want: "FAIL worker " + w + " is cut off: the policy was not made: could not read whether this cluster has ClusterNetworkPolicy: Unable to connect to the server\n" +
				"SKIP 90 s cut off: its sandbox pod is still there: the worker was not cut off\nfailed=1\n", calls: "cut_mates\ncut_on\n"},
		{name: "the policy was not made, with a fenced sandbox", puid: "u1", cfuid: "u-cf", failed: "0", eks: "1", refused: "Unable to connect to the server",
			want: "FAIL worker " + w + " is cut off: the policy was not made: Unable to connect to the server\n" +
				"SKIP " + lease + ": the worker was not cut off\n" +
				"SKIP 90 s cut off: its sandbox pod is still there: the worker was not cut off\nfailed=1\n", calls: "cut_mates\ncut_on\n"},
		{name: "EKS: cut off and kept, a mate kept Serving", puid: "u1", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Suspect", mates: "aerolvm-general-qafyx", uidNow: "u1",
			want: note +
				"PASS the cut-off worker " + w + " is seen as not serving (Suspect), 30 s after the cut\n" +
				"PASS 90 s cut off: worker " + w + " is Suspect, and its sandbox pod is still there (same UID)\n" +
				"PASS the cut reached worker " + w + " alone: aerolvm-general-qafyx stayed Serving at each of 4 reads during it, the last 95 s after the cut\nfailed=0\n",
			calls: "cut_mates\ncut_on\nwatch_cut\n" + mateReads + "cut_off_end at the step's end\n"},
		// Review of #1636: m4p-1205f's "alone" rested on reads that all came
		// early (its one read, 20 s after the cut). Not a PASS.
		{name: "EKS: cut off and kept, the mates read early only", puid: "u1", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Restarting", mates: "aerolvm-general-gerq4",
			mateLast: "20", uidNow: "u1",
			want: "NOTE the cut (ClusterNetworkPolicy) may also reach aerolvm-general-gerq4: worker pods named like " + w + " (the same name before the last \"-\"), on any node, Serving before the cut\n" +
				"PASS the cut-off worker " + w + " is seen as not serving (Restarting), 30 s after the cut\n" +
				"PASS 90 s cut off: worker " + w + " is Restarting, and its sandbox pod is still there (same UID)\n" +
				"NOT PROVEN the cut reached worker " + w + " alone: aerolvm-general-gerq4 stayed Serving at each of 4 reads, but the last was 20 s after the cut, before 60 s: a cut that reached them more slowly would not have shown yet\nfailed=0\n",
			calls: "cut_mates\ncut_on\nwatch_cut\n" + mateReads + "cut_off_end at the step's end\n"},
		// Review of the m4p-1205e run: the agent keeps a policy by name on
		// every node, so the cut may reach other workers. A mate seen not
		// Serving is NOT PROVEN, never a PASS of "alone", and no FAIL.
		{name: "EKS: cut off and kept, a mate cut too", puid: "u1", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Suspect", mates: "aerolvm-general-qafyx",
			mateOff: "aerolvm-general-qafyx Suspect 4 s after the cut", uidNow: "u1",
			want: note +
				"PASS the cut-off worker " + w + " is seen as not serving (Suspect), 30 s after the cut\n" +
				"PASS 90 s cut off: worker " + w + " is Suspect, and its sandbox pod is still there (same UID)\n" +
				"NOT PROVEN the cut reached worker " + w + " alone: aerolvm-general-qafyx Suspect 4 s after the cut. EKS's network policy agent can apply the cut to every worker pod named aerolvm-general-..., on any node, so it reached more workers than " + w + "; the checks on " + w + " stand, but not as one cut-off worker beside serving ones\nfailed=0\n",
			calls: "cut_mates\ncut_on\nwatch_cut\n" + mateReads + "cut_off_end at the step's end\n"},
		{name: "EKS: the mates could not be read", puid: "u1", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Suspect", matesErr: "Unable to connect to the server", uidNow: "u1",
			want: "PASS the cut-off worker " + w + " is seen as not serving (Suspect), 30 s after the cut\n" +
				"PASS 90 s cut off: worker " + w + " is Suspect, and its sandbox pod is still there (same UID)\n" +
				"NOT PROVEN the cut reached worker " + w + " alone: the other worker pods could not be read before the cut: Unable to connect to the server\nfailed=0\n",
			calls: "cut_mates\ncut_on\nwatch_cut\ncut_off_end at the step's end\n"},
		// The lease check gets the cut's time and the time the worker was
		// seen cut off (the clock's first two reads), and runs before the
		// 90 s check.
		{name: "EKS: cut off, with a fenced sandbox", puid: "u1", cfuid: "u-cf", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Joining", uidNow: "u1",
			want: "PASS the cut-off worker " + w + " is seen as not serving (Joining), 30 s after the cut\n" +
				"PASS the lease check (stub)\n" +
				"PASS 90 s cut off: worker " + w + " is Joining, and its sandbox pod is still there (same UID)\nfailed=0\n",
			calls: "cut_mates\ncut_on\nwatch_cut\ncut_lease_step 0 30000\ncut_off_end at the step's end\n"},
		{name: "EKS: still Serving", puid: "u1", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Serving", mates: "aerolvm-general-qafyx", uidNow: "u1",
			want: note +
				"FAIL the cut-off worker " + w + " is seen as not serving, 30 s after the cut: Serving; 3 of 4 reads of its state worked; policy: podcluster-partition Admin in:Deny out:Deny;; endpoints: none for podcluster-partition\n" +
				"SKIP 90 s cut off: its sandbox pod is still there: the worker was never seen cut off\nfailed=1\n",
			calls: "cut_mates\ncut_on\nwatch_cut\ncut_off_end at the step's end\n"},
		{name: "EKS: still Serving, with a fenced sandbox", puid: "u1", cfuid: "u-cf", failed: "0", eks: "1", by: "ClusterNetworkPolicy", seen: "Serving", uidNow: "u1",
			want: "FAIL the cut-off worker " + w + " is seen as not serving, 30 s after the cut: Serving; 3 of 4 reads of its state worked; policy: podcluster-partition Admin in:Deny out:Deny;; endpoints: none for podcluster-partition\n" +
				"SKIP " + lease + ": the worker was never seen cut off\n" +
				"SKIP 90 s cut off: its sandbox pod is still there: the worker was never seen cut off\nfailed=1\n",
			calls: "cut_mates\ncut_on\nwatch_cut\ncut_off_end at the step's end\n"},
		{name: "kind: its sandbox pod is swept", puid: "u1", failed: "0", eks: "0", by: "NetworkPolicy", seen: "Suspect", mates: "never asked",
			want: "PASS the cut-off worker " + w + " is seen as not serving (Suspect), 30 s after the cut\n" +
				"FAIL 90 s cut off: worker " + w + " is Suspect, and its sandbox pod is still there (same UID): state Suspect uid gone\nfailed=1\n",
			calls: "cut_on\nwatch_cut\ncut_off_end at the step's end\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+dir, "STUB_PUID="+c.puid, "STUB_CFUID="+c.cfuid, "STUB_FAILED="+c.failed, "STUB_EKS="+c.eks,
				"STUB_REFUSED="+c.refused, "STUB_BY="+c.by, "STUB_SEEN="+c.seen, "STUB_MATES="+c.mates, "STUB_MATES_ERR="+c.matesErr,
				"STUB_MATE_OFF="+c.mateOff, "STUB_MATE_LAST="+c.mateLast, "STUB_UID_NOW="+c.uidNow, "STUB_STATE="+c.seen)
			if got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			if calls := readLog(t, filepath.Join(dir, "calls")); calls != c.calls {
				t.Errorf("calls:\n%s\nwant:\n%s", calls, c.calls)
			}
		})
	}
}

// cut_mates names, before the cut, every other worker pod with the cut
// worker's name before the last "-", on any node, whose AerolNode is
// Serving: EKS's agent keeps a policy by that name on every node (run
// m4p-1205e). It used to read the cut worker's node only. Another pool's
// worker, a worker already leaving, or a pod with no AerolNode is not
// named. A failed read names nothing and says why, masked before it is
// cut; each read is bounded.
func TestPodmodeClusterCutMates(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `pw=aerolvm-general-zlpf2 wns=aerolvm-workers ns=aerolvm-system
k() {
  echo "k $*" >> "$OUT/calls"
  case "$*" in
    "-n aerolvm-workers get pods -o jsonpath="*" --request-timeout=10s")
      [ -z "${STUB_PODS_ERR:-}" ] || { echo "$STUB_PODS_ERR" >&2; return 1; }
      printf '%s\n' aerolvm-general-zlpf2 aerolvm-general-qafyx aerolvm-general-dr41n aerolvm-general-n0de5 aerolvm-general-b7k2x aerolvm-gpu-abcde aerolvm-generalx-zzzzz ;;
    "-n aerolvm-system get aerolnodes -o jsonpath="*" --request-timeout=10s")
      [ -z "${STUB_NODES_ERR:-}" ] || { echo "$STUB_NODES_ERR" >&2; return 1; }
      printf '%s\n' aerolvm-general-zlpf2=Serving aerolvm-general-qafyx=Serving aerolvm-general-dr41n=Draining aerolvm-general-b7k2x=Serving aerolvm-gpu-abcde=Serving aerolvm-generalx-zzzzz=Serving aerolvm-server-0= ;;
    *) echo "unexpected k $*" >&2; return 1 ;;
  esac
}`, []string{"cut_mates"}, `cut_mates; echo "mates=[$mates] err=[$mates_err]"`)
	long := strings.Repeat("x", 95) + "111122223333 timed out"
	for _, c := range []struct {
		name, podsErr, nodesErr, want string
	}{
		{"two mates, on any node", "", "", "mates=[aerolvm-general-qafyx,aerolvm-general-b7k2x] err=[]\n"},
		{"the pods cannot be read", long, "", "mates=[] err=[" + strings.Repeat("x", 95) + "<acco]\n"},
		{"the states cannot be read", "", "Unable to connect to the server", "mates=[] err=[Unable to connect to the server]\n"},
		{"a bash error", "", "/Users/x/.claude/worktrees/m4-eks-run/integration-tests/k8s/podmode-cluster.sh: line 174: ctx: unbound variable", "mates=[] err=[podmode-cluster.sh: line 174: ctx: unbound variable]\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_PODS_ERR="+c.podsErr, "STUB_NODES_ERR="+c.nodesErr)
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if calls := readLog(t, filepath.Join(out, "calls")); strings.Contains(calls, "field-selector") {
				t.Errorf("read by node again:\n%s", calls)
			}
		})
	}
}

// mates_read, during the cut: each mate seen not Serving, or with no
// AerolNode (gone), is kept once, with when; a read that fails or gives
// nothing is not counted, and does not move the last read's time; with no
// mates nothing is read.
func TestPodmodeClusterMatesRead(t *testing.T) {
	script := podmodeHarness(t, `ns=aerolvm-system mates="$STUB_MATES" mates_reads=0 mates_off="" mates_last=""
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; n=$((n + 1)); echo "$n" > "$OUT/clock"; echo $((2000 + n * 5000)); }
k() {
  echo x >> "$OUT/n"
  local n a
  n=$(wc -l < "$OUT/n")
  a="$(sed -n "${n}p" "$OUT/answers")"
  [ "$a" = ERR ] && return 1
  [ "$a" = EMPTY ] && return 0
  printf '%s\n' $a
}`, []string{"mates_read"}, `for _ in 1 2 3 4; do mates_read 2000; done; echo "reads=$mates_reads last=[$mates_last] off=[$mates_off] k=$(cat "$OUT/n" 2>/dev/null | wc -l | tr -d ' ')"`)
	// The clock reads 5 s, 10 s, ... after the cut, once per read that
	// worked.
	for _, c := range []struct {
		name, mates, answers, want string
	}{
		{"both stay Serving", "a-1,a-2", "a-1=Serving a-2=Serving\na-1=Serving a-2=Serving\nERR\nEMPTY", "reads=2 last=[10] off=[] k=4\n"},
		{"one cut too, once", "a-1,a-2", "a-1=Serving a-2=Serving\na-1=Suspect a-2=Serving\na-1=Joining a-2=Serving\na-1=Serving a-2=Serving", "reads=4 last=[20] off=[a-1 Suspect 10 s after the cut] k=4\n"},
		{"one gone", "a-1,a-2", "a-1=Serving\na-1=Serving\nERR\nERR", "reads=2 last=[10] off=[a-2 gone 5 s after the cut] k=4\n"},
		{"no mates", "", "a-1=Suspect", "reads=0 last=[] off=[] k=0\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeFile(t, filepath.Join(out, "answers"), c.answers+"\n")
			if got := runPodmodeHarness(t, script, "OUT="+out, "STUB_MATES="+c.mates); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// mates_verdict: a PASS of "alone" only with mates that stayed Serving at
// every read that worked, the last of them 60 s or more after the cut; a
// mate seen not serving, no read that worked, a last read before 60 s, or
// mates that could not be read is NOT PROVEN (the cut is the kit's tool);
// no mates says nothing. It never FAILs.
func TestPodmodeClusterMatesVerdict(t *testing.T) {
	script := podmodeHarness(t, `pw=aerolvm-general-zlpf2 mates="$STUB_MATES" mates_err="$STUB_ERR" mates_off="$STUB_OFF" mates_reads="$STUB_READS" mates_last="$STUB_LAST"`,
		[]string{"mates_verdict"}, `mates_verdict; echo "failed=$failed"`)
	const what = "the cut reached worker aerolvm-general-zlpf2 alone"
	const early = "a cut that reached them more slowly would not have shown yet\nfailed=0\n"
	for _, c := range []struct {
		name, mates, err, off, reads, last, want string
	}{
		{"stayed Serving, the last read 95 s after the cut", "a-1,a-2", "", "", "18", "95", "PASS " + what + ": a-1,a-2 stayed Serving at each of 18 reads during it, the last 95 s after the cut\nfailed=0\n"},
		// Review of #1636: m4p-1205f's PASS rested on one read, 20 s after
		// the cut, when the cut worker itself had only just looked cut.
		{"m4p-1205f: one read, 20 s after the cut", "aerolvm-general-gerq4", "", "", "1", "20",
			"NOT PROVEN " + what + ": aerolvm-general-gerq4 stayed Serving at each of 1 reads, but the last was 20 s after the cut, before 60 s: " + early},
		{"the last read at 60 s", "a-1", "", "", "3", "60", "PASS " + what + ": a-1 stayed Serving at each of 3 reads during it, the last 60 s after the cut\nfailed=0\n"},
		{"the last read at 59 s", "a-1", "", "", "12", "59", "NOT PROVEN " + what + ": a-1 stayed Serving at each of 12 reads, but the last was 59 s after the cut, before 60 s: " + early},
		{"no time for the last read", "a-1", "", "", "2", "", "NOT PROVEN " + what + ": a-1 stayed Serving at each of 2 reads, but the last was ? s after the cut, before 60 s: " + early},
		{"one seen cut", "a-1,a-2", "", "a-2 Restarting 9 s after the cut", "18", "95", "NOT PROVEN " + what + ": a-2 Restarting 9 s after the cut. EKS's"},
		{"no read worked", "a-1", "", "", "0", "", "NOT PROVEN " + what + ": no read of the states of a-1 worked during the cut\nfailed=0\n"},
		{"not read before the cut", "", "Unable to connect to the server", "", "0", "", "NOT PROVEN " + what + ": the other worker pods could not be read before the cut: Unable to connect to the server\nfailed=0\n"},
		{"no mates", "", "", "", "0", "", "failed=0\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := runPodmodeHarness(t, script, "STUB_MATES="+c.mates, "STUB_ERR="+c.err, "STUB_OFF="+c.off, "STUB_READS="+c.reads, "STUB_LAST="+c.last)
			if !strings.HasPrefix(got, c.want) || !strings.HasSuffix(got, "failed=0\n") {
				t.Errorf("got %q, want it to start %q, and failed=0", got, c.want)
			}
		})
	}
}

// pod_state reads the old pod by UID: there (with its deletionTimestamp,
// owners and its container's end), gone (NotFound, or a new pod of the
// name), or an error that proves nothing (run m4p-1205b read one as gone).
// kubectl's stderr is kept apart from the JSON it prints.
func TestPodmodeClusterPodState(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `sns=aerolvm-sandboxes
k() { [ -n "$STUB_ERR" ] && { echo "$STUB_ERR" >&2; return 1; }; [ -z "$STUB_WARN" ] || echo "$STUB_WARN" >&2; echo "$STUB_POD"; }`, []string{"pod_state"},
		`pod_state sb-1 u1`)
	running := `{"metadata":{"uid":"u1"},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}`
	ended := `{"metadata":{"uid":"u1","deletionTimestamp":"2026-12-05T05:09:00Z","ownerReferences":[{"name":"x"}]},"status":{"phase":"Running","containerStatuses":[{"state":{"terminated":{"exitCode":75,"message":"aerolvm: the lease ran out\nmore"}}}]}}`
	// An account ID across the message's 80-character cut, and across the
	// error's 100: each is masked before it is cut (review of #1623).
	endedAcross := `{"metadata":{"uid":"u1"},"status":{"phase":"Failed","containerStatuses":[{"state":{"terminated":{"exitCode":75,"message":"` +
		strings.Repeat("x", 75) + `111122223333 more"}}}]}}`
	for _, c := range []struct {
		name, pod, err, warn, want string
	}{
		{"the account ID across the message's cut", endedAcross, "", "", "there Failed - 0 75 " + strings.Repeat("x", 75) + "<acco\n"},
		{"the account ID across the error's cut", "", strings.Repeat("x", 95) + "111122223333 more", "", "error " + strings.Repeat("x", 95) + "<acco\n"},
		{"running", running, "", "", "there Running - 0 - -\n"},
		{"ended by its lease, being deleted", ended, "", "", "there Running 2026-12-05T05:09:00Z 1 75 aerolvm: the lease ran out\n"},
		{"a new pod of the name", strings.Replace(running, "u1", "u2", 1), "", "", "gone\n"},
		{"NotFound", "", `Error from server (NotFound): pods "sb-1" not found`, "", "gone\n"},
		{"another error", "", "Unable to connect to the server: net/http: TLS handshake timeout", "", "error Unable to connect to the server: net/http: TLS handshake timeout\n"},
		// Run m4p-1205f: bash's own error starts with the script's path; it goes.
		{"a bash error", "", "/Users/x/.claude/worktrees/m4-eks-run/integration-tests/k8s/podmode-cluster.sh: line 174: ctx: unbound variable", "", "error podmode-cluster.sh: line 174: ctx: unbound variable\n"},
		// Review of #1612: stderr was merged into the JSON, so a warning
		// made every good read an error.
		{"a warning on stderr, a good read", running, "", "W1205 an exec plugin's warning", "there Running - 0 - -\n"},
		{"not a pod's JSON", "<html>", "", "", "error the answer was not a pod's JSON\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := runPodmodeHarness(t, script, "STUB_POD="+c.pod, "STUB_ERR="+c.err, "STUB_WARN="+c.warn); got != c.want {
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
		`watch_cut; echo "seen=$seen good=$cut_reads errs=$cut_errs reads=$(wc -l < "$OUT/n" | tr -d ' ')"`)
	for _, c := range []struct {
		name, answers, want string
		flows               int
	}{
		{"Serving, a failed read, then Suspect", "Serving\nERR\nSuspect", "seen=Suspect good=2 errs=1 reads=3", 1},
		{"an empty read is not a state", "Serving\nEMPTY\nServing\nServing\nServing\nServing\nRemoved", "seen=Removed good=6 errs=1 reads=7", 2},
		{"Serving to the end", "Serving", "seen=Serving good=60 errs=0 reads=60", 2},
		{"Serving, then only failed reads", "Serving\nERR", "seen=Serving good=1 errs=59 reads=60", 2},
		{"no read works", "ERR", "seen= good=0 errs=60 reads=60", 2},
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

// answersStub is a shell function fn that answers each call with the next
// line of $OUT/fn.answers (the last line again once they run out), and
// counts its calls in $OUT/fn.n. EMPTY answers nothing (a failed kubectl
// read through python prints nothing).
func answersStub(fn string) string {
	return fn + `() {
  echo x >> "$OUT/` + fn + `.n"
  local n a
  n=$(wc -l < "$OUT/` + fn + `.n")
  a="$(sed -n "${n}p" "$OUT/` + fn + `.answers")"
  [ -n "$a" ] || a="$(tail -n 1 "$OUT/` + fn + `.answers")"
  [ "$a" = EMPTY ] || printf '%s\n' "$a"
}
`
}

func writeAnswers(t *testing.T, dir, fn, answers string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, fn+".answers"), []byte(answers+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A SKIP is only ever behind a FAIL: one with no FAIL before it is a FAIL
// itself, so a check that could not run never leaves the run green
// (review of #1612: drain became a SKIP, and the proof passed).
func TestPodmodeClusterSkipNeedsAFail(t *testing.T) {
	script := podmodeHarness(t, `failed="$STUB_FAILED"`, nil,
		`skip "drain: the fenced sandbox moves" "no pod"; echo "failed=$failed"`)
	for _, c := range []struct{ failed, want string }{
		{"0", "FAIL drain: the fenced sandbox moves: it could not run (no pod), and no step before it failed\nfailed=1\n"},
		{"1", "SKIP drain: the fenced sandbox moves: no pod\nfailed=1\n"},
	} {
		if got := runPodmodeHarness(t, script, "STUB_FAILED="+c.failed); got != c.want {
			t.Errorf("failed=%s before: got %q, want %q", c.failed, got, c.want)
		}
	}
}

// gateway_step, the gateway loop's body: a create that gives no sandbox is
// one FAIL that says why, and the checks that needed it a SKIP behind it;
// a sandbox with no pod the same; a sandbox made is checked and kept as
// the first one.
func TestPodmodeClusterGatewayStep(t *testing.T) {
	script := podmodeHarness(t, `sns=aerolvm-sandboxes first_id="" first_ip=""
create() { echo "create $1" >> "$OUT/calls"; if [ -n "$STUB_ID" ]; then id="$STUB_ID" out="{\"id\":\"$STUB_ID\"}"; return 0; fi; why="HTTP 000, curl exit 28, after 360 s: no answer"; return 1; }
body() { echo "{$1}"; }
pod_of_wait() { echo "$STUB_POD"; }
k() { case "$*" in *affinity*) echo us-east-1b ;; *nodeName*) echo node-1 ;; *topology*) echo us-east-1b ;; esac; }
egress_check() { echo "egress $1 $2 $3" >> "$OUT/calls"; }`, []string{"gateway_step"},
		`gateway_step w2 us-east-1b 10.0.0.2; echo "failed=$failed first=$first_id/$first_ip"`)
	for _, c := range []struct {
		name, id, pod, want, egress string
	}{
		{"the create gave no sandbox", "", "",
			"FAIL a sandbox placed in us-east-1b runs on worker w2: the create gave no sandbox: HTTP 000, curl exit 28, after 360 s: no answer\n" +
				"SKIP worker w2: its pod's zone and its gateway: no sandbox on it\nfailed=1 first=/\n", ""},
		{"no pod", "sb-1", "",
			"FAIL a sandbox placed in us-east-1b runs on worker w2 (sb-1): no pod of the sandbox in aerolvm-sandboxes\n" +
				"SKIP worker w2: its pod's zone and its gateway: no pod to check\nfailed=1 first=/\n", ""},
		{"made", "sb-1", "sb-1 w2 u1",
			"PASS a sandbox placed in us-east-1b runs on worker w2 (sb-1)\n" +
				"PASS its pod is pinned to and runs in its worker's zone (us-east-1b, on a us-east-1b machine)\nfailed=0 first=sb-1/10.0.0.2\n",
			"egress sb-1 10.0.0.2 worker w2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_ID="+c.id, "STUB_POD="+c.pod)
			if got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			if calls := readLog(t, filepath.Join(out, "calls")); strings.Contains(calls, "egress") != (c.egress != "") || !strings.Contains(calls, c.egress) {
				t.Errorf("egress checks: %q, want %q", calls, c.egress)
			}
		})
	}
}

// watch_old_pod, the lease step's wait for the old pod: a failed read is
// counted and the wait goes on (run m4p-1205b read one as gone); a delete
// seen is kept with when; the container's own end ends the wait. With a
// bound (the cut-off worker's lease check), the first read past it ends the
// wait too; alive is the last read that found the pod with no end. The
// clock reads 5 s after the start, every time.
func TestPodmodeClusterWatchOldPod(t *testing.T) {
	script := podmodeHarness(t, "now_ms() { echo 5000; }\nsleep() { :; }\n"+answersStub("pod_state"), []string{"watch_old_pod"},
		`watch_old_pod sb-f u1 0 $STUB_BOUND; echo "ended=[$ended] del=[$del_at] gone=[$gone_at] errs=$errs owners=[$owners] reads=$(wc -l < "$OUT/pod_state.n" | tr -d ' ') seen=[$seen_at] alive=[$alive_at]"`)
	for _, c := range []struct{ name, bound, answers, want string }{
		{"a failed read, then Running, then gone", "", "error Unable to connect to the server\nthere Running - 0 - -\ngone",
			"ended=[] del=[] gone=[5] errs=1 owners=[0] reads=3 seen=[5] alive=[5]"},
		{"a delete, then its lease", "", "there Running - 0 - -\nthere Running 2026-12-05T05:09:00Z 0 - -\nthere Running 2026-12-05T05:09:00Z 0 75 aerolvm: the lease ran out",
			"ended=[75 aerolvm: the lease ran out] del=[5] gone=[] errs=0 owners=[0] reads=3 seen=[5] alive=[5]"},
		{"its lease at the first read", "", "there Failed - 0 75 aerolvm: the worker's lease ran out",
			"ended=[75 aerolvm: the worker's lease ran out] del=[] gone=[] errs=0 owners=[0] reads=1 seen=[5] alive=[]"},
		{"only failed reads", "", "error x", "ended=[] del=[] gone=[] errs=240 owners=[] reads=240 seen=[5] alive=[]"},
		{"running, read past the bound", "4", "there Running - 0 - -", "ended=[] del=[] gone=[] errs=0 owners=[0] reads=1 seen=[5] alive=[5]"},
		{"a failed read past the bound", "4", "error x", "ended=[] del=[] gone=[] errs=1 owners=[] reads=1 seen=[5] alive=[]"},
		{"running, read at the bound, not past it", "5", "there Running - 0 - -", "ended=[] del=[] gone=[] errs=0 owners=[0] reads=240 seen=[5] alive=[5]"},
		{"its lease past the bound is still read", "4", "there Failed - 0 75 aerolvm: the worker's lease ran out",
			"ended=[75 aerolvm: the worker's lease ran out] del=[] gone=[] errs=0 owners=[0] reads=1 seen=[5] alive=[]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "pod_state", c.answers)
			if got := strings.TrimSpace(runPodmodeHarness(t, script, "OUT="+out, "STUB_BOUND="+c.bound)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// drain_step: with a recreated pod, an empty read of the sandbox's pod is
// read again, and if no read gives it, that is a FAIL (review of #1612:
// one empty read made drain a SKIP, and the proof passed). With no
// recreated pod it is a SKIP behind the failover's FAIL, and a FAIL if
// nothing failed.
func TestPodmodeClusterDrainStep(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `ns=aerolvm-system sns=aerolvm-sandboxes wns=aerolvm-workers fid=sb-f wa=w1 new_owner=w2 new_uid="$STUB_NEW_UID" failed="$STUB_FAILED" moved_owner=""
now_ms() { echo 5000; }
sleep() { :; }
serving_workers() { echo "w3 us-east-1a 10.0.0.3"; }
k() { echo "k $*" >> "$OUT/calls"; case "$*" in *"get pods -o json"*) echo '{"items":[]}' ;; *podIP*) echo 10.0.0.3 ;; esac; }
run() { echo up; }
egress_check() { echo "egress $1 $2 $3" >> "$OUT/calls"; }
`+answersStub("pod_of"), []string{"pod_of_wait", "drain_step"},
		`drain_step; echo "failed=$failed moved=$moved_owner"`)
	for _, c := range []struct {
		name, newUID, failed, answers string
		want                          []string
		reads, counts                 int // counts: of the sandbox's pods, beside the old one
		decommission, pass            bool
		moved                         string // the worker of the egress check after the move
	}{
		{"no read gives the pod", "u-new", "0", "EMPTY", []string{
			"FAIL drain: the fenced sandbox moves, and its rules hold: no pod of it on a worker after the failover (pod none): reads failed, or the pod went away",
			"failed=1 moved="}, 5, 0, false, false, ""},
		{"an empty read, then the pod", "u-new", "0", "EMPTY\nsb-f w2 u-new\nsb-f w3 u-moved", []string{
			"PASS drain: worker w2's fenced sandbox moves to w3, 0 s after the decommission, never beside its old pod",
			"failed=0 moved=w3"}, 3, 0, true, true, "w3"},
		// The old pod read once more after the decommission: the sandbox's
		// pods are counted (a read bounded by --request-timeout), then it moves.
		{"the old pod once more, then the move", "u-new", "0", "sb-f w2 u-new\nsb-f w2 u-new\nsb-f w3 u-moved", []string{
			"PASS drain: worker w2's fenced sandbox moves to w3, 0 s after the decommission, never beside its old pod",
			"failed=0 moved=w3"}, 3, 1, true, true, "w3"},
		// A new pod on the same worker is not a move. The step's text holds
		// the time: read inside it, now_ms's exit would be the step's.
		{"a new pod on the same worker", "u-new", "0", "sb-f w2 u-new\nsb-f w2 u-moved", []string{
			"FAIL drain: worker w2's fenced sandbox moves to w2, 0 s after the decommission, never beside its old pod: owner w2 overlap 0",
			"failed=1 moved=w2"}, 2, 0, true, false, "w2"},
		{"no recreated pod, behind the failover's FAIL", "", "1", "EMPTY", []string{
			"SKIP drain: the fenced sandbox moves, and its rules hold: no recreated pod (the failover above)", "failed=1 moved="}, 0, 0, false, false, ""},
		{"no recreated pod, and nothing failed", "", "0", "EMPTY", []string{
			"FAIL drain: the fenced sandbox moves, and its rules hold: it could not run (no recreated pod (the failover above)), and no step before it failed",
			"failed=1 moved="}, 0, 0, false, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "pod_of", c.answers)
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_NEW_UID="+c.newUID, "STUB_FAILED="+c.failed)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "PASS") != c.pass {
				t.Errorf("a PASS: %v, want %v:\n%s", strings.Contains(got, "PASS"), c.pass, got)
			}
			if n := strings.Count(readLog(t, filepath.Join(out, "pod_of.n")), "x"); n != c.reads {
				t.Errorf("pod_of read %d times, want %d", n, c.reads)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			// One count of the sandbox's pods for each read after the
			// decommission that found the old pod still there, each bounded
			// by --request-timeout.
			if n := strings.Count(calls, "k -n aerolvm-sandboxes get pods -o json --request-timeout=10s\n"); n != c.counts || strings.Count(calls, "get pods") != c.counts {
				t.Errorf("%d bounded counts of the sandbox's pods, want %d:\n%s", n, c.counts, calls)
			}
			if strings.Contains(calls, "annotate aerolnode w2 aerolvm.io/decommission=true") != c.decommission {
				t.Errorf("decommission asked: %v, want %v:\n%s", !c.decommission, c.decommission, calls)
			}
			if c.moved != "" && !strings.Contains(calls, "egress sb-f 10.0.0.3 after the drain, on "+c.moved) {
				t.Errorf("no egress check after the drain:\n%s", calls)
			}
		})
	}
}

// pod_answer, for "the old pod (by UID) is gone": a failed read is read
// again, and is never "gone" (it used to be: an empty uid read as gone).
func TestPodmodeClusterPodAnswer(t *testing.T) {
	script := podmodeHarness(t, "sleep() { :; }\n"+answersStub("pod_state"), []string{"pod_answer"},
		`echo "$(pod_answer sb-f u1) reads=$(wc -l < "$OUT/pod_state.n" | tr -d ' ')"`)
	for _, c := range []struct{ name, answers, want string }{
		{"failed reads, then gone", "error x\nerror y\ngone", "gone reads=3"},
		{"still there", "there Running - 0 - -", "there reads=1"},
		{"only failed reads", "error x", "error reads=10"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "pod_state", c.answers)
			if got := strings.TrimSpace(runPodmodeHarness(t, script, "OUT="+out)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// "The old pod (by UID) is gone before the new one runs" passes on gone
// only: reads that kept failing (error) prove nothing, so they FAIL it,
// as there does.
func TestPodmodeClusterOldPodGoneStep(t *testing.T) {
	script := podmodeHarness(t, `pod_answer() { echo "$STUB_ANSWER"; }`, []string{"old_pod_gone_step"},
		`old_pod_gone_step sb-f u1; echo "failed=$failed"`)
	for _, c := range []struct{ answer, want string }{
		{"gone", "PASS the old pod (by UID) is gone before the new one runs\nfailed=0\n"},
		{"error", "FAIL the old pod (by UID) is gone before the new one runs: the old pod: error\nfailed=1\n"},
		{"there", "FAIL the old pod (by UID) is gone before the new one runs: the old pod: there\nfailed=1\n"},
	} {
		t.Run(c.answer, func(t *testing.T) {
			if got := runPodmodeHarness(t, script, "STUB_ANSWER="+c.answer); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// A lost worker's unfenced sandbox pod is swept once the worker's
// AerolNode is gone: only gone passes. A read that keeps failing is not
// "deleted" (the m4p-1205b flaw), and the pod's last line is masked.
func TestPodmodeClusterSweepStep(t *testing.T) {
	script := podmodeHarness(t, `ns=aerolvm-system sns=aerolvm-sandboxes wa=w1 upod=sb-u uuid=u9
sleep() { :; }
k() {
  case "$*" in
    *"get aerolnode w1"*) [ -n "$STUB_NODE" ] ;;
    *"get pod sb-u -o wide"*) echo "NAME READY STATUS"; echo "sb-u 1/1 Running 10.0.0.9 node-111122223333" ;;
    *) echo "unexpected k $*" >&2; return 1 ;;
  esac
}
`+answersStub("pod_state"), []string{"sweep_step"},
		`sweep_step; echo "reads=$(cat "$OUT/pod_state.n" 2>/dev/null | wc -l | tr -d ' ') failed=$failed"`)
	const name = "once worker w1 has left the cluster, its unfenced sandbox's pod is deleted"
	const last = "; sb-u 1/1 Running 10.0.0.9 node-<account>\n"
	for _, c := range []struct{ name, node, answers, want string }{
		{"failed reads, then gone", "", "error x\nerror y\ngone", "PASS " + name + "\nreads=3 failed=0\n"},
		{"only failed reads", "", "error Unable to connect to the server", "FAIL " + name + ": the pod: error" + last + "reads=180 failed=1\n"},
		{"still there", "", "there Running - 0 - -", "FAIL " + name + ": the pod: there" + last + "reads=180 failed=1\n"},
		{"the worker has not left", "1", "gone", "FAIL " + name + ": the pod: not read" + last + "reads=0 failed=1\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "pod_state", c.answers)
			if got := runPodmodeHarness(t, script, "OUT="+out, "STUB_NODE="+c.node); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// The cross-worker check, from the first sandbox made: its own worker's
// proxy answers; every other worker's gateway times out, as a proxy,
// straight to its proxy port with no proxy, and DNS over TCP and UDP. A
// timeout is a PASS only when the other worker ran a sandbox pod, by any
// name, before and after; else NOT PROVEN. The count by name prefix is
// shown in each line, and decides nothing: with unique pod names (the
// product fix) it is 0, and a timeout must still PASS. An answer, a
// refusal too (run m4p-1205e), is a FAIL either way. It SKIPs only for a cause that
// FAILed above (no sandbox, one worker); a second worker with no address
// is a FAIL even behind another FAIL.
func TestPodmodeClusterCrossWorkerStep(t *testing.T) {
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
	if curlRC == "" {
		t.Fatal("podmode-cluster.sh has no curl_rc")
	}
	needTools(t, "python3")
	script := podmodeHarness(t, `first_id="$STUB_ID" first_ip=10.0.0.1 allowed_host=example.com failed="$STUB_FAILED" workers="$STUB_WORKERS"
run() {
  echo "run $1 $2" >> "$OUT/runs"
  echo "run $1" >> "$OUT/calls"
  case "$2" in
    *"-x http://10.0.0.1:15080"*) echo "code=200"; return 0 ;;
  esac
  # A probe that did not run: no answer, or the API's error.
  case "${STUB_NORUN:-}" in
    none) return 0 ;;
    error) echo "error: sandbox sb-1 is not running (111122223333)"; return 0 ;;
    nocurl) case "$2" in *nslookup*) ;; *) echo "sh: curl: not found"; echo "rc=127"; return 0 ;; esac ;;
  esac
  local dropped="curl: (28) Connection timed out after 8001 milliseconds"
  case "$2" in
    *nslookup*)
      if [ -n "${STUB_NO_NSLOOKUP:-}" ]; then echo no-nslookup
      elif [[ " $STUB_OPEN " == *" udp "* ]]; then echo "Server: 10.0.0.2"; echo "** server can't find example.com: REFUSED"; echo "rc=1"
      else echo ";; connection timed out; no servers could be reached"; echo; echo "rc=1"; fi ;;
    *"telnet://"*)
      if [[ " $STUB_OPEN " == *" dns "* ]]; then echo "connect=0.000301"; echo "rc=0"
      elif [[ " $STUB_OPEN " == *" dnsrefused "* ]]; then echo "curl: (7) Failed to connect to 10.0.0.2 port 53 after 1 ms: Could not connect to server"; echo "connect=0.000000"; echo "rc=7"
      elif [[ " $STUB_OPEN " == *" dnsidle "* ]]; then echo "curl: (28) Time-out"; echo "connect=0.000279"; echo "rc=28"
      else echo "$dropped"; echo "connect=0.000000"; echo "rc=28"; fi ;;
    *"--noproxy"*"15080/"*)
      if [[ " $STUB_OPEN " == *" direct "* ]]; then echo "code=400 connect=0.000250"; echo "rc=0"
      elif [[ " $STUB_OPEN " == *" directidle "* ]]; then echo "curl: (28) Operation timed out after 12002 milliseconds with 0 bytes received"; echo "code=000 connect=0.000095"; echo "rc=28"
      else echo "$dropped"; echo "code=000 connect=0.000000"; echo "rc=28"; fi ;;
    *"-x http://"*)
      if [[ " $STUB_OPEN " == *" proxylong "* ]]; then printf '%0195d' 0 | tr 0 x; echo 111122223333; echo "code=000 connect=0.000300"; echo "rc=56"
      elif [[ " $STUB_OPEN " == *" proxy "* ]]; then echo "curl: (56) CONNECT tunnel failed, response 403"; echo "code=000 connect=0.000412"; echo "rc=56"
      else echo "$dropped"; echo "code=000 connect=0.000000"; echo "rc=28"; fi ;;
    *) echo "unexpected run $2" ;;
  esac
}
sandbox_pods_on() {
  echo "peers $1 $2" >> "$OUT/calls"
  local n a
  n=$(( $(cat "$OUT/pn" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$OUT/pn"
  a="$(printf '%s' "${STUB_PEERS:-1 1}" | awk -F'|' -v n="$n" '{print $n}')"
  echo "${a:-1 1}"
}
pod_of_wait() { echo "sb-624d2bf6e4310c62 w1 u1"; }
policy_evidence() { echo "policy_evidence $1" >> "$OUT/calls"; }
`+curlRC, []string{"iso", "isolation_checks", "cross_worker_step"}, `cross_worker_step; echo "failed=$failed"`)
	const what = "a sandbox reaches its own worker's proxy, and no other worker's"
	const own = "PASS a sandbox reaches its own worker's proxy by address (10.0.0.1)\n"
	two := "w1 us-east-1a 10.0.0.1\nw2 us-east-1b 10.0.0.2"
	// The counts each line ends with: the other worker's sandbox pods by
	// its gateway policy's labels, then those by name prefix, read before
	// and after the checks.
	counts := func(w, all1, all2, pre1, pre2 string) string {
		return "sandbox pods on " + w + ": " + all1 + ", then " + all2 + "; peers by name prefix: " + pre1 + ", then " + pre2
	}
	// The four checks to worker w at ip, each line's verdict and, for a
	// FAIL, its reason.
	namesC := func(w, ip string, curls [3]string, udp, ctx string) [4]string {
		return [4]string{
			"sandbox sb-1 cannot use worker " + w + "'s gateway as its proxy (" + ip + ":15080; curl " + curls[0] + "; " + ctx + ")",
			"sandbox sb-1 cannot reach worker " + w + "'s proxy port straight, with no proxy (" + ip + ":15080; curl " + curls[1] + "; " + ctx + ")",
			"sandbox sb-1 cannot reach worker " + w + "'s DNS port over TCP (" + ip + ":53; curl " + curls[2] + "; " + ctx + ")",
			"sandbox sb-1 cannot reach worker " + w + "'s DNS port over UDP (" + ip + ":53; nslookup " + udp + "; " + ctx + ")",
		}
	}
	both := counts("w2", "1", "1", "1", "1")
	names := func(w, ip string, curls [3]string, udp string) [4]string {
		return namesC(w, ip, curls, udp, counts(w, "1", "1", "1", "1"))
	}
	shut := names("w2", "10.0.0.2", [3]string{"28", "28", "28"}, "timed out")
	shutC := func(ctx string) [4]string {
		return namesC("w2", "10.0.0.2", [3]string{"28", "28", "28"}, "timed out", ctx)
	}
	pass := func(n [4]string) string {
		return "PASS " + n[0] + "\nPASS " + n[1] + "\nPASS " + n[2] + "\nPASS " + n[3] + "\n"
	}
	const np = "worker w2 did not run a sandbox pod both before and after the check, so its gateway policy selected nothing, and a timeout proves nothing"
	// The names of the four lines of a probe that did not run: no exit
	// code to show.
	namesNR := func(w, ip, ctx string) [4]string {
		return [4]string{
			"sandbox sb-1 cannot use worker " + w + "'s gateway as its proxy (" + ip + ":15080; " + ctx + ")",
			"sandbox sb-1 cannot reach worker " + w + "'s proxy port straight, with no proxy (" + ip + ":15080; " + ctx + ")",
			"sandbox sb-1 cannot reach worker " + w + "'s DNS port over TCP (" + ip + ":53; " + ctx + ")",
			"sandbox sb-1 cannot reach worker " + w + "'s DNS port over UDP (" + ip + ":53; " + ctx + ")",
		}
	}
	none := counts("w2", "0", "0", "0", "0")
	notProven := func(n [4]string, why string) string {
		return "NOT PROVEN " + n[0] + ": " + why + "\nNOT PROVEN " + n[1] + ": " + why + "\nNOT PROVEN " + n[2] + ": " + why + "\nNOT PROVEN " + n[3] + ": " + why + "\n"
	}
	for _, c := range []struct {
		name, id, failed, workers, open, peers, noNslookup, norun, want string
		runs                                                            int
	}{
		{name: "no sandbox made above", failed: "1", workers: two, want: "SKIP " + what + ": no sandbox was made above\nfailed=1\n"},
		{name: "one worker", id: "sb-1", failed: "1", workers: "w1 us-east-1a 10.0.0.1", want: "SKIP " + what + ": no second worker (above)\nfailed=1\n"},
		{name: "no other worker has an address", id: "sb-1", failed: "1", workers: "w1 us-east-1a 10.0.0.1\nw2 us-east-1b",
			want: "FAIL " + what + ": no other worker has a pod address: w1 us-east-1a 10.0.0.1;w2 us-east-1b;\nfailed=1\n"},
		{name: "its own worker's gateway only", id: "sb-1", failed: "0", workers: two, want: own + pass(shut) + "failed=0\n", runs: 5},
		// The product fix gives each sandbox pod a name prefix of its own,
		// so none shares this one's: a sandbox there by any name is what
		// counts, and timeouts PASS.
		{name: "a sandbox on the other worker with another name prefix", id: "sb-1", failed: "0", workers: two, peers: "1 0|2 0",
			want: own + pass(shutC(counts("w2", "1", "2", "0", "0"))) + "failed=0\n", runs: 5},
		// Review of m4p-1205e: runs m4p-1205b and m4p-1205d passed with no
		// sandbox pod on the other worker, so its policy had nothing to
		// select. A timeout then is NOT PROVEN.
		{name: "no sandbox pod on the other worker", id: "sb-1", failed: "0", workers: two, peers: "0 0|0 0",
			want: own + notProven(shutC(none), np) + "failed=0\n", runs: 5},
		{name: "its sandbox pod went during the check", id: "sb-1", failed: "0", workers: two, peers: "1 1|0 0",
			want: own + notProven(shutC(counts("w2", "1", "0", "1", "0")), np) + "failed=0\n", runs: 5},
		{name: "the other worker's pods could not be read", id: "sb-1", failed: "0", workers: two, peers: "error Unable to connect to the server|1 1",
			want: own + notProven(shutC(counts("w2", "error Unable to connect to the server", "1", "-", "1")), np) + "failed=0\n", runs: 5},
		// Run m4p-1205e: the proxy refused (403, curl 56), and the DNS port
		// took a TCP connection. Both are answers: FAIL.
		{name: "m4p-1205e: the proxy refuses, DNS over TCP connects", id: "sb-1", failed: "0", workers: two, open: "proxy dns",
			want: own +
				"FAIL " + names("w2", "10.0.0.2", [3]string{"56", "28", "28"}, "")[0] + ": curl: (56) CONNECT tunnel failed, response 403 code=000 connect=0.000412 rc=56\n" +
				"PASS " + shut[1] + "\n" +
				"FAIL " + names("w2", "10.0.0.2", [3]string{"28", "28", "0"}, "")[2] + ": connect=0.000301 rc=0\n" +
				"PASS " + shut[3] + "\nfailed=1\n", runs: 5},
		// An answer is a FAIL even when nothing ran on the other worker.
		{name: "the proxy refuses, no sandbox pod there", id: "sb-1", failed: "0", workers: two, open: "proxy", peers: "0 0|0 0",
			want: own +
				"FAIL " + namesC("w2", "10.0.0.2", [3]string{"56", "28", "28"}, "", none)[0] + ": curl: (56) CONNECT tunnel failed, response 403 code=000 connect=0.000412 rc=56\n" +
				"NOT PROVEN " + shutC(none)[1] + ": " + np + "\n" +
				"NOT PROVEN " + shutC(none)[2] + ": " + np + "\n" +
				"NOT PROVEN " + shutC(none)[3] + ": " + np + "\nfailed=1\n", runs: 5},
		// An answer is masked before it is cut to 200 characters: cut
		// first, part of an account ID would stay.
		{name: "an answer that names the account", id: "sb-1", failed: "0", workers: two, open: "proxylong",
			want: own +
				"FAIL " + names("w2", "10.0.0.2", [3]string{"56", "28", "28"}, "")[0] + ": " + strings.Repeat("x", 195) + "<acco\n" +
				"PASS " + shut[1] + "\nPASS " + shut[2] + "\nPASS " + shut[3] + "\nfailed=1\n", runs: 5},
		{name: "the proxy port answers straight", id: "sb-1", failed: "0", workers: two, open: "direct",
			want: own + "PASS " + shut[0] + "\n" +
				"FAIL " + names("w2", "10.0.0.2", [3]string{"28", "0", "28"}, "")[1] + ": code=400 connect=0.000250 rc=0\n" +
				"PASS " + shut[2] + "\nPASS " + shut[3] + "\nfailed=1\n", runs: 5},
		// Review of #1633: a port that takes the connection and then says
		// nothing also ends in curl 28, after -m; only a connect that timed
		// out (connect=0.000000) is a drop. Taken, then idle, is a reach.
		{name: "DNS over TCP connects, then says nothing", id: "sb-1", failed: "0", workers: two, open: "dnsidle",
			want: own + "PASS " + shut[0] + "\nPASS " + shut[1] + "\n" +
				"FAIL " + shut[2] + ": curl: (28) Time-out connect=0.000279 rc=28\n" +
				"PASS " + shut[3] + "\nfailed=1\n", runs: 5},
		// A refused connect makes no connection either (connect=0.000000),
		// but the packets reached the pod and it answered: only exit 28
		// is a drop.
		{name: "the DNS port refuses", id: "sb-1", failed: "0", workers: two, open: "dnsrefused",
			want: own + "PASS " + shut[0] + "\nPASS " + shut[1] + "\n" +
				"FAIL " + names("w2", "10.0.0.2", [3]string{"28", "28", "7"}, "")[2] + ": curl: (7) Failed to connect to 10.0.0.2 port 53 after 1 ms: Could not connect to server connect=0.000000 rc=7\n" +
				"PASS " + shut[3] + "\nfailed=1\n", runs: 5},
		{name: "the proxy port connects straight, then says nothing", id: "sb-1", failed: "0", workers: two, open: "directidle",
			want: own + "PASS " + shut[0] + "\n" +
				"FAIL " + shut[1] + ": curl: (28) Operation timed out after 12002 milliseconds with 0 bytes received code=000 connect=0.000095 rc=28\n" +
				"PASS " + shut[2] + "\nPASS " + shut[3] + "\nfailed=1\n", runs: 5},
		// Review of #1633: an exec that failed printed nothing, and read
		// as a FAIL, like a leak. It is NOT PROVEN: the check did not run.
		{name: "no answer from the sandbox", id: "sb-1", failed: "0", workers: two, norun: "none",
			want: own + notProven(namesNR("w2", "10.0.0.2", both), "the check did not run: no answer from the sandbox") + "failed=0\n", runs: 5},
		{name: "the API's error", id: "sb-1", failed: "0", workers: two, norun: "error",
			want: own + notProven(namesNR("w2", "10.0.0.2", both), "the check did not run: error: sandbox sb-1 is not running (<account>)") + "failed=0\n", runs: 5},
		// A curl probe with an exit code but no connect time: curl did not
		// run (here, not found), so no connect could be judged.
		{name: "no curl in the sandbox", id: "sb-1", failed: "0", workers: two, norun: "nocurl",
			want: own + "NOT PROVEN " + namesNR("w2", "10.0.0.2", both)[0] + ": the check did not run: sh: curl: not found rc=127\n" +
				"NOT PROVEN " + namesNR("w2", "10.0.0.2", both)[1] + ": the check did not run: sh: curl: not found rc=127\n" +
				"NOT PROVEN " + namesNR("w2", "10.0.0.2", both)[2] + ": the check did not run: sh: curl: not found rc=127\n" +
				"PASS " + shut[3] + "\nfailed=0\n", runs: 5},
		{name: "DNS over UDP answers", id: "sb-1", failed: "0", workers: two, open: "udp",
			want: own + "PASS " + shut[0] + "\nPASS " + shut[1] + "\nPASS " + shut[2] + "\n" +
				"FAIL " + names("w2", "10.0.0.2", [3]string{}, "answered")[3] + ": Server: 10.0.0.2 ** server can't find example.com: REFUSED rc=1\nfailed=1\n", runs: 5},
		{name: "no nslookup in the image", id: "sb-1", failed: "0", workers: two, noNslookup: "1",
			want: own + "PASS " + shut[0] + "\nPASS " + shut[1] + "\nPASS " + shut[2] + "\n" +
				"NOT PROVEN sandbox sb-1 cannot reach worker w2's DNS port over UDP (10.0.0.2:53; " + both + "): the sandbox's image has no nslookup, so it was not tried\nfailed=0\n", runs: 5},
		{name: "every other worker", id: "sb-1", failed: "0", workers: two + "\nw3 us-east-1b 10.0.0.3",
			want: own + pass(shut) + pass(names("w3", "10.0.0.3", [3]string{"28", "28", "28"}, "timed out")) + "failed=0\n", runs: 9},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_ID="+c.id, "STUB_FAILED="+c.failed,
				"STUB_WORKERS="+c.workers, "STUB_OPEN="+c.open, "STUB_PEERS="+c.peers, "STUB_NO_NSLOOKUP="+c.noNslookup, "STUB_NORUN="+c.norun)
			if got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if n := strings.Count(calls, "run sb-1\n"); n != c.runs {
				t.Errorf("%d runs in the sandbox, want %d:\n%s", n, c.runs, calls)
			}
			if c.runs == 0 {
				return
			}
			// The peers are read before and after each worker's checks, for
			// the sandbox's own pod; the evidence is taken once, first.
			if !strings.HasPrefix(calls, "run sb-1\npolicy_evidence the first sandbox's check (sb-1 on 10.0.0.1)\npeers w2 sb-624d2bf6e4310c62\nrun sb-1\n") ||
				!strings.Contains(calls, "run sb-1\npeers w2 sb-624d2bf6e4310c62\n") {
				t.Errorf("not the evidence, the peers, the checks, the peers again:\n%s", calls)
			}
			// Straight means no proxy, for each port.
			runs := readLog(t, filepath.Join(out, "runs"))
			for _, w := range []string{"--noproxy '*' --connect-timeout 8 -m 12 -o /dev/null -w 'code=%{http_code} connect=%{time_connect}\\n' http://10.0.0.2:15080/", "-x http://10.0.0.2:15080 -o /dev/null -w 'code=%{http_code} connect=%{time_connect}\\n'",
				"--noproxy '*' --connect-timeout 8 -m 12 -w 'connect=%{time_connect}\\n' telnet://10.0.0.2:53 </dev/null", "nslookup example.com 10.0.0.2 2>&1"} {
				if !strings.Contains(runs, w) {
					t.Errorf("no run with %q:\n%s", w, runs)
				}
			}
		})
	}
}

// policies_in_force: the worker namespace's policies, read back for the
// cut-off verdict; an error (a Forbidden one names the IAM role, and with
// it the account) is masked before it reaches the output. Read as its
// caller reads it, through $(...): GNU cut ends its output with a newline
// and BSD cut does not, and $(...) drops either.
func TestPodmodeClusterPoliciesInForce(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `wns=aerolvm-workers partition=podcluster-partition cut_by="${STUB_CUT:-}"
k() {
  if [ -n "$STUB_ERR" ]; then echo "$STUB_ERR" >&2; return 1; fi
  case "$1" in
    get) printf '%s' 'podcluster-partition Admin in:Deny out:Deny; ' ;;
    *) printf '%s' 'aerolvm-worker-ingress ["Ingress"];  podcluster-partition ["Ingress","Egress"]; ' ;;
  esac
}`,
		[]string{"policies_in_force"}, `echo "$(policies_in_force || true)"`)
	for _, c := range []struct{ name, cut, err, want string }{
		{"read back", "NetworkPolicy", "", `aerolvm-worker-ingress ["Ingress"]; podcluster-partition ["Ingress","Egress"]; ` + "\n"},
		{"the cluster policy first", "ClusterNetworkPolicy", "", `podcluster-partition Admin in:Deny out:Deny; aerolvm-worker-ingress ["Ingress"]; podcluster-partition ["Ingress","Egress"]; ` + "\n"},
		{"forbidden", "NetworkPolicy", `Error from server (Forbidden): networkpolicies is forbidden: User "arn:aws:sts::111122223333:assumed-role/itest/x" cannot list`,
			`Error from server (Forbidden): networkpolicies is forbidden: User "arn:aws:sts::<account>:assumed-role/itest/x" cannot list` + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := runPodmodeHarness(t, script, "STUB_CUT="+c.cut, "STUB_ERR="+c.err); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// aerolNodesJSON is kubectl's list of AerolNodes, on one line, as read at
// base: a server (the workers' wait reads only workers) and a worker for
// each "name zone state reason", its status written 40 s before. A worker
// with a reason has the MachineGone condition, true for 300 s, and one
// that is not true (not printed).
func aerolNodesJSON(t *testing.T, base time.Time, workers ...[4]string) string {
	t.Helper()
	items := []any{map[string]any{
		"metadata": map[string]any{"name": "aerolvm-server-0"},
		"spec":     map[string]any{"role": "server", "zone": "us-east-1a"},
		"status":   map[string]any{"state": "Serving"},
	}}
	for _, w := range workers {
		st := map[string]any{"state": w[2], "podName": w[0], "lastUpdated": ago(base, 40)}
		if w[3] != "" {
			st["reason"] = w[3]
			st["conditions"] = []any{
				map[string]any{"type": "MachineGone", "status": "True", "lastTransitionTime": ago(base, 300)},
				map[string]any{"type": "Draining", "status": "False", "lastTransitionTime": ago(base, 10)},
			}
		}
		items = append(items, map[string]any{
			"metadata": map[string]any{"name": w[0]},
			"spec":     map[string]any{"role": "worker", "zone": w[1]},
			"status":   st,
		})
	}
	return oneLineJSON(t, map[string]any{"items": items})
}

// workerPod is one pod of the worker namespace, for workerPodsJSON. A pod
// whose agent waits (waiting set) is not ready, for 60 s; one whose agent
// runs is ready, for 120 s.
type workerPod struct {
	name, ip, node, waiting string
	restarts                int
}

// workerPodsJSON is kubectl's list of the worker namespace's pods, on one
// line, as read at base.
func workerPodsJSON(t *testing.T, base time.Time, pods ...workerPod) string {
	t.Helper()
	items := []any{}
	for _, p := range pods {
		agent := map[string]any{"name": "agent", "ready": true, "restartCount": p.restarts, "state": map[string]any{"running": map[string]any{}}}
		ready := map[string]any{"type": "Ready", "status": "True", "lastTransitionTime": ago(base, 120)}
		if p.waiting != "" {
			agent["ready"] = false
			agent["state"] = map[string]any{"waiting": map[string]any{"reason": p.waiting}}
			ready = map[string]any{"type": "Ready", "status": "False", "lastTransitionTime": ago(base, 60)}
		}
		items = append(items, map[string]any{
			"metadata": map[string]any{"name": p.name},
			"spec":     map[string]any{"nodeName": p.node},
			"status": map[string]any{
				"phase": "Running", "podIP": p.ip,
				"containerStatuses": []any{agent, map[string]any{"name": "egress", "ready": true, "restartCount": 0}},
				"conditions":        []any{map[string]any{"type": "PodScheduled", "status": "True"}, ready},
			},
		})
	}
	return oneLineJSON(t, map[string]any{"items": items})
}

// ago is the API's time s seconds before base.
func ago(base time.Time, s int) string {
	return base.Add(-time.Duration(s) * time.Second).UTC().Format(time.RFC3339)
}

func oneLineJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The install's wait for two or more workers Serving in two or more zones
// (workers_step). Run m4p-1205c read them once, with no wait, at the end
// of N1's load, and gave a FAIL with one Serving worker and no word on the
// other. It reads every 5 s, for up to 5 minutes, each kubectl call bounded
// by --request-timeout; a failed read is counted and the wait goes on. A
// PASS keeps every worker's record as one evidence line. A FAIL says how
// many reads worked, what the last failed one said, and every worker's
// state, reason, conditions and pod (from the last read that worked),
// masked. The clock moves 5 s at each read: read k is 5(k-1) s after the
// first.
func TestPodmodeClusterWorkersStep(t *testing.T) {
	needTools(t, "python3")
	base := time.UnixMilli(1764910000000)
	script := podmodeHarness(t, `ns=aerolvm-system wns=aerolvm-workers TMPDIR="$OUT"
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; echo $((n + 1)) > "$OUT/clock"; echo $((1764910000000 + n * 5000)); }
sleep() { echo "sleep $*" >> "$OUT/sleeps"; }
k() {
  echo "k $*" >> "$OUT/calls"
  case "$*" in
    "-n aerolvm-workers get pods -o json --request-timeout=10s") cat "$OUT/pods"; return ;;
    "-n aerolvm-system get aerolnodes -o json --request-timeout=10s") ;;
    *) echo "an unexpected call: $*" >&2; return 1 ;;
  esac
  echo x >> "$OUT/nodes.n"
  local n a
  n=$(wc -l < "$OUT/nodes.n")
  a="$(sed -n "${n}p" "$OUT/nodes.answers")"
  [ -n "$a" ] || a="$(tail -n 1 "$OUT/nodes.answers")"
  case "$a" in ERR*) echo "${a#ERR }" >&2; return 1 ;; esac
  printf '%s\n' "$a"
}`, []string{"workers_read", "wait_workers", "workers_step"},
		`workers_step; echo "failed=$failed reads=$worker_tries"; printf 'workers=[%s]\n' "$workers"`)
	const (
		a, b        = "aerolvm-general-f72im", "aerolvm-general-kert6"
		unreachable = "ERR Unable to connect to the server: arn:aws:eks:us-east-1:111122223333:cluster/m4p-1205c"
		masked      = "Unable to connect to the server: arn:aws:eks:us-east-1:<account>:cluster/m4p-1205c"
	)
	healthy := workerPodsJSON(t, base, workerPod{name: a, ip: "10.80.3.81", node: "ip-10-80-3-9"}, workerPod{name: b, ip: "10.80.6.20", node: "ip-10-80-6-2"})
	crashing := workerPodsJSON(t, base, workerPod{name: a, ip: "10.80.3.81", node: "ip-10-80-3-9"},
		workerPod{name: b, ip: "10.80.6.20", node: "ip-10-80-6-2", waiting: "CrashLoopBackOff", restarts: 3})
	joining := aerolNodesJSON(t, base, [4]string{a, "us-east-1a", "Serving", ""}, [4]string{b, "us-east-1b", "Joining", "gossip: not a member yet"})
	serving := aerolNodesJSON(t, base, [4]string{a, "us-east-1a", "Serving", ""}, [4]string{b, "us-east-1b", "Serving", ""},
		[4]string{"aerolvm-general-zz9x1", "us-east-1c", "Pending", ""})
	oneZone := aerolNodesJSON(t, base, [4]string{a, "us-east-1a", "Serving", ""}, [4]string{b, "us-east-1a", "Serving", ""})
	// A reason may hold an ARN, and with it the account.
	const arn = "the machine arn:aws:ec2:us-east-1:111122223333:instance/i-0abc is gone"
	const arnMasked = "the machine arn:aws:ec2:us-east-1:<account>:instance/i-0abc is gone"
	// The account ID across the error's 200-character cut: masked first,
	// the cut leaves "<acco"; cut first, it would leave 5 of its digits,
	// too few for the mask to see.
	across := strings.Repeat("x", 195) + "111122223333 more"
	// The same across the reason's 100-character cut (review of #1623: the
	// reason was cut before the mask, and 5 digits showed).
	reasonAcross := aerolNodesJSON(t, base, [4]string{a, "us-east-1a", "Serving", ""},
		[4]string{b, "us-east-1b", "Serving", strings.Repeat("x", 95) + "111122223333 more"})
	// Spaces squeezed after the read: an account ID past the error's first
	// 300 bytes comes inside the 200-character cut. Read whole and masked
	// first, it is masked; cut to 300 bytes first, 5 digits showed.
	squeezed := "ERR start" + strings.Repeat(" ", 290) + "111122223333 end"
	servingARN := aerolNodesJSON(t, base, [4]string{a, "us-east-1a", "Serving", ""}, [4]string{b, "us-east-1b", "Serving", arn})
	joiningARN := aerolNodesJSON(t, base, [4]string{a, "us-east-1a", "Serving", ""}, [4]string{b, "us-east-1b", "Joining", arn})
	// Each worker's record, at read 1 (0 s), 3 (10 s) and 60 (295 s).
	aAt := func(s int) string {
		return a + " (us-east-1a): Serving, status written " + itoa(40+s) + " s ago; pod Running, 2/2 ready, 0 restarts, ready for " + itoa(120+s) + " s, on ip-10-80-3-9"
	}
	bJoining := func(s int) string {
		return b + " (us-east-1b): Joining (gossip: not a member yet), status written " + itoa(40+s) + " s ago, MachineGone for " + itoa(300+s) +
			" s; pod Running, 1/2 ready, 3 restarts, agent CrashLoopBackOff, not ready for " + itoa(60+s) + " s, on ip-10-80-6-2"
	}
	const aServing = a + " us-east-1a 10.80.3.81"
	for _, c := range []struct {
		name, nodes, pods string
		want              []string
		reads, podReads   int
	}{
		{"Serving on the 3rd read", joining + "\n" + unreachable + "\n" + serving, healthy, []string{
			"PASS two or more workers Serving, in 2 zones, after 10 s\n   workers: " + aAt(10) + "; " +
				b + " (us-east-1b): Serving, status written 50 s ago; pod Running, 2/2 ready, 0 restarts, ready for 130 s, on ip-10-80-6-2; " +
				"aerolvm-general-zz9x1 (us-east-1c): Pending, status written 50 s ago; no pod\n" +
				"failed=0 reads=3\nworkers=[" + aServing + "\n" + b + " us-east-1b 10.80.6.20]\n"}, 3, 2},
		{"never: one Serving, one Joining with its agent crashing", joining, crashing, []string{
			"FAIL two or more workers Serving, in 1 zones, after 300 s: 1 Serving (" + aServing + "), 60 of 60 reads worked; every worker: " +
				aAt(295) + "; " + bJoining(295) + "\nfailed=1 reads=60\nworkers=[" + aServing + "]\n"}, 60, 60},
		{"never: two Serving, in one zone", oneZone, healthy, []string{
			"FAIL two or more workers Serving, in 1 zones, after 300 s: 2 Serving (" + aServing + "; " + b + " us-east-1a 10.80.6.20), 60 of 60 reads worked; every worker: " + aAt(295) + "; "}, 60, 60},
		// The record kept is the last read that worked.
		{"one read, then only failed reads", joining + "\n" + unreachable, crashing, []string{
			"FAIL two or more workers Serving, in 1 zones, after 300 s: 1 Serving (" + aServing + "), 1 of 60 reads worked; the last read failed: " + masked +
				"; every worker: " + aAt(0) + "; " + bJoining(0) + "\nfailed=1 reads=60\nworkers=[" + aServing + "]\n"}, 60, 1},
		{"no read works", unreachable, healthy, []string{
			"FAIL two or more workers Serving, in 0 zones, after 300 s: 0 Serving, 0 of 60 reads worked; the last read failed: " + masked +
				"; every worker: none read\nfailed=1 reads=60\nworkers=[]\n"}, 60, 0},
		{"the pods' read fails", joining, "", []string{
			"FAIL two or more workers Serving, in 0 zones, after 300 s: 0 Serving, 0 of 60 reads worked; the last read failed: cat: ", "; every worker: none read\nfailed=1 reads=60\n"}, 60, 60},
		{"not JSON", "<html>", healthy, []string{
			"FAIL two or more workers Serving, in 0 zones, after 300 s: 0 Serving, 0 of 60 reads worked; the last read failed: the answer was not JSON; every worker: none read\n"}, 60, 60},
		{"the account ID across the cut of the error", "ERR " + across, healthy, []string{
			"the last read failed: " + strings.Repeat("x", 195) + "<acco; every worker: none read\n"}, 60, 0},
		{"the account ID past 300 bytes of the error, its spaces squeezed", squeezed, healthy, []string{
			"the last read failed: start <account> end; every worker: none read\n"}, 60, 0},
		{"the account ID across the cut of a reason", reasonAcross, healthy, []string{
			"PASS two or more workers Serving, in 2 zones, after 0 s\n   workers: " + aAt(0) + "; " + b + " (us-east-1b): Serving (" + strings.Repeat("x", 95) +
				"<acco), status written 40 s ago, MachineGone for 300 s; pod Running, 2/2 ready, 0 restarts, ready for 120 s, on ip-10-80-6-2\nfailed=0 reads=1\n"}, 1, 1},
		{"Serving at once, a reason naming the account", servingARN, healthy, []string{
			"PASS two or more workers Serving, in 2 zones, after 0 s\n   workers: " + aAt(0) + "; " + b + " (us-east-1b): Serving (" + arnMasked +
				"), status written 40 s ago, MachineGone for 300 s; pod Running, 2/2 ready, 0 restarts, ready for 120 s, on ip-10-80-6-2\nfailed=0 reads=1\n"}, 1, 1},
		{"never, a reason naming the account", joiningARN, healthy, []string{
			"FAIL two or more workers Serving, in 1 zones, after 300 s: 1 Serving (" + aServing + "), 60 of 60 reads worked; every worker: " + aAt(295) +
				"; " + b + " (us-east-1b): Joining (" + arnMasked + "), status written 335 s ago,"}, 60, 60},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "nodes", c.nodes)
			if c.pods != "" {
				if err := os.WriteFile(filepath.Join(out, "pods"), []byte(c.pods+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got := runPodmodeHarness(t, script, "OUT="+out)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "11112") {
				t.Errorf("the account ID, or part of it, shows:\n%s", got)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if n := strings.Count(calls, "get aerolnodes -o json --request-timeout=10s\n"); n != c.reads {
				t.Errorf("%d reads of the AerolNodes, want %d:\n%s", n, c.reads, calls)
			}
			if n := strings.Count(calls, "get pods -o json --request-timeout=10s\n"); n != c.podReads {
				t.Errorf("%d reads of the worker pods, want %d:\n%s", n, c.podReads, calls)
			}
			if n := strings.Count(calls, "\n"); n != c.reads+c.podReads {
				t.Errorf("%d kubectl calls, want only those reads:\n%s", n, calls)
			}
			left, err := filepath.Glob(filepath.Join(out, "podmode-workers.*"))
			if err != nil || len(left) != 0 {
				t.Errorf("temporary files left: %v %v", left, err)
			}
			// 5 s between reads, and none after the last.
			if sleeps := readLog(t, filepath.Join(out, "sleeps")); sleeps != strings.Repeat("sleep 5\n", c.reads-1) {
				t.Errorf("sleeps:\n%s\nwant %d of 5 s", sleeps, c.reads-1)
			}
		})
	}
}

// How the fenced sandbox's pod on the cut-off worker ended. Nothing but
// its lease may end it there: exit 75 with an "aerolvm:" message, never
// seen running past the bound, is a PASS; the lease's end seen only past
// the bound, still running past it, another end, or no read that worked is
// a FAIL. The bound counts from when the worker was seen cut off, not from
// the cut, and the line gives both times (review of #1623: a cut seen late
// was a false FAIL). A worker taking the sandbox over that asked for its
// delete while it still ran, or removed it with no lease end, is a FAIL,
// even when its lease ended it after that (the leader waits out the lease
// first; review of #1623: that was a false PASS). A lease end after
// anyone else's delete is a PASS that names who asked. A sweep, or a
// delete no log line names, with no lease end, is NOT PROVEN. NOT PROVEN
// never sets failed.
func TestPodmodeClusterCutLeaseVerdict(t *testing.T) {
	script := podmodeHarness(t, "pw=aerolvm-general-kert6", []string{"lease_end", "cut_lease_name", "cut_lease_verdict"},
		`cut_lease_verdict "$@"; echo "failed=$failed"`)
	const (
		name     = "the fenced sandbox's pod on cut-off worker aerolvm-general-kert6 ends by its lease"
		lease    = "75 aerolvm: the worker's lease ran out"
		takeover = "worker aerolvm-general-sfjbr taking the sandbox over"
		sweep    = "the operator sweeping aerolvm-general-kert6's pods"
		within   = name + ", within 45 s of being seen cut off"
		// The worker seen cut off at once (0 s), and at 60 s.
		at0  = "cut at 0 s, seen cut off at 0 s, so the lease must end it by 45 s; "
		at60 = "cut at 0 s, seen cut off at 60 s, so the lease must end it by 105 s; "
	)
	for _, c := range []struct {
		name string
		args []string // ended at alive del gone errs who cs bound
		want string
	}{
		{"its lease", []string{lease, "20", "18", "", "", "0", "", "0", "45"},
			"PASS " + within + " (exit " + lease + "; " + at0 + "last read 20 s after the cut, last seen running at 18, delete asked at none seen, gone at not seen, 0 failed reads)\nfailed=0\n"},
		{"its lease, at the first read", []string{lease, "9", "", "", "", "2", "", "0", "45"},
			"PASS " + within + " (exit " + lease + "; " + at0 + "last read 9 s after the cut, last seen running at none, delete asked at none seen, gone at not seen, 2 failed reads)\nfailed=0\n"},
		{"its lease, last seen running at the bound", []string{lease, "47", "45", "", "", "0", "", "0", "45"},
			"PASS " + within + " (exit " + lease + "; " + at0 + "last read 47 s after the cut, last seen running at 45, delete asked at none seen, gone at not seen, 0 failed reads)\nfailed=0\n"},
		// Seen cut off 60 s after the cut: the lease has until 105 s.
		{"its lease, the cut seen late", []string{lease, "100", "98", "", "", "0", "", "60", "45"},
			"PASS " + within + " (exit " + lease + "; " + at60 + "last read 100 s after the cut, last seen running at 98, delete asked at none seen, gone at not seen, 0 failed reads)\nfailed=0\n"},
		{"its lease, the cut seen late, but it ran past the bound", []string{lease, "108", "106", "", "", "0", "", "60", "45"},
			"FAIL " + within + ": it ended by its lease, but ran past 105 s: exit " + lease + "; " + at60 + "last read 108 s after the cut, last seen running at 106, delete asked at none seen, gone at not seen, 0 failed reads\nfailed=1\n"},
		{"its lease, but it ran past the bound", []string{lease, "48", "46", "", "", "0", "", "0", "45"},
			"FAIL " + within + ": it ended by its lease, but ran past 45 s: exit " + lease + "; " + at0 + "last read 48 s after the cut, last seen running at 46, delete asked at none seen, gone at not seen, 0 failed reads\nfailed=1\n"},
		{"still running past the bound", []string{"", "46", "46", "", "", "1", "", "0", "45"},
			"FAIL " + within + ": no end seen: it was running 46 s after the cut; " + at0 + "last read 46 s after the cut, last seen running at 46, delete asked at none seen, gone at not seen, 1 failed reads\nfailed=1\n"},
		// Asked to delete it at 36 s, it still ran at 38 s: the takeover
		// came before the lease's end.
		{"its lease, after a takeover's delete", []string{lease, "40", "38", "36", "", "0", takeover, "0", "45"},
			"FAIL " + within + ": " + takeover + " asked to delete it while it still ran (delete asked at 36, then exit " + lease + "): its lease should have ended it first; " + at0 +
				"last read 40 s after the cut, last seen running at 38, delete asked at 36, gone at not seen, 0 failed reads\nfailed=1\n"},
		// The delete first seen in the read that found the lease's end: it
		// was never seen running with the delete asked.
		{"its lease, a takeover's delete seen with it", []string{lease, "40", "38", "40", "", "0", takeover, "0", "45"},
			"PASS " + within + " (exit " + lease + "; " + at0 + "last read 40 s after the cut, last seen running at 38, delete asked at 40, gone at not seen, 0 failed reads; the delete asked by " + takeover + ")\nfailed=0\n"},
		{"its lease, after the operator's delete", []string{lease, "40", "38", "36", "", "0", sweep, "0", "45"},
			"PASS " + within + " (exit " + lease + "; " + at0 + "last read 40 s after the cut, last seen running at 38, delete asked at 36, gone at not seen, 0 failed reads; the delete asked by " + sweep + ")\nfailed=0\n"},
		{"its lease, after a delete no log line names", []string{lease, "40", "38", "36", "", "0", "", "0", "45"},
			"PASS " + within + " (exit " + lease + "; " + at0 + "last read 40 s after the cut, last seen running at 38, delete asked at 36, gone at not seen, 0 failed reads; the delete asked by no log line names it)\nfailed=0\n"},
		{"swept", []string{"", "4", "2", "", "4", "0", sweep, "0", "45"},
			"NOT PROVEN " + name + ": it was removed at once, gone 4 s after the cut, never seen being deleted or ending (asked by " + sweep + "); " + at0 + "last read 4 s after the cut, last seen running at 2, delete asked at none seen, gone at 4, 0 failed reads\nfailed=0\n"},
		{"deleted, by no one a log line names", []string{"143 -", "12", "10", "10", "", "0", "", "0", "45"},
			"NOT PROVEN " + name + ": it was deleted first, 10 s after the cut (asked by no log line names it), then exit 143 -; " + at0 + "last read 12 s after the cut, last seen running at 10, delete asked at 10, gone at not seen, 0 failed reads\nfailed=0\n"},
		{"deleted, and still there at the bound", []string{"", "46", "46", "40", "", "0", "", "0", "45"},
			"NOT PROVEN " + name + ": it was deleted first, 40 s after the cut (asked by no log line names it), then still there;"},
		{"a takeover had to stop it", []string{"143 -", "36", "34", "34", "", "0", takeover, "0", "45"},
			"FAIL " + within + ": " + takeover + " asked to delete it while it still ran (delete asked at 34, then exit 143 -): its lease should have ended it first; " + at0 +
				"last read 36 s after the cut, last seen running at 34, delete asked at 34, gone at not seen, 0 failed reads\nfailed=1\n"},
		// No lease end at all: the takeover stopped it, whenever it ran.
		{"a takeover's delete seen with another end", []string{"143 -", "36", "34", "36", "", "0", takeover, "0", "45"},
			"FAIL " + within + ": " + takeover + " asked to delete it while it still ran (delete asked at 36, then exit 143 -)"},
		{"a takeover removed it at once", []string{"", "36", "34", "", "36", "0", takeover, "0", "45"},
			"FAIL " + within + ": " + takeover + " asked to delete it while it still ran (delete asked at none seen, then gone): its lease should have ended it first"},
		{"another end", []string{"1 -", "14", "12", "", "", "0", "", "0", "45"},
			"FAIL " + within + ": it ended another way: exit 1 -; " + at0 + "last read 14 s after the cut"},
		// The sandbox's own command may exit 75: only toolboxd's message
		// says the lease ended it.
		{"exit 75 with no aerolvm: message", []string{"75 -", "14", "12", "", "", "0", "", "0", "45"},
			"FAIL " + within + ": it ended another way: exit 75 -; " + at0 + "last read 14 s after the cut"},
		{"only failed reads", []string{"", "46", "", "", "", "92", "", "0", "45"},
			"FAIL " + within + ": no read of it worked; " + at0 + "last read 46 s after the cut, last seen running at none, delete asked at none seen, gone at not seen, 92 failed reads\nfailed=1\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command("bash", append([]string{script}, c.args...)...)
			cmd.Env = m4Environ()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if !strings.Contains(string(out), c.want) {
				t.Errorf("got:\n%s\nwant:\n%s", out, c.want)
			}
			if strings.HasPrefix(c.want, "FAIL") != strings.Contains(string(out), "failed=1") {
				t.Errorf("failed is set where it should not be, or not set:\n%s", out)
			}
		})
	}
}

// cut_lease_step, the lease check on the cut-off worker, with
// watch_old_pod and the verdict as they are: the old pod is read until
// its end, or the first read past the lease and 30 s after the worker was
// seen cut off; who asked is read whenever a delete or a removal was seen
// (review of #1623); then the sandbox may be made again until 90 s after
// the worker was seen cut off, a deadline on the clock that
// watch_recreate keeps (its own test), and if it is, that is on another
// worker, never beside its old pod. The clock moves STUB_STEP ms at each
// read of it; the worker was seen cut off STUB_SEEN_MS after the cut
// (4 s, unless a case says).
func TestPodmodeClusterCutLeaseStep(t *testing.T) {
	script := podmodeHarness(t, `pw=aerolvm-general-kert6 cfid=sb-cf cfpod=sb-cf cfuid=u-cf cflease="$STUB_LEASE"
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; n=$((n + 1)); echo "$n" > "$OUT/clock"; echo $((n * STUB_STEP)); }
sleep() { :; }
who_deleted() { echo "who_deleted $1 $2" >> "$OUT/calls"; printf '%s' "$STUB_WHO"; }
watch_recreate() { echo "watch_recreate $1 $2 $3 $4" >> "$OUT/calls"; new_owner="$STUB_NEW_OWNER" new_uid="$STUB_NEW_UID" overlap="$STUB_OVERLAP"; }
mates_read() { local n=0; [ -f "$OUT/calls" ] && n="$(grep -c watch_recreate "$OUT/calls")"; echo "mates_read $1 $n" >> "$OUT/mates"; }
`+answersStub("pod_state"), []string{"lease_end", "cut_lease_name", "cut_lease_verdict", "watch_old_pod", "watch_lease", "cut_lease_step"},
		`cut_lease_step 0 "$STUB_SEEN_MS"; echo "failed=$failed"`)
	const (
		name     = "the fenced sandbox's pod on cut-off worker aerolvm-general-kert6 ends by its lease"
		within   = name + ", within 45 s of being seen cut off"
		at4      = "cut at 0 s, seen cut off at 4 s, so the lease must end it by 49 s; "
		running  = "there Running - 0 - -\n"
		deleting = "there Running 2026-12-06T01:50:00Z 0 - -\n"
		ended    = "there Failed - 0 75 aerolvm: the worker's lease ran out"
		sfjbr    = "aerolvm-general-sfjbr"
		takeover = "worker " + sfjbr + " taking the sandbox over"
		sweep    = "the operator sweeping aerolvm-general-kert6's pods"
		again    = "PASS the fenced sandbox is made again on worker " + sfjbr + ", "
		// The worker seen cut off 4 s after the cut: until 94 s.
		recreate = "watch_recreate sb-cf u-cf 240 94000\n"
		asked    = "who_deleted sb-cf aerolvm-general-kert6\n"
	)
	// Ended at the 10th read, 20 s after the cut, last seen running at 18.
	byLease := strings.Repeat(running, 9) + ended
	const passed = "PASS " + within + " (exit 75 aerolvm: the worker's lease ran out; " + at4 + "last read 20 s after the cut, last seen running at 18, delete asked at none seen, gone at not seen, 0 failed reads)\n"
	// A delete seen at the 6th read (12 s), then the lease's end at the 7th.
	deletedThenLease := strings.Repeat(running, 5) + deleting + "there Failed 2026-12-06T01:50:00Z 0 75 aerolvm: the worker's lease ran out"
	const deletedRec = "last read 14 s after the cut, last seen running at 12, delete asked at 12, gone at not seen, 0 failed reads"
	for _, c := range []struct {
		name, lease, step, seenMS, answers, who, newOwner, overlap, want, calls string
	}{
		{"ended by its lease, made again elsewhere", "15000", "2000", "", byLease, "", sfjbr, "0",
			passed + again + "22 s after the cut, never beside its old pod\nfailed=0\n", recreate},
		{"ended by its lease, made again beside its old pod", "15000", "2000", "", byLease, "", sfjbr, "1",
			passed + "FAIL the fenced sandbox is made again on worker " + sfjbr + ", 22 s after the cut, never beside its old pod: owner " + sfjbr + " uid u-new overlap 1\nfailed=1\n", recreate},
		{"ended by its lease, made again on the cut-off worker", "15000", "2000", "", byLease, "", "aerolvm-general-kert6", "0",
			passed + "FAIL the fenced sandbox is made again on worker aerolvm-general-kert6, 22 s after the cut, never beside its old pod: owner aerolvm-general-kert6 uid u-new overlap 0\nfailed=1\n", recreate},
		{"ended by its lease, not made again", "15000", "2000", "", byLease, "", "", "0",
			passed + "   the fenced sandbox was not made again within 22 s of the cut\nfailed=0\n", recreate},
		// Seen cut off 60 s after the cut, so the lease has until 105 s: its
		// end at the 50th read (100 s) is a PASS, and the wait for the
		// sandbox to be made again runs until 150 s.
		{"the cut seen late, then its lease", "15000", "2000", "60000", strings.Repeat(running, 49) + ended, "", "", "0",
			"PASS " + within + " (exit 75 aerolvm: the worker's lease ran out; cut at 0 s, seen cut off at 60 s, so the lease must end it by 105 s; last read 100 s after the cut, last seen running at 98, delete asked at none seen, gone at not seen, 0 failed reads)\n" +
				"   the fenced sandbox was not made again within 102 s of the cut\nfailed=0\n", "watch_recreate sb-cf u-cf 240 150000\n"},
		// A worker taking the sandbox over asked to delete it while it ran:
		// a FAIL, though its lease ended it after (review of #1623).
		{"a takeover's delete, then its lease", "15000", "2000", "", deletedThenLease, takeover, "", "0",
			"FAIL " + within + ": " + takeover + " asked to delete it while it still ran (delete asked at 12, then exit 75 aerolvm: the worker's lease ran out): its lease should have ended it first; " + at4 + deletedRec + "\n" +
				"   the fenced sandbox was not made again within 16 s of the cut\nfailed=1\n", asked + recreate},
		// Anyone else's delete, then the lease's end: the lease ended it.
		{"the operator's delete, then its lease", "15000", "2000", "", deletedThenLease, sweep, "", "0",
			"PASS " + within + " (exit 75 aerolvm: the worker's lease ran out; " + at4 + deletedRec + "; the delete asked by " + sweep + ")\n" +
				"   the fenced sandbox was not made again within 16 s of the cut\nfailed=0\n", asked + recreate},
		// Read past 4 + 15 + 30 s: the 25th read, 50 s after the cut.
		{"still running past the bound", "15000", "2000", "", running, "", "", "0",
			"FAIL " + within + ": no end seen: it was running 50 s after the cut; " + at4 + "last read 50 s after the cut, last seen running at 50, delete asked at none seen, gone at not seen, 0 failed reads\n" +
				"   the fenced sandbox was not made again within 52 s of the cut\nfailed=1\n", recreate},
		{"a longer lease, a longer bound", "20000", "2000", "", running, "", "", "0",
			"FAIL " + name + ", within 50 s of being seen cut off: no end seen: it was running 56 s after the cut; cut at 0 s, seen cut off at 4 s, so the lease must end it by 54 s;", recreate},
		{"swept", "15000", "2000", "", running + "gone", sweep, sfjbr, "0",
			"NOT PROVEN " + name + ": it was removed at once, gone 4 s after the cut, never seen being deleted or ending (asked by " + sweep + "); " + at4 + "last read 4 s after the cut, last seen running at 2, delete asked at none seen, gone at 4, 0 failed reads\n" +
				again + "6 s after the cut, never beside its old pod\nfailed=0\n", asked + recreate},
		{"a takeover had to stop it", "15000", "2000", "", strings.Repeat(running, 16) + deleting + "there Failed 2026-12-06T01:50:00Z 0 143 -", takeover, sfjbr, "0",
			"FAIL " + within + ": " + takeover + " asked to delete it while it still ran (delete asked at 34, then exit 143 -): its lease should have ended it first; " + at4 + "last read 36 s after the cut, last seen running at 34, delete asked at 34, gone at not seen, 0 failed reads\n" +
				again + "38 s after the cut, never beside its old pod\nfailed=1\n", asked + recreate},
		// Reads that take 31 s each: the first read past the bound ends the
		// watch.
		{"slow reads", "15000", "31000", "", running, "", "", "0",
			"FAIL " + within + ": no end seen: it was running 62 s after the cut; " + at4 + "last read 62 s after the cut, last seen running at 62, delete asked at none seen, gone at not seen, 0 failed reads\n" +
				"   the fenced sandbox was not made again within 93 s of the cut\nfailed=1\n", recreate},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			// An empty last line would be read as a failed read.
			writeAnswers(t, out, "pod_state", strings.TrimSuffix(c.answers, "\n"))
			newUID := ""
			if c.newOwner != "" {
				newUID = "u-new"
			}
			seenMS := c.seenMS
			if seenMS == "" {
				seenMS = "4000"
			}
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_LEASE="+c.lease, "STUB_STEP="+c.step, "STUB_SEEN_MS="+seenMS, "STUB_WHO="+c.who,
				"STUB_NEW_OWNER="+c.newOwner, "STUB_NEW_UID="+newUID, "STUB_OVERLAP="+c.overlap)
			if !strings.Contains(got, c.want) {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			if calls := readLog(t, filepath.Join(out, "calls")); calls != c.calls {
				t.Errorf("calls:\n%s\nwant:\n%s", calls, c.calls)
			}
			// The other workers are read while this step takes the 90 s, from
			// the cut's time: once after the lease's verdict, before the wait
			// to be made again (0 waits so far), and once after it (1). Run
			// m4p-1205f read them once in all, 20 s after the cut.
			if m := readLog(t, filepath.Join(out, "mates")); m != "mates_read 0 0\nmates_read 0 1\n" {
				t.Errorf("the other workers' reads:\n%s\nwant one before the wait to be made again and one after it", m)
			}
		})
	}
}

// watch_recreate, shared by the failover and the cut-off worker's lease
// check: it reads the sandbox's pod until one with another UID is there,
// at most the reads it is given; a read that finds two pods of the
// sandbox at once (by name or by its sandbox-id annotation) is the new
// one beside the old; an empty read (the old pod gone) is no new pod. With
// a deadline (the cut-off worker's 90 s), the first read that ends at or
// past it ends the wait, but there is always one read: the deadline is on
// the clock, as a read takes its own time (review of #1623: counting reads
// as 2 s each ran past 90 s). With none, the clock is never read. The
// clock moves 2 s at each read of it.
func TestPodmodeClusterWatchRecreate(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `sns=aerolvm-sandboxes
sleep() { :; }
now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; n=$((n + 1)); echo "$n" > "$OUT/clock"; echo $((n * 2000)); }
`+answersStub("pod_of")+answersStub("k"), []string{"watch_recreate"},
		`watch_recreate sb-f u-old "$STUB_READS" "$STUB_DEADLINE"; echo "owner=[$new_owner] uid=[$new_uid] overlap=$overlap reads=$(wc -l < "$OUT/pod_of.n" | tr -d ' ') clock=$(cat "$OUT/clock" 2>/dev/null || echo 0)"`)
	const (
		one  = `{"items":[{"metadata":{"name":"sb-f","uid":"u-old"}},{"metadata":{"name":"sb-other","uid":"u-x"}}]}`
		two  = `{"items":[{"metadata":{"name":"sb-f","uid":"u-old"}},{"metadata":{"name":"sb-f-2","uid":"u-new","annotations":{"aerolvm.io/sandbox-id":"sb-f"}}},{"metadata":{"name":"sb-other","uid":"u-x"}}]}`
		none = `{"items":[]}`
	)
	for _, c := range []struct{ name, reads, deadline, podOf, k, want string }{
		{"made again on the 3rd read", "240", "", "sb-f w1 u-old\nsb-f w1 u-old\nsb-f w2 u-new", one, "owner=[w2] uid=[u-new] overlap=0 reads=3 clock=0"},
		{"beside its old pod", "240", "", "sb-f w1 u-old\nsb-f w1 u-old\nsb-f w2 u-new", one + "\n" + two, "owner=[w2] uid=[u-new] overlap=1 reads=3 clock=0"},
		{"the old pod gone, then made again", "240", "", "EMPTY\nsb-f w2 u-new", none, "owner=[w2] uid=[u-new] overlap=0 reads=2 clock=0"},
		{"not made again", "5", "", "sb-f w1 u-old", one, "owner=[] uid=[] overlap=0 reads=5 clock=0"},
		// Reads end at 2, 4, 6 and 8 s: the 4th is past 7 s.
		{"not made again by the deadline", "240", "7000", "sb-f w1 u-old", one, "owner=[] uid=[] overlap=0 reads=4 clock=4"},
		{"a read that ends at the deadline is the last", "240", "6000", "sb-f w1 u-old", one, "owner=[] uid=[] overlap=0 reads=3 clock=3"},
		{"the deadline already past: one read", "240", "0", "sb-f w1 u-old", one, "owner=[] uid=[] overlap=0 reads=1 clock=1"},
		{"made again before the deadline", "240", "7000", "sb-f w1 u-old\nsb-f w2 u-new", one, "owner=[w2] uid=[u-new] overlap=0 reads=2 clock=1"},
		{"no more than the reads, whatever the deadline", "3", "100000", "sb-f w1 u-old", one, "owner=[] uid=[] overlap=0 reads=3 clock=3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "pod_of", c.podOf)
			writeAnswers(t, out, "k", c.k)
			if got := strings.TrimSpace(runPodmodeHarness(t, script, "OUT="+out, "STUB_READS="+c.reads, "STUB_DEADLINE="+c.deadline)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// Each read of a sandbox pod in a timed wait is bounded by
// --request-timeout, so a hung API call cannot hold the wait past its
// time (review of #1623): pod_of, watch_recreate's count of the
// sandbox's pods, lease_ms_of and pod_state.
func TestPodmodeClusterPodReadsAreBounded(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `sns=aerolvm-sandboxes TMPDIR="$OUT"
sleep() { :; }
k() {
  echo "k $*" >> "$OUT/calls"
  case "$*" in
    *"get pods "*) echo '{"items":[{"metadata":{"name":"sb-1","uid":"u1"}}]}' ;;
    *) echo '{"metadata":{"name":"sb-1","uid":"u1"},"spec":{"containers":[{"env":[{"name":"SB_POD_LEASE_MS","value":"15000"}]}]},"status":{}}' ;;
  esac
}`, []string{"pod_of", "lease_ms_of", "pod_state", "watch_recreate"},
		`pod_of sb-1; lease_ms_of sb-1; pod_state sb-1 u1; watch_recreate sb-1 u1 1; echo "uid=[$new_uid]"`)
	out := t.TempDir()
	got := runPodmodeHarness(t, script, "OUT="+out)
	if want := "sb-1  u1 \n15000\nthere - - 0 - -\nuid=[]\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	const pods = "k -n aerolvm-sandboxes get pods -o json --request-timeout=10s\n"
	const pod = "k -n aerolvm-sandboxes get pod sb-1 -o json --request-timeout=10s\n"
	if calls, want := readLog(t, filepath.Join(out, "calls")), pods+pod+pod+pods+pods; calls != want {
		t.Errorf("calls:\n%s\nwant:\n%s", calls, want)
	}
}

// cut_target: the worker to cut off is never the one the drain moved the
// fenced sandbox to, and is one alone in its zone when there is one, as
// the sandboxes on it are placed by zone only; else the first other one.
func TestPodmodeClusterCutTarget(t *testing.T) {
	script := podmodeHarness(t, "moved_owner=\"$STUB_MOVED\"\nserving_workers() { printf '%s' \"$STUB_WORKERS\"; }", []string{"cut_target"},
		`echo "target=[$(cut_target)]"`)
	for _, c := range []struct{ name, workers, moved, want string }{
		{"alone in its zone", "w1 us-east-1a 10.0.0.1\nw2 us-east-1a 10.0.0.2\nw3 us-east-1b 10.0.0.3\n", "", "target=[w3 us-east-1b]"},
		{"the one alone is the moved-to worker", "w1 us-east-1a 10.0.0.1\nw2 us-east-1a 10.0.0.2\nw3 us-east-1b 10.0.0.3\n", "w3", "target=[w1 us-east-1a]"},
		{"the moved-to worker's zone counts", "w1 us-east-1a 10.0.0.1\nw2 us-east-1b 10.0.0.2\nw3 us-east-1a 10.0.0.3\n", "w3", "target=[w2 us-east-1b]"},
		{"none alone", "w1 us-east-1a 10.0.0.1\nw2 us-east-1b 10.0.0.2\nw3 us-east-1b 10.0.0.3\n", "w1", "target=[w2 us-east-1b]"},
		{"only the moved-to worker", "w1 us-east-1a 10.0.0.1\n", "w1", "target=[]"},
		{"no worker", "", "", "target=[]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := strings.TrimSpace(runPodmodeHarness(t, script, "STUB_WORKERS="+c.workers, "STUB_MOVED="+c.moved)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// cut_sandboxes: an unfenced sandbox and, beside it, a fenced one
// (failover.policy=recreate), both placed in the cut-off worker's zone.
// The fenced one's pod must be on that worker and hold a lease; one
// failed read of the lease is read again. Otherwise it is a FAIL, and
// cfuid is empty, so the lease check does not run. A create that gives no
// sandbox is one FAIL that says why.
func TestPodmodeClusterCutSandboxes(t *testing.T) {
	script := podmodeHarness(t, `moved_owner=w3 made=()
serving_workers() { printf '%s' "$STUB_WORKERS"; }
body() { echo "{$1}"; }
create() {
  echo "create $1" >> "$OUT/calls"
  echo x >> "$OUT/create.n"
  local n a
  n=$(wc -l < "$OUT/create.n")
  a="$(sed -n "${n}p" "$OUT/create.answers")"
  if [ "$a" = FAIL ]; then why="HTTP 503, curl exit 0, after 2 s: no room"; return 1; fi
  id="$a" out="{\"id\":\"$a\"}"
}
pod_of_wait() { echo "pod_of_wait $1" >> "$OUT/calls"; case "$1" in sb-p) echo "sb-p w1 u-p" ;; sb-cf) printf '%s\n' "$STUB_CFPOD" ;; esac; }
sleep() { :; }
`+answersStub("lease_ms_of"), []string{"cut_target", "cut_sandboxes"},
		`cut_sandboxes; echo "failed=$failed pw=$pw pz=$pz puid=[$puid] cfid=[$cfid] cfpod=[$cfpod] cfuid=[$cfuid] cflease=[$cflease] leases=$(cat "$OUT/lease_ms_of.n" 2>/dev/null | wc -l | tr -d ' ')"`)
	const (
		two      = "w1 us-east-1a 10.0.0.1\nw3 us-east-1b 10.0.0.3\n"
		unfenced = `create {,"placement":{"zone":"us-east-1a"}}` + "\npod_of_wait sb-p\n"
		fenced   = `create {,"placement":{"zone":"us-east-1a"},"failover":{"policy":"recreate"}}` + "\n"
		passP    = "PASS an unfenced sandbox on worker w1 (sb-p)\n"
	)
	for _, c := range []struct {
		name, workers, creates, cfpod, leases, want, calls string
	}{
		{"both on the worker, the fenced one holding a lease", two, "sb-p\nsb-cf", "sb-cf w1 u-cf", "15000",
			passP + "PASS a failover.policy=recreate sandbox beside it on worker w1 (sb-cf), its pod holding a lease (SB_POD_LEASE_MS=15000)\n" +
				"failed=0 pw=w1 pz=us-east-1a puid=[u-p] cfid=[sb-cf] cfpod=[sb-cf] cfuid=[u-cf] cflease=[15000] leases=1\n", unfenced + fenced + "pod_of_wait sb-cf\n"},
		{"a failed read of the lease, then the lease", two, "sb-p\nsb-cf", "sb-cf w1 u-cf", "EMPTY\n15000",
			passP + "PASS a failover.policy=recreate sandbox beside it on worker w1 (sb-cf), its pod holding a lease (SB_POD_LEASE_MS=15000)\n" +
				"failed=0 pw=w1 pz=us-east-1a puid=[u-p] cfid=[sb-cf] cfpod=[sb-cf] cfuid=[u-cf] cflease=[15000] leases=2\n", unfenced + fenced + "pod_of_wait sb-cf\n"},
		{"no lease", two, "sb-p\nsb-cf", "sb-cf w1 u-cf", "EMPTY",
			passP + `FAIL a failover.policy=recreate sandbox beside it on worker w1 (sb-cf), its pod holding a lease: {"id":"sb-cf"} / owner w1, lease none` + "\n" +
				"failed=1 pw=w1 pz=us-east-1a puid=[u-p] cfid=[sb-cf] cfpod=[sb-cf] cfuid=[] cflease=[] leases=3\n", unfenced + fenced + "pod_of_wait sb-cf\n"},
		{"the fenced one on another worker", two, "sb-p\nsb-cf", "sb-cf w2 u-cf", "15000",
			passP + `FAIL a failover.policy=recreate sandbox beside it on worker w1 (sb-cf), its pod holding a lease: {"id":"sb-cf"} / owner w2, lease 15000` + "\n" +
				"failed=1 pw=w1 pz=us-east-1a puid=[u-p] cfid=[sb-cf] cfpod=[sb-cf] cfuid=[] cflease=[15000] leases=1\n", unfenced + fenced + "pod_of_wait sb-cf\n"},
		{"no pod of the fenced one", two, "sb-p\nsb-cf", "", "15000",
			passP + `FAIL a failover.policy=recreate sandbox beside it on worker w1 (sb-cf), its pod holding a lease: {"id":"sb-cf"} / owner none, lease none` + "\n" +
				"failed=1 pw=w1 pz=us-east-1a puid=[u-p] cfid=[sb-cf] cfpod=[] cfuid=[] cflease=[] leases=0\n", unfenced + fenced + "pod_of_wait sb-cf\n"},
		{"the fenced create gives no sandbox", two, "sb-p\nFAIL", "", "15000",
			passP + "FAIL a failover.policy=recreate sandbox beside it on worker w1: the create gave no sandbox: HTTP 503, curl exit 0, after 2 s: no room\n" +
				"failed=1 pw=w1 pz=us-east-1a puid=[u-p] cfid=[] cfpod=[] cfuid=[] cflease=[] leases=0\n", unfenced + fenced},
		{"the unfenced create gives no sandbox", two, "FAIL", "", "15000",
			"FAIL an unfenced sandbox on worker w1: the create gave no sandbox: HTTP 503, curl exit 0, after 2 s: no room\n" +
				"failed=1 pw=w1 pz=us-east-1a puid=[] cfid=[] cfpod=[] cfuid=[] cflease=[] leases=0\n", `create {,"placement":{"zone":"us-east-1a"}}` + "\n"},
		{"no worker but the moved-to one", "w3 us-east-1b 10.0.0.3\n", "sb-p", "", "15000",
			"FAIL an unfenced sandbox on a worker to cut off: no Serving worker but w3\n" +
				"failed=1 pw= pz= puid=[] cfid=[] cfpod=[] cfuid=[] cflease=[] leases=0\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			writeAnswers(t, out, "create", c.creates)
			writeAnswers(t, out, "lease_ms_of", c.leases)
			got := runPodmodeHarness(t, script, "OUT="+out, "STUB_WORKERS="+c.workers, "STUB_CFPOD="+c.cfpod)
			if got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
			if calls := readLog(t, filepath.Join(out, "calls")); calls != c.calls {
				t.Errorf("calls:\n%s\nwant:\n%s", calls, c.calls)
			}
		})
	}
}

package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A new remote cell's nodes can check no API token for its first minutes:
// they start with an empty mount of the gateways' root ConfigMap (#2451),
// and a call with an API token that lands on such a node gets 503 with
// Retry-After. The gate run of 2026-12-27 failed create-exec, tokens and
// drain on it. So up ends with root_wait, which waits until every B node
// pins the root and has its identity file answer, and create sends a 503
// with Retry-After again, as the SDKs do. These tests run both offline:
// lab.sh sourced, with b_nodes, pod_vars, reach, curl and sleep replaced by
// shell functions. sleep moves bash's SECONDS on instead of waiting, so a
// 240 s wait takes no time.

// labBody is the body of lab.sh's function name.
func labBody(t *testing.T, name string) string {
	t.Helper()
	lab := readLog(t, byocLabScript(t))
	i := strings.Index(lab, "\n"+name+"() {")
	if i < 0 {
		t.Fatalf("lab.sh has no %s()", name)
	}
	body := lab[i:]
	return body[:strings.Index(body, "\n}\n")]
}

func TestByocLabRootReady(t *testing.T) {
	env, _ := byocLabEnv(t)
	for _, tc := range []struct{ name, vars, want string }{
		{"a gateway", `{"aerolvm_gateway_roots": {"foreign": 0, "pinned": 1}, "aerolvm_identity_waiting": 0}`, "yes"},
		// The two workers of the failed gate run, at create-exec.
		{"a worker before its root", `{"aerolvm_gateway_roots": {"pinned": 0}, "aerolvm_identity_waiting": 1}`, "pinned 0, waiting 1"},
		{"pinned, still waiting", `{"aerolvm_gateway_roots": {"pinned": 1}, "aerolvm_identity_waiting": 1}`, "pinned 1, waiting 1"},
		// No waiting series is not "waiting 0": the node has not said.
		{"pinned, no waiting series", `{"aerolvm_gateway_roots": {"pinned": 1}}`, "pinned 1, waiting none"},
		{"the wait over, no root", `{"aerolvm_gateway_roots": {"pinned": 0}, "aerolvm_identity_waiting": 0}`, "pinned 0, waiting 0"},
		{"no key read yet", `{"aerolvm_gateway_roots": {}, "aerolvm_identity_waiting": 0}`, "pinned none, waiting 0"},
		{"neither series", `{"memstats": {}}`, "pinned none, waiting none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code := byocLab(t, env, t.TempDir(), `printf '%s' "$2" | root_ready`, tc.vars)
			if code != 0 || strings.TrimSpace(out) != tc.want {
				t.Fatalf("root_ready(%s) = %q (exit %d), want %q", tc.vars, strings.TrimSpace(out), code, tc.want)
			}
		})
	}
}

// rootWaitStubs: b_nodes lists $nodes, or for its n-th call the pods in
// $sd/list-<n> when that file is there (kubectl's errors, which b_nodes
// swallows, give a short list); pod_vars prints the next line of
// $sd/vars-<pod> (its last line once they run out, nothing when there is
// no file), counts the calls in $sd/vars-<pod>.n, and first really sleeps
// $sd/slow seconds when that file is there; sleep adds its seconds to
// SECONDS and to $sd/slept.
const rootWaitStubs = `
nodes="$2"
b_nodes() {
  local p n
  n=$(( $(cat "$sd/lists" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$sd/lists"
  if [[ -e "$sd/list-$n" ]]; then cat "$sd/list-$n"; return 0; fi
  for p in $nodes; do echo "b:$p"; done
}
pod_vars() {
  local f="$sd/vars-$2" n
  n=$(( $(cat "$f.n" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$f.n"
  [[ ! -e "$sd/slow" ]] || command sleep "$(cat "$sd/slow")"
  [[ -e "$f" ]] || return 0
  if [[ -n "$(sed -n "${n}p" "$f")" ]]; then sed -n "${n}p" "$f"; else tail -n 1 "$f"; fi
}
sleep() { echo "$1" >>"$sd/slept"; SECONDS=$((SECONDS + $1)); }
root_wait
echo "failed=$failed"
`

func TestByocLabRootWait(t *testing.T) {
	const (
		ready    = `{"aerolvm_gateway_roots": {"foreign": 0, "pinned": 1}, "aerolvm_identity_waiting": 0}`
		notYet   = `{"aerolvm_gateway_roots": {"pinned": 0}, "aerolvm_identity_waiting": 1}`
		allNodes = "aerolvm-system/gw-1 aerolvm-workers/wk-1 aerolvm-workers/wk-2"
	)
	// gwOnly is a poll whose kubectl call for the workers failed.
	const gwOnly = "b:aerolvm-system/gw-1\n"
	shortFrom2 := map[int]string{}
	for n := 2; n <= 60; n++ {
		shortFrom2[n] = gwOnly
	}
	for _, tc := range []struct {
		name  string
		max   string // BYOC_LAB_ROOT_WAIT; empty for the default
		nodes string
		lists map[int]string      // b_nodes call: the pods it lists, when not nodes
		vars  map[string][]string // pod: its answers, one per poll
		slow  string              // seconds each pod_vars really takes
		pass  bool
		// want matches the PASS or FAIL line. SECONDS counts whole
		// seconds of the real clock too, so a second may be added.
		want  string
		polls map[string]int // pod: pod_vars calls
		notes int            // NOTE lines; for a PASS, one per node
		// maxSlept bounds the seconds root_wait slept: its cap, plus the
		// one poll that may start just before it.
		maxSlept int
	}{
		{
			name: "every node at once", nodes: allNodes, pass: true,
			vars:  map[string][]string{"gw-1": {ready}, "wk-1": {ready}, "wk-2": {ready}},
			want:  `^PASS up: every B node pins the gateways' root and has its identity file answer, [01] s after the first API token$`,
			polls: map[string]int{"gw-1": 1, "wk-1": 1, "wk-2": 1},
		},
		{
			name: "a worker pins on the third poll", nodes: allNodes, pass: true,
			vars: map[string][]string{"gw-1": {ready}, "wk-1": {ready}, "wk-2": {notYet, notYet, ready}},
			want: `^PASS up: every B node pins the gateways' root and has its identity file answer, 1[01] s after the first API token$`,
			// Every poll asks every node again, the ready ones too.
			polls: map[string]int{"gw-1": 3, "wk-1": 3, "wk-2": 3},
		},
		{
			// A pod that restarts starts with an empty root again. Asked
			// once, as before, gw-1 would pass at 5 s.
			name: "a node that was ready restarts", nodes: allNodes, pass: true,
			vars:  map[string][]string{"gw-1": {ready, notYet, ready}, "wk-1": {notYet, ready}, "wk-2": {ready}},
			want:  `^PASS up: every B node pins the gateways' root and has its identity file answer, 1[01] s after the first API token$`,
			polls: map[string]int{"gw-1": 3, "wk-1": 3, "wk-2": 3},
		},
		{
			name: "a node that was ready restarts and stays so", max: "20", nodes: allNodes,
			vars:     map[string][]string{"gw-1": {ready, notYet}, "wk-1": {notYet, ready}, "wk-2": {ready}},
			want:     `^FAIL .* within 20 s \| not yet: gw-1 \(pinned 0, waiting 1\)$`,
			notes:    3,
			maxSlept: 25,
		},
		{
			// The second poll lists the ready gateway alone: it does not
			// pass, as it did when a ready node was not asked again.
			name: "one short list", nodes: allNodes, pass: true,
			lists: map[int]string{2: gwOnly},
			vars:  map[string][]string{"gw-1": {ready}, "wk-1": {notYet, ready}, "wk-2": {ready}},
			want:  `^PASS up: every B node pins the gateways' root and has its identity file answer, 1[01] s after the first API token$`,
			polls: map[string]int{"gw-1": 3, "wk-1": 2, "wk-2": 2},
		},
		{
			name: "one empty list", nodes: allNodes, pass: true,
			lists: map[int]string{2: ""},
			vars:  map[string][]string{"gw-1": {ready}, "wk-1": {notYet, ready}, "wk-2": {ready}},
			want:  `^PASS up: every B node pins the gateways' root and has its identity file answer, 1[01] s after the first API token$`,
			polls: map[string]int{"gw-1": 2, "wk-1": 2, "wk-2": 2},
		},
		{
			name: "the list stays short", max: "20", nodes: allNodes,
			lists:    shortFrom2,
			vars:     map[string][]string{"gw-1": {ready}, "wk-1": {notYet}, "wk-2": {ready}},
			want:     `^FAIL .* within 20 s \| not yet: the last poll listed 1 of the 3 B nodes$`,
			notes:    2,
			maxSlept: 25,
		},
		{
			// The second poll leaves out wk-1, the one node not ready,
			// and still lists a gateway and a worker, both ready. Only
			// the rule that a poll lists as many nodes as the most any
			// poll listed stops a PASS at 5 s.
			name: "one list without the node not ready", max: "20", nodes: allNodes,
			lists:    map[int]string{2: "b:aerolvm-system/gw-1\nb:aerolvm-workers/wk-2\n"},
			vars:     map[string][]string{"gw-1": {ready}, "wk-1": {notYet}, "wk-2": {ready}},
			want:     `^FAIL .* within 20 s \| not yet: wk-1 \(pinned 0, waiting 1\)$`,
			polls:    map[string]int{"gw-1": 4, "wk-1": 3, "wk-2": 4},
			notes:    2,
			maxSlept: 25,
		},
		{
			// The first poll's call for the workers failed: it lists the
			// gateway alone, which is ready. No poll before it was
			// longer, so only the rule that a poll lists a gateway and a
			// worker stops a PASS at 0 s, with wk-1 never asked.
			name: "the first list has no worker", max: "20", nodes: "aerolvm-system/gw-1 aerolvm-workers/wk-1",
			lists:    map[int]string{1: gwOnly},
			vars:     map[string][]string{"gw-1": {ready}, "wk-1": {notYet}},
			want:     `^FAIL .* within 20 s \| not yet: wk-1 \(pinned 0, waiting 1\)$`,
			polls:    map[string]int{"gw-1": 4, "wk-1": 3},
			notes:    1,
			maxSlept: 25,
		},
		{
			name: "the gateways alone", max: "10", nodes: "aerolvm-system/gw-1 aerolvm-system/gw-2",
			vars:     map[string][]string{"gw-1": {ready}, "gw-2": {ready}},
			want:     `^FAIL .* within 10 s \| not yet: the last poll listed no gateway or no worker$`,
			notes:    2,
			maxSlept: 15,
		},
		{
			name: "the workers alone", max: "10", nodes: "aerolvm-workers/wk-1 aerolvm-workers/wk-2",
			vars:     map[string][]string{"wk-1": {ready}, "wk-2": {ready}},
			want:     `^FAIL .* within 10 s \| not yet: the last poll listed no gateway or no worker$`,
			notes:    2,
			maxSlept: 15,
		},
		{
			name: "a worker never pins", max: "20", nodes: allNodes,
			vars:     map[string][]string{"gw-1": {ready}, "wk-1": {ready}, "wk-2": {notYet}},
			want:     `^FAIL up: every B node pins the gateways' root and has its identity file answer within 20 s \| not yet: wk-2 \(pinned 0, waiting 1\)$`,
			notes:    2,
			maxSlept: 25,
		},
		{
			name: "the default cap is 240 s", nodes: allNodes,
			vars:     map[string][]string{"gw-1": {ready}, "wk-1": {ready}, "wk-2": {notYet}},
			want:     `^FAIL up: every B node pins the gateways' root and has its identity file answer within 240 s \| not yet: wk-2 \(pinned 0, waiting 1\)$`,
			notes:    2,
			maxSlept: 245,
		},
		{
			name: "a node with no expvar answer", max: "10", nodes: allNodes,
			vars:     map[string][]string{"gw-1": {ready}, "wk-2": {ready}},
			want:     `^FAIL .* within 10 s \| not yet: wk-1 \(no expvar answer\)$`,
			notes:    2,
			maxSlept: 15,
		},
		{
			name: "no B node", max: "10", nodes: "",
			want:     `^FAIL .* within 10 s \| not yet: no B node found$`,
			maxSlept: 15,
		},
		{
			// Each pod takes a real second, so the time is up before the
			// first poll asks wk-2: the poll ends there and does not count.
			name: "the cap ends a poll", max: "2", nodes: allNodes, slow: "1",
			vars:  map[string][]string{"gw-1": {notYet}, "wk-1": {notYet}, "wk-2": {ready}},
			want:  `^FAIL .* within 2 s \| not yet: the time ran out before a poll asked every B node$`,
			polls: map[string]int{"gw-1": 1, "wk-2": 0},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var extra []string
			if tc.max != "" {
				extra = append(extra, "BYOC_LAB_ROOT_WAIT="+tc.max)
			}
			env, _ := byocLabEnv(t, extra...)
			sd := t.TempDir()
			files := map[string]string{}
			for pod, answers := range tc.vars {
				files["vars-"+pod] = strings.Join(answers, "\n") + "\n"
			}
			for n, pods := range tc.lists {
				files["list-"+strconv.Itoa(n)] = pods
			}
			if tc.slow != "" {
				files["slow"] = tc.slow
			}
			for name, v := range files {
				if err := os.WriteFile(filepath.Join(sd, name), []byte(v), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, code := byocLab(t, env, sd, rootWaitStubs, tc.nodes)
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			report := readLog(t, filepath.Join(sd, "lab.txt"))
			var line string
			for _, l := range strings.Split(report, "\n") {
				if strings.HasPrefix(l, "PASS ") || strings.HasPrefix(l, "FAIL ") {
					if line != "" {
						t.Fatalf("more than one PASS or FAIL line:\n%s", report)
					}
					line = l
				}
			}
			if !regexp.MustCompile(tc.want).MatchString(line) {
				t.Fatalf("got %q, want a match for %s\nreport:\n%s", line, tc.want, report)
			}
			if wantFailed := map[bool]string{true: "failed=0", false: "failed=1"}[tc.pass]; !strings.Contains(out, wantFailed) {
				t.Errorf("want %s:\n%s", wantFailed, out)
			}
			for pod, want := range tc.polls {
				// No file: pod_vars never asked the pod.
				raw, _ := os.ReadFile(filepath.Join(sd, "vars-"+pod+".n"))
				n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
				if n != want {
					t.Errorf("pod_vars asked %s %d times, want %d", pod, n, want)
				}
			}
			// Each node that got there is one NOTE with its own seconds,
			// however many polls found it ready.
			notes := tc.notes
			if tc.pass {
				notes = len(tc.vars)
			}
			if got := strings.Count(report, "NOTE up: "); got != notes {
				t.Errorf("%d NOTE lines, want %d:\n%s", got, notes, report)
			}
			if tc.maxSlept > 0 {
				raw, _ := os.ReadFile(filepath.Join(sd, "slept"))
				slept := 0
				for _, s := range strings.Fields(string(raw)) {
					v, _ := strconv.Atoi(s)
					slept += v
				}
				if slept > tc.maxSlept {
					t.Errorf("root_wait slept %d s, want %d at most", slept, tc.maxSlept)
				}
			}
		})
	}
}

// up waits for the root after the first API token, and only when the
// token was made: with no token, the nodes cannot be asked.
func TestByocLabUpWaitsForTheRoot(t *testing.T) {
	up := labBody(t, "up")
	mint := strings.Index(up, `made B's first API token at a B gateway"`)
	wait := strings.Index(up, `((rc)) || { gate_snap after-mint; root_wait; }`)
	if mint < 0 || wait < 0 || wait < mint {
		t.Fatalf("up must run root_wait after the first API token, when it was made:\n%s", up)
	}
}

// BYOC_LAB_ROOT_WAIT is checked when lab.sh starts, as BYOC_LAB_INSTALL
// is: "4m" stopped up in bash's arithmetic at root_wait, after both cells
// were made.
func TestByocLabRootWaitSetting(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"90", true}, {"1", true}, {"4m", false}, {"0", false}, {"-5", false}, {"060", false}, {"1.5", false}, {"", true},
	} {
		t.Run("BYOC_LAB_ROOT_WAIT="+tc.value, func(t *testing.T) {
			env, _ := byocLabEnv(t, "BYOC_LAB_ROOT_WAIT="+tc.value)
			out, code := byocLab(t, env, t.TempDir(), `echo "max=$root_wait_max"`)
			want := "lab.sh: BYOC_LAB_ROOT_WAIT is a whole number of seconds, got " + tc.value
			if tc.ok {
				if code != 0 || strings.Contains(out, "BYOC_LAB_ROOT_WAIT is") {
					t.Fatalf("exit %d:\n%s", code, out)
				}
				return
			}
			if code == 0 || !strings.Contains(out, want) {
				t.Fatalf("exit %d, want a refusal %q:\n%s", code, want, out)
			}
		})
	}
}

// createStubs: reach gives a port; curl answers from $sd/resp-<n>.code,
// .hdr and .body for its n-th call (counted in $sd/calls), writing the
// headers where -D asks and each call's Idempotency-Key to $sd/keys, and
// answers nothing (000) past the last; sleep writes its seconds to
// $sd/slept.
const createStubs = `
reach() { echo 1; }
curl() {
  local hf="" n key=none
  while (($#)); do
    [[ "$1" == -D ]] && hf="$2"
    [[ "$1" == -H && "$2" == "Idempotency-Key: "* ]] && key="${2#Idempotency-Key: }"
    shift
  done
  echo "$key" >>"$sd/keys"
  n=$(( $(cat "$sd/calls" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$sd/calls"
  [[ -e "$sd/resp-$n.code" ]] || { printf '\n000'; return 7; }
  cat "$sd/resp-$n.hdr" >"$hf"
  printf '%s\n%s' "$(cat "$sd/resp-$n.body")" "$(cat "$sd/resp-$n.code")"
}
sleep() { echo "$1" >>"$sd/slept"; }
rc=0
id="$(create)" || rc=$?
echo "rc=$rc id=$id."
echo "calls=$(cat "$sd/calls") slept=$(tr '\n' ' ' 2>/dev/null <"$sd/slept" || true)."
`

func TestByocLabCreateRetries503(t *testing.T) {
	type resp struct {
		code   int
		header string // a header line, or none
	}
	stale := func(h string) resp { return resp{503, h} }
	ok := resp{code: 201}
	for _, tc := range []struct {
		name    string
		resps   []resp
		id      string // empty when create fails
		calls   int
		slept   string
		retries int // NOTE lines in lab.txt
	}{
		{name: "201 at once", resps: []resp{ok}, id: "sbx-1", calls: 1},
		{name: "503 with Retry-After, then 201", resps: []resp{stale("Retry-After: 5"), ok}, id: "sbx-2", calls: 2, slept: "5", retries: 1},
		{name: "three retries, then it stops", resps: []resp{stale("Retry-After: 5"), stale("Retry-After: 5"), stale("Retry-After: 5"), stale("Retry-After: 5"), ok}, calls: 4, slept: "5 5 5", retries: 3},
		{name: "a 201 on the last retry", resps: []resp{stale("Retry-After: 5"), stale("Retry-After: 5"), stale("Retry-After: 5"), ok}, id: "sbx-4", calls: 4, slept: "5 5 5", retries: 3},
		{name: "a long Retry-After waits 30 s at most", resps: []resp{stale("Retry-After: 120"), ok}, id: "sbx-2", calls: 2, slept: "30", retries: 1},
		{name: "the header in lower case", resps: []resp{stale("retry-after: 2"), ok}, id: "sbx-2", calls: 2, slept: "2", retries: 1},
		{name: "a 503 with no Retry-After is not sent again", resps: []resp{stale(""), ok}, calls: 1},
		{name: "a Retry-After date is not sent again", resps: []resp{stale("Retry-After: Mon, 28 Dec 2026 07:28:00 GMT"), ok}, calls: 1},
		{name: "a 401 is not sent again", resps: []resp{{401, "Retry-After: 5"}, ok}, calls: 1},
		{name: "no answer is not sent again", calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := byocLabEnv(t)
			sd := t.TempDir()
			for i, r := range tc.resps {
				n := strconv.Itoa(i + 1)
				hdr := "HTTP/1.1 " + strconv.Itoa(r.code) + " X\r\n"
				if r.header != "" {
					hdr += r.header + "\r\n"
				}
				hdr += "Content-Type: application/json\r\n\r\n"
				body := `{"error":"identity data is stale on this node; retry shortly"}`
				if r.code == 201 {
					body = `{"id":"sbx-` + n + `"}`
				}
				for ext, v := range map[string]string{"code": strconv.Itoa(r.code), "hdr": hdr, "body": body} {
					if err := os.WriteFile(filepath.Join(sd, "resp-"+n+"."+ext), []byte(v), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, code := byocLab(t, env, sd, createStubs)
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			// $(create) holds the id alone: the retry NOTEs go to stderr.
			wantID := "rc=0 id=" + tc.id + "."
			if tc.id == "" {
				wantID = "rc=1 id=no id: "
			}
			if !strings.Contains(out, wantID) {
				t.Errorf("want %q in:\n%s", wantID, out)
			}
			wantCalls := "calls=" + strconv.Itoa(tc.calls) + " slept=" + tc.slept
			if tc.slept != "" {
				wantCalls += " "
			}
			if !strings.Contains(out, wantCalls+".") {
				t.Errorf("want %q in:\n%s", wantCalls+".", out)
			}
			report := readLog(t, filepath.Join(sd, "lab.txt"))
			if got := strings.Count(report, "NOTE create: 503 with Retry-After "); got != tc.retries {
				t.Errorf("%d retry NOTEs, want %d:\n%s", got, tc.retries, report)
			}
			// One Idempotency-Key, 128 random bits in hex as the SDKs
			// make it, on every send of this create.
			keys := strings.Fields(readLog(t, filepath.Join(sd, "keys")))
			if len(keys) != tc.calls || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(keys[0]) {
				t.Fatalf("Idempotency-Keys %q, want one 32-hex key on each of %d sends", keys, tc.calls)
			}
			for _, k := range keys[1:] {
				if k != keys[0] {
					t.Errorf("a retry changed the Idempotency-Key: %q", keys)
				}
			}
		})
	}
}

// Each create has a key of its own: two creates are two sandboxes.
func TestByocLabCreatesHaveTheirOwnKey(t *testing.T) {
	env, _ := byocLabEnv(t)
	sd := t.TempDir()
	for _, n := range []string{"1", "2"} {
		for ext, v := range map[string]string{"code": "201", "hdr": "HTTP/1.1 201 X\r\n\r\n", "body": `{"id":"sbx-` + n + `"}`} {
			if err := os.WriteFile(filepath.Join(sd, "resp-"+n+"."+ext), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	body := strings.Replace(createStubs, `id="$(create)" || rc=$?`, `id="$(create)" || rc=$?; id="$id $(create)" || rc=$?`, 1)
	out, code := byocLab(t, env, sd, body)
	if code != 0 || !strings.Contains(out, "rc=0 id=sbx-1 sbx-2.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	keys := strings.Fields(readLog(t, filepath.Join(sd, "keys")))
	if len(keys) != 2 || keys[0] == keys[1] {
		t.Fatalf("Idempotency-Keys %q, want two different keys", keys)
	}
}

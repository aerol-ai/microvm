package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
)

// signInNow is the clock the sign-in goldens are written at.
var signInNow = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

// The SHA-256 of fakeP1's, fakeP2's and fakeHelm's content: approve checks
// that the file it shows hashes to the one it sends. sumCell is the cell's
// version 7, which the CLI never hashes.
const (
	sumP1   = "7e6e2187ed78a2af82e7dec9b49987c8eb19c77b57ae653ff7f871e94c1a654e"
	sumP2   = "08d10430a18ce0fb5074c702d926f702b659d51e57c73c050f071e7468782d3b"
	sumHelm = "90154f14df7ad3dc6e8f61126b1e65b785e01a4018a0c6bb68f2680f0b69b958"
	sumCell = "4444444444444444444444444444444444444444444444444444444444444444"
)

// fakeGateway plays a signer gateway's /v1/identity/signin routes.
type fakeGateway struct {
	mu       sync.Mutex
	srv      *httptest.Server
	calls    []string
	approves []map[string]any // each approve body, in order
	list     string
	file     string
	details  map[string]string // proposal id -> GET body
	helm     string
	// answer is the approve routes' status and body.
	answerStatus int
	answerBody   string
	// status: "METHOD path" -> answer with this status and an error body.
	status map[string]int
	// hangUp makes the approve routes close the connection unanswered.
	hangUp bool
}

const fakeSignInFile = `{"version":7,"content_sha256":"` + sumCell + `","source":"console","proposal_id":"p-0",
 "approver":"alice@corp.example","approved_at":"2026-12-25T09:00:00Z","waiting":false,"cell_version":7,
 "pending":{"version":8,"source":"console","proposal_id":"p-2","approver":"bob@corp.example","approved_at":"2026-12-26T11:55:00Z"}}`

const fakeSignInList = `{"proposals":[
 {"id":"p-2","base_version":7,"content_sha256":"` + sumP2 + `","proposer":"console:ops@aerol.example","created_at":"2026-12-26T09:00:00Z","expires_at":"2026-12-28T09:00:00Z","status":"approved_not_taken","approved_at":"2026-12-26T11:55:00Z"},
 {"id":"p-1","base_version":7,"content_sha256":"` + sumP1 + `","proposer":"console:ops@aerol.example","created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-28T10:00:00Z","status":"pending"},
 {"id":"p-old","base_version":6,"content_sha256":"` + sumP1 + `","created_at":"2026-12-20T10:00:00Z","expires_at":"2026-12-23T10:00:00Z","status":"expired"},
 {"id":"p-s","base_version":5,"content_sha256":"` + sumP1 + `","proposer":"console:ops@aerol.example","created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-28T10:00:00Z","status":"stale"}
],"file":` + fakeSignInFile + `}`

const fakeP1 = `{"id":"p-1","base_version":7,"content_sha256":"` + sumP1 + `","proposer":"console:ops@aerol.example",
 "created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-28T10:00:00Z","status":"pending",
 "content":"issuers:\n  - url: https://idp.corp.example\n    audiences: [aerolvm]\n\nbindings:\n  - group: admins\n    role: admin\n",
 "changes":["+ issuer https://idp.corp.example aud=aerolvm","- binding group:old-admins -> admin","+ binding group:admins -> admin"],
 "checks":[{"pass":true,"text":"base version 7 is the version this gateway uses"},{"pass":true,"text":"it expires in 46h0m0s"},
  {"pass":true,"text":"the file parses: 1 issuers, 1 bindings"},{"pass":true,"text":"no issuer adds or changes a jwks_file"}]}`

const fakePBad = `{"id":"p-bad","base_version":7,"content_sha256":"` + sumP1 + `","proposer":"console:ops@aerol.example",
 "created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-28T10:00:00Z","status":"pending","content":"issuers: [",
 "checks":[{"pass":true,"text":"base version 7 is the version this gateway uses"},{"pass":false,"text":"the file does not parse: yaml: did not find expected node content"}]}`

const fakeP2 = `{"id":"p-2","base_version":7,"content_sha256":"` + sumP2 + `","proposer":"console:ops@aerol.example",
 "created_at":"2026-12-26T09:00:00Z","expires_at":"2026-12-28T09:00:00Z","status":"approved_not_taken","approved_at":"2026-12-26T11:55:00Z",
 "content":"issuers: []\n","changes":[],"checks":[{"pass":true,"text":"base version 7 is the version this gateway uses"}]}`

const fakeHelm = `{"content":"issuers:\n  - url: https://helm.corp.example\n","content_sha256":"` + sumHelm + `","base_version":7,"base_sha256":"` + sumCell + `",
 "changes":["+ issuer https://helm.corp.example"],"checks":[{"pass":true,"text":"the file parses: 1 issuers, 0 bindings"},{"pass":true,"text":"it becomes version 8"}]}`

const fakeRecoveryFile = `{"version":0,"source":"install","waiting":true,"cell_version":7,"recovery":{"cell_version":7,"cell_sha256":"` + sumCell + `"}}`

func newFakeGateway(t *testing.T) (*harness, *fakeGateway) {
	t.Helper()
	f := &fakeGateway{
		list: fakeSignInList, file: fakeSignInFile, helm: fakeHelm,
		details:      map[string]string{"p-1": fakeP1, "p-bad": fakePBad, "p-2": fakeP2},
		answerStatus: http.StatusOK,
		answerBody:   `{"version":8,"content_sha256":"` + sumP1 + `","approved_at":"2026-12-26T12:00:00Z","taken":true,"message":"approved; the cell took version 8","checks":[]}`,
		status:       map[string]int{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+agenttoolstest.Token {
			writeFakeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if s, ok := f.status[r.Method+" "+r.URL.Path]; ok {
			writeFakeJSON(w, s, map[string]string{"error": "identity-file approvals are made at a remote cell's gateways only, with sign-in identity on"})
			return
		}
		raw := func(body string) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
		const p = "/v1/identity/signin"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p+"/proposals":
			raw(f.list)
		case r.Method == http.MethodGet && r.URL.Path == p+"/file":
			raw(f.file)
		case r.Method == http.MethodGet && r.URL.Path == p+"/helm":
			raw(f.helm)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, p+"/proposals/"):
			body, ok := f.details[strings.TrimPrefix(r.URL.Path, p+"/proposals/")]
			if !ok {
				writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "the cell holds no such sign-in proposal: never made, withdrawn, approved already, or expired"})
				return
			}
			raw(body)
		case r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/approve")):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.approves = append(f.approves, body)
			if f.hangUp {
				conn, _, _ := w.(http.Hijacker).Hijack()
				_ = conn.Close()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.answerStatus)
			_, _ = w.Write([]byte(f.answerBody))
		default:
			writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "no route"})
		}
	}))
	t.Cleanup(f.srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = f.srv.URL
	h.app.now = func() time.Time { return signInNow }
	return h, f
}

func (f *fakeGateway) approveBodies() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.approves...)
}

// TestGetAndDescribeSignInProposals: the list, its notes (the version in
// use and who approved it; an approval the cell has not taken, with the
// time), and one proposal with each change and each check as words.
func TestGetAndDescribeSignInProposals(t *testing.T) {
	h, _ := newFakeGateway(t)
	for _, tc := range []struct {
		args   []string
		golden string
	}{
		{[]string{"get", "signinproposals"}, "get-signinproposals"},
		{[]string{"get", "signin-proposals", "-o", "wide"}, "get-signinproposals-wide"},
		{[]string{"get", "signinproposals", "-o", "name"}, "get-signinproposals-name"},
		{[]string{"get", "signinproposal", "p-1", "-o", "yaml"}, "get-signinproposal-yaml"},
		{[]string{"describe", "signinproposal", "p-1"}, "describe-signinproposal"},
		{[]string{"describe", "signin-proposal", "p-2"}, "describe-signinproposal-not-taken"},
		{[]string{"describe", "signinproposal", "p-bad"}, "describe-signinproposal-fail"},
		{[]string{"describe", "signinproposal", "p-1", "-o", "json"}, "describe-signinproposal-json"},
	} {
		code := h.run(tc.args...)
		if code != exitOK {
			t.Fatalf("%v = %d %s", tc.args, code, h.stderr.String())
		}
		checkGoldenIn(t, "signin", tc.golden+".golden", h.transcript(code))
	}
	if code := h.run("get", "signinproposals", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var list struct {
		Proposals []map[string]any `json:"proposals"`
	}
	h.jsonOut(&list)
	if len(list.Proposals) != 4 || list.Proposals[0]["id"] != "p-1" {
		t.Fatalf("list = %+v", list)
	}
}

func TestSignInProposalsRefusals(t *testing.T) {
	h, f := newFakeGateway(t)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"get", "signinproposals", "p-9"}, exitError, `sign-in proposal "p-9" not found`},
		{[]string{"get", "signinproposals", "-o", "bogus"}, exitUsage, "-o must be wide, json, yaml or name"},
		{[]string{"get", "signinproposals", "-l", "a=b"}, exitUsage, "-l selects by tag"},
		{[]string{"describe", "signinproposal"}, exitUsage, "expected one signinproposal name"},
		{[]string{"describe", "signinproposal", "p-1", "-o", "wide"}, exitUsage, "-o must be json or yaml"},
		{[]string{"describe", "signinproposal", "p-9"}, exitError, "the cell holds no such sign-in proposal"},
		{[]string{"delete", "signinproposal", "p-1"}, exitUsage, "delete does not take signinproposals"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	// Any node but a gateway: the hint says where approvals are made.
	f.status["GET /v1/identity/signin/proposals"] = http.StatusNotFound
	if code := h.run("get", "signinproposals"); code != exitError || !strings.Contains(h.stderr.String(), "hint: point aerolvm at one of your gateways") {
		t.Fatalf("not a gateway = %d %q", code, h.stderr.String())
	}
	delete(f.status, "GET /v1/identity/signin/proposals")
	// The proposal reads, the file does not.
	f.status["GET /v1/identity/signin/file"] = http.StatusForbidden
	if code := h.run("describe", "signinproposal", "p-1"); code != exitError {
		t.Fatalf("file unreadable = %d %q", code, h.stderr.String())
	}
	delete(f.status, "GET /v1/identity/signin/file")
	f.details["p-x"] = `{"id":1}`
	if code := h.run("describe", "signinproposal", "p-x"); code != exitError || !strings.Contains(h.stderr.String(), "unreadable sign-in proposal") {
		t.Fatalf("bad detail = %d %q", code, h.stderr.String())
	}
	f.list = `{"proposals":[1],"file":{}}`
	if code := h.run("get", "signinproposals"); code != exitError || !strings.Contains(h.stderr.String(), "unreadable sign-in proposal") {
		t.Fatalf("bad list = %d %q", code, h.stderr.String())
	}
	// No proposals, a gateway that waits, version 0.
	f.list = `{"proposals":[],"file":{"version":0,"source":"install","waiting":true}}`
	if code := h.run("get", "signinproposals"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	checkGoldenIn(t, "signin", "get-signinproposals-empty.golden", h.transcript(exitOK))
}

// TestApproveSignInProposal: the approval reads the proposal, shows it,
// asks, and sends the base and hash it showed. The cell took it (200), or
// the gateways hold it (202: "approved, not yet taken by the cell", with
// the time, exit 0).
func TestApproveSignInProposal(t *testing.T) {
	h, f := newFakeGateway(t)
	h.app.stdin = strings.NewReader("y\n")
	code := h.run("approve", "signinproposal", "p-1")
	if code != exitOK {
		t.Fatalf("approve = %d %s", code, h.stderr.String())
	}
	checkGoldenIn(t, "signin", "approve-taken.golden", h.transcript(code))
	got := f.approveBodies()
	if len(got) != 1 || got[0]["base_version"] != float64(7) || got[0]["content_sha256"] != sumP1 || got[0]["base_sha256"] != nil {
		t.Fatalf("approve body = %v", got)
	}

	f.answerStatus = http.StatusAccepted
	f.answerBody = `{"version":8,"content_sha256":"` + sumP1 + `","approved_at":"2026-12-26T11:59:00Z","taken":false,"message":"approved; the cell has not taken version 8 yet","checks":[]}`
	code = h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1)
	if code != exitOK {
		t.Fatalf("approve 202 = %d %s", code, h.stderr.String())
	}
	checkGoldenIn(t, "signin", "approve-not-taken.golden", h.transcript(code))

	// --json: the gateway's answer as is, and no review on stderr.
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", strings.ToUpper(sumP1), "--json"); code != exitOK || h.stderr.String() != "" {
		t.Fatalf("approve --json = %d %q", code, h.stderr.String())
	}
	var res map[string]any
	h.jsonOut(&res)
	if res["taken"] != false || res["version"] != float64(8) {
		t.Fatalf("json = %v", res)
	}
	// An answer with no time still says it.
	f.answerBody = `{"version":8,"taken":false,"message":"x","checks":[]}`
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitOK ||
		!strings.Contains(h.stdout.String(), "signinproposal/p-1: version 8 approved, not yet taken by the cell\n") {
		t.Fatalf("no time = %d %q", code, h.stdout.String())
	}
}

func TestApproveSignInProposalRefusals(t *testing.T) {
	h, f := newFakeGateway(t)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"approve"}, exitUsage, "expected a kind and a name"},
		{[]string{"approve", "widget", "x"}, exitUsage, `unknown kind "widget": approve takes signinproposals`},
		{[]string{"approve", "nodes", "wrk-1"}, exitUsage, "approve does not take nodes"},
		{[]string{"approve", "signinproposal"}, exitUsage, "name one sign-in proposal"},
		{[]string{"approve", "signinproposal", "p-1", "p-2"}, exitUsage, "name one sign-in proposal"},
		{[]string{"approve", "signinproposal", "p-1", "-o", "json"}, exitUsage, "approve takes no -o"},
		{[]string{"approve", "signinproposal", "p-1", "--yes"}, exitUsage, "--yes needs --sha256"},
		{[]string{"approve", "signinproposal", "p-1", "--sha256", "abc"}, exitUsage, "--sha256 must be 64 hex characters"},
		{[]string{"approve", "signinproposal", "p-1", "--force"}, exitUsage, "-force"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	// No terminal and no --yes: no one to ask, so nothing is read or sent.
	h.app.stdinIsTTY = false
	if code := h.run("approve", "signinproposal", "p-1"); code != exitUsage || !strings.Contains(h.stderr.String(), "stdin is not a terminal") {
		t.Fatalf("no tty = %d %q", code, h.stderr.String())
	}
	h.app.stdinIsTTY = true
	// A FAIL stops it with no question.
	h.app.stdin = strings.NewReader("y\n")
	code := h.run("approve", "signinproposal", "p-bad")
	if code != exitError {
		t.Fatalf("failed check = %d %q", code, h.stderr.String())
	}
	checkGoldenIn(t, "signin", "approve-check-failed.golden", h.transcript(code))
	// --sha256 of another file.
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP2); code != exitError || !strings.Contains(h.stderr.String(), "the file is not the one you named: its SHA-256 is "+sumP1) {
		t.Fatalf("other hash = %d %q", code, h.stderr.String())
	}
	// A "no".
	h.app.stdin = strings.NewReader("n\n")
	if code := h.run("approve", "signinproposal", "p-1"); code != exitError || !strings.HasSuffix(h.stderr.String(), "aerolvm: nothing approved\n") {
		t.Fatalf("no = %d %q", code, h.stderr.String())
	}
	if n := len(f.approveBodies()); n != 0 {
		t.Fatalf("a refused approval reached the gateway %d times", n)
	}
	// A missing proposal.
	if code := h.run("approve", "signinproposal", "p-9", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "no such sign-in proposal") {
		t.Fatalf("missing = %d %q", code, h.stderr.String())
	}

	// The gateway's own checks fail at the approval: 409 with the checks.
	f.answerStatus = http.StatusConflict
	f.answerBody = `{"taken":false,"message":"a check failed; nothing was approved","checks":[{"pass":true,"text":"you read it against version 7"},{"pass":false,"text":"the file changed since you read it: sha256 9999 now"}]}`
	code = h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1)
	if code != exitError {
		t.Fatalf("409 checks = %d", code)
	}
	checkGoldenIn(t, "signin", "approve-409-checks.golden", h.transcript(code))
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1, "--json"); code != exitError || !strings.Contains(h.stdout.String(), `"the file changed since you read it`) {
		t.Fatalf("409 checks json = %d %q", code, h.stdout.String())
	}
	// A 409 with no checks: another version won.
	f.answerBody = `{"error":"another identity-file version was approved since this one was read; nothing was approved: read it again"}`
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "aerolvm: another identity-file version was approved") {
		t.Fatalf("409 stale = %d %q", code, h.stderr.String())
	}
	// 410: the cell refused an expired proposal.
	f.answerStatus, f.answerBody = http.StatusGone, `{"error":"the proposal expired before the cell took the approval: ask for it again"}`
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "the proposal expired") {
		t.Fatalf("410 = %d %q", code, h.stderr.String())
	}
	// 200 that does not parse.
	f.answerStatus, f.answerBody = http.StatusOK, `not json`
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "unreadable approval answer") {
		t.Fatalf("bad 200 = %d %q", code, h.stderr.String())
	}
	// The answer is lost: the approval may have been made.
	f.hangUp = true
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "hint: the gateway may have approved it") {
		t.Fatalf("hang up = %d %q", code, h.stderr.String())
	}
	if n := len(f.approveBodies()); n != 6 {
		t.Fatalf("approve calls = %d, want 6 (one each, never retried)", n)
	}
}

// TestIdentityFile: the version in use, who approved it, and the approval
// the cell has not taken; the recovery state after a wiped Secret; the Helm
// file.
func TestIdentityFile(t *testing.T) {
	h, f := newFakeGateway(t)
	for _, tc := range []struct {
		args   []string
		golden string
		setup  func()
	}{
		{[]string{"identity-file"}, "identity-file", nil},
		{[]string{"identity-file", "show"}, "identity-file", nil},
		{[]string{"identity-file", "--json"}, "identity-file-json", nil},
		{[]string{"identity-file", "helm"}, "identity-file-helm", nil},
		{[]string{"identity-file", "helm", "--json"}, "identity-file-helm-json", nil},
		{[]string{"identity-file"}, "identity-file-recovery", func() { f.file = fakeRecoveryFile }},
		{[]string{"identity-file"}, "identity-file-no-cell", func() { f.file = `{"version":0,"source":"install","waiting":false}` }},
	} {
		if tc.setup != nil {
			tc.setup()
		}
		code := h.run(tc.args...)
		if code != exitOK {
			t.Fatalf("%v = %d %s", tc.args, code, h.stderr.String())
		}
		checkGoldenIn(t, "signin", tc.golden+".golden", h.transcript(code))
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"identity-file", "nope"}, exitUsage, `unknown subcommand "nope"`},
		{[]string{"identity-file", "show", "extra"}, exitUsage, `unexpected argument "extra"`},
		{[]string{"identity-file", "--bogus"}, exitUsage, "-bogus"},
		{[]string{"identity-file", "helm", "extra"}, exitUsage, `unexpected argument "extra"`},
		{[]string{"identity-file", "helm", "--bogus"}, exitUsage, "-bogus"},
		{[]string{"identity-file", "approve-helm", "extra"}, exitUsage, `unexpected argument "extra"`},
		{[]string{"identity-file", "approve-helm", "--bogus"}, exitUsage, "-bogus"},
		{[]string{"identity-file", "approve-helm", "--yes"}, exitUsage, "--yes needs --sha256 with the SHA-256 that `aerolvm identity-file helm` printed"},
	} {
		if code := h.run(tc.args...); code != tc.code || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v = %d %q", tc.args, code, h.stderr.String())
		}
	}
	f.file, f.helm = `{"version":"x"}`, `{"content":1}`
	if code := h.run("identity-file"); code != exitError || !strings.Contains(h.stderr.String(), "unreadable identity file state") {
		t.Fatalf("bad file = %d %q", code, h.stderr.String())
	}
	if code := h.run("identity-file", "helm"); code != exitError || !strings.Contains(h.stderr.String(), "unreadable Helm identity file") {
		t.Fatalf("bad helm = %d %q", code, h.stderr.String())
	}
	f.status["GET /v1/identity/signin/file"] = http.StatusNotFound
	f.status["GET /v1/identity/signin/helm"] = http.StatusNotFound
	for _, sub := range []string{"show", "helm", "approve-helm"} {
		if code := h.run("identity-file", sub); code != exitError || !strings.Contains(h.stderr.String(), "hint: point aerolvm at one of your gateways") {
			t.Fatalf("%s on a worker = %d %q", sub, code, h.stderr.String())
		}
	}
}

// TestApproveHelm: only after a wiped Secret, and then with the cell's
// version and hash and the Helm file's hash it showed.
func TestApproveHelm(t *testing.T) {
	h, f := newFakeGateway(t)
	// The Secret holds an approval: it stops before it asks.
	h.app.stdin = strings.NewReader("y\n")
	if code := h.run("identity-file", "approve-helm"); code != exitError || !strings.Contains(h.stderr.String(), "only after a wiped signer Secret") {
		t.Fatalf("no recovery = %d %q", code, h.stderr.String())
	}
	f.file = fakeRecoveryFile
	h.app.stdin = strings.NewReader("yes\n")
	code := h.run("identity-file", "approve-helm")
	if code != exitOK {
		t.Fatalf("approve-helm = %d %s", code, h.stderr.String())
	}
	checkGoldenIn(t, "signin", "approve-helm.golden", h.transcript(code))
	got := f.approveBodies()
	if len(got) != 1 || got[0]["base_version"] != float64(7) || got[0]["base_sha256"] != sumCell || got[0]["content_sha256"] != sumHelm {
		t.Fatalf("approve-helm body = %v", got)
	}
	if f.calls[len(f.calls)-1] != "POST /v1/identity/signin/helm/approve" {
		t.Fatalf("calls = %v", f.calls)
	}
	if code := h.run("identity-file", "approve-helm", "--yes", "--sha256", sumHelm, "--json"); code != exitOK || h.stderr.String() != "" {
		t.Fatalf("approve-helm --yes = %d %q", code, h.stderr.String())
	}
	// The Helm file changed since it was read.
	if code := h.run("identity-file", "approve-helm", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "its SHA-256 is "+sumHelm) {
		t.Fatalf("other hash = %d %q", code, h.stderr.String())
	}
	// A Helm file that does not parse.
	f.helm = `{"content":"x","content_sha256":"` + sumHelm + `","base_version":7,"base_sha256":"` + sumCell + `","checks":[{"pass":false,"text":"the file does not parse: x"}]}`
	if code := h.run("identity-file", "approve-helm", "--yes", "--sha256", sumHelm); code != exitError || !strings.Contains(h.stderr.String(), "a check failed: the file does not parse") {
		t.Fatalf("fail = %d %q", code, h.stderr.String())
	}
	f.helm = `{"content":1}`
	if code := h.run("identity-file", "approve-helm", "--yes", "--sha256", sumHelm); code != exitError || !strings.Contains(h.stderr.String(), "unreadable Helm identity file") {
		t.Fatalf("bad helm = %d %q", code, h.stderr.String())
	}
	if n := len(f.approveBodies()); n != 2 {
		t.Fatalf("approve-helm calls = %d, want 2", n)
	}
}

func TestSignInHelpers(t *testing.T) {
	if got := (signInProposal{Status: "new_word"}).status(); got != "new_word" {
		t.Fatalf("unknown status = %q", got)
	}
	// A Helm change or a rekey has no proposal.
	if got := pendingFrom(signInPending{Source: "helm"}); got != "helm" {
		t.Fatalf("pendingFrom helm = %q", got)
	}
	if got := shortSum(""); got != "-" {
		t.Fatalf("shortSum empty = %q", got)
	}
	if got := shortSum("abc"); got != "abc" {
		t.Fatalf("shortSum short = %q", got)
	}
	if got := approvedBy(signInNow, "", nil); got != "" {
		t.Fatalf("approvedBy none = %q", got)
	}
	if got := currentApprover(signInNow, signInFile{Version: 3}); got != "-" {
		t.Fatalf("currentApprover no name = %q", got)
	}
	past := signInNow.Add(-time.Hour)
	if got := whenUntil(signInNow, past); got != "2026-12-26T11:00:00Z (60m ago)" {
		t.Fatalf("whenUntil past = %q", got)
	}
}

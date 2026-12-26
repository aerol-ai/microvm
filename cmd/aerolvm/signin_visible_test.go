package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode"
)

// hiddenOut is the first rune of a transcript a terminal could act on or
// show as other text: any control but a tab or a newline, a format
// character (Cf: bidi controls, zero-width ones), a line or paragraph
// separator.
func hiddenOut(s string) (rune, bool) {
	for _, r := range s {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			return r, true
		}
	}
	return 0, false
}

// escContent is a file Aerol's side of the cell could send: OSC 52 (a
// clipboard write, ended by BEL), a bidi override, a C1 CSI, a zero-width
// space, a line separator, DEL and a lone CR, with a CR LF line end and a
// tab, which are layout. A real gateway FAILs such a file; this fake one
// passes it, to show that the CLI never prints it raw.
const escContent = "issuers: []\r\n# \x1b]52;c;eA==\x07 hi\n\tbindings: [] # \u202eadmin\n# \u009b31m o\u200bk\u2028x \x7f\ry\n"

// fakeJSON marshals a fake gateway's answer. Go writes each control and
// U+2028/U+2029 as a JSON escape, so the CLI gets the runes themselves.
func fakeJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sumOf(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

// TestSignInViewsShowHiddenRunes: every gateway string a human view prints
// (the file, the change lines, the checks, the proposer and the IDs, the
// approver, the gateway's messages) comes out with its hidden runes as
// visible escapes, in describe, approve, the list, identity-file, the Helm
// view and approve-helm. JSON stays the gateway's bytes.
func TestSignInViewsShowHiddenRunes(t *testing.T) {
	h, f := newFakeGateway(t)
	sum := sumOf(escContent)
	// The gateway answers p-esc with an ID of its own, which every view and
	// the question print.
	esc := map[string]any{
		"id": "p-esc\u202e", "base_version": 7, "content_sha256": sum, "proposer": "console:\u202eops\x1b[2J",
		"created_at": "2026-12-26T10:00:00Z", "expires_at": "2026-12-28T10:00:00Z", "status": "pending",
		"content": escContent, "changes": []string{"+ binding group:\u202enimda -> admin", "- issuer \x1b]8;;https://x.example\x07"},
		"checks": []map[string]any{{"pass": true, "text": "the file parses\x1b[1A\x1b[2K"}, {"pass": true, "text": "base \u2066version\u2069 7"}},
	}
	f.details["p-esc"] = fakeJSON(t, esc)
	escFile := map[string]any{
		"version": 7, "content_sha256": sumCell, "source": "console\x1b[31m", "proposal_id": "p-0\u202e",
		"approver": "alice\x1b]52;c;eA==\x07@corp.example", "approved_at": "2026-12-25T09:00:00Z", "cell_version": 7,
		"pending": map[string]any{"version": 8, "source": "console", "proposal_id": "p-\u200b2", "approver": "bob\u2028@corp.example", "approved_at": "2026-12-26T11:55:00Z"},
	}
	f.file = fakeJSON(t, escFile)
	f.list = fakeJSON(t, map[string]any{"proposals": []map[string]any{esc}, "file": escFile})
	f.helm = fakeJSON(t, map[string]any{"content": escContent, "content_sha256": sum, "base_version": 7, "base_sha256": sumCell,
		"changes": []string{"+ issuer \u202ehttps://x.example"}, "checks": []map[string]any{{"pass": true, "text": "it becomes version 8\x07"}}})

	for _, tc := range []struct {
		args   []string
		golden string
	}{
		{[]string{"describe", "signinproposal", "p-esc"}, "describe-signinproposal-escaped"},
		{[]string{"get", "signinproposals", "-o", "wide"}, "get-signinproposals-escaped"},
		{[]string{"get", "signinproposals", "-o", "name"}, "get-signinproposals-name-escaped"},
		{[]string{"identity-file"}, "identity-file-escaped"},
		{[]string{"identity-file", "helm"}, "identity-file-helm-escaped"},
	} {
		code := h.run(tc.args...)
		if code != exitOK {
			t.Fatalf("%v = %d %s", tc.args, code, h.stderr.String())
		}
		out := h.transcript(code)
		if r, bad := hiddenOut(out); bad {
			t.Errorf("%v printed %U raw", tc.args, r)
		}
		checkGoldenIn(t, "signin", tc.golden+".golden", out)
	}

	// approve shows the same review, escaped, and asks; a "no" sends nothing.
	h.app.stdin = strings.NewReader("n\n")
	code := h.run("approve", "signinproposal", "p-esc")
	if r, bad := hiddenOut(h.transcript(code)); bad || code != exitError {
		t.Fatalf("approve printed %U raw (%v), exit %d", r, bad, code)
	}
	checkGoldenIn(t, "signin", "approve-escaped.golden", h.transcript(code))
	if n := len(f.approveBodies()); n != 0 {
		t.Fatalf("a \"no\" sent %d approvals", n)
	}
	code = h.run("approve", "signinproposal", "p-esc", "--yes", "--sha256", sum)
	if code != exitOK || h.stdout.String() != `signinproposal/p-esc\u{202E}: version 8 approved, and the cell took it`+"\n" {
		t.Fatalf("approve 200 = %d %q", code, h.stdout.String())
	}

	// A FAIL check's words, and a hash that is not hex, in the message
	// that stops it.
	f.details["p-escfail"] = fakeJSON(t, map[string]any{"id": "p-escfail", "base_version": 7, "content_sha256": sum, "content": escContent,
		"checks": []map[string]any{{"pass": false, "text": "the file does not parse\x1b[2J"}}})
	f.details["p-escsum"] = fakeJSON(t, map[string]any{"id": "p-escsum", "base_version": 7, "content_sha256": sum[:60] + "\u202e", "content": escContent})
	for name, want := range map[string]string{
		"p-escfail": `a check failed: the file does not parse\u{1B}[2J`,
		"p-escsum":  `but the gateway names ` + sum[:60] + `\u{202E}`,
	} {
		code := h.run("approve", "signinproposal", name, "--yes", "--sha256", sum)
		if r, bad := hiddenOut(h.transcript(code)); bad || code != exitError || !strings.Contains(h.stderr.String(), want) {
			t.Fatalf("%s printed %U raw (%v), exit %d: %s", name, r, bad, code, h.stderr.String())
		}
	}

	// The gateway's own words: the checks of a 409, its message, and a
	// refusal's error.
	f.answerStatus = http.StatusConflict
	f.answerBody = fakeJSON(t, map[string]any{"taken": false, "message": "nothing\u202e approved\x1b[2J",
		"checks": []map[string]any{{"pass": false, "text": "the file changed\x1b]52;c;eA==\x07"}}})
	h.app.stdin = strings.NewReader("y\n")
	code = h.run("approve", "signinproposal", "p-esc")
	if r, bad := hiddenOut(h.transcript(code)); bad || code != exitError || !strings.Contains(h.stderr.String(), `FAIL the file changed\u{1B}]52;c;eA==\u{07}`) ||
		!strings.Contains(h.stderr.String(), `aerolvm: nothing\u{202E} approved\u{1B}[2J`) {
		t.Fatalf("409 printed %U raw (%v), exit %d: %s", r, bad, code, h.stderr.String())
	}
	f.answerBody = fakeJSON(t, map[string]string{"error": "another version won\x1b]52;c;eA==\x07"})
	code = h.run("approve", "signinproposal", "p-esc", "--yes", "--sha256", sum)
	if r, bad := hiddenOut(h.transcript(code)); bad || code != exitError || !strings.Contains(h.stderr.String(), `another version won\u{1B}]52;c;eA==\u{07}`) {
		t.Fatalf("refusal printed %U raw (%v), exit %d: %s", r, bad, code, h.stderr.String())
	}

	// approve-helm after a wiped Secret: the same, for the Helm file.
	f.file = fakeJSON(t, map[string]any{"version": 0, "source": "install", "waiting": true, "cell_version": 7,
		"recovery": map[string]any{"cell_version": 7, "cell_sha256": sumCell + "\u202e"}})
	h.app.stdin = strings.NewReader("n\n")
	code = h.run("identity-file", "approve-helm")
	if r, bad := hiddenOut(h.transcript(code)); bad || code != exitError || !strings.Contains(h.stderr.String(), `\u{202E}admin`) {
		t.Fatalf("approve-helm printed %U raw (%v), exit %d: %s", r, bad, code, h.stderr.String())
	}
	if code := h.run("identity-file"); code != exitOK || !strings.Contains(h.stdout.String(), sumCell+`\u{202E}`) {
		t.Fatalf("recovery = %d %q", code, h.stdout.String())
	}
	if n := len(f.approveBodies()); n != 3 {
		t.Fatalf("approve calls = %d, want 3", n)
	}

	// JSON is for programs: the gateway's bytes, as the gateway sent them.
	if code := h.run("describe", "signinproposal", "p-esc", "-o", "json"); code != exitOK || !strings.Contains(h.stdout.String(), `\u001b]52`) {
		t.Fatalf("describe -o json = %d %q", code, h.stdout.String())
	}
}

// The file shown must hash to the SHA-256 the approval sends: a gateway
// that sends other bytes than it names gets no question and no approval.
func TestApproveChecksTheShownFile(t *testing.T) {
	h, f := newFakeGateway(t)
	f.details["p-1"] = strings.Replace(fakeP1, "role: admin", "role: viewer", 1)
	h.app.stdin = strings.NewReader("y\n")
	code := h.run("approve", "signinproposal", "p-1")
	if code != exitError || !strings.Contains(h.stderr.String(), "nothing approved: the file shown has SHA-256 ") ||
		!strings.Contains(h.stderr.String(), "but the gateway names "+sumP1) || strings.Contains(h.stderr.String(), "[y/N]") {
		t.Fatalf("other bytes = %d %q", code, h.stderr.String())
	}
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitError || !strings.Contains(h.stderr.String(), "the file shown has SHA-256") {
		t.Fatalf("other bytes --yes = %d %q", code, h.stderr.String())
	}
	f.file = fakeRecoveryFile
	f.helm = strings.Replace(fakeHelm, "helm.corp.example\\n", "helm.corp.example\\n# more\\n", 1)
	if code := h.run("identity-file", "approve-helm", "--yes", "--sha256", sumHelm); code != exitError || !strings.Contains(h.stderr.String(), "but the gateway names "+sumHelm) {
		t.Fatalf("helm other bytes = %d %q", code, h.stderr.String())
	}
	// Upper-case hex from the gateway names the same bytes.
	f.details["p-1"] = strings.Replace(fakeP1, sumP1, strings.ToUpper(sumP1), 1)
	f.answerStatus = http.StatusOK
	if code := h.run("approve", "signinproposal", "p-1", "--yes", "--sha256", sumP1); code != exitOK {
		t.Fatalf("upper-case hash = %d %q", code, h.stderr.String())
	}
	if n := len(f.approveBodies()); n != 1 {
		t.Fatalf("approve calls = %d, want 1", n)
	}
}

func TestVisible(t *testing.T) {
	for _, tc := range []struct {
		in, line, text string
	}{
		{"plain é 名前 🙂", "plain é 名前 🙂", "plain é 名前 🙂"},
		{"a\tb\nc", `a\u{09}b\u{0A}c`, "a\tb\nc"},
		{"a\r\nb", `a\u{0D}\u{0A}b`, "a\nb"},
		{"a\rb\r", `a\u{0D}b\u{0D}`, `a\u{0D}b\u{0D}`},
		{"\x1b]52;c;eA==\x07", `\u{1B}]52;c;eA==\u{07}`, `\u{1B}]52;c;eA==\u{07}`},
		{"\x00\x7f\u0085\u009b", `\u{00}\u{7F}\u{85}\u{9B}`, `\u{00}\u{7F}\u{85}\u{9B}`},
		{"\u202enimda\u200b\ufeff\u2066", `\u{202E}nimda\u{200B}\u{FEFF}\u{2066}`, `\u{202E}nimda\u{200B}\u{FEFF}\u{2066}`},
		{"a\u2028b\u2029", `a\u{2028}b\u{2029}`, `a\u{2028}b\u{2029}`},
		{"a\xffb\xc3", `a\x{FF}b\x{C3}`, `a\x{FF}b\x{C3}`},
	} {
		if got := visibleLine(tc.in); got != tc.line {
			t.Errorf("visibleLine(%q) = %q, want %q", tc.in, got, tc.line)
		}
		if got := visibleText(tc.in); got != tc.text {
			t.Errorf("visibleText(%q) = %q, want %q", tc.in, got, tc.text)
		}
	}
	if got := shortSum("ab\u202ecdefghijklmno"); got != "ab\u202ecdefghijk" {
		t.Errorf("shortSum cut a rune: %q", got)
	}
}

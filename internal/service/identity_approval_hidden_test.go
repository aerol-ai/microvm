package service

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// hiddenRuneCases puts one rune of each class an admin cannot see as it is
// into the file's display_name, on line 4. A tab and a CR LF line end are
// the file's layout and pass.
var hiddenRuneCases = []struct {
	class string
	doc   []byte
	fail  string // "" when the file passes
}{
	{"C0: ESC", identityDoc("One\x1b]52;c;eA==\x07"), "line 4 holds U+001B"},
	{"C0: lone CR", identityDoc("One\rTwo"), "line 4 holds U+000D"},
	{"DEL", identityDoc("One\x7f"), "line 4 holds U+007F"},
	{"C1: CSI", identityDoc("One\u009b31m"), "line 4 holds U+009B"},
	{"Cf: bidi override", identityDoc("One\u202eowT"), "line 4 holds U+202E"},
	{"Cf: zero-width space", identityDoc("O\u200bne"), "line 4 holds U+200B"},
	{"Zl: line separator", identityDoc("One\u2028Two"), "line 4 holds U+2028"},
	{"Zp: paragraph separator", identityDoc("One\u2029Two"), "line 4 holds U+2029"},
	{"not UTF-8", identityDoc("One\xffTwo"), "line 4 holds bytes that are not UTF-8"},
	{"tab and CR LF", []byte(strings.ReplaceAll(string(identityDoc("One\tTwo")), "\n", "\r\n")), ""},
}

// A console proposal holding any of them gets a FAIL check: it is shown
// as such and can never be approved. The words name the rune and never
// hold it.
func TestSignInProposalWithHiddenRunes(t *testing.T) {
	rc := newRemoteCell(t)
	gw := started(t, rc, "gw-1", nil)
	ctx := oidcCtx("oidc:corp:alice")
	for i, tc := range hiddenRuneCases {
		id := "p_hidden_" + string(rune('a'+i))
		rc.st.propose(id, 0, tc.doc, gw.now, time.Hour)
		show, err := gw.svc.SignInProposal(ctx, id)
		if err != nil {
			t.Fatalf("%s: read: %v", tc.class, err)
		}
		if got := firstFail(show.Checks); !strings.HasPrefix(got, tc.fail) || (tc.fail == "") != (got == "") {
			t.Errorf("%s: the view's first FAIL is %q, want %q", tc.class, got, tc.fail)
		}
		if tc.fail == "" {
			continue
		}
		for _, c := range show.Checks {
			if strings.ContainsFunc(c.Text, func(r rune) bool {
				return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
			}) {
				t.Errorf("%s: a check holds the rune itself: %q", tc.class, c.Text)
			}
		}
		out, err := gw.svc.ApproveSignInProposal(ctx, id, approveReq(0, tc.doc))
		if !errors.Is(err, ErrSignInApprovalChecks) || !strings.HasPrefix(firstFail(out.Checks), tc.fail) {
			t.Errorf("%s: approve = %v, first FAIL %q", tc.class, err, firstFail(out.Checks))
		}
	}
	if rc.st.current() != nil || gw.floor(t).Version != 0 || len(gw.sink.approvals()) != 0 {
		t.Fatal("a file with a hidden rune was approved")
	}
}

// The Helm file goes through the same check, in the view, in the admin's
// approval after a wiped Secret, and in the pass that signs a Helm change
// by itself: such a change is logged and not signed.
func TestHelmFileWithHiddenRunes(t *testing.T) {
	for _, tc := range hiddenRuneCases {
		_, checks := helmChecks(tc.doc, signInBase{}, nil)
		if got := firstFail(checks); !strings.HasPrefix(got, tc.fail) || (tc.fail == "") != (got == "") {
			t.Errorf("%s: helmChecks first FAIL %q, want %q", tc.class, got, tc.fail)
		}
	}
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)
	gw.signingPass()
	if cur := rc.st.current(); cur == nil || cur.Version != 1 {
		t.Fatalf("the install file was not signed: %+v", cur)
	}
	helm.set(identityDoc("One\u202eowT"))
	gw.signingPass()
	logs := gw.logs.String()
	if rc.st.current().Version != 1 || !strings.Contains(logs, "is not signed: line 4 holds U+202E") || strings.ContainsRune(logs, 0x202e) {
		t.Fatalf("a Helm change with U+202E: version %d; logs %s", rc.st.current().Version, logs)
	}
}

package service

import (
	"bytes"
	"errors"
	"expvar"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/identity"
)

// hiddenRuneCases puts one rune of each class an admin cannot see as it is
// into the file's display_name, on line 4. A tab and a CR LF line end are
// the file's layout and pass. The two zero-width joiners pass in the
// customer's Helm file only (helmFail ""); a console proposal, which Aerol
// writes, may not hold them.
var hiddenRuneCases = []struct {
	class    string
	doc      []byte
	fail     string // a console proposal's first FAIL; "" when it passes
	helmFail string // the Helm file's
}{
	{"C0: ESC", identityDoc("One\x1b]52;c;eA==\x07"), "line 4 holds U+001B", "line 4 holds U+001B"},
	{"C0: lone CR", identityDoc("One\rTwo"), "line 4 holds U+000D", "line 4 holds U+000D"},
	{"DEL", identityDoc("One\x7f"), "line 4 holds U+007F", "line 4 holds U+007F"},
	{"C1: CSI", identityDoc("One\u009b31m"), "line 4 holds U+009B", "line 4 holds U+009B"},
	{"Cf: bidi override", identityDoc("One\u202eowT"), "line 4 holds U+202E", "line 4 holds U+202E"},
	{"Cf: zero-width space", identityDoc("O\u200bne"), "line 4 holds U+200B", "line 4 holds U+200B"},
	{"Cf: word joiner", identityDoc("O\u2060ne"), "line 4 holds U+2060", "line 4 holds U+2060"},
	{"Cf: zero-width non-joiner", identityDoc("\u0645\u06cc\u200c\u062e\u0648\u0627\u0645"), "line 4 holds U+200C", ""},
	{"Cf: zero-width joiner", identityDoc("\u0915\u094d\u200d\u0937"), "line 4 holds U+200D", ""},
	{"Zl: line separator", identityDoc("One\u2028Two"), "line 4 holds U+2028", "line 4 holds U+2028"},
	{"Zp: paragraph separator", identityDoc("One\u2029Two"), "line 4 holds U+2029", "line 4 holds U+2029"},
	{"not UTF-8", identityDoc("One\xffTwo"), "line 4 holds bytes that are not UTF-8", "line 4 holds bytes that are not UTF-8"},
	{"tab and CR LF", []byte(strings.ReplaceAll(string(identityDoc("One\tTwo")), "\n", "\r\n")), "", ""},
}

// holdsTheRune reports a check's words that hold a hidden rune itself.
func holdsTheRune(text string) bool {
	return strings.ContainsFunc(text, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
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
			if holdsTheRune(c.Text) {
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

// helmRefusedCount is aerolvm_identity_helm_refused_total{key}.
func helmRefusedCount(key string) int64 {
	m, _ := expvar.Get("aerolvm_identity_helm_refused_total").(*expvar.Map)
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// The Helm file goes through the same check, in the view, in the admin's
// approval after a wiped Secret, and in the pass that signs a Helm change
// by itself, but the joiners pass in it.
func TestHelmFileWithHiddenRunes(t *testing.T) {
	for _, tc := range hiddenRuneCases {
		_, checks, reason := helmChecks(tc.doc, signInBase{}, nil)
		got := firstFail(checks)
		if !strings.HasPrefix(got, tc.helmFail) || (tc.helmFail == "") != (got == "") {
			t.Errorf("%s: helmChecks first FAIL %q, want %q", tc.class, got, tc.helmFail)
		}
		if want := map[bool]string{true: "", false: helmRefusedHidden}[tc.helmFail == ""]; reason != want {
			t.Errorf("%s: reason %q, want %q", tc.class, reason, want)
		}
		for _, c := range checks {
			if holdsTheRune(c.Text) {
				t.Errorf("%s: a check holds the rune itself: %q", tc.class, c.Text)
			}
		}
	}
}

// A Helm change a check refuses is not signed. The pass logs it at most
// every signInApprovalLogEvery, and counts it each time by reason
// (aerolvm_identity_helm_refused_total, alert
// SandboxdIdentityHelmChangeRefused), until the Helm values are fixed.
func TestHelmChangeRefusedIsCounted(t *testing.T) {
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)
	gw.signingPass()
	if cur := rc.st.current(); cur == nil || cur.Version != 1 {
		t.Fatalf("the install file was not signed: %+v", cur)
	}

	// A Persian name with a zero-width non-joiner: the customer's own, so
	// signed.
	persian := identityDoc("\u0645\u06cc\u200c\u062e\u0648\u0627\u0645")
	helm.set(persian)
	gw.signingPass()
	if cur := rc.st.current(); cur.Version != 2 || !bytes.Equal(cur.Content, persian) {
		t.Fatalf("a Helm change with U+200C: version %d", cur.Version)
	}

	for _, tc := range []struct {
		reason, log string
		raw         []byte
	}{
		{helmRefusedHidden, "is not signed: line 4 holds U+202E", identityDoc("One\u202eowT")},
		{helmRefusedParse, "is not signed: the file does not parse", []byte("version: 1\nissuers: [\n")},
		{helmRefusedSize, "is not signed: the file is", bytes.Repeat([]byte("#"), identity.MaxFileBytes+1)},
	} {
		before := helmRefusedCount(tc.reason)
		gw.logs.Reset()
		helm.set(tc.raw)
		gw.signingPass()
		gw.signingPass()
		logs := gw.logs.String()
		if got := helmRefusedCount(tc.reason) - before; got != 2 {
			t.Errorf("%s: counted %d times in 2 passes, want 2", tc.reason, got)
		}
		if rc.st.current().Version != 2 || strings.Count(logs, tc.log) != 1 || !strings.Contains(logs, "reason="+tc.reason) {
			t.Errorf("%s: version %d; logs %s", tc.reason, rc.st.current().Version, logs)
		}
		if strings.ContainsRune(logs, 0x202e) {
			t.Errorf("%s: the log holds U+202E itself", tc.reason)
		}
	}

	// Fixed: signed, and no longer counted.
	before := helmRefusedCount(helmRefusedHidden) + helmRefusedCount(helmRefusedParse) + helmRefusedCount(helmRefusedSize)
	helm.set(identityDoc("Fixed"))
	gw.signingPass()
	gw.signingPass()
	if rc.st.current().Version != 3 || inForce(gw.approvedNode) != "Fixed" {
		t.Fatalf("the fixed file: version %d, in force %q", rc.st.current().Version, inForce(gw.approvedNode))
	}
	if after := helmRefusedCount(helmRefusedHidden) + helmRefusedCount(helmRefusedParse) + helmRefusedCount(helmRefusedSize); after != before {
		t.Fatalf("a signed file was counted as refused: %d → %d", before, after)
	}
}

package identity

import (
	"crypto/ed25519"
	"testing"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// HeldKeyID names the key that signed the version in use. Refusal says
// what Offer would refuse, with nothing held, counted or logged: a
// gateway asks it before the admin's approval after a wiped Secret, which
// only a version refused for an unknown key allows.
func TestApprovedFilesHeldKeyAndRefusal(t *testing.T) {
	var none *ApprovedFiles
	if none.HeldKeyID() != "" || none.Refusal(ApprovedFile{Version: 1, Approval: []byte("x")}, nil) != "" {
		t.Fatal("a nil check names a key or a refusal")
	}
	r := newApprovedRig(t, nil)
	v1, v2 := approvedDoc("One"), approvedDoc("Two")
	if r.files.HeldKeyID() != "" {
		t.Fatal("a key before any version")
	}
	if r.files.Refusal(ApprovedFile{Content: v1}, nil) != "" || r.files.Refusal(ApprovedFile{Version: 1, Content: v1}, nil) != "" {
		t.Fatal("a refusal of no approval")
	}
	r.hold(t, 1, v1)
	want, err := signing.KeyID(r.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if got := r.files.HeldKeyID(); got != want {
		t.Fatalf("HeldKeyID = %q, want %q", got, want)
	}
	_, lost, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	unknown := ApprovedFile{Version: 2, Content: v2, Approval: approve(t, lost, SignInFromHelm, testCell, 1, v1, 2, v2)}
	counts := map[string]int64{}
	for _, reason := range []string{ApprovalRefusedOlder, ApprovalRefusedUnknownKey} {
		counts[reason] = approvalRefusedCount(reason)
	}
	logs := r.logs.Len()
	for name, tc := range map[string]struct {
		f    ApprovedFile
		want string
	}{
		"the version in use":  {r.file(t, SignInFromHelm, 0, nil, 1, v1), ApprovalRefusedOlder},
		"a lost key":          {unknown, ApprovalRefusedUnknownKey},
		"the next version":    {r.file(t, SignInFromHelm, 1, v1, 2, v2), ""},
		"another file's base": {r.file(t, SignInFromHelm, 1, v2, 2, v2), ApprovalRefusedBase},
	} {
		if got := r.files.Refusal(tc.f, nil); got != tc.want {
			t.Errorf("%s: Refusal = %q, want %q", name, got, tc.want)
		}
	}
	if r.files.HeldVersion() != 1 || r.files.HeldKeyID() != want {
		t.Fatal("Refusal moved the version in use")
	}
	for reason, n := range counts {
		if approvalRefusedCount(reason) != n {
			t.Errorf("Refusal counted %s", reason)
		}
	}
	if r.logs.Len() != logs {
		t.Fatalf("Refusal logged: %s", r.logs.String()[logs:])
	}
}

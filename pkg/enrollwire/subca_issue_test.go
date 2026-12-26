package enrollwire_test

import (
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
)

// What the service writes into the first-issue Secret reads back as the
// sign-back it took, and passes the same CheckSubCA on the operator's
// side. A Secret with no certificate in it holds nothing yet.
func TestSubCAIssueSecretRoundTrip(t *testing.T) {
	if got := enrollwire.SubCAIssueSecret("prod"); got != "prod-sub-ca-issue" {
		t.Fatalf("SubCAIssueSecret = %q", got)
	}
	p := enrolltest.NewPKI(t)
	back := p.SignBack(t, nil)
	data := enrollwire.SubCAIssueData(back)
	if len(data) != 3 {
		t.Fatalf("the service writes %d keys, want 3", len(data))
	}
	// The operator's own key sits beside them in the same Secret.
	data[enrollwire.SubCAIssueCSRKey] = []byte(p.CSR)
	got, ok := enrollwire.SubCAIssueSignBack(data)
	if !ok || got != back {
		t.Fatalf("read back %v %+v, want %+v", ok, got, back)
	}
	if _, err := enrollwire.CheckSubCA(string(data[enrollwire.SubCAIssueCSRKey]), got, time.Now()); err != nil {
		t.Fatalf("CheckSubCA on what came back: %v", err)
	}
	for name, d := range map[string]map[string][]byte{
		"none":                nil,
		"the CSR alone":       {enrollwire.SubCAIssueCSRKey: []byte(p.CSR)},
		"a blank certificate": {enrollwire.SubCAIssueCertificateKey: []byte(" \n"), enrollwire.SubCAIssueChainKey: []byte(back.Chain)},
	} {
		if _, ok := enrollwire.SubCAIssueSignBack(d); ok {
			t.Errorf("%s: read a sign-back", name)
		}
	}
}

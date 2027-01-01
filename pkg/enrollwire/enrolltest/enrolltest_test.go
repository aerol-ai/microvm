package enrolltest

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"runtime"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// TestFakeKeepsTheContract: the fake moves only forward, answers a repeat
// as it stands, and runs CheckSubCA on every sign-back.
func TestFakeKeepsTheContract(t *testing.T) {
	ctx := context.Background()
	p := NewPKI(t)
	f := &Fake{}
	f.Add("t", Enrollment{State: enrollwire.StateCSRHandedOut, CSR: p.CSR, Domain: "edge.example"})

	if _, ok := f.Get("none"); ok {
		t.Fatal("Get found a token never added")
	}
	if f.Update("none", func(*Enrollment) { t.Fatal("edit ran") }) {
		t.Fatal("Update found a token never added")
	}
	// Start and Link do nothing out of order.
	if !f.Start("t", "cred", "") || !f.Link("t") {
		t.Fatal("Start or Link lost the token")
	}
	if e, _ := f.Get("t"); e.State != enrollwire.StateCSRHandedOut || e.Credential != "" {
		t.Fatalf("out of order: %+v", e)
	}

	wide := p.SignBack(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false })
	if _, err := f.SendSubCA(ctx, "t", wide); enrollwire.CodeOf(err) != enrollwire.CodeSubCARefused {
		t.Fatalf("a sign-back CheckSubCA refuses: %v", err)
	}
	back := p.SignBack(t, nil)
	a, err := f.SendSubCA(ctx, "t", back)
	if err != nil || a.State != enrollwire.StateSignedSubCABack || a.RetryAfterSeconds != 5 || a.CSR != p.CSR || a.Domain != "edge.example" {
		t.Fatalf("sign-back: %v, %v", a, err)
	}
	if _, err := f.SendSubCA(ctx, "t", p.SignBack(t, nil)); enrollwire.CodeOf(err) != enrollwire.CodeWrongState {
		t.Fatalf("another sign-back after one was taken: %v", err)
	}
	if !f.Start("t", "cred", "") || !f.Link("t") {
		t.Fatal("Start or Link lost the token")
	}
	for _, call := range []func() (enrollwire.TradeAnswer, error){
		func() (enrollwire.TradeAnswer, error) { return f.Trade(ctx, "t") },
		func() (enrollwire.TradeAnswer, error) { return f.SendSubCA(ctx, "t", back) },
	} {
		if a, err := call(); err != nil || a != (enrollwire.TradeAnswer{State: enrollwire.StateLinked}) {
			t.Fatalf("Linked: %v, %v", a, err)
		}
	}
	if e, _ := f.Get("t"); e.Calls != 5 {
		t.Fatalf("calls = %d; want 5", e.Calls)
	}

	f.Update("t", func(e *Enrollment) { e.Revoked = true })
	if _, err := f.Trade(ctx, "t"); enrollwire.CodeOf(err) != enrollwire.CodeTokenRevoked {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := f.SendSubCA(ctx, "none", back); enrollwire.CodeOf(err) != enrollwire.CodeTokenInvalid {
		t.Fatalf("unknown: %v", err)
	}
	f.Err = errors.New("down")
	if _, err := f.Trade(ctx, "t"); err != f.Err {
		t.Fatalf("Err: %v", err)
	}
}

// TestFakeClock: CheckSubCA runs at Now.
func TestFakeClock(t *testing.T) {
	p := NewPKI(t)
	f := &Fake{Now: func() time.Time { return time.Now().Add(2 * 365 * 24 * time.Hour) }}
	f.Add("t", Enrollment{State: enrollwire.StateCSRHandedOut, CSR: p.CSR})
	if _, err := f.SendSubCA(context.Background(), "t", p.SignBack(t, nil)); enrollwire.CodeOf(err) != enrollwire.CodeSubCARefused {
		t.Fatalf("a sign-back run out by the fake's clock: %v", err)
	}
}

// TestPKI: what NewPKI makes passes the contract's checks, and CSR makes
// the shapes a test asks for.
func TestPKI(t *testing.T) {
	p := NewPKI(t)
	sub, err := enrollwire.CheckSubCA(p.CSR, p.SignBack(t, nil), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !sub.Anchor.Equal(p.Root) || !sub.DataPlaneCA[0].Equal(p.DataPlane) || len(sub.Warnings) != 0 {
		t.Fatalf("sub-CA: %+v", sub)
	}
	// Limits is what CheckCSR wants; Extensions carries each field.
	name := pkix.Name{CommonName: "x", Organization: []string{enrollwire.SubCAOrganization}}
	if _, err := enrollwire.CheckCSR(CSR(t, Key(t), name, Limits())); err != nil {
		t.Fatal(err)
	}
	if exts := Extensions(t, Limits()); len(exts) != 3 {
		t.Fatalf("Extensions = %d extensions; want basic constraints, key usage and extended key usage", len(exts))
	}
	limited := Limits()
	limited.PermittedDNSDomains = []string{"n.example"}
	if exts := Extensions(t, limited); len(exts) != 4 {
		t.Fatalf("Extensions with name limits = %d extensions; want 4", len(exts))
	}
	if _, err := enrollwire.CheckCSR(CSR(t, Key(t), name, limited)); err == nil {
		t.Fatal("a CSR asking for name limits passed")
	}

	_, c := Serve(t, &Fake{})
	if _, err := c.Trade(context.Background(), "a-token-no-enrollment-has-0123456789"); enrollwire.CodeOf(err) != enrollwire.CodeTokenInvalid {
		t.Fatalf("Serve: %v", err)
	}
}

// TestNewPKIWithRoot: the edit reaches the root before it is signed (a
// root with path length 1, as the managed install makes it), the data
// plane CA still chains to it, and a sub-CA signed under it passes with
// no path length warning.
func TestNewPKIWithRoot(t *testing.T) {
	p := NewPKIWithRoot(t, func(c *x509.Certificate) { c.MaxPathLen = 1 })
	if p.Root.MaxPathLen != 1 || p.Root.MaxPathLenZero {
		t.Fatalf("root path length %d", p.Root.MaxPathLen)
	}
	if err := p.DataPlane.CheckSignatureFrom(p.Root); err != nil {
		t.Fatal(err)
	}
	loose := func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }
	sub, err := enrollwire.CheckSubCA(p.CSR, p.SignBack(t, loose), time.Now())
	if err != nil || len(sub.Warnings) != 0 {
		t.Fatalf("%v %q", err, sub.Warnings)
	}
	if NewPKI(t).Root.MaxPathLen != -1 {
		t.Fatal("NewPKI's root has a path length")
	}
}

// TestFakeAnswers: what each state hands out, and when to come back.
func TestFakeAnswers(t *testing.T) {
	ctx := context.Background()
	f := &Fake{}
	for tok, e := range map[string]Enrollment{
		"reserved":  {State: enrollwire.StateReserved},
		"handed":    {State: enrollwire.StateCSRHandedOut, CSR: "csr"},
		"signed":    {State: enrollwire.StateSignedSubCABack, CSR: "csr"},
		"starting":  {State: enrollwire.StateCellStarting, CSR: "csr", Credential: "cred", CABundle: "bundle"},
		"linked":    {State: enrollwire.StateLinked, CSR: "csr", Credential: "cred"},
		"withLogin": {State: enrollwire.StateReserved, Domain: "edge.example"},
	} {
		f.Add(tok, e)
	}
	for _, tc := range []struct {
		tok  string
		want enrollwire.TradeAnswer
	}{
		{"reserved", enrollwire.TradeAnswer{State: enrollwire.StateReserved, RetryAfterSeconds: 5}},
		{"handed", enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut, CSR: "csr"}},
		{"signed", enrollwire.TradeAnswer{State: enrollwire.StateSignedSubCABack, CSR: "csr", RetryAfterSeconds: 5}},
		{"starting", enrollwire.TradeAnswer{State: enrollwire.StateCellStarting, CSR: "csr", Credential: "cred", CABundle: "bundle", RetryAfterSeconds: 5}},
		{"linked", enrollwire.TradeAnswer{State: enrollwire.StateLinked}},
		{"withLogin", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Domain: "edge.example", RetryAfterSeconds: 5}},
	} {
		if got, err := f.Trade(ctx, tc.tok); err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", tc.tok, got, err, tc.want)
		}
	}
}

// fatalTB stands in for a test, to see the helpers stop it on a failure.
// Fatal ends the goroutine, as testing.T's does.
type fatalTB struct {
	testing.TB
	failed bool
}

func (f *fatalTB) Helper() {}
func (f *fatalTB) Fatal(...any) {
	f.failed = true
	runtime.Goexit()
}

// fails runs f against a fatalTB and reports whether it called Fatal.
func fails(f func(tb testing.TB)) bool {
	tb := &fatalTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(tb)
	}()
	<-done
	return tb.failed
}

// failingSigner refuses to sign.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("no")
}

// TestHelpersFailTheTest: a helper that cannot do its job stops the test
// instead of handing back something half made.
func TestHelpersFailTheTest(t *testing.T) {
	p := NewPKI(t)
	for name, f := range map[string]func(tb testing.TB){
		"Sign with a signer that fails": func(tb testing.TB) {
			Sign(tb, &x509.Certificate{SerialNumber: big.NewInt(1)}, nil, p.RootKey.Public(), failingSigner{p.RootKey})
		},
		"RawCSR with a signer that fails": func(tb testing.TB) {
			RawCSR(tb, failingSigner{p.SubKey}, SubCAName)
		},
		"SignBack of a CSR CheckCSR refuses": func(tb testing.TB) {
			bad := *p
			bad.CSR = "nope"
			bad.SignBack(tb, nil)
		},
	} {
		if !fails(f) {
			t.Errorf("%s: the helper did not fail the test", name)
		}
	}
	if fails(func(tb testing.TB) {
		Sign(tb, &x509.Certificate{SerialNumber: big.NewInt(1)}, nil, p.RootKey.Public(), p.RootKey)
	}) {
		t.Fatal("a good Sign failed the test")
	}
}

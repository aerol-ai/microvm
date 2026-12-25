package enrolltest

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// TestFakeKeepsTheContract: the fake moves only forward, answers a repeat
// as it stands, and runs CheckSubCA on every sign-back.
func TestFakeKeepsTheContract(t *testing.T) {
	ctx := context.Background()
	p := NewPKI(t, "a.example", "b.example")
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

	wide := p.SignBack(t, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"a.example"} })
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
	if len(p.Names) != 1 || p.Names[0] != "cell.example" {
		t.Fatalf("names = %q", p.Names)
	}
	sub, err := enrollwire.CheckSubCA(p.CSR, p.SignBack(t, nil), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !sub.Anchor.Equal(p.Root) || !sub.DataPlaneCA[0].Equal(p.DataPlane) || len(sub.Warnings) != 0 {
		t.Fatalf("sub-CA: %+v", sub)
	}
	if _, err := enrollwire.CheckCSRNames(p.CSR, p.Names); err != nil {
		t.Fatalf("NewPKI's CSR against its own names: %v", err)
	}
	// Limits is what CheckCSR wants; Extensions carries each field.
	name := pkix.Name{CommonName: "x", Organization: []string{enrollwire.SubCAOrganization}}
	if _, err := enrollwire.CheckCSR(CSR(t, Key(t), name, Limits([]string{"n.example"}))); err != nil {
		t.Fatal(err)
	}
	if exts := Extensions(t, Limits(nil)); len(exts) != 4 {
		t.Fatalf("Extensions = %d extensions; want basic constraints, name constraints, key usage and extended key usage", len(exts))
	}
	open := Limits([]string{"n.example"})
	open.ExcludedIPRanges = nil
	if _, err := enrollwire.CheckCSR(CSR(t, Key(t), name, open)); err == nil {
		t.Fatal("a CSR with IP addresses open passed")
	}

	_, c := Serve(t, &Fake{})
	if _, err := c.Trade(context.Background(), "t"); enrollwire.CodeOf(err) != enrollwire.CodeTokenInvalid {
		t.Fatalf("Serve: %v", err)
	}
}

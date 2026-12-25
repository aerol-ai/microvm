package hostport

import "testing"

// Ready is ingress proxy routing's start-up probe (#1997): it sets up the
// chains and jumps once, as the first rule write would, and fails while
// this node cannot (a pod without root), so routing refuses before it
// engages. After a success the rules need no second bootstrap.
func TestForwarderReady(t *testing.T) {
	m := newMem()
	m.failOn = "ChainExists"
	f := New(m, nil)
	if err := f.Ready(); err == nil {
		t.Fatal("Ready with a backend that cannot read its chains = nil, want the error")
	}
	m.failOn = ""
	if err := f.Ready(); err != nil {
		t.Fatalf("Ready = %v", err)
	}
	if len(m.chains["nat/PREROUTING"]) != 1 || len(m.chains["filter/FORWARD"]) != 1 {
		t.Fatalf("Ready did not set up the jumps: %v", m.chains)
	}
	if err := f.Ready(); err != nil {
		t.Fatalf("second Ready = %v", err)
	}
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", false)); err != nil {
		t.Fatal(err)
	}
	if got := len(m.chains["nat/PREROUTING"]); got != 1 {
		t.Fatalf("PREROUTING has %d jumps after Ready and Ensure, want 1", got)
	}
}

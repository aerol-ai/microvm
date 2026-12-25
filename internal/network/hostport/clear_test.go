package hostport

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Clear is what a node that stopped forwarding (SB_HOSTPORT_FORWARDING=
// false) runs for the rules an earlier boot wrote: a new process, so it
// knows nothing of them in memory. It removes every rule of ours from the
// kernel, keeps rules that are not ours, drops the old flows, and creates
// nothing: no chain, no jump, no ip_forward change. With no chains there
// is nothing to do and no error.
func TestForwarderClear(t *testing.T) {
	m := newMem()
	earlier := New(m, nil)
	for hp, addr := range map[int]string{22000: "10.0.0.5:5432", 22001: "10.1.0.9:22001"} {
		if err := earlier.Ensure(hp, dnat(addr, true)); err != nil {
			t.Fatal(err)
		}
	}
	m.chains["nat/"+ChainNAT] = append(m.chains["nat/"+ChainNAT], "-p tcp -m tcp --dport 9 -j RETURN")
	jumps := len(m.chains["nat/PREROUTING"])
	forwards := ipForwardCalls

	fl := &flushLog{}
	f := New(m, fl.flush)
	if err := f.Clear(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"nat/" + ChainPost, "filter/" + ChainFwd} {
		if len(m.chains[c]) != 0 {
			t.Errorf("%s keeps %v", c, m.chains[c])
		}
	}
	if got := m.chains["nat/"+ChainNAT]; len(got) != 1 || !strings.Contains(got[0], "--dport 9") {
		t.Errorf("%s = %v, want only the rule that is not ours", ChainNAT, got)
	}
	slices.Sort(fl.ports)
	if !slices.Equal(fl.ports, []int{22000, 22001}) {
		t.Errorf("conntrack flushes = %v, want [22000 22001]", fl.ports)
	}
	if len(m.chains["nat/PREROUTING"]) != jumps || ipForwardCalls != forwards {
		t.Error("Clear set up a jump or ip_forward")
	}
	if len(f.Ports()) != 0 {
		t.Errorf("Ports = %v after Clear", f.Ports())
	}
	if err := f.Clear(); err != nil || len(fl.ports) != 2 {
		t.Fatalf("second Clear: err=%v flushes=%v, want a no-op", err, fl.ports)
	}

	// A host where routing never forwarded: no chain, nothing made.
	bare := newMem()
	if err := New(bare, nil).Clear(); err != nil {
		t.Fatal(err)
	}
	if len(bare.chains) != 4 {
		t.Errorf("Clear made chains: %v", bare.chains)
	}

	for _, op := range []string{"ChainExists", "List", "Delete"} {
		m := newMem()
		if err := New(m, nil).Ensure(22000, dnat("10.0.0.5:5432", false)); err != nil {
			t.Fatal(err)
		}
		m.failOn = op
		if err := New(m, nil).Clear(); err == nil || !strings.Contains(err.Error(), op+" failed") {
			t.Errorf("Clear with %s failing = %v, want its error", op, err)
		}
	}
	m = newMem()
	if err := New(m, nil).Ensure(22000, dnat("10.0.0.5:5432", false)); err != nil {
		t.Fatal(err)
	}
	if err := New(m, func(int) error { return errors.New("boom") }).Clear(); err == nil || !strings.Contains(err.Error(), "flush conntrack") {
		t.Errorf("Clear with the flush failing = %v", err)
	}
}

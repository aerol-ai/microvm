package hostport

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// gateChain holds the first chain check until release, so a second
// ensureChains can pass the fast path and then find the chains already
// published once it takes the lock.
type gateChain struct {
	*memBackend
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (g *gateChain) ChainExists(table, chain string) (bool, error) {
	g.once.Do(func() {
		close(g.entered)
		<-g.release
	})
	return g.memBackend.ChainExists(table, chain)
}

func TestEnsureChainsSecondWaiterSeesReady(t *testing.T) {
	g := &gateChain{memBackend: newMem(), entered: make(chan struct{}), release: make(chan struct{})}
	f := New(g, nil)
	errc := make(chan error, 2)
	go func() { errc <- f.ensureChains() }()
	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first ensureChains never checked a chain")
	}
	go func() { errc <- f.ensureChains() }()
	time.Sleep(50 * time.Millisecond)
	close(g.release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errc:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ensureChains did not finish")
		}
	}
}

type failOpOn struct {
	*memBackend
	op, table, chain string
}

func (b *failOpOn) Append(table, chain string, spec ...string) error {
	if b.op == "Append" && table == b.table && chain == b.chain {
		return errors.New("append " + chain)
	}
	return b.memBackend.Append(table, chain, spec...)
}

func (b *failOpOn) Delete(table, chain string, spec ...string) error {
	if b.op == "Delete" && table == b.table && chain == b.chain {
		return errors.New("delete " + chain)
	}
	return b.memBackend.Delete(table, chain, spec...)
}

func TestRuleErrorsPastTheFirstChain(t *testing.T) {
	masq := dnat("10.1.0.9:80", true)
	for _, tc := range []struct {
		name, op, table, chain string
		set                    bool
	}{
		{"masquerade append", "Append", "nat", ChainPost, false},
		{"forward delete", "Delete", "filter", ChainFwd, false},
		{"masquerade delete", "Delete", "nat", ChainPost, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMem()
			b := &failOpOn{memBackend: m, op: tc.op, table: tc.table, chain: tc.chain}
			f := New(b, nil)
			err := f.Ensure(23100, masq)
			if tc.op == "Append" {
				if err == nil {
					t.Fatal("append of the masquerade rule succeeded")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Remove(23100); err == nil {
				t.Fatal("delete of a later rule succeeded")
			}
		})
	}
}

// A rule this process remembers can already be gone from the kernel (a
// flush between the two). Deleting it is a no-op, not an error.
func TestDeleteOfARuleTheKernelAlreadyDropped(t *testing.T) {
	m := newMem()
	f := New(m, nil)
	if err := f.Ensure(23110, dnat("10.0.0.5:1", true)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	for _, c := range []string{"nat/" + ChainNAT, "nat/" + ChainPost, "filter/" + ChainFwd} {
		m.chains[c] = []string{}
	}
	m.mu.Unlock()
	if err := f.Remove(23110); err != nil {
		t.Fatalf("a rule already gone: %v", err)
	}
}

func TestSetOfARememberedTarget(t *testing.T) {
	m := newMem()
	f := New(m, nil)
	first := dnat("10.0.0.5:1", false)
	if err := f.Set(23120, &first); err != nil {
		t.Fatal(err)
	}
	second := dnat("10.0.0.6:2", false)
	if err := f.Set(23120, &second); err != nil {
		t.Fatalf("replacing a target this process wrote: %v", err)
	}
	if f.rules[23120] != second {
		t.Fatalf("remembered %+v", f.rules[23120])
	}
	m.failOn = "Delete"
	third := dnat("10.0.0.7:3", false)
	if err := f.Set(23120, &third); err == nil {
		t.Fatal("a delete of the remembered rules was hidden")
	}
}

// A rule another process wrote that already matches the target is left in
// place. A rule that is not ours is left by reconcile.
func TestForeignRuleAlreadyMatchesAndForeignNoise(t *testing.T) {
	m := newMem()
	old := New(m, nil)
	tgt := dnat("10.0.0.8:9", true)
	if err := old.Ensure(23130, tgt); err != nil {
		t.Fatal(err)
	}
	before := m.deletes
	f := New(m, nil)
	if err := f.Set(23130, &tgt); err != nil {
		t.Fatal(err)
	}
	if m.deletes != before {
		t.Fatalf("a matching foreign rule was deleted (%d)", m.deletes-before)
	}
	m.mu.Lock()
	m.chains["nat/"+ChainNAT] = append(m.chains["nat/"+ChainNAT], "-p tcp -j ACCEPT")
	m.mu.Unlock()
	if err := f.Reconcile(map[int]Target{23130: tgt}); err != nil {
		t.Fatal(err)
	}
	kept := false
	for _, r := range m.rules("nat", ChainNAT) {
		if strings.Contains(r, "-j ACCEPT") && !strings.Contains(r, commentPrefix) {
			kept = true
		}
	}
	if !kept {
		t.Fatal("a rule that is not ours was removed")
	}
}

func TestReconcileChainBootstrapError(t *testing.T) {
	m := newMem()
	m.failOn = "ChainExists"
	if err := New(m, nil).Reconcile(map[int]Target{}); err == nil {
		t.Fatal("reconcile with no chains succeeded")
	}
}

func TestNewIPTablesBackend(t *testing.T) {
	// No iptables binary (darwin) takes the error return. Where the binary
	// exists, the success return is what a host with iptables gets.
	b, err := NewIPTablesBackend()
	if err != nil {
		return
	}
	if b == nil {
		t.Fatal("nil backend")
	}
}

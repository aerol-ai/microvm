package netrules

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestEnsureChainConcurrentLatchFastPath(t *testing.T) {
	be := &memBackend{}
	mgr := &Manager{enabled: true, ipt: be, userChain: ChainAerolvmUser}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := mgr.EnsureChain(); err != nil {
				t.Errorf("EnsureChain: %v", err)
			}
		}()
	}
	wg.Wait()
	if !mgr.chainReady.Load() {
		t.Fatal("chainReady should latch")
	}
}

func TestEnsureBridgeForwardAcceptSkipsExistingRules(t *testing.T) {
	be := &memBackend{}
	mgr := &Manager{enabled: true, ipt: be, userChain: ChainAerolvmUser}
	mgr.SetBridgeSubnet("10.88.0.0/16")
	if err := be.Insert("filter", ChainAerolvmUser, 1, "-s", "10.88.0.0/16", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	if err := be.Insert("filter", ChainAerolvmUser, 1, "-d", "10.88.0.0/16", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ensureBridgeForwardAccept(); err != nil {
		t.Fatalf("ensureBridgeForwardAccept: %v", err)
	}
	if be.countMatching("ACCEPT") != 2 {
		t.Fatalf("rules = %v", be.rules)
	}
}

type keepLastFailBackend struct{ memBackend }

func (*keepLastFailBackend) KeepLast(string, [][]string) error {
	return errors.New("bridge keep boom")
}

func TestEnsureBridgeForwardAcceptKeepLastError(t *testing.T) {
	mgr := &Manager{enabled: true, ipt: &keepLastFailBackend{}, userChain: ChainAerolvmUser}
	mgr.SetBridgeSubnet("10.88.0.0/16")
	if err := mgr.EnsureChain(); err == nil || !strings.Contains(err.Error(), "bridge keep boom") || mgr.chainReady.Load() {
		t.Fatalf("err = %v, want the error and no latch", err)
	}
	// The ticker's re-assert reports it too.
	if err := mgr.ReassertChain(); err == nil || !strings.Contains(err.Error(), "bridge keep boom") {
		t.Fatalf("ReassertChain err = %v, want the error", err)
	}
}

func TestReassertChainPropagatesBootstrapErrors(t *testing.T) {
	mgr := &Manager{enabled: true, ipt: &failingBootstrap{failChain: true}, userChain: ChainAerolvmUser}
	if err := mgr.ReassertChain(); err == nil {
		t.Fatal("want chain error")
	}
	mgr = &Manager{enabled: true, ipt: &failingBootstrap{failJump: true}, userChain: ChainAerolvmUser}
	if err := mgr.ReassertChain(); err == nil {
		t.Fatal("want jump error")
	}
}

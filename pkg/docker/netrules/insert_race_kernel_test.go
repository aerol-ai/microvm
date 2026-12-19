//go:build linux && kerneltest

package netrules

// F8 on a real kernel, in a privileged Linux container:
//
//	go test -tags kerneltest ./pkg/docker/netrules/ -run KernelInsertRace -v
//
// Several "sandboxes" get an egress policy and lose it again, all at once,
// with the floor's jump on top of the user chain, so each rule goes in at
// position 2 and the rule it found there is often a neighbour's that the
// neighbour's clear is deleting at that moment. The clears are checked
// too: their rule listings are read while the other addresses commit.

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

func TestKernelInsertRaceWithTeardown(t *testing.T) {
	for _, tc := range []struct {
		name        string
		allow, deny []string
		chains      []string // the chains the policy writes
	}{
		// SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT's list, as on the EKS run.
		{"private default", []string{"10.96.0.10/32"}, []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}, []string{ChainAerolvmUser}},
		// An allowlist also writes AEROLVM-INPUT at position 2.
		{"allowlist", []string{"1.1.1.0/24", "8.8.8.0/24"}, nil, []string{ChainAerolvmUser, ChainAerolvmInput}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetFloorsForTest()
			t.Cleanup(ResetFloorsForTest)
			freshFilter(t)
			m := kernelManager(t, true)
			if err := m.SetFloor(netip.MustParsePrefix("10.99.0.0/16"), []netip.Prefix{netip.MustParsePrefix("169.254.169.254/32")}); err != nil {
				t.Fatal(err)
			}
			const workers, rounds = 8, 150
			var (
				mu         sync.Mutex
				applyFail  int
				firstApply error
				clearFail  int
				firstClear error
				wg         sync.WaitGroup
			)
			for w := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for r := range rounds {
						ip := fmt.Sprintf("10.99.%d.%d", 10+w, r%200+2)
						aerr := m.ApplyEgressPolicy(ip, tc.allow, tc.deny)
						cerr := m.ClearEgressPolicy(ip, tc.allow, tc.deny)
						mu.Lock()
						if aerr != nil {
							applyFail++
							if firstApply == nil {
								firstApply = aerr
							}
						}
						if cerr != nil {
							clearFail++
							if firstClear == nil {
								firstClear = cerr
							}
						}
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			t.Logf("%d of %d applies failed (first: %v); %d of %d clears failed (first: %v)",
				applyFail, workers*rounds, firstApply, clearFail, workers*rounds, firstClear)
			if applyFail+clearFail != 0 {
				t.Fatalf("calls failed, want none")
			}
			// Nothing of any worker is left, and the floor's jump is still first.
			out := iptablesS(t, tc.chains...)
			if strings.Contains(out, "sbx-egress") {
				t.Fatalf("policy rules left behind:\n%s", out)
			}
			first, err := exec.Command("iptables", "-w", "-S", ChainAerolvmUser, "1").CombinedOutput()
			if err != nil || !strings.Contains(string(first), "-j "+ChainAerolvmFloor) {
				t.Fatalf("first rule %q (%v), want the floor's jump", first, err)
			}
		})
	}
}

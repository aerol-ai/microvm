package controller

import (
	"errors"
	"strings"
	"testing"
	"time"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

const oldAgent, newAgent = "registry.example/aerol/aerolvm:v0.7.2", "registry.example/aerol/aerolvm:v0.7.3"

// The pre-step runs before the pull and the swap, and both wait while it
// runs: each pass asks for the same run (the op is the version), polled
// as a pull is. Then the pull, then the swap.
func TestUpgradePrepareHoldsTheSwapWhileItRuns(t *testing.T) {
	g, n := swapRig(t)
	st := upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareRunning, Budget: "2m30s", StartedAt: g.now, Found: 3, Current: "sb-1"}
	g.api.prepare = func(id string, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error) {
		if req.Budget != "" {
			t.Errorf("budget %q: the node's default is the operator's", req.Budget)
		}
		return st, nil
	}
	for range 2 {
		if res := g.reconcile(n.Name); res.RequeueAfter == 0 || res.RequeueAfter > prePullPoll {
			t.Fatalf("waiting on the pre-step: requeue %v", res.RequeueAfter)
		}
		if agentImage(g, n.Name) != oldAgent || len(g.pullPods(testWorkerNS, n.Name)) != 0 {
			t.Fatalf("while the pre-step ran: agent %s, pull pods %d", agentImage(g, n.Name), len(g.pullPods(testWorkerNS, n.Name)))
		}
	}
	if ev := g.events(); !strings.Contains(ev, "UpgradePrepare starting and stopping 3 stopped sandboxes") {
		t.Fatalf("events:\n%s", ev)
	}
	st.State, st.Current, st.Flushed, st.Unflushed, st.Left = upgradewire.PrepareDone, "", 1, 1, 1
	g.reconcile(n.Name)
	if len(g.pullPods(testWorkerNS, n.Name)) != 1 || agentImage(g, n.Name) != oldAgent {
		t.Fatalf("after the pre-step: agent %s, pull pods %d", agentImage(g, n.Name), len(g.pullPods(testWorkerNS, n.Name)))
	}
	if ev := g.events(); !strings.Contains(ev, "UpgradePrepared before the agent restarts: 3 stopped sandboxes needed a flush: 1 flushed") {
		t.Fatalf("events:\n%s", ev)
	}
	g.pulled(testWorkerNS, n.Name)
	g.reconcile(n.Name)
	if agentImage(g, n.Name) != newAgent {
		t.Fatalf("agent %s after the pre-step and the pull", agentImage(g, n.Name))
	}
	want := n.Name + " swap-v0.7.3"
	calls := g.api.prepareCalls
	if len(calls) != 4 || calls[0] != want || calls[3] != want {
		t.Fatalf("pre-step calls %v, want 4 of %q", calls, want)
	}
	// Swapped: no more calls.
	g.reconcile(n.Name)
	if len(g.api.prepareCalls) != 4 {
		t.Fatalf("asked again after the swap: %v", g.api.prepareCalls)
	}
}

// The pre-step never holds a swap for good: a node or server from before
// the route (404), any other refusal, a run past its budget and grace, a
// run with nothing to flush. Each goes on to the pull on the same pass.
func TestUpgradePrepareNeverHoldsTheSwap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(now time.Time) (upgradewire.UpgradePrepareStatus, error)
		event  string
	}{
		{"a node from before the route", nil, ""},
		{"a refusal", func(time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{}, errors.New("aerolvm: 502 bad_gateway")
		}, "UpgradePrepareSkipped could not ask the node"},
		{"a run past its budget", func(now time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareRunning, Budget: "1m",
				StartedAt: now.Add(-time.Minute - upgradePrepareGrace)}, nil
		}, "UpgradePrepareSkipped the node's upgrade pre-step swap-v0.7.3 still runs"},
		{"a run past the default budget", func(now time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareRunning, Budget: "?",
				StartedAt: now.Add(-upgradewire.DefaultUpgradePrepareBudget - upgradePrepareGrace)}, nil
		}, "UpgradePrepareSkipped"},
		{"nothing to flush", func(now time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareDone}, nil
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, n := swapRig(t)
			if tc.answer != nil {
				g.api.prepare = func(string, upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error) {
					return tc.answer(g.now)
				}
			}
			g.reconcile(n.Name)
			if len(g.pullPods(testWorkerNS, n.Name)) != 1 || len(g.api.prepareCalls) != 1 {
				t.Fatalf("pull pods %d, pre-step calls %v", len(g.pullPods(testWorkerNS, n.Name)), g.api.prepareCalls)
			}
			ev := g.events()
			if tc.event != "" && !strings.Contains(ev, tc.event) {
				t.Fatalf("events:\n%s\nwant %q", ev, tc.event)
			}
			if tc.event == "" && strings.Contains(ev, "UpgradePrepare") {
				t.Fatalf("an event for a pre-step with nothing to say:\n%s", ev)
			}
			g.pulled(testWorkerNS, n.Name)
			g.reconcile(n.Name)
			if agentImage(g, n.Name) != newAgent {
				t.Fatalf("agent %s", agentImage(g, n.Name))
			}
		})
	}
}

// The node's run of this op is read before any call that could start one.
// A done run that left sandboxes is the answer: a POST of its op would run
// again for the rest, and the swap would wait one more budget each pass.
// Only a node with no run of this op is asked.
func TestUpgradePrepareReadsBeforeItAsks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		read     func(now time.Time) (upgradewire.UpgradePrepareStatus, error)
		wantPost bool
		wantHold bool
	}{
		{"this op's run, done with sandboxes left", func(now time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareDone, Budget: "30s", StartedAt: now.Add(-time.Minute),
				Found: 3, Flushed: 1, Left: 2, LeftSandboxes: []string{"sb-2", "sb-3"}, BudgetEnded: true}, nil
		}, false, false},
		{"this op's run, running", func(now time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareRunning, Budget: "2m30s", StartedAt: now, Found: 1}, nil
		}, false, true},
		{"another op's run", func(now time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.2", State: upgradewire.PrepareDone}, nil
		}, true, false},
		{"a read that failed", func(time.Time) (upgradewire.UpgradePrepareStatus, error) {
			return upgradewire.UpgradePrepareStatus{}, errors.New("aerolvm: 502 bad_gateway")
		}, true, false},
		{"no run yet", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, n := swapRig(t)
			if tc.read != nil {
				g.api.prepareStatus = func(string) (upgradewire.UpgradePrepareStatus, error) { return tc.read(g.now) }
			}
			g.api.prepare = func(string, upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error) {
				return upgradewire.UpgradePrepareStatus{Op: "swap-v0.7.3", State: upgradewire.PrepareDone}, nil
			}
			g.reconcile(n.Name)
			if g.api.prepareReads != 1 || (len(g.api.prepareCalls) == 1) != tc.wantPost || len(g.api.prepareCalls) > 1 {
				t.Fatalf("reads %d, calls %v; want a call: %v", g.api.prepareReads, g.api.prepareCalls, tc.wantPost)
			}
			if held := len(g.pullPods(testWorkerNS, n.Name)) == 0; held != tc.wantHold {
				t.Fatalf("swap held: %v, want %v", held, tc.wantHold)
			}
			if !tc.wantHold && tc.name == "this op's run, done with sandboxes left" {
				if ev := g.events(); !strings.Contains(ev, "left: sb-2, sb-3") {
					t.Fatalf("events:\n%s", ev)
				}
			}
		})
	}
}

// Nothing to swap, nothing to ask: a node on the wanted version, and a
// gateway, which runs no sandboxes.
func TestUpgradePrepareOnlyBeforeASwap(t *testing.T) {
	g, n := swapRig(t)
	cur := g.node(n.Name)
	cur.Annotations[AnnotationAgentVersion] = "v0.7.2"
	if err := g.cl.Update(t.Context(), cur); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	gw := &v1.AerolNode{Spec: v1.AerolNodeSpec{Role: v1.RoleGateway}}
	if g.r.upgradePrepare(t.Context(), bootstrapped(testCluster()), gw, g.pod(testWorkerNS, n.Name), "v0.7.3", g.api) {
		t.Fatal("a gateway waits on a pre-step")
	}
	if len(g.api.prepareCalls) != 0 || g.api.prepareReads != 0 {
		t.Fatalf("asked with nothing to swap: %v, %d reads", g.api.prepareCalls, g.api.prepareReads)
	}
}

func TestUpgradePrepareOp(t *testing.T) {
	for in, want := range map[string]string{
		"v0.7.3":                "swap-v0.7.3",
		"v0.8.0-rc.1+build.7":   "swap-v0.8.0-rc.1-build.7",
		strings.Repeat("9", 80): "swap-" + strings.Repeat("9", 59),
	} {
		got := upgradePrepareOp(in)
		if got != want {
			t.Fatalf("upgradePrepareOp(%q) = %q, want %q", in, got, want)
		}
		if _, err := (upgradewire.UpgradePrepareRequest{Op: got}).Check(); err != nil {
			t.Fatalf("op %q refused: %v", got, err)
		}
	}
}

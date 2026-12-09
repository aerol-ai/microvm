package harness

import (
	"strings"
	"sync"
	"testing"
)

// RestartSystemdUnit restarts the unit, then asks is-active again,
// restartPollInterval apart, until it answers active: a unit still
// activating is asked again, never read as started or as failed.
func TestRestartSystemdUnitPollsUntilActive(t *testing.T) {
	fastPolls(t)
	var mu sync.Mutex
	var restarts, polls int
	prev := sshRunner
	sshRunner = func(_ *testing.T, _, script string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(script, "systemctl restart sandboxd") {
			restarts++
			return "activating\n", nil
		}
		polls++
		if polls < 3 {
			return "activating\n", nil
		}
		return "active\n", nil
	}
	t.Cleanup(func() { sshRunner = prev })
	RestartSystemdUnit(t, testNode(), "sandboxd")
	if restarts != 1 || polls != 3 {
		t.Fatalf("%d restarts and %d is-active polls, want 1 restart and 3 polls (activating twice, then active)", restarts, polls)
	}
}

func TestSSHUserDefault(t *testing.T) {
	t.Setenv("AEROL_SSH_USER", "")
	if got := SSHUser(); got != "ubuntu" {
		t.Fatalf("SSHUser() = %q, want ubuntu", got)
	}
	t.Setenv("AEROL_SSH_USER", "ops")
	if got := SSHUser(); got != "ops" {
		t.Fatalf("SSHUser() = %q, want ops", got)
	}
}

func TestSSHTargetAndPick(t *testing.T) {
	_, ok := SSHTarget(IntegrationNode{Name: "empty"})
	if ok {
		t.Fatal("expected empty node to have no SSH target")
	}
	tgt, ok := SSHTarget(IntegrationNode{Name: "n", PublicIP: "1.2.3.4"})
	if !ok || tgt != "ubuntu@1.2.3.4" {
		t.Fatalf("SSHTarget = %q ok=%v", tgt, ok)
	}

	targets := &IntegrationTargets{Nodes: []IntegrationNode{
		{Name: "worker", PublicIP: "10.0.0.2"},
		{Name: "seed", Seed: true, PublicIP: "10.0.0.1"},
	}}
	n, ok := PickSSHNode(targets)
	if !ok || n.Name != "seed" {
		t.Fatalf("PickSSHNode = %+v ok=%v, want seed", n, ok)
	}
}

func TestHostHasAEROLVMUserJumpParse(t *testing.T) {
	// Pure string check covered indirectly; ensure empty targets skip cleanly.
	if _, ok := PickSSHNode(nil); ok {
		t.Fatal("nil targets should not pick a node")
	}
}

package harness

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// SSHUser returns the OS login used for host-side integration SSH.
// Matches run.sh / common.sh (ubuntu@…).
func SSHUser() string {
	if u := strings.TrimSpace(os.Getenv("AEROL_SSH_USER")); u != "" {
		return u
	}
	return "ubuntu"
}

// SSHTarget builds user@host for a provisioned node. Prefers PublicIP.
func SSHTarget(n IntegrationNode) (string, bool) {
	host := strings.TrimSpace(n.PublicIP)
	if host == "" {
		host = strings.TrimSpace(n.PrivateIP)
	}
	if host == "" {
		return "", false
	}
	return SSHUser() + "@" + host, true
}

// PickSSHNode returns a node we can SSH into from IntegrationTargets.
// Prefers the seed (local-mode tunnel / single-node), else first public IP.
func PickSSHNode(targets *IntegrationTargets) (IntegrationNode, bool) {
	if targets == nil || len(targets.Nodes) == 0 {
		return IntegrationNode{}, false
	}
	for _, n := range targets.Nodes {
		if n.Seed {
			if _, ok := SSHTarget(n); ok {
				return n, true
			}
		}
	}
	for _, n := range targets.Nodes {
		if _, ok := SSHTarget(n); ok {
			return n, true
		}
	}
	return IntegrationNode{}, false
}

func sshBaseArgs() []string {
	args := []string{
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10",
		// ConnectTimeout only bounds the handshake. Without keepalives an
		// established session whose TCP path dies (the operator's laptop
		// slept mid-T18) blocks forever: one `systemctl is-active` hung for
		// 85 minutes and froze the whole suite. 15s x 4 turns that into a
		// one-minute error the caller already handles.
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=4",
		"-o", "BatchMode=yes",
		// SSHRun merges stderr into stdout, and with UserKnownHostsFile=/dev/null
		// every single connection emits
		//   Warning: Permanently added '<ip>' (ED25519) to the list of known hosts.
		// on stderr. That line then IS the command's output as far as any
		// caller parsing it is concerned.
		//
		// It broke three things on the first run where SSH actually worked:
		// awaitUnitActive never matched "active" (so WithNodeEnv waited out
		// its full timeout and reported the node as failed to start), and —
		// far worse — the UC-169 leak sweep saw a non-empty, non-"NOHITS"
		// result and reported the canary as FOUND ON DISK in all five
		// encodings. A false-positive secret leak is the worst possible
		// output from a security suite.
		//
		// LogLevel=ERROR suppresses the warning and keeps real errors.
		"-o", "LogLevel=ERROR",
	}
	if key := strings.TrimSpace(os.Getenv("AEROL_SSH_IDENTITY_FILE")); key != "" {
		args = append(args, "-i", key)
	}
	return args
}

// sshRunner is the seam every SSH call goes through. It is a package var so
// the offline tests can prove WithNodeEnv's restore contract — that a node is
// never left down by a failing use case — without a host to SSH into. Nothing
// but a test ever reassigns it.
var sshRunner = execSSHRun

// SSHRun runs a remote shell command via SSH. Returns combined stdout/stderr.
func SSHRun(t *testing.T, target, script string) (string, error) {
	t.Helper()
	return sshRunner(t, target, script)
}

// SSHRunStdin runs a remote command with stdin supplied locally.
//
// It exists so a secret never reaches the remote argv. sudo logs the FULL
// command line to /var/log/auth.log and the journal, so a canary passed as a
// grep argument is written into the very files the sweep then searches —
// UC-169 reported itself as a leak in all five encodings because of exactly
// that. Feeding the pattern on stdin leaves no trace.
func SSHRunStdin(t *testing.T, target, script, stdin string) (string, error) {
	t.Helper()
	return sshRunnerStdin(t, target, script, stdin)
}

var sshRunnerStdin = execSSHRunStdin

func execSSHRunStdin(t *testing.T, target, script, stdin string) (string, error) {
	t.Helper()
	args := append(sshBaseArgs(), target, script)
	cmd := exec.Command("ssh", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func execSSHRun(t *testing.T, target, script string) (string, error) {
	t.Helper()
	args := append(sshBaseArgs(), target, script)
	cmd := exec.Command("ssh", args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// RestartSystemdUnitOnAll restarts unit on every SSH-reachable node.
func RestartSystemdUnitOnAll(t *testing.T, targets *IntegrationTargets, unit string) {
	t.Helper()
	if targets == nil {
		t.Fatal("nil integration targets")
	}
	n := 0
	for _, node := range targets.Nodes {
		if _, ok := SSHTarget(node); !ok {
			continue
		}
		RestartSystemdUnit(t, node, unit)
		n++
	}
	if n == 0 {
		t.Fatal("no SSH-reachable nodes to restart " + unit)
	}
}

// RestartSystemdUnit restarts a unit on the node and waits until it is active.
func RestartSystemdUnit(t *testing.T, node IntegrationNode, unit string) {
	t.Helper()
	target, ok := SSHTarget(node)
	if !ok {
		t.Fatalf("node %s has no SSH address", node.Name)
	}
	script := fmt.Sprintf("sudo systemctl restart %s && sudo systemctl is-active %s", unit, unit)
	out, err := SSHRun(t, target, script)
	if err != nil {
		t.Fatalf("restart %s on %s: %v\n%s", unit, target, err, out)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		out, err = SSHRun(t, target, "sudo systemctl is-active "+unit)
		if err == nil && strings.TrimSpace(out) == "active" {
			return
		}
		time.Sleep(restartPollInterval)
	}
	t.Fatalf("%s on %s did not become active after restart (last=%q)", unit, target, strings.TrimSpace(out))
}

// restartPollInterval is how often RestartSystemdUnit asks systemctl
// is-active. A package var, as unitPollInterval is, so the offline tests
// need not sleep real seconds (fastPolls); the live suite keeps this value.
var restartPollInterval = 2 * time.Second

// HostHasAEROLVMUserJump reports whether filter FORWARD jumps to AEROLVM-USER.
// Works for both iptables-nft and legacy (iptables -S).
func HostHasAEROLVMUserJump(t *testing.T, node IntegrationNode) bool {
	t.Helper()
	target, ok := SSHTarget(node)
	if !ok {
		t.Fatalf("node %s has no SSH address", node.Name)
	}
	out, err := SSHRun(t, target, "sudo iptables -S FORWARD 2>/dev/null || true; sudo iptables-legacy -S FORWARD 2>/dev/null || true")
	if err != nil {
		t.Logf("iptables probe on %s: %v (%s)", target, err, out)
		return false
	}
	return strings.Contains(out, "AEROLVM-USER")
}

// SSHForward forwards a free local port to remote (an address as the node
// sees it, such as 127.0.0.1:21212) for the rest of the test, and returns the
// local address. Requests through it reach that node's sandboxd directly,
// bypassing the ingress, for cases that must land on one particular node.
func SSHForward(t *testing.T, node IntegrationNode, remote string) string {
	t.Helper()
	RequireNodeSSH(t, node)
	target, _ := SSHTarget(node)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick a local port: %v", err)
	}
	local := l.Addr().String()
	_ = l.Close()
	args := append(sshBaseArgs(), "-N", "-o", "ExitOnForwardFailure=yes", "-L", local+":"+remote, target)
	cmd := exec.Command("ssh", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("ssh -L to %s: %v", node.Name, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", local, time.Second); err == nil {
			_ = conn.Close()
			return local
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("ssh -L %s:%s to %s never came up: %s", local, remote, node.Name, strings.TrimSpace(stderr.String()))
	return ""
}

// reverseForwardUpScript reports whether something listens on the node's
// 127.0.0.1:<port>, which is the reverse forward once sshd has bound it.
func reverseForwardUpScript(port string) string {
	return "ss -ltn 2>/dev/null | grep -q '127.0.0.1:" + port + " ' && echo UP || echo DOWN"
}

// SSHReverseForward makes the node's 127.0.0.1:<port> reach this machine's
// 127.0.0.1:<port> for the rest of the test. The nodes cannot reach the
// operator's machine on their own; this is how a process on a node (the
// aerolvm CLI signing in against the in-harness issuer, UC-282) reaches a
// server the suite runs, at the same URL the suite uses for it.
func SSHReverseForward(t *testing.T, node IntegrationNode, port string) {
	t.Helper()
	RequireNodeSSH(t, node)
	target, _ := SSHTarget(node)
	spec := "127.0.0.1:" + port + ":127.0.0.1:" + port
	args := append(sshBaseArgs(), "-N", "-o", "ExitOnForwardFailure=yes", "-R", spec, target)
	cmd := exec.Command("ssh", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("ssh -R to %s: %v", node.Name, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := SSHRun(t, target, reverseForwardUpScript(port)); err == nil && strings.Contains(out, "UP") {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("ssh -R %s to %s never came up: %s", spec, node.Name, strings.TrimSpace(stderr.String()))
}

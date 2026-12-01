package firecracker

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// toolboxd-init.sh moves a template VM's root onto the overlay when the
// kernel command line asks for it (rootOverlayBootArg), before anything
// else runs, and mounts the pseudo-filesystems again on the new root.
// These tests run the real script with its system paths pointed at a
// scratch folder and its commands stubbed to record what they were asked.

// runInitScript runs toolboxd-init.sh with cmdline as /proc/cmdline. The
// stub toolboxd exits overlayExit for --root-overlay. It returns the log of
// mount, mkdir and toolboxd calls, and the script's stderr.
func runInitScript(t *testing.T, cmdline string, overlayExit int) (calls []string, stderr string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	bin := filepath.Join(dir, "bin")
	etc := filepath.Join(dir, "etc")
	for _, d := range []string{bin, etc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("mount", `echo "mount $*" >> `+log+"\n")
	stub("mkdir", `echo "mkdir $*" >> `+log+"\n")
	toolboxd := filepath.Join(bin, "toolboxd")
	stub("toolboxd", fmt.Sprintf("echo \"toolboxd $*\" >> %s\n[ \"$1\" = --root-overlay ] && exit %d\nexit 0\n", log, overlayExit))
	cmdlineFile := filepath.Join(dir, "cmdline")
	if err := os.WriteFile(cmdlineFile, []byte(cmdline+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	script := string(toolboxdInitScript)
	script = strings.ReplaceAll(script, "/proc/cmdline", cmdlineFile)
	script = strings.ReplaceAll(script, "/usr/local/bin/toolboxd", toolboxd)
	script = strings.ReplaceAll(script, "/etc/", etc+"/")
	cmd := exec.Command(sh, "-c", script)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if out, err := cmd.Output(); err != nil {
		t.Fatalf("toolboxd-init.sh: %v\n%s\n%s", err, out, errBuf.String())
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n"), errBuf.String()
}

// count is how many calls start with prefix.
func count(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func TestToolboxdInitRootOverlay(t *testing.T) {
	const kernel = "console=ttyS0 reboot=k panic=1 pci=off nomodules quiet ipv6.disable_ipv6=1 " +
		"ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off init=/usr/local/bin/toolboxd-init"

	t.Run("asked for: the root moves, then the pseudo-filesystems are mounted again", func(t *testing.T) {
		calls, _ := runInitScript(t, kernel+" "+rootOverlayBootArg, 0)
		move := -1
		for i, c := range calls {
			if c == "toolboxd --root-overlay /dev/vdb" {
				move = i
			}
		}
		if move < 0 {
			t.Fatalf("toolboxd was not asked to move the root: %q", calls)
		}
		if count(calls[:move], "mount -t proc") != 1 || count(calls[:move], "mount -t tmpfs tmp /tmp") != 1 ||
			count(calls[:move], "mount -t devtmpfs") != 1 {
			t.Fatalf("before the move, /proc, /dev and /tmp must be mounted (the move needs /dev/vdb and /tmp): %q", calls[:move])
		}
		after := calls[move+1:]
		for _, m := range []string{"mount -t proc", "mount -t sysfs", "mount -t devtmpfs", "mount -t tmpfs tmp /tmp", "mount -t devpts"} {
			if count(after, m) != 1 {
				t.Fatalf("after the move %q is not mounted again once: %q", m, after)
			}
		}
		if last := calls[len(calls)-1]; last != "toolboxd" {
			t.Fatalf("the agent was not started last: %q", calls)
		}
	})
	t.Run("not asked for: nothing moves", func(t *testing.T) {
		calls, _ := runInitScript(t, kernel, 0)
		if count(calls, "toolboxd --root-overlay") != 0 || count(calls, "mount -t proc") != 1 {
			t.Fatalf("calls %q", calls)
		}
	})
	t.Run("the move fails: the root stays read-only and the agent still starts", func(t *testing.T) {
		calls, stderr := runInitScript(t, kernel+" "+rootOverlayBootArg, 1)
		if count(calls, "toolboxd --root-overlay /dev/vdb") != 1 || count(calls, "mount -t proc") != 1 {
			t.Fatalf("calls %q", calls)
		}
		if !strings.Contains(stderr, "stays read-only") {
			t.Fatalf("stderr %q does not say the root stays read-only", stderr)
		}
		if last := calls[len(calls)-1]; last != "toolboxd" {
			t.Fatalf("the agent was not started: %q", calls)
		}
	})
	t.Run("only the exact argument counts", func(t *testing.T) {
		calls, _ := runInitScript(t, kernel+" xaerolvm.root_overlay=vdb aerolvm.root_overlayx=vdb", 0)
		if count(calls, "toolboxd --root-overlay") != 0 {
			t.Fatalf("a look-alike argument asked for the move: %q", calls)
		}
	})
}

// TestToolboxdInitRootOverlayBlockOrder: the move runs before anything
// writes to the root (the resolv.conf install, the network setup) and
// before the agent, and its argument is the one SnapshotTemplate passes.
func TestToolboxdInitRootOverlayBlockOrder(t *testing.T) {
	script := string(toolboxdInitScript)
	at := func(needle string) int {
		t.Helper()
		i := strings.Index(script, needle)
		if i < 0 {
			t.Fatalf("toolboxd-init.sh has no %q", needle)
		}
		return i
	}
	name, device, _ := strings.Cut(rootOverlayBootArg, "=")
	if device != "vdb" {
		t.Fatalf("rootOverlayBootArg %q names %q; the overlay drive is the guest's second disk, vdb", rootOverlayBootArg, device)
	}
	parse := at(name + "=*)")
	move := at("/usr/local/bin/toolboxd --root-overlay \"/dev/$root_overlay\"")
	firstMounts := at("\nmount_system\n")
	if !(firstMounts < parse && parse < move && move < at("\nconfigure_network\n") &&
		move < at("if [ -f /etc/toolboxd.resolv.conf ]") && move < at("exec /usr/local/bin/toolboxd\n")) {
		t.Fatal("toolboxd-init.sh: the root move must follow the first mounts and precede the network, resolv.conf and the agent")
	}
}

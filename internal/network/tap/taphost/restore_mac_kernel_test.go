//go:build linux && kerneltest

package taphost

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A stopped Firecracker VM comes back with its memory, and with it its ARP
// cache: its gateway (the TAP's host end) by the MAC the TAP had at the
// stop. Start makes the TAP again; the kernel gives it a new MAC, and the
// host never ARPs for the guest (Ensure pins the guest's MAC), so the
// guest's answers go to the old MAC and the host drops them until the
// guest's cache entry times out (M2 (a), run m2a-pod-1201b: first execs
// failed at 30 s or took 15 s, by turns). A veth stands in for the TAP and
// a netns for the guest: a new host-end MAC, pinned the way Ensure pins
// it, and a dial fails; Ensure with the MAC from the stop (Slot.HostMAC),
// and the same dial answers at once.
func TestKernelRestoredGuestNeedsItsGatewayMAC(t *testing.T) {
	const (
		ns     = "fck-mac-guest"
		tapDev = "fctap91"
		gDev   = "fck-mac-g0"
		hostIP = "172.31.1.1"
		gIP    = "172.31.1.2"
	)
	_ = exec.Command("ip", "netns", "del", ns).Run()
	_ = exec.Command("ip", "link", "del", tapDev).Run()
	fcrun(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	fcrun(t, "ip", "link", "add", tapDev, "type", "veth", "peer", "name", gDev)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", tapDev).Run() })
	fcrun(t, "ip", "link", "set", gDev, "netns", ns)
	fcrun(t, "ip", "netns", "exec", ns, "ip", "addr", "add", gIP+"/30", "dev", gDev)
	fcrun(t, "ip", "netns", "exec", ns, "ip", "link", "set", gDev, "up")
	fcrun(t, "ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
	fcrun(t, "ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", hostIP)
	guestMAC, err := exec.Command("ip", "netns", "exec", ns, "cat", "/sys/class/net/"+gDev+"/address").Output()
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost("")
	slot := Slot{TapName: tapDev, CIDR: "172.31.1.0/30", HostIP: hostIP, GuestIP: gIP, GuestMAC: strings.TrimSpace(string(guestMAC))}
	ctx := context.Background()
	// The create: the host end keeps the kernel's MAC.
	if err := h.Ensure(ctx, slot); err != nil {
		t.Fatal(err)
	}

	srv := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run=TestFCKernelHelper$")
	srv.Env = append(os.Environ(), "FCK_MODE=serve", "FCK_ADDR="+gIP+":9000")
	stdout, _ := srv.StdoutPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	if line, _ := bufio.NewReader(stdout).ReadString('\n'); !strings.HasPrefix(line, "READY") {
		t.Fatalf("guest not ready: %q", line)
	}
	dial := func(timeout time.Duration) (time.Duration, error) {
		start := time.Now()
		c, err := net.DialTimeout("tcp", gIP+":9000", timeout)
		if err == nil {
			_ = c.SetReadDeadline(time.Now().Add(timeout))
			_, err = bufio.NewReader(c).ReadString('\n')
			_ = c.Close()
		}
		return time.Since(start), err
	}
	if took, err := dial(3 * time.Second); err != nil {
		t.Fatalf("the first dial: %v after %v", err, took)
	}
	// The stop reads the MAC its guest learned.
	stopMAC, err := ReadMAC(tapDev)
	if err != nil {
		t.Fatal(err)
	}
	if neigh, _ := exec.Command("ip", "netns", "exec", ns, "ip", "neigh", "show", hostIP).Output(); !strings.Contains(string(neigh), stopMAC) {
		t.Fatalf("the guest's entry for its gateway %q does not name the TAP's MAC %s", neigh, stopMAC)
	}

	// The start before this fix: a TAP with a new MAC, the guest's pinned.
	fcrun(t, "ip", "link", "set", tapDev, "address", "02:aa:bb:cc:dd:91")
	if err := h.Ensure(ctx, slot); err != nil {
		t.Fatal(err)
	}
	if took, err := dial(4 * time.Second); err == nil {
		t.Fatalf("a dial to a guest that knows its gateway by another MAC answered after %v; the stall this test pins is gone", took)
	}

	// The start with this fix: the TAP gets the MAC from the stop.
	restored := slot
	restored.HostMAC = stopMAC
	if err := h.Ensure(ctx, restored); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadMAC(tapDev); err != nil || got != stopMAC {
		t.Fatalf("the TAP's MAC after Ensure: %q, %v; want %s", got, err, stopMAC)
	}
	took, err := dial(3 * time.Second)
	if err != nil {
		t.Fatalf("with the MAC from the stop: %v after %v", err, took)
	}
	if took > time.Second {
		t.Fatalf("with the MAC from the stop the dial took %v", took)
	}
	t.Logf("with the MAC from the stop the dial answered in %v", took)
}

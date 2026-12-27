package firecracker

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
)

// TestColdBootInjectFiles_PutsAgentInGuest is the regression guard for the
// cold-boot exec failure (single-node-fc UC-44): a plain OCI image has no
// agent, so the guest must have toolboxd + its init shim + the per-sandbox
// token baked in, or Create's vsock handshake has no peer.
func TestColdBootInjectFiles_PutsAgentInGuest(t *testing.T) {
	slot := &TapSlot{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"}
	files := coldBootInjectFiles("/opt/aerolvm/toolboxd", "tok-123", slot)
	if len(files) != 4 {
		t.Fatalf("want 4 injected files, got %d", len(files))
	}
	byPath := map[string]InjectFile{}
	for _, f := range files {
		byPath[f.GuestPath] = f
	}

	bin, ok := byPath[guestToolboxPath]
	if !ok || bin.HostPath != "/opt/aerolvm/toolboxd" || bin.Mode != 0o755 {
		t.Errorf("toolboxd inject wrong: %+v", bin)
	}
	init, ok := byPath[guestInitPath]
	if !ok || len(init.Content) == 0 || init.Mode != 0o755 {
		t.Errorf("init shim inject wrong: %+v", init)
	}
	if !strings.Contains(string(init.Content), "exec /usr/local/bin/toolboxd") {
		t.Errorf("init shim does not exec the agent:\n%s", init.Content)
	}
	if !strings.Contains(string(init.Content), "configure_network") {
		t.Errorf("init shim does not configure guest networking:\n%s", init.Content)
	}
	env, ok := byPath[guestEnvPath]
	if !ok || env.Mode != 0o600 {
		t.Errorf("env inject wrong mode: %+v", env)
	}
	if !strings.Contains(string(env.Content), "SB_TOOLBOX_TOKEN='tok-123'") {
		t.Errorf("env file missing token: %q", env.Content)
	}
	for _, want := range []string{
		"SB_TOOLBOX_GUEST_IP='172.16.0.2'",
		"SB_TOOLBOX_GATEWAY_IP='172.16.0.1'",
		"SB_TOOLBOX_NETMASK='255.255.255.252'",
		"SB_TOOLBOX_PREFIX_LEN='30'",
	} {
		if !strings.Contains(string(env.Content), want) {
			t.Errorf("env file missing %s: %q", want, env.Content)
		}
	}
}

func TestShellSingleQuote(t *testing.T) {
	if got := shellSingleQuote("tok'123"); got != `'tok'\''123'` {
		t.Fatalf("shellSingleQuote escaped token as %q", got)
	}
}

// TestColdBootInjectFiles_NoBinaryIsNil: with no toolbox binary configured
// the injector returns nil so the caller cold-boots an agent-less guest
// (and warns) rather than panicking on an empty HostPath.
func TestColdBootInjectFiles_NoBinaryIsNil(t *testing.T) {
	if files := coldBootInjectFiles("", "tok", nil); files != nil {
		t.Errorf("want nil with no binary, got %+v", files)
	}
}

// TestColdBootArgs covers the boot-args contract: base args always present;
// ip= autoconfig and init= override added only when their inputs are.
func TestColdBootArgs(t *testing.T) {
	slot := &TapSlot{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"}

	full := coldBootArgs(slot, true)
	if !strings.Contains(full, "ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off") {
		t.Errorf("missing/wrong ip= clause: %q", full)
	}
	if !strings.Contains(full, "init="+guestInitPath) {
		t.Errorf("missing init= clause: %q", full)
	}
	if !strings.Contains(full, "panic=1") {
		t.Errorf("base args dropped: %q", full)
	}

	// No agent injected -> no init= (fall back to the image's own init).
	if got := coldBootArgs(slot, false); strings.Contains(got, "init=") {
		t.Errorf("init= must be absent when agent not injected: %q", got)
	}
	// No/blank slot -> no ip= clause, but still boots.
	if got := coldBootArgs(nil, true); strings.Contains(got, "ip=") {
		t.Errorf("ip= must be absent for nil slot: %q", got)
	}
}

// TestColdBootArgsDisableGuestIPv6 is the regression test for the guest
// side of the IPv6 hole: every boot the driver makes (cold creates and
// template snapshots both build their command line here) starts every
// guest interface with IPv6 off, with or without a slot or an injected
// agent. And never ipv6.disable=1: that removes the IPv6 stack, so a
// workload that opens an AF_INET6 socket (a listener on [::]) fails in a VM
// while it works in a container.
func TestColdBootArgsDisableGuestIPv6(t *testing.T) {
	slot := &TapSlot{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"}
	for _, args := range []string{coldBootArgs(slot, true), coldBootArgs(slot, false), coldBootArgs(nil, true), coldBootArgs(nil, false)} {
		n := 0
		for _, f := range strings.Fields(args) {
			if f == "ipv6.disable_ipv6=1" {
				n++
			}
			if strings.HasPrefix(f, "ipv6.disable=") {
				t.Fatalf("%q removes the guest's IPv6 stack (AF_INET6 sockets fail): %q", f, args)
			}
			if strings.HasPrefix(f, "ipv6.disable_ipv6=") && f != "ipv6.disable_ipv6=1" {
				t.Fatalf("conflicting ipv6 arg %q in %q", f, args)
			}
		}
		if n != 1 {
			t.Fatalf("ipv6.disable_ipv6=1 appears %d times in %q, want once", n, args)
		}
	}
	if guestNoIPv6Arg != "ipv6.disable_ipv6=1" {
		t.Fatalf("guestNoIPv6Arg = %q", guestNoIPv6Arg)
	}
}

func TestNetmaskFromCIDR(t *testing.T) {
	for _, tc := range []struct{ cidr, want string }{
		{"172.16.0.0/30", "255.255.255.252"},
		{"10.0.0.0/24", "255.255.255.0"},
		{"192.168.1.0/16", "255.255.0.0"},
		{"2001:db8::/32", ""},
		{"bogus", ""},
		{"", ""},
	} {
		if got := netmaskFromCIDR(tc.cidr); got != tc.want {
			t.Errorf("netmaskFromCIDR(%q) = %q, want %q", tc.cidr, got, tc.want)
		}
	}
}

func TestPrefixLenFromCIDR(t *testing.T) {
	for _, tc := range []struct {
		cidr string
		want int
	}{
		{"172.16.0.0/30", 30},
		{"10.0.0.0/24", 24},
		{"2001:db8::/32", -1},
		{"bogus", -1},
	} {
		if got := prefixLenFromCIDR(tc.cidr); got != tc.want {
			t.Errorf("prefixLenFromCIDR(%q) = %d, want %d", tc.cidr, got, tc.want)
		}
	}
}

func TestKernelIPArg(t *testing.T) {
	full := &TapSlot{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"}
	want := "ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off"
	if got := kernelIPArg(full); got != want {
		t.Fatalf("kernelIPArg(full) = %q, want %q", got, want)
	}
	for _, slot := range []*TapSlot{
		nil,
		{},
		{GuestIP: "172.16.0.2"},
		{GuestIP: "172.16.0.2", HostIP: "172.16.0.1"},
		{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "not-a-cidr"},
	} {
		if got := kernelIPArg(slot); got != "" {
			t.Errorf("kernelIPArg(%+v) = %q, want empty", slot, got)
		}
	}
}

func TestToolboxNetworkPayload(t *testing.T) {
	slot := &TapSlot{GuestIP: "172.16.0.6", HostIP: "172.16.0.5", CIDR: "172.16.0.4/30"}
	payload := toolboxNetworkPayload(slot)
	if payload["guest_ip"] != "172.16.0.6" || payload["gateway_ip"] != "172.16.0.5" || payload["netmask"] != "255.255.255.252" || payload["prefix_len"] != 30 {
		t.Fatalf("toolboxNetworkPayload = %+v", payload)
	}
}

// TestToolboxdInitMountsDevpts guards terminals in Firecracker guests.
// Nothing but this shim mounts devpts in a VM, and without it opening
// /dev/ptmx fails with ENODEV: no `aerolvm shell`, `exec -t` or SSH (UC-231).
// The mount must follow the devtmpfs mount on /dev, which would hide it,
// and precede the exec of toolboxd.
func TestToolboxdInitMountsDevpts(t *testing.T) {
	script := string(toolboxdInitScript)
	at := func(needle string) int {
		t.Helper()
		i := strings.Index(script, needle)
		if i < 0 {
			t.Fatalf("toolboxd-init.sh has no %q", needle)
		}
		return i
	}
	dev := at("mount -t devtmpfs dev  /dev")
	pts := at("mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts /dev/pts")
	mkdir := at("mkdir -p /dev/pts")
	agent := at("exec /usr/local/bin/toolboxd")
	if !(dev < mkdir && mkdir < pts && pts < agent) {
		t.Fatalf("toolboxd-init.sh order: devtmpfs@%d mkdir@%d devpts@%d exec@%d", dev, mkdir, pts, agent)
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("toolboxd-init.sh doesn't parse: %v\n%s", err, out)
		}
	}
}

// TestToolboxdInitMountsDevShm guards POSIX shared memory in Firecracker
// guests. devtmpfs on /dev has no shm folder, so without this mount
// shm_open and sem_open fail (Python's multiprocessing.Queue, Chromium,
// PostgreSQL) and a file written to /dev/shm is never there (the M2-on-EKS
// run's counter read back empty). The mounts, their options and the 64 MiB
// cap are containerd's default spec, which every container sandbox gets;
// they follow /dev, which would hide them, and precede the agent.
func TestToolboxdInitMountsDevShm(t *testing.T) {
	const (
		shm    = "mount -t tmpfs -o nosuid,nodev,noexec,mode=1777,size=65536k shm /dev/shm"
		mqueue = "mount -t mqueue -o nosuid,nodev,noexec mqueue /dev/mqueue"
		mkdirs = "mkdir -p /dev/pts /dev/shm /dev/mqueue"
	)
	script := string(toolboxdInitScript)
	at := func(needle string) int {
		t.Helper()
		i := strings.Index(script, needle)
		if i < 0 {
			t.Fatalf("toolboxd-init.sh has no %q", needle)
		}
		return i
	}
	dev, mkdir, agent := at("mount -t devtmpfs dev  /dev"), at(mkdirs), at("exec /usr/local/bin/toolboxd")
	if s, q := at(shm), at(mqueue); !(dev < mkdir && mkdir < s && s < q && q < agent) {
		t.Fatalf("toolboxd-init.sh order: devtmpfs@%d mkdir@%d shm@%d mqueue@%d exec@%d", dev, mkdir, s, q, agent)
	}
	// Commands only: a comment may name mkdir -p without running it.
	mkdirCalls := 0
	for _, line := range strings.Split(script, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "mkdir -p ") {
			mkdirCalls++
		}
	}
	if mkdirCalls != 1 {
		t.Fatalf("toolboxd-init.sh runs mkdir -p on %d lines, want 1: one mkdir makes every folder under /dev; each command is a process on the boot path", mkdirCalls)
	}

	const kernel = "console=ttyS0 reboot=k panic=1 pci=off nomodules quiet init=/usr/local/bin/toolboxd-init"
	for name, cmdline := range map[string]string{"cold boot": kernel, "template with a root overlay": kernel + " " + rootOverlayBootArg} {
		t.Run(name, func(t *testing.T) {
			calls, _ := runInitScript(t, cmdline, 0)
			// The root overlay mounts everything again on the new root.
			want := 1
			if strings.Contains(cmdline, rootOverlayBootArg) {
				want = 2
			}
			for _, c := range []string{mkdirs, shm, mqueue} {
				if got := count(calls, c); got != want {
					t.Errorf("%q ran %d times, want %d: %q", c, got, want, calls)
				}
			}
			if last := calls[len(calls)-1]; last != "toolboxd" {
				t.Fatalf("the agent was not started last: %q", calls)
			}
		})
	}
}

// TestColdBootInjectsTheHostResolvers is the UC-204 regression guard. A guest
// built from a stock image has no resolv.conf (alpine ships none), so musl
// asked 127.0.0.1 and no lookup reached the egress gateway's DNS redirect on
// the TAP. The host's upstream resolvers are injected, loopback stubs
// dropped, with or without a slot (the template builder passes none).
func TestColdBootInjectsTheHostResolvers(t *testing.T) {
	old := guestResolvConf
	t.Cleanup(func() { guestResolvConf = old })
	guestResolvConf = func() []byte { return []byte("search ec2.internal\nnameserver 10.0.0.2\n") }

	for _, slot := range []*TapSlot{{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"}, nil} {
		var resolv *InjectFile
		for _, f := range coldBootInjectFiles("/opt/aerolvm/toolboxd", "tok", slot) {
			if f.GuestPath == guestResolvConfPath {
				resolv = &f
			}
		}
		if resolv == nil || string(resolv.Content) != "search ec2.internal\nnameserver 10.0.0.2\n" || resolv.Mode != 0o644 {
			t.Fatalf("slot %v: resolv inject = %+v", slot, resolv)
		}
	}

	// The real generator never hands a guest a loopback resolver.
	guestResolvConf = old
	if body := string(guestResolvConf()); !strings.Contains(body, "nameserver ") || strings.Contains(body, "nameserver 127.") {
		t.Fatalf("guest resolv.conf = %q", body)
	}

	// A host file that can't be read still leaves the guest a resolver.
	oldSrc := hostResolvSources
	t.Cleanup(func() { hostResolvSources = oldSrc })
	hostResolvSources = resolvconf.Sources{Host: t.TempDir()} // a directory: opens, then fails to read
	if body := string(guestResolvConf()); body != "nameserver 8.8.8.8\n" {
		t.Fatalf("guest resolv.conf from an unreadable host file = %q", body)
	}
}

// TestHostResolvSourcesAreTheHosts: outside tests a guest's resolvers come
// from both of the host's files, systemd-resolved's upstream list included
// (#1945). The other DNS tests stand in fixtures, so only this one sees the
// default.
func TestHostResolvSourcesAreTheHosts(t *testing.T) {
	if hostResolvSources != resolvconf.HostSources {
		t.Fatalf("hostResolvSources = %+v, want %+v", hostResolvSources, resolvconf.HostSources)
	}
}

// TestGuestResolvConfFromTheHostFiles is the #1945 guard for Firecracker: a
// guest gets systemd-resolved's real servers when the host file names only
// its stub, and never an IPv6 server, since the guest runs with IPv6 off.
// The host files are fixtures, read through the real generator.
func TestGuestResolvConfFromTheHostFiles(t *testing.T) {
	const stub = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"
	const upstream = "nameserver 10.0.0.2\nnameserver fd00:ec2::253\nsearch ec2.internal\n"
	for _, tc := range []struct {
		name, host, upstream, want string
	}{
		{"a systemd-resolved host", stub, upstream, "search ec2.internal\nnameserver 10.0.0.2\n"},
		{"an IPv6-only host", "nameserver 2001:db8::1\n", "", "nameserver 8.8.8.8\n"},
		{"a dual-stack host", "nameserver 2001:db8::1\nnameserver 192.0.2.1\n", "", "nameserver 192.0.2.1\n"},
		{"a plain host", "nameserver 10.0.0.2\n", upstream, "nameserver 10.0.0.2\n"},
		{"an Azure host: its resolver is the WireServer", stub, "nameserver 168.63.129.16\n", "nameserver 8.8.8.8\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src := resolvconf.Sources{Host: filepath.Join(dir, "resolv.conf"), Upstream: filepath.Join(dir, "upstream.conf")}
			if err := os.WriteFile(src.Host, []byte(tc.host), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.upstream != "" {
				if err := os.WriteFile(src.Upstream, []byte(tc.upstream), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			old := hostResolvSources
			t.Cleanup(func() { hostResolvSources = old })
			hostResolvSources = src
			if got := string(guestResolvConf()); got != tc.want {
				t.Fatalf("guest resolv.conf = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestColdBootDiskHasResolvConfBeforeBoot is the #1792 regression guard. A
// template's root stays read-only when its guest cannot move it onto the
// overlay disk (SB_FIRECRACKER_TEMPLATE_OVERLAY_GB=0, a guest kernel without
// overlayfs; and every template built on v0.7.7 or older). Nothing in such
// a guest can write /etc/resolv.conf at boot, and alpine ships none, so musl
// asked 127.0.0.1 and every name lookup failed with "bad address". So the
// host's resolvers go on the disk as it is built, at the real path, and
// replace an image's symlink there: the guest then has them whether or not
// its root is writable, and a template's snapshot keeps them. A disk built
// before this keeps what it has; such a template must be created again.
func TestColdBootDiskHasResolvConfBeforeBoot(t *testing.T) {
	old := guestResolvConf
	t.Cleanup(func() { guestResolvConf = old })
	const body = "search ec2.internal\nnameserver 10.0.0.2\n"
	guestResolvConf = func() []byte { return []byte(body) }

	// A template's disk is built with no slot and no token; a cold boot's
	// with both. Both must carry the file.
	for _, slot := range []*TapSlot{nil, {GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"}} {
		var resolv *InjectFile
		for _, f := range coldBootInjectFiles("/opt/aerolvm/toolboxd", "", slot) {
			if f.GuestPath == "/etc/resolv.conf" {
				resolv = &f
			}
		}
		if resolv == nil {
			t.Fatalf("slot %v: the disk has no /etc/resolv.conf before boot, so a read-only root has no DNS", slot)
		}
		if string(resolv.Content) != body || resolv.Mode != 0o644 || resolv.HostPath != "" {
			t.Fatalf("slot %v: /etc/resolv.conf inject = %+v", slot, resolv)
		}
		if !resolv.ReplaceExisting {
			t.Fatalf("slot %v: an image whose /etc/resolv.conf is a symlink would fail the build", slot)
		}
	}
	// The agent's own files never replace what the image has: an image has
	// no reason to put a symlink at their paths, so the build refuses one.
	for _, f := range coldBootInjectFiles("/opt/aerolvm/toolboxd", "tok", nil) {
		if f.ReplaceExisting && f.GuestPath != "/etc/resolv.conf" {
			t.Fatalf("%s replaces what the image has at its path", f.GuestPath)
		}
	}
}

// TestInjectsResolvConf: the template build records whether its disk got
// /etc/resolv.conf from this answer, so it must see the real inject list's
// entry and nothing else.
func TestInjectsResolvConf(t *testing.T) {
	if !InjectsResolvConf(ColdBootInjectFiles("/opt/aerolvm/toolboxd", "", nil)) {
		t.Fatal("a template disk's files put /etc/resolv.conf on it, but InjectsResolvConf says no")
	}
	if InjectsResolvConf(coldBootAgentFiles("/opt/aerolvm/toolboxd")) {
		t.Fatal("the agent's files alone have no /etc/resolv.conf")
	}
	if InjectsResolvConf([]InjectFile{{GuestPath: guestResolvPath}}) {
		t.Fatal("the old /etc/toolboxd.resolv.conf is not /etc/resolv.conf")
	}
	if InjectsResolvConf(nil) {
		t.Fatal("no files put nothing on the disk")
	}
}

// TestToolboxdInitLeavesResolvConfToTheDisk: the guest's init no longer
// writes /etc/resolv.conf. The disk already has it; on a read-only root the
// write only failed. On a writable one it put the host's file back at
// every boot, so a change the tenant made was lost at each stop and start;
// now the change stays, as any other file on the disk does.
func TestToolboxdInitLeavesResolvConfToTheDisk(t *testing.T) {
	for i, line := range strings.Split(string(toolboxdInitScript), "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "#") {
			continue
		}
		if strings.Contains(code, "resolv.conf") {
			t.Fatalf("toolboxd-init.sh line %d touches resolv.conf: %s", i+1, code)
		}
	}
}

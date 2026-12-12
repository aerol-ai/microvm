package caddy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// fakeUpgraderWithFirecracker is fakeUpgrader from Release A on: its
// `upgrade node --help` names the Firecracker files' release assets, so
// install.sh hands them to it (firecracker_handoff_mode).
var fakeUpgraderWithFirecracker = strings.Replace(fakeUpgrader, `[[ "${3:-}" == "--help" ]] && exit 0`,
	`[[ "${3:-}" == "--help" ]] && { echo "  firecracker_linux_amd64, jailer_linux_amd64, firecracker-kernel_linux_amd64 and its .config"; exit 0; }`, 1)

// firecrackerHandoffRig is a single node with Firecracker at paths of its
// own (--firecracker-binary-path, --firecracker-jailer-path,
// --firecracker-kernel-path, in the temp dir), whose installed sandboxd is
// upgrader, re-run with a release that ships a release.json.
func firecrackerHandoffRig(t *testing.T, upgrader string) (*runRig, []string) {
	t.Helper()
	if fakeUpgraderWithFirecracker == fakeUpgrader {
		t.Fatal("could not give the fake upgrader the Firecracker files")
	}
	r := newRunRig(t)
	r.stubFirecrackerDownloads()
	prefix := r.path("bin")
	r.write("bin/sandboxd", upgrader, 0o755)
	r.write("bin/toolboxd", "old toolboxd\n", 0o755)
	r.write("sandboxd/sandboxd.env", "SB_PAT_TOKEN=kept-pat\nSB_TOOLBOX_BINARY_PATH="+prefix+"/toolboxd\n", 0o600)
	args := append(r.release("v0.6.12", true, true), "--install-prefix", prefix, "--public-host", "203.0.113.9",
		"--caddy-binary-url", "file://"+r.path("rel/caddy_linux_amd64"), "--with-firecracker",
		"--firecracker-binary-path", r.path("fc/bin/firecracker"), "--firecracker-jailer-path", r.path("fc/bin/jailer"),
		"--firecracker-kernel-path", r.path("fc/kernel/vmlinux"))
	return r, args
}

// installShPin is a NAME="value" pin from install.sh.
func installShPin(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"$`).FindSubmatch(raw)
	if m == nil {
		t.Fatalf("install.sh has no %s", name)
	}
	return string(m[1])
}

// A node whose sandboxd's upgrader installs the Firecracker files (Release
// A on) gets them through the hand-off, each named by its release asset
// with the hash install.sh pins, so the upgrader's replace rule and its
// *.prev copies apply; install.sh installs none of them itself. The paths
// the node was given reach sandboxd.env, where the upgrader reads them,
// and node.json, so the next run keeps them.
func TestInstallHandsFirecrackerFilesToTheUpgrader(t *testing.T) {
	r, args := firecrackerHandoffRig(t, fakeUpgraderWithFirecracker)
	out, err := r.run(r.env(), args...)
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, r.calls()+out)
	}
	calls := r.calls()
	for asset, pin := range map[string]string{
		"firecracker_linux_amd64":               "FIRECRACKER_BIN_SHA256_X86_64",
		"jailer_linux_amd64":                    "JAILER_BIN_SHA256_X86_64",
		"firecracker-kernel_linux_amd64":        "FIRECRACKER_KERNEL_SHA256_X86_64",
		"firecracker-kernel_linux_amd64.config": "FIRECRACKER_KERNEL_CONFIG_SHA256_X86_64",
	} {
		if !strings.Contains(calls, "--sha256 "+asset+"="+installShPin(t, pin)+" ") {
			t.Errorf("%s was not handed over with install.sh's %s; calls:\n%s", asset, pin, calls)
		}
		if _, err := os.Stat(r.path("capture/" + asset)); err != nil {
			t.Errorf("the upgrader was not given %s: %v", asset, err)
		}
	}
	for _, f := range []string{"fc/bin/firecracker", "fc/bin/jailer", "fc/kernel/vmlinux", "fc/kernel/vmlinux.config"} {
		if _, err := os.Stat(r.path(f)); !os.IsNotExist(err) {
			t.Errorf("install.sh installed %s itself: %v", f, err)
		}
	}
	// The upgrader skips a file whose folder is missing.
	if fi, err := os.Stat(r.path("fc/kernel")); err != nil || !fi.IsDir() {
		t.Errorf("the kernel's folder was not made: %v", err)
	}
	env := r.read("sandboxd/sandboxd.env")
	for _, line := range []string{"SB_FIRECRACKER_BINARY=" + r.path("fc/bin/firecracker"), "SB_JAILER_BINARY=" + r.path("fc/bin/jailer"),
		"SB_FIRECRACKER_KERNEL=" + r.path("fc/kernel/vmlinux")} {
		if !strings.Contains(env, line+"\n") {
			t.Errorf("sandboxd.env lacks %s:\n%s", line, env)
		}
	}
	node := r.read("sandboxd/node.json")
	for _, kv := range []string{`"firecracker_binary_path": "` + r.path("fc/bin/firecracker") + `"`,
		`"firecracker_jailer_path": "` + r.path("fc/bin/jailer") + `"`, `"firecracker_kernel_path": "` + r.path("fc/kernel/vmlinux") + `"`} {
		if !strings.Contains(node, kv) {
			t.Errorf("node.json lacks %s:\n%s", kv, node)
		}
	}
}

// An upgrader from before Release A has the command but not the
// Firecracker files. This release's upgrade_from_min refuses its hand-off,
// and the node then keeps its old sandboxd, which must keep the Firecracker
// it was built for: nothing of Firecracker changes before the hand-off, and
// a refused one changes nothing. One that goes through (a dev build has no
// version to refuse) gets the files after it, and sandboxd restarts onto
// them.
func TestInstallPutsFirecrackerInPlaceOnlyAfterAnOlderUpgradersHandoff(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		r, args := firecrackerHandoffRig(t, fakeUpgrader)
		out, err := r.run(r.env("UPGRADER_FAIL=upgrade_from_min"), args...)
		if err == nil || !strings.Contains(out, "sandboxd upgrade node failed") {
			t.Fatalf("want the refused hand-off to end the run: %v\n%s", err, out)
		}
		for _, f := range []string{"fc/bin/firecracker", "fc/bin/jailer", "fc/kernel/vmlinux", "fc/kernel/vmlinux.config"} {
			if _, err := os.Stat(r.path(f)); !os.IsNotExist(err) {
				t.Errorf("%s was installed before a hand-off that was refused: %v", f, err)
			}
		}
		if strings.Contains(r.calls(), "firecracker_linux_amd64=") {
			t.Errorf("the Firecracker files went to an upgrader that does not know them:\n%s", r.calls())
		}
	})
	t.Run("upgraded", func(t *testing.T) {
		r, args := firecrackerHandoffRig(t, fakeUpgrader)
		out, err := r.run(r.env(), args...)
		if err != nil {
			t.Fatalf("install.sh: %v\n%s", err, r.calls()+out)
		}
		calls := r.calls()
		r.inOrder(calls, "sandboxd upgrade node v0.6.12", "install -m 0755 ", r.path("fc/bin/firecracker"),
			"install -m 0644 ", r.path("fc/kernel/vmlinux.config"), "install -m 0644 ", r.path("fc/kernel/vmlinux"),
			"systemctl restart sandboxd")
		if got := r.read("fc/bin/firecracker"); got != "pinned firecracker\n" {
			t.Errorf("firecracker = %q", got)
		}
		if got := r.read("fc/kernel/vmlinux"); got != "pinned kernel\n" {
			t.Errorf("kernel = %q", got)
		}
	})
}

// The three paths are for a node with Firecracker: given without
// --with-firecracker they are refused, as is a path that is not clean and
// absolute (the upgrader writes there as root and refuses it anyway), two
// files at one path, and, in privilege mode split, a path in a folder
// sandboxd's user owns. A saved kernel path stops a switch back from split
// to single, which would remove it.
func TestInstallChecksTheFirecrackerPaths(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		env  string // sandboxd.env before the run
		want string
	}{
		{name: "without --with-firecracker", args: []string{"--firecracker-binary-path", "/opt/fc/firecracker"},
			want: "--firecracker-binary-path goes with --with-firecracker"},
		{name: "relative", args: []string{"--with-firecracker", "--firecracker-jailer-path", "opt/jailer"},
			want: "--firecracker-jailer-path must be a clean absolute path"},
		{name: "a dot-dot part", args: []string{"--with-firecracker", "--firecracker-kernel-path", "/opt/../etc/vmlinux"},
			want: "--firecracker-kernel-path must be a clean absolute path"},
		{name: "a space", args: []string{"--with-firecracker", "--firecracker-kernel-path", "/opt/my kernel"},
			want: "--firecracker-kernel-path must be a clean absolute path"},
		{name: "a trailing slash", args: []string{"--with-firecracker", "--firecracker-binary-path", "/opt/fc/"},
			want: "--firecracker-binary-path must be a clean absolute path"},
		{name: "two files at one path", args: []string{"--with-firecracker", "--firecracker-binary-path", "/opt/fc/x",
			"--firecracker-jailer-path", "/opt/fc/x"}, want: "must name three different files"},
		{name: "the jailer at the default firecracker path", args: []string{"--with-firecracker", "--firecracker-jailer-path", "/usr/local/bin/firecracker"},
			want: "must name three different files"},
		// The rig moves /var/lib/sandboxd to varlib/ in the script, so the
		// data folder is named by its stand-in (VARLIB).
		{name: "split: a path in sandboxd's data folder", args: []string{"--with-firecracker", "--privilege-mode", "split",
			"--firecracker-kernel-path", "VARLIB/vmlinux"}, want: "is in a folder sandboxd's user owns in privilege mode split"},
		{name: "split: a path in /run", args: []string{"--with-firecracker", "--privilege-mode", "split",
			"--firecracker-binary-path", "/run/fc/firecracker"}, want: "is in a folder sandboxd's user owns in privilege mode split"},
		{name: "a switch back from split with a kernel path", args: []string{"--with-firecracker", "--privilege-mode", "single",
			"--firecracker-kernel-path", "/opt/fc/vmlinux"}, env: "SB_PAT_TOKEN=p\nSB_PRIVILEGE_MODE=split\n",
			want: "A switch back from privilege mode split puts the guest kernel at its default path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRunRig(t)
			if tc.env != "" {
				r.write("sandboxd/sandboxd.env", tc.env, 0o600)
			}
			args := []string{"--install-prefix", r.path("bin"), "--public-host", "203.0.113.9"}
			for _, a := range tc.args {
				args = append(args, strings.Replace(a, "VARLIB", r.path("varlib"), 1))
			}
			out, err := r.run(r.env(), args...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("want a refusal with %q: %v\n%s", tc.want, err, out)
			}
			// Refused before anything was installed.
			if calls := r.calls(); strings.Contains(calls, "apt-get") || strings.Contains(calls, "systemctl") {
				t.Fatalf("refused only after it changed the host:\n%s", calls)
			}
		})
	}
}

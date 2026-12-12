package caddy

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// install.sh with no --privilege-mode (plans/security-gaps-m1-m4.md D22,
// T4): a machine with no sandboxd state gets split where split can run, and
// single, with the reason, where it cannot, so a default install never
// fails where single worked; a node that exists keeps the mode it runs.
func TestInstallPrivilegeModeDefault(t *testing.T) {
	const (
		chose    = "Privilege mode: split, the default for a new node"
		fellBack = "Privilege mode: single. Split, the default for a new node, cannot run here: "
	)
	for _, tc := range []struct {
		name  string
		setup func(r *runRig)
		args  []string
		want  string // the mode sandboxd.env and node.json say
		say   string // what the run says of it; "" says nothing
	}{
		{"new machine, containerd engine", nil, []string{"--with-containerd-engine"}, "split", chose},
		// Split runs Firecracker on a VM (the helper runs the jailer).
		{"new machine, containerd engine, Firecracker", nil, []string{"--with-containerd-engine", "--with-firecracker"}, "split", chose},
		{"new machine, release v0.7.9", nil, []string{"--with-containerd-engine", "--version", "v0.7.9"}, "split", chose},
		{"new machine, release v0.10.0", nil, []string{"--with-containerd-engine", "--version", "v0.10.0"}, "split", chose},
		// install.sh's default engine. A Terraform node in single gets here
		// too: its bootstrap passes no --with-containerd-engine.
		{"new machine, Docker", nil, nil, "single", fellBack + "it runs on the containerd engine only (add --with-containerd-engine)."},
		{"new machine, root BuildKit", nil, []string{"--with-containerd-engine", "--no-buildkit-rootless"}, "single", fellBack + "it builds images with rootless BuildKit only"},
		// v0.7.8 ships the signed helper and runs split when named, but its
		// own installer made a new node single, and so every node of a
		// cluster on it; a node that joins one gets that release.
		{"new machine, release v0.7.8", nil, []string{"--with-containerd-engine", "--version", "v0.7.8"}, "single",
			"Privilege mode: single, release v0.7.8's default for a new node. Split is the default from v0.7.9; to run split on v0.7.8, run with --privilege-mode split."},
		{"new machine, release v0.7.8, split named", nil, []string{"--with-containerd-engine", "--version", "v0.7.8", "--privilege-mode", "split"}, "split", ""},
		{"new machine, release v0.7.7", nil, []string{"--with-containerd-engine", "--version", "v0.7.7"}, "single", fellBack + "release v0.7.7 has no root helper (v0.7.8 is the first release with one)."},
		{"new machine, release v0.6.12", nil, []string{"--with-containerd-engine", "--version", "v0.6.12"}, "single", fellBack + "release v0.6.12 has no root helper"},
		{"new machine, sandboxd's uid taken", func(r *runRig) {
			r.edit("getent() { return 0; }", `getent() { [[ "$*" == "passwd 65531" ]] && echo 'builder:x:65531:65531::/home/builder:/bin/sh'; return 0; }`)
		}, []string{"--with-containerd-engine"}, "single", fellBack + "uid 65531, which it runs sandboxd as, belongs to the user builder."},
		// On v0.7.8 a taken uid comes first: --privilege-mode split, which
		// the v0.7.8 note suggests, could not run there either.
		{"new machine, release v0.7.8, sandboxd's uid taken", func(r *runRig) {
			r.edit("getent() { return 0; }", `getent() { [[ "$*" == "passwd 65531" ]] && echo 'builder:x:65531:65531::/home/builder:/bin/sh'; return 0; }`)
		}, []string{"--with-containerd-engine", "--version", "v0.7.8"}, "single", fellBack + "uid 65531, which it runs sandboxd as, belongs to the user builder."},
		// Nodes that exist keep their mode, whatever a new machine gets.
		{"node from before node.json", func(r *runRig) {
			r.write("sandboxd/sandboxd.env", "SB_PAT_TOKEN=kept-pat\nSB_CONTAINER_ENGINE=containerd\n", 0o600)
		}, nil, "single", ""},
		{"node whose node.json says single", func(r *runRig) {
			r.write("sandboxd/sandboxd.env", "SB_PAT_TOKEN=kept-pat\nSB_CONTAINER_ENGINE=containerd\n", 0o600)
			r.write("sandboxd/node.json", "{\n  \"format\": 1,\n  \"with_containerd_engine\": true,\n  \"privilege_mode\": \"single\"\n}\n", 0o600)
		}, nil, "single", ""},
		// A node.json from before the setting (no privilege_mode) is read
		// as the mode the node runs.
		{"node whose node.json has no mode", func(r *runRig) {
			r.write("sandboxd/sandboxd.env", "SB_PAT_TOKEN=kept-pat\nSB_CONTAINER_ENGINE=containerd\n", 0o600)
			r.write("sandboxd/node.json", "{\n  \"format\": 1,\n  \"with_containerd_engine\": true\n}\n", 0o600)
		}, nil, "single", ""},
		{"machine with only a database", func(r *runRig) {
			r.write("varlib/state.db", "", 0o600)
		}, []string{"--with-containerd-engine"}, "single", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRunRig(t)
			r.stubEngineSteps()
			r.stubRuntimeSteps()
			if tc.setup != nil {
				tc.setup(r)
			}
			out, err := r.run(r.env("SANDBOXD_ACTIVE=false"), append(r.splitRelease("helper v0.7.9\n"), tc.args...)...)
			if err != nil {
				t.Fatalf("install.sh: %v\n%s", err, out)
			}
			env := lines(r.read("sandboxd/sandboxd.env"))
			if split := env["SB_PRIVILEGE_MODE=split"]; split != (tc.want == "split") {
				t.Errorf("sandboxd.env says split: %v, want mode %s:\n%s", split, tc.want, r.read("sandboxd/sandboxd.env"))
			}
			if !strings.Contains(r.read("sandboxd/node.json"), `"privilege_mode": "`+tc.want+`"`) {
				t.Errorf("node.json does not save %s:\n%s", tc.want, r.read("sandboxd/node.json"))
			}
			_, helper := os.Stat(r.path("systemd/system/aerolvm-rootd.service"))
			if (helper == nil) != (tc.want == "split") {
				t.Errorf("the root helper's unit is there: %v, want mode %s", helper == nil, tc.want)
			}
			if tc.say == "" {
				if strings.Contains(out, "Privilege mode: ") {
					t.Errorf("a node that exists was told of the default:\n%s", out)
				}
			} else if !strings.Contains(out, tc.say) {
				t.Errorf("the run does not say %q:\n%s", tc.say, out)
			}
			if tc.want == "split" && strings.Contains(strings.Join(tc.args, " "), "--with-firecracker") {
				r.mustCall(r.calls(), "install_firecracker kernel=/usr/local/lib/aerolvm-firecracker/vmlinux")
			}
		})
	}
}

// A re-run of a node the default made split keeps split from node.json,
// and says nothing of the default again; one the default left single stays
// single when the reason goes away (here: --with-containerd-engine added).
func TestInstallPrivilegeModeDefaultIsKeptOnARerun(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, next []string
		want        string
	}{
		{"split stays split", []string{"--with-containerd-engine"}, nil, "split"},
		{"single stays single", nil, []string{"--with-containerd-engine"}, "single"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRunRig(t)
			r.stubEngineSteps()
			if out, err := r.run(r.env("SANDBOXD_ACTIVE=false"), append(r.splitRelease("helper v0.7.9\n"), tc.first...)...); err != nil {
				t.Fatalf("first run: %v\n%s", err, out)
			}
			out, err := r.run(r.env("SANDBOXD_ACTIVE=true"), append(r.splitRelease("helper v0.7.9\n"), tc.next...)...)
			if err != nil {
				t.Fatalf("re-run: %v\n%s", err, out)
			}
			if strings.Contains(out, "Privilege mode: ") {
				t.Errorf("the re-run was told of the default:\n%s", out)
			}
			if !strings.Contains(r.read("sandboxd/node.json"), `"privilege_mode": "`+tc.want+`"`) {
				t.Errorf("node.json:\n%s", r.read("sandboxd/node.json"))
			}
		})
	}
}

// A join installs the release the cluster runs, and so that release's
// default: a server that joins a v0.7.8 cluster is single, like the
// servers v0.7.8's installer made, and one that joins a v0.7.9 cluster is
// split. The cluster's answer is stubbed (install_join_test.go in
// integration-tests/safety checks the real one); the release comes from
// the GitHub path install.sh builds for that version, moved to the rig.
func TestInstallPrivilegeModeDefaultOnAJoin(t *testing.T) {
	const token = "abcdef.0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		cluster, want, say string
	}{
		{"v0.7.8", "single", "Privilege mode: single, release v0.7.8's default for a new node. Split is the default from v0.7.9; to run split on v0.7.8, run with --privilege-mode split."},
		{"v0.7.9", "split", "Privilege mode: split, the default for a new node"},
	} {
		t.Run("cluster on "+tc.cluster, func(t *testing.T) {
			r := newRunRig(t)
			r.stubEngineSteps()
			r.stubRuntimeSteps()
			r.edit("\trelease_base=\"https://github.com/${GITHUB_REPO}/releases\"\n\n", "\trelease_base=\"file://"+r.path("gh")+"\"\n\n")
			r.edit("\nresolve_join_version() {\n", "\njoin_cluster_version() { echo \"join_cluster_version $*\" >>\"$LOG\"; echo "+tc.cluster+"; }\nresolve_join_version() {\n")
			r.githubRelease(tc.cluster)
			out, err := r.run(r.env("SANDBOXD_ACTIVE=false"), "--with-containerd-engine",
				"--caddy-binary-url", "file://"+r.path("gh/download/"+tc.cluster+"/toolboxd_linux_amd64"),
				"--install-prefix", r.path("bin"), "--public-host", "203.0.113.9",
				"join", "https://10.0.0.5:7003", "--token", token)
			if err != nil {
				t.Fatalf("install.sh join: %v\n%s", err, out)
			}
			calls := r.calls()
			r.mustCall(calls, "join_cluster_version https://10.0.0.5:7003 "+token)
			r.mustCall(calls, "SANDBOXD RAN join https://10.0.0.5:7003 --token "+token)
			for _, want := range []string{"The cluster runs " + tc.cluster + "; installing that version.", tc.say} {
				if !strings.Contains(out, want) {
					t.Errorf("the run does not say %q:\n%s", want, out)
				}
			}
			if split := lines(r.read("sandboxd/sandboxd.env"))["SB_PRIVILEGE_MODE=split"]; split != (tc.want == "split") {
				t.Errorf("sandboxd.env says split: %v, want mode %s", split, tc.want)
			}
			if !strings.Contains(r.read("sandboxd/node.json"), `"privilege_mode": "`+tc.want+`"`) {
				t.Errorf("node.json does not save %s:\n%s", tc.want, r.read("sandboxd/node.json"))
			}
		})
	}
}

// githubRelease writes the release at the rig's stand-in for GitHub's
// download/<tag>/ folder: splitRelease's files, with a sandboxd that has
// `sandboxd join`.
func (r *runRig) githubRelease(tag string) {
	r.t.Helper()
	r.splitRelease("helper " + tag + "\n")
	joiner := strings.Replace(fakeSplitSandboxd, "echo \"sandboxd $*\" >>\"$LOG\"\n",
		"echo \"sandboxd $*\" >>\"$LOG\"\n[[ \"${1:-}\" == version ]] && { echo '{\"commands\":[\"init\",\"join\"]}'; exit 0; }\n", 1)
	if joiner == fakeSplitSandboxd {
		r.t.Fatal("could not give the fake sandboxd a version command")
	}
	r.write("rel/sandboxd_linux_amd64", joiner, 0o755)
	var sums strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(r.read("rel/checksums.txt")), "\n") {
		name := strings.Fields(line)[1]
		raw := []byte(r.read("rel/" + name))
		fmt.Fprintf(&sums, "%s  %s\n", sha256Hex(raw), name)
		r.write("gh/download/"+tag+"/"+name, string(raw), 0o755)
	}
	r.write("gh/download/"+tag+"/checksums.txt", sums.String(), 0o644)
}

// A release with no signed helper (built without the signing key, or an
// older "latest") cannot run split. The default sees that before it touches
// the node and installs single, saying why; a named split is refused.
func TestInstallPrivilegeModeDefaultWithNoSignedHelperIsSingle(t *testing.T) {
	r := newRunRig(t)
	r.stubEngineSteps()
	args := append(r.splitRelease("helper v0.7.9\n"), "--with-containerd-engine")
	if err := os.Remove(r.path("rel/aerolvm-rootd_linux_amd64.sig")); err != nil {
		t.Fatal(err)
	}
	// No retries: the missing file fails at once instead of after curl's
	// 15 minutes of them.
	env := r.env("SANDBOXD_ACTIVE=false", "AEROL_DOWNLOAD_RETRY=0", "AEROL_DOWNLOAD_RETRY_MAX_TIME=1")
	// Named, split says nothing of a default, and changes nothing.
	out, err := r.run(env, append(args, "--privilege-mode", "split")...)
	if err == nil || !strings.Contains(out, "it needs a release that ships the signed root helper") || strings.Contains(out, "the default for a new node") {
		t.Fatalf("a named split: err %v, want the refusal without the default's note:\n%s", err, out)
	}
	if _, err := os.Stat(r.path("sandboxd/sandboxd.env")); !os.IsNotExist(err) {
		t.Fatalf("a refused run wrote sandboxd.env: %v", err)
	}
	out, err = r.run(env, args...)
	if err != nil {
		t.Fatalf("the default with no signed helper: %v\n%s", err, out)
	}
	if want := "Privilege mode: single. Split, the default for a new node, cannot run here: its release has no signed root helper to download (aerolvm-rootd_linux_amd64.sig)."; !strings.Contains(out, want) {
		t.Errorf("the run does not say %q:\n%s", want, out)
	}
	if !strings.Contains(r.read("sandboxd/node.json"), `"privilege_mode": "single"`) || lines(r.read("sandboxd/sandboxd.env"))["SB_PRIVILEGE_MODE=split"] {
		t.Errorf("the node is not single:\n%s\n%s", r.read("sandboxd/node.json"), r.read("sandboxd/sandboxd.env"))
	}
}

// The signature is there, but the helper's other files fail to download
// (a release half uploaded, a network that drops): the default's split
// stops before it writes the node's settings and says how to keep the old
// mode.
func TestInstallPrivilegeModeDefaultWithNoHelperSaysHowToKeepSingle(t *testing.T) {
	r := newRunRig(t)
	r.stubEngineSteps()
	args := append(r.splitRelease("helper v0.7.9\n"), "--with-containerd-engine")
	if err := os.Remove(r.path("rel/aerolvm-rootd_linux_amd64.manifest")); err != nil {
		t.Fatal(err)
	}
	env := r.env("SANDBOXD_ACTIVE=false", "AEROL_DOWNLOAD_RETRY=0", "AEROL_DOWNLOAD_RETRY_MAX_TIME=1")
	out, err := r.run(env, args...)
	if err == nil || !strings.Contains(out, "run again with --privilege-mode single") {
		t.Fatalf("err %v, want the way back to single:\n%s", err, out)
	}
	if _, err := os.Stat(r.path("sandboxd/sandboxd.env")); !os.IsNotExist(err) {
		t.Fatalf("a refused run wrote sandboxd.env: %v", err)
	}
}

// --cli-only installs the CLI alone, so a node's mode means nothing to it:
// root installing the CLI on a split node (its sandboxd.env, and node.json,
// say split) gets the CLI, not split's refusal of --cli-only.
func TestInstallCLIOnlyOnASplitNode(t *testing.T) {
	r := newRunRig(t)
	const cli = "the aerolvm CLI\n"
	r.write("rel/aerolvm_linux_amd64", cli, 0o755)
	r.write("rel/checksums.txt", sha256Hex([]byte(cli))+"  aerolvm_linux_amd64\n", 0o644)
	r.write("sandboxd/sandboxd.env", "SB_PAT_TOKEN=kept-pat\nSB_CONTAINER_ENGINE=containerd\nSB_PRIVILEGE_MODE=split\n", 0o600)
	r.write("sandboxd/node.json", "{\n  \"format\": 1,\n  \"with_containerd_engine\": true,\n  \"privilege_mode\": \"split\"\n}\n", 0o600)
	rel := "file://" + r.path("rel")
	out, err := r.run(r.env(), "--cli-only", "--cli-url", rel+"/aerolvm_linux_amd64", "--checksums-url", rel+"/checksums.txt", "--install-prefix", r.path("cli"))
	if err != nil {
		t.Fatalf("--cli-only on a split node: %v\n%s", err, out)
	}
	if got := r.read("cli/aerolvm"); got != cli {
		t.Errorf("the CLI installed is %q, want %q", got, cli)
	}
	if strings.Contains(out, "Privilege mode: ") {
		t.Errorf("--cli-only was told of a privilege mode:\n%s", out)
	}
	if env := r.read("sandboxd/sandboxd.env"); !strings.Contains(env, "SB_PRIVILEGE_MODE=split\n") {
		t.Errorf("--cli-only changed the node's sandboxd.env:\n%s", env)
	}
}

// edit replaces old, which must be in the rig's script once, with new.
func (r *runRig) edit(old, new string) {
	r.t.Helper()
	raw, err := os.ReadFile(r.script)
	if err != nil {
		r.t.Fatal(err)
	}
	if strings.Count(string(raw), old) != 1 {
		r.t.Fatalf("the rig's script has %q %d times, want once", old, strings.Count(string(raw), old))
	}
	if err := os.WriteFile(r.script, []byte(strings.Replace(string(raw), old, new, 1)), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

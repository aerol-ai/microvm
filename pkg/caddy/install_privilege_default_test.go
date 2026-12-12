package caddy

import (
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
		{"new machine, release v0.7.8", nil, []string{"--with-containerd-engine", "--version", "v0.7.8"}, "single", fellBack + "release v0.7.8 has no signed root helper (v0.7.9 is the first)."},
		{"new machine, release v0.6.12", nil, []string{"--with-containerd-engine", "--version", "v0.6.12"}, "single", fellBack + "release v0.6.12 has no signed root helper"},
		{"new machine, sandboxd's uid taken", func(r *runRig) {
			r.edit("getent() { return 0; }", `getent() { [[ "$*" == "passwd 65531" ]] && echo 'builder:x:65531:65531::/home/builder:/bin/sh'; return 0; }`)
		}, []string{"--with-containerd-engine"}, "single", fellBack + "uid 65531, which it runs sandboxd as, belongs to the user builder."},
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

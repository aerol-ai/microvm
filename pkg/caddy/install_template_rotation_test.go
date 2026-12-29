package caddy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Template rotation is on for a node's first Firecracker install only
// (#148): install.sh gives it SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL=24h
// and SB_FIRECRACKER_TEMPLATE_MAX_AGE=720h. A node that ran Firecracker
// before keeps what it has, and one installed before v0.8.0 has neither
// line, which sandboxd reads as 0, no rotation; a re-run must not add them,
// or an upgrade would start saving every old template.

var rotationLines = regexp.MustCompile(`(?m)^SB_FIRECRACKER_TEMPLATE_(ROTATION_INTERVAL|MAX_AGE)=.*\n`)

// rotationEnv is the rotation lines of the sandboxd.env a run renders.
func rotationEnv(t *testing.T, rig *installRig, got map[string]string, dumpSh string) string {
	t.Helper()
	return strings.Join(rotationLines.FindAllString(rig.render(got, dumpSh)["sandboxd/sandboxd.env"], -1), "")
}

func wantRotation(t *testing.T, got map[string]string, interval, maxAge string) {
	t.Helper()
	if got["FIRECRACKER_TEMPLATE_ROTATION_INTERVAL"] != interval || got["FIRECRACKER_TEMPLATE_MAX_AGE"] != maxAge {
		t.Fatalf("rotation interval %q, max age %q; want %q, %q",
			got["FIRECRACKER_TEMPLATE_ROTATION_INTERVAL"], got["FIRECRACKER_TEMPLATE_MAX_AGE"], interval, maxAge)
	}
}

func TestInstallTemplateRotationOnForANewFirecrackerNodeOnly(t *testing.T) {
	fc := []string{"--with-firecracker", "--privilege-mode", "single"}
	const on = "SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL=24h\nSB_FIRECRACKER_TEMPLATE_MAX_AGE=720h\n"

	t.Run("a new node gets 24h and 720h, and keeps them", func(t *testing.T) {
		rig := newInstallRig(t)
		got, dumpSh, _ := rig.mustRun(fc...)
		wantRotation(t, got, "24h", "720h")
		if env := rotationEnv(t, rig, got, dumpSh); env != on {
			t.Fatalf("sandboxd.env rotation lines %q, want %q", env, on)
		}
		again, againSh, _ := rig.mustRun()
		wantRotation(t, again, "24h", "720h")
		rig.shell(againSh, "write_node_settings\n")
		third, _, _ := rig.mustRun()
		wantRotation(t, third, "24h", "720h")
	})

	// The upgrade case: a Firecracker node whose sandboxd.env has no
	// rotation lines, as every install before v0.8.0 wrote it. A re-run
	// reads its settings back, from sandboxd.env, then from node.json,
	// then from a node.json an older release wrote, without these keys.
	// Each time the node keeps no rotation, and no line is written.
	t.Run("a node that ran Firecracker before keeps 0", func(t *testing.T) {
		rig := newInstallRig(t)
		got, dumpSh, _ := rig.mustRun(fc...)
		rig.render(got, dumpSh)
		envPath := rig.path("sandboxd/sandboxd.env")
		raw, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatal(err)
		}
		older := rotationLines.ReplaceAllString(string(raw), "")
		if older == string(raw) || !strings.Contains(older, "SB_ENABLE_FIRECRACKER=true") {
			t.Fatalf("could not make an older Firecracker node's sandboxd.env from:\n%s", raw)
		}
		if err := os.WriteFile(envPath, []byte(older), 0o600); err != nil {
			t.Fatal(err)
		}

		again, againSh, _ := rig.mustRun()
		wantRotation(t, again, "", "")
		if env := rotationEnv(t, rig, again, againSh); env != "" {
			t.Fatalf("a re-run of an older node wrote %q", env)
		}
		rig.shell(againSh, "write_node_settings\n")
		third, thirdSh, _ := rig.mustRun()
		wantRotation(t, third, "", "")
		if env := rotationEnv(t, rig, third, thirdSh); env != "" {
			t.Fatalf("a re-run from node.json wrote %q", env)
		}

		jsonPath := rig.path("sandboxd/node.json")
		doc, err := os.ReadFile(jsonPath)
		if err != nil {
			t.Fatal(err)
		}
		oldJSON := regexp.MustCompile(`(?m)^\s*"firecracker_template_(rotation_interval|max_age)": "",?\n`).ReplaceAllString(string(doc), "")
		if strings.Contains(oldJSON, "firecracker_template_") {
			t.Fatalf("could not make an older node.json from:\n%s", doc)
		}
		if err := os.WriteFile(jsonPath, []byte(oldJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		fourth, fourthSh, _ := rig.mustRun()
		wantRotation(t, fourth, "", "")
		if env := rotationEnv(t, rig, fourth, fourthSh); env != "" {
			t.Fatalf("a re-run from an older node.json wrote %q", env)
		}

		// The operator turns it on: given flags win and are kept.
		on1, on1Sh, _ := rig.mustRun("--firecracker-template-rotation-interval", "24h", "--firecracker-template-max-age", "720h")
		wantRotation(t, on1, "24h", "720h")
		if env := rotationEnv(t, rig, on1, on1Sh); env != on {
			t.Fatalf("sandboxd.env rotation lines %q, want %q", env, on)
		}
	})

	t.Run("a node that turns Firecracker on gets them", func(t *testing.T) {
		rig := newInstallRig(t)
		got, dumpSh, _ := rig.mustRun("--privilege-mode", "single")
		wantRotation(t, got, "", "")
		rig.render(got, dumpSh)
		again, againSh, _ := rig.mustRun("--with-firecracker")
		wantRotation(t, again, "24h", "720h")
		if env := rotationEnv(t, rig, again, againSh); env != on {
			t.Fatalf("sandboxd.env rotation lines %q, want %q", env, on)
		}
	})

	t.Run("given values win, 0 turns it off", func(t *testing.T) {
		rig := newInstallRig(t)
		got, dumpSh, _ := rig.mustRun(append(fc, "--firecracker-template-rotation-interval", "0", "--firecracker-template-max-age", "1.5h")...)
		wantRotation(t, got, "0", "1.5h")
		want := "SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL=0\nSB_FIRECRACKER_TEMPLATE_MAX_AGE=1.5h\n"
		if env := rotationEnv(t, rig, got, dumpSh); env != want {
			t.Fatalf("sandboxd.env rotation lines %q, want %q", env, want)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"days are no Go duration", append(fc, "--firecracker-template-max-age", "30d"),
			"--firecracker-template-max-age must be a duration such as 24h, 720h or 90m, or 0 to turn rotation off (got '30d')"},
		{"a negative interval", append(fc, "--firecracker-template-rotation-interval", "-1h"),
			"--firecracker-template-rotation-interval must be a duration"},
		{"rotation without Firecracker", []string{"--firecracker-template-rotation-interval", "24h"},
			"--firecracker-template-rotation-interval goes with --with-firecracker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, out, err := newInstallRig(t).run(tc.args...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("install.sh %q = %v, want a refusal with %q:\n%s", tc.args, err, tc.want, out)
			}
		})
	}
}

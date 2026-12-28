package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// #2395: a paid run's cost guard (shutdown -h +<minutes>) set through
// extra_user_data started only once the bootstrap had succeeded: that hook
// runs last, and the bootstrap runs with set -e, so a node whose apt mirror
// or install.sh failed early never got a timer. early_user_data runs first,
// and the harness sets it, with terminate as the nodes' shutdown behavior,
// on every node of a run.

// earlyUserDataOutputs are renders the pinned fixture does not have: the
// same nodes as its seed, joiner and blank joiner, with early user data.
const earlyUserDataOutputs = `
output "seed_early" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = true, early_user_data = "shutdown -h +240" }))
}
output "joiner_early" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, early_user_data = "shutdown -h +240" }))
}
output "joiner_early_lines" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, early_user_data = "echo one\necho two" }))
}
output "joiner_blank_early" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, blank = true, early_user_data = "shutdown -h +240" }))
}
`

// With early user data, the render is the empty one (pinned byte for byte by
// TestBootstrapSingleRendersArePinned) plus exactly those lines, right after
// the log redirect: before the first apt-get, and before a blank node's exit.
func TestBootstrapEarlyUserDataRunsFirst(t *testing.T) {
	r := renderBootstrapWith(t, bootstrapTemplatePath(t), earlyUserDataOutputs,
		"seed", "joiner", "joiner_blank", "seed_early", "joiner_early", "joiner_early_lines", "joiner_blank_early")
	for _, tc := range []struct {
		base, with string
		want       []string
		before     string
	}{
		{"seed", "seed_early", []string{"shutdown -h +240"}, "apt-get update -y"},
		{"joiner", "joiner_early", []string{"shutdown -h +240"}, "apt-get update -y"},
		{"joiner", "joiner_early_lines", []string{"echo one", "echo two"}, "apt-get update -y"},
		{"joiner_blank", "joiner_blank_early", []string{"shutdown -h +240"}, "exit 0"},
	} {
		added, ok := insertedLines(r[tc.base], r[tc.with])
		if !ok || !slices.Equal(added, tc.want) {
			t.Errorf("%s must be %s plus exactly %q; added %q (contiguous=%v)", tc.with, tc.base, tc.want, added, ok)
			continue
		}
		lines := strings.Split(r[tc.with], "\n")
		at := slices.Index(lines, tc.want[0])
		if at < 2 || lines[at-2] != "set -euxo pipefail" || !strings.HasPrefix(lines[at-1], "exec > >(tee -a /var/log/aerolvm-bootstrap.log)") {
			t.Errorf("%s: the early user data must come right after set -euxo pipefail and the log redirect", tc.with)
		}
		if end := slices.Index(lines, tc.before); end < 0 || end < at {
			t.Errorf("%s: the early user data must come before %q (line %d, it is at %d)", tc.with, tc.before, end, at)
		}
	}
}

// Nothing changes for a cluster that sets neither variable: the defaults are
// the empty string and null, both resources and both renders take them, and
// the template writes nothing for an empty value.
func TestNodeGuardDefaultsChangeNothing(t *testing.T) {
	vars := readRepoFile(t, "Terraform", "variables.tf")
	early := hclBlock(vars, `variable "default_early_user_data"`)
	if !regexp.MustCompile(`default\s*=\s*""\n`).MatchString(early) || !regexp.MustCompile(`nullable\s*=\s*false`).MatchString(early) {
		t.Errorf("default_early_user_data must default to \"\" and not be nullable:\n%s", early)
	}
	shut := hclBlock(vars, `variable "instance_initiated_shutdown_behavior"`)
	if !regexp.MustCompile(`default\s*=\s*null\n`).MatchString(shut) {
		t.Errorf("instance_initiated_shutdown_behavior must default to null, so an existing node plans no change:\n%s", shut)
	}
	if !regexp.MustCompile(`\n\s*early_user_data\s*=\s*optional\(string\)\n`).MatchString(hclBlock(vars, `variable "nodes"`)) {
		t.Error(`nodes[].early_user_data must be optional(string) with no default, so an unset node takes default_early_user_data`)
	}
	if !strings.Contains(readRepoFile(t, "Terraform", "locals.tf"), "early_user_data       = n.early_user_data == null ? var.default_early_user_data : n.early_user_data") {
		t.Error("locals.tf must resolve a node's early_user_data from default_early_user_data")
	}
	nodes := readRepoFile(t, "Terraform", "nodes.tf")
	for _, res := range []struct{ name, early string }{
		{`resource "aws_instance" "seed"`, "local.seed_node.early_user_data"},
		{`resource "aws_instance" "joiner"`, "each.value.early_user_data"},
	} {
		b := hclBlock(nodes, res.name)
		if !regexp.MustCompile(`\n\s*instance_initiated_shutdown_behavior = var\.instance_initiated_shutdown_behavior\n`).MatchString(b) {
			t.Errorf("%s does not set instance_initiated_shutdown_behavior from the variable", res.name)
		}
		if !regexp.MustCompile(`\n\s*early_user_data\s+= ` + regexp.QuoteMeta(res.early) + `\n`).MatchString(b) {
			t.Errorf("%s does not render %s", res.name, res.early)
		}
	}
	tpl := readRepoFile(t, "Terraform", "templates", "bootstrap.sh.tftpl")
	want := "exec > >(tee -a /var/log/aerolvm-bootstrap.log) 2>&1\n%{ if early_user_data != \"\" ~}\n${early_user_data}\n%{ endif ~}\n\necho \"[bootstrap] node="
	if !strings.Contains(tpl, want) {
		t.Errorf("bootstrap.sh.tftpl must render early_user_data, and only a non-empty one, right after the log redirect:\nwant %q", want)
	}
}

// run.sh writes the guard for every run, in the var-files the apply and the
// destroy share, before the apply; the minutes follow the scenario's ttl
// tag unless AEROL_NODE_GUARD_MIN says otherwise, and 0 turns it off.
func TestHarnessSetsTheNodeGuard(t *testing.T) {
	run := readRepoFile(t, "integration-tests", "run.sh")
	if !strings.Contains(hclBlock(run, "tf_varfile_args() {"), `"${HERE}/.tf/${scenario}/node-guard.tfvars"`) {
		t.Fatal("tf_varfile_args does not chain node-guard.tfvars")
	}
	emit := strings.Index(run, `emit_node_guard_tfvars "${HERE}/scenarios/${scenario}.tfvars" "$sdir"`)
	apply := strings.Index(run, `terraform -chdir="$(tf_root "$scenario")" apply`)
	if emit < 0 || apply < 0 || emit > apply {
		t.Fatalf("emit_node_guard_tfvars must run before the apply (emit %d, apply %d)", emit, apply)
	}
	fn := hclBlock(run, "emit_node_guard_tfvars() {")
	if fn == "" {
		t.Fatal("run.sh has no emit_node_guard_tfvars")
	}
	const terminate = "\ninstance_initiated_shutdown_behavior = \"terminate\"\n"
	for _, tc := range []struct {
		name, tfvars, env string
		guard             string // "" for no guard
		fails             bool
	}{
		{"the scenario's ttl", "extra_tags = {\n  itest = \"true\"\n  ttl   = \"4\" # hours; reaper terminates older instances\n}\n", "", "shutdown -h +240", false},
		{"a 12-hour ttl", "extra_tags = {\n  ttl = \"12\"\n}\n", "", "shutdown -h +720", false},
		{"no ttl tag", "cluster_name = \"x\"\n", "", "shutdown -h +240", false},
		{"the run's own minutes", "extra_tags = {\n  ttl = \"4\"\n}\n", "AEROL_NODE_GUARD_MIN=90", "shutdown -h +90", false},
		{"turned off", "extra_tags = {\n  ttl = \"4\"\n}\n", "AEROL_NODE_GUARD_MIN=0", "", false},
		{"not a number", "extra_tags = {\n  ttl = \"4\"\n}\n", "AEROL_NODE_GUARD_MIN=1h", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			scen := filepath.Join(dir, "s.tfvars")
			if err := os.WriteFile(scen, []byte(tc.tfvars), 0o644); err != nil {
				t.Fatal(err)
			}
			sdir := filepath.Join(dir, "tf")
			env := []string{"PATH=" + os.Getenv("PATH")}
			if tc.env != "" {
				env = append(env, tc.env)
			}
			_, _, code := runBashScript(t, fn+"\nemit_node_guard_tfvars \"$1/s.tfvars\" \"$1/tf\"\n", dir, env)
			if tc.fails {
				if code == 0 {
					t.Fatal("a guard that is not whole minutes must fail the run")
				}
				return
			}
			if code != 0 {
				t.Fatalf("exit %d", code)
			}
			raw, err := os.ReadFile(filepath.Join(sdir, "node-guard.tfvars"))
			if err != nil {
				t.Fatal(err)
			}
			got := string(raw)
			if tc.guard == "" {
				if strings.Contains(got, "default_early_user_data") || strings.Contains(got, "instance_initiated_shutdown_behavior") {
					t.Fatalf("an off guard must set nothing:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, "default_early_user_data              = \""+tc.guard+"\"\n") || !strings.Contains("\n"+got, terminate) {
				t.Fatalf("want %q and terminate:\n%s", tc.guard, got)
			}
		})
	}
	// Every committed scenario names its ttl, so its guard is the reaper's age.
	scens, err := filepath.Glob(filepath.Join("..", "scenarios", "*.tfvars"))
	if err != nil || len(scens) == 0 {
		t.Fatalf("no scenarios: %v", err)
	}
	ttl := regexp.MustCompile(`(?m)^\s*ttl\s*=\s*"[0-9]+"`)
	for _, s := range scens {
		raw, err := os.ReadFile(s)
		if err != nil {
			t.Fatal(err)
		}
		if !ttl.Match(raw) {
			t.Errorf("%s has no ttl tag: its nodes' guard falls back to 4 hours", filepath.Base(s))
		}
	}
}

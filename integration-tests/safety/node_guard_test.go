package safety

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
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
	// Each node takes the variable through node_shutdown_behavior, which
	// is null on spot (#2643, TestSpotNodesTakeNoShutdownBehavior).
	for _, res := range []struct{ name, early, key string }{
		{`resource "aws_instance" "seed"`, "local.seed_node.early_user_data", "local.seed_name"},
		{`resource "aws_instance" "joiner"`, "each.value.early_user_data", "each.key"},
	} {
		b := hclBlock(nodes, res.name)
		if !strings.Contains(b, "\n  instance_initiated_shutdown_behavior = local.node_shutdown_behavior["+res.key+"]\n") {
			t.Errorf("%s does not set instance_initiated_shutdown_behavior from local.node_shutdown_behavior[%s]", res.name, res.key)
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

// #2643: EC2 refuses instance_initiated_shutdown_behavior on a spot
// instance ("Modifying 'instanceInitiatedShutdownBehavior' is not supported
// for spot instances"), so the apply failed for every spot node of a run
// that set terminate. A node on spot now takes null whatever the variable
// says, and an on-demand node takes the variable. node_on_spot decides, and
// the market options read it too, so a Firecracker node that
// force_on_demand pulls off spot is on demand for both. The locals run in
// terraform, cut from nodes.tf, beside the real variables from
// variables.tf and a stand-in node list.
func TestSpotNodesTakeNoShutdownBehavior(t *testing.T) {
	nodes := readRepoFile(t, "Terraform", "nodes.tf")
	for _, res := range []struct{ name, key string }{
		{`resource "aws_instance" "seed"`, "local.seed_name"},
		{`resource "aws_instance" "joiner"`, "each.key"},
	} {
		if b := hclBlock(nodes, res.name); !strings.Contains(b, "\n    for_each = local.node_on_spot["+res.key+"] ? [1] : []\n") {
			t.Errorf("%s does not take its market options from local.node_on_spot[%s]", res.name, res.key)
		}
	}
	// The obs node has no market options, so it is never spot and keeps
	// the variable (TestObsBootstrapEarlyUserData).
	marketBlock := regexp.MustCompile(`(?m)^\s*(dynamic\s+"instance_market_options"|instance_market_options)\s*\{`)
	if marketBlock.MatchString(hclBlock(readRepoFile(t, "Terraform", "obs.tf"), `resource "aws_instance" "obs"`)) {
		t.Error("aws_instance.obs can be spot now: give it null on spot, as nodes.tf's node_shutdown_behavior does")
	}

	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform not on PATH")
	}
	locals := hclBlock(nodes, "locals {")
	if !strings.Contains(locals, "node_shutdown_behavior =") {
		t.Fatal("nodes.tf's first locals block has no node_shutdown_behavior")
	}
	vars := readRepoFile(t, "Terraform", "variables.tf")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "main.tf"), strings.Join([]string{
		hclBlock(vars, `variable "instance_initiated_shutdown_behavior" {`),
		hclBlock(vars, `variable "force_on_demand" {`),
		"variable \"nodes\" {\n  type = map(object({ spot = bool, with_firecracker = bool }))\n}",
		"locals {\n  nodes_resolved = var.nodes\n  seed_name      = \"seed\"\n}",
		locals,
		"output \"shutdown\" {\n  value = local.node_shutdown_behavior\n}",
	}, "\n\n")+"\n")
	terraformRun(t, dir, "init", "-backend=false", "-input=false")
	in := map[string]any{
		"seed":      map[string]bool{"spot": false, "with_firecracker": false},
		"spot":      map[string]bool{"spot": true, "with_firecracker": false},
		"fc":        map[string]bool{"spot": true, "with_firecracker": true},
		"on-demand": map[string]bool{"spot": false, "with_firecracker": true},
	}
	for i, tc := range []struct {
		name          string
		shutdown      any // the variable; nil is null
		forceOnDemand bool
		want          map[string]any
	}{
		{"the default, null: no change to any node", nil, false, map[string]any{"seed": nil, "spot": nil, "fc": nil, "on-demand": nil}},
		{"terminate: the on-demand nodes only", "terminate", false, map[string]any{"seed": "terminate", "spot": nil, "fc": nil, "on-demand": "terminate"}},
		{"stop: the on-demand nodes only", "stop", false, map[string]any{"seed": "stop", "spot": nil, "fc": nil, "on-demand": "stop"}},
		{"terminate, Firecracker forced on demand", "terminate", true, map[string]any{"seed": "terminate", "spot": nil, "fc": "terminate", "on-demand": "terminate"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(map[string]any{"instance_initiated_shutdown_behavior": tc.shutdown, "force_on_demand": tc.forceOnDemand, "nodes": in})
			if err != nil {
				t.Fatal(err)
			}
			varFile := filepath.Join(dir, fmt.Sprintf("case%d.tfvars.json", i))
			writeFile(t, varFile, string(b))
			terraformRun(t, dir, "apply", "-auto-approve", "-input=false", "-no-color", "-var-file="+varFile)
			var got map[string]any
			if err := json.Unmarshal([]byte(terraformRun(t, dir, "output", "-json", "shutdown")), &got); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("node_shutdown_behavior = %v, want %v", got, tc.want)
			}
		})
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

// The observability node runs the same guard (#2395): a leaked obs node
// costs money like any other. Its template writes nothing for an empty
// value, so an obs node that sets nothing keeps its user data byte for byte
// and is not replaced (user_data_replace_on_change).
func TestObsBootstrapEarlyUserData(t *testing.T) {
	tf, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("terraform not on PATH")
	}
	tplPath, err := filepath.Abs(filepath.Join("..", "..", "Terraform", "templates", "obs-bootstrap.sh.tftpl"))
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := os.ReadFile(tplPath)
	if err != nil {
		t.Fatal(err)
	}
	const block = "%{ if early_user_data != \"\" ~}\n${early_user_data}\n%{ endif ~}\n"
	if !strings.Contains(string(tpl), "exec > /var/log/aerolvm-obs-bootstrap.log 2>&1\n"+block) {
		t.Fatalf("obs-bootstrap.sh.tftpl must render early_user_data, and only a non-empty one, right after the log redirect")
	}
	dir := t.TempDir()
	// The template as it was before #2395: the same file without the block.
	before := filepath.Join(dir, "before.tftpl")
	if err := os.WriteFile(before, []byte(strings.Replace(string(tpl), block, "", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	main := `locals {
  base = { docker_compose = "services: {}", prometheus_yml_b64 = "eA==", grafana_datasource_yml = "d", grafana_dashboards_yml = "b",
    dashboard_files = { "one.json" = "{}" }, grafana_admin_password = "p" }
}
output "before" { value = templatefile("` + before + `", local.base) }
output "empty" { value = templatefile("` + tplPath + `", merge(local.base, { early_user_data = "" })) }
output "guard" { value = templatefile("` + tplPath + `", merge(local.base, { early_user_data = "shutdown -h +240" })) }
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(tf, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("terraform %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	run("init", "-backend=false", "-input=false")
	run("apply", "-auto-approve", "-input=false")
	r := map[string]string{}
	for _, o := range []string{"before", "empty", "guard"} {
		r[o] = run("output", "-raw", o)
	}
	if r["empty"] != r["before"] {
		t.Error("an empty early_user_data changes the obs node's user data: every obs node would be replaced")
	}
	added, ok := insertedLines(r["before"], r["guard"])
	if !ok || !slices.Equal(added, []string{"shutdown -h +240"}) {
		t.Fatalf("the guard render must be the old one plus exactly the guard line; added %q (contiguous=%v)", added, ok)
	}
	lines := strings.Split(r["guard"], "\n")
	if at := slices.Index(lines, "shutdown -h +240"); at < 1 || lines[at-1] != "exec > /var/log/aerolvm-obs-bootstrap.log 2>&1" ||
		at > slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "apt-get") }) {
		t.Error("the guard must come right after the obs bootstrap's log redirect, before any apt-get")
	}
	obs := hclBlock(readRepoFile(t, "Terraform", "obs.tf"), `resource "aws_instance" "obs"`)
	if !regexp.MustCompile(`\n\s*instance_initiated_shutdown_behavior = var\.instance_initiated_shutdown_behavior\n`).MatchString(obs) ||
		!regexp.MustCompile(`\n\s*early_user_data = var\.default_early_user_data\n`).MatchString(obs) {
		t.Error("aws_instance.obs must render default_early_user_data and set instance_initiated_shutdown_behavior from the variable")
	}
}

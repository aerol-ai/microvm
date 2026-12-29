package safety

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Template rotation is on for new installs only (#148). Existing installs
// must not change on an upgrade: the Terraform module's defaults stay "0s"
// (a new default would rewrite every Firecracker node's user data, and
// user_data_replace_on_change would replace the nodes), the chart sets
// nothing, and Ansible writes nothing unless told to. New installs get
// 24h/720h from the files a new user copies: the example tfvars and the
// from-url example. Read from the files: CI runs no Terraform or Ansible.
func TestTemplateRotationOnForNewInstallsOnly(t *testing.T) {
	vars := readRepoFile(t, "Terraform", "variables.tf")
	for _, want := range []string{
		`template_rotation_interval   = optional(string, "0s")`,
		`template_max_age             = optional(string, "0s")`,
	} {
		if !strings.Contains(vars, want) {
			t.Errorf("Terraform/variables.tf lost %q: a new module default replaces every running Firecracker node", want)
		}
	}

	live := regexp.MustCompile(`(?m)^\s*template_rotation_interval\s*=\s*"24h"\s*\n\s*template_max_age\s*=\s*"720h"\s*$`)
	for _, rel := range [][]string{{"config", "terraform.tfvars.example"}, {"Terraform", "examples", "from-url", "main.tf"}} {
		src := readRepoFile(t, rel...)
		if !live.MatchString(src) {
			t.Errorf("%s does not set template_rotation_interval = \"24h\" and template_max_age = \"720h\" in a live firecracker block", strings.Join(rel, "/"))
		}
	}

	values := readRepoFile(t, "charts", "aerolvm", "values.yaml")
	if strings.Contains(values, "SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL") || strings.Contains(values, "SB_FIRECRACKER_TEMPLATE_MAX_AGE") {
		t.Error("charts/aerolvm/values.yaml sets template rotation: a helm upgrade would turn it on for existing releases")
	}

	defaults := readRepoFile(t, "Ansible", "inventory", "group_vars", "all", "defaults.yml")
	for _, want := range []string{
		"\nsandboxd_firecracker_template_rotation_interval: \"\"\n",
		"\nsandboxd_firecracker_template_max_age: \"\"\n",
	} {
		if !strings.Contains(defaults, want) {
			t.Errorf("Ansible defaults.yml does not hold %q: a run with the defaults must leave each node's setting", strings.TrimSpace(want))
		}
	}
	var plays []struct {
		Tasks []map[string]any `yaml:"tasks"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "Ansible", "playbooks", "configure-ops.yml")), &plays); err != nil || len(plays) != 1 {
		t.Fatalf("configure-ops.yml: %d plays, %v", len(plays), err)
	}
	var check, write map[string]any
	for _, task := range plays[0].Tasks {
		loop := fmt.Sprint(task["loop"])
		if !strings.Contains(loop, "sandboxd_firecracker_template_rotation_interval") || !strings.Contains(loop, "sandboxd_firecracker_template_max_age") {
			continue
		}
		if _, ok := task["ansible.builtin.assert"]; ok {
			check = task
		}
		if _, ok := task["ansible.builtin.lineinfile"]; ok {
			write = task
		}
	}
	if check == nil {
		t.Error("configure-ops.yml does not check the rotation values: sandboxd reads a typo as 0")
	}
	if write == nil {
		t.Fatal("configure-ops.yml writes no template rotation settings")
	}
	if when := fmt.Sprint(write["when"]); when != "item.value | string | length > 0" {
		t.Errorf("the rotation writer runs when %q; it must write only a value that is set", when)
	}
	loop := fmt.Sprint(write["loop"])
	for _, key := range []string{"SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL", "SB_FIRECRACKER_TEMPLATE_MAX_AGE"} {
		if !strings.Contains(loop, key) {
			t.Errorf("the rotation writer's loop %s does not name %s", loop, key)
		}
	}
}

package safety

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// privilege_mode auto in config/cluster.yml (T4, plans/security-gaps-m1-m4.md
// D22): a new cluster gets split, or single when split cannot run with its
// settings; a cluster made before 0.7.9 keeps single; and every cluster
// keeps the mode it was made in, since a mode change replaces every node.
// The record is validate_cluster_ops's input, so these tests need state:
// a fixture of the real Terraform/privilege_mode.tf, the record's lines cut
// from Terraform/locals.tf, and validate_privilege_mode's split check,
// applied offline with terraform_data only (no providers, nothing in AWS).

const autoWarning = "privilege_mode auto runs single on this cluster. Split, the default for a new cluster, cannot run with these settings:"

// autoStep is one terraform run on a fixture: the record as an older
// module wrote it ("old": no input) or as this one does ("new"), and
// cluster.yml's privilege_mode, engine and a Firecracker node.
type autoStep struct {
	record string
	asked  string
	docker bool
	fcNode bool

	wantMode    string // the mode every node runs; "" is a refused plan
	wantRefusal string // in the refused plan's message
	wantWarning bool   // the check's warning that auto chose single
	keepRecord  bool   // validate_cluster_ops is planned with no change
}

func TestPrivilegeModeAutoKeepsTheClustersMode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []autoStep
	}{
		{"new cluster gets split", []autoStep{
			{record: "new", asked: "auto", wantMode: "split"},
			// Later settings never flip it: a setting split cannot run with
			// is refused by name, and a named single is the switch.
			{record: "new", asked: "auto", docker: true, wantRefusal: "This cluster runs privilege mode split (privilege_mode: auto in config/cluster.yml), and split cannot run with these settings: - container_engine must be containerd"},
			{record: "new", asked: "auto", fcNode: true, wantMode: "split", keepRecord: true},
			{record: "new", asked: "single", wantMode: "single", keepRecord: true},
		}},
		{"new cluster split cannot run gets single", []autoStep{
			{record: "new", asked: "auto", docker: true, wantMode: "single", wantWarning: true},
			// Kept when the reason goes: only a named split switches it.
			{record: "new", asked: "auto", wantMode: "single", keepRecord: true},
		}},
		{"cluster made before 0.7.9 stays single", []autoStep{
			{record: "old", asked: "auto", wantMode: "single"},
			// This module: the shipped cluster.yml says auto now, and the
			// record has no input. No warning: nothing changed for it.
			{record: "new", asked: "auto", wantMode: "single", keepRecord: true},
			// A new node, here one with Firecracker, joins in single.
			{record: "new", asked: "auto", fcNode: true, wantMode: "single", keepRecord: true},
			{record: "new", asked: "split", wantMode: "split", keepRecord: true},
		}},
		{"a named mode is kept as made", []autoStep{
			{record: "new", asked: "single", wantMode: "single"},
			{record: "new", asked: "auto", wantMode: "single", keepRecord: true},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := autoFixture(t)
			for i, s := range tc.steps {
				writeFile(t, filepath.Join(dir, "record.tf"), autoRecord(t, s.record))
				vars := []string{"-var", "asked=" + s.asked, "-var", fmt.Sprintf("docker=%t", s.docker), "-var", fmt.Sprintf("fc_node=%t", s.fcNode)}
				out, err := terraformCmd(dir, append([]string{"plan", "-input=false", "-no-color", "-out=plan"}, vars...)...)
				plain := strings.Join(strings.Fields(strings.ReplaceAll(out, "│", " ")), " ")
				if s.wantMode == "" {
					if err == nil || !strings.Contains(plain, s.wantRefusal) {
						t.Fatalf("step %d: plan = %v, want the refusal %q:\n%s", i, err, s.wantRefusal, plain)
					}
					continue
				}
				if err != nil {
					t.Fatalf("step %d: terraform plan: %v\n%s", i, err, out)
				}
				if got := strings.Contains(plain, autoWarning); got != s.wantWarning {
					t.Errorf("step %d: the plan warns that auto chose single: %v, want %v:\n%s", i, got, s.wantWarning, plain)
				}
				if s.keepRecord {
					if actions := autoRecordActions(t, dir); actions != `["no-op"]` {
						t.Errorf("step %d: validate_cluster_ops is planned %s, want no change", i, actions)
					}
				}
				terraformRun(t, dir, "apply", "-input=false", "-no-color", "plan")
				var mode string
				if err := json.Unmarshal([]byte(terraformRun(t, dir, "output", "-json", "mode")), &mode); err != nil {
					t.Fatal(err)
				}
				if mode != s.wantMode {
					t.Errorf("step %d: the nodes run %q, want %q", i, mode, s.wantMode)
				}
			}
		})
	}
}

// autoFixture writes the real privilege_mode.tf beside stand-ins for the
// locals it reads and validate_privilege_mode's split check, and runs
// terraform init.
func autoFixture(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform not on PATH")
	}
	locals := readRepoFile(t, "Terraform", "locals.tf")
	record := regexp.MustCompile(`(?m)^\s*privilege_mode_record\s*=\s*(.+)$`).FindStringSubmatch(locals)
	if record == nil || record[1] != "terraform_data.validate_cluster_ops.input" {
		t.Fatalf("Terraform/locals.tf: privilege_mode_record is %v, want terraform_data.validate_cluster_ops.input", record)
	}
	var cluster struct {
		Wasm struct {
			ModulesDir string `yaml:"modules_dir"`
			CacheDir   string `yaml:"cache_dir"`
		} `yaml:"wasm"`
		PrivilegeMode string `yaml:"privilege_mode"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "config", "cluster.yml")), &cluster); err != nil {
		t.Fatal(err)
	}
	if cluster.PrivilegeMode != "auto" {
		t.Errorf("config/cluster.yml ships privilege_mode %q, want auto", cluster.PrivilegeMode)
	}
	if !regexp.MustCompile(`(?m)^\s*privilege_mode_asked\s*=\s*try\(local\.cluster_ops\.privilege_mode, "auto"\)$`).MatchString(locals) {
		t.Error(`Terraform/locals.tf: a cluster.yml with no privilege_mode is not auto`)
	}

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "privilege_mode.tf"), readRepoFile(t, "Terraform", "privilege_mode.tf"))
	writeFile(t, filepath.Join(dir, "check.tf"), "resource \"terraform_data\" \"validate_privilege_mode\" {\n  lifecycle {\n"+splitPrecondition(t)+"\n  }\n}\n")
	writeFile(t, filepath.Join(dir, "inputs.tf"), fmt.Sprintf(`variable "asked" { type = string }
variable "docker" { type = bool }
variable "fc_node" { type = bool }
variable "one_line_join" {
  type    = bool
  default = true
}
variable "extra_sandboxd_env" {
  type    = map(string)
  default = {}
}
variable "firecracker" {
  type    = any
  default = %s
}
locals {
  privilege_mode_asked  = var.asked
  privilege_mode_record = %s
  containerd_cfg        = { native_netns_pool_enabled = "true" }
  container_engine      = var.docker ? "docker" : "containerd"
  wasm_cfg              = { enabled = "false", modules_dir = %q, cache_dir = %q }
  nodes_resolved = {
    srv = { with_firecracker = false, with_isolate = false, sandboxd_env = {} }
    wrk = { with_firecracker = var.fc_node, with_isolate = false, sandboxd_env = {} }
  }
}
output "mode" { value = local.privilege_mode }
`, hclObject(firecrackerDefaults(t)), record[1], cluster.Wasm.ModulesDir, cluster.Wasm.CacheDir))
	writeFile(t, filepath.Join(dir, "record.tf"), autoRecord(t, "new"))
	terraformRun(t, dir, "init", "-backend=false", "-input=false")
	return dir
}

// autoRecord is validate_cluster_ops as an older module made it (no input)
// or with this module's record lines, cut from Terraform/locals.tf.
func autoRecord(t *testing.T, which string) string {
	t.Helper()
	if which == "old" {
		return "resource \"terraform_data\" \"validate_cluster_ops\" {}\n"
	}
	block := hclBlock(readRepoFile(t, "Terraform", "locals.tf"), `resource "terraform_data" "validate_cluster_ops" {`)
	input := regexp.MustCompile(`(?m)^  input\s*=\s*local\.privilege_mode_birth$`).FindString(block)
	ignore := regexp.MustCompile(`(?m)^    ignore_changes\s*=\s*\[input\]$`).FindString(block)
	if input == "" || ignore == "" {
		t.Fatalf("validate_cluster_ops no longer keeps privilege_mode_birth as its input with ignore_changes = [input]:\n%s", block)
	}
	return "resource \"terraform_data\" \"validate_cluster_ops\" {\n" + input + "\n  lifecycle {\n" + ignore + "\n  }\n}\n"
}

// autoRecordActions is what the saved plan does to validate_cluster_ops.
func autoRecordActions(t *testing.T, dir string) string {
	t.Helper()
	var plan struct {
		ResourceChanges []struct {
			Address string `json:"address"`
			Change  struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal([]byte(terraformRun(t, dir, "show", "-json", "plan")), &plan); err != nil {
		t.Fatal(err)
	}
	for _, rc := range plan.ResourceChanges {
		if rc.Address == "terraform_data.validate_cluster_ops" {
			b, _ := json.Marshal(rc.Change.Actions)
			return string(b)
		}
	}
	return "absent"
}

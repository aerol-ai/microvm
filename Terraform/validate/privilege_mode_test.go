package validate

import (
	"regexp"
	"strings"
	"testing"
)

// Terraform/privilege_mode.tf works out the Firecracker values split needs:
// the kernel in root's folder, mkfs.ext4 by a path with no link, and no
// jailer ids so install.sh's sandboxd-jailer user runs the VMs. Those only reach a node if nodes.tf
// hands the bootstrap the locals, not the raw variables, for the seed and for
// every joiner. integration-tests/safety/terraform_privilege_mode_test.go
// tests the locals themselves.
func TestNodesPassTheSplitAwareFirecrackerValues(t *testing.T) {
	nodes := readTF(t, "nodes.tf")
	blocks := map[string]string{
		"seed":   between(t, nodes, `resource "aws_instance" "seed" {`, `resource "aws_instance" "joiner" {`),
		"joiner": between(t, nodes, `resource "aws_instance" "joiner" {`, `resource "aws_s3_object" "joiner_identity" {`),
	}
	for name, block := range blocks {
		for _, k := range []string{"firecracker_kernel_path", "firecracker_mkfs_bin", "firecracker_jailer_uid", "firecracker_jailer_gid"} {
			want := regexp.MustCompile(`(?m)^\s+` + k + `\s+= local\.` + k + `$`)
			if !want.MatchString(block) {
				t.Errorf("the %s's bootstrap does not take %s = local.%s (Terraform/privilege_mode.tf)", name, k, k)
			}
		}
	}
	for _, raw := range []string{"var.firecracker.kernel_path", "var.firecracker.mkfs_bin", "var.firecracker.jailer_uid", "var.firecracker.jailer_gid"} {
		if strings.Contains(nodes, raw) {
			t.Errorf("Terraform/nodes.tf reads %s: split's kernel path, mkfs.ext4 and jailer user come from Terraform/privilege_mode.tf", raw)
		}
	}
	// The locals exist where the test of their values loads them from.
	pm := readTF(t, "privilege_mode.tf")
	for _, k := range []string{"firecracker_kernel_path", "firecracker_mkfs_bin", "firecracker_jailer_uid", "firecracker_jailer_gid", "split_problems", "split_gaps", "privilege_mode", "privilege_mode_birth"} {
		if !regexp.MustCompile(`(?m)^\s+` + k + `\s+=`).MatchString(pm) {
			t.Errorf("Terraform/privilege_mode.tf does not define local.%s", k)
		}
	}
}

// The bootstrap reads the privilege mode from containerd_cfg. That map holds
// no mode of its own: auto reads it back from validate_cluster_ops, whose
// checks read the map, so a mode in it would be a cycle. nodes.tf hands every
// node the map with the resolved mode added (T4).
func TestNodesPassTheResolvedPrivilegeMode(t *testing.T) {
	nodes := readTF(t, "nodes.tf")
	if n := strings.Count(nodes, "containerd_cfg         = local.bootstrap_containerd_cfg"); n != 2 {
		t.Errorf("nodes.tf hands %d bootstraps local.bootstrap_containerd_cfg, want 2 (the seed and every joiner)", n)
	}
	if strings.Contains(nodes, "= local.containerd_cfg\n") {
		t.Error("nodes.tf hands a bootstrap local.containerd_cfg, which has no privilege mode")
	}
	locals := readTF(t, "locals.tf")
	if !regexp.MustCompile(`(?m)^\s+bootstrap_containerd_cfg\s+= merge\(local\.containerd_cfg, \{ privilege_mode = local\.privilege_mode \}\)$`).MatchString(locals) {
		t.Error("locals.tf: bootstrap_containerd_cfg is not containerd_cfg with privilege_mode = local.privilege_mode")
	}
	cfg := between(t, locals, "  containerd_cfg = {", "\n  }\n")
	if regexp.MustCompile(`(?m)^\s+privilege_mode\s+=`).MatchString(cfg) {
		t.Error("locals.tf: containerd_cfg sets privilege_mode; it belongs in bootstrap_containerd_cfg")
	}
}

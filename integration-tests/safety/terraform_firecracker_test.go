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

	"gopkg.in/yaml.v3"
)

// plans/firecracker-v1.18-kvm.md D11: with no URL, the Terraform bootstrap
// hands Firecracker's files to install.sh, which installs the ones it pins
// for the node's CPU type, so the bootstrap names no version and a new pin
// replaces no node. Nodes use user_data_replace_on_change, so the change
// itself must render nothing on a node without Firecracker, and nothing in
// the header comment every node's bootstrap starts with.

// firecrackerRenders are the fixture's renders of a node with Firecracker
// on. D11 changes each of them once, on purpose (Terraform/README.md,
// "Moving Firecracker nodes to install.sh's pins"); every other render is
// pinned unchanged.
var firecrackerRenders = []string{
	"joiner_join_firecracker", "joiner_join_everything_single",
	"joiner_join_privilege_split_firecracker", "joiner_join_privilege_split_everything",
	"seed_firecracker", "joiner_firecracker", "seed_join_firecracker", "joiner_join_firecracker_auto",
}

// splitRendersWithoutFirecracker is the SHA-256 of each split render of the
// fixture with no Firecracker, made with Terraform/templates/
// bootstrap.sh.tftpl as it was just before D11, at
// 4d3be0ad69a08f34bec87d4d2febae70a68cf04c. single_renders.sha256 pins the
// single ones (to main's template, the same bytes). Change a line only on
// purpose, from a render of that commit's template:
//
//	git show 4d3be0ad69a08f34bec87d4d2febae70a68cf04c:Terraform/templates/bootstrap.sh.tftpl > /tmp/b1.tftpl
//
// then render the fixture against /tmp/b1.tftpl (renderBootstrapOutputs) and
// hash each output.
var splitRendersWithoutFirecracker = map[string]string{
	"joiner_join_privilege_split":         "7d87751bc101dd912a3bbb621dfafb174dac06e404ec3e24c489ba82df2f7c88",
	"joiner_join_privilege_split_isolate": "7f9bfdba78cce399938e24e2e45aaec2e242d215842cd7f547684064dacc28e0",
	"joiner_join_privilege_split_wasm":    "41b227c6365ecd284aee05ead4338313445af1cb3e2a9daeaa4a7b7c3fecdf4a",
	"joiner_join_privilege_split_pool":    "d9a240a3f8f13ad65ecef51395a5179b67a8548eb31c4b81aa4751ee60a8ffca",
	"joiner_privilege_split_oldpath":      "03513f0e2a6f532785c087a0810135ed7f9bfb303969f5024c6e85fcb396a96e",
}

// bootstrapHeaderSHA256 is the SHA-256 of the template's header comment
// (from "#!/bin/bash" to the line before `set -euxo pipefail`), the same at
// main c9878073fb9c99029d8827bf96472e024a67e0ae and before D11. It names
// firecracker_version and the other old pins, and it stays as it is: it is
// part of every node's bootstrap, so a change would replace every node.
const bootstrapHeaderSHA256 = "58815f78a21358b84ff109f1c6ccb2315181299f0daf9b7e209628020a31bcc3"

func bootstrapHeader(src string) string {
	i := strings.Index(src, "\nset -euxo pipefail\n")
	if i < 0 {
		return ""
	}
	return src[:i+1]
}

// A node without Firecracker renders the same bootstrap as before D11, byte
// for byte, single and split, so no such node is replaced. Every fixture
// render is either one of these or listed in firecrackerRenders, and the
// list matches what each render holds.
//
// "Before" is main just before D11, not the last release tag. v0.7.7 renders
// every one-line join node differently already: c92cee9963fd1e436ba18493ff46ab69312559bd
// (BuildKit's build steps on the sandbox network) came after it. So a
// cluster that moves from v0.7.7 or older with one_line_join = true has
// every node replaced, whatever D11 does; Terraform/README.md, "Moving
// Firecracker nodes to install.sh's pins", says so. The old join path still
// renders as v0.6.13 did (TestBootstrapOldJoinPathRendersLikeV0613).
func TestBootstrapWithoutFirecrackerRendersAsBefore(t *testing.T) {
	golden := map[string]string{}
	for _, line := range strings.Split(readRepoFile(t, "integration-tests", "safety", "testdata", "bootstrap_render", "single_renders.sha256"), "\n") {
		if f := strings.Fields(line); len(f) == 2 && !strings.HasPrefix(line, "#") && !slices.Contains(firecrackerRenders, f[1]) {
			golden[f[1]] = f[0]
		}
	}
	for name, sum := range splitRendersWithoutFirecracker {
		golden[name] = sum
	}
	fixture := readRepoFile(t, "integration-tests", "safety", "testdata", "bootstrap_render", "main.tf")
	var all []string
	for _, m := range regexp.MustCompile(`(?m)^output "([a-z0-9_]+)"`).FindAllStringSubmatch(fixture, -1) {
		_, pinned := golden[m[1]]
		if pinned == slices.Contains(firecrackerRenders, m[1]) {
			t.Errorf("fixture render %s: pinned without Firecracker %v, listed in firecrackerRenders %v; want exactly one", m[1], pinned, !pinned)
		}
		all = append(all, m[1])
	}
	rendered := renderBootstrapOutputs(t, bootstrapTemplatePath(t), all...)
	for _, name := range all {
		out := rendered[name]
		// A render with Firecracker on has section 2d; one without has none.
		if has := strings.Contains(out, "# 2d. Firecracker host prerequisites"); has != slices.Contains(firecrackerRenders, name) {
			t.Errorf("%s: has section 2d %v, but firecrackerRenders says %v", name, has, !has)
		}
		if want, ok := golden[name]; ok {
			if got := sha256Hex([]byte(out)); got != want {
				t.Errorf("%s has no Firecracker but renders differently from before D11 (sha256 %s, want %s): every such node would be replaced", name, got, want)
			}
		}
	}
}

// The header comment is unchanged in the template and in every render.
func TestBootstrapHeaderUnchanged(t *testing.T) {
	header := bootstrapHeader(readRepoFile(t, "Terraform", "templates", "bootstrap.sh.tftpl"))
	if got := sha256Hex([]byte(header)); got != bootstrapHeaderSHA256 {
		t.Fatalf("the template's header comment changed (sha256 %s, want %s): every node's bootstrap would change, and every node be replaced", got, bootstrapHeaderSHA256)
	}
	if strings.Contains(header, "${") || strings.Contains(header, "%{") {
		t.Fatal("the header comment interpolates: its rendered bytes depend on the node")
	}
	rendered := renderBootstrapOutputs(t, bootstrapTemplatePath(t), "seed", "joiner_join", "seed_join_firecracker", "joiner_join_privilege_split_everything")
	for name, out := range rendered {
		if !strings.HasPrefix(out, header) {
			t.Errorf("%s does not start with the header comment", name)
		}
	}
}

// The hand-off D11 adds, as it renders for a node with the default paths.
func firecrackerHandOff(kernel string) string {
	return "INSTALL_ARGS+=(\n  --with-firecracker\n" +
		"  --firecracker-binary-path '/usr/local/bin/firecracker'\n" +
		"  --firecracker-jailer-path '/usr/local/bin/jailer'\n" +
		"  --firecracker-kernel-path '" + kernel + "'\n)\n"
}

// A Firecracker node with no URL passes install.sh --with-firecracker and
// its own paths, before every install.sh call (the old path's plain call,
// and init and join on the one-line path), and its bootstrap names no
// version and downloads no pinned file itself. An operator's URL for both
// the firecracker binary and the kernel, or auto_install_artifacts false,
// renders no hand-off. An operator's binary and jailer go in after
// install.sh, so they replace its pair.
func TestBootstrapFirecrackerHandsOffToInstallSh(t *testing.T) {
	const (
		plainCall = "sudo /tmp/install.sh \"${INSTALL_ARGS[@]}\"\n"
		initCall  = "| sudo bash -s -- \"${INSTALL_ARGS[@]}\" init"
		joinCall  = "| sudo bash -s -- \"${INSTALL_ARGS[@]}\" join"
		sha       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	// Guard cases, beside the fixture's own renders.
	extra := `
output "fc_binary_and_jailer_urls" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, firecracker_binary_url = "https://example.com/fc", firecracker_binary_sha256 = "` + sha + `", firecracker_jailer_url = "https://example.com/jailer", firecracker_jailer_sha256 = "` + sha + `" }))
}
output "fc_kernel_url_only" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, firecracker_kernel_url = "https://example.com/vmlinux", firecracker_kernel_sha256 = "` + sha + `", firecracker_kernel_config_sha256 = "` + sha + `" }))
}
output "fc_both_urls" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, firecracker_binary_url = "https://example.com/fc", firecracker_binary_sha256 = "` + sha + `", firecracker_kernel_url = "https://example.com/vmlinux", firecracker_kernel_sha256 = "` + sha + `", firecracker_kernel_config_sha256 = "` + sha + `" }))
}
output "fc_no_auto_install" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, firecracker_auto_install = false }))
}
output "fc_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, download_mirror = "https://mirror.example.com/base" }))
}
output "nofc_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, with_firecracker = false, download_mirror = "https://mirror.example.com/base" }))
}
output "fc_split_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.everything, { firecracker_auto_install = false, download_mirror = "https://mirror.example.com/base" }))
}
output "fc_split_handoff_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.everything, { download_mirror = "https://mirror.example.com/base" }))
}
output "fc_single_no_auto_install_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.everything, { containerd_cfg = merge(local.everything.containerd_cfg, { privilege_mode = "single" }), firecracker_auto_install = false, download_mirror = "https://mirror.example.com/base" }))
}
`
	cases := []struct {
		name, call, kernel string // call: the install.sh call the hand-off must precede; kernel: "" for no hand-off
	}{
		{"seed_firecracker", plainCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"joiner_firecracker", plainCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"seed_join_firecracker", initCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"joiner_join_firecracker_auto", joinCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"joiner_join_everything_single", joinCall, "/usr/local/lib/aerolvm-firecracker/vmlinux"},
		{"joiner_join_privilege_split_everything", joinCall, "/usr/local/lib/aerolvm-firecracker/vmlinux"},
		{"fc_binary_and_jailer_urls", plainCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"fc_kernel_url_only", plainCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"fc_both_urls", plainCall, ""},
		{"fc_no_auto_install", plainCall, ""},
		{"fc_download_mirror", plainCall, "/var/lib/sandboxd/firecracker/vmlinux"},
		{"nofc_download_mirror", plainCall, ""},
		{"joiner_join_firecracker", joinCall, ""},
		{"fc_split_download_mirror", joinCall, ""},
		{"fc_split_handoff_download_mirror", joinCall, "/usr/local/lib/aerolvm-firecracker/vmlinux"},
		{"fc_single_no_auto_install_download_mirror", joinCall, ""},
	}
	names := make([]string, 0, len(cases))
	for _, c := range cases {
		names = append(names, c.name)
	}
	rendered := renderBootstrapWith(t, bootstrapTemplatePath(t), extra, names...)

	// What a bootstrap that carries its own pins would name: install.sh's
	// versions for both CPU types, and where the pinned files come from.
	install := readRepoFile(t, "scripts", "install.sh")
	var pins []string
	for _, v := range []string{"FIRECRACKER_VERSION_X86_64", "FIRECRACKER_VERSION_AARCH64", "FIRECRACKER_KERNEL_CI_VERSION_X86_64",
		"FIRECRACKER_KERNEL_CI_VERSION_AARCH64", "FIRECRACKER_KERNEL_VERSION_X86_64", "FIRECRACKER_KERNEL_VERSION_AARCH64"} {
		m := regexp.MustCompile(`(?m)^` + v + `="([^"]+)"$`).FindStringSubmatch(install)
		if m == nil {
			t.Fatalf("install.sh has no %s", v)
		}
		pins = append(pins, m[1])
	}
	pins = append(pins, "v1.15.1", "5.10.245", "spec.ccfc.min", "firecracker-ci/", ".sha256.txt", "FC_VERSION", "KERNEL_CI")

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := rendered[c.name]
			call := strings.Index(out, c.call)
			if call < 0 || strings.Count(out, c.call) != 1 {
				t.Fatalf("want one install.sh call %q, found %d", c.call, strings.Count(out, c.call))
			}
			if c.kernel == "" {
				if strings.Contains(out, "--firecracker-binary-path") {
					t.Error("hands Firecracker to install.sh, though its URLs or auto_install_artifacts false say not to")
				}
			} else {
				hand := strings.Index(out, firecrackerHandOff(c.kernel))
				if hand < 0 {
					t.Fatalf("no hand-off %q", firecrackerHandOff(c.kernel))
				}
				if hand > call {
					t.Errorf("the hand-off (at %d) comes after the install.sh call (at %d)", hand, call)
				}
			}
			for _, p := range pins {
				if strings.Contains(out, p) {
					t.Errorf("names %q: the bootstrap carries a Firecracker pin of its own", p)
				}
			}
		})
	}
	// With binary_url and jailer_url set (the plan refuses one alone here,
	// TestTerraformFirecrackerPlanChecks), install.sh puts in its pinned kernel and its pinned pair, and
	// the operator's pair replaces that pair after it: both programs are the
	// operator's, never one of each.
	pair := rendered["fc_binary_and_jailer_urls"]
	for _, dest := range []string{"install -m 0755 /tmp/firecracker.bin", "install -m 0755 /tmp/jailer.bin"} {
		if i := strings.Index(pair, dest); i < strings.Index(pair, plainCall) {
			t.Errorf("fc_binary_and_jailer_urls: %q is missing or comes before install.sh, which would then replace it", dest)
		}
	}
	// Each operator download is checked against its SHA-256 between the
	// download and the install: the five blocks of section 2d, whole, with the
	// fixture's "x" values. The config has two (kernel_config_url, else
	// <kernel_url>.config), told apart by what they download.
	op := rendered["joiner_join_firecracker"]
	for _, f := range []struct{ url, tmp, dest string }{
		{"x", "/tmp/firecracker.bin", "install -m 0755 /tmp/firecracker.bin 'x'"},
		{"x", "/tmp/jailer.bin", "install -m 0755 /tmp/jailer.bin 'x'"},
		{"x", "/tmp/vmlinux", "install -m 0644 /tmp/vmlinux 'x'"},
		{"x", "/tmp/vmlinux.config", "install -m 0644 /tmp/vmlinux.config 'x.config'"},
		{"x.config", "/tmp/vmlinux.config", "install -m 0644 /tmp/vmlinux.config 'x.config'"},
	} {
		want := "  curl_download '" + f.url + "' -o " + f.tmp + "\n  echo 'x  " + f.tmp + "' | sha256sum -c -\n  " + f.dest + "\n"
		if !strings.Contains(op, want) {
			t.Errorf("the operator's %s from %s is not checked against its SHA-256 before it is installed: want %q", f.tmp, f.url, want)
		}
	}
	// The same for kernel_url alone, as a node renders it: its .config is
	// downloaded beside it and checked against kernel_config_sha256.
	if want := "  curl_download 'https://example.com/vmlinux.config' -o /tmp/vmlinux.config\n  echo '" + sha + "  /tmp/vmlinux.config' | sha256sum -c -\n  install -m 0644 /tmp/vmlinux.config '/var/lib/sandboxd/firecracker/vmlinux.config'\n"; !strings.Contains(rendered["fc_kernel_url_only"], want) {
		t.Errorf("fc_kernel_url_only: <kernel_url>.config is not checked against kernel_config_sha256: want %q", want)
	}
	// install.sh gets download_mirror on a node it installs Firecracker for,
	// before its call; a node without Firecracker renders no such flag.
	const mirrorFlag = "INSTALL_ARGS+=(--download-mirror 'https://mirror.example.com/base')\n"
	if m, call := strings.Index(rendered["fc_download_mirror"], firecrackerHandOff("/var/lib/sandboxd/firecracker/vmlinux")+mirrorFlag), strings.Index(rendered["fc_download_mirror"], plainCall); m < 0 || m > call {
		t.Errorf("fc_download_mirror: want %q right after the hand-off, before install.sh", mirrorFlag)
	}
	for _, name := range []string{"nofc_download_mirror", "joiner_firecracker", "fc_no_auto_install", "fc_single_no_auto_install_download_mirror"} {
		if strings.Contains(rendered[name], "--download-mirror") {
			t.Errorf("%s passes install.sh --download-mirror", name)
		}
	}
	// Split installs install.sh's Firecracker files with no hand-off too, so
	// it gets the mirror there as well, once, before its call.
	const splitFlag = "INSTALL_ARGS+=(--with-firecracker)\n"
	out := rendered["fc_split_download_mirror"]
	if s, m, call := strings.Index(out, splitFlag), strings.Index(out, mirrorFlag), strings.Index(out, joinCall); strings.Count(out, mirrorFlag) != 1 || s < 0 || s > m || m > call {
		t.Errorf("fc_split_download_mirror: want %q once, after %q and before install.sh", mirrorFlag, splitFlag)
	}
	if out := rendered["fc_split_handoff_download_mirror"]; strings.Count(out, mirrorFlag) != 1 || !strings.Contains(out, firecrackerHandOff("/usr/local/lib/aerolvm-firecracker/vmlinux")+mirrorFlag) {
		t.Errorf("fc_split_handoff_download_mirror: want %q once, right after the hand-off", mirrorFlag)
	}
}

// The firecracker variable refuses the three version fields it no longer
// reads, and an operator URL without its SHA-256 (or a SHA-256 that is not
// one). Its validation, cut from Terraform/variables.tf, runs in
// `terraform plan` against a root with no providers, offline.
func TestTerraformFirecrackerValidation(t *testing.T) {
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform not on PATH")
	}
	vars := readRepoFile(t, "Terraform", "variables.tf")
	block := hclBlock(vars, `variable "firecracker" {`)
	if block == "" {
		t.Fatal(`Terraform/variables.tf has no variable "firecracker"`)
	}
	if root := hclBlock(readRepoFile(t, "Terraform", "root", "variables.tf"), `variable "firecracker" {`); root != block {
		t.Error("Terraform/root/variables.tf's firecracker variable differs from the module's")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "main.tf"), block+"\n")

	const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const (
		gone    = "are no longer used"
		needSHA = "needs its SHA-256"
	)
	cases := []struct {
		name string
		set  map[string]any
		want string // "" passes
	}{
		{"defaults", map[string]any{}, ""},
		{"version", map[string]any{"version": "v1.18.0"}, gone},
		{"kernel_ci_version", map[string]any{"kernel_ci_version": "v1.15"}, gone},
		{"kernel_version", map[string]any{"kernel_version": "6.18.65"}, gone},
		{"version set to the old default", map[string]any{"version": "v1.15.1"}, gone},
		{"version with URLs", map[string]any{"version": "v1.18.0", "binary_url": "https://e.com/fc", "binary_sha256": sha}, gone},
		{"binary_url without its SHA-256", map[string]any{"binary_url": "https://e.com/fc"}, needSHA},
		{"jailer_url without its SHA-256", map[string]any{"jailer_url": "https://e.com/jailer"}, needSHA},
		{"kernel_url without its SHA-256", map[string]any{"kernel_url": "https://e.com/vmlinux", "kernel_config_sha256": sha}, needSHA},
		{"kernel_url without its config's SHA-256", map[string]any{"kernel_url": "https://e.com/vmlinux", "kernel_sha256": sha}, needSHA},
		{"kernel_config_url without its SHA-256", map[string]any{"kernel_config_url": "https://e.com/vmlinux.config"}, needSHA},
		{"a SHA-256 in capitals", map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": strings.ToUpper(sha)}, needSHA},
		{"a short SHA-256", map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": sha[:63]}, needSHA},
		{"a SHA-256 that breaks out of its quotes", map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": sha + "' ;x"}, needSHA},
		{"a SHA-256 after other text", map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": "x" + sha}, needSHA},
		{"a SHA-256 with no URL", map[string]any{"jailer_sha256": sha}, needSHA},
		{"binary_url with its SHA-256", map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": sha}, ""},
		{"kernel_url with both SHA-256s", map[string]any{"kernel_url": "https://e.com/vmlinux", "kernel_sha256": sha, "kernel_config_sha256": sha}, ""},
		{"every URL with its SHA-256", map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": sha, "jailer_url": "https://e.com/jailer",
			"jailer_sha256": sha, "kernel_url": "https://e.com/vmlinux", "kernel_sha256": sha, "kernel_config_url": "https://e.com/vmlinux.config",
			"kernel_config_sha256": sha}, ""},
		{"a pre-baked AMI", map[string]any{"auto_install_artifacts": false}, ""},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := json.Marshal(map[string]any{"firecracker": c.set})
			if err != nil {
				t.Fatal(err)
			}
			varFile := filepath.Join(dir, "case"+strings.Repeat("_", i)+".tfvars.json")
			if err := os.WriteFile(varFile, b, 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := terraformCmd(dir, "plan", "-input=false", "-no-color", "-var-file="+varFile)
			plain := strings.Join(strings.Fields(strings.ReplaceAll(out, "│", " ")), " ")
			switch {
			case c.want == "" && err != nil:
				t.Errorf("the plan fails:\n%s", plain)
			case c.want != "" && err == nil:
				t.Errorf("the plan passes; want it to fail with %q", c.want)
			case c.want != "" && !strings.Contains(plain, c.want):
				t.Errorf("the plan fails without %q:\n%s", c.want, plain)
			}
		})
	}
}

// validate_cluster_ops's Firecracker preconditions, on a fixture that holds
// them with the real Terraform/privilege_mode.tf (split_mode, any_firecracker,
// firecracker_from_install_sh), the real firecracker variable and the real
// has_domain line, beside stand-ins for the rest:
//   - a Firecracker node needs a domain: with none the bootstrap runs
//     install.sh --local, which refuses --with-firecracker;
//   - where install.sh installs its pinned firecracker and jailer (always in
//     split; in single under the hand-off's guard), binary_url and
//     jailer_url are set together, and kernel_config_url needs kernel_url:
//     one alone would pair a file with one from another release;
//   - in split with no hand-off and no binary_url, install.sh puts its pair
//     at its own paths (FIRECRACKER_BIN and JAILER_BIN, which
//     privilege_mode.tf must name as install.sh does), so binary_path and
//     jailer_path are both those paths or neither.
func TestTerraformFirecrackerPlanChecks(t *testing.T) {
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform not on PATH")
	}
	// The checks that read the resolved privilege mode sit on
	// validate_privilege_mode (T4); the domain check on validate_cluster_ops.
	locals := readRepoFile(t, "Terraform", "locals.tf")
	block := hclBlock(locals, `resource "terraform_data" "validate_cluster_ops" {`) +
		hclBlock(locals, `resource "terraform_data" "validate_privilege_mode" {`)
	var pres []string
	for rest := block; ; {
		i := strings.Index(rest, "precondition {")
		if i < 0 {
			break
		}
		p := hclBlock(rest[i:], "precondition {")
		if strings.Contains(p, "local.any_firecracker") || strings.Contains(p, "local.firecracker_from_install_sh") {
			pres = append(pres, p)
		}
		rest = rest[i+len(p):]
	}
	for _, needle := range []string{"local.has_domain", "var.firecracker.jailer_url", "var.firecracker.kernel_config_url", "local.install_sh_jailer_bin"} {
		if !slices.ContainsFunc(pres, func(p string) bool { return strings.Contains(p, needle) }) {
			t.Fatalf("validate_cluster_ops and validate_privilege_mode have no Firecracker precondition on %s", needle)
		}
	}
	install, privilege := readRepoFile(t, "scripts", "install.sh"), readRepoFile(t, "Terraform", "privilege_mode.tf")
	for sh, tf := range map[string]string{"FIRECRACKER_BIN": "install_sh_firecracker_bin", "JAILER_BIN": "install_sh_jailer_bin"} {
		want := regexp.MustCompile(`(?m)^` + sh + `="([^"]+)"$`).FindStringSubmatch(install)
		got := regexp.MustCompile(`(?m)^\s*` + tf + `\s*=\s*"([^"]+)"$`).FindStringSubmatch(privilege)
		if want == nil || got == nil || got[1] != want[1] {
			t.Fatalf("Terraform/privilege_mode.tf %s is %v, want install.sh's %s %v", tf, got, sh, want)
		}
	}
	hasDomain := regexp.MustCompile(`(?m)^\s*has_domain\s*=.*$`).FindString(readRepoFile(t, "Terraform", "dns.tf"))
	if hasDomain == "" {
		t.Fatal("Terraform/dns.tf has no has_domain line")
	}
	var cluster struct {
		Wasm struct {
			ModulesDir string `yaml:"modules_dir"`
			CacheDir   string `yaml:"cache_dir"`
		} `yaml:"wasm"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "config", "cluster.yml")), &cluster); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "privilege_mode.tf"), readRepoFile(t, "Terraform", "privilege_mode.tf"))
	writeFile(t, filepath.Join(dir, "firecracker.tf"), hclBlock(readRepoFile(t, "Terraform", "variables.tf"), `variable "firecracker" {`)+"\n")
	writeFile(t, filepath.Join(dir, "main.tf"), fmt.Sprintf(`variable "mode" { type = string }
variable "fc" { type = bool }
variable "domain_name" { type = string }
variable "one_line_join" {
  type    = bool
  default = true
}
variable "extra_sandboxd_env" {
  type    = map(string)
  default = {}
}
locals {
  privilege_mode_asked  = var.mode
  privilege_mode_record = null
  containerd_cfg   = { native_netns_pool_enabled = "true" }
  container_engine = "containerd"
  wasm_cfg         = { enabled = "false", modules_dir = %q, cache_dir = %q }
  nodes_resolved = {
    srv = { with_firecracker = false, with_isolate = false, sandboxd_env = {} }
    wrk = { with_firecracker = var.fc, with_isolate = false, sandboxd_env = {} }
  }
  domain_name = var.domain_name
%s
}
resource "terraform_data" "validate_cluster_ops" {
  lifecycle {
%s
  }
}
`, cluster.Wasm.ModulesDir, cluster.Wasm.CacheDir, hasDomain, strings.Join(pres, "\n")))
	terraformRun(t, dir, "init", "-backend=false", "-input=false")

	const (
		sha      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		domain   = "aerolvm.example.com"
		noDomain = "Firecracker nodes need a domain"
		pair     = "binary_url and jailer_url must be set together"
		config   = "kernel_config_url needs kernel_url"
		paths    = "binary_path and jailer_path must both be install.sh's paths"
	)
	bin := map[string]any{"binary_url": "https://e.com/fc", "binary_sha256": sha}
	jail := map[string]any{"jailer_url": "https://e.com/jailer", "jailer_sha256": sha}
	kern := map[string]any{"kernel_url": "https://e.com/vmlinux", "kernel_sha256": sha, "kernel_config_sha256": sha}
	cfg := map[string]any{"kernel_config_url": "https://e.com/vmlinux.config", "kernel_config_sha256": sha}
	ami := map[string]any{"auto_install_artifacts": false}
	noJailer := map[string]any{"use_jailer": false}
	amiBin := map[string]any{"binary_path": "/opt/aerolvm/firecracker"}
	amiJail := map[string]any{"jailer_path": "/opt/aerolvm/jailer"}
	with := func(parts ...map[string]any) map[string]any {
		out := map[string]any{}
		for _, p := range parts {
			maps.Copy(out, p)
		}
		return out
	}
	cases := []struct {
		name, mode string
		fc         bool
		domain     string
		set        map[string]any
		want       string // "" passes
	}{
		{"Firecracker with a domain", "single", true, domain, nil, ""},
		{"Firecracker without a domain", "single", true, "", nil, noDomain},
		{"no Firecracker without a domain (local mode)", "single", false, "", nil, ""},
		{"no Firecracker with a domain", "single", false, domain, nil, ""},

		// Single: install.sh installs its pair under the hand-off's guard.
		{"binary_url alone", "single", true, domain, bin, pair},
		{"jailer_url alone", "single", true, domain, jail, pair},
		{"jailer_url and kernel_url", "single", true, domain, with(jail, kern), pair},
		{"binary_url alone, jailer off", "single", true, domain, with(bin, noJailer), pair},
		{"binary_url and jailer_url", "single", true, domain, with(bin, jail), ""},
		{"binary_url and kernel_url (the AMI's jailer)", "single", true, domain, with(bin, kern), ""},
		{"binary_url alone on a pre-baked AMI", "single", true, domain, with(bin, ami), ""},
		{"binary_url alone, no Firecracker node", "single", false, domain, bin, ""},
		{"kernel_config_url alone", "single", true, domain, cfg, config},
		{"kernel_config_url alone on a pre-baked AMI", "single", true, domain, with(cfg, ami), ""},
		{"kernel_url and kernel_config_url", "single", true, domain, with(kern, cfg), ""},

		// Split: install.sh installs its pair on every Firecracker node.
		{"split, defaults", "split", true, domain, nil, ""},
		{"split, binary_url and kernel_url", "split", true, domain, with(bin, kern), pair},
		{"split, binary_url alone on a pre-baked AMI", "split", true, domain, with(bin, ami), pair},
		{"split, jailer_url alone on a pre-baked AMI", "split", true, domain, with(jail, ami), pair},
		{"split, a pre-baked AMI", "split", true, domain, ami, ""},
		{"split, every URL on a pre-baked AMI", "split", true, domain, with(bin, jail, kern, cfg, ami), ""},
		{"split, kernel_config_url alone on a pre-baked AMI", "split", true, domain, with(cfg, ami), config},
		// No hand-off and no binary_url: install.sh's pair stays at its paths.
		{"split, the AMI's firecracker path alone on a pre-baked AMI", "split", true, domain, with(amiBin, ami), paths},
		{"split, the AMI's pair paths on a pre-baked AMI", "split", true, domain, with(amiBin, amiJail, ami), ""},
		{"split, the AMI's firecracker path alone, with the hand-off", "split", true, domain, amiBin, ""},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			set := c.set
			if set == nil {
				set = map[string]any{}
			}
			b, err := json.Marshal(map[string]any{"mode": c.mode, "fc": c.fc, "domain_name": c.domain, "firecracker": set})
			if err != nil {
				t.Fatal(err)
			}
			varFile := filepath.Join(dir, fmt.Sprintf("case%d.tfvars.json", i))
			if err := os.WriteFile(varFile, b, 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := terraformCmd(dir, "plan", "-input=false", "-no-color", "-var-file="+varFile)
			plain := strings.Join(strings.Fields(strings.ReplaceAll(out, "│", " ")), " ")
			switch {
			case c.want == "" && err != nil:
				t.Errorf("the plan fails:\n%s", plain)
			case c.want != "" && err == nil:
				t.Errorf("the plan passes; want it to fail with %q", c.want)
			case c.want != "" && !strings.Contains(plain, c.want):
				t.Errorf("the plan fails without %q:\n%s", c.want, plain)
			case c.want != "" && strings.Count(plain, "Error: Resource precondition failed") != 1:
				t.Errorf("the plan fails more than one check; want only %q:\n%s", c.want, plain)
			}
		})
	}
}

package safety

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Ansible's configure-ops.yml installs the pinned guest kernel by
// install.sh's rule (plans/firecracker-v1.18-kvm.md §4.6): a kernel an
// earlier release installed is replaced, any other kernel is kept, and a
// download that does not match its pinned SHA-256 is never put in place.
// This runs the play's own tasks with ansible-playbook, one host per case,
// against kernels in temp folders and file:// downloads.

// The tasks this test runs, by name, in the play's order.
var firecrackerKernelTasks = []string{
	"Refuse the old single Firecracker pins",
	"Pick this CPU type's Firecracker pins",
	"Compute Firecracker upstream download URLs",
	"Refuse a kernel config URL without its kernel URL",
	"Install the pinned guest kernel by install.sh's rule",
}

const (
	kernelNew       = "vmlinux 6.18.65 x86_64\n"
	kernelOld       = "vmlinux 5.10.245 x86_64\n"
	kernelArm       = "vmlinux 5.10.245 aarch64\n"
	kernelOwn       = "a kernel this node built\n"
	kernelBad       = "vmlinux 6.18.65 x86_64, replaced on the way\n"
	configNew       = "CONFIG_VMGENID=y\n# 6.18.65\n"
	configOld       = "CONFIG_VMGENID=y\n# 5.10.245\n"
	configArm       = "CONFIG_VMGENID=y\n# 5.10.245 aarch64\n"
	configOwn       = "CONFIG_VMGENID=y\n# my own\n"
	configBad       = "CONFIG_VMGENID=y\n# replaced on the way\n"
	noRemote        = "file:///nonexistent/aerolvm-kernel-test"
	taskDownloadCfg = "Download the pinned guest kernel config"
	taskDownloadK   = "Download the pinned guest kernel"
)

type kernelCase struct {
	arch                   string
	kernel, config         string // "" = none there
	kernelLink             bool   // the kernel is a link to an old-pinned kernel
	remote                 string // "good", "bad-kernel", "bad-config", or "" (no remote: any download fails)
	vars                   map[string]any
	wantAction, wantFailed string
	wantKernel, wantConfig string // after the run; "" = none there
}

var kernelCases = map[string]kernelCase{
	"missing":                {arch: "x86_64", remote: "good", wantAction: "install", wantKernel: kernelNew, wantConfig: configNew},
	"old pinned":             {arch: "x86_64", kernel: kernelOld, config: configOld, remote: "good", wantAction: "replace", wantKernel: kernelNew, wantConfig: configNew},
	"old pinned, no config":  {arch: "x86_64", kernel: kernelOld, remote: "good", wantAction: "replace", wantKernel: kernelNew, wantConfig: configNew},
	"old kernel, new config": {arch: "x86_64", kernel: kernelOld, config: configNew, remote: "good", wantAction: "replace", wantKernel: kernelNew, wantConfig: configNew},
	"pinned":                 {arch: "x86_64", kernel: kernelNew, config: configNew, wantAction: "pinned", wantKernel: kernelNew, wantConfig: configNew},
	"custom kernel":          {arch: "x86_64", kernel: kernelOwn, config: configOwn, wantAction: "own", wantKernel: kernelOwn, wantConfig: configOwn},
	// A remote is there, so a wrong replace would show in the files.
	"custom kernel, no config":     {arch: "x86_64", kernel: kernelOwn, remote: "good", wantAction: "own", wantKernel: kernelOwn},
	"custom kernel, pinned config": {arch: "x86_64", kernel: kernelOwn, config: configNew, remote: "good", wantAction: "own", wantKernel: kernelOwn, wantConfig: configNew},
	// x86_64's previous pin is no aarch64 pin: each CPU type has its own list.
	"aarch64 with x86_64's old kernel": {arch: "aarch64", kernel: kernelOld, config: configOld, remote: "good", wantAction: "own", wantKernel: kernelOld, wantConfig: configOld},
	"old kernel, own config":           {arch: "x86_64", kernel: kernelOld, config: configOwn, wantAction: "own", wantKernel: kernelOld, wantConfig: configOwn},
	"link to an old kernel":            {arch: "x86_64", kernelLink: true, config: configOld, wantAction: "own", wantKernel: kernelOld, wantConfig: configOld},
	"wrong kernel checksum": {arch: "x86_64", kernel: kernelOld, config: configOld, remote: "bad-kernel",
		wantAction: "replace", wantFailed: taskDownloadK, wantKernel: kernelOld, wantConfig: configNew},
	"wrong config checksum": {arch: "x86_64", kernel: kernelOld, config: configOld, remote: "bad-config",
		wantAction: "replace", wantFailed: taskDownloadCfg, wantKernel: kernelOld, wantConfig: configOld},
	"aarch64": {arch: "aarch64", remote: "good", wantAction: "install", wantKernel: kernelArm, wantConfig: configArm},
	"old single pin set": {arch: "x86_64", kernel: kernelOld, config: configOld, remote: "good", vars: map[string]any{"firecracker_version": "v1.15.1"},
		wantFailed: "Refuse the old single Firecracker pins", wantKernel: kernelOld, wantConfig: configOld},
	"config URL alone": {arch: "x86_64", kernel: kernelOld, config: configOld, remote: "good",
		vars:       map[string]any{"firecracker_kernel_config_url": "https://example.com/vmlinux.config"},
		wantFailed: "Refuse a kernel config URL without its kernel URL", wantKernel: kernelOld, wantConfig: configOld},
}

func TestAnsibleFirecrackerKernelRule(t *testing.T) {
	playbook, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook not on PATH")
	}
	dir := t.TempDir()
	writeYAML(t, filepath.Join(dir, "kernel-tasks.yml"), firecrackerKernelTaskList(t))

	// The remotes: Firecracker CI's layout, <ci>/<arch>/vmlinux-<ver>.
	pins := map[string]any{}
	for arch, files := range map[string][2]string{"x86_64": {kernelNew, configNew}, "aarch64": {kernelArm, configArm}} {
		ci, ver := "ci-"+arch, "kernel-"+arch
		for remote, f := range map[string][2]string{"good": files, "bad-kernel": {kernelBad, files[1]}, "bad-config": {files[0], configBad}} {
			writeFile(t, filepath.Join(dir, "remote", remote, ci, arch, "vmlinux-"+ver), f[0])
			writeFile(t, filepath.Join(dir, "remote", remote, ci, arch, "vmlinux-"+ver+".config"), f[1])
		}
		pin := map[string]any{"version": "v0-" + arch, "sha256": sha256Hex([]byte("tarball " + arch)), "kernel_ci_version": ci, "kernel_version": ver,
			"kernel_sha256": sha256Hex([]byte(files[0])), "kernel_config_sha256": sha256Hex([]byte(files[1])),
			"previous_kernel_sha256": []string{}, "previous_kernel_config_sha256": []string{}}
		if arch == "x86_64" {
			pin["previous_kernel_sha256"] = []string{sha256Hex([]byte("an older one\n")), sha256Hex([]byte(kernelOld))}
			pin["previous_kernel_config_sha256"] = []string{sha256Hex([]byte(configOld))}
		}
		pins[arch] = pin
	}

	names := make([]string, 0, len(kernelCases))
	for name := range kernelCases {
		names = append(names, name)
	}
	sort.Strings(names)
	var inventory strings.Builder
	host := map[string]string{}
	for i, name := range names {
		c := kernelCases[name]
		h := fmt.Sprintf("case%02d", i)
		host[name] = h
		fmt.Fprintf(&inventory, "%s ansible_connection=local\n", h)
		kernel := filepath.Join(dir, "nodes", h, "vmlinux")
		if err := os.MkdirAll(filepath.Dir(kernel), 0o755); err != nil {
			t.Fatal(err)
		}
		if c.kernel != "" {
			writeFile(t, kernel, c.kernel)
		}
		if c.kernelLink {
			writeFile(t, kernel+".old", kernelOld)
			if err := os.Symlink(kernel+".old", kernel); err != nil {
				t.Fatal(err)
			}
		}
		if c.config != "" {
			writeFile(t, kernel+".config", c.config)
		}
		base := noRemote
		if c.remote != "" {
			base = "file://" + filepath.Join(dir, "remote", c.remote)
		}
		vars := map[string]any{
			"firecracker":                      map[string]any{"enabled": true},
			"firecracker_arch":                 c.arch,
			"firecracker_pins":                 pins,
			"firecracker_kernel_base_url":      base,
			"firecracker_kernel_url":           "",
			"firecracker_kernel_config_url":    "",
			"sandboxd_firecracker_kernel_path": kernel,
		}
		for k, v := range c.vars {
			vars[k] = v
		}
		writeYAML(t, filepath.Join(dir, "host_vars", h+".yml"), vars)
	}
	writeFile(t, filepath.Join(dir, "hosts.ini"), inventory.String())
	writeYAML(t, filepath.Join(dir, "play.yml"), []any{map[string]any{
		"hosts": "all", "gather_facts": false,
		"tasks": []any{
			map[string]any{
				"block":  []any{map[string]any{"ansible.builtin.import_tasks": filepath.Join(dir, "kernel-tasks.yml")}},
				"rescue": []any{map[string]any{"ansible.builtin.set_fact": map[string]any{"task_failed": "{{ ansible_failed_task.name }}"}}},
			},
			map[string]any{"ansible.builtin.debug": map[string]any{
				"msg": "RESULT {{ inventory_hostname }} action={{ firecracker_kernel_action | default('') }} failed={{ task_failed | default('') }}|"}},
		},
	}})
	writeFile(t, filepath.Join(dir, "ansible.cfg"), "[defaults]\nhost_key_checking = False\nretry_files_enabled = False\n"+
		"local_tmp = "+filepath.Join(dir, "tmp")+"\n[inventory]\nenable_plugins = ini\n")

	cmd := exec.Command(playbook, "-i", "hosts.ini", "play.yml")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+filepath.Join(dir, "ansible.cfg"),
		"ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ansible-playbook: %v\n%s", err, out)
	}
	got := map[string][2]string{}
	for _, m := range regexp.MustCompile(`RESULT (\S+) action=(\S*) failed=([^|]*)\|`).FindAllStringSubmatch(string(out), -1) {
		got[m[1]] = [2]string{m[2], m[3]}
	}
	for _, name := range names {
		c := kernelCases[name]
		t.Run(name, func(t *testing.T) {
			r, ok := got[host[name]]
			if !ok {
				t.Fatalf("no result for %s (%s):\n%s", name, host[name], out)
			}
			if r[0] != c.wantAction {
				t.Errorf("action = %q, want %q", r[0], c.wantAction)
			}
			if r[1] != c.wantFailed {
				t.Errorf("failed task = %q, want %q", r[1], c.wantFailed)
			}
			kernel := filepath.Join(dir, "nodes", host[name], "vmlinux")
			for path, want := range map[string]string{kernel: c.wantKernel, kernel + ".config": c.wantConfig} {
				b, err := os.ReadFile(path)
				if want == "" {
					if !os.IsNotExist(err) {
						t.Errorf("%s is there (%q), want none", filepath.Base(path), b)
					}
					continue
				}
				if err != nil || string(b) != want {
					t.Errorf("%s = %q (%v), want %q", filepath.Base(path), b, err, want)
				}
			}
			if fi, err := os.Lstat(kernel); c.kernelLink && (err != nil || fi.Mode()&os.ModeSymlink == 0) {
				t.Error("the node's own link was replaced")
			}
		})
	}
}

// firecrackerKernelTaskList cuts the kernel tasks out of configure-ops.yml,
// with owner and group dropped (the test does not run as root).
func firecrackerKernelTaskList(t *testing.T) []any {
	t.Helper()
	src := readRepoFile(t, "Ansible", "playbooks", "configure-ops.yml")
	var plays []struct {
		Tasks []map[string]any `yaml:"tasks"`
	}
	if err := yaml.Unmarshal([]byte(src), &plays); err != nil || len(plays) != 1 {
		t.Fatalf("configure-ops.yml: %d plays, %v", len(plays), err)
	}
	byName := map[string]map[string]any{}
	var order []string
	for _, task := range plays[0].Tasks {
		name := fmt.Sprint(task["name"])
		byName[name] = task
		order = append(order, name)
	}
	var out []any
	last := -1
	for _, name := range firecrackerKernelTasks {
		task, ok := byName[name]
		if !ok {
			t.Fatalf("configure-ops.yml has no task %q", name)
		}
		i := slices.Index(order, name)
		if i < last {
			t.Fatalf("configure-ops.yml runs %q before the task listed ahead of it", name)
		}
		last = i
		out = append(out, dropOwners(task))
	}
	return out
}

func dropOwners(task map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range task {
		switch v := v.(type) {
		case map[string]any:
			args := map[string]any{}
			for ak, av := range v {
				if ak != "owner" && ak != "group" {
					args[ak] = av
				}
			}
			out[k] = args
		case []any:
			if k == "block" || k == "rescue" || k == "always" {
				var list []any
				for _, sub := range v {
					if m, ok := sub.(map[string]any); ok {
						list = append(list, dropOwners(m))
					}
				}
				out[k] = list
				continue
			}
			out[k] = v
		default:
			out[k] = v
		}
	}
	return out
}

// Every download of a pinned Firecracker file in configure-ops.yml is
// checked against its pin: get_url refuses a file whose SHA-256 differs
// before it is used. TestAnsibleFirecrackerKernelRule runs the kernel's two
// downloads; the release tarball's sits in a block it does not run, so this
// reads it, and every other get_url of a pinned URL, from the play.
func TestAnsibleFirecrackerPinnedDownloadsAreChecked(t *testing.T) {
	src := readRepoFile(t, "Ansible", "playbooks", "configure-ops.yml")
	var plays []struct {
		Tasks []map[string]any `yaml:"tasks"`
	}
	if err := yaml.Unmarshal([]byte(src), &plays); err != nil || len(plays) != 1 {
		t.Fatalf("configure-ops.yml: %d plays, %v", len(plays), err)
	}
	// get_url's arguments by task name, from every block, rescue and always.
	downloads := map[string]map[string]any{}
	var walk func(tasks []any)
	walk = func(tasks []any) {
		for _, v := range tasks {
			task, ok := v.(map[string]any)
			if !ok {
				continue
			}
			if args, ok := task["ansible.builtin.get_url"].(map[string]any); ok {
				downloads[fmt.Sprint(task["name"])] = args
			}
			for _, k := range []string{"block", "rescue", "always"} {
				if sub, ok := task[k].([]any); ok {
					walk(sub)
				}
			}
		}
	}
	all := make([]any, 0, len(plays[0].Tasks))
	for _, task := range plays[0].Tasks {
		all = append(all, task)
	}
	walk(all)

	want := map[string]string{
		"Download Firecracker release tarball":    "sha256:{{ firecracker_pin.sha256 }}",
		"Download the pinned guest kernel config": "sha256:{{ firecracker_pin.kernel_config_sha256 }}",
		"Download the pinned guest kernel":        "sha256:{{ firecracker_pin.kernel_sha256 }}",
	}
	for name, checksum := range want {
		args, ok := downloads[name]
		if !ok {
			t.Errorf("configure-ops.yml has no get_url task %q", name)
			continue
		}
		if got := fmt.Sprint(args["checksum"]); got != checksum {
			t.Errorf("%q: checksum %q, want %q", name, got, checksum)
		}
	}
	// A pinned URL in any other task needs its pin too.
	for name, args := range downloads {
		url := fmt.Sprint(args["url"])
		if _, listed := want[name]; listed || !(strings.Contains(url, "firecracker_release_base") || strings.Contains(url, "firecracker_kernel_default_url")) {
			continue
		}
		if !strings.Contains(fmt.Sprint(args["checksum"]), "firecracker_pin.") {
			t.Errorf("%q downloads the pinned %s with no checksum against firecracker_pin", name, url)
		}
	}
}

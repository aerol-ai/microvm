package safety

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/rootd"
)

// Ansible's configure-ops.yml checks a node's settings for its privilege mode
// before it changes anything (Ansible/playbooks/tasks/privilege-mode-checks.yml).
// Split runs every runtime through the root helper, so the checks refuse only
// what split cannot run with, the same list as Terraform's split_problems
// (terraform_privilege_mode_test.go).

const privilegeChecks = "Ansible/playbooks/tasks/privilege-mode-checks.yml"

// The check tasks a case can fail, by name.
const (
	aUnknownMode = "Refuse an unknown privilege_mode"
	aEngine      = "Refuse a split node without the containerd engine or its netns pool"
	aFirecracker = "Refuse Firecracker settings privilege mode split cannot run"
	aClean       = "Refuse paths privilege mode split cannot check"
	aRootFiles   = "Refuse root-run Firecracker files in sandboxd's folders"
	aLinks       = "Refuse root-run Firecracker files under a merged /usr's links"
	aFolders     = "Refuse runtime folders a split sandboxd cannot write"
	aUnit        = "Refuse Firecracker on a split node install.sh did not set up for it"
)

// splitUnit is a split sandboxd unit install.sh wrote with --with-firecracker,
// as `systemctl cat` prints it; noFirecrackerUnit is one written without.
const (
	splitUnit = "# /etc/systemd/system/sandboxd.service\n[Service]\n" +
		"ReadWritePaths=/var/lib/sandboxd -/run/aerolvm-procid -/etc/sandboxd/tls -/etc/sandboxd/cluster-ca -/srv/jailer\n"
	noFirecrackerUnit = "# /etc/systemd/system/sandboxd.service\n[Service]\n" +
		"ReadWritePaths=/var/lib/sandboxd -/run/aerolvm-procid -/etc/sandboxd/tls -/etc/sandboxd/cluster-ca\n"
)

type ansibleCase struct {
	set        map[string]any // cluster.yml values over the shipped file, by dotted path
	unit       string         // what `systemctl cat sandboxd` prints
	wantFailed string         // the check task that fails, or ""
	wantKernel string         // sandboxd_firecracker_kernel_path, when not ""
}

var ansibleCases = map[string]ansibleCase{
	// Single is untouched.
	"single_every_runtime": {set: map[string]any{"firecracker.enabled": true, "firecracker.use_jailer": false,
		"firecracker.jailer_chroot_base": "/data/jailer", "wasm.enabled": true, "containerd.pool.enabled": true},
		wantKernel: "/var/lib/sandboxd/firecracker/vmlinux"},
	"single_docker": {set: map[string]any{"container_engine": "docker", "containerd.native_netns_pool_enabled": false}},

	// Split runs every runtime with the shipped cluster.yml.
	"split_every_runtime": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"wasm.enabled": true, "containerd.pool.enabled": true}, unit: splitUnit,
		wantKernel: "/usr/local/lib/aerolvm-firecracker/vmlinux"},
	"split_wasm": {set: map[string]any{"privilege_mode": "split", "wasm.enabled": true}},
	"split_pool": {set: map[string]any{"privilege_mode": "split", "containerd.pool.enabled": true}},
	"split_own_kernel": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.kernel_path": "/opt/aerolvm/vmlinux"}, unit: splitUnit, wantKernel: "/opt/aerolvm/vmlinux"},

	// What split still refuses.
	"unknown_mode":     {set: map[string]any{"privilege_mode": "dual"}, wantFailed: aUnknownMode},
	"split_docker":     {set: map[string]any{"privilege_mode": "split", "container_engine": "docker"}, wantFailed: aEngine},
	"split_no_netns":   {set: map[string]any{"privilege_mode": "split", "containerd.native_netns_pool_enabled": false}, wantFailed: aEngine},
	"split_unjailed":   {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true, "firecracker.use_jailer": false}, unit: splitUnit, wantFailed: aFirecracker},
	"split_chroot":     {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true, "firecracker.jailer_chroot_base": "/data/jailer"}, unit: splitUnit, wantFailed: aFirecracker},
	"split_kernel_run": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true, "firecracker.kernel_path": "/run/sandboxd/vmlinux"}, unit: splitUnit, wantFailed: aRootFiles},
	"split_kernel_tls": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true, "firecracker.kernel_path": "/etc/sandboxd/tls/vmlinux"}, unit: splitUnit, wantFailed: aRootFiles},
	"split_jailer_in_data": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.jailer_path": "/var/lib/sandboxd/bin/jailer"}, unit: splitUnit, wantFailed: aRootFiles},
	"split_firecracker_in_procid": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.binary_path": "/run/aerolvm-procid/firecracker"}, unit: splitUnit, wantFailed: aRootFiles},
	// Nor through a merged /usr's link: the helper refuses each at start.
	"split_jailer_under_sbin": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.jailer_path": "/sbin/jailer"}, unit: splitUnit, wantFailed: aLinks},
	"split_firecracker_under_bin": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.binary_path": "/bin/firecracker"}, unit: splitUnit, wantFailed: aLinks},
	"split_kernel_under_lib": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.kernel_path": "/lib/vmlinux"}, unit: splitUnit, wantFailed: aLinks},
	"split_kernel_dotdot": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.kernel_path": "/usr/local/lib/../../../var/lib/sandboxd/vmlinux"}, unit: splitUnit, wantFailed: aClean},
	"split_modules_doubleslash": {set: map[string]any{"privilege_mode": "split", "wasm.enabled": true,
		"wasm.modules_dir": "/var/lib//sandboxd/wasm"}, wantFailed: aClean},
	"split_templates": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true,
		"firecracker.templates_dir": "/data/templates"}, unit: splitUnit, wantFailed: aFolders},
	"split_wasm_modules": {set: map[string]any{"privilege_mode": "split", "wasm.enabled": true,
		"wasm.modules_dir": "/srv/wasm/modules"}, wantFailed: aFolders},
	"split_unit_without_firecracker": {set: map[string]any{"privilege_mode": "split", "firecracker.enabled": true},
		unit: noFirecrackerUnit, wantFailed: aUnit},
}

func TestAnsiblePrivilegeChecks(t *testing.T) {
	playbook, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook not on PATH")
	}
	root := repoRoot(t)
	checks, err := filepath.Abs(filepath.Join(root, privilegeChecks))
	if err != nil {
		t.Fatal(err)
	}
	// Read for Go's test cache: ansible-playbook reads it in a subprocess.
	readRepoFile(t, privilegeChecks)
	playVars := configureOpsPlay(t).Vars
	var cluster map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "config", "cluster.yml")), &cluster); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	names := make([]string, 0, len(ansibleCases))
	for name := range ansibleCases {
		names = append(names, name)
	}
	sort.Strings(names)
	var inventory strings.Builder
	for _, name := range names {
		fmt.Fprintf(&inventory, "%s ansible_connection=local\n", name)
		c := ansibleCases[name]
		vars := deepCopy(cluster)
		for path, v := range c.set {
			setDotted(t, vars, path, v)
		}
		vars["sandboxd_unit"] = map[string]any{"stdout": c.unit}
		writeYAML(t, filepath.Join(dir, "host_vars", name+".yml"), vars)
	}
	writeFile(t, filepath.Join(dir, "hosts.ini"), inventory.String())
	// The play's own derived settings, as configure-ops.yml writes them.
	writeYAML(t, filepath.Join(dir, "play.yml"), []any{map[string]any{
		"hosts": "all", "gather_facts": false,
		"vars": map[string]any{
			"sandboxd_privilege_mode":          playVars["sandboxd_privilege_mode"],
			"sandboxd_firecracker_kernel_path": playVars["sandboxd_firecracker_kernel_path"],
		},
		"tasks": []any{
			map[string]any{
				"block":  []any{map[string]any{"ansible.builtin.import_tasks": checks}},
				"rescue": []any{map[string]any{"ansible.builtin.set_fact": map[string]any{"check_failed": "{{ ansible_failed_task.name }}"}}},
			},
			map[string]any{"ansible.builtin.debug": map[string]any{
				"msg": "RESULT {{ inventory_hostname }} kernel={{ sandboxd_firecracker_kernel_path }} failed={{ check_failed | default('') }}|" +
					" files={{ sandboxd_split_root_files | default([]) | join(',') }} dirs={{ sandboxd_split_agent_dirs | default([]) | join(',') }}|"}},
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
	result := regexp.MustCompile(`RESULT (\S+) kernel=(\S*) failed=([^|]*)\| files=([^ ]*) dirs=([^|]*)\|`)
	got := map[string][4]string{}
	for _, m := range result.FindAllStringSubmatch(string(out), -1) {
		got[m[1]] = [4]string{m[2], m[3], m[4], m[5]}
	}
	for _, name := range names {
		c := ansibleCases[name]
		t.Run(name, func(t *testing.T) {
			r, ok := got[name]
			if !ok {
				t.Fatalf("no result for %s:\n%s", name, out)
			}
			if r[1] != c.wantFailed {
				t.Errorf("failed check = %q, want %q", r[1], c.wantFailed)
			}
			if c.wantKernel != "" && r[0] != c.wantKernel {
				t.Errorf("SB_FIRECRACKER_KERNEL = %q, want %q", r[0], c.wantKernel)
			}
			// The files root runs or links (SB_FIRECRACKER_BINARY,
			// SB_JAILER_BINARY, the kernel) against the root helper's own
			// path rule: the checks refuse exactly when the helper would.
			// The defaults are what internal/rootd's list of split programs
			// names for Ansible (its env: SB_FIRECRACKER_BINARY and
			// SB_JAILER_BINARY, the first two root files), which its
			// real-layout test checks on Ubuntu, Debian and Amazon Linux.
			if name == "split_every_runtime" {
				files := strings.Split(r[2], ",")
				if len(files) < 2 || !maps.Equal(map[string]string{"SB_FIRECRACKER_BINARY": files[0], "SB_JAILER_BINARY": files[1]}, splitProgramsFor(t, "ansible")) {
					t.Errorf("Ansible gives the root helper %q for split; internal/rootd/testdata/split_programs.txt lists %v", files, splitProgramsFor(t, "ansible"))
				}
			}
			if c.set["privilege_mode"] == "split" && slices.Contains([]string{"", aClean, aRootFiles, aLinks}, r[1]) {
				var refused []string
				for _, f := range strings.Split(r[2], ",") {
					if f == "" {
						continue
					}
					if err := rootd.CheckRootProgramPath(f, strings.Split(r[3], ",")); err != nil {
						refused = append(refused, err.Error())
					}
				}
				// A path that is not clean fails its own check, whatever the
				// file (a WASM folder's too).
				switch {
				case len(refused) > 0 && r[1] == "":
					t.Errorf("the root helper refuses %q, but the checks pass", refused)
				case len(refused) == 0 && (r[1] == aRootFiles || r[1] == aLinks):
					t.Errorf("the checks failed %q on root files %q that the root helper takes", r[1], r[2])
				}
			}
		})
	}
}

// The wiring around the checks, read from the playbooks: CI has no Ansible,
// so this part runs without it.
func TestAnsiblePrivilegeWiring(t *testing.T) {
	play := configureOpsPlay(t)
	var imported, readsUnit bool
	for _, task := range play.PreTasks {
		if task["ansible.builtin.import_tasks"] == "tasks/privilege-mode-checks.yml" {
			if !readsUnit {
				t.Error("configure-ops.yml imports the privilege checks before it reads sandboxd's unit")
			}
			imported = true
		}
		if task["register"] == "sandboxd_unit" {
			readsUnit = true
		}
	}
	if !imported {
		t.Error("configure-ops.yml's pre_tasks do not import tasks/privilege-mode-checks.yml")
	}
	// Split runs these now; a refusal of one by name is a regression.
	for _, f := range []string{"Ansible/playbooks/configure-ops.yml", privilegeChecks} {
		src := readRepoFile(t, f)
		for _, gone := range []string{"not (firecracker.enabled", "not (wasm.enabled", "not (containerd.pool.enabled", "does not run Firecracker"} {
			if strings.Contains(src, gone) {
				t.Errorf("%s still refuses a runtime split runs: %q", f, gone)
			}
		}
	}
	if v := fmt.Sprint(play.Vars["SB_FIRECRACKER_KERNEL"]); v != "<nil>" {
		t.Errorf("SB_FIRECRACKER_KERNEL is a play var: %s", v)
	}
	ops, _ := play.Vars["sandboxd_ops_env"].(map[string]any)
	if got := fmt.Sprint(ops["SB_FIRECRACKER_KERNEL"]); got != "{{ sandboxd_firecracker_kernel_path }}" {
		t.Errorf("SB_FIRECRACKER_KERNEL = %q, want the split-aware sandboxd_firecracker_kernel_path", got)
	}
	// Split: the helper reads cluster.env too, so it restarts with sandboxd.
	var single, split bool
	for _, h := range play.Handlers {
		when := fmt.Sprint(h["when"])
		if c, ok := h["ansible.builtin.command"].(map[string]any); ok && fmt.Sprint(c["argv"]) == "[systemctl restart aerolvm-rootd {{ sandboxd_service_name }}]" {
			split = strings.Contains(when, "sandboxd_privilege_mode == 'split'")
		}
		if s, ok := h["ansible.builtin.systemd"].(map[string]any); ok && s["state"] == "restarted" {
			single = strings.Contains(when, "sandboxd_privilege_mode != 'split'")
		}
	}
	if !split {
		t.Error("no handler restarts aerolvm-rootd and sandboxd together in split")
	}
	if !single {
		t.Error("the single-mode sandboxd restart also runs in split")
	}
}

// configure-ops.yml refuses a node whose mode is not the one cluster.yml
// names, and its message names both ways out: install.sh on the node again
// with the file's mode, or the file set to the node's mode. The common case
// is a node added by hand with install.sh --with-containerd-engine and no
// --privilege-mode, which install.sh makes split from v0.7.9 while the
// fleet's file says single; the message says that too. The wording is read
// from the playbook always (CI has no Ansible); with ansible-playbook on
// PATH the two tasks also run, against a sandboxd.env per node.
func TestAnsibleRefusesANodeInAnotherMode(t *testing.T) {
	const (
		readTask   = "Read the privilege mode this node runs in"
		refuseTask = "Refuse a node whose privilege mode is not cluster.yml's"
	)
	play := configureOpsPlay(t)
	var read, refuse map[string]any
	for _, task := range play.PreTasks {
		switch task["name"] {
		case readTask:
			read = task
		case refuseTask:
			if read == nil {
				t.Fatalf("configure-ops.yml refuses a node's mode before it reads it")
			}
			refuse = task
		}
	}
	if read == nil || refuse == nil {
		t.Fatalf("configure-ops.yml's pre_tasks lack %q or %q", readTask, refuseTask)
	}
	assert, _ := refuse["ansible.builtin.assert"].(map[string]any)
	msg, _ := assert["fail_msg"].(string)
	for _, want := range []string{
		"--privilege-mode {{ sandboxd_privilege_mode }}",
		`privilege_mode: "{{ sandboxd_node_privilege_mode }}"`,
		"config/cluster.yml",
		// Terraform reads the same file, and a new privilege_mode there
		// replaces every node it built.
		"On a cluster built with Terraform, run install.sh again and leave the file as it is.",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not name %q:\n%s", want, msg)
		}
	}

	playbook, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook not on PATH: the refusal's wording was checked, not run")
	}
	type node struct{ env, cluster string }
	nodes := map[string]node{
		// install.sh --with-containerd-engine with no --privilege-mode, in a
		// fleet whose file says single.
		"split_node_single_fleet": {"SB_PAT_TOKEN=x\nSB_PRIVILEGE_MODE=split\n", "single"},
		"single_node_split_fleet": {"SB_PAT_TOKEN=x\n", "split"},
		"split_node_split_fleet":  {"SB_PAT_TOKEN=x\nSB_PRIVILEGE_MODE=split\n", "split"},
		// A node from before split: sandboxd.env has no SB_PRIVILEGE_MODE.
		"single_node_single_fleet": {"SB_PAT_TOKEN=x\n", "single"},
	}
	dir := t.TempDir()
	var inventory strings.Builder
	for name, n := range nodes {
		fmt.Fprintf(&inventory, "%s ansible_connection=local\n", name)
		env := filepath.Join(dir, name+".env")
		writeFile(t, env, n.env)
		writeYAML(t, filepath.Join(dir, "host_vars", name+".yml"), map[string]any{"privilege_mode": n.cluster, "sandboxd_env_file": env})
	}
	writeFile(t, filepath.Join(dir, "hosts.ini"), inventory.String())
	writeYAML(t, filepath.Join(dir, "play.yml"), []any{map[string]any{
		"hosts": "all", "gather_facts": false,
		"vars": map[string]any{"sandboxd_privilege_mode": play.Vars["sandboxd_privilege_mode"]},
		"tasks": []any{
			map[string]any{
				"block":  []any{read, refuse},
				"rescue": []any{map[string]any{"ansible.builtin.set_fact": map[string]any{"refused": "{{ ansible_failed_result.msg }}"}}},
			},
			map[string]any{"ansible.builtin.debug": map[string]any{"msg": "RESULT {{ inventory_hostname }} {{ refused | default('') }}|END"}},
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
	got := map[string]string{}
	// debug prints its msg as a JSON string, so a quote comes out as \".
	for _, m := range regexp.MustCompile(`RESULT (\S+) ([^|]*)\|END`).FindAllStringSubmatch(string(out), -1) {
		got[m[1]] = strings.ReplaceAll(m[2], `\"`, `"`)
	}
	for name, tc := range map[string]struct{ want, not []string }{
		"split_node_single_fleet": {want: []string{
			"split_node_single_fleet runs in privilege mode split, but config/cluster.yml asks for single.",
			"From v0.7.9, install.sh makes a new node split when it has --with-containerd-engine and no --privilege-mode.",
			"run install.sh on the node again with --privilege-mode single",
			"It stops the root helper and gives sandboxd's files back to root.",
			`if all your nodes already run split, set privilege_mode: "split" in config/cluster.yml to match.`,
			"On a cluster built with Terraform, run install.sh again and leave the file as it is. Terraform reads the same file. A new privilege_mode there replaces every node at the next terraform apply, and the sandboxes on them are lost. Then run this play again.",
		}, not: []string{"It makes the users"}},
		"single_node_split_fleet": {want: []string{
			"runs in privilege mode single, but config/cluster.yml asks for split.",
			"run install.sh on the node again with --privilege-mode split",
			"It makes the users, both units and the root helper, and moves the files' owners.",
			`if all your nodes already run single, set privilege_mode: "single" in config/cluster.yml to match.`,
			"On a cluster built with Terraform, run install.sh again and leave the file as it is.",
		}, not: []string{"From v0.7.9", "back to root"}},
		"split_node_split_fleet":   {},
		"single_node_single_fleet": {},
	} {
		t.Run(name, func(t *testing.T) {
			msg, ok := got[name]
			if !ok {
				t.Fatalf("no result for %s:\n%s", name, out)
			}
			if len(tc.want) == 0 && msg != "" {
				t.Fatalf("a node in the file's mode was refused: %s", msg)
			}
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("the refusal lacks %q:\n%s", w, msg)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(msg, n) {
					t.Errorf("the refusal says %q:\n%s", n, msg)
				}
			}
		})
	}
}

// splitPlaybooks are the playbooks that run on a split node and write files.
var splitPlaybooks = []string{"configure-ops.yml", "stage-wasm-modules.yml"}

// In privilege mode split, sandboxd's user owns its folders and can swap any
// name in them for a link. Ansible's modules follow links, in every folder of
// a path (follow: false covers only the last part), so a task that runs as
// root, or that sets an owner or group (a chown as root), must not act on a
// path inside them. This walks every task of the playbooks that can run in
// split and checks each path its arguments name, with the variables they
// use filled in from group_vars, the play's vars and config/cluster.yml.
func TestAnsibleSplitRootStaysOutOfAgentFolders(t *testing.T) {
	bad, handed := splitRootTasksInAgentFolders(t, nil)
	for _, b := range bad {
		t.Errorf("acts as root inside a folder sandboxd's user owns in split: %s", b)
	}
	if len(handed) != 0 {
		t.Errorf("tasks hand these folders to sandboxd's user and so make them its own: %q", handed)
	}
}

// splitRootTasksInAgentFolders returns the split tasks that act as root on a
// path inside sandboxd's folders, and the folders a split task hands that
// user. edit, when set, changes a playbook's text before it is read.
func splitRootTasksInAgentFolders(t *testing.T, edit func(name, src string) string) (bad, handed []string) {
	t.Helper()
	vars := ansibleStringVars(t)
	var tasks []ansibleTaskView
	for _, pb := range splitPlaybooks {
		src := readRepoFile(t, "Ansible", "playbooks", pb)
		if edit != nil {
			src = edit(pb, src)
		}
		var plays []map[string]any
		if err := yaml.Unmarshal([]byte(src), &plays); err != nil {
			t.Fatalf("%s: %v", pb, err)
		}
		for _, play := range plays {
			playVars, _ := play["vars"].(map[string]any)
			for k, v := range playVars {
				if sv, ok := v.(string); ok && !strings.Contains(sv, " if ") {
					vars[k] = sv
				}
			}
			view := ansibleTaskView{become: play["become"] == true, becomeUser: fmt.Sprint(play["become_user"])}
			for _, list := range []string{"pre_tasks", "tasks", "handlers"} {
				tasks = append(tasks, walkAnsibleTasks(pb, play[list], view)...)
			}
		}
	}
	dirs := append([]string{}, splitAgentDirs...)
	for _, task := range tasks {
		if task.split() && task.dir != "" && (task.owner == "sandboxd" || strings.Contains(task.owner, "sandboxd_file_owner")) {
			d := expandAnsible(task.dir, vars)
			dirs = append(dirs, d)
			handed = append(handed, d)
		}
	}
	for _, task := range tasks {
		if !task.split() || !task.asRoot() {
			continue
		}
		text := expandAnsible(task.text, vars)
		for _, d := range dirs {
			if strings.Contains(text, d+"/") {
				bad = append(bad, fmt.Sprintf("%s %q (%s)", task.playbook, task.name, d))
				break
			}
		}
	}
	return bad, handed
}

// ansibleTaskView is what the walk needs of one task.
type ansibleTaskView struct {
	playbook, name string
	when           []string
	become         bool
	becomeUser     string
	text           string // the module's arguments and the loop, as YAML
	setsOwner      bool   // owner: or group: in the arguments
	owner, dir     string // owner:, and path: of a state: directory task
}

// split: not left out of privilege mode split by its when.
func (v ansibleTaskView) split() bool {
	for _, w := range v.when {
		w = strings.Join(strings.Fields(w), " ")
		if strings.Contains(w, "!= 'split'") || strings.Contains(w, "== 'single'") {
			return false
		}
	}
	return true
}

// asRoot: becomes root in split, or chowns.
func (v ansibleTaskView) asRoot() bool {
	agent := v.becomeUser == "sandboxd" ||
		(strings.Contains(v.becomeUser, "'sandboxd' if") && strings.Contains(v.becomeUser, "== 'split'"))
	return (v.become && !agent) || v.setsOwner
}

var ansibleKeywords = map[string]bool{"name": true, "when": true, "loop": true, "loop_control": true, "register": true,
	"notify": true, "listen": true, "no_log": true, "changed_when": true, "failed_when": true, "check_mode": true,
	"become": true, "become_user": true, "run_once": true, "vars": true, "tags": true, "delegate_to": true,
	"block": true, "rescue": true, "always": true, "args": true, "environment": true, "ignore_errors": true,
	"until": true, "retries": true, "delay": true}

func walkAnsibleTasks(playbook string, list any, parent ansibleTaskView) []ansibleTaskView {
	items, _ := list.([]any)
	var out []ansibleTaskView
	for _, it := range items {
		task, ok := it.(map[string]any)
		if !ok {
			continue
		}
		v := parent
		v.playbook, v.name = playbook, fmt.Sprint(task["name"])
		v.when = append(append([]string{}, parent.when...), whenList(task["when"])...)
		if b, ok := task["become"].(bool); ok {
			v.become = b
		}
		if u, ok := task["become_user"]; ok {
			v.becomeUser = fmt.Sprint(u)
		}
		if _, ok := task["block"]; ok {
			for _, k := range []string{"block", "rescue", "always"} {
				out = append(out, walkAnsibleTasks(playbook, task[k], v)...)
			}
			continue
		}
		for k, args := range task {
			if ansibleKeywords[k] {
				continue
			}
			b, _ := yaml.Marshal(map[string]any{k: args, "loop": task["loop"]})
			v.text = string(b)
			if m, ok := args.(map[string]any); ok {
				_, o := m["owner"]
				_, g := m["group"]
				v.setsOwner = o || g
				if m["state"] == "directory" {
					v.owner, v.dir = fmt.Sprint(m["owner"]), fmt.Sprint(m["path"])
				}
			}
		}
		out = append(out, v)
	}
	return out
}

func whenList(w any) []string {
	switch w := w.(type) {
	case string:
		return []string{w}
	case []any:
		var out []string
		for _, x := range w {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

// ansibleStringVars are the string settings a task can name: group_vars'
// defaults, and config/cluster.yml's, by dotted path (wasm.modules_dir).
func ansibleStringVars(t *testing.T) map[string]string {
	t.Helper()
	vars := map[string]string{}
	var defaults map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "Ansible", "inventory", "group_vars", "all", "defaults.yml")), &defaults); err != nil {
		t.Fatal(err)
	}
	for k, v := range defaults {
		if sv, ok := v.(string); ok {
			vars[k] = sv
		}
	}
	var cluster map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "config", "cluster.yml")), &cluster); err != nil {
		t.Fatal(err)
	}
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			switch v := v.(type) {
			case string:
				vars[prefix+k] = v
			case map[string]any:
				walk(prefix+k+".", v)
			}
		}
	}
	walk("", cluster)
	return vars
}

// expandAnsible fills in the variables a text names, a few rounds deep, and
// drops Jinja's braces, so "{{ sandboxd_secrets_dir }}/k" reads as a path.
func expandAnsible(text string, vars map[string]string) string {
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for round := 0; round < 4; round++ {
		for _, k := range names {
			text = regexp.MustCompile(`(^|[^A-Za-z0-9_.])`+regexp.QuoteMeta(k)+`($|[^A-Za-z0-9_])`).
				ReplaceAllString(text, "${1}"+strings.ReplaceAll(vars[k], "$", "$$")+"${2}")
		}
	}
	return regexp.MustCompile(`\{\{\s*|\s*\}\}`).ReplaceAllString(text, "")
}

// The walk finds what this branch fixed, put back one at a time.
func TestAnsibleSplitRootCheckFindsTheBugs(t *testing.T) {
	cases := map[string]struct {
		playbook, from, to string
	}{
		"root makes Firecracker's folders": {"configure-ops.yml",
			"        - firecracker.enabled | default(false) | bool\n        - sandboxd_privilege_mode != 'split'\n      ansible.builtin.file:\n        path: \"{{ item }}\"\n        state: directory\n        mode: \"0755\"\n        owner: root",
			"        - firecracker.enabled | default(false) | bool\n      ansible.builtin.file:\n        path: \"{{ item }}\"\n        state: directory\n        mode: \"0755\"\n        owner: root"},
		"root stages the WASM modules": {"stage-wasm-modules.yml",
			"  become_user: \"{{ 'sandboxd' if (privilege_mode | default('single')) == 'split' else 'root' }}\"\n", ""},
		"the secrets folder is sandboxd's": {"configure-ops.yml",
			"        owner: root\n        group: \"{{ sandboxd_file_owner }}\"\n",
			"        owner: \"{{ sandboxd_file_owner }}\"\n        group: \"{{ sandboxd_file_owner }}\"\n"},
		"root writes the SSH host key in /var/lib/sandboxd": {"configure-ops.yml",
			"      when:\n        - sandboxd_privilege_mode != 'split'\n        - (ssh | default({})).host_key | default('') | length > 0\n",
			"      when:\n        - (ssh | default({})).host_key | default('') | length > 0\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			found := false
			bad, _ := splitRootTasksInAgentFolders(t, func(pb, src string) string {
				if pb != c.playbook {
					return src
				}
				if strings.Count(src, c.from) != 1 {
					t.Fatalf("%s: the text to put back is not there once", pb)
				}
				found = true
				return strings.Replace(src, c.from, c.to, 1)
			})
			if !found {
				t.Fatalf("%s not read", c.playbook)
			}
			if len(bad) == 0 {
				t.Error("the walk does not find it")
			}
			t.Logf("found: %q", bad)
		})
	}
}

type ansiblePlay struct {
	Vars     map[string]any   `yaml:"vars"`
	PreTasks []map[string]any `yaml:"pre_tasks"`
	Handlers []map[string]any `yaml:"handlers"`
}

// configureOpsPlay parses configure-ops.yml strictly: yaml.v3 refuses a key
// given twice, which Ansible would read as the last one alone.
func configureOpsPlay(t *testing.T) ansiblePlay {
	t.Helper()
	var plays []ansiblePlay
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "Ansible", "playbooks", "configure-ops.yml")), &plays); err != nil {
		t.Fatalf("configure-ops.yml: %v", err)
	}
	if len(plays) != 1 {
		t.Fatalf("configure-ops.yml has %d plays, want 1", len(plays))
	}
	return plays[0]
}

func setDotted(t *testing.T, m map[string]any, path string, v any) {
	t.Helper()
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			t.Fatalf("config/cluster.yml has no map %s (in %s)", k, path)
		}
		m = next
	}
	m[keys[len(keys)-1]] = v
}

func deepCopy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			v = deepCopy(sub)
		}
		out[k] = v
	}
	return out
}

func writeYAML(t *testing.T, path string, v any) {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(b))
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A split node an older play set up keeps a copy of the shared SSH host key
// in sandboxd's folder. Were the shared key later taken out of the config,
// SB_SSH_HOST_KEY_PATH would name that copy again, and sandboxd would serve
// the old shared key. configure-ops.yml removes it while the shared key is
// set (the copy is unused then), as sandboxd's user, whose folder it is.
func TestAnsibleSplitRemovesTheOldSSHHostKeyCopy(t *testing.T) {
	var plays []map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "Ansible", "playbooks", "configure-ops.yml")), &plays); err != nil {
		t.Fatal(err)
	}
	tasks, _ := plays[0]["tasks"].([]any)
	found := false
	lastSetting, flush := -1, -1
	for i, it := range tasks {
		task, _ := it.(map[string]any)
		if task["notify"] == "Apply sandboxd ops config" {
			lastSetting = i
		}
		if task["ansible.builtin.meta"] == "flush_handlers" {
			flush = i
		}
		args, _ := task["ansible.builtin.file"].(map[string]any)
		if args == nil || args["path"] != "{{ sandboxd_ssh_host_key_path }}" || args["state"] != "absent" {
			continue
		}
		found = true
		// After every task that changes a setting, and after the handlers
		// have restarted sandboxd on them: a restart in between must never
		// find the copy gone while the env still names it.
		if !(lastSetting < flush && flush < i) {
			t.Errorf("%q runs at task %d; the last setting is task %d and the handlers flush at %d: want settings, flush, removal",
				task["name"], i, lastSetting, flush)
		}
		if task["become_user"] != "sandboxd" {
			t.Errorf("%q removes the copy as %v, want sandboxd's user", task["name"], task["become_user"])
		}
		when := strings.Join(whenList(task["when"]), " | ")
		for _, want := range []string{"sandboxd_privilege_mode == 'split'", "sandboxd_shared_ssh_host_key | bool",
			"sandboxd_ssh_host_key_path != sandboxd_split_ssh_host_key_path"} {
			if !strings.Contains(when, want) {
				t.Errorf("%q runs without %q: when %s", task["name"], want, when)
			}
		}
	}
	if !found {
		t.Fatal("configure-ops.yml does not remove the old copy of the shared SSH host key in split")
	}
}

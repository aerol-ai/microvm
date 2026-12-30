package safety

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The one-click EKS stack's NestedVirtSandboxes option (M2 (a),
// plans/security-gaps-m1-m4.md §4.4): worker machines launched with nested
// virtualization on, running Firecracker VMs next to gVisor, with the warm
// VM pool on. These run the installer's own pieces of it (nested_workers,
// nested_values and the step that uses them) with bash, against stub
// helm and kubectl. No AWS, no network.

// nestedStackEnv is what a live stack gives the installer, for one worker
// type: its row of the stack's WorkerMachine map.
func nestedStackEnv(t *testing.T, workerType string) map[string]string {
	t.Helper()
	row := node(eksStack(t), "Mappings", "WorkerMachine", workerType)
	col := func(k string) string {
		if v := node(row, k); v != nil {
			return v.Value
		}
		t.Fatalf("WorkerMachine %s has no %s", workerType, k)
		return ""
	}
	return map[string]string{
		"CLUSTER_NAME": "aerolvm", "NODE_ROLE": "aerolvm-NodeRole-1", "CLUSTER_SECURITY_GROUP": "sg-0123456789abcdef0",
		"WORKER_INSTANCE_TYPE": workerType, "WORKER_CPU": col("Cpu"), "WORKER_MEMORY_GIB": col("MemoryGiB"),
		"WORKER_ALLOC_MIB": col("AllocMiB"), "NESTED_ALLOC_MIB": col("NestedAllocMiB"),
		// What the installer sets when the release's CRD has the field.
		"gv_alloc":        ", allocatableMemoryMiB: " + col("AllocMiB"),
		"WORKER_DISK_GIB": "100", "MAX_WORKERS": "6", "AEROLVM_VERSION": "0.7.8", "ZONES": "us-east-1a,us-east-1b,us-east-1c",
	}
}

// nestedStackPart is one piece of the installer script: the first match of
// re's group 1.
func nestedStackPart(t *testing.T, script, what string, re *regexp.Regexp) string {
	t.Helper()
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("the installer has no %s", what)
	}
	return m[1]
}

var (
	nestedWorkersFunc = regexp.MustCompile(`(?s)\n(nested_workers\(\) \{\n.*?\n\})\n`)
	nestedValuesFunc  = regexp.MustCompile(`(?s)\n(nested_values\(\) \{\n.*?\n\})\n`)
	nestedDispatch    = regexp.MustCompile(`(?s)\n(  # NestedVirtSandboxes: every worker runs Firecracker too.*?\n  fi)\n  helm upgrade --install aerolvm `)
	// The default worker NodePool step, which nested_workers copies.
	defaultWorkers = regexp.MustCompile(`(?s)STEP="adding the worker NodePool"\n  kubectl apply -f - <<EOF\n(.*?\n)EOF\n`)
	defaultValues  = regexp.MustCompile(`(?s)cat > /tmp/values\.yaml <<EOF\n(.*?\n)EOF\n`)
)

// runNestedBash runs body under the installer's shell options with env,
// and the stub tools in bin (if any) first on PATH.
func runNestedBash(t *testing.T, body string, env map[string]string, bin string) (string, error) {
	t.Helper()
	needTools(t)
	path := filepath.Join(t.TempDir(), "part.sh")
	if err := os.WriteFile(path, []byte("set -Eeuo pipefail\n"+body+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Env = os.Environ()
	if bin != "" {
		cmd.Env = append(cmd.Env, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func yamlDocs(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	for _, part := range strings.Split(raw, "\n---\n") {
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(part), &doc); err != nil {
			t.Fatalf("not YAML: %v\n%s", err, part)
		}
		docs = append(docs, doc)
	}
	return docs
}

func at(m map[string]any, path ...string) any {
	var v any = m
	for _, k := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

func TestEKSStackNestedVirtParameter(t *testing.T) {
	stack := eksStack(t)
	p := node(stack, "Parameters", "NestedVirtSandboxes")
	if p == nil {
		t.Fatal("the stack has no NestedVirtSandboxes parameter")
	}
	if d := node(p, "Default"); d == nil || d.Value != "Disabled" {
		t.Error("NestedVirtSandboxes must default to Disabled: the option is an add-on")
	}
	var allowed []string
	for _, v := range node(p, "AllowedValues").Content {
		allowed = append(allowed, v.Value)
	}
	if !slices.Equal(allowed, []string{"Disabled", "Enabled"}) {
		t.Errorf("NestedVirtSandboxes allows %v", allowed)
	}
	grouped := false
	for _, g := range node(stack, "Metadata", "AWS::CloudFormation::Interface", "ParameterGroups").Content {
		for _, name := range node(g, "Parameters").Content {
			grouped = grouped || name.Value == "NestedVirtSandboxes"
		}
	}
	if !grouped || node(stack, "Metadata", "AWS::CloudFormation::Interface", "ParameterLabels", "NestedVirtSandboxes") == nil {
		t.Error("NestedVirtSandboxes has no parameter group or label in the console")
	}
	if in := node(stack, "Resources", "Install", "Properties", "NESTED_VIRT_SANDBOXES"); in == nil || in.Tag != "!Ref" || in.Value != "NestedVirtSandboxes" {
		t.Error("the installer is not given NESTED_VIRT_SANDBOXES: !Ref NestedVirtSandboxes")
	}
}

// nested_workers makes the gVisor workers' machines with nested
// virtualization on, on the m8i of the chosen size: the same EC2NodeClass
// otherwise (IMDS, disks, tags, subnets), so the two cannot drift apart
// unseen, and a NodePool of its own that only the firecracker-kvm worker
// pool lands on.
func TestEKSStackNestedWorkers(t *testing.T) {
	stack := eksStack(t)
	script := eksInstallerScript(t, stack)
	fn := nestedStackPart(t, script, "nested_workers function", nestedWorkersFunc)
	def := nestedStackPart(t, script, "worker NodePool step", defaultWorkers)
	types := node(stack, "Parameters", "WorkerInstanceType", "AllowedValues").Content
	if len(types) == 0 {
		t.Fatal("no worker types")
	}
	for _, ty := range types {
		t.Run(ty.Value, func(t *testing.T) {
			env := nestedStackEnv(t, ty.Value)
			out, err := runNestedBash(t, fn+"\nnested_workers", env, "")
			if err != nil {
				t.Fatalf("nested_workers: %v\n%s", err, out)
			}
			plain, err := runNestedBash(t, "cat <<EOF\n"+def+"EOF", env, "")
			if err != nil {
				t.Fatalf("the default NodePool step: %v\n%s", err, plain)
			}
			docs, want := yamlDocs(t, out), yamlDocs(t, plain)
			if len(docs) != 2 || len(want) != 2 || docs[0]["kind"] != "EC2NodeClass" || docs[1]["kind"] != "NodePool" {
				t.Fatalf("nested_workers prints %d documents, want an EC2NodeClass and a NodePool:\n%s", len(docs), out)
			}
			class, pool := docs[0], docs[1]
			if at(class, "metadata", "name") != "aerolvm-nested-workers" || at(pool, "metadata", "name") != "aerolvm-firecracker-kvm" {
				t.Errorf("names %v and %v", at(class, "metadata", "name"), at(pool, "metadata", "name"))
			}
			if at(class, "spec", "cpuOptions", "nestedVirtualization") != "enabled" {
				t.Error("the EC2NodeClass does not turn nested virtualization on")
			}
			if at(class, "spec", "enclaveOptions") != nil {
				t.Error("the EC2NodeClass turns Nitro Enclaves on: a machine cannot have both")
			}
			ud, _ := at(class, "spec", "userData").(string)
			for _, line := range []string{"modprobe br_netfilter", "modprobe kvm_intel", "printf 'br_netfilter\\nkvm_intel\\n' > /etc/modules-load.d/aerolvm.conf"} {
				if !strings.Contains(ud, line) {
					t.Errorf("the machines' user data has no %q:\n%s", line, ud)
				}
			}
			gotSpec, wantSpec := at(class, "spec").(map[string]any), at(want[0], "spec").(map[string]any)
			for _, k := range []string{"cpuOptions", "userData"} {
				delete(gotSpec, k)
				delete(wantSpec, k)
			}
			if !reflect.DeepEqual(gotSpec, wantSpec) {
				t.Errorf("the nested EC2NodeClass is not the gVisor workers' one apart from cpuOptions and userData:\n got %v\nwant %v", gotSpec, wantSpec)
			}

			if at(pool, "spec", "template", "spec", "nodeClassRef", "name") != "aerolvm-nested-workers" {
				t.Error("the NodePool does not use the nested EC2NodeClass")
			}
			if fmt.Sprint(at(pool, "spec", "template", "metadata", "labels")) != "map[aerolvm.io/pool:firecracker-kvm]" ||
				fmt.Sprint(at(pool, "spec", "template", "spec", "taints")) != "[map[effect:NoSchedule key:aerolvm.io/pool value:firecracker-kvm]]" {
				t.Errorf("the NodePool's label %v and taint %v are not aerolvm.io/pool=firecracker-kvm",
					at(pool, "spec", "template", "metadata", "labels"), at(pool, "spec", "template", "spec", "taints"))
			}
			size := strings.SplitN(ty.Value, ".", 2)[1]
			wantReq := fmt.Sprint(at(want[1], "spec", "template", "spec", "requirements"))
			wantReq = strings.Replace(wantReq, ty.Value, "m8i."+size, 1)
			if got := fmt.Sprint(at(pool, "spec", "template", "spec", "requirements")); got != wantReq {
				t.Errorf("the NodePool asks for %s, want %s", got, wantReq)
			}
			for _, k := range []string{"disruption", "limits"} {
				if !reflect.DeepEqual(at(pool, "spec", k), at(want[1], "spec", k)) {
					t.Errorf("the NodePool's %s %v is not the gVisor one's %v", k, at(pool, "spec", k), at(want[1], "spec", k))
				}
			}
			if at(pool, "spec", "template", "spec", "expireAfter") != "Never" {
				t.Error("the NodePool lets Karpenter expire a worker's machine; the operator replaces them (maxMachineAge)")
			}
		})
	}
}

// nested_values turns Firecracker and its warm pool on and makes the one
// worker pool the firecracker-kvm pool: the gVisor pool's settings, on the
// nested machines, running both runtimes. Every setting it names is one the
// chart has, and every pool field one the AerolCluster CRD has.
func TestEKSStackNestedValues(t *testing.T) {
	stack := eksStack(t)
	script := eksInstallerScript(t, stack)
	fn := nestedStackPart(t, script, "nested_values function", nestedValuesFunc)
	env := nestedStackEnv(t, "m7i.2xlarge")
	out, err := runNestedBash(t, fn+"\nnested_values", env, "")
	if err != nil {
		t.Fatalf("nested_values: %v\n%s", err, out)
	}
	var got map[string]any
	if err := yaml.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("nested_values is not YAML: %v\n%s", err, out)
	}
	if at(got, "worker", "firecracker", "enabled") != true || at(got, "worker", "firecracker", "warmPool", "depth") != 4 {
		t.Errorf("worker.firecracker = %v, want enabled with a warm pool of 4", at(got, "worker", "firecracker"))
	}
	// privilegeMode single: TestEKSStackFirecrackerOptionsUpgradeASplitCluster.
	if len(got) != 3 || at(got, "privilegeMode") != "single" || at(got, "cluster", "workerPools") == nil || len(at(got, "cluster").(map[string]any)) != 1 {
		t.Errorf("nested_values sets more than privilegeMode single, worker.firecracker and cluster.workerPools: %v", got)
	}

	var chart map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "charts", "aerolvm", "values.yaml")), &chart); err != nil {
		t.Fatal(err)
	}
	var walk func(v any, path []string)
	walk = func(v any, path []string) {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		for k, sub := range m {
			p := append(slices.Clone(path), k)
			if at(chart, p...) == nil && !(len(p) == 2 && p[1] == "workerPools") {
				t.Errorf("nested_values sets %s, which charts/aerolvm/values.yaml does not have", strings.Join(p, "."))
			}
			if !(len(p) == 2 && p[1] == "workerPools") {
				walk(sub, p)
			}
		}
	}
	walk(got, nil)

	pools, _ := at(got, "cluster", "workerPools").([]any)
	if len(pools) != 1 {
		t.Fatalf("nested_values has %d worker pools, want 1", len(pools))
	}
	pool := pools[0].(map[string]any)
	var crd map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "charts", "aerolvm", "crds", "aerolvm.io_aerolclusters.yaml")), &crd); err != nil {
		t.Fatal(err)
	}
	versions, _ := at(crd, "spec", "versions").([]any)
	if len(versions) == 0 {
		t.Fatal("the AerolCluster CRD has no versions")
	}
	fields, _ := at(versions[0].(map[string]any), "schema", "openAPIV3Schema", "properties", "spec", "properties", "workerPools", "items", "properties").(map[string]any)
	if len(fields) == 0 {
		t.Fatal("the AerolCluster CRD has no workerPools item fields")
	}
	for k := range pool {
		if _, ok := fields[k]; !ok {
			t.Errorf("the firecracker-kvm pool sets %s, which the AerolCluster CRD's worker pools do not have", k)
		}
	}

	// The gVisor pool's sizing, so the two stay in step.
	def, err := runNestedBash(t, "cat <<EOF\n"+strings.NewReplacer("${z1}", "a", "${z2}", "b", "${z3}", "c").Replace(nestedStackPart(t, script, "/tmp/values.yaml", defaultValues))+"EOF", env, "")
	if err != nil {
		t.Fatalf("the stack's values: %v\n%s", err, def)
	}
	var base map[string]any
	if err := yaml.Unmarshal([]byte(def), &base); err != nil {
		t.Fatal(err)
	}
	gv := at(base, "cluster", "workerPools").([]any)[0].(map[string]any)
	for k, v := range gv {
		switch k {
		case "name", "runtimes", "nodeSelector":
		case "machine":
			// The same size; what a machine offers is the m8i's.
			for _, f := range []string{"cpu", "memoryGiB"} {
				if at(pool, k, f) != at(gv, k, f) {
					t.Errorf("the firecracker-kvm pool's machine.%s is %v; the gVisor pool's is %v", f, at(pool, k, f), at(gv, k, f))
				}
			}
		default:
			if !reflect.DeepEqual(pool[k], v) {
				t.Errorf("the firecracker-kvm pool's %s is %v; the gVisor pool's is %v", k, pool[k], v)
			}
		}
	}
	if pool["name"] != "firecracker-kvm" || fmt.Sprint(pool["runtimes"]) != "[gvisor firecracker]" ||
		fmt.Sprint(pool["nodeSelector"]) != "map[aerolvm.io/pool:firecracker-kvm]" {
		t.Errorf("the pool is %v, want firecracker-kvm running gvisor and firecracker on aerolvm.io/pool=firecracker-kvm", pool)
	}
	// An m8i.2xlarge holds 118 pods to an m7i.2xlarge's 58, so the kubelet
	// keeps 660 MiB more of it.
	if fmt.Sprint(pool["machine"]) != "map[allocatableMemoryMiB:29804 cpu:8 memoryGiB:32]" ||
		fmt.Sprint(gv["machine"]) != "map[allocatableMemoryMiB:30464 cpu:8 memoryGiB:32]" {
		t.Errorf("an m7i.2xlarge stack's pool machines are %v (firecracker-kvm) and %v (gVisor), want an m8i.2xlarge's 8 CPUs, 32 GiB and 29804 MiB, and the m7i's 30464 MiB", pool["machine"], gv["machine"])
	}
}

// The install step: off, it does nothing and helm gets the stack's values
// alone, as before. On, it first checks that the release's chart has the
// warm pool (a release before it has neither that nor the fixes nested
// pause and resume need), then applies the NodePool, adds the values file
// and has aerolvm k8s verify probe from a Firecracker VM too.
func TestEKSStackNestedInstallStep(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	step := nestedStackPart(t, script, "NestedVirtSandboxes install step", nestedDispatch)
	funcs := nestedStackPart(t, script, "nested_workers", nestedWorkersFunc) + "\n" + nestedStackPart(t, script, "nested_values", nestedValuesFunc)
	// Managed mode's files come last; they hold no workerPools list. A
	// managed stack gives aerolvm k8s install the same files, in the same
	// order.
	if !strings.Contains(script, `-f /tmp/values.yaml ${raft_log_values[@]+"${raft_log_values[@]}"} ${nitro_values[@]+"${nitro_values[@]}"} ${nested_args[@]+"${nested_args[@]}"} --wait`) {
		t.Error("helm is not given the nested values file after the stack's own")
	}
	if !strings.Contains(script, `managed_install -f /tmp/values.yaml ${raft_log_values[@]+"${raft_log_values[@]}"} ${nitro_values[@]+"${nitro_values[@]}"} ${nested_args[@]+"${nested_args[@]}"} ${managed_args[@]+"${managed_args[@]}"}
`) {
		t.Error("aerolvm k8s install is not given the nested values file after the stack's own")
	}
	if !strings.Contains(script, `--probe-runtimes "$probe_runtimes"`) {
		t.Error("aerolvm k8s verify does not probe the runtimes the step chose")
	}

	chartValues := readRepoFile(t, "charts", "aerolvm", "values.yaml")
	gate := regexp.MustCompile(`grep -Eq '([^']+)' /tmp/chart-values-nested\.yaml`).FindStringSubmatch(step)
	if gate == nil {
		t.Fatal("the step does not check the release's chart")
	}
	if n := len(regexp.MustCompile("(?m)"+gate[1]).FindAllString(chartValues, -1)); n != 1 {
		t.Fatalf("the release check %q matches %d lines of this chart's values.yaml, want 1", gate[1], n)
	}
	// The same chart before this option: its warmPool block taken out.
	old := regexp.MustCompile(`(?s)\n    # warmPool\.depth:.*?\n    warmPool:\n      depth: 0\n`).ReplaceAllString(chartValues, "\n")
	if old == chartValues {
		t.Fatal("could not take the warmPool block out of the chart's values.yaml")
	}

	for _, tc := range []struct {
		name, setting, chart string
		ok                   bool
		args, probe          string
		applied, noAlloc     bool
	}{
		{"off", "Disabled", chartValues, true, "", "gvisor", false, false},
		{"unset by an Install made before the option", "", chartValues, true, "", "gvisor", false, false},
		{"on", "Enabled", chartValues, true, "-f WORK/values-nested.yaml", "gvisor,firecracker", true, false},
		{"on, with a release before it", "Enabled", old, false, "", "", false, false},
		// A release with the warm pool but whose CRD has no allocatableMemoryMiB:
		// its workers would be sized the old way, too big for an m8i.
		{"on, with a release whose CRD has no allocatableMemoryMiB", "Enabled", chartValues, false, "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			work, bin := filepath.Join(dir, "work"), filepath.Join(dir, "bin")
			for _, d := range []string{work, bin} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			chartPath, calls := filepath.Join(dir, "chart-values.yaml"), filepath.Join(dir, "calls")
			if err := os.WriteFile(chartPath, []byte(tc.chart), 0o600); err != nil {
				t.Fatal(err)
			}
			stubs := map[string]string{
				"helm":    `echo "helm $*" >>"$CALLS"; cat "$CHART"`,
				"kubectl": `echo "kubectl $*" >>"$CALLS"; cat >"$WORK/applied.yaml"`,
			}
			for name, body := range stubs {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			env := nestedStackEnv(t, "m7i.xlarge")
			env["CALLS"], env["CHART"], env["WORK"] = calls, chartPath, work
			if tc.setting != "" {
				env["NESTED_VIRT_SANDBOXES"] = tc.setting
			}
			if tc.noAlloc {
				env["gv_alloc"] = ""
			}
			body := strings.ReplaceAll(funcs, "/tmp", work) + "\nSTEP=start\ntrap 'echo \"STEP=$STEP\"' EXIT\nrun() {\n" +
				strings.ReplaceAll(step, "/tmp", work) + "\n  echo \"ARGS=${nested_args[*]-}\"\n  echo \"PROBE=$probe_runtimes\"\n}\nrun"
			out, err := runNestedBash(t, body, env, bin)
			rawCalls, _ := os.ReadFile(calls)
			_, applyErr := os.Stat(filepath.Join(work, "applied.yaml"))
			if !tc.ok {
				if err == nil || !strings.Contains(out, "STEP=checking that AerolVM 0.7.8 has Firecracker with nested virtualization (NestedVirtSandboxes needs a newer release)") {
					t.Fatalf("a release without the option went on (err %v):\n%s", err, out)
				}
				if applyErr == nil || strings.Contains(string(rawCalls), "kubectl") {
					t.Fatal("the NodePool was applied before the release check passed")
				}
				return
			}
			if err != nil {
				t.Fatalf("the step failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "ARGS="+strings.ReplaceAll(tc.args, "WORK", work)+"\n") || !strings.Contains(out, "PROBE="+tc.probe+"\n") {
				t.Fatalf("got\n%s\nwant ARGS=%s PROBE=%s", out, tc.args, tc.probe)
			}
			if !tc.applied {
				if len(rawCalls) != 0 || applyErr == nil {
					t.Fatalf("the step called %q with the option off", rawCalls)
				}
				return
			}
			if want := "helm show values oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.8\nkubectl apply -f -\n"; string(rawCalls) != want {
				t.Fatalf("calls:\n%s\nwant\n%s", rawCalls, want)
			}
			applied, _ := os.ReadFile(filepath.Join(work, "applied.yaml"))
			if docs := yamlDocs(t, string(applied)); len(docs) != 2 || at(docs[1], "metadata", "name") != "aerolvm-firecracker-kvm" {
				t.Fatalf("applied %s", applied)
			}
			values, err := os.ReadFile(filepath.Join(work, "values-nested.yaml"))
			if err != nil || !strings.Contains(string(values), "warmPool: { depth: 4 }") {
				t.Fatalf("values-nested.yaml (%v):\n%s", err, values)
			}
		})
	}
}

// NitroSandboxes and NestedVirtSandboxes each make the one worker pool run
// Firecracker on a different backend. The template's Rules refuse both at
// once, and the installer refuses them again before it applies any worker
// NodePool, so no machine is bought for a stack that cannot work.
func TestEKSStackRefusesBothFirecrackerBackends(t *testing.T) {
	raw := readRepoFile(t, "packaging", "eks", "aerolvm-eks.yaml")
	for _, want := range []string{
		"OneFirecrackerBackend:",
		"!Not [!And [!Equals [!Ref NitroSandboxes, Enabled], !Equals [!Ref NestedVirtSandboxes, Enabled]]]",
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("the template's Rules lack %q", want)
		}
	}
	script := eksInstallerScript(t, eksStack(t))
	check := strings.Index(script, `if [ "$NITRO_SANDBOXES" = Enabled ] && [ "${NESTED_VIRT_SANDBOXES:-Disabled}" = Enabled ]; then`)
	if check < 0 {
		t.Fatal("the installer does not refuse both options")
	}
	for _, apply := range []string{"nitro_workers | kubectl apply -f -", "nested_workers | kubectl apply -f -", `STEP="adding the worker NodePool"`} {
		if i := strings.Index(script, apply); i < 0 || i < check {
			t.Fatalf("%q runs before the both-options refusal (at %d, refusal at %d)", apply, i, check)
		}
	}
	if !strings.Contains(script[check:check+400], "exit 1") {
		t.Fatal("the both-options refusal does not stop the installer")
	}
}

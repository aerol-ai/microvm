package safety

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// nitroOn is the stack with NitroSandboxes Enabled.
var nitroOn = map[string]string{"NITRO_SANDBOXES": "Enabled"}

// eksApplied is every object the run applied with `kubectl apply -f -`.
func eksApplied(t *testing.T, log string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	for _, m := range regexp.MustCompile(`(?ms)^kubectl apply -f -\n(.*?)^---- end$`).FindAllStringSubmatch(log, -1) {
		dec := yaml.NewDecoder(strings.NewReader(m[1]))
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("an applied manifest is not YAML: %v\n%s", err, m[1])
			}
			if doc != nil {
				docs = append(docs, doc)
			}
		}
	}
	return docs
}

func eksObject(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docs {
		if d["kind"] == kind && digAny(d, "metadata", "name") == name {
			return d
		}
	}
	return nil
}

// digAny walks maps by key; nil when a step is missing.
func digAny(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// eksHelmValues is the body of one values file the run gave helm.
func eksHelmValues(t *testing.T, log, file string) map[string]any {
	t.Helper()
	m := regexp.MustCompile(`(?ms)^---- values ` + regexp.QuoteMeta(file) + `\n(.*?)^---- end$`).FindStringSubmatch(log)
	if m == nil {
		return nil
	}
	var v map[string]any
	if err := yaml.Unmarshal([]byte(m[1]), &v); err != nil {
		t.Fatalf("%s is not YAML: %v\n%s", file, err, m[1])
	}
	return v
}

// nitroNodeScript is packaging/eks/nitro-node.sh with the pool size in it.
func nitroNodeScript(t *testing.T, pool string) string {
	t.Helper()
	return strings.ReplaceAll(readRepoFile(t, "packaging", "eks", "nitro-node.sh"), "__AEROLVM_NITRO_MEMPOOL__", pool)
}

// TestEKSStackNitroPool runs the installer with NitroSandboxes Enabled. The
// workers' machines launch with Nitro Enclaves on, their user data is the
// shipped node script with the pool size in it, a label and taint keep
// them for the Nitro worker pool, and that pool (the only one) runs gVisor
// and firecracker-nitro with the chart's Nitro backend. A Nitro VM is
// tried after the gVisor sandbox, and its result joins InstallCheck.
func TestEKSStackNitroPool(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	run := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), nitroOn)
	if run.err != nil {
		t.Fatalf("the installer failed: %v\n%s\n%s", run.err, run.output, run.log)
	}
	status, reason, verify := eksRunAnswer(run)
	if status != "SUCCESS" || verify != "passed; a firecracker-nitro sandbox ran" {
		t.Fatalf("the installer answered %s (%s), InstallCheck %q", status, reason, verify)
	}
	docs := eksApplied(t, run.log)
	if eksObject(docs, "NodePool", "aerolvm-gvisor-general") != nil || eksObject(docs, "EC2NodeClass", "aerolvm-workers") != nil {
		t.Error("a Nitro stack also applied the gVisor workers' NodePool or EC2NodeClass")
	}

	class := eksObject(docs, "EC2NodeClass", "aerolvm-nitro-workers")
	if class == nil {
		t.Fatalf("no EC2NodeClass aerolvm-nitro-workers was applied:\n%s", run.log)
	}
	if digAny(class, "spec", "enclaveOptions", "enabled") != true {
		t.Errorf("the Nitro EC2NodeClass does not turn Nitro Enclaves on: %v", digAny(class, "spec", "enclaveOptions"))
	}
	if digAny(class, "spec", "metadataOptions", "httpPutResponseHopLimit") != 1 || digAny(class, "spec", "metadataOptions", "httpTokens") != "required" {
		t.Errorf("the Nitro machines' IMDS is not IMDSv2 with hop limit 1: %v", digAny(class, "spec", "metadataOptions"))
	}
	userData, _ := digAny(class, "spec", "userData").(string)
	part := regexp.MustCompile(`(?s)Content-Type: text/x-shellscript; charset="us-ascii"\n\n(.*?)\n\n--//--\n$`).FindStringSubmatch(userData)
	if part == nil {
		t.Fatalf("the Nitro machines' user data is not one shell script part:\n%s", userData)
	}
	if want := strings.TrimSuffix(nitroNodeScript(t, "6G@0"), "\n"); part[1] != want {
		t.Errorf("the Nitro machines' user data is not packaging/eks/nitro-node.sh with the pool 6G@0:\n%s", lineDiff(want, part[1]))
	}
	// EC2 takes at most 16 KB of user data, and Karpenter adds its own
	// nodeadm part (the cluster's CA and endpoint, a few KB) to this one.
	// A launch over it fails only when a Nitro machine starts.
	if n := len(userData); n > 12*1024 {
		t.Errorf("the Nitro machines' user data is %d bytes; keep it under 12 KiB, so Karpenter's part fits EC2's 16 KB", n)
	}
	if strings.Contains(userData, "pcie_slots") {
		t.Error("the node setup writes pcie_slots; sandboxd grows them itself")
	}

	pool := eksObject(docs, "NodePool", "aerolvm-firecracker-nitro")
	if pool == nil {
		t.Fatal("no NodePool aerolvm-firecracker-nitro was applied")
	}
	if digAny(pool, "spec", "template", "spec", "nodeClassRef", "name") != "aerolvm-nitro-workers" {
		t.Errorf("the Nitro NodePool's class is %v", digAny(pool, "spec", "template", "spec", "nodeClassRef"))
	}
	labels, _ := digAny(pool, "spec", "template", "metadata", "labels").(map[string]any)
	taints, _ := digAny(pool, "spec", "template", "spec", "taints").([]any)
	if labels["aerolvm.io/pool"] != "firecracker-nitro" || len(taints) != 1 ||
		digAny(taints[0], "key") != "aerolvm.io/pool" || digAny(taints[0], "value") != "firecracker-nitro" || digAny(taints[0], "effect") != "NoSchedule" {
		t.Errorf("the Nitro machines are not labelled and tainted aerolvm.io/pool=firecracker-nitro: labels %v, taints %v", labels, taints)
	}
	if digAny(pool, "spec", "template", "spec", "expireAfter") != "Never" {
		t.Error("the Nitro NodePool lets Karpenter expire machines; the operator replaces them (maxMachineAge)")
	}
	if !strings.Contains(fmt.Sprint(digAny(pool, "spec", "template", "spec", "requirements")), "m7i.xlarge") {
		t.Errorf("the Nitro NodePool does not buy the worker type: %v", digAny(pool, "spec", "template", "spec", "requirements"))
	}

	// The release is checked for Nitro before any Nitro machine is asked for.
	show, apply := strings.Index(run.log, "helm show values oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.7"), strings.Index(run.log, "name: aerolvm-nitro-workers")
	if show < 0 || apply < 0 || show > apply {
		t.Errorf("the chart is not checked for Nitro before the Nitro NodePool (show at %d, apply at %d)", show, apply)
	}
	// The stack's own values, the default RaftLogDisk's, then Nitro's: its
	// workerPools list replaces the stack's.
	if !strings.Contains(run.log, "-f /tmp/values.yaml -f /tmp/values-raft-log.yaml -f /tmp/values-nitro.yaml --wait") {
		t.Errorf("helm is not given the Nitro values after the stack's own:\n%s", run.log)
	}
	nv := eksHelmValues(t, run.log, "/tmp/values-nitro.yaml")
	if digAny(nv, "worker", "firecracker", "enabled") != true || digAny(nv, "worker", "firecracker", "backend") != "nitro" {
		t.Errorf("the Nitro values do not turn on the Nitro backend: %v", digAny(nv, "worker"))
	}
	pools, _ := digAny(nv, "cluster", "workerPools").([]any)
	if len(pools) != 1 {
		t.Fatalf("the Nitro values have %d worker pools, want the one Nitro pool", len(pools))
	}
	wp := pools[0]
	runtimes := fmt.Sprint(digAny(wp, "runtimes"))
	if digAny(wp, "name") != "firecracker-nitro" || runtimes != "[gvisor firecracker-nitro]" || digAny(wp, "provisioner") != "karpenter" {
		t.Errorf("the Nitro worker pool is %v", wp)
	}
	if sel, _ := digAny(wp, "nodeSelector").(map[string]any); fmt.Sprint(sel) != fmt.Sprint(labels) {
		t.Errorf("the pool selects %v; the Nitro machines are labelled %v", sel, labels)
	}
	tol, _ := digAny(wp, "tolerations").([]any)
	if len(tol) != 1 || digAny(tol[0], "key") != "aerolvm.io/pool" || digAny(tol[0], "operator") != "Exists" || digAny(tol[0], "effect") != "NoSchedule" {
		t.Errorf("the pool does not tolerate the Nitro machines' taint: %v", tol)
	}
	// The pool stays inside the memory the kubelet counts, so the worker
	// pod is told the machine's allocatable less the 6 GiB pool:
	// 14735 - 6144.
	if fmt.Sprint(digAny(wp, "machine")) != "map[allocatableMemoryMiB:8591 cpu:4 memoryGiB:16]" {
		t.Errorf("the pool's machine is %v, want the worker type's 4 CPUs and 16 GiB, and 8591 MiB allocatable (14735 less the 6 GiB pool)", digAny(wp, "machine"))
	}
	if !strings.Contains(run.log, "aerolvm create --name launch-check-nitro-N --image public.ecr.aws/docker/library/alpine:3.20 --runtime firecracker-nitro") ||
		!strings.Contains(run.log, "aerolvm destroy launch-check-nitro-N") {
		t.Errorf("no Nitro VM was tried and removed:\n%s", run.log)
	}
}

// TestEKSStackNitroNeedsAChartWithNitro: a release whose chart has no Nitro
// worker pools stops the install before any Nitro machine is bought, and
// says why.
func TestEKSStackNitroNeedsAChartWithNitro(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	old := regexp.MustCompile(`(?m)^ +nitroMode:.*\n`).ReplaceAllString(eksChartValues(t), "")
	run := runEKSInstaller(t, script, eksInstallerEnv(), old, nitroOn)
	status, reason, _ := eksRunAnswer(run)
	if run.err == nil || status != "FAILED" || !strings.Contains(reason, "checking that AerolVM 0.7.7 has Nitro worker pools (NitroSandboxes needs a newer release)") {
		t.Fatalf("the installer answered %s (%s), err %v", status, reason, run.err)
	}
	if strings.Contains(run.log, "EC2NodeClass") || strings.Contains(run.log, "helm upgrade --install aerolvm") {
		t.Errorf("the installer went on after the chart check failed:\n%s", run.log)
	}
}

// TestEKSStackNitroPoolSizesTheWorker: a pool set by hand
// (NitroMemoryPoolGiB) comes off the worker pod's memory too, on each type.
func TestEKSStackNitroPoolSizesTheWorker(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	for _, tc := range []struct{ typ, alloc, pool, want string }{
		{"m7i.xlarge", "14735", "8G@0", "6543"},
		{"m7i.4xlarge", "59985", "22G@0", "37457"},
	} {
		env := eksInstallerEnv()
		env["WORKER_INSTANCE_TYPE"], env["WORKER_ALLOC_MIB"], env["NITRO_MEMPOOL"] = tc.typ, tc.alloc, tc.pool
		run := runEKSInstaller(t, script, env, eksChartValues(t), nitroOn)
		if run.err != nil {
			t.Fatalf("%s: the installer failed: %v\n%s", tc.typ, run.err, run.output)
		}
		pools, _ := digAny(eksHelmValues(t, run.log, "/tmp/values-nitro.yaml"), "cluster", "workerPools").([]any)
		if len(pools) != 1 || fmt.Sprint(digAny(pools[0], "machine", "allocatableMemoryMiB")) != tc.want {
			t.Errorf("%s with a %s pool: the Nitro pools are %v, want allocatableMemoryMiB %s", tc.typ, tc.pool, pools, tc.want)
		}
	}
}

// TestEKSStackNitroCheckDoesNotStopTheStack: when the first Nitro VM
// fails, the stack still comes up (the gVisor sandbox ran) and InstallCheck
// says so.
func TestEKSStackNitroCheckDoesNotStopTheStack(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	run := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), map[string]string{"NITRO_SANDBOXES": "Enabled", "STUB_FAIL_RUNTIME": "firecracker-nitro"})
	status, _, verify := eksRunAnswer(run)
	if run.err != nil || status != "SUCCESS" {
		t.Fatalf("the installer answered %s, err %v\n%s", status, run.err, run.output)
	}
	if want := "passed; a firecracker-nitro sandbox failed: read the installer log (log group /aerolvm/aerolvm/installer)"; verify != want {
		t.Errorf("InstallCheck = %q, want %q", verify, want)
	}
	if n := strings.Count(run.log, "--runtime firecracker-nitro"); n != 3 {
		t.Errorf("the Nitro VM was tried %d times, want 3", n)
	}
}

// TestEKSStackNitroNodeScriptIsTheShippedOne: the copy of the node script
// in the installer is packaging/eks/nitro-node.sh, byte for byte.
func TestEKSStackNitroNodeScriptIsTheShippedOne(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	m := regexp.MustCompile(`(?s)cat <<'NITRO_NODE'\n(.*?\n)NITRO_NODE\n`).FindStringSubmatch(script)
	if m == nil {
		t.Fatal("the installer has no NITRO_NODE heredoc")
	}
	if want := readRepoFile(t, "packaging", "eks", "nitro-node.sh"); m[1] != want {
		t.Errorf("the installer's copy differs from packaging/eks/nitro-node.sh; copy the file in again:\n%s", lineDiff(want, m[1]))
	}
}

// TestEKSStackNitroSettings: Nitro is off unless asked for, the installer
// gets both settings, and each worker type's pool holds the most Nitro
// VMs the type may run (5 per vCPU) at AWS's smallest size, 256 MiB, with
// their 2 MiB control pages and the PCIe slot steps' 128 MiB per 8 slots
// past the first 4, rounded up to a GiB. It must leave the node script's
// limit (three quarters of the machine) with room.
func TestEKSStackNitroSettings(t *testing.T) {
	stack := eksStack(t)
	if d := node(stack, "Parameters", "NitroSandboxes", "Default"); d == nil || d.Value != "Disabled" {
		t.Errorf("NitroSandboxes must default to Disabled")
	}
	if d := node(stack, "Parameters", "NitroMemoryPoolGiB", "Default"); d == nil || d.Value != "0" {
		t.Errorf("NitroMemoryPoolGiB must default to 0 (sized for the machine type)")
	}
	props := node(stack, "Resources", "Install", "Properties")
	if p := node(props, "NITRO_SANDBOXES"); p == nil || p.Tag != "!Ref" || p.Value != "NitroSandboxes" {
		t.Errorf("the Install resource does not pass NitroSandboxes as NITRO_SANDBOXES")
	}
	if p := node(props, "NITRO_MEMPOOL"); p == nil || p.Tag != "!If" || len(p.Content) != 3 || p.Content[0].Value != "NitroPoolForType" {
		t.Errorf("the Install resource does not pass the pool as NITRO_MEMPOOL (!If NitroPoolForType)")
	}
	types := node(stack, "Mappings", "WorkerMachine")
	for _, name := range mappingKeys(types) {
		cpu, _ := strconv.Atoi(node(types, name, "Cpu").Value)
		mem, _ := strconv.Atoi(node(types, name, "MemoryGiB").Value)
		vms := 5 * cpu
		mib := vms*(256+2) + (max(vms-4, 0)+7)/8*128
		want := fmt.Sprintf("%dG@0", (mib+1023)/1024)
		got := node(types, name, "NitroPool")
		if got == nil || got.Value != want {
			t.Errorf("%s: NitroPool %v, want %s (%d VMs, %d MiB)", name, got, want, vms, mib)
			continue
		}
		if gib := (mib + 1023) / 1024; gib*4 > mem*3 {
			t.Errorf("%s: a %d GiB pool is past three quarters of %d GiB; the node script would refuse it", name, gib, mem)
		}
	}
}

// TestEKSStackOldCRDGetsNoAllocatable: a release whose AerolCluster CRD has
// no allocatableMemoryMiB (0.7.7, the template's default today) gets values
// without it: a server-side apply (Helm 4, kubectl apply --server-side)
// refuses a field the CRD does not have. NitroSandboxes needs the field
// (the Nitro pool must come off the worker), so such a release stops it
// before any Nitro machine is bought.
func TestEKSStackOldCRDGetsNoAllocatable(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	crd := readRepoFile(t, "charts", "aerolvm", "crds", "aerolvm.io_aerolclusters.yaml")
	old := regexp.MustCompile(`(?s)\n {24}allocatableMemoryMiB:\n.*?\n {24}cpu:\n`).ReplaceAllString(crd, "\n                        cpu:\n")
	if old == crd || strings.Contains(old, "allocatableMemoryMiB") {
		t.Fatal("could not take allocatableMemoryMiB out of the CRD")
	}
	oldPath := filepath.Join(t.TempDir(), "old-crds.yaml")
	if err := os.WriteFile(oldPath, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	run := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), map[string]string{"STUB_CHART_CRDS": oldPath})
	if status, reason, _ := eksRunAnswer(run); run.err != nil || status != "SUCCESS" {
		t.Fatalf("the installer answered %s (%s), err %v\n%s", status, reason, run.err, run.output)
	}
	if !strings.Contains(run.log, "helm show crds oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.7") {
		t.Errorf("the release's CRDs were not read:\n%s", run.log)
	}
	pools, _ := digAny(eksHelmValues(t, run.log, "/tmp/values.yaml"), "cluster", "workerPools").([]any)
	if len(pools) != 1 || fmt.Sprint(digAny(pools[0], "machine")) != "map[cpu:4 memoryGiB:16]" {
		t.Errorf("an old release's worker pools are %v, want the machine with no allocatableMemoryMiB", pools)
	}

	nitro := map[string]string{"NITRO_SANDBOXES": "Enabled", "STUB_CHART_CRDS": oldPath}
	run = runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), nitro)
	status, reason, _ := eksRunAnswer(run)
	if run.err == nil || status != "FAILED" || !strings.Contains(reason, "checking that AerolVM 0.7.7 has Nitro worker pools (NitroSandboxes needs a newer release)") {
		t.Fatalf("the installer answered %s (%s), err %v", status, reason, run.err)
	}
	if strings.Contains(run.log, "EC2NodeClass") {
		t.Errorf("a Nitro NodePool was applied for a release without the field:\n%s", run.log)
	}
}

// TestEKSStackStopsWhenItCannotReadTheCRDs: if `helm show crds` fails (the
// registry is down, the release does not exist), the installer stops there
// and says so, before any NodePool or install: going on would send the
// chart values that a newer CRD needs, or leave them out, by guess.
func TestEKSStackStopsWhenItCannotReadTheCRDs(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	for _, extra := range []map[string]string{{"STUB_FAIL_CRDS": "1"}, {"STUB_FAIL_CRDS": "1", "NITRO_SANDBOXES": "Enabled"}} {
		run := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), extra)
		status, reason, _ := eksRunAnswer(run)
		if run.err == nil || status != "FAILED" || !strings.Contains(reason, "reading the CRDs of AerolVM 0.7.7") {
			t.Fatalf("%v: the installer answered %s (%s), err %v", extra, status, reason, run.err)
		}
		if strings.Contains(run.log, "EC2NodeClass") || strings.Contains(run.log, "helm upgrade --install aerolvm") {
			t.Errorf("%v: the installer went on after `helm show crds` failed:\n%s", extra, run.log)
		}
	}
}

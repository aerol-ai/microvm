package safety

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The one-click EKS stack's RaftLogDisk (packaging/eks/aerolvm-eks.yaml):
// each server's Raft log on a disk of its own, through the chart's
// cluster.servers.logStorage. gp3 by default (the owner's choice of
// 2026-12-09, for its cost), io2 or Disabled by choice. These run the
// installer against stub tools, as the render tests do.

// The cell bench's Raft log disks (plans/kubernetes-v2-architecture.md F37,
// integration-tests/k8s/cellbench.sh): a 40 GiB volume, gp3 at its 3,000
// IOPS baseline (bench-p99-6), or io2 at 6,000 IOPS (bench-p99-5), the one
// that met the Raft commit target.
const (
	raftLogBenchGiB  = 40
	raftLogBenchIOPS = 6000
)

// EBS list prices in us-east-1, from https://aws.amazon.com/ebs/pricing/
// (its price data published 2026-12-08), per month: io2 storage per GB and
// its provisioned IOPS up to 32,000, and gp3 storage per GB (3,000 IOPS and
// 125 MB/s come free with it).
const (
	io2PerGBMonth   = 0.125
	io2PerIOPSMonth = 0.065
	gp3PerGBMonth   = 0.08
)

// usd is a dollar amount as the docs write it: "$1,185", "$3.20".
func usd(v float64) string {
	cents := int64(math.Round(v * 100))
	s := strconv.FormatInt(cents/100, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if cents%100 == 0 {
		return "$" + s
	}
	return fmt.Sprintf("$%s.%02d", s, cents%100)
}

// TestEKSStackRaftLogDiskParameter: gp3 by default, io2 or Disabled by
// choice, handed to the installer; the installer's size and io2 IOPS are
// the bench's; and the monthly costs the parameter and the docs quote are
// those disks' at list price, so a new size or IOPS figure cannot leave
// them stale.
func TestEKSStackRaftLogDiskParameter(t *testing.T) {
	stack := eksStack(t)
	p := node(stack, "Parameters", "RaftLogDisk")
	if p == nil {
		t.Fatal("the stack has no RaftLogDisk parameter")
	}
	if d := node(p, "Default"); d == nil || d.Value != "gp3" {
		got := "none"
		if d != nil {
			got = d.Value
		}
		t.Fatalf("RaftLogDisk defaults to %s, want gp3 (the owner's choice of 2026-12-09)", got)
	}
	var allowed []string
	if a := node(p, "AllowedValues"); a != nil {
		for _, v := range a.Content {
			allowed = append(allowed, v.Value)
		}
	}
	if !slices.Equal(allowed, []string{"io2", "gp3", "Disabled"}) {
		t.Errorf("RaftLogDisk allows %v, want [io2 gp3 Disabled]", allowed)
	}
	if prop := node(stack, "Resources", "Install", "Properties", "RAFT_LOG_DISK"); prop == nil || prop.Tag != "!Ref" || prop.Value != "RaftLogDisk" {
		t.Errorf("the Install resource does not pass RaftLogDisk as RAFT_LOG_DISK: %v", prop)
	}
	if env := eksInstallerEnv()["RAFT_LOG_DISK"]; env != node(p, "Default").Value {
		t.Errorf("eksInstallerEnv's RAFT_LOG_DISK is %q; the installer tests run as the default stack", env)
	}
	var grouped bool
	for _, g := range node(stack, "Metadata", "AWS::CloudFormation::Interface", "ParameterGroups").Content {
		for _, n := range node(g, "Parameters").Content {
			grouped = grouped || n.Value == "RaftLogDisk"
		}
	}
	if !grouped || node(stack, "Metadata", "AWS::CloudFormation::Interface", "ParameterLabels", "RaftLogDisk") == nil {
		t.Error("RaftLogDisk has no parameter group or label in the console")
	}

	script := eksInstallerScript(t, stack)
	for name, want := range map[string]int{"RAFT_LOG_GIB": raftLogBenchGiB, "RAFT_LOG_IO2_IOPS": raftLogBenchIOPS} {
		m := regexp.MustCompile(`(?m)^\s*` + name + `=(\S+)\s*$`).FindStringSubmatch(script)
		if m == nil {
			t.Errorf("the installer does not set %s", name)
		} else if m[1] != strconv.Itoa(want) {
			t.Errorf("the installer sets %s=%s; the cell bench's disk has %d", name, m[1], want)
		}
	}

	io2 := raftLogBenchGiB*io2PerGBMonth + raftLogBenchIOPS*io2PerIOPSMonth
	gp3 := raftLogBenchGiB * gp3PerGBMonth
	for _, doc := range []struct{ name, text string }{
		{"the RaftLogDisk description", node(p, "Description").Value},
		{"docs kubernetes/eks.mdx", readRepoFile(t, "docs", "src", "content", "docs", "kubernetes", "eks.mdx")},
		{"packaging/eks/README.md", readRepoFile(t, "packaging", "eks", "README.md")},
	} {
		text := strings.Join(strings.Fields(doc.text), " ")
		for _, want := range []string{usd(gp3), usd(3 * gp3), usd(io2), usd(3 * io2), "6,000 IOPS"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not say %s (io2: %d GiB at %d IOPS, %s a month per server; gp3: %s)", doc.name, want, raftLogBenchGiB, raftLogBenchIOPS, usd(io2), usd(gp3))
			}
		}
	}
}

// crdWithoutLogStorage is the chart's AerolCluster CRD as a release before
// cluster.servers.logStorage (0.7.7) has it, written to a file.
func crdWithoutLogStorage(t *testing.T) string {
	t.Helper()
	crd := readRepoFile(t, "charts", "aerolvm", "crds", "aerolvm.io_aerolclusters.yaml")
	old := regexp.MustCompile(`(?s)\n {18}logStorage:\n.*?\n {18}nodeSelector:\n`).ReplaceAllString(crd, "\n                  nodeSelector:\n")
	// The installer tells such a CRD by `grep -q 'logStorage:'`, so that is
	// what must be gone. Other fields' descriptions may name
	// servers.logStorage.
	if old == crd || strings.Contains(old, "logStorage:") {
		t.Fatal("could not take logStorage out of the CRD")
	}
	path := filepath.Join(t.TempDir(), "old-crds.yaml")
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// cutBlock is render less the logged block that holds inside: a
// `kubectl apply -f -` manifest, or a `---- values` file, through its
// "---- end" line.
func cutBlock(t *testing.T, render, inside string) string {
	t.Helper()
	i := strings.Index(render, inside)
	if i < 0 {
		t.Fatalf("the render has no %q", inside)
	}
	start := i
	if !strings.HasPrefix(inside, "---- values") {
		start = strings.LastIndex(render[:i], "kubectl apply -f -\n")
	}
	end := strings.Index(render[i:], "---- end\n")
	if start < 0 || end < 0 {
		t.Fatalf("the render's %q is not one whole block", inside)
	}
	return render[:start] + render[i+end+len("---- end\n"):]
}

// withoutRaftLogDisk is the default install's render with the parts
// RaftLogDisk gp3 adds taken out: its values file and that file's place in
// the helm call. (gp3 uses the stack's aerolvm-gp3 class, which every
// install applies for the data disks.)
func withoutRaftLogDisk(t *testing.T, render string) string {
	t.Helper()
	render = cutBlock(t, render, "---- values /tmp/values-raft-log.yaml\n")
	if !strings.Contains(render, " -f /tmp/values-raft-log.yaml") {
		t.Fatal("helm is not given /tmp/values-raft-log.yaml")
	}
	return strings.Replace(render, " -f /tmp/values-raft-log.yaml", "", 1)
}

// asGp3 is an io2 install's render as the default gp3 install would log
// it: without the io2 StorageClass, and with the log claim's class gp3.
func asGp3(t *testing.T, render string) string {
	t.Helper()
	render = cutBlock(t, render, "\n  name: aerolvm-io2\n")
	return strings.Replace(render, "logStorage: { size: 40Gi, storageClassName: aerolvm-io2 }", "logStorage: { size: 40Gi, storageClassName: aerolvm-gp3 }", 1)
}

// TestEKSStackRaftLogDisk runs the installer with each RaftLogDisk value.
// gp3 (the default) gives each server a 40 GiB Raft log claim in the
// stack's aerolvm-gp3 class, at gp3's baseline (no iops or throughput set:
// 3,000 IOPS and 125 MB/s). io2 adds an io2 StorageClass of 6,000 IOPS,
// otherwise like aerolvm-gp3, and puts the claim there; nothing else
// differs from the default. Disabled, and no RAFT_LOG_DISK at all (an
// Install whose properties predate the option), install exactly what the
// default does less the log claim, which is what the stack installed
// before the option. A release whose CRD has no logStorage gets no log
// disk and no io2 class, and InstallCheck says so. A stack update installs
// the same as a create, and only reads the servers' claims besides: it
// deletes, patches and restarts nothing, and the operator keeps each
// running server's disks as they are (operator/internal/controller
// TestEnsurePVCLaysOutTheRaftLogOnce, TestServerPodMountsItsRaftLogClaim).
// When servers made before the option have no log claim, InstallCheck says
// how many.
func TestEKSStackRaftLogDisk(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	oldCRDs := crdWithoutLogStorage(t)
	run := func(t *testing.T, unset bool, extra map[string]string) eksInstallerRun {
		t.Helper()
		env := eksInstallerEnv()
		if unset {
			delete(env, "RAFT_LOG_DISK")
		}
		r := runEKSInstaller(t, script, env, eksChartValues(t), extra)
		if status, reason, _ := eksRunAnswer(r); r.err != nil || status != "SUCCESS" {
			t.Fatalf("the installer answered %s (%s), err %v\n%s", status, reason, r.err, r.output)
		}
		return r
	}
	def := run(t, false, nil)
	wantLog := fmt.Sprintf("map[size:%dGi storageClassName:%%s]", raftLogBenchGiB)
	for _, tc := range []struct {
		name      string
		unset     bool // RAFT_LOG_DISK not set, as by an Install made before the option
		extra     map[string]string
		wantClass string // the log claim's class; "" for no log disk
		wantNote  string // what InstallCheck adds after "passed"
	}{
		{name: "default gp3", wantClass: "aerolvm-gp3"},
		{name: "io2", extra: map[string]string{"RAFT_LOG_DISK": "io2"}, wantClass: "aerolvm-io2"},
		{name: "Disabled", extra: map[string]string{"RAFT_LOG_DISK": "Disabled"}},
		{name: "unset by an Install made before the option", unset: true},
		{name: "a release with no Raft log disk", extra: map[string]string{"STUB_CHART_CRDS": oldCRDs},
			wantNote: "; the Raft log is on each server's data disk: AerolVM 0.7.7 has no Raft log disk"},
		{name: "io2 on a release with no Raft log disk", extra: map[string]string{"RAFT_LOG_DISK": "io2", "STUB_CHART_CRDS": oldCRDs},
			wantNote: "; the Raft log is on each server's data disk: AerolVM 0.7.7 has no Raft log disk"},
		{name: "a stack update", wantClass: "aerolvm-gp3", extra: map[string]string{"ACTION": "Update",
			"STUB_PVCS": `data-aerolvm-server-0 raftlog-aerolvm-server-0\ndata-aerolvm-server-1 raftlog-aerolvm-server-1\ndata-aerolvm-server-2 raftlog-aerolvm-server-2\nraftlog-aerolvm-server-0 \nraftlog-aerolvm-server-1 \nraftlog-aerolvm-server-2 \n`}},
		{name: "a stack update of a stack made before the option", wantClass: "aerolvm-gp3", extra: map[string]string{"ACTION": "Update",
			"STUB_PVCS": `data-aerolvm-server-0 \ndata-aerolvm-server-1 \ndata-aerolvm-server-2 \n`},
			wantNote: "; 3 of 3 servers keep the Raft log on their data disk: they were made before the Raft log disk, and only servers made later get one"},
		{name: "a stack update with one server made again", wantClass: "aerolvm-gp3", extra: map[string]string{"ACTION": "Update",
			"STUB_PVCS": `data-aerolvm-server-0 \ndata-aerolvm-server-1 raftlog-aerolvm-server-1\nraftlog-aerolvm-server-1 \ndata-aerolvm-server-2 \n`},
			wantNote: "; 2 of 3 servers keep the Raft log on their data disk: they were made before the Raft log disk, and only servers made later get one"},
		{name: "a stack update whose claim read fails", wantClass: "aerolvm-gp3", extra: map[string]string{"ACTION": "Update", "STUB_PVC_FAIL": "1"}},
		{name: "a stack update with it Disabled", extra: map[string]string{"ACTION": "Update", "RAFT_LOG_DISK": "Disabled",
			"STUB_PVCS": `data-aerolvm-server-0 \ndata-aerolvm-server-1 \ndata-aerolvm-server-2 \n`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, tc.unset, tc.extra)
			if _, _, verify := eksRunAnswer(r); verify != "passed"+tc.wantNote {
				t.Errorf("InstallCheck is %q, want %q", verify, "passed"+tc.wantNote)
			}
			docs := eksApplied(t, r.log)
			io2, gp3 := eksObject(docs, "StorageClass", "aerolvm-io2"), eksObject(docs, "StorageClass", "aerolvm-gp3")
			if gp3 == nil {
				t.Fatal("the gp3 class for the servers' data disks was not applied")
			}
			// The default log disk's class: gp3 at its baseline, 3,000 IOPS and
			// 125 MB/s, as the bench's gp3:3000 log disk.
			if p := fmt.Sprint(digAny(gp3, "parameters")); p != "map[encrypted:true type:gp3]" {
				t.Errorf("the aerolvm-gp3 class's parameters are %s, want gp3 at its baseline, encrypted", p)
			}
			if (io2 != nil) != (tc.wantClass == "aerolvm-io2") {
				t.Fatalf("the io2 class applied: %v, want %v\n%s", io2 != nil, tc.wantClass == "aerolvm-io2", r.log)
			}
			if io2 != nil {
				if digAny(io2, "parameters", "type") != "io2" || digAny(io2, "parameters", "iops") != strconv.Itoa(raftLogBenchIOPS) {
					t.Errorf("the io2 class's parameters are %v, want type io2 and iops %d", digAny(io2, "parameters"), raftLogBenchIOPS)
				}
				// Everything else as the stack's gp3 class: encrypted, bound in
				// the server's zone, growable, deleted with its claim.
				for _, k := range []string{"provisioner", "volumeBindingMode", "allowVolumeExpansion", "reclaimPolicy"} {
					if fmt.Sprint(io2[k]) != fmt.Sprint(gp3[k]) {
						t.Errorf("the io2 class's %s is %v; the gp3 class's is %v", k, io2[k], gp3[k])
					}
				}
				if digAny(io2, "parameters", "encrypted") != "true" || digAny(gp3, "parameters", "encrypted") != "true" {
					t.Errorf("a server disk class is not encrypted: io2 %v, gp3 %v", digAny(io2, "parameters"), digAny(gp3, "parameters"))
				}
				if strings.Index(r.log, "name: aerolvm-io2") > strings.Index(r.log, "helm upgrade --install aerolvm ") {
					t.Error("the io2 class is applied after the chart that asks for it")
				}
			}
			v := eksHelmValues(t, r.log, "/tmp/values-raft-log.yaml")
			helmCall := regexp.MustCompile(`(?m)^helm upgrade --install aerolvm .*$`).FindString(r.log)
			if tc.wantClass == "" {
				if v != nil || strings.Contains(helmCall, "values-raft-log") {
					t.Errorf("a stack with no Raft log disk gave helm %v (%s)", v, helmCall)
				}
			} else {
				if got := fmt.Sprint(digAny(v, "cluster", "servers", "logStorage")); got != fmt.Sprintf(wantLog, tc.wantClass) {
					t.Errorf("the servers' logStorage is %s, want %s", got, fmt.Sprintf(wantLog, tc.wantClass))
				}
				if !strings.Contains(helmCall, "-f /tmp/values.yaml -f /tmp/values-raft-log.yaml ") {
					t.Errorf("helm is not given the Raft log values after the stack's own: %s", helmCall)
				}
			}
			if s := digAny(eksHelmValues(t, r.log, "/tmp/values.yaml"), "cluster", "servers"); fmt.Sprint(s) != "map[count:3 storage:map[storageClassName:aerolvm-gp3]]" {
				t.Errorf("the servers' own values changed: %v", s)
			}

			switch tc.name {
			case "Disabled", "unset by an Install made before the option", "a release with no Raft log disk", "io2 on a release with no Raft log disk":
				got, want := eksInstallerRender(t, r), withoutRaftLogDisk(t, eksInstallerRender(t, def))
				if tc.wantNote != "" {
					want = strings.Replace(want, "\npassed\n", "\npassed"+tc.wantNote+"\n", 1)
				}
				if got != want {
					t.Errorf("this install is not the default less the Raft log disk:\n%s", lineDiff(want, got))
				}
			case "io2":
				if got, want := asGp3(t, eksInstallerRender(t, r)), eksInstallerRender(t, def); got != want {
					t.Errorf("io2 differs from the default by more than its class:\n%s", lineDiff(want, got))
				}
			case "a stack update", "a stack update of a stack made before the option", "a stack update with one server made again", "a stack update whose claim read fails":
				// The one call an update adds: it reads the servers' claims.
				read := regexp.MustCompile(`(?m)^kubectl -n aerolvm-system get pvc -o jsonpath=.*aerolvm\\\.io/raft-log-claim.*\n`)
				if n := len(read.FindAllString(r.log, -1)); n != 1 {
					t.Errorf("the update read the servers' claims %d times, want once:\n%s", n, r.log)
				}
				got := read.ReplaceAllString(eksInstallerRender(t, r), "")
				want := strings.Replace(eksInstallerRender(t, def), "\npassed\n", "\npassed"+tc.wantNote+"\n", 1)
				if got != want {
					t.Errorf("an update installs differently from a create:\n%s", lineDiff(want, got))
				}
				if m := regexp.MustCompile(`(?m)^kubectl .*\b(delete|patch|rollout|replace|annotate)\b.*$`).FindString(r.log); m != "" {
					t.Errorf("a stack update changes running objects: %s", m)
				}
			default:
				if strings.Contains(r.log, " get pvc ") {
					t.Errorf("a create, or a stack with no Raft log disk, read the servers' claims:\n%s", r.log)
				}
			}
		})
	}

	t.Run("an unknown value", func(t *testing.T) {
		r := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), map[string]string{"RAFT_LOG_DISK": "io1"})
		status, reason, _ := eksRunAnswer(r)
		if r.err == nil || status != "FAILED" || !strings.Contains(reason, "reading RAFT_LOG_DISK (io1)") {
			t.Fatalf("the installer answered %s (%s), err %v", status, reason, r.err)
		}
		if strings.Contains(r.log, "helm upgrade --install aerolvm") {
			t.Errorf("the installer went on with an unknown RaftLogDisk:\n%s", r.log)
		}
	})
}

// TestEKSStackDeleteWaitsForEveryServerDisk: on delete, the installer waits
// until the servers' disks are gone, the io2 Raft log disks too, because
// only the cluster's EBS CSI driver deletes their EBS volumes; one left
// would outlive the stack, and cost money. A disk of another class is not
// the servers', and is not waited for. A failed list is not "none left":
// the delete keeps waiting, then warns.
func TestEKSStackDeleteWaitsForEveryServerDisk(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	const warning = "some server disks may remain"
	for _, tc := range []struct {
		name, pvs string
		listFails bool // kubectl get pv exits 1
		wantWarn  bool
	}{
		{name: "none left"},
		{name: "a data disk left", pvs: `aerolvm-gp3 pvc-1\n`, wantWarn: true},
		{name: "an io2 Raft log disk left", pvs: `aerolvm-gp3 pvc-1\naerolvm-io2 pvc-2\n`, wantWarn: true},
		{name: "only an io2 Raft log disk left", pvs: `aerolvm-io2 pvc-2\n`, wantWarn: true},
		{name: "another class's disk", pvs: `gp2 pvc-3\n`},
		{name: "the list fails", listFails: true, wantWarn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]string{"ACTION": "Delete", "STUB_PVS": tc.pvs}
			if tc.listFails {
				extra["STUB_PV_FAIL"] = "1"
			}
			r := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), extra)
			status, reason, _ := eksRunAnswer(r)
			if r.err != nil || status != "SUCCESS" {
				t.Fatalf("the delete answered %s (%s), err %v\n%s", status, reason, r.err, r.output)
			}
			if !strings.Contains(r.log, "kubectl get pv -o jsonpath=") {
				t.Fatalf("the delete did not look for the servers' disks:\n%s", r.log)
			}
			if got := strings.Contains(reason, warning); got != tc.wantWarn {
				t.Errorf("with disks %q left the delete answered %q; want the warning: %v", tc.pvs, reason, tc.wantWarn)
			}
		})
	}
}

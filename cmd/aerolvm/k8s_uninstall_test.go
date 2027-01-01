package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	unMarkerGet     = "-n kube-system get configmap aerolvm-install.aerolvm-system.aerolvm --ignore-not-found -o json"
	unNodeCheck     = `-n aerolvm-uninstall-check get pods -o jsonpath={range .items[*]}{.spec.nodeName}{"\t"}{.status.initContainerStatuses[0].state.terminated.message}{"\n"}{end}`
	unCRDs          = "get crd aerolclusters.aerolvm.io aerolnodes.aerolvm.io --ignore-not-found -o name"
	unAerolNodes    = "-n aerolvm-system get aerolnodes -o json"
	unAerolClusters = `get aerolclusters.aerolvm.io -A -o jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}`
	unListAPI       = "get namespaces,crds," + k8sChartClusterKinds + ",storageclasses,runtimeclasses -o " + k8sLeftColumns
	unListNS        = "get configmaps,secrets,serviceaccounts,roles,rolebindings,services,deployments,daemonsets,statefulsets,jobs,pods -A -o " + k8sLeftColumns
)

// unCell is a cell k8s install made on k3s: it put in cert-manager and
// approver-policy, made the CAs, labelled k3s-1 and loaded br_netfilter.
func unCell(t *testing.T, marker string) *instFake {
	f := newInstFake(t)
	f.set(unMarkerGet, marker)
	f.set(unAPIServices, unAPIServicesUp)
	f.set(unCRDs, "customresourcedefinition.apiextensions.k8s.io/aerolclusters.aerolvm.io\ncustomresourcedefinition.apiextensions.k8s.io/aerolnodes.aerolvm.io")
	f.set(unAerolNodes, `{"items":[{"metadata":{"name":"worker-a"},"status":{"sandboxes":0}}]}`)
	f.set("get crd certificaterequestpolicies.policy.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/certificaterequestpolicies.policy.cert-manager.io")
	f.set("get crd clusterissuers.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/clusterissuers.cert-manager.io")
	f.set("-n aerolvm-system get aerolclusters.aerolvm.io,aerolnodes.aerolvm.io -o name --ignore-not-found", "aerolnode.aerolvm.io/worker-a")
	f.set(unAerolClusters, "")
	f.set(unAPIResources, strings.Join(unKinds, "\n"))
	// The release's namespace holds the install's own Roles and
	// RoleBindings, which carry no label of the release's: still, they keep
	// no namespace (#2777 review).
	f.set(unNSList("aerolvm-system"), unSystemRBAC)
	f.set(`get node k3s-1 --ignore-not-found -o jsonpath={.metadata.labels.topology\.kubernetes\.io/zone}`, "rack-1")
	f.set(`get node k3s-2 --ignore-not-found -o jsonpath={.metadata.labels.topology\.kubernetes\.io/zone}`, "rack-7")
	f.set(unNodeCheck, "k3s-1\tclean\nk3s-2\tclean\n")
	f.set(unListAPI, unRow("Namespace", "", "default")+unRow("Namespace", "", "kube-system")+unRow("CustomResourceDefinition", "", "addons.k3s.cattle.io"))
	f.set(unListNS, unRow("ConfigMap", "kube-system", "coredns"))
	for _, crd := range []string{"clusterissuers.cert-manager.io", "certificaterequestpolicies.policy.cert-manager.io"} {
		f.set("get "+crd+" -A -o "+k8sLeftColumns, "")
	}
	f.helmOut["status aerolvm"] = "STATUS: deployed"
	f.helmOut["status cert-manager-approver-policy"] = "STATUS: deployed"
	return f
}

const unOwned = `{"data":{"cert-manager":"installed","approver-policy":"installed","cas":"new","ca-namespace":"cert-manager","namespace-made":"created","worker-namespace-made":"created",
	"zone-labels":"k3s-1=rack-1 k3s-2=rack-2","node-setup":"br_netfilter","image":"ghcr.io/aerol-ai/aerolvm:v0.8.1@sha256:aaaa"}}`

const unFound = `{"data":{"cert-manager":"found","approver-policy":"found","cas":"existing","namespace-made":"found","worker-namespace-made":"created","image":"ghcr.io/aerol-ai/aerolvm:v0.8.1@sha256:aaaa"}}`

// unFoundCM: cert-manager was there, and the install put approver-policy in.
const unFoundCM = `{"data":{"cert-manager":"found","approver-policy":"installed","cas":"existing","namespace-made":"created","worker-namespace-made":"created","image":"ghcr.io/aerol-ai/aerolvm:v0.8.1@sha256:aaaa"}}`

func unOptions(f *instFake) *k8sUninstallOptions {
	return &k8sUninstallOptions{kubeContext: "k3s", namespace: "aerolvm-system", workerNamespace: "aerolvm-workers", release: "aerolvm",
		cluster: "aerolvm", workDir: f.work, timeout: 10 * time.Minute}
}

func unRun(t *testing.T, f *instFake, u *k8sUninstallOptions) ([]string, *k8sUninstaller, string, string, error) {
	t.Helper()
	var plan, notes strings.Builder
	un := newK8sUninstaller(f.env(), u, func(format string, args ...any) { fmt.Fprintf(&notes, format+"\n", args...) }, &plan)
	left, err := un.uninstall(context.Background())
	return left, un, strings.ReplaceAll(plan.String(), f.work, "<work>"), notes.String(), err
}

// What the install put in comes out: cert-manager and approver-policy
// it installed, its CAs, the zone label it set (k3s-2's was changed by
// hand since, so it stays), and the br_netfilter boot file. Every call is
// pinned (testdata/k8s_install/uninstall_owned.golden).
func TestK8sUninstallOwned(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	left, un, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	rec := f.record()
	instGolden(t, "uninstall_owned.golden", rec)
	for _, w := range []string{
		"-n aerolvm-system delete aerolcluster aerolvm --ignore-not-found --wait=true --timeout=600s",
		"helm uninstall aerolvm --namespace aerolvm-system --wait --timeout 600s --kube-context k3s",
		`-n aerolvm-system patch aerolnode.aerolvm.io/worker-a --type=merge -p {"metadata":{"finalizers":null}}`,
		"delete namespace aerolvm-workers --ignore-not-found --wait=true", "delete namespace aerolvm-system --ignore-not-found", "delete namespace aerolvm-node-setup",
		"delete " + k8sChartClusterKinds + " -l app.kubernetes.io/name=aerolvm,app.kubernetes.io/instance=aerolvm --ignore-not-found",
		"delete crd aerolclusters.aerolvm.io aerolnodes.aerolvm.io --ignore-not-found",
		"delete clusterissuers.cert-manager.io aerolvm-root aerolvm-data-plane-ca aerolvm-selfsigned --ignore-not-found",
		"-n cert-manager delete secret aerolvm-root-ca aerolvm-data-plane-ca --ignore-not-found",
		"helm uninstall cert-manager-approver-policy --namespace cert-manager",
		"delete -f <work>/cert-manager.yaml --ignore-not-found",
		"label node k3s-1 topology.kubernetes.io/zone-",
		"rm -f /etc/modules-load.d/aerolvm-br_netfilter.conf",
		"delete namespace aerolvm-uninstall-check",
		"-n kube-system delete configmap aerolvm-install.aerolvm-system.aerolvm --ignore-not-found",
	} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	if strings.Contains(rec, "label node k3s-2") {
		t.Error("a zone label someone changed since was taken off")
	}
	// The cell goes before the namespaces, and the node check after them.
	if a, b, c := strings.Index(rec, "delete aerolcluster"), strings.Index(rec, "delete namespace aerolvm-system"), strings.Index(rec, "aerolvm-uninstall-check"); a > b || b > c {
		t.Errorf("order: cell %d, namespace %d, check %d", a, b, c)
	}
	if len(un.notes) != 0 {
		t.Errorf("notes %v", un.notes)
	}

	// Run again on what is left: it still passes, and removes nothing it
	// did not make.
	f = unCell(t, "")
	f.set(unCRDs, "")
	delete(f.helmOut, "status aerolvm")
	delete(f.helmOut, "status cert-manager-approver-policy")
	left, un, _, _, err = unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v", err, left)
	}
	rec = f.record()
	for _, no := range []string{"cert-manager.yaml", "uninstall cert-manager-approver-policy", "label node", "helm uninstall aerolvm", "delete aerolcluster"} {
		if strings.Contains(rec, no) {
			t.Errorf("a re-run ran %q", no)
		}
	}
	if len(un.notes) == 0 || !strings.Contains(un.notes[0], "no install record") {
		t.Errorf("notes %v", un.notes)
	}
}

// cert-manager and approver-policy that were there before the install
// stay, with your CA issuers (testdata/k8s_install/uninstall_found.golden).
func TestK8sUninstallFound(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unFound)
	left, un, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	rec := f.record()
	instGolden(t, "uninstall_found.golden", rec)
	for _, no := range []string{"cert-manager.yaml", "uninstall cert-manager-approver-policy", "delete crd certificaterequestpolicies",
		"clusterissuers.cert-manager.io aerolvm-root", "label node", "rm -f /etc/modules-load.d"} {
		if strings.Contains(rec, no) {
			t.Errorf("the calls have %q", no)
		}
	}
	joined := strings.Join(un.notes, "\n")
	for _, w := range []string{"cert-manager stays", "approver-policy stays", "your CA issuers stay"} {
		if !strings.Contains(joined, w) {
			t.Errorf("notes lack %q: %s", w, joined)
		}
	}
	if f.fetches != 0 {
		t.Error("it fetched cert-manager to delete one it did not install")
	}
}

// The plant: a node still has an AEROLVM chain in its own network
// namespace, and an object named aerol* is left in the API. Both are
// caught, named, and fail the uninstall.
func TestK8sUninstallFindsLeftovers(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	f.set(unNodeCheck, "k3s-1\t iptables-nft-save: AEROLVM-NODE AEROLVM-NODE-1a2b3c4d-A ;\nk3s-2\tclean\nk3s-3\t\n")
	f.set(unListNS, unRow("ConfigMap", "kube-system", "coredns")+unRow("Secret", "cert-manager", "aerolvm-root-ca"))
	left, _, _, _, err := unRun(t, f, unOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(left, "\n")
	for _, w := range []string{"Secret cert-manager aerolvm-root-ca", "node k3s-1: iptables-nft-save: AEROLVM-NODE AEROLVM-NODE-1a2b3c4d-A ;", "node k3s-3: the check printed nothing"} {
		if !strings.Contains(got, w) {
			t.Errorf("leftovers %q lack %q", got, w)
		}
	}
	if strings.Contains(got, "k3s-2") || strings.Contains(got, "coredns") {
		t.Errorf("leftovers %q", got)
	}
	// The node check looks at the node's own tables, as a planted chain
	// would be there: the host's network, every iptables flavour, nft.
	script := k8sNodeCheckScript(false)
	for _, w := range []string{"iptables-legacy-save", "iptables-nft-save", "ip6tables-nft-save", "nft list tables", "/proc/1/mountinfo",
		"/var/lib/sandboxd", "/run/netns/*aerol*", "kubernetes.io~empty-dir\\/(netns|isolate-jail)"} {
		if !strings.Contains(script, w) {
			t.Errorf("the node check lacks %q", w)
		}
	}
	if m := k8sNodeCheckManifest("img", false); !strings.Contains(m, "hostNetwork: true") || !strings.Contains(m, "hostPID: true") || strings.Contains(m, "rm -f") {
		t.Errorf("node check manifest %s", m)
	}
}

// The node check's own sed finds a planted chain in real iptables-save
// output, and only names with aerol in them.
func TestK8sNodeCheckScriptFindsAPlantedChain(t *testing.T) {
	needTool(t, "sh")
	needTool(t, "sed")
	dir := t.TempDir()
	save := ":INPUT ACCEPT [0:0]\n:KUBE-SERVICES - [0:0]\n:AEROLVM-NODE - [0:0]\n:aerolvm-floor-1 - [0:0]\n-A INPUT -j AEROLVM-NODE\nCOMMIT\n"
	for _, tool := range []string{"iptables-legacy-save", "iptables-nft-save", "ip6tables-legacy-save", "ip6tables-nft-save"} {
		body := "#!/bin/sh\nexit 0\n"
		if tool == "iptables-nft-save" {
			body = "#!/bin/sh\nprintf '%s' '" + save + "'\n"
		}
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The node's own commands are stood in for: nsenter runs its command
	// here, nft lists one table of ours and one not.
	for name, body := range map[string]string{
		"nsenter": "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done; shift; exec \"$@\"\n",
		"nft":     "#!/bin/sh\nprintf 'table inet aerolvm_egress\\ntable inet filter\\n'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "termination-log")
	script := strings.ReplaceAll(k8sNodeCheckScript(false), "/dev/termination-log", out)
	script = strings.ReplaceAll(script, "/proc/1/mountinfo", filepath.Join(dir, "mountinfo"))
	if err := os.WriteFile(filepath.Join(dir, "mountinfo"), []byte("36 35 0:4 / /var/lib/kubelet/pods/u/volumes/kubernetes.io~empty-dir/netns/sb-1 rw - nsfs nsfs rw\n37 35 0:5 / /proc rw - proc proc rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := runNodeScript(t, dir, script); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"iptables-nft-save: AEROLVM-NODE aerolvm-floor-1", "nft: table inet aerolvm_egress", "mounts: /var/lib/kubelet/pods/u/volumes/kubernetes.io~empty-dir/netns/sb-1"} {
		if !strings.Contains(string(got), w) {
			t.Errorf("the check printed %q, lacking %q", got, w)
		}
	}
	if strings.Contains(string(got), "KUBE-SERVICES") || strings.Contains(string(got), "inet filter") {
		t.Errorf("the check named another's: %q", got)
	}
	// A clean node prints clean.
	if err := os.WriteFile(filepath.Join(dir, "iptables-nft-save"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mountinfo"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := runNodeScript(t, dir, script); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	if got, _ := os.ReadFile(out); strings.TrimSpace(string(got)) != "clean" {
		t.Errorf("a clean node printed %q", got)
	}
}

// Running sandboxes stop the uninstall, unless --force-sandboxes; and
// --force-cert-manager does not let them through.
func TestK8sUninstallRefusesRunningSandboxes(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	f.set(unAerolNodes, `{"items":[{"metadata":{"name":"worker-a"},"status":{"sandboxes":3}},{"metadata":{"name":"worker-b"},"status":{"sandboxes":1}}]}`)
	_, _, _, _, err := unRun(t, f, unOptions(f))
	if err == nil || !strings.Contains(err.Error(), "4 sandbox(es) still run on the cell (worker-a: 3, worker-b: 1)") || !strings.Contains(err.Error(), "--force-sandboxes") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(f.record(), "delete") {
		t.Error("a refused uninstall deleted")
	}
	u := unOptions(f)
	u.forceCertManager = true
	if _, _, _, _, err := unRun(t, f, u); err == nil || !strings.Contains(err.Error(), "sandbox(es) still run") {
		t.Fatalf("--force-cert-manager let running sandboxes through: %v", err)
	}
	u = unOptions(f)
	u.forceSandboxes = true
	if _, _, _, notes, err := unRun(t, f, u); err != nil || !strings.Contains(notes, "--force-sandboxes deletes them") {
		t.Fatalf("%v %s", err, notes)
	}
	f.set(unAerolNodes, "!forbidden")
	if _, _, _, _, err := unRun(t, f, unOptions(f)); err == nil || !strings.Contains(err.Error(), "counting the cell's sandboxes") {
		t.Fatalf("err %v", err)
	}
	f.set(unAerolNodes, "{")
	if _, _, _, _, err := unRun(t, f, unOptions(f)); err == nil {
		t.Fatal("a bad list passed")
	}
}

// The dry run deletes nothing and prints each delete.
func TestK8sUninstallDryRun(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	u := unOptions(f)
	u.dryRun = true
	left, _, plan, _, err := unRun(t, f, u)
	if err != nil || left != nil {
		t.Fatal(err, left)
	}
	for _, c := range f.calls {
		args := strings.Fields(strings.TrimPrefix(c, "kubectl "))
		if v := instVerb(args); strings.HasPrefix(c, "kubectl ") && (v == "delete" || v == "label" || v == "patch" || v == "apply") || strings.HasPrefix(c, "helm uninstall") {
			t.Errorf("the dry run ran %s", c)
		}
	}
	for _, w := range []string{"would run: kubectl -n aerolvm-system delete aerolcluster aerolvm", "would run: helm uninstall aerolvm",
		"would run: kubectl delete namespace aerolvm-system", "would run: kubectl delete -f <work>/cert-manager.yaml",
		"would run: kubectl label node k3s-1 topology.kubernetes.io/zone-", "would run: kubectl apply -f - <<EOF"} {
		if !strings.Contains(plan, w) {
			t.Errorf("the plan lacks %q", w)
		}
	}
}

func TestK8sUninstallEdges(t *testing.T) {
	instPinStubs(t)
	// Another cell keeps the CRDs.
	f := unCell(t, unOwned)
	f.set(unAerolClusters, "shop/other\n")
	_, un, _, _, err := unRun(t, f, unOptions(f))
	if err != nil || strings.Contains(f.record(), "delete crd aerolclusters") || !strings.Contains(strings.Join(un.notes, " "), "another AerolCluster") {
		t.Fatalf("%v %v", err, un.notes)
	}
	// No image anywhere: the nodes are not checked, and that is said.
	f = unCell(t, `{"data":{"cas":"new"}}`)
	f.helmOut["get values"] = "!not found"
	left, _, _, _, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 1 || !strings.Contains(left[0], "not checked") {
		t.Fatalf("%v %v", err, left)
	}
	// The image from the release, when the record has none.
	f = unCell(t, `{"data":{"cas":"new"}}`)
	if _, un, _, _, err := unRun(t, f, unOptions(f)); err != nil || un.image != "ghcr.io/aerol-ai/aerolvm:v0.8.1@sha256:aaaa" {
		t.Fatalf("%v %q", err, un.image)
	}
	// --node-check-image wins.
	u := unOptions(f)
	u.image = "registry.bank.example/aerolvm:v0.8.1"
	if _, un, _, _, err := unRun(t, f, u); err != nil || un.image != u.image {
		t.Fatalf("%v %q", err, un.image)
	}
	for _, tc := range []struct{ key, want string }{
		{unMarkerGet, "reading ConfigMap"},
		{unCRDs, "reading the AerolVM CRDs"},
		{unNodeCheck, "the node check"},
		{unListAPI, "listing what is left"},
		{"delete namespace aerolvm-system --ignore-not-found --wait=true --timeout=600s", "the namespaces"},
	} {
		f := unCell(t, unOwned)
		f.set(tc.key, "!boom")
		if _, _, _, _, err := unRun(t, f, unOptions(f)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v", tc.key, err)
		}
	}
	// A cert-manager it installed, whose manifest it cannot get again.
	f = unCell(t, unOwned)
	k8sCertManagerSHA256 = "00"
	if _, _, _, _, err := unRun(t, f, unOptions(f)); err == nil || !strings.Contains(err.Error(), "cert-manager") {
		t.Fatalf("err %v", err)
	}
	if got := k8sNodeLeftovers("\nbad line\nn1\tclean\n"); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// Through the command: the output's last line is the promise.
func TestK8sUninstallCommand(t *testing.T) {
	instPinStubs(t)
	h := newHarness(t)
	f := unCell(t, unOwned)
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitOK || strings.TrimSpace(h.stdout.String()) != "nothing the install made is left" {
		t.Fatalf("exit %d: %q %s", code, h.stdout.String(), h.stderr.String())
	}
	f.set(unNodeCheck, "k3s-1\tnft: table inet aerolvm_egress;\n")
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitError || !strings.Contains(h.stderr.String(), "node k3s-1: nft: table inet aerolvm_egress") ||
		strings.Contains(h.stdout.String(), "nothing the install made") {
		t.Fatalf("exit %d: %q %s", code, h.stdout.String(), h.stderr.String())
	}
	if code := h.run("k8s", "uninstall", "--managed", "--dry-run"); code != exitOK || !strings.Contains(h.stderr.String(), "nothing was changed") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	f.set(unAerolNodes, `{"items":[{"metadata":{"name":"w"},"status":{"sandboxes":2}}]}`)
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitError || !strings.Contains(h.stderr.String(), "2 sandbox(es) still run") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"k8s", "uninstall"}, "add --managed"},
		{[]string{"k8s", "uninstall", "--managed"}, "--kube-context is required"},
		{[]string{"k8s", "uninstall", "--managed", "--kube-context", "k", "--timeout", "0s"}, "more than 0"},
		{[]string{"k8s", "uninstall", "--managed", "x"}, "unexpected argument"},
		{[]string{"k8s", "uninstall", "--managed", "--kube-context", "k", "--force"}, "--force is two flags now: --force-sandboxes"},
		{[]string{"k8s", "uninstall", "--nope"}, "nope"},
	} {
		if code := h.run(tc.args...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, h.stderr.String())
		}
	}
}

func needTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s is not installed", name)
	}
}

// runNodeScript runs script with sh, with dir first on PATH.
func runNodeScript(t *testing.T, dir, script string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return cmd.CombinedOutput()
}

// A shared cluster: namespaces the install found stay, with AerolVM's
// objects taken out of them; with no record, every namespace stays; and a
// cert-manager the install put in that now holds someone else's objects
// is not removed without --force-cert-manager. Only the kinds whose CRDs
// go count.
func TestK8sUninstallSharedCluster(t *testing.T) {
	instPinStubs(t)
	foreignIssuer := `{"items":[{"kind":"ClusterIssuer","metadata":{"name":"letsencrypt"}},{"kind":"ClusterIssuer","metadata":{"name":"aerolvm-root"}}]}`
	ours := `{"items":[{"kind":"Certificate","metadata":{"namespace":"aerolvm-system","name":"aerolvm-edge","labels":{"app.kubernetes.io/instance":"aerolvm"}}},
		{"kind":"Certificate","metadata":{"namespace":"cert-manager","name":"aerolvm-root"}}]}`
	for _, tc := range []struct {
		name   string
		marker string
		set    map[string]string
		u      func(*k8sUninstallOptions)
		want   string // in the error; "" passes
		has    []string
		lacks  []string
		notes  string
	}{
		{name: "found namespaces stay", marker: unFound,
			has:   []string{"-n aerolvm-system delete pods,services,secrets,configmaps", "-l aerolvm.io/cluster=aerolvm", "delete namespace aerolvm-workers"},
			lacks: []string{"delete namespace aerolvm-system", "delete namespace aerolvm-node-setup"}, notes: "namespace aerolvm-system stays"},
		{name: "no record: every namespace stays", marker: "",
			lacks: []string{"delete namespace aerolvm-system", "delete namespace aerolvm-workers"}, notes: "no install record"},
		{name: "someone else's issuer", marker: unOwned, set: map[string]string{"get clusterissuers.cert-manager.io -A -o json": foreignIssuer},
			want: "holds objects it did not make (ClusterIssuer letsencrypt)", lacks: []string{"delete"}},
		{name: "someone else's issuer, forced", marker: unOwned, set: map[string]string{"get clusterissuers.cert-manager.io -A -o json": foreignIssuer},
			u: func(u *k8sUninstallOptions) { u.forceCertManager = true }, has: []string{"delete -f "}},
		{name: "someone else's issuer, sandboxes forced", marker: unOwned, set: map[string]string{"get clusterissuers.cert-manager.io -A -o json": foreignIssuer},
			u: func(u *k8sUninstallOptions) { u.forceSandboxes = true }, want: "--force-cert-manager", lacks: []string{"delete"}},
		// cert-manager found, approver-policy put in: removing approver-policy
		// takes only its policies, so someone else's issuer is no reason to stop.
		{name: "found cert-manager: issuers are not approver-policy's", marker: unFoundCM, set: map[string]string{"get clusterissuers.cert-manager.io -A -o json": foreignIssuer,
			"get certificaterequestpolicies.policy.cert-manager.io -A -o json": `{"items":[{"kind":"CertificateRequestPolicy","metadata":{"name":"aerolvm-nodes"}}]}`}},
		{name: "found cert-manager: someone else's policy", marker: unFoundCM, set: map[string]string{
			"get certificaterequestpolicies.policy.cert-manager.io -A -o json": `{"items":[{"kind":"CertificateRequestPolicy","metadata":{"name":"shop-certs"}}]}`},
			want: "(CertificateRequestPolicy shop-certs)"},
		{name: "the cell's own objects only", marker: unOwned, set: map[string]string{"get certificates.cert-manager.io -A -o json": ours,
			"get crd certificates.cert-manager.io --ignore-not-found -o name": "customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io",
			"get certificates.cert-manager.io -A -o " + k8sLeftColumns:        ""},
			has: []string{"delete -f "}},
		{name: "a list that is not JSON", marker: unOwned, set: map[string]string{"get clusterissuers.cert-manager.io -A -o json": "{"}, want: "listing clusterissuers"},
		{name: "a list that cannot be read", marker: unOwned, set: map[string]string{"get clusterissuers.cert-manager.io -A -o json": "!forbidden"}, want: "listing clusterissuers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := unCell(t, tc.marker)
			for k, v := range tc.set {
				f.set(k, v)
			}
			u := unOptions(f)
			if tc.u != nil {
				tc.u(u)
			}
			_, un, _, notes, err := unRun(t, f, u)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("%v\n%s", err, notes)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			rec := f.record()
			for _, w := range tc.has {
				if !strings.Contains(rec, w) {
					t.Errorf("the calls lack %q", w)
				}
			}
			for _, w := range tc.lacks {
				for _, line := range strings.Split(rec, "\n") {
					if strings.HasPrefix(line, "kubectl "+w) || strings.HasPrefix(line, "kubectl -n ") && strings.Contains(line, " "+w) {
						t.Errorf("the calls have %q: %s", w, line)
					}
				}
			}
			if tc.notes != "" && (un == nil || !strings.Contains(strings.Join(un.notes, "\n"), tc.notes)) {
				t.Errorf("notes lack %q", tc.notes)
			}
		})
	}
	// The dry run says what it would refuse, and keeps the CRDs another
	// cell uses, as the real run does.
	f := unCell(t, unOwned)
	f.set("get clusterissuers.cert-manager.io -A -o json", foreignIssuer)
	f.set(unAerolClusters, "aerolvm-system/aerolvm\nshop/other\n")
	u := unOptions(f)
	u.dryRun = true
	_, un, plan, _, err := unRun(t, f, u)
	if err != nil || !strings.Contains(plan, "would refuse without --force-cert-manager: the cert-manager or approver-policy the install put in holds objects it did not make (ClusterIssuer letsencrypt)") ||
		strings.Contains(plan, "delete crd aerolclusters.aerolvm.io") {
		t.Fatalf("%v\n%s", err, plan)
	}
	if notes := strings.Join(un.notes, "\n"); !strings.Contains(notes, "another AerolCluster uses them (shop/other)") {
		t.Errorf("notes %q", notes)
	}
	// The cell's own AerolCluster alone: the CRDs go, in the dry run too.
	f = unCell(t, unOwned)
	f.set(unAerolClusters, "aerolvm-system/aerolvm\n")
	u = unOptions(f)
	u.dryRun = true
	if _, _, plan, _, err := unRun(t, f, u); err != nil || !strings.Contains(plan, "delete crd aerolclusters.aerolvm.io") {
		t.Fatalf("the dry run kept the CRDs for the cell's own AerolCluster: %v\n%s", err, plan)
	}
}

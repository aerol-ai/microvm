package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"
)

// instCall is one call of a clean run: its kind, as instFake.keys names
// it, and which of that kind it is (1 is the first).
type instCall struct {
	key string
	n   int
}

func instCalls(keys []string) []instCall {
	seen := map[string]int{}
	var calls []instCall
	for _, k := range keys {
		seen[k]++
		calls = append(calls, instCall{k, seen[k]})
	}
	return calls
}

// instWrites is a call that changes the cluster: its failure must stop
// the run.
func instWrites(key string) bool {
	kind, k, _ := strings.Cut(key, "|")
	if kind == "helm" {
		return strings.HasPrefix(k, "upgrade ") || strings.HasPrefix(k, "uninstall ") || strings.HasPrefix(k, "pull ")
	}
	return slices.Contains([]string{"apply", "create", "delete", "label", "rollout", "wait"}, instVerb(strings.Fields(k)))
}

// instVariants are the install's shapes the failure test runs: what the
// k3s test installs, AWS KMS with an edge and the preflight, your own
// CAs, cert-manager found with its approver on, and a linked cell run
// again.
var instVariants = []struct {
	name  string
	setup func(f *instFake, o *k8sInstallOptions)
}{
	{"k3s with Vault", func(*instFake, *k8sInstallOptions) {}},
	{"AWS KMS with an edge and preflight", func(f *instFake, o *k8sInstallOptions) {
		o.keyStore, o.kmsKey, o.awsRegion, o.kmsRole, o.vaultToken = "awskms", "k", "r", "role", nil
		o.domain, o.acmeDNSHost, o.noPreflight, o.noProbes, o.chartVersion = "d.example", "acme.example", false, true, "0.8.1"
		f.helmOut["template aerolvm"] = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n"
	}},
	{"your own CAs, cert-manager found with its approver on", func(f *instFake, o *k8sInstallOptions) {
		f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json",
			`{"items":[{"metadata":{"namespace":"cert-manager"},"spec":{"template":{"spec":{"containers":[{"image":"quay.io/jetstack/cert-manager-controller:v1.20.0@sha256:aa","args":["--v=2"]}]}}}}]}`)
		f.set("get deployments -A -l app.kubernetes.io/name=cert-manager-approver-policy -o name", "deployment.apps/cert-manager-approver-policy")
		f.set(`get clusterissuers.cert-manager.io dp -o jsonpath={.status.conditions[?(@.type=="Ready")].status}`, "True")
		f.set(`get clusterissuers.cert-manager.io root -o jsonpath={.status.conditions[?(@.type=="Ready")].status}`, "True")
		root := pfCA("root", nil, false)
		o.ca, o.dataPlaneIssuer, o.rootIssuer = "existing", k8sIssuerRef{"ClusterIssuer", "dp"}, k8sIssuerRef{"ClusterIssuer", "root"}
		o.caChain = []*x509.Certificate{pfCA("dp", root, false).cert, root.cert}
		o.vaultNamespace, o.nodeSetup = "admin", false
	}},
	{"a linked cell, run again", func(f *instFake, o *k8sInstallOptions) {
		f.set("get crd aerolclusters.aerolvm.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/aerolclusters.aerolvm.io")
		f.set(`-n aerolvm-system get aerolcluster aerolvm --ignore-not-found -o jsonpath={.status.conditions[?(@.type=="Enrolled")].status}`, "True")
		f.set("-n aerolvm-system get secret aerolvm-data-ring-wrapped --ignore-not-found -o name", "secret/aerolvm-data-ring-wrapped")
		f.set("-n aerolvm-system get secret aerolvm-key-store --ignore-not-found -o jsonpath={.data.SB_SECRET_PROVIDER}", "dmF1bHQ=")
		o.token = nil
	}},
}

// Every call an install makes, failed in turn: a failed write stops the
// install with an error, and nothing panics on any failed read.
func TestK8sInstallEachCallFails(t *testing.T) {
	instPinStubs(t)
	for _, variant := range instVariants {
		t.Run(variant.name, func(t *testing.T) {
			f := instK3s(t)
			o := instOptions(f)
			variant.setup(f, o)
			if _, notes, err := instRun(t, f, o); err != nil {
				t.Fatalf("the clean run failed: %v\n%s", err, notes)
			}
			for _, c := range instCalls(f.keys) {
				g := instK3s(t)
				p := instOptions(g)
				variant.setup(g, p)
				g.failKey, g.failN = c.key, c.n
				_, _, err := instRun(t, g, p)
				// Tolerated: a request's approval is tried again, and so are the
				// approval policies (the first apply -f -), as approver-policy's
				// webhook may answer a little after its pod is ready.
				tolerated := strings.Contains(c.key, "patch certificaterequest") || c.key == "kubectl|apply -f -" && c.n == 1
				if instWrites(c.key) && !tolerated && err == nil {
					t.Errorf("%s (call %d) failed, and the install went on", c.key, c.n)
				}
			}
		})
	}
}

// Every call an uninstall makes, failed in turn: a failed delete stops it,
// but the AerolCluster's, whose finalizers it takes off after.
func TestK8sUninstallEachCallFails(t *testing.T) {
	instPinStubs(t)
	for _, marker := range []string{unOwned, unFound} {
		f := unCell(t, marker)
		if _, _, _, _, err := unRun(t, f, unOptions(f)); err != nil {
			t.Fatal(err)
		}
		for _, c := range instCalls(f.keys) {
			g := unCell(t, marker)
			g.failKey, g.failN = c.key, c.n
			_, _, _, _, err := unRun(t, g, unOptions(g))
			if instWrites(c.key) && !strings.Contains(c.key, "delete aerolcluster") && err == nil {
				t.Errorf("%s (call %d) failed, and the uninstall went on", c.key, c.n)
			}
		}
	}
}

func TestK8sFetch(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("manifest"))
	}))
	defer srv.Close()
	ctx := context.Background()
	if b, err := k8sFetch(ctx, srv.URL+"/ok"); err != nil || string(b) != "manifest" {
		t.Fatalf("%q %v", b, err)
	}
	hits = 0
	if _, err := k8sFetch(ctx, srv.URL+"/missing"); err == nil || !strings.Contains(err.Error(), "404") || hits != 3 {
		t.Fatalf("err %v after %d tries", err, hits)
	}
	if _, err := k8sFetch(ctx, "http://\x7f"); err == nil {
		t.Fatal("a bad URL fetched")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := k8sFetch(cancelled, srv.URL+"/ok"); err == nil {
		t.Fatal("a cancelled fetch fetched")
	}
}

// The command's last refusals and its ends: a bad record, a selector, a
// CA chain with a leaf in it, a work folder that cannot be made, and
// Ctrl-C.
func TestK8sInstallCommandEdges(t *testing.T) {
	instPinStubs(t)
	h := newHarness(t)
	f := instK3s(t)
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(instPlanted), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"k8s", "install", "--managed", "--kube-context", "k3s", "--api-url", "https://api.x", "--join-url", "https://join.x",
		"--endpoints", "link.x:443", "--enroll-url", "https://enroll.x", "--key-store", "awskms", "--kms-key-arn", "k",
		"--aws-region", "r", "--kms-role-arn", "role", "--enrollment-token-file", token, "--no-preflight", "--no-verify", "--worker-nodes", "aerolvm.io/pool=workers"}

	if code := h.run(append(base, "--label-zone", "rack-1", "--label-zone-nodes", "kubernetes.io/hostname=k3s-1", "--worker-nodes", "kubernetes.io/hostname=k3s-1",
		"--work-dir", filepath.Join(dir, "w"))...); code != exitOK {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if code := h.run(append(base, "--label-zone-nodes", "a=b")...); code != exitUsage || !strings.Contains(h.stderr.String(), "needs --label-zone") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	leaf := filepath.Join(dir, "chain.pem")
	root := pfCA("root", nil, false)
	chain := string(pfB64Raw(pfCA("data plane", root, false).cert)) + string(pfB64Raw(instLeaf(t, root)))
	if err := os.WriteFile(leaf, []byte(chain), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run(append(base, "--ca", "existing", "--data-plane-issuer", "ClusterIssuer/dp", "--root-issuer", "ClusterIssuer/root", "--ca-chain-file", leaf)...); code != exitUsage || !strings.Contains(h.stderr.String(), "is not a CA") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	file := filepath.Join(dir, "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run(append(base, "--work-dir", filepath.Join(file, "w"))...); code != exitError || !strings.Contains(h.stderr.String(), "--work-dir") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	// A record that is not JSON stops the run before it writes.
	f.set(unMarkerGet, "{")
	if code := h.run(base...); code != exitError || !strings.Contains(h.stderr.String(), "reading ConfigMap") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	f.set(unMarkerGet, "")
	// Ctrl-C: the run says where it stopped, with the signal's exit code.
	// The first read waits for it, so the signal lands mid-run.
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv {
		env := f.env()
		env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
			if k := strings.Join(args, " "); k == "version -o json" || k == unMarkerGet {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return f.kubectl(ctx, nil, args...)
		}
		return env
	}
	h.interrupt <- os.Interrupt
	if code := h.run(base...); code == exitOK || !strings.Contains(h.stderr.String(), "k8s install stopped") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	h.interrupt <- os.Interrupt
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code == exitOK || !strings.Contains(h.stderr.String(), "k8s uninstall stopped") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	// The uninstall's own failure exits 1.
	f.set(unMarkerGet, "!forbidden")
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitError || !strings.Contains(h.stderr.String(), "k8s uninstall:") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	// What stays is said.
	g := unCell(t, unFound)
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return g.env() }
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); !strings.Contains(h.stderr.String(), "cert-manager stays") {
		t.Errorf("%d %s", code, h.stderr.String())
	}
	// A config value of the wrong kind is refused.
	cfs, _ := h.app.newFlagSet("t")
	var d time.Duration
	var join string
	cfs.DurationVar(&d, "enroll-timeout", 0, "")
	cfs.StringVar(&join, "join-url", "", "")
	cfg := filepath.Join(dir, "c.yaml")
	for body, bad := range map[string]bool{"join-url: https://j\n": false, "enroll-timeout: soon\n": true} {
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := k8sApplyConfig(cfs, cfg, nil); (err != nil) != bad {
			t.Errorf("%q: %v", body, err)
		}
	}
	if join != "https://j" {
		t.Errorf("join-url %q", join)
	}
	// No temporary folder: nothing runs.
	t.Setenv("TMPDIR", filepath.Join(dir, "none"))
	if code := h.run(base...); code != exitError {
		t.Errorf("install without a temporary folder: %d %s", code, h.stderr.String())
	}
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitError {
		t.Errorf("uninstall without a temporary folder: %d %s", code, h.stderr.String())
	}
}

func pfB64Raw(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// instLeaf is a certificate that is not a CA, signed by parent.
func instLeaf(t *testing.T, parent *pfKeyedCA) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "a leaf"}, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The install's smaller branches, one case each.
func TestK8sInstallBranches(t *testing.T) {
	instPinStubs(t)
	twoNodes := `{"items":[
		{"metadata":{"name":"big","labels":{"pool":"w"}},"status":{"capacity":{"cpu":"16","memory":"64Gi"},"allocatable":{"memory":"60Gi"}}},
		{"metadata":{"name":"small","labels":{"pool":"w"}},"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"memory":"30Gi"}}},
		{"metadata":{"name":"other"},"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"memory":"30Gi"}}}]}`
	sleepFails := func(f *instFake) { f.sleepErr = errors.New("stopped") }
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *instFake, o *k8sInstallOptions)
		want  string // in the error; "" passes
		has   string // in the calls
	}{
		{name: "the cell's name from your values", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  name: cell-b\n")
		}, has: "wait aerolcluster/cell-b"},
		{name: "the smallest of the picked nodes, the others not labelled", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get nodes -o json", twoNodes)
			o.workerNodes, o.labelZoneNodes = map[string]string{"pool": "w"}, map[string]string{"pool": "w"}
		}, has: "machine: { cpu: 8, memoryGiB: 32, allocatableMemoryMiB: 30720 }\n      minWorkers: 2"},
		{name: "a node with no capacity", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get nodes -o json", `{"items":[{"metadata":{"name":"bare","labels":{"aerolvm.io/pool":"workers"}},"status":{"allocatable":{"memory":"8Gi"}}}]}`)
		}, want: "shows no CPU or memory capacity"},
		{name: "your image registry", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "image:\n  registry: registry.bank.example/mirror\n  tag: v0.8.1\n")
		}, has: "image: registry.bank.example/mirror/aerolvm:v0.8.1"},
		{name: "a chart with no image values", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.helmOut["show values"] = "mode: single\n"
		}, has: "image: ghcr.io/aerol-ai/aerolvm:v0.8.1\n"},
		{name: "chart values that are not YAML", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.helmOut["show values"] = "{"
		}, want: "reading the chart's image"},
		{name: "chart values that cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.helmOut["show values"] = "!denied"
		}, want: "reading the chart's image: denied"},
		{name: "a cert-manager list that is not JSON", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json", "{")
		}, want: "looking for cert-manager"},
		{name: "a cert-manager whose version cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json",
				`{"items":[{"metadata":{"namespace":"cm"},"spec":{"template":{"spec":{"containers":[{"image":"cm"}]}}}}]}`)
		}, want: "in namespace kube-system did not become Ready"},
		{name: "a work folder that is gone", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.workDir = filepath.Join(f.work, "gone")
		}, want: "no such file"},
		{name: "a pull that writes no chart", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.helmOut["pull "+k8sApproverPolicyChartRef] = ""
		}, want: "no such file"},
		{name: "stopped while the policies are tried again", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("apply -f -", "!webhook not ready")
			sleepFails(f)
		}, want: "stopped"},
		{name: "stopped while a CA waits", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("-n cert-manager get certificate aerolvm-root -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "")
			sleepFails(f)
		}, want: "stopped"},
		{name: "stopped while the ring pod runs", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("-n aerolvm-system get pod aerolvm-ring-wrap -o jsonpath={.status.phase}", "Pending")
			f.set("-n cert-manager get certificate aerolvm-root -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "True")
			f.set("-n cert-manager get certificate aerolvm-data-plane-ca -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "True")
			sleepFails(f)
		}, want: "stopped"},
		{name: "a CA Secret that is not base64", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, "%%%")
		}, want: "tls.crt"},
		{name: "a CA Secret with a broken certificate", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`,
				base64.StdEncoding.EncodeToString([]byte("-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")))
		}, want: "holds no certificate"},
		{name: "the enrollment, the time used up", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.enrollBy = time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
			f.set("-n aerolvm-system wait aerolcluster/aerolvm --for=condition=Enrolled --timeout=0s --request-timeout=20s", "!timed out")
		}, want: "no time was left to wait, so it looked once"},
		{name: "the edge, the time used up", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.domain, o.acmeDNSHost, o.finishBy = "d.example", "acme.example", time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
			f.set("-n aerolvm-system wait certificate/aerolvm-edge --for=condition=Ready --timeout=0s --request-timeout=20s", "!timed out")
		}, want: "no time was left to wait, so it looked once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := instK3s(t)
			o := instOptions(f)
			tc.setup(t, f, o)
			_, notes, err := instRun(t, f, o)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("%v\n%s", err, notes)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if tc.has != "" && !strings.Contains(f.record(), tc.has) {
				t.Errorf("the calls lack %q", tc.has)
			}
		})
	}
	// chartImage is read once, and a values file it cannot read stops it.
	i := &k8sInstaller{env: newInstFake(t).env(), o: &k8sInstallOptions{values: k8sValueFiles{filepath.Join(t.TempDir(), "none.yaml")}}}
	if _, err := i.chartImage(context.Background()); err == nil {
		t.Error("a missing values file read")
	}
	i.image = "cached"
	if img, err := i.chartImage(context.Background()); err != nil || img != "cached" {
		t.Error(img, err)
	}
	// The real wait ends on its timer.
	poll := k8sInstallPoll
	k8sInstallPoll = "1ms"
	defer func() { k8sInstallPoll = poll }()
	if err := (&k8sInstaller{}).sleep(context.Background()); err != nil {
		t.Error(err)
	}
	// Your values merge as helm merges them.
	dst := map[string]any{"cluster": map[string]any{"zones": []any{"a"}, "name": "x"}}
	k8sMergeValues(dst, map[string]any{"cluster": map[string]any{"name": "y"}, "mode": "cluster"})
	if k8sDigStr(dst, "cluster", "name") != "y" || k8sDig(dst, "cluster", "zones") == nil || dst["mode"] != "cluster" {
		t.Errorf("%v", dst)
	}
	if _, err := k8sPEMCerts([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")); err == nil {
		t.Error("a broken certificate parsed")
	}
}

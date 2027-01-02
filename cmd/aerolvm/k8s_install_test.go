package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// instFake is a cluster for k8s install and uninstall. Each kubectl call
// answers from answers, by its arguments joined by spaces; a list
// answers in turn and its last answer repeats; an answer that starts
// with "!" is that error, and "out\x00!error" is that error with out on
// stdout, as kubectl prints a partial list before it fails. A call with
// no answer passes when it writes, finds nothing with --ignore-not-found,
// and is otherwise not found.
// calls is every call in order, with the manifest it was sent. A
// Secret's value, sent on stdin, is kept only in secrets.
type instFake struct {
	mu      sync.Mutex
	answers map[string][]string
	seen    map[string]int
	calls   []string
	secrets map[string][]byte
	helmOut map[string]string // by the helm call's first two words
	work    string
	fetches int
	// pin is the stub data-plane CA's, new each run: a golden names it.
	pin string
	// keys is each kubectl call's arguments, as answers takes them, and
	// each helm call's first three words, in order.
	keys []string
	// failKey fails its failN-th call (1 is the first), as keys names it.
	// sleepErr is what each wait between looks returns.
	sleepErr error
	failKey  string
	failN    int
	counts   map[string]int
	// rootDocs are the root Secret documents sent on stdin (k8s_root.go).
	rootDocs [][]byte
}

const instPlanted = "PLANTED-ENROLL-TOKEN-0123456789abcdef"
const instVaultPlanted = "hvs.PLANTED-VAULT-TOKEN-fedcba9876543210"
const instRingPlanted = "PLANTED-WRAPPED-RING-BYTES"

// The stub cert-manager manifest and approver-policy chart; their
// checksums stand in for the pinned ones while a test runs.
const instCertManager = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: cert-manager}\nspec:\n  template:\n    spec:\n      containers:\n        - args:\n          - --v=2\n          - --max-concurrent-challenges=60\n"
const instApproverChart = "approver-policy chart"

func instPinStubs(t *testing.T) {
	t.Helper()
	cm, ap, poll := k8sCertManagerSHA256, k8sApproverPolicySHA256, k8sInstallPoll
	t.Cleanup(func() { k8sCertManagerSHA256, k8sApproverPolicySHA256, k8sInstallPoll = cm, ap, poll })
	s1, s2 := sha256.Sum256([]byte(instCertManager)), sha256.Sum256([]byte(instApproverChart))
	k8sCertManagerSHA256, k8sApproverPolicySHA256 = hex.EncodeToString(s1[:]), hex.EncodeToString(s2[:])
}

func newInstFake(t *testing.T) *instFake {
	return &instFake{answers: map[string][]string{"get pods -A -o json": {`{"items":[]}`}}, seen: map[string]int{}, secrets: map[string][]byte{}, helmOut: map[string]string{
		"show chart":   "apiVersion: v2\nname: aerolvm\nversion: 0.8.1\nappVersion: v0.8.1\n",
		"show values":  "image:\n  registry: ghcr.io/aerol-ai\n  tag: \"\"\n  digests: { aerolvm: \"sha256:aaaa\" }\n",
		"get values":   `{"image":{"registry":"ghcr.io/aerol-ai","tag":"","digests":{"aerolvm":"sha256:aaaa"}}}`,
		"get metadata": `{"appVersion":"v0.8.1"}`,
	}, work: t.TempDir()}
}

func (f *instFake) set(key string, answers ...string) { f.answers[key] = answers }

func instVerb(args []string) string {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-n" || args[i] == "--context":
			i++
		case strings.HasPrefix(args[i], "-"):
		default:
			return args[i]
		}
	}
	return ""
}

func (f *instFake) kubectl(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.Join(args, " ")
	line := "kubectl " + key
	f.keys = append(f.keys, "kubectl|"+strings.ReplaceAll(key, f.work, "<work>"))
	if f.injected("kubectl|" + strings.ReplaceAll(key, f.work, "<work>")) {
		return nil, errors.New("injected")
	}
	fromStdin := strings.Contains(key, " create secret generic ") || strings.HasPrefix(key, "create secret generic ")
	name := ""
	if fromStdin {
		for i, a := range args {
			if a == "generic" && i+1 < len(args) {
				name = args[i+1]
			}
		}
	}
	switch {
	case fromStdin && strings.Contains(key, "=/dev/stdin"):
		f.secrets[name] = append([]byte(nil), stdin...)
		if name == k8sChainSecret {
			// Its certificates are new each run, and their length varies.
			line += fmt.Sprintf(" <<< (%d certificates)", strings.Count(string(stdin), "BEGIN CERTIFICATE"))
		} else {
			line += fmt.Sprintf(" <<< (%d bytes)", len(stdin))
		}
	case stdin != nil && bytes.Contains(stdin, []byte(`"tls.key"`)):
		// The root's Secret: its key never reaches a record. A copy is
		// kept for the test to read (the caller clears its own).
		f.rootDocs = append(f.rootDocs, bytes.Clone(stdin))
		line += " <<< (a Secret with a private key, not shown)"
	case stdin != nil:
		line += "\n" + string(stdin) + "---- end"
	}
	f.calls = append(f.calls, strings.ReplaceAll(line, f.work, "<work>"))
	if ans, ok := f.answers[key]; ok {
		n := f.seen[key]
		f.seen[key]++
		if n >= len(ans) {
			n = len(ans) - 1
		}
		if out, msg, partial := strings.Cut(ans[n], "\x00!"); partial {
			return nil, &kubectlError{msg: msg, stdout: []byte(out)}
		}
		if ans[n] == "!ROOT-CA-B64" {
			// The root's certificate as the run last wrote it (root renew,
			// #2797): what cert-manager puts in a CA's ca.crt once it issued
			// it again under that root.
			if len(f.rootDocs) == 0 {
				return nil, errors.New("no root written yet")
			}
			var d struct {
				Data map[string]string `json:"data"`
			}
			_ = json.Unmarshal(f.rootDocs[len(f.rootDocs)-1], &d)
			return []byte(d.Data["tls.crt"]), nil
		}
		if ans[n] == "!ECHO-STDIN" {
			// The worst kubectl: its error quotes what it was sent.
			return nil, &kubectlError{msg: "kubectl " + key + ": error: error parsing STDIN: " + string(stdin)}
		}
		if ans[n] == "!ECHO-KEY-PREFIX" {
			// A webhook that quotes a cut piece of what it was sent: the
			// first 40 characters of tls.key's base64, no whole form of it.
			var d struct {
				Data map[string]string `json:"data"`
			}
			_ = json.Unmarshal(stdin, &d)
			piece := d.Data["tls.key"]
			piece = piece[:min(40, len(piece))]
			return nil, &kubectlError{code: 1, msg: "kubectl " + key + `: Error from server: admission webhook "check.example" denied the request: bad value "` + piece + `..."`}
		}
		if a, bad := strings.CutPrefix(ans[n], "!"); bad {
			return nil, errors.New(a)
		}
		return []byte(ans[n]), nil
	}
	if fromStdin {
		// As kubectl prints it: here without data, so no value reaches a
		// later call's record.
		return []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: " + name + "\n"), nil
	}
	switch instVerb(args) {
	case "apply", "create", "delete", "label", "patch", "wait", "rollout":
		return nil, nil
	}
	// A list by label or across namespaces finds nothing, as kubectl
	// prints it: no error.
	if strings.Contains(" "+key+" ", " -l ") || strings.Contains(" "+key+" ", " -A ") {
		return nil, nil
	}
	if strings.Contains(key, "--ignore-not-found") {
		return nil, nil
	}
	return nil, fmt.Errorf("kubectl %s: Error from server (NotFound): not found", key)
}

func (f *instFake) helm(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := "helm " + strings.Join(args, " ")
	f.keys = append(f.keys, "helm|"+strings.ReplaceAll(strings.Join(args[:min(3, len(args))], " "), f.work, "<work>"))
	if f.injected("helm|" + strings.ReplaceAll(strings.Join(args[:min(3, len(args))], " "), f.work, "<work>")) {
		return nil, errors.New("injected")
	}
	for i, a := range args {
		if a == "-f" && i+1 < len(args) {
			if body, err := os.ReadFile(args[i+1]); err == nil {
				line += "\n---- values " + args[i+1] + "\n" + string(body) + "---- end"
			}
		}
	}
	f.calls = append(f.calls, strings.ReplaceAll(line, f.work, "<work>"))
	for _, n := range []int{3, 2} {
		if len(args) < n {
			continue
		}
		if out, ok := f.helmOut[strings.Join(args[:n], " ")]; ok {
			if a, bad := strings.CutPrefix(out, "!"); bad {
				return nil, errors.New(a)
			}
			return []byte(out), nil
		}
	}
	switch args[0] {
	case "pull":
		for i, a := range args {
			if a == "-d" {
				return nil, os.WriteFile(filepath.Join(args[i+1], "cert-manager-approver-policy-"+k8sApproverPolicyVersion+".tgz"), []byte(instApproverChart), 0o600)
			}
		}
	case "status":
		return nil, errors.New("release: not found")
	}
	return nil, nil
}

func (f *instFake) env() k8sEnv {
	return k8sEnv{
		kubectl:   func(ctx context.Context, args ...string) ([]byte, error) { return f.kubectl(ctx, nil, args...) },
		kubectlIn: f.kubectl,
		helm:      f.helm,
		fetch: func(_ context.Context, url string) ([]byte, error) {
			f.fetches++
			if url != k8sCertManagerURL {
				return nil, fmt.Errorf("fetch %s", url)
			}
			return []byte(instCertManager), nil
		},
		sleep:        func(context.Context, time.Duration) error { return f.sleepErr },
		cosign:       func(context.Context, string) error { return errors.New("cosign is not installed") },
		cosignDigest: func(context.Context, string) (string, error) { return "", errors.New("cosign is not installed") },
		aws:          func(context.Context, ...string) ([]byte, error) { return nil, errK8sNoAWSCLI },
		now:          func() time.Time { return time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC) },
	}
}

func (f *instFake) record() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := strings.Join(f.calls, "\n") + "\n"
	if f.pin != "" {
		rec = strings.ReplaceAll(rec, f.pin, "sha256:<the data-plane CA's pin>")
	}
	return rec
}

// instK3s is a fresh one-node k3s: no zone label, no cert-manager.
func instK3s(t *testing.T) *instFake {
	f := newInstFake(t)
	f.set("version -o json", `{"serverVersion":{"major":"1","minor":"31","gitVersion":"v1.31.4+k3s1"}}`)
	f.set("get nodes -o json", `{"items":[{"metadata":{"name":"k3s-1","labels":{"kubernetes.io/hostname":"k3s-1","aerolvm.io/pool":"workers"}},
		"status":{"capacity":{"cpu":"8","memory":"32716400Ki"},"allocatable":{"cpu":"8","memory":"32716400Ki"}}}]}`)
	// k3s's own pods: a DaemonSet's, which may stay, and coredns, which is
	// on no worker node here.
	f.set("get pods -A -o json", instPods)
	// No worker namespace until helm makes it.
	f.set(instWorkerNS, "", "aerolvm-workers\taerolvm\taerolvm-system")
	f.set("-n aerolvm-workers get pods -o json", `{"items":[]}`)
	// None at first; then the one the install put in.
	f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json", `{"items":[]}`, pfCertManager)
	f.set("-n cert-manager get certificate aerolvm-root -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "", "True")
	f.set("-n cert-manager get certificate aerolvm-data-plane-ca -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "", "True")
	f.set("-n cert-manager get certificaterequests -o json", instRequests(instRequest("aerolvm-root-1", "aerolvm-root", nil),
		instRequest("aerolvm-data-plane-ca-1", "aerolvm-data-plane-ca", nil), instRequest("other-1", "other", nil)))
	root := pfCA("AerolVM test root", nil, false)
	dp := pfCA("AerolVM test data plane", root, false)
	f.pin = k8sSPKIPin(dp.cert)
	f.set(`-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, pfB64(dp))
	f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, pfB64(root))
	f.set("-n aerolvm-workers get pod aerolvm-ring-wrap -o jsonpath={.status.phase}", "Pending", "Succeeded")
	f.set("-n aerolvm-system get pod aerolvm-ring-wrap -o jsonpath={.status.phase}", "Pending", "Succeeded")
	f.set("-n aerolvm-workers get pod aerolvm-ring-wrap -o jsonpath={.status.containerStatuses[0].state.terminated.message}", instRingPlanted)
	f.set("-n aerolvm-system get pod aerolvm-ring-wrap -o jsonpath={.status.containerStatuses[0].state.terminated.message}", instRingPlanted)
	return f
}

func instOptions(f *instFake) *k8sInstallOptions {
	return &k8sInstallOptions{kubeContext: "k3s", namespace: "aerolvm-system", workerNamespace: "aerolvm-workers", release: "aerolvm",
		chart: k8sPreflightChart, workDir: f.work, fieldManager: "aerolvm-install", noPreflight: true, noVerify: true,
		apiURL: "https://api.cell-1.aerol.example", joinURL: "https://join.cell-1.aerol.example", endpoints: []string{"link.cell-1.aerol.example:443"},
		enrollURL: "https://enroll.aerol.example", token: []byte(instPlanted), cellName: "k3s-lab", ca: "new",
		keyStore: "vault", vaultAddr: "https://vault.bank.example:8200", vaultMount: "transit", vaultKey: "aerolvm-ring", vaultToken: []byte(instVaultPlanted),
		labelZone: "rack-1", labelZoneNodes: map[string]string{}, workerNodes: map[string]string{"aerolvm.io/pool": "workers"}, nodeSetup: true,
		workerHeadroom: 20, workerMinCPU: 2, workerMinMemMiB: 4096,
		enrollTimeout: 30 * time.Minute, edgeTimeout: 10 * time.Minute, probeTimeout: time.Minute}
}

func instRun(t *testing.T, f *instFake, o *k8sInstallOptions) (string, string, error) {
	t.Helper()
	var plan, notes strings.Builder
	i := &k8sInstaller{env: f.env(), o: o, say: func(format string, args ...any) { fmt.Fprintf(&notes, format+"\n", args...) }, plan: &plan}
	err := i.install(context.Background())
	return strings.ReplaceAll(plan.String(), f.work, "<work>"), notes.String(), err
}

// instGolden compares got with testdata/k8s_install/name, or writes it
// with -update.
func instGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "k8s_install", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if string(want) != got {
		t.Fatalf("%s differs (check it, then run with -update):\n%s", path, lineDiffText(string(want), got))
	}
}

func lineDiffText(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("line %d:\n- %s\n+ %s", i+1, a, b)
		}
	}
	return ""
}

// instNoSecrets fails if a planted secret is anywhere but the stdin of
// the one Secret it belongs in.
func instNoSecrets(t *testing.T, where string, texts ...string) {
	t.Helper()
	for _, s := range []string{instPlanted, instVaultPlanted, instRingPlanted} {
		for _, text := range texts {
			if strings.Contains(text, s) {
				t.Errorf("%s holds the planted secret %q", where, s)
			}
		}
	}
}

// A fresh k3s, as the owner's on-prem cluster: the install labels the
// node's zone, loads br_netfilter, installs cert-manager and
// approver-policy (and records that it did), makes the CAs, wraps the
// ring with Vault, and links. Every call is pinned
// (testdata/k8s_install/k3s_vault.golden).
func TestK8sInstallK3sVault(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	plan, notes, err := instRun(t, f, instOptions(f))
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if plan != "" {
		t.Fatalf("a real run printed a plan: %s", plan)
	}
	rec := f.record()
	instGolden(t, "k3s_vault.golden", rec)
	instNoSecrets(t, "the calls", rec, notes)
	for name, want := range map[string]string{k8sTokenSecret: instPlanted, k8sVaultTokenSecret: instVaultPlanted, k8sRingSecret: instRingPlanted} {
		if string(f.secrets[name]) != want {
			t.Errorf("Secret %s got %q on stdin", name, f.secrets[name])
		}
	}
	chain := string(f.secrets[k8sChainSecret])
	if strings.Count(chain, "BEGIN CERTIFICATE") != 2 || strings.Contains(chain, "PRIVATE") {
		t.Errorf("chain %q", chain)
	}
	for _, w := range []string{
		"label node k3s-1 topology.kubernetes.io/zone=rack-1",
		"cert-manager: \"installed\"", "approver-policy: \"installed\"", "zone-labels: \"k3s-1=rack-1\"", "node-setup: \"br_netfilter\"",
		"apply --server-side --force-conflicts -f <work>/cert-manager.yaml",
		"zones: [\"rack-1\"]", "allocatableMemoryMiB: 31949", "type: ClusterIP", "provider: vault", "vaultTokenSecret: aerolvm-vault-token",
		"- { name: SB_SECRET_VAULT_TOKEN_FILE, value: /vault/token }", "namespace: aerolvm-system\n  labels: { app.kubernetes.io/name: aerolvm-ring-wrap }",
		"image: ghcr.io/aerol-ai/aerolvm:v0.8.1@sha256:aaaa",
		"wait aerolcluster/aerolvm --for=condition=Enrolled --timeout=1800s",
		"delete secret aerolvm-enrollment-token --ignore-not-found",
	} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	// The pin is the data-plane CA's key, and the cert-manager on disk has
	// its approval off.
	if !strings.Contains(rec, "dataPlane: [\"sha256:") {
		t.Error("no data-plane pin")
	}
	off, err := os.ReadFile(filepath.Join(f.work, "cert-manager.yaml"))
	if err != nil || !strings.Contains(string(off), k8sCertManagerApprovalOff) {
		t.Fatalf("cert-manager on disk: %v %q", err, off)
	}
}

// instFoundCertManager is a cluster with cert-manager and approver-policy
// there already, cert-manager's controller in namespace cmNS as account
// cmAccount: your own CAs (--ca existing), AWS KMS through IRSA, a load
// balancer and an edge domain, and your own worker pools.
func instFoundCertManager(t *testing.T, cmNS, cmAccount string) (*instFake, *k8sInstallOptions) {
	t.Helper()
	instPinStubs(t)
	f := instK3s(t)
	f.set("get nodes -o json", `{"items":[{"metadata":{"name":"ip-10-0-1-1","labels":{"topology.kubernetes.io/zone":"eu-west-1a","pool":"w"}},
		"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"memory":"30000Mi"}}}]}`)
	f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json",
		`{"items":[{"metadata":{"namespace":"`+cmNS+`","labels":{"app.kubernetes.io/version":"v1.19.2"}},
		"spec":{"template":{"spec":{"serviceAccountName":"`+cmAccount+`","containers":[{"image":"quay.io/jetstack/cert-manager-controller:v1.19.2","args":["--controllers=*,-certificaterequests-approver"]}]}}}}]}`)
	f.set("get deployments -A -l app.kubernetes.io/name=cert-manager-approver-policy -o name", "deployment.apps/cert-manager-approver-policy")
	f.set(`get clusterissuers.cert-manager.io bank-data-plane -o jsonpath={.status.conditions[?(@.type=="Ready")].status}`, "True")
	f.set(`-n aerolvm-system get issuers.cert-manager.io bank-root -o jsonpath={.status.conditions[?(@.type=="Ready")].status}`, "True")
	values := filepath.Join(f.work, "mine.yaml")
	if err := os.WriteFile(values, []byte("cluster:\n  zones: [eu-west-1a]\n  workerPools:\n    - name: w\n      nodeSelector: {pool: w}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := instOptions(f)
	o.values = k8sValueFiles{values}
	o.labelZone, o.nodeSetup, o.zones = "", false, nil
	o.keyStore, o.kmsKey, o.awsRegion, o.kmsRole = "awskms", "arn:aws:kms:eu-west-1:111122223333:key/k", "eu-west-1", "arn:aws:iam::111122223333:role/ring"
	o.vaultToken = nil
	o.ca = "existing"
	o.dataPlaneIssuer, o.rootIssuer = k8sIssuerRef{"ClusterIssuer", "bank-data-plane"}, k8sIssuerRef{"Issuer", "bank-root"}
	root := pfCA("bank root", nil, false)
	o.caChain = append(o.caChain, pfCA("bank data plane", root, false).cert, root.cert)
	f.pin = k8sSPKIPin(o.caChain[0])
	o.gatewayService, o.domain, o.acmeDNSHost = "loadbalancer", "cell.bank.example", "acme.aerol.example"
	return f, o
}

// A cluster that has cert-manager and approver-policy: the install uses
// them, records them as found, never installs over them, and with
// --ca existing makes no CA. AWS KMS through IRSA; a load balancer on
// request; your own worker pools.
func TestK8sInstallFoundCertManager(t *testing.T) {
	f, o := instFoundCertManager(t, "cert-manager", "cert-manager")
	_, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	instGolden(t, "found_cert_manager.golden", rec)
	instNoSecrets(t, "the calls", rec, notes)
	for _, no := range []string{"--force-conflicts", "helm pull", "upgrade --install cert-manager-approver-policy", "aerolvm-selfsigned", "label node", "workerPools:\n    - name: general", "zones: [\"", "aerolvm-vault-token"} {
		if strings.Contains(rec, no) {
			t.Errorf("the calls have %q", no)
		}
	}
	for _, w := range []string{"cert-manager: \"found\"", "approver-policy: \"found\"", "cas: \"existing\"", "issuerRef: { kind: ClusterIssuer, name: bank-data-plane }",
		"subCAIssuerRef: { kind: Issuer, name: bank-root }", "type: LoadBalancer", "eks.amazonaws.com/role-arn: \"arn:aws:iam::111122223333:role/ring\"",
		"namespace: aerolvm-workers\n  labels: { app.kubernetes.io/name: aerolvm-ring-wrap }", "serviceAccountName: aerolvm-node",
		"issuerRef: { name: bank-root, kind: Issuer, group: cert-manager.io }", "metadata: { name: aerolvm-edge }", "domain: \"cell.bank.example\"",
		"wait certificate/aerolvm-edge --for=condition=Ready --timeout=600s"} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	if !strings.Contains(notes, "cert-manager v1.19.2 is there") || !strings.Contains(notes, "approver-policy is there") ||
		!strings.Contains(notes, "issuers.cert-manager.io/aerolvm-system.bank-root") {
		t.Errorf("notes %s", notes)
	}
	if f.fetches != 0 {
		t.Error("it downloaded cert-manager while one was there")
	}
}

// A re-run on a linked cell: the spent token never goes back, the ring
// is never made twice, and cert-manager the first run installed stays
// recorded as its own.
func TestK8sInstallRerunLinked(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	f.set("-n kube-system get configmap aerolvm-install.aerolvm-system.aerolvm --ignore-not-found -o json",
		`{"data":{"cert-manager":"installed","approver-policy":"installed","cas":"new","zone-labels":"k3s-1=rack-1"}}`)
	f.set("get nodes -o json", `{"items":[{"metadata":{"name":"k3s-1","labels":{"topology.kubernetes.io/zone":"rack-1","aerolvm.io/pool":"workers"}},
		"status":{"capacity":{"cpu":"8","memory":"32716400Ki"},"allocatable":{"memory":"32716400Ki"}}}]}`)
	f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json", pfCertManager)
	f.set("get deployments -A -l app.kubernetes.io/name=cert-manager-approver-policy -o name", "deployment.apps/cert-manager-approver-policy")
	f.set("get crd aerolclusters.aerolvm.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/aerolclusters.aerolvm.io")
	f.set(`-n aerolvm-system get aerolcluster aerolvm --ignore-not-found -o jsonpath={.status.conditions[?(@.type=="Enrolled")].status}`, "True")
	f.set("-n aerolvm-system get secret aerolvm-data-ring-wrapped --ignore-not-found -o name", "secret/aerolvm-data-ring-wrapped")
	f.set("-n aerolvm-system get secret aerolvm-key-store --ignore-not-found -o jsonpath={.data.SB_SECRET_PROVIDER}", "dmF1bHQ=")
	o := instOptions(f)
	o.token = nil
	_, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	if _, ok := f.secrets[k8sTokenSecret]; ok {
		t.Error("the spent token went back")
	}
	if _, ok := f.secrets[k8sRingSecret]; ok || strings.Contains(rec, "aerolvm-ring-wrap") {
		t.Error("a second ring was made")
	}
	for _, w := range []string{"cert-manager: \"installed\"", "--force-conflicts", "upgrade --install cert-manager-approver-policy", "enrollmentTokenSecret: aerolvm-enrollment-token"} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	if strings.Contains(rec, "label node") {
		t.Error("a labelled node was labelled again")
	}

	// The ring wrapped with Vault cannot move to AWS KMS.
	f = instK3s(t)
	f.set("-n aerolvm-system get secret aerolvm-data-ring-wrapped --ignore-not-found -o name", "secret/aerolvm-data-ring-wrapped")
	f.set("-n aerolvm-system get secret aerolvm-key-store --ignore-not-found -o jsonpath={.data.SB_SECRET_PROVIDER}", "dmF1bHQ=")
	o = instOptions(f)
	o.keyStore, o.kmsKey, o.awsRegion, o.kmsRole = "awskms", "k", "r", "role"
	if _, _, err := instRun(t, f, o); err == nil || !strings.Contains(err.Error(), "wrapped with key store vault") {
		t.Fatalf("err %v", err)
	}
}

// The wrapped ring's Secret is never one the operator keeps for itself,
// whatever the cluster's name (microvm#2781): the operator refuses a
// dataRing that names <cluster>-gossip, -data-ring, -node-data-ring or
// -node-key-store. The old name is looked at only where it is no such
// Secret.
func TestK8sRingNames(t *testing.T) {
	for _, suffix := range []string{"-gossip", "-data-ring", "-node-data-ring", "-node-key-store"} {
		if strings.HasSuffix(k8sRingSecret, suffix) {
			t.Errorf("%s ends in the operator's %s", k8sRingSecret, suffix)
		}
	}
	for _, tc := range []struct {
		cluster string
		want    []string
	}{
		{"aerolvm", []string{"aerolvm-data-ring-wrapped"}},
		{"cell-a", []string{"aerolvm-data-ring-wrapped", "aerolvm-data-ring"}},
		{"aerolvm-data", []string{"aerolvm-data-ring-wrapped", "aerolvm-data-ring"}},
	} {
		if got := k8sRingNames(tc.cluster); !slices.Equal(got, tc.want) {
			t.Errorf("cluster %s: %v, want %v", tc.cluster, got, tc.want)
		}
	}
}

// A cell of another name that holds its ring under the old name keeps
// it there: a second ring would not open what the first sealed. With the
// chart's default name, aerolvm-data-ring is the operator's own Secret
// and never read as the wrapped ring: the install makes the ring under
// the new name.
func TestK8sInstallLegacyRing(t *testing.T) {
	instPinStubs(t)
	const legacy = "-n aerolvm-system get secret aerolvm-data-ring --ignore-not-found -o name"
	f := instK3s(t)
	f.set(legacy, "secret/aerolvm-data-ring")
	f.set("-n aerolvm-system get secret aerolvm-key-store --ignore-not-found -o jsonpath={.data.SB_SECRET_PROVIDER}", "dmF1bHQ=")
	o := instOptions(f)
	o.values = instValues(t, f, "cluster:\n  name: cell-a\n")
	if _, notes, err := instRun(t, f, o); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	if _, ok := f.secrets[k8sRingSecret]; ok || strings.Contains(rec, "aerolvm-ring-wrap") {
		t.Error("a second ring was made")
	}
	if _, ok := f.secrets[k8sLegacyRingSecret]; ok {
		t.Error("the old ring was written over")
	}
	for _, w := range []string{"get secret aerolvm-data-ring-wrapped --ignore-not-found -o name\n", "wrappedKeySecret: aerolvm-data-ring\n"} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}

	f = instK3s(t)
	f.set(legacy, "secret/aerolvm-data-ring")
	if _, notes, err := instRun(t, f, instOptions(f)); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec = f.record()
	if string(f.secrets[k8sRingSecret]) != instRingPlanted {
		t.Errorf("the new ring's Secret got %q", f.secrets[k8sRingSecret])
	}
	if strings.Contains(rec, legacy) || !strings.Contains(rec, "wrappedKeySecret: aerolvm-data-ring-wrapped\n") {
		t.Error("the operator's own Secret was taken for the wrapped ring")
	}
}

// A cell of another name with a ring under both names stays on the one
// its live AerolCluster names; with no AerolCluster naming one, the
// install refuses, and never picks for it (microvm#2781 review).
func TestK8sInstallBothRings(t *testing.T) {
	instPinStubs(t)
	const named = `-n aerolvm-system get aerolcluster cell-a --ignore-not-found -o jsonpath={.spec.orchestrator.remote.dataRing.wrappedKeySecret.name}`
	both := func(t *testing.T, crd bool, answer ...string) (*instFake, *k8sInstallOptions) {
		f := instK3s(t)
		f.set("-n aerolvm-system get secret aerolvm-data-ring --ignore-not-found -o name", "secret/aerolvm-data-ring")
		f.set("-n aerolvm-system get secret aerolvm-data-ring-wrapped --ignore-not-found -o name", "secret/aerolvm-data-ring-wrapped")
		f.set("-n aerolvm-system get secret aerolvm-key-store --ignore-not-found -o jsonpath={.data.SB_SECRET_PROVIDER}", "dmF1bHQ=")
		if crd {
			f.set("get crd aerolclusters.aerolvm.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/aerolclusters.aerolvm.io")
		}
		if len(answer) > 0 {
			f.set(named, answer...)
		}
		o := instOptions(f)
		o.values = instValues(t, f, "cluster:\n  name: cell-a\n")
		return f, o
	}
	for _, name := range []string{"aerolvm-data-ring", "aerolvm-data-ring-wrapped"} {
		f, o := both(t, true, name)
		if _, notes, err := instRun(t, f, o); err != nil {
			t.Fatalf("the AerolCluster names %s: %v\n%s", name, err, notes)
		}
		rec := f.record()
		if !strings.Contains(rec, "wrappedKeySecret: "+name+"\n") || strings.Contains(rec, "aerolvm-ring-wrap") || len(f.secrets[name]) > 0 {
			t.Errorf("the AerolCluster names %s: the cell did not stay on it", name)
		}
	}
	for what, tc := range map[string]struct {
		crd    bool
		answer []string
		want   string
	}{
		"no AerolCluster CRD":            {false, nil, "names neither"},
		"an AerolCluster naming neither": {true, []string{""}, "names neither"},
		"an AerolCluster naming another": {true, []string{"elsewhere"}, "names neither"},
		"the read fails":                 {true, []string{"!forbidden"}, "reading which data ring the cell uses"},
	} {
		f, o := both(t, tc.crd, tc.answer...)
		if _, _, err := instRun(t, f, o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", what, err, tc.want)
		}
		if strings.Contains(f.record(), "upgrade --install aerolvm") {
			t.Errorf("%s: the install went on", what)
		}
	}
}

// The chart's release decides, not this CLI's: a CLI built from main
// installs the v0.8.1 chart, and refuses v0.8.0, whose chart lacks the
// managed values.
func TestK8sInstallChartFloor(t *testing.T) {
	instPinStubs(t)
	for _, tc := range []struct {
		chart, want string
	}{
		{"version: 0.8.1\nappVersion: v0.8.1\n", ""},
		{"version: 0.9.0\nappVersion: v0.9.0-rc.1\n", ""},
		{"version: 0.1.0\nappVersion: \"v0.8.1\"\n", ""}, // the repo's own chart folder
		{"version: 0.8.2\n", ""},
		{"version: 0.8.0\nappVersion: v0.8.0\n", "is release v0.8.0; a managed cell needs v0.8.1 or later"},
		{"version: 0.7.12\n", "is release v0.7.12"},
		{"appVersion: latest\n", "not a release tag"},
		{"{", "reading the chart"},
		{"!Error: chart not found", "chart not found"},
	} {
		f := instK3s(t)
		f.helmOut["show chart"] = tc.chart
		_, _, err := instRun(t, f, instOptions(f))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("chart %q: %v", tc.chart, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("chart %q: err %v, want %q", tc.chart, err, tc.want)
		}
		if tc.want == "" && !strings.Contains(f.record(), "upgrade --install aerolvm "+k8sPreflightChart+" --version ") {
			t.Errorf("chart %q: the install did not pin the version it checked", tc.chart)
		}
	}
	// A chart from a folder keeps its path, with no --version.
	f := instK3s(t)
	o := instOptions(f)
	o.chart = "./charts/aerolvm"
	if _, _, err := instRun(t, f, o); err != nil || !strings.Contains(f.record(), "upgrade --install aerolvm ./charts/aerolvm --namespace") {
		t.Fatalf("%v", err)
	}
}

// The dry run of a k3s install prints the whole plan, changes nothing,
// and never prints a secret: not the token, not the Vault token
// (testdata/k8s_install/k3s_dry_run.golden).
func TestK8sInstallDryRun(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	o := instOptions(f)
	o.dryRun, o.noPreflight, o.noVerify = true, false, false
	plan, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	instGolden(t, "k3s_dry_run.golden", plan)
	instNoSecrets(t, "the dry run", plan, notes, f.record())
	for _, c := range f.calls {
		if v := instVerb(strings.Fields(strings.TrimPrefix(c, "kubectl "))); strings.HasPrefix(c, "kubectl ") && (v == "apply" || v == "create" || v == "delete" || v == "label" || v == "patch") {
			t.Errorf("the dry run wrote: %s", c)
		}
		if strings.HasPrefix(c, "helm upgrade") || strings.HasPrefix(c, "helm pull") {
			t.Errorf("the dry run ran %s", c)
		}
	}
	for _, w := range []string{"would write Secret aerolvm-system/aerolvm-enrollment-token, key token (37 bytes, not shown)",
		"would write Secret aerolvm-system/aerolvm-vault-token, key token", "keys SB_SECRET_PROVIDER, SB_SECRET_VAULT_ADDR",
		"would run: aerolvm k8s preflight", "would run: aerolvm k8s verify"} {
		if !strings.Contains(plan, w) {
			t.Errorf("the plan lacks %q", w)
		}
	}
	if _, err := os.Stat(filepath.Join(f.work, "values-managed.yaml")); err == nil {
		t.Error("the dry run wrote the values file")
	}
}

// Through the command: flags, stdin for the token, and every refusal.
func TestK8sInstallCommand(t *testing.T) {
	instPinStubs(t)
	h := newHarness(t)
	f := instK3s(t)
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(_ *app, _ *commonFlags, kubeContext string) k8sEnv {
		if kubeContext != "k3s" && kubeContext != "" {
			t.Errorf("context %q", kubeContext)
		}
		return f.env()
	}
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	vault := filepath.Join(dir, "vault")
	for p, v := range map[string]string{token: instPlanted + "\n", vault: instVaultPlanted + "\r\n"} {
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{"k8s", "install", "--managed", "--kube-context", "k3s", "--api-url", "https://api.x", "--join-url", "https://join.x",
		"--endpoints", "link.x:443", "--enroll-url", "https://enroll.x", "--key-store", "openbao", "--vault-addr", "https://bao.x",
		"--vault-key", "ring", "--vault-token-file", vault, "--label-zone", "rack-1", "--worker-nodes", "aerolvm.io/pool=workers", "--no-preflight", "--no-verify", "--work-dir", filepath.Join(dir, "w")}
	h.app.stdin = strings.NewReader(instPlanted)
	if code := h.run(append(base, "--enrollment-token-file", "-")...); code != exitOK {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if string(f.secrets[k8sTokenSecret]) != instPlanted || string(f.secrets[k8sVaultTokenSecret]) != instVaultPlanted {
		t.Fatalf("secrets %q", f.secrets)
	}
	if !strings.Contains(h.stderr.String(), "installed and linked to Aerol") || !strings.Contains(h.stderr.String(), "aerolvm login") {
		t.Errorf("stderr %s", h.stderr.String())
	}
	instNoSecrets(t, "the output", h.stdout.String(), h.stderr.String())

	// A config file, overridden by a flag.
	cfg := filepath.Join(dir, "managed.yaml")
	if err := os.WriteFile(cfg, []byte("api-url: https://api.y\nendpoints: [a:1, b:2]\nworker-nodes: {pool: w}\nf: [x.yaml]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, _ := h.app.newFlagSet("t")
	var api, eps, wn string
	var vals k8sValueFiles
	fs.StringVar(&api, "api-url", "", "")
	fs.StringVar(&eps, "endpoints", "", "")
	fs.StringVar(&wn, "worker-nodes", "", "")
	fs.Var(&vals, "f", "")
	if err := k8sApplyConfig(fs, cfg, map[string]bool{"api-url": true}); err != nil || api != "" || eps != "a:1,b:2" || wn != "pool=w" || len(vals) != 1 {
		t.Fatalf("%v %q %q %q %v", err, api, eps, wn, vals)
	}
	for body, want := range map[string]string{"enrollment-token: x\n": "cannot be set", "nope: 1\n": "not a flag", "[": "yaml"} {
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := k8sApplyConfig(fs, cfg, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", body, err)
		}
	}
	if err := k8sApplyConfig(fs, filepath.Join(dir, "none"), nil); err == nil {
		t.Error("a missing config file read")
	}

	refusals := []struct {
		args []string
		want string
	}{
		{[]string{"k8s", "install"}, "add --managed"},
		{append(base, "--enrollment-token", "x"), "put it in a file"},
		{append(base, "--vault-token", "x"), "--vault-token-file"},
		{[]string{"k8s", "install", "--managed"}, "--kube-context is required"},
		{[]string{"k8s", "install", "--managed", "--kube-context", "k"}, "--api-url, --join-url, --endpoints and --enroll-url are required"},
		{append(base, "--api-url", "http://api.x"), "must be https://"},
		{append(base, "--domain", "d.x"), "--acme-dns-host"},
		{append(base, "--worker-namespace", "aerolvm-system"), "must not be --namespace"},
		{append(base, "--enroll-timeout", "0s"), "more than 0"},
		{append(base, "--gateway-service", "public"), "clusterip, nodeport or loadbalancer"},
		{append(base, "--label-zone-nodes", "a"), "not key=value"},
		{append(base, "--worker-nodes", "a!=b"), "not key=value"},
		{append(base, "--enroll-by", "soon"), "--enroll-by"},
		{append(base, "--finish-by", "soon"), "--finish-by"},
		{append(base, "--data-plane-issuer", "ClusterIssuer/x"), "for --ca existing"},
		{append(base, "--ca", "existing", "--data-plane-issuer", "x"), "--data-plane-issuer"},
		{append(base, "--ca", "existing", "--data-plane-issuer", "ClusterIssuer/x", "--root-issuer", "Thing/y"), "--root-issuer"},
		{append(base, "--ca", "existing", "--data-plane-issuer", "ClusterIssuer/x", "--root-issuer", "ClusterIssuer/x"), "must differ"},
		{append(base, "--ca", "existing", "--data-plane-issuer", "ClusterIssuer/x", "--root-issuer", "ClusterIssuer/y", "--ca-chain-file", filepath.Join(dir, "none")), "--ca-chain-file"},
		{append(base, "--ca", "existing", "--data-plane-issuer", "ClusterIssuer/x", "--root-issuer", "ClusterIssuer/y", "--ca-chain-file", token), "PEM"},
		{append(base, "--ca", "maybe"), "new or existing"},
		{append(base, "--key-store", "pkcs11"), "pkcs11 is not supported"},
		{append(base, "--key-store", "file"), "--key-store is required"},
		{append(base, "--key-store", "kms"), "vault, openbao or awskms"},
		{append(base, "--key-store", "awskms"), "--kms-key-arn and --aws-region"},
		{append(base, "--key-store", "awskms", "--kms-key-arn", "k", "--aws-region", "r"), "--kms-role-arn"},
		{append(base, "--vault-addr", "http://v"), "must be https://"},
		{append(base, "--vault-ca-file", filepath.Join(dir, "none")), "--vault-ca-file"},
		{append(base, "--vault-ca-file", vault), "no PEM certificate"},
		{append(base, "--identity-file", filepath.Join(dir, "none")), "--identity-file"},
		{append(base, "--identity-file", vault), "--identity-file: " + vault},
		{append(base, "--key-store", "awskms", "--kms-key-arn", "k", "--aws-region", "r", "--kms-role-arn", "x", "--vault-ca-file", vault), "--vault-ca-file is for --key-store vault or openbao"},
		{append(base, "--worker-memory", "lots"), "--worker-memory \"lots\" is not a memory size"},
		{append(base, "--worker-min-memory", "x"), "--worker-min-memory \"x\" is not a memory size"},
		{append(base, "--worker-headroom", "95"), "from 0 to 90"},
		{append(base, "--worker-min-cpu", "0"), "--worker-min-cpu 1 or more"},
		{append(base, "--worker-cpu", "1"), "--worker-cpu 1 is under --worker-min-cpu 2"},
		{append(base, "--worker-memory", "1Gi"), "--worker-memory 1024 MiB is under --worker-min-memory 4096 MiB"},
		{append(base, "--vault-key", ""), "needs --vault-addr"},
		{append(base, "--vault-token-file", "-", "--enrollment-token-file", "-"), "only one of"},
		{append(base, "--vault-token-file", filepath.Join(dir, "none")), "--vault-token-file"},
		{append(base, "--enrollment-token-file", filepath.Join(dir, "none")), "--enrollment-token-file"},
		{append(base, "--config", filepath.Join(dir, "none")), "--config"},
		{append(base, "extra"), "unexpected argument"},
		{append(base, "--nope"), "nope"},
	}
	for _, r := range refusals {
		if code := h.run(r.args...); code != exitUsage || !strings.Contains(h.stderr.String(), r.want) {
			t.Errorf("%v: exit %d, stderr %q, want %q", r.args[len(r.args)-1], code, h.stderr.String(), r.want)
		}
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run(append(base, "--enrollment-token-file", empty)...); code != exitUsage || !strings.Contains(h.stderr.String(), "empty") {
		t.Errorf("an empty token file: %d %s", code, h.stderr.String())
	}

	// Not linked yet, with no token: refused before anything is written.
	f.calls = nil
	if code := h.run(base...); code != exitError || !strings.Contains(h.stderr.String(), "--enrollment-token-file") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if strings.Contains(f.record(), " apply ") {
		t.Error("a refused install wrote")
	}
	// Still linking when the wait ends: exit 3, and where it is.
	f.set("-n aerolvm-system wait aerolcluster/aerolvm --for=condition=Enrolled --timeout=1800s", "!timed out")
	f.set(`-n aerolvm-system get aerolcluster aerolvm -o jsonpath={range .status.conditions[?(@.type=="Enrolled")]}{.reason}: {.message}{end}`, "Trading: the enrollment service answers 503")
	if code := h.run(append(base, "--enrollment-token-file", token)...); code != exitIncomplete || !strings.Contains(h.stderr.String(), "Trading: the enrollment service answers 503") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	// The dry run needs no context, and prints its plan on stdout.
	if code := h.run("k8s", "install", "--managed", "--dry-run", "--api-url", "https://api.x", "--join-url", "https://join.x", "--endpoints", "l:1",
		"--enroll-url", "https://e.x", "--key-store", "awskms", "--kms-key-arn", "k", "--aws-region", "r", "--kms-role-arn", "role",
		"--enrollment-token-file", token, "--label-zone", "rack-1", "--gateway-service", "loadbalancer", "--worker-nodes", "aerolvm.io/pool=workers"); code != exitOK || !strings.Contains(h.stdout.String(), "would run: helm upgrade --install") ||
		!strings.Contains(h.stderr.String(), "plain HTTP") || !strings.Contains(h.stderr.String(), "nothing was changed") {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	instNoSecrets(t, "the dry run's output", h.stdout.String(), h.stderr.String())
}

// Each step's failure stops the install and names the step.
func TestK8sInstallFailures(t *testing.T) {
	instPinStubs(t)
	for _, tc := range []struct {
		name  string
		setup func(f *instFake, o *k8sInstallOptions)
		want  string
	}{
		{"old kubernetes", func(f *instFake, o *k8sInstallOptions) {
			f.set("version -o json", `{"serverVersion":{"major":"1","minor":"28","gitVersion":"v1.28.1"}}`)
		}, "needs 1.30"},
		{"nodes", func(f *instFake, o *k8sInstallOptions) { f.set("get nodes -o json", "!forbidden") }, "reading the nodes"},
		{"zone move", func(f *instFake, o *k8sInstallOptions) {
			f.set("get nodes -o json", `{"items":[{"metadata":{"name":"n","labels":{"topology.kubernetes.io/zone":"rack-2"}},"status":{"capacity":{"cpu":"8","memory":"8Gi"},"allocatable":{"memory":"7Gi"}}}]}`)
		}, "never moves a node"},
		{"no worker node", func(f *instFake, o *k8sInstallOptions) { o.workerNodes = map[string]string{"pool": "none"} }, "no node can take a worker"},
		{"lab switch", func(f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  orchestrator:\n    remote:\n      insecureDataRing: true\n")
		}, "insecureDataRing"},
		{"enrollment secret", func(f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  orchestrator:\n    remote:\n      enrollmentSecret: x\n")
		}, "enrollmentSecret"},
		{"pkcs11", func(f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  orchestrator:\n    remote:\n      dataRing: {provider: pkcs11}\n")
		}, "pkcs11"},
		{"bad values", func(f *instFake, o *k8sInstallOptions) { o.values = instValues(t, f, "[") }, "mine.yaml"},
		{"missing values", func(f *instFake, o *k8sInstallOptions) { o.values = k8sValueFiles{filepath.Join(f.work, "none.yaml")} }, "none.yaml"},
		{"marker", func(f *instFake, o *k8sInstallOptions) {
			f.set("-n kube-system get configmap aerolvm-install.aerolvm-system.aerolvm --ignore-not-found -o json", "!forbidden")
		}, "reading ConfigMap kube-system/aerolvm-install.aerolvm-system.aerolvm"},
		{"crd read", func(f *instFake, o *k8sInstallOptions) {
			f.set("get crd aerolclusters.aerolvm.io --ignore-not-found -o name", "!forbidden")
		}, "whether the cell has linked"},
		{"ring read", func(f *instFake, o *k8sInstallOptions) {
			f.set("-n aerolvm-system get secret aerolvm-data-ring-wrapped --ignore-not-found -o name", "!forbidden")
		}, "checking for the cell's data ring"},
		{"old cert-manager", func(f *instFake, o *k8sInstallOptions) {
			f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json", `{"items":[{"metadata":{"namespace":"cm","labels":{"app.kubernetes.io/version":"v1.12.0"}}}]}`)
		}, "cert-manager v1.12.0 in namespace cm is too old"},
		{"cert-manager checksum", func(f *instFake, o *k8sInstallOptions) { k8sCertManagerSHA256 = "00" }, "not the pinned"},
		{"cert-manager file", func(f *instFake, o *k8sInstallOptions) { o.certManagerFile = filepath.Join(f.work, "none.yaml") }, "reading the cert-manager"},
		{"approval flag", func(f *instFake, o *k8sInstallOptions) {
			o.certManagerFile = instValues(t, f, "no such line\n")[0]
			s := sha256.Sum256([]byte("no such line\n"))
			k8sCertManagerSHA256 = hex.EncodeToString(s[:])
		}, "0 times, not once"},
		{"approver checksum", func(f *instFake, o *k8sInstallOptions) { k8sApproverPolicySHA256 = "00" }, "approver-policy"},
		{"policies refused", func(f *instFake, o *k8sInstallOptions) { f.set("apply -f -", "!webhook not ready") }, "webhook not ready"},
		{"CA not ready", func(f *instFake, o *k8sInstallOptions) {
			f.set("-n cert-manager get certificate aerolvm-data-plane-ca -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "")
		}, "did not become Ready"},
		{"CA secret", func(f *instFake, o *k8sInstallOptions) {
			f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, "bm90IGEgY2VydA==")
		}, "holds no certificate"},
		{"existing issuer not ready", func(f *instFake, o *k8sInstallOptions) {
			o.ca, o.dataPlaneIssuer, o.rootIssuer = "existing", k8sIssuerRef{"ClusterIssuer", "dp"}, k8sIssuerRef{"ClusterIssuer", "root"}
		}, "issuer ClusterIssuer/dp"},
		{"helm", func(f *instFake, o *k8sInstallOptions) {
			f.helmOut["upgrade --install aerolvm"] = "!UPGRADE FAILED: timed out"
		}, "helm: UPGRADE FAILED"},
		{"ring pod failed", func(f *instFake, o *k8sInstallOptions) {
			f.set("-n aerolvm-system get pod aerolvm-ring-wrap -o jsonpath={.status.phase}", "Failed")
			f.set("-n aerolvm-system get pod aerolvm-ring-wrap -o jsonpath={.status.containerStatuses[0].state.terminated.message}", "vault: permission denied")
		}, "is Failed: vault: permission denied"},
		{"ring pod empty", func(f *instFake, o *k8sInstallOptions) {
			f.set("-n aerolvm-system get pod aerolvm-ring-wrap -o jsonpath={.status.containerStatuses[0].state.terminated.message}", "")
		}, "handed back nothing"},
		{"ring appeared", func(f *instFake, o *k8sInstallOptions) {
			f.set("create -f -", `!Error from server (AlreadyExists): secrets "aerolvm-data-ring-wrapped" already exists`)
		}, "AlreadyExists"},
		{"helm values", func(f *instFake, o *k8sInstallOptions) { f.helmOut["get values"] = "{" }, "the release's image"},
		{"edge not ready", func(f *instFake, o *k8sInstallOptions) {
			o.domain, o.acmeDNSHost = "d.example", "acme.example"
			f.set("-n aerolvm-system wait certificate/aerolvm-edge --for=condition=Ready --timeout=600s", "!timed out")
		}, "the edge's certificate is not ready"},
		{"verify", func(f *instFake, o *k8sInstallOptions) { o.noVerify = false }, "k8s verify failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instPinStubs(t)
			f := instK3s(t)
			o := instOptions(f)
			tc.setup(f, o)
			_, _, err := instRun(t, f, o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func instValues(t *testing.T, f *instFake, body string) k8sValueFiles {
	t.Helper()
	p := filepath.Join(f.work, "mine.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return k8sValueFiles{p}
}

// The preflight gate runs k8s preflight on the values helm will get, and
// a failed row stops the install before helm. The ring's own row is the
// one failure expected then.
func TestK8sInstallPreflightGate(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	f.helmOut["template aerolvm"] = "apiVersion: aerolvm.io/v1\nkind: AerolCluster\nmetadata: {name: aerolvm}\nspec:\n  zones: [rack-9]\n"
	o := instOptions(f)
	o.noPreflight, o.noProbes = false, true
	_, notes, err := instRun(t, f, o)
	if err == nil || !strings.Contains(err.Error(), "k8s preflight failed, so nothing was installed") || !strings.Contains(err.Error(), "no node is in zone rack-9") {
		t.Fatalf("err %v\n%s", err, notes)
	}
	if strings.Contains(f.record(), "helm upgrade --install aerolvm") {
		t.Error("helm ran after a failed preflight")
	}
	i := &k8sInstaller{}
	if !i.ringPending(k8sCheck{Result: k8sFail, Detail: "secret aerolvm-data-ring-wrapped not found"}) {
		t.Error("the ring's row before helm stops the install")
	}
	i.ringExists = true
	if i.ringPending(k8sCheck{Result: k8sFail, Detail: "secret aerolvm-data-ring-wrapped not found"}) {
		t.Error("a ring that is there and fails passes")
	}
}

func TestK8sInstallHelpers(t *testing.T) {
	if got := k8sImageFrom(map[string]any{"registry": "registry.bank.example/mirror/", "tag": "v0.8.1"}, "v0.8.1"); got != "registry.bank.example/mirror/aerolvm:v0.8.1" {
		t.Errorf("mirror %q", got)
	}
	if got := k8sImageFrom(map[string]any{}, "v0.8.1"); got != "ghcr.io/aerol-ai/aerolvm:v0.8.1" {
		t.Errorf("default %q", got)
	}
	if got := k8sYAMLString(`a "b" <c>`); got != `"a \"b\" <c>"` {
		t.Errorf("yaml %q", got)
	}
	for _, s := range []string{"ClusterIssuer/x", "Issuer/y"} {
		if r, err := k8sParseIssuerRef(s); err != nil || r.String() != s {
			t.Errorf("%s: %v %v", s, r, err)
		}
	}
	if r := (k8sIssuerRef{"Issuer", "y"}); r.signer("ns") != "issuers.cert-manager.io/ns.y" {
		t.Error(r.signer("ns"))
	}
	if _, err := k8sParseIssuerRef("ClusterIssuer/"); err == nil {
		t.Error("an empty name parsed")
	}
	if tm, err := k8sUnixTime("1767139200"); err != nil || tm.Unix() != 1767139200 {
		t.Error(tm, err)
	}
	if tm, err := k8sUnixTime("2026-12-31T00:00:00Z"); err != nil || tm.Year() != 2026 {
		t.Error(tm, err)
	}
	i := &k8sInstaller{o: &k8sInstallOptions{}, env: k8sEnv{now: func() time.Time { return time.Unix(1000, 0) }}}
	if to, one := i.budget(30*time.Minute, time.Unix(1000+600, 0)); to != "600s" || one {
		t.Errorf("budget %s %v", to, one)
	}
	if to, one := i.budget(30*time.Minute, time.Unix(1000+30, 0)); to != "0s" || !one {
		t.Errorf("budget %s %v", to, one)
	}
	if to, _ := i.budget(10*time.Minute, time.Time{}); to != "600s" {
		t.Errorf("budget %s", to)
	}
	for _, gs := range []string{"nodeport", "clusterip"} {
		i.o.gatewayService = gs
		if i.gatewayType() == "" {
			t.Errorf("%s gave no type", gs)
		}
	}
	i.o.gatewayService, i.custGateway = "", true
	if i.gatewayType() != "" {
		t.Error("your values' type was overridden")
	}
	if _, err := k8sApprovalOff([]byte(instCertManager + k8sCertManagerApprovalOn + "\n")); err == nil {
		t.Error("two flag lines passed")
	}
	if pollDefault := k8sPollEvery(); pollDefault <= 0 {
		t.Error(pollDefault)
	}
	k8sInstallPoll = "x"
	if k8sPollEvery() != 5*time.Second {
		t.Error("a bad poll did not fall back")
	}
	k8sInstallPoll = "5s"
	// The real sleep stops with its context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&k8sInstaller{}).sleep(ctx); err == nil {
		t.Error("a cancelled sleep slept")
	}
	if (&k8sInstaller{}).now().IsZero() {
		t.Error("no clock")
	}
	m := k8sNodeSetupManifest("img", map[string]string{"pool": "w"})
	for _, w := range []string{"nodeSelector:\n        \"pool\": \"w\"", "modprobe br_netfilter", "privileged: true", "hostPID: true"} {
		if !strings.Contains(m, w) {
			t.Errorf("node setup lacks %q", w)
		}
	}
}

// What the install writes for the one-click EKS stack's managed mode, with
// the stack tests' inputs, as files: the chart tests in pkg/daemon render
// the chart with them (chart_eks_managed_test.go), as the stack gives them
// to helm (testdata/k8s_install/eks/).
func TestK8sInstallEKSShapedFiles(t *testing.T) {
	for _, edge := range []bool{false, true} {
		o := &k8sInstallOptions{namespace: "aerolvm-system", workerNamespace: "aerolvm-workers", release: "aerolvm", ca: "new",
			apiURL: "https://api.cell-1.example", joinURL: "https://join.cell-1.example:443",
			endpoints: []string{"link-a.cell-1.example:443", "link-b.cell-1.example:7443"}, enrollURL: "https://enroll.link.example",
			keyStore: "awskms", kmsKey: "arn:aws:kms:us-east-1:ACCOUNT:key/data-ring", awsRegion: "us-east-1",
			kmsRole: "arn:aws:iam::ACCOUNT:role/aerolvm-DataRingRole", gatewayService: "clusterip"}
		suffix := ""
		if edge {
			o.domain, o.acmeDNSHost, o.gatewayService, suffix = "cell-1.edge.example", "https://acme.edge.example", "loadbalancer", "-edge"
		}
		i := &k8sInstaller{o: o, custZones: true, pin: "sha256:" + strings.Repeat("0f", 32)}
		dp, root := i.issuers()
		policies := k8sApprovalPolicies(o.namespace, o.workerNamespace, root, dp, "cert-manager", "cert-manager")
		if edge {
			policies += k8sEdgeApprovalPolicy(o.namespace, o.domain, "cert-manager", "cert-manager")
		}
		for name, body := range map[string]string{
			"values-managed" + suffix + ".yaml":         i.managedValues(),
			"approval-policies" + suffix + ".yaml":      policies,
			"values-approver-policy" + suffix + ".yaml": k8sApproverPolicyValues(o.namespace, root, dp, edge),
		} {
			instGolden(t, filepath.Join("eks", name), body)
		}
	}
}

// injected counts a call to key, and says whether it is the one to fail.
func (f *instFake) injected(key string) bool {
	if f.counts == nil {
		f.counts = map[string]int{}
	}
	f.counts[key]++
	return key == f.failKey && f.counts[key] == f.failN
}

// The values the install writes for the k3s test's cell (Vault, one
// labelled zone, a worker pool from the node), as a file: the chart test
// in pkg/daemon renders the chart with it (TestChartK8sInstallK3sValues).
func TestK8sInstallK3sValuesFile(t *testing.T) {
	f := newInstFake(t)
	o := instOptions(f)
	o.zones = []string{"rack-1"}
	i := &k8sInstaller{o: o, pin: "sha256:" + strings.Repeat("0f", 32),
		pool: &k8sPool{name: "general", selector: map[string]string{}, provisioner: "none", cpu: 8, gib: 32, allocMiB: 31949}, poolSize: 1}
	instGolden(t, filepath.Join("k3s", "values-managed.yaml"), i.managedValues())
}

// instPods is k3s's own pods: svclb, a DaemonSet's pod on the worker
// node, which may stay there, and coredns on another node.
const instPods = `{"items":[
	{"metadata":{"namespace":"kube-system","name":"svclb-traefik-abcde","ownerReferences":[{"kind":"DaemonSet"}]},
	 "spec":{"nodeName":"k3s-1","containers":[{"resources":{"requests":{"cpu":"100m","memory":"64Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"kube-system","name":"coredns-1","ownerReferences":[{"kind":"ReplicaSet"}]},
	 "spec":{"nodeName":"k3s-0","containers":[{"resources":{"requests":{"cpu":"100m","memory":"70Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"kube-system","name":"helm-install-traefik-x","ownerReferences":[{"kind":"Job"}]},
	 "spec":{"nodeName":"k3s-1"},"status":{"phase":"Succeeded"}}]}`

// instRequest is a CertificateRequest cert-manager made for cert; change
// edits it first.
func instRequest(name, cert string, change func(r map[string]any)) map[string]any {
	issuer := map[string]string{"aerolvm-root": "aerolvm-selfsigned", "aerolvm-data-plane-ca": "aerolvm-root"}[cert]
	r := map[string]any{
		"metadata": map[string]any{"name": name, "annotations": map[string]any{"cert-manager.io/certificate-name": cert},
			"ownerReferences": []any{map[string]any{"kind": "Certificate", "name": cert}}},
		"spec": map[string]any{"username": "system:serviceaccount:cert-manager:cert-manager", "isCA": true,
			"issuerRef": map[string]any{"name": cmpOrStr(issuer, "other"), "kind": "ClusterIssuer"}},
		"status": map[string]any{},
	}
	if change != nil {
		change(r)
	}
	return r
}

func instRequests(rs ...map[string]any) string {
	b, err := json.Marshal(map[string]any{"items": rs})
	if err != nil {
		panic(err)
	}
	return string(b)
}

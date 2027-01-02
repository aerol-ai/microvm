package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// k8sMarker is what the install made, in ConfigMap
// kube-system/aerolvm-install.<namespace>.<release>, so uninstall
// removes those and nothing else: cert-manager and approver-policy only
// when this install put them in, and zone labels only on the nodes it
// labelled. It is written before each thing is made, so a run stopped
// half way still names it. Ownership never moves from "installed" to
// "found" on a re-run.
type k8sMarker struct {
	name       string
	data       map[string]string
	zoneLabels map[string]string // node: zone
}

func k8sMarkerName(ns, release string) string { return "aerolvm-install." + ns + "." + release }

func k8sReadMarker(ctx context.Context, env k8sEnv, ns, release string) (k8sMarker, error) {
	m := k8sMarker{name: k8sMarkerName(ns, release), data: map[string]string{}, zoneLabels: map[string]string{}}
	raw, err := env.kubectl(ctx, "-n", k8sMarkerNS, "get", "configmap", m.name, "--ignore-not-found", "-o", "json")
	if err != nil {
		return m, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return m, nil
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(raw, &cm); err != nil {
		return m, err
	}
	for k, v := range cm.Data {
		if k == "zone-labels" {
			for _, kv := range strings.Fields(v) {
				if n, z, ok := strings.Cut(kv, "="); ok {
					m.zoneLabels[n] = z
				}
			}
			continue
		}
		m.data[k] = v
	}
	return m, nil
}

func (m k8sMarker) manifest() string {
	data := map[string]string{}
	for k, v := range m.data {
		data[k] = v
	}
	if len(m.zoneLabels) > 0 {
		var kv []string
		for _, n := range k8sSortedKeys(m.zoneLabels) {
			kv = append(kv, n+"="+m.zoneLabels[n])
		}
		data["zone-labels"] = strings.Join(kv, " ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: %s\n  namespace: %s\n  labels: { app.kubernetes.io/managed-by: aerolvm-install }\ndata:\n", m.name, k8sMarkerNS)
	for _, k := range k8sSortedKeys(data) {
		fmt.Fprintf(&b, "  %s: %s\n", k, k8sYAMLString(data[k]))
	}
	return b.String()
}

func (i *k8sInstaller) writeMarker(ctx context.Context) error {
	o := i.o
	i.mark.data["namespace"] = o.namespace
	i.mark.data["worker-namespace"] = o.workerNamespace
	i.mark.data["release"] = o.release
	i.mark.data["cluster"] = o.cluster
	if o.ca == "new" && o.cellName != "" {
		i.mark.data["cell-name"] = o.cellName
	}
	if i.image != "" {
		i.mark.data["image"] = i.image
	}
	if i.o.dryRun {
		// One plan line for the record, not one per step.
		if !i.markShown {
			i.markShown = true
			fmt.Fprintf(i.plan, "would record what it makes in ConfigMap %s/%s\n", k8sMarkerNS, i.mark.name)
		}
		return nil
	}
	return i.applySS(ctx, i.mark.manifest())
}

// k8sFetch downloads url: the pinned cert-manager manifest, which the
// caller checks against its checksum.
func k8sFetch(ctx context.Context, url string) ([]byte, error) {
	var last error
	for try := 0; try < 3; try++ {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			resp.Body.Close()
			cancel()
			if resp.StatusCode == http.StatusOK && rerr == nil {
				return body, nil
			}
			last = fmt.Errorf("GET %s: %s", url, resp.Status)
			if rerr != nil {
				last = rerr
			}
			continue
		}
		cancel()
		last = err
	}
	return nil, last
}

// k8sCommaList is a comma list flag.
func k8sCommaList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// k8sSelector parses key=value[,key=value]: labels a node must have.
func k8sSelector(s string) (map[string]string, error) {
	sel := map[string]string{}
	for _, kv := range k8sCommaList(s) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || strings.ContainsAny(k+v, "!()") {
			return nil, fmt.Errorf("%q is not key=value", kv)
		}
		sel[k] = v
	}
	return sel, nil
}

// k8sReadSecretFile reads a secret from file, or stdin for "-", and
// trims the line end a shell or editor adds.
func k8sReadSecretFile(a *app, file string) ([]byte, error) {
	var raw []byte
	var err error
	if file == "-" {
		raw, err = io.ReadAll(io.LimitReader(a.stdin, 64<<10))
	} else {
		raw, err = os.ReadFile(file)
	}
	if err != nil {
		return nil, err
	}
	raw = []byte(strings.TrimRight(string(raw), "\r\n"))
	if len(raw) == 0 {
		return nil, errors.New("it is empty")
	}
	return raw, nil
}

// k8sReadVaultCA reads a PEM CA bundle: at least one certificate, and
// only certificates, so a key put there by mistake goes nowhere. What it
// returns is the certificates alone, written out again: pem.Decode skips
// any text that is not a PEM block (a broken one too), and that text
// must not reach the cluster either.
func k8sReadVaultCA(file string) ([]byte, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, errors.New("it is over 1 MiB: give the CA certificates only")
	}
	var out []byte
	for rest := raw; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("it holds a %s: give the CA certificates only", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("a certificate there does not parse: %v", err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
	}
	if len(out) == 0 {
		return nil, errors.New("it holds no PEM certificate")
	}
	return out, nil
}

// k8sApplyConfig sets each flag --config names that the command line
// does not set. The file is YAML, keyed by flag name.
func k8sApplyConfig(fs *flag.FlagSet, file string, set map[string]bool) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if set[k] {
			continue
		}
		switch k {
		case "config", "enrollment-token", "vault-token":
			return fmt.Errorf("%s cannot be set in a config file", k)
		}
		if fs.Lookup(k) == nil {
			return fmt.Errorf("%s is not a flag of this command", k)
		}
		var v string
		switch x := m[k].(type) {
		case []any:
			parts := make([]string, 0, len(x))
			for _, p := range x {
				parts = append(parts, fmt.Sprint(p))
			}
			v = strings.Join(parts, ",")
		case map[string]any:
			parts := make([]string, 0, len(x))
			for _, pk := range sortedAnyKeys(x) {
				parts = append(parts, pk+"="+fmt.Sprint(x[pk]))
			}
			v = strings.Join(parts, ",")
		default:
			v = fmt.Sprint(x)
		}
		if k == "f" || k == "values" {
			for _, f := range k8sCommaList(v) {
				if err := fs.Set(k, f); err != nil {
					return err
				}
			}
			continue
		}
		if err := fs.Set(k, v); err != nil {
			return fmt.Errorf("%s: %v", k, err)
		}
	}
	return nil
}

func sortedAnyKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// k8sUnixTime parses --enroll-by / --finish-by: Unix seconds or RFC 3339.
func k8sUnixTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(n, 0), nil
	}
	return time.Parse(time.RFC3339, s)
}

func runK8sInstall(ctx context.Context, a *app, args []string) int {
	const verb = "k8s install"
	fs, c := a.newFlagSet(verb)
	o := &k8sInstallOptions{}
	var managed, approval bool
	var configFile, tokenFile, vaultTokenFile, refusedToken, refusedVault string
	var endpoints, zones, caChainFile, dpIssuer, rootIssuer, labelNodes, workerNodes string
	var enrollBy, finishBy string
	var workerMem, workerMinMem, vaultCAFile, identityFile string
	fs.BoolVar(&managed, "managed", false, "")
	fs.StringVar(&configFile, "config", "", "")
	fs.StringVar(&o.kubeContext, "kube-context", "", "")
	fs.StringVar(&o.namespace, "namespace", "aerolvm-system", "")
	fs.StringVar(&o.workerNamespace, "worker-namespace", "aerolvm-workers", "")
	fs.StringVar(&o.release, "release", "aerolvm", "")
	fs.StringVar(&o.cluster, "cluster", "", "")
	fs.StringVar(&o.chart, "chart", k8sPreflightChart, "")
	fs.StringVar(&o.chartVersion, "chart-version", "", "")
	fs.Var(&o.values, "f", "")
	fs.Var(&o.values, "values", "")
	fs.StringVar(&o.workDir, "work-dir", "", "")
	fs.StringVar(&o.fieldManager, "field-manager", "aerolvm-install", "")
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	fs.BoolVar(&o.noPreflight, "no-preflight", false, "")
	fs.BoolVar(&o.noProbes, "no-probes", false, "")
	fs.BoolVar(&o.noVerify, "no-verify", false, "")
	fs.BoolVar(&o.acceptUnenforcedNP, "accept-unenforced-network-policy", false, "")
	fs.DurationVar(&o.probeTimeout, "probe-timeout", 3*time.Minute, "")
	fs.StringVar(&o.apiURL, "api-url", "", "")
	fs.StringVar(&o.joinURL, "join-url", "", "")
	fs.StringVar(&endpoints, "endpoints", "", "")
	fs.StringVar(&o.enrollURL, "enroll-url", "", "")
	fs.StringVar(&tokenFile, "enrollment-token-file", "", "")
	fs.StringVar(&refusedToken, "enrollment-token", "", "")
	fs.StringVar(&o.cellName, "cell-name", "", "")
	fs.StringVar(&o.ca, "ca", "new", "")
	fs.StringVar(&dpIssuer, "data-plane-issuer", "", "")
	fs.StringVar(&rootIssuer, "root-issuer", "", "")
	fs.StringVar(&caChainFile, "ca-chain-file", "", "")
	fs.StringVar(&o.keyStore, "key-store", "", "")
	fs.StringVar(&o.vaultAddr, "vault-addr", "", "")
	fs.StringVar(&o.vaultMount, "vault-transit-mount", "transit", "")
	fs.StringVar(&o.vaultKey, "vault-key", "", "")
	fs.StringVar(&o.vaultNamespace, "vault-namespace", "", "")
	fs.StringVar(&vaultTokenFile, "vault-token-file", "", "")
	fs.StringVar(&refusedVault, "vault-token", "", "")
	fs.StringVar(&vaultCAFile, "vault-ca-file", "", "")
	fs.StringVar(&identityFile, "identity-file", "", "")
	fs.StringVar(&o.kmsKey, "kms-key-arn", "", "")
	fs.StringVar(&o.awsRegion, "aws-region", "", "")
	fs.StringVar(&o.kmsRole, "kms-role-arn", "", "")
	fs.StringVar(&o.domain, "domain", "", "")
	fs.StringVar(&o.acmeDNSHost, "acme-dns-host", "", "")
	fs.StringVar(&o.gatewayService, "gateway-service", "", "")
	fs.StringVar(&zones, "zones", "", "")
	fs.StringVar(&o.labelZone, "label-zone", "", "")
	fs.StringVar(&labelNodes, "label-zone-nodes", "", "")
	fs.StringVar(&workerNodes, "worker-nodes", "", "")
	fs.BoolVar(&approval, "approve-node-setup", false, "")
	fs.BoolVar(&o.adoptNamespace, "adopt-namespace", false, "")
	fs.BoolVar(&o.allowSharedNodes, "allow-shared-nodes", false, "")
	fs.Int64Var(&o.workerCPU, "worker-cpu", 0, "")
	fs.StringVar(&workerMem, "worker-memory", "", "")
	fs.Int64Var(&o.workerHeadroom, "worker-headroom", 20, "")
	fs.Int64Var(&o.workerMinCPU, "worker-min-cpu", 2, "")
	fs.StringVar(&workerMinMem, "worker-min-memory", "4Gi", "")
	fs.StringVar(&o.certManagerFile, "cert-manager-manifest", "", "")
	fs.DurationVar(&o.enrollTimeout, "enroll-timeout", 30*time.Minute, "")
	fs.DurationVar(&o.edgeTimeout, "edge-timeout", 10*time.Minute, "")
	fs.StringVar(&enrollBy, "enroll-by", "", "")
	fs.StringVar(&finishBy, "finish-by", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "k8s", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "k8s", "unexpected argument %q", pos[0])
	}
	if configFile != "" {
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if err := k8sApplyConfig(fs, configFile, set); err != nil {
			return a.usageError(c, "k8s", "--config %s: %v", configFile, err)
		}
	}
	o.nodeSetup = approval
	usage := func(format string, args ...any) int { return a.usageError(c, "k8s", format, args...) }
	switch {
	case !managed:
		return usage("k8s install installs a managed cell only, for now: add --managed. For a cell that runs its own orchestrator, install the chart with helm (docs: kubernetes/production)")
	case refusedToken != "":
		return usage("--enrollment-token would put the token on the command line, where ps, your shell history and CI logs keep it: put it in a file and give --enrollment-token-file <file>, or - to read it from stdin")
	case refusedVault != "":
		return usage("--vault-token would put the token on the command line: give --vault-token-file <file>, or - to read it from stdin")
	case o.kubeContext == "" && !o.dryRun:
		return usage("--kube-context is required: name the cluster this installs into, as kubectl config get-contexts lists it, so a changed current context cannot send it elsewhere")
	case o.apiURL == "" || o.joinURL == "" || endpoints == "" || o.enrollURL == "":
		return usage("--api-url, --join-url, --endpoints and --enroll-url are required: Aerol gives them with the enrollment token")
	case !strings.HasPrefix(o.apiURL, "https://") || !strings.HasPrefix(o.joinURL, "https://") || !strings.HasPrefix(o.enrollURL, "https://"):
		return usage("--api-url, --join-url and --enroll-url must be https://")
	case o.domain != "" && o.acmeDNSHost == "":
		return usage("--domain needs --acme-dns-host, the acme-dns server for its certificate")
	case o.workerNamespace == o.namespace:
		return usage("--worker-namespace must not be --namespace: worker pods are privileged, and only their own namespace allows that")
	case o.enrollTimeout <= 0 || o.edgeTimeout <= 0 || o.probeTimeout <= 0:
		return usage("--enroll-timeout, --edge-timeout and --probe-timeout must be more than 0")
	}
	switch o.gatewayService {
	case "", "clusterip", "nodeport", "loadbalancer":
	default:
		return usage("--gateway-service must be clusterip, nodeport or loadbalancer")
	}
	if o.gatewayService == "loadbalancer" && o.domain == "" {
		a.note("aerolvm: warning: --gateway-service loadbalancer without --domain: the gateways serve the API in plain HTTP on the load balancer")
	}
	o.endpoints, o.zones = k8sCommaList(endpoints), k8sCommaList(zones)
	if o.labelZoneNodes, err = k8sSelector(labelNodes); err != nil {
		return usage("--label-zone-nodes: %v", err)
	}
	if o.workerNodes, err = k8sSelector(workerNodes); err != nil {
		return usage("--worker-nodes: %v", err)
	}
	if len(o.labelZoneNodes) > 0 && o.labelZone == "" {
		return usage("--label-zone-nodes needs --label-zone")
	}
	if workerMem != "" {
		if o.workerMemMiB, err = k8sQuantityMiB(workerMem); err != nil || o.workerMemMiB <= 0 {
			return usage("--worker-memory %q is not a memory size, such as 6Gi or 6144Mi", workerMem)
		}
	}
	if o.workerMinMemMiB, err = k8sQuantityMiB(workerMinMem); err != nil {
		return usage("--worker-min-memory %q is not a memory size, such as 4Gi", workerMinMem)
	}
	switch {
	case o.workerCPU < 0 || o.workerMinCPU < 1:
		return usage("--worker-cpu must be 1 or more, and --worker-min-cpu 1 or more")
	case o.workerHeadroom < 0 || o.workerHeadroom > 90:
		return usage("--worker-headroom is a per cent of each shared node left free, from 0 to 90")
	case o.workerCPU > 0 && o.workerCPU < o.workerMinCPU:
		return usage("--worker-cpu %d is under --worker-min-cpu %d", o.workerCPU, o.workerMinCPU)
	case o.workerMemMiB > 0 && o.workerMemMiB < o.workerMinMemMiB:
		return usage("--worker-memory %d MiB is under --worker-min-memory %d MiB", o.workerMemMiB, o.workerMinMemMiB)
	}
	if err := k8sCheckNames(map[string]string{"--namespace": o.namespace, "--worker-namespace": o.workerNamespace, "--release": o.release,
		"--cluster": o.cluster, "--cell-name": o.cellName}, k8sDNSLabel, "a Kubernetes name (lower case letters, digits and -, at most 63)"); err != nil {
		return usage("%v", err)
	}
	if err := k8sCheckNames(map[string]string{"--label-zone": o.labelZone}, k8sLabelValue, "a label value"); err != nil {
		return usage("%v", err)
	}
	if err := k8sCheckNames(map[string]string{"--domain": o.domain}, k8sDNSName, "a DNS name"); err != nil {
		return usage("%v", err)
	}
	for flag, sel := range map[string]map[string]string{"--label-zone-nodes": o.labelZoneNodes, "--worker-nodes": o.workerNodes} {
		if err := k8sSelectorOK(flag, sel); err != nil {
			return usage("%v", err)
		}
	}
	for _, ns := range []string{o.namespace, o.workerNamespace} {
		if k8sSystemNamespace(ns) {
			return usage("%s is a system namespace: the cell takes namespaces of its own", ns)
		}
	}
	if o.enrollBy, err = k8sUnixTime(enrollBy); err != nil {
		return usage("--enroll-by: %v", err)
	}
	if o.finishBy, err = k8sUnixTime(finishBy); err != nil {
		return usage("--finish-by: %v", err)
	}
	if o.enrollBy.IsZero() {
		o.enrollBy = o.finishBy
	}
	switch o.ca {
	case "new":
		if dpIssuer != "" || rootIssuer != "" || caChainFile != "" {
			return usage("--data-plane-issuer, --root-issuer and --ca-chain-file are for --ca existing")
		}
		if o.cellName == "" {
			o.cellName = o.release
		}
	case "existing":
		if o.dataPlaneIssuer, err = k8sParseIssuerRef(dpIssuer); err != nil {
			return usage("--data-plane-issuer: %v", err)
		}
		if o.rootIssuer, err = k8sParseIssuerRef(rootIssuer); err != nil {
			return usage("--root-issuer: %v", err)
		}
		if err := k8sCheckNames(map[string]string{"--data-plane-issuer": o.dataPlaneIssuer.name, "--root-issuer": o.rootIssuer.name}, k8sDNSSubdomain, "an issuer's name"); err != nil {
			return usage("%v", err)
		}
		if o.dataPlaneIssuer == o.rootIssuer {
			return usage("--data-plane-issuer and --root-issuer must differ: the root signs the orchestrator's sub-CA, and must not sign the gateways and workers too")
		}
		raw, err := os.ReadFile(caChainFile)
		if err != nil {
			return usage("--ca-chain-file: %v", err)
		}
		if o.caChain, err = k8sPEMCerts(raw); err != nil || len(o.caChain) < 2 {
			return usage("--ca-chain-file: want the data-plane CA's certificate, then your root's, as PEM (certificates only)")
		}
		for _, cert := range o.caChain {
			if !cert.IsCA {
				return usage("--ca-chain-file: %q is not a CA", cert.Subject.CommonName)
			}
		}
	default:
		return usage("--ca must be new or existing")
	}
	switch o.keyStore {
	case "vault", "openbao":
		if o.vaultAddr == "" || o.vaultKey == "" || vaultTokenFile == "" {
			return usage("--key-store %s needs --vault-addr, --vault-key and --vault-token-file", o.keyStore)
		}
		if !strings.HasPrefix(o.vaultAddr, "https://") {
			return usage("--vault-addr must be https://: the token and the ring's data key cross the network")
		}
		if tokenFile == "-" && vaultTokenFile == "-" {
			return usage("only one of --enrollment-token-file and --vault-token-file can read stdin")
		}
		if o.vaultToken, err = k8sReadSecretFile(a, vaultTokenFile); err != nil {
			return usage("--vault-token-file: %v", err)
		}
		if vaultCAFile != "" {
			if o.vaultCA, err = k8sReadVaultCA(vaultCAFile); err != nil {
				return usage("--vault-ca-file: %v", err)
			}
		}
	case "awskms":
		if vaultCAFile != "" {
			return usage("--vault-ca-file is for --key-store vault or openbao")
		}
		if o.kmsKey == "" || o.awsRegion == "" {
			return usage("--key-store awskms needs --kms-key-arn and --aws-region")
		}
		if o.kmsRole == "" {
			return usage("--key-store awskms needs --kms-role-arn: the IAM role (IRSA) the gateways and workers reach the key with. No AWS key ever goes in the cluster")
		}
	case "pkcs11":
		return usage("--key-store pkcs11 is not supported by the operator yet: use vault, openbao or awskms")
	case "file", "":
		return usage("--key-store is required: vault, openbao or awskms. A managed cell's data ring is always wrapped by a key store; a plain ring in a Secret is for a lab only")
	default:
		return usage("--key-store must be vault, openbao or awskms")
	}
	if identityFile != "" {
		if o.identityFile, o.identitySummary, err = k8sReadIdentityFile(identityFile); err != nil {
			return usage("--identity-file: %v", err)
		}
	}
	if tokenFile != "" {
		if o.token, err = k8sReadSecretFile(a, tokenFile); err != nil {
			return usage("--enrollment-token-file: %v", err)
		}
	}
	if o.workDir == "" {
		if o.workDir, err = os.MkdirTemp("", "aerolvm-install-"); err != nil {
			a.note("aerolvm: %v", err)
			return exitError
		}
		defer os.RemoveAll(o.workDir)
	} else if err := os.MkdirAll(o.workDir, 0o700); err != nil {
		a.note("aerolvm: --work-dir: %v", err)
		return exitError
	}
	env := k8sEnvFor(a, c, o.kubeContext)
	ctx, received, stop := a.notifySignals(ctx)
	defer stop()
	inst := &k8sInstaller{env: env, o: o, say: a.note, plan: a.stdout}
	err = inst.install(ctx)
	if sig := received(); sig != nil {
		a.note("aerolvm: k8s install stopped (%v); run it again to go on from where it stopped", sig)
		return signalExit(sig)
	}
	var w *errK8sWaiting
	switch {
	case errors.As(err, &w):
		a.note("aerolvm: %s", w.why)
		return exitIncomplete
	case err != nil:
		a.note("aerolvm: k8s install: %v", err)
		return exitError
	case o.dryRun:
		a.note("aerolvm: dry run: nothing was changed")
	default:
		a.note("aerolvm: the cell is installed and linked to Aerol. Sign in at one of your gateways (kubectl port-forward to the gateway Service, then aerolvm login there): your identity provider signs you in, and the gateway makes your API tokens (aerolvm token create). Then run aerolvm k8s verify --namespace %s --worker-namespace %s to probe the sandboxes' walls", o.namespace, o.workerNamespace)
	}
	return exitOK
}

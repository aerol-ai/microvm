package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// `aerolvm k8s preflight` checks a cluster before AerolVM is installed in
// it (plan Phase 6 item 5, task E34): what the chart needs from the
// cluster and what the values name. verify checks after the install; the
// two share the result type and the kubectl runner.
//
// It reads what to check from the chart itself, not from a copy of its
// rules: helm template renders the user's values, so every guard the
// chart has runs first, and the rows below read the rendered objects. The
// render is client-only, given the cluster's version and the API kinds it
// serves: helm template --validate would build the AerolCluster against
// the live API, which has no such kind until the chart installs its CRDs.
//
// Every row only reads. A Secret is read for its key names alone.

// k8sPreflightChart is the chart preflight renders when --chart is not
// given: the one the install docs name (docs kubernetes/*.mdx).
const k8sPreflightChart = "oci://ghcr.io/aerol-ai/charts/aerolvm"

// k8sInfo is a preflight row that states a fact and never fails the run:
// what pod mode leaves out, and what is not there yet.
const k8sInfo = "info"

// The preflight rows, each by the name it reports.
const (
	k8sPreVersion      = "Kubernetes 1.30 or later"
	k8sPreRender       = "the chart renders with these values"
	k8sPreCertManager  = "cert-manager serves its API and its webhook has a ready endpoint"
	k8sPreRuntimeClass = "each RuntimeClass pod mode names exists"
	k8sPreKeyStore     = "the data ring's Secrets have their keys"
	k8sPreSecrets      = "the remote cell's Secrets have their keys"
	k8sPreEdgeCert     = "the edge certificate's source"
	k8sPreDataPlaneCA  = "the data plane's issuer (cluster.externalCA) is Ready"
	k8sPreSubCA        = "the issuer that signs the orchestrator's sub-CA"
	k8sPreSubCAUse     = "only the operator gets a CA from the sub-CA issuer"
	k8sPreStorage      = "the servers' StorageClass binds in the pod's zone"
	k8sPreRegistry     = "an artifact registry for snapshots"
	k8sPrePodMode      = "what pod mode leaves out"
)

// k8sMinMinor is the oldest Kubernetes 1.x AerolVM runs on: pods prove who
// they are with a ServiceAccount token that carries the node's name, and
// pod mode's admission policy is a ValidatingAdmissionPolicy (docs
// kubernetes/production.mdx, "Before you start").
const k8sMinMinor = 30

// k8sEdgeCertWarnLeft: a certificate you bring that runs out within this
// is a warning before the install; verify fails it at 14 days.
const k8sEdgeCertWarnLeft = 30 * 24 * time.Hour

// aws-privateca-issuer signs a CA request with this template when the
// issuer names none (pkg/aws/pca.go, buildTemplateArn). It takes only the
// subject and names from the request and sets no extended key usage, so
// the sub-CA may be used for anything, wider than the one it renews
// (AWS's template definitions); the _CSRPassthrough templates keep the
// request's extended key usage.
const (
	k8sPCADefaultTemplate = "SubordinateCACertificate_PathLen0/V1"
	k8sPCAPassthrough     = "SubordinateCACertificate_PathLen0_CSRPassthrough/V1"
)

var k8sPCAPathLen = regexp.MustCompile(`SubordinateCACertificate_PathLen(\d)`)

// k8sSecretKeysTemplate prints a Secret's key names and nothing else.
// kubectl receives the whole Secret; no value reaches this process.
const k8sSecretKeysTemplate = `go-template={{range $k, $v := .data}}{{$k}}{{"\n"}}{{end}}`

type k8sPreflightOptions struct {
	namespace, release string
	chart, version     string
	values             []string
	// rootCA is --root-ca, the certificate of the CA that signs the sub-CA
	// (your root, or the intermediate under it that the issuer signs
	// with): it settles the sub-CA's path length. Nil when not given.
	rootCA *x509.Certificate
	// The probe pods (k8s_probe.go): noProbes is --no-probes; probeNS is
	// their namespace, made fresh for each run; probeTimeout is how long
	// they get, --probe-timeout.
	noProbes     bool
	probeNS      string
	probeTimeout time.Duration
	// acceptUnenforcedNP is --accept-unenforced-network-policy: a network
	// plugin that does not enforce NetworkPolicy warns, and is no failure.
	acceptUnenforcedNP bool
	// probeNSAsked is set once the probe namespace's create starts, so
	// the second Ctrl-C names it only when it may be there. Nil: not told.
	probeNSAsked *atomic.Bool
}

// k8sRendered is what the rows read from the rendered chart.
type k8sRendered struct {
	objects int
	// cluster is the AerolCluster's spec, nil in single mode.
	cluster     map[string]any
	clusterAnn  map[string]any
	certManager bool // the chart makes a cert-manager.io object
	// edgeIssuer is the edge Certificate's issuerRef, nil when the chart
	// makes none (no edge, or a certificate you bring).
	edgeIssuer map[string]any
	// chartIssuers are the issuers the chart makes, as "Kind/name".
	chartIssuers map[string]bool
	operatorSA   string
	// podClasses are the RuntimeClasses pod mode names; podMode is set
	// when the workers run pod mode at all.
	podClasses []string
	podMode    bool
	// workerTemplate is the worker pod template (ConfigMap key worker),
	// workerNS the operator's --worker-namespace, operatorPlace the
	// operator's own placement, and namespaces the labels of each
	// Namespace the chart makes: what the probe pods copy (k8s_probe.go).
	workerTemplate map[string]any
	workerNS       string
	operatorPlace  k8sPlace
	// proxyEnv is a remote cell's proxy (cluster.orchestrator.remote.
	// proxy): the HTTPS_PROXY and NO_PROXY entries the chart gives the
	// operator, the gateways and the workers alike. Each probe that dials
	// out gets them, so it dials as they will (#2128).
	proxyEnv   []any
	namespaces map[string]map[string]any
	// workerEgress is the chart's egress NetworkPolicy for the worker
	// pods, nil when it makes none (networkPolicy.enabled false, pod mode).
	workerEgress *k8sEgress
}

func (r *k8sRendered) remote() map[string]any {
	m, _ := k8sDig(r.cluster, "orchestrator", "remote").(map[string]any)
	return m
}

func (r *k8sRendered) shape() string {
	var s string
	switch {
	case r.cluster == nil:
		s = "single mode"
	case r.remote() != nil:
		s = "cluster mode, remote cell"
	case k8sDig(r.cluster, "orchestrator", "controlOnly") != nil:
		s = "cluster mode, orchestrator only"
	default:
		s = "cluster mode"
	}
	if r.podMode {
		s += ", pod mode"
	}
	return s
}

func k8sDig(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func k8sDigStr(v any, keys ...string) string {
	s, _ := k8sDig(v, keys...).(string)
	return s
}

// k8sParseRendered reads helm template's output. The worker's pod
// template in cluster mode is a YAML string in a ConfigMap, so ConfigMap
// values are read as YAML too when they parse.
func k8sParseRendered(raw []byte) (*k8sRendered, error) {
	r := &k8sRendered{chartIssuers: map[string]bool{}, namespaces: map[string]map[string]any{}}
	classes := map[string]bool{}
	workers := map[string]string{}
	var templates string
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("helm template output: %w", err)
		}
		if doc == nil {
			continue
		}
		r.objects++
		kind, name := k8sDigStr(doc, "kind"), k8sDigStr(doc, "metadata", "name")
		if strings.HasPrefix(k8sDigStr(doc, "apiVersion"), "cert-manager.io/") {
			r.certManager = true
		}
		switch kind {
		case "AerolCluster":
			r.cluster, _ = doc["spec"].(map[string]any)
			if r.cluster == nil {
				r.cluster = map[string]any{}
			}
			r.clusterAnn, _ = k8sDig(doc, "metadata", "annotations").(map[string]any)
		case "Certificate":
			if strings.HasSuffix(name, "-edge") {
				r.edgeIssuer, _ = k8sDig(doc, "spec", "issuerRef").(map[string]any)
			}
		case "Issuer", "ClusterIssuer":
			r.chartIssuers[kind+"/"+name] = true
		case "Deployment":
			if k8sDigStr(doc, "metadata", "labels", k8sComponent) == "operator" {
				r.operatorSA = k8sDigStr(doc, "spec", "template", "spec", "serviceAccountName")
				r.operatorPlace = k8sPlaceOf(k8sDig(doc, "spec", "template", "spec"))
				cs, _ := k8sDig(doc, "spec", "template", "spec", "containers").([]any)
				for _, c := range cs {
					env, _ := k8sDig(c, "env").([]any)
					for _, e := range env {
						if n := k8sDigStr(e, "name"); n == "HTTPS_PROXY" || n == "NO_PROXY" {
							r.proxyEnv = append(r.proxyEnv, e)
						}
					}
					args, _ := k8sDig(c, "args").([]any)
					for _, a := range args {
						s, _ := a.(string)
						if v, ok := strings.CutPrefix(s, "--worker-namespace="); ok {
							r.workerNS = v
						}
						if v, ok := strings.CutPrefix(s, "--pod-templates="); ok {
							templates = v
						}
					}
				}
			}
		case "Namespace":
			r.namespaces[name], _ = k8sDig(doc, "metadata", "labels").(map[string]any)
		case "NetworkPolicy":
			if e := k8sWorkerEgress(doc); e != nil {
				r.workerEgress = e
			}
		case "ConfigMap":
			data, _ := doc["data"].(map[string]any)
			for _, v := range data {
				s, _ := v.(string)
				var inner any
				if yaml.Unmarshal([]byte(s), &inner) == nil {
					r.podMode = k8sRuntimeClassEnv(inner, classes) || r.podMode
				}
			}
			if s, _ := data["worker"].(string); s != "" {
				workers[name] = s
			}
		}
		r.podMode = k8sRuntimeClassEnv(doc, classes) || r.podMode
	}
	r.podClasses = slices.Sorted(maps.Keys(classes))
	if s := workers[templates]; s != "" {
		if yaml.Unmarshal([]byte(s), &r.workerTemplate) != nil {
			r.workerTemplate = nil
		}
	}
	return r, nil
}

// k8sRuntimeClassEnv finds SB_KUBEPOD_RUNTIME_CLASSES ("rt=class,...")
// anywhere in v, adds each class to classes, and says whether it found it.
func k8sRuntimeClassEnv(v any, classes map[string]bool) bool {
	found := false
	switch t := v.(type) {
	case map[string]any:
		if t["name"] == "SB_KUBEPOD_RUNTIME_CLASSES" {
			found = true
			value, _ := t["value"].(string)
			for _, pair := range strings.Split(value, ",") {
				if _, class, ok := strings.Cut(pair, "="); ok && class != "" {
					classes[class] = true
				}
			}
		}
		for _, x := range t {
			found = k8sRuntimeClassEnv(x, classes) || found
		}
	case []any:
		for _, x := range t {
			found = k8sRuntimeClassEnv(x, classes) || found
		}
	}
	return found
}

func k8sPreflight(ctx context.Context, env k8sEnv, o k8sPreflightOptions) []k8sCheck {
	gitVersion, version := k8sPreflightVersion(ctx, env)
	kinds, kindsErr := k8sAPIKinds(ctx, env)
	r, render := k8sPreflightRender(ctx, env, o, gitVersion, kinds, kindsErr)
	checks := []k8sCheck{version, render}
	if r == nil {
		return checks
	}
	if r.cluster != nil || r.certManager {
		checks = append(checks, k8sPreflightCertManager(ctx, env, kinds, kindsErr))
	}
	if r.podMode {
		checks = append(checks, k8sPreflightRuntimeClasses(ctx, env, r.podClasses))
	}
	remote := r.remote()
	if ring, _ := k8sDig(remote, "dataRing").(map[string]any); ring != nil {
		checks = append(checks, k8sPreflightKeyStore(ctx, env, o.namespace, ring))
	}
	if remote != nil {
		checks = append(checks, k8sPreflightRemoteSecrets(ctx, env, o.namespace, remote, k8sDataPlanePins(r)))
	}
	if c, ok := k8sPreflightEdge(ctx, env, o, r); ok {
		checks = append(checks, c)
	}
	cas := newK8sCAReader(ctx, env, o.namespace)
	if ref, _ := k8sDig(r.cluster, "security", "externalCA", "issuerRef").(map[string]any); ref != nil {
		checks = append(checks, k8sPreflightDataPlaneCA(ctx, env, o.namespace, ref, cas))
	}
	if remote != nil {
		checks = append(checks, k8sPreflightSubCA(ctx, env, o, r, remote, cas)...)
	}
	if c, ok := k8sPreflightStorage(ctx, env, r); ok {
		checks = append(checks, c)
	}
	if r.cluster != nil {
		// Every pod is pinned to its zone, and a worker pod asks for nearly
		// its whole machine: a cluster not built for AerolVM most often
		// fails one of these (k8s_nodes.go).
		nodes, nodesErr := k8sReadNodes(ctx, env)
		if zones := k8sRenderedZones(r); len(zones) > 0 {
			checks = append(checks, k8sPreflightZones(nodes, nodesErr, zones))
		}
		if !r.podMode {
			// What the DaemonSets ask on each node; without it, the room is
			// the allocatable alone.
			pods, _ := k8sReadPods(ctx, env, "")
			checks = append(checks, k8sPreflightWorkerMemory(nodes, nodesErr, k8sRenderedPools(r), k8sDaemonSetUse(pods))...)
		}
	}
	if r.cluster != nil {
		checks = append(checks, k8sCheck{Name: k8sPreRegistry, Result: k8sInfo,
			Detail: "none yet: a snapshot stays on the worker that made it, and an HA sandbox starts again from its image"})
	}
	if r.podMode {
		detail := "no sandbox links or previews, as the edge does not run in pod mode: reach the API through your own ingress"
		if r.cluster != nil {
			detail += ". A sandbox with failover.policy recreate ends when its worker cannot reach the orchestrator for longer than its lease (60 s on a remote cell), and starts again from its image once it can; a sandbox with no policy keeps running"
		}
		checks = append(checks, k8sCheck{Name: k8sPrePodMode, Result: k8sInfo, Detail: detail})
	}
	if r.cluster != nil && !r.podMode && o.noProbes {
		checks = append(checks, k8sCheck{Name: k8sRuleNetpol, Result: k8sSkip,
			Detail: "not checked: --no-probes. The chart's NetworkPolicies need a network plugin that enforces them"})
	}
	return append(checks, k8sPreflightProbes(ctx, env, o, r)...)
}

// k8sPreflightVersion is the server's version, as helm's --kube-version
// takes it, and the row that checks it.
func k8sPreflightVersion(ctx context.Context, env k8sEnv) (string, k8sCheck) {
	const name = k8sPreVersion
	raw, err := env.kubectl(ctx, "version", "-o", "json")
	if err != nil {
		return "", k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	var v struct {
		Server *struct{ Major, Minor, GitVersion string } `json:"serverVersion"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.Server == nil {
		return "", k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl version shows no server: check that your kubeconfig reaches the cluster"}
	}
	// A managed cluster may say "30+".
	major, _ := strconv.Atoi(strings.TrimRight(v.Server.Major, "+"))
	minor, _ := strconv.Atoi(strings.TrimRight(v.Server.Minor, "+"))
	if major < 1 || major == 1 && minor < k8sMinMinor {
		return v.Server.GitVersion, k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf(
			"Kubernetes %d.%d (%s); AerolVM needs 1.%d or later: pods prove who they are with a ServiceAccount token that carries the node's name, and pod mode needs ValidatingAdmissionPolicy. Upgrade the control plane",
			major, minor, v.Server.GitVersion, k8sMinMinor)}
	}
	return v.Server.GitVersion, k8sCheck{Name: name, Result: k8sPass, Detail: v.Server.GitVersion}
}

// k8sAPIKinds is every "group/version" and "group/version/Kind" the
// cluster serves, as helm's --api-versions takes them. The chart's live
// guards ask for a kind (_podmode.tpl), which helm template alone never
// has. Each line of `kubectl api-resources` ends with APIVERSION,
// NAMESPACED and KIND; SHORTNAMES may be empty.
func k8sAPIKinds(ctx context.Context, env k8sEnv) ([]string, error) {
	raw, err := env.kubectl(ctx, "api-resources", "--no-headers")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		gv, kind := f[len(f)-3], f[len(f)-1]
		seen[gv], seen[gv+"/"+kind] = true, true
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

func k8sPreflightRender(ctx context.Context, env k8sEnv, o k8sPreflightOptions, gitVersion string, kinds []string, kindsErr error) (*k8sRendered, k8sCheck) {
	const name = k8sPreRender
	args := []string{"template", o.release, o.chart, "--namespace", o.namespace}
	if o.version != "" {
		args = append(args, "--version", o.version)
	}
	for _, f := range o.values {
		args = append(args, "-f", f)
	}
	if gitVersion != "" {
		args = append(args, "--kube-version", gitVersion)
	}
	if len(kinds) > 0 {
		args = append(args, "--api-versions", strings.Join(kinds, ","))
	}
	raw, err := env.helm(ctx, args...)
	if err != nil {
		return nil, k8sCheck{Name: name, Result: k8sFail, Detail: k8sChartMessage(err)}
	}
	r, err := k8sParseRendered(raw)
	if err != nil {
		return nil, k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	detail := fmt.Sprintf("%d objects; %s", r.objects, r.shape())
	if kindsErr != nil {
		return r, k8sCheck{Name: name, Result: k8sWarn, Detail: detail + "; the chart's checks against the API the cluster serves did not run: " + kindsErr.Error()}
	}
	return r, k8sCheck{Name: name, Result: k8sPass, Detail: detail}
}

// k8sChartMessage is a chart guard's own words when a `fail` stopped the
// render ("execution error at (aerolvm/templates/x.yaml:1:2): <words>"),
// else the whole error.
func k8sChartMessage(err error) string {
	s := err.Error()
	if i := strings.Index(s, "execution error at ("); i >= 0 {
		if j := strings.Index(s[i:], "): "); j >= 0 {
			return strings.TrimSpace(s[i+j+3:])
		}
	}
	return s
}

// k8sPreflightCertManager: cluster mode always needs cert-manager (the
// operator's webhook certificate comes from it), and so does any install
// whose chart makes a cert-manager object. It checks what an install
// would hit: the kinds are served, and the webhook that admits them has a
// ready endpoint. A dry-run create would prove the same with create
// rights; this needs only read rights.
func k8sPreflightCertManager(ctx context.Context, env k8sEnv, kinds []string, kindsErr error) k8sCheck {
	const name = k8sPreCertManager
	if kindsErr != nil {
		return k8sCheck{Name: name, Result: k8sWarn, Detail: "could not list the API the cluster serves: " + kindsErr.Error()}
	}
	var missing []string
	for _, k := range []string{"Certificate", "CertificateRequest", "Issuer", "ClusterIssuer"} {
		if !slices.Contains(kinds, "cert-manager.io/v1/"+k) {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: "cert-manager is not installed: the API has no cert-manager.io/v1 " + strings.Join(missing, ", ") + ". Install cert-manager first"}
	}
	raw, err := env.kubectl(ctx, "get", "validatingwebhookconfigurations", "-o", "json")
	if err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	type rule struct {
		APIGroups []string `json:"apiGroups"`
	}
	var hooks struct {
		Items []struct {
			Webhooks []struct {
				ClientConfig struct {
					Service *struct{ Namespace, Name string } `json:"service"`
				} `json:"clientConfig"`
				Rules []rule `json:"rules"`
			} `json:"webhooks"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &hooks); err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl output: " + err.Error()}
	}
	certManager := func(r rule) bool { return slices.Contains(r.APIGroups, "cert-manager.io") }
	var svcNS, svcName string
	for _, item := range hooks.Items {
		for _, h := range item.Webhooks {
			if h.ClientConfig.Service != nil && slices.ContainsFunc(h.Rules, certManager) {
				svcNS, svcName = h.ClientConfig.Service.Namespace, h.ClientConfig.Service.Name
			}
		}
	}
	if svcName == "" {
		return k8sCheck{Name: name, Result: k8sFail, Detail: "no validating webhook admits cert-manager.io objects: cert-manager's webhook is not installed"}
	}
	raw, err = env.kubectl(ctx, "get", "endpointslices", "-n", svcNS, "-l", "kubernetes.io/service-name="+svcName, "-o", "json")
	if err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	var eps struct {
		Items []struct {
			Endpoints []struct {
				Conditions struct {
					Ready *bool `json:"ready"`
				} `json:"conditions"`
			} `json:"endpoints"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &eps); err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl output: " + err.Error()}
	}
	ready := 0
	for _, s := range eps.Items {
		for _, e := range s.Endpoints {
			// An endpoint with no ready condition counts as ready (the
			// EndpointSlice API).
			if e.Conditions.Ready == nil || *e.Conditions.Ready {
				ready++
			}
		}
	}
	if ready == 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("cert-manager's webhook Service %s/%s has no ready endpoint, so every cert-manager object the install makes is refused: check the cert-manager webhook pods", svcNS, svcName)}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("webhook %s/%s, %d ready endpoint(s)", svcNS, svcName, ready)}
}

func k8sPreflightRuntimeClasses(ctx context.Context, env k8sEnv, classes []string) k8sCheck {
	const name = k8sPreRuntimeClass
	var bad []string
	for _, c := range classes {
		if _, err := env.kubectl(ctx, "get", "runtimeclass", c, "-o", "name"); err != nil {
			if k8sNotFound(err) {
				bad = append(bad, "RuntimeClass "+c+" not found")
			} else {
				bad = append(bad, "RuntimeClass "+c+": "+err.Error())
			}
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ") + ": install its handler (gVisor, Kata) on the nodes and make the RuntimeClass, or change podMode.runtimeClasses"}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: "RuntimeClass " + strings.Join(classes, ", ")}
}

func k8sNotFound(err error) bool {
	return strings.Contains(err.Error(), "NotFound") || strings.Contains(err.Error(), "not found")
}

// k8sSecretKeys is a Secret's key names (k8sSecretKeysTemplate).
func k8sSecretKeys(ctx context.Context, env k8sEnv, ns, name string) (map[string]bool, error) {
	raw, err := env.kubectl(ctx, "get", "secret", name, "-n", ns, "-o", k8sSecretKeysTemplate)
	if err != nil {
		if k8sNotFound(err) {
			return nil, fmt.Errorf("secret %s/%s not found: make it before you install", ns, name)
		}
		return nil, fmt.Errorf("secret %s/%s: %w", ns, name, err)
	}
	keys := map[string]bool{}
	for _, k := range strings.Fields(string(raw)) {
		keys[k] = true
	}
	return keys, nil
}

// k8sSecretNeeds says what the Secret lacks of want, or "".
func k8sSecretNeeds(ctx context.Context, env k8sEnv, ns, name string, want ...string) string {
	keys, err := k8sSecretKeys(ctx, env, ns, name)
	if err != nil {
		return err.Error()
	}
	var missing []string
	for _, k := range want {
		if !keys[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Sprintf("secret %s/%s has no key %s", ns, name, strings.Join(missing, ", "))
	}
	return ""
}

// k8sPreflightKeyStore checks the data ring's Secrets by their key names.
// The operator is the gate (keyStoreSettings and refusedSetting in
// operator/internal/controller/data_ring.go, another Go module): it reads
// the values too, at install. This says the same before it.
func k8sPreflightKeyStore(ctx context.Context, env k8sEnv, ns string, ring map[string]any) k8sCheck {
	const name = k8sPreKeyStore
	provider := cmp.Or(k8sDigStr(ring, "provider"), "awskms")
	wrapped, store := k8sDigStr(ring, "wrappedKeySecret", "name"), k8sDigStr(ring, "keyStoreSecret", "name")
	vaultToken := k8sDigStr(ring, "vaultTokenSecret", "name")
	var bad []string
	if why := k8sSecretNeeds(ctx, env, ns, wrapped, "wrapped"); why != "" {
		bad = append(bad, why+" (run `sandboxd key wrap --generate --seed` and put its file there)")
	}
	keys, err := k8sSecretKeys(ctx, env, ns, store)
	if err != nil {
		bad = append(bad, err.Error())
	} else {
		want := []string{"SB_SECRET_PROVIDER"}
		switch provider {
		case "awskms":
			want = append(want, "SB_SECRET_AWS_KMS_KEY_ID")
		case "vault":
			want = append(want, "SB_SECRET_VAULT_ADDR")
		}
		for _, k := range want {
			if !keys[k] {
				bad = append(bad, fmt.Sprintf("secret %s/%s has no %s (provider %s)", ns, store, k, provider))
			}
		}
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			if why := k8sRefusedSetting(k, vaultToken != ""); why != "" {
				bad = append(bad, fmt.Sprintf("secret %s/%s has %s: %s", ns, store, k, why))
			}
		}
	}
	if vaultToken != "" {
		if why := k8sSecretNeeds(ctx, env, ns, vaultToken, "token"); why != "" {
			bad = append(bad, why)
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("provider %s; %s and %s have their keys", provider, wrapped, store)}
}

// k8sRefusedSetting is the operator's refusedSetting, by key name alone.
func k8sRefusedSetting(k string, vaultTokenSecret bool) string {
	switch {
	case k == "AWS_ACCESS_KEY_ID" || k == "AWS_SECRET_ACCESS_KEY" || k == "AWS_SESSION_TOKEN":
		return "a credential, which the operator refuses: the nodes' service account (IRSA) brings AWS credentials"
	case strings.HasPrefix(k, "SB_SECRET_PKCS11_"):
		return "pkcs11 is not supported on a remote cell yet; use awskms or vault"
	case k == "SB_SECRET_VAULT_TOKEN_FILE" && vaultTokenSecret:
		return "the operator sets it for dataRing.vaultTokenSecret; set one or the other"
	case strings.HasPrefix(k, "SB_SECRET_") || strings.HasPrefix(k, "AWS_"):
		return ""
	}
	return "only SB_SECRET_* and AWS_* settings go here, never a credential (a Vault token goes in dataRing.vaultTokenSecret)"
}

func k8sPreflightRemoteSecrets(ctx context.Context, env k8sEnv, ns string, remote map[string]any, pins []string) k8sCheck {
	const name = k8sPreSecrets
	var bad, ok []string
	if token := k8sDigStr(remote, "enrollmentTokenSecret", "name"); token != "" {
		// A cell installed from Aerol's console trades a one-time token
		// for its credential (operator enroll.go), and gets the root of
		// its sign-back from dataPlaneCASecret.
		if why := k8sSecretNeeds(ctx, env, ns, token, "token"); why != "" {
			bad = append(bad, why+" (the one-time enrollment token from Aerol's console)")
		} else {
			ok = append(ok, token)
		}
		dp := k8sDigStr(remote, "dataPlaneCASecret", "name")
		if why := k8sDataPlaneCASecret(ctx, env, ns, dp, pins); why != "" {
			bad = append(bad, why)
		} else {
			ok = append(ok, dp)
		}
	} else {
		enrollment := k8sDigStr(remote, "enrollmentSecret", "name")
		if why := k8sSecretNeeds(ctx, env, ns, enrollment, "token"); why != "" {
			bad = append(bad, why+" (an API token made on the orchestrator: aerolvm token create --role enrollment)")
		} else {
			ok = append(ok, enrollment)
		}
	}
	if bundle := k8sDigStr(remote, "caBundleSecret", "name"); bundle != "" {
		if why := k8sSecretNeeds(ctx, env, ns, bundle, "ca.crt"); why != "" {
			bad = append(bad, why)
		} else {
			ok = append(ok, bundle)
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(ok, ", ")}
}

// k8sDataPlanePins is the render's security.externalCA.rolePins.dataPlane.
func k8sDataPlanePins(r *k8sRendered) []string {
	var out []string
	list, _ := k8sDig(r.cluster, "security", "externalCA", "rolePins", "dataPlane").([]any)
	for _, v := range list {
		if s, _ := v.(string); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// k8sDataPlaneCASecret checks orchestrator.remote.dataPlaneCASecret as the
// operator reads it before the sign-back (enroll.go dataPlaneCAs): key
// ca.crt holds the data-plane CA first, on rolePins.dataPlane, and the
// root last. ca.crt holds only certificates, which are public. "" is
// fine.
func k8sDataPlaneCASecret(ctx context.Context, env k8sEnv, ns, name string, pins []string) string {
	where := "Secret " + name + " (orchestrator.remote.dataPlaneCASecret)"
	raw, err := env.kubectl(ctx, "get", "secret", name, "-n", ns, "-o", `jsonpath={.data.ca\.crt}`)
	switch {
	case err != nil && k8sNotFound(err):
		return where + " is missing"
	case err != nil:
		return "cannot read " + where + ": " + err.Error()
	}
	pemData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return where + ", key ca.crt: " + err.Error()
	}
	if len(pemData) == 0 {
		return where + " has no key ca.crt"
	}
	certs, err := subcawire.ParseChain(string(pemData))
	if err != nil {
		return where + ", key ca.crt: " + err.Error()
	}
	if len(certs) < 2 {
		return fmt.Sprintf("%s, key ca.crt, holds %d certificate; it needs your data-plane CA first and your root last", where, len(certs))
	}
	if pin := subcawire.KeyHash(certs[0].RawSubjectPublicKeyInfo); !slices.Contains(pins, pin) {
		return fmt.Sprintf("the first certificate in %s (%q, %s) is not on security.externalCA.rolePins.dataPlane: put your data-plane CA first, and its pin on that list", where, certs[0].Subject.String(), pin)
	}
	root := certs[len(certs)-1]
	if !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return fmt.Sprintf("the last certificate in %s (%q) is not a root (it is not self-signed): put your root last", where, root.Subject.String())
	}
	for _, c := range certs {
		if k8sHasNameLimits(c) {
			return fmt.Sprintf("%q in %s carries name limits: %s", c.Subject.String(), where, k8sNameLimitsWhy)
		}
	}
	return ""
}

// oidNameConstraints is the name constraints extension (RFC 5280 4.2.1.10).
var oidNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// k8sHasNameLimits reports a certificate with a name constraints
// extension, read by its OID so one Go could not parse still counts.
func k8sHasNameLimits(c *x509.Certificate) bool {
	return slices.ContainsFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidNameConstraints) })
}

// k8sNameLimitsWhy is why a CA in a node's chain must carry no name
// limits: Go checks a certificate's URI names against every limit above
// it, and refuses a URI with no host part, which a node's node:<id> name
// is. Every node would refuse every other. The role pins do the work
// name limits would.
const k8sNameLimitsWhy = "Go refuses every certificate under a CA with name limits whose names include a node:<id> URI, so every node would refuse every other. Use a CA without name limits: the role pins (security.externalCA.rolePins) say which CA may sign which role"

// k8sCAChain is what a CA issuer's Secret holds: its certificates (its
// own CA and those above it, k8sCAAncestry), the
// Secret as "Secret ns/name", and err when they could not be read. ok is
// false for an issuer that is not a cert-manager CA issuer.
type k8sCAChain struct {
	certs []*x509.Certificate
	where string
	ok    bool
	err   error
}

// k8sCAReader reads the certificates of cert-manager CA issuers (spec.ca):
// tls.crt and ca.crt of each one's Secret, never its key. A ClusterIssuer's
// Secret is in cert-manager's cluster resource namespace
// (k8sCertManagerClusterNS), an Issuer's in its own. It reads each chain
// once: the data-plane row and the sub-CA row share one.
type k8sCAReader struct {
	ctx       context.Context
	env       k8sEnv
	releaseNS string
	clusterNS *string
	nsErr     error
	chains    map[string]k8sCAChain
}

func newK8sCAReader(ctx context.Context, env k8sEnv, releaseNS string) *k8sCAReader {
	return &k8sCAReader{ctx: ctx, env: env, releaseNS: releaseNS, chains: map[string]k8sCAChain{}}
}

// secretOf is the namespace and name of a CA issuer's Secret; secret is
// "" for an issuer that is not a CA issuer.
func (r *k8sCAReader) secretOf(kind string, spec map[string]any) (ns, secret string, err error) {
	secret = k8sDigStr(spec, "ca", "secretName")
	if (kind != "Issuer" && kind != "ClusterIssuer") || secret == "" {
		return "", "", nil
	}
	if kind == "Issuer" {
		return r.releaseNS, secret, nil
	}
	if r.clusterNS == nil {
		ns, err := k8sCertManagerClusterNS(r.ctx, r.env)
		r.clusterNS, r.nsErr = &ns, err
	}
	return *r.clusterNS, secret, r.nsErr
}

func (r *k8sCAReader) chain(kind, name string, spec map[string]any) k8sCAChain {
	if ch, ok := r.chains[kind+"/"+name]; ok {
		return ch
	}
	ch := r.read(kind, spec)
	r.chains[kind+"/"+name] = ch
	return ch
}

func (r *k8sCAReader) read(kind string, spec map[string]any) k8sCAChain {
	ns, secret, err := r.secretOf(kind, spec)
	switch {
	case secret == "":
		return k8sCAChain{}
	case err != nil:
		return k8sCAChain{where: "Secret " + secret + " in cert-manager's cluster resource namespace", ok: true, err: err}
	}
	ch := k8sCAChain{where: "Secret " + ns + "/" + secret, ok: true}
	for _, key := range []string{`tls\.crt`, `ca\.crt`} {
		raw, err := r.env.kubectl(r.ctx, "get", "secret", secret, "-n", ns, "-o", "jsonpath={.data."+key+"}")
		if err != nil {
			ch.err = err
			return ch
		}
		pemData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			ch.err = err
			return ch
		}
		if len(pemData) == 0 {
			continue
		}
		got, err := subcawire.ParseChain(string(pemData))
		if err != nil {
			ch.err = err
			return ch
		}
		ch.certs = append(ch.certs, got...)
	}
	ch.certs = k8sCAAncestry(ch.certs)
	return ch
}

// k8sCAAncestry is certs[0], a CA issuer's own CA, and every CA in certs
// above it: one whose subject is the issuer of a CA already in, and whose
// key verifies that CA's signature. ca.crt may be a trust bundle, and a
// CA in it that signs none of these is in no chain a node's verifier
// builds, so its name limits or its pin are no finding. Every CA that
// signs one counts, so both parents of a cross-signed CA do.
func k8sCAAncestry(certs []*x509.Certificate) []*x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	in := func(c *x509.Certificate, list []*x509.Certificate) bool {
		return slices.ContainsFunc(list, func(o *x509.Certificate) bool { return bytes.Equal(o.Raw, c.Raw) })
	}
	out := []*x509.Certificate{certs[0]}
	for i := 0; i < len(out); i++ {
		for _, c := range certs {
			if !in(c, out) && bytes.Equal(out[i].RawIssuer, c.RawSubject) && out[i].CheckSignatureFrom(c) == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

// k8sCANameLimits checks a CA issuer's chain for name limits: a fail row
// for one that has them, a warn row when its certificates cannot be
// read, and nil when they have none or the issuer is not a CA issuer.
func k8sCANameLimits(row, who string, ch k8sCAChain) *k8sCheck {
	switch {
	case !ch.ok:
		return nil
	case ch.err != nil:
		return &k8sCheck{Name: row, Result: k8sWarn, Detail: fmt.Sprintf("%s: cannot read its CA's certificates (%s): %v. Check that no CA in its chain carries name limits: %s", who, ch.where, ch.err, k8sNameLimitsWhy)}
	}
	for _, c := range ch.certs {
		if k8sHasNameLimits(c) {
			return &k8sCheck{Name: row, Result: k8sFail, Detail: fmt.Sprintf("%s: %q in its chain (%s) carries name limits. %s", who, c.Subject.String(), ch.where, k8sNameLimitsWhy)}
		}
	}
	return nil
}

// k8sIssuerResource is the resource kubectl reads an issuer kind as,
// named by its group so that another group's Issuer kind is not taken.
func k8sIssuerResource(kind string) string {
	r := strings.ToLower(kind) + "s"
	switch {
	case kind == "Issuer" || kind == "ClusterIssuer":
		return r + ".cert-manager.io"
	case strings.HasPrefix(kind, "AWSPCA"):
		return r + ".awspca.cert-manager.io"
	}
	return strings.ToLower(kind)
}

// k8sGetIssuer reads an issuer: its spec, and why it cannot sign now ("",
// when it is Ready). A kind with "ClusterIssuer" in its name is cluster
// wide; any other is read in ns.
func k8sGetIssuer(ctx context.Context, env k8sEnv, ns, kind, name string) (map[string]any, string) {
	args := []string{"get", k8sIssuerResource(kind), name, "-o", "json"}
	if !strings.Contains(kind, "ClusterIssuer") {
		args = append(args, "-n", ns)
	}
	raw, err := env.kubectl(ctx, args...)
	if err != nil {
		if k8sNotFound(err) {
			return nil, fmt.Sprintf("%s %s not found", kind, name)
		}
		return nil, err.Error()
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, "kubectl output: " + err.Error()
	}
	spec, _ := obj["spec"].(map[string]any)
	conds, _ := k8sDig(obj, "status", "conditions").([]any)
	for _, c := range conds {
		if k8sDigStr(c, "type") == "Ready" {
			if k8sDigStr(c, "status") == "True" {
				return spec, ""
			}
			return spec, fmt.Sprintf("%s %s is not Ready: %s", kind, name, cmp.Or(k8sDigStr(c, "message"), k8sDigStr(c, "reason")))
		}
	}
	return spec, fmt.Sprintf("%s %s is not Ready: it has no Ready condition yet", kind, name)
}

// k8sPreflightEdge checks where the edge certificate comes from, when the
// install has an edge: an issuer of yours, the chart's own acme-dns
// Issuer (its login Secret), or a Secret you bring.
func k8sPreflightEdge(ctx context.Context, env k8sEnv, o k8sPreflightOptions, r *k8sRendered) (k8sCheck, bool) {
	const name = k8sPreEdgeCert
	if r.edgeIssuer != nil {
		kind, iname := cmp.Or(k8sDigStr(r.edgeIssuer, "kind"), "ClusterIssuer"), k8sDigStr(r.edgeIssuer, "name")
		if r.chartIssuers[kind+"/"+iname] {
			login := k8sDigStr(r.clusterAnn, "aerolvm.io/edge-acme-dns-login")
			if why := k8sSecretNeeds(ctx, env, o.namespace, login, "username", "password", "subdomain", "fulldomain"); why != "" {
				return k8sCheck{Name: name, Result: k8sFail, Detail: "acme-dns: " + why + " (edge.acmeDNS.loginSecret: the login your acme-dns server gave)"}, true
			}
			return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("acme-dns: the chart makes %s %s, and Secret %s has the login", kind, iname, login)}, true
		}
		if _, why := k8sGetIssuer(ctx, env, o.namespace, kind, iname); why != "" {
			return k8sCheck{Name: name, Result: k8sFail, Detail: why + " (edge.certManager.issuerRef)"}, true
		}
		return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("%s %s is Ready", kind, iname)}, true
	}
	secret, domain := k8sDigStr(r.cluster, "edge", "tlsSecret"), k8sDigStr(r.cluster, "edge", "domain")
	if secret == "" || domain == "" {
		return k8sCheck{}, false
	}
	return k8sBroughtCert(ctx, env, o.namespace, secret, domain), true
}

// k8sBroughtCert checks the edge certificate you bring
// (edge.existingTLSSecret), reading tls.crt alone, as verify does.
func k8sBroughtCert(ctx context.Context, env k8sEnv, ns, secret, domain string) k8sCheck {
	const name = k8sPreEdgeCert
	raw, err := env.kubectl(ctx, "get", "secret", secret, "-n", ns, "-o", `jsonpath={.data.tls\.crt}`)
	if err != nil {
		if k8sNotFound(err) {
			return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("secret %s/%s not found: make it before you install (edge.existingTLSSecret)", ns, secret)}
		}
		return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	certs, err := k8sCertChain(raw)
	if err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("secret %s/%s tls.crt: %v", ns, secret, err)}
	}
	cert, where := certs[0], "secret "+ns+"/"+secret
	var uncovered []string
	for _, host := range []string{domain, "*." + domain} {
		probe := strings.Replace(host, "*", edgedns.ProbeLabel(), 1)
		if cert.VerifyHostname(probe) != nil {
			uncovered = append(uncovered, host)
		}
	}
	if len(uncovered) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s does not cover %s; it names %s", where, strings.Join(uncovered, " and "), strings.Join(cert.DNSNames, ", "))}
	}
	left := time.Until(cert.NotAfter)
	days, ends := int(left.Hours()/24), cert.NotAfter.UTC().Format(time.DateOnly)
	switch {
	case left < k8sEdgeCertMinLeft:
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s ends on %s (%d days): put a new certificate in it first", where, ends, days)}
	case left < k8sEdgeCertWarnLeft:
		return k8sCheck{Name: name, Result: k8sWarn, Detail: fmt.Sprintf("%s ends on %s (%d days): nothing renews a certificate you bring", where, ends, days)}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("%s covers %s and *.%s, ends on %s (%d days)", where, domain, domain, ends, days)}
}

func k8sPreflightDataPlaneCA(ctx context.Context, env k8sEnv, ns string, ref map[string]any, cas *k8sCAReader) k8sCheck {
	const name = k8sPreDataPlaneCA
	kind, iname := cmp.Or(k8sDigStr(ref, "kind"), "ClusterIssuer"), k8sDigStr(ref, "name")
	spec, why := k8sGetIssuer(ctx, env, ns, kind, iname)
	if why != "" {
		return k8sCheck{Name: name, Result: k8sFail, Detail: why + ": the operator gets each gateway's and worker's certificate from it"}
	}
	if c := k8sCANameLimits(name, kind+" "+iname, cas.chain(kind, iname, spec)); c != nil {
		return *c
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("%s %s is Ready", kind, iname)}
}

// k8sPreflightSubCA checks the issuer that signs the orchestrator's sub-CA
// (cluster.orchestrator.remote.subCAIssuerRef), with static rules per
// issuer kind (plan Phase 5 item 3, ER20). It never asks the issuer to
// sign: a test certificate would be a real CA in your root's audit log,
// and AWS Private CA charges for each. The operator checks the
// certificate it gets, and refuses one wider than the one it renews.
func k8sPreflightSubCA(ctx context.Context, env k8sEnv, o k8sPreflightOptions, r *k8sRendered, remote map[string]any, cas *k8sCAReader) []k8sCheck {
	ref, _ := remote["subCAIssuerRef"].(map[string]any)
	kind, iname := cmp.Or(k8sDigStr(ref, "kind"), "ClusterIssuer"), k8sDigStr(ref, "name")
	if iname == "" {
		return []k8sCheck{{Name: k8sPreSubCA, Result: k8sInfo,
			Detail: "none set (subCAIssuerRef): a person signs the orchestrator's sub-CA when the operator asks, and a Warning event on the AerolCluster says what to sign"}}
	}
	dp, _ := k8sDig(r.cluster, "security", "externalCA", "issuerRef").(map[string]any)
	if dp != nil && cmp.Or(k8sDigStr(dp, "kind"), "ClusterIssuer") == kind && k8sDigStr(dp, "name") == iname {
		// The pins take a node for a role when any CA above its leaf is on
		// that role's list: under the data plane's CA, every certificate
		// the orchestrator's sub-CA signs would pass as a gateway's or a
		// worker's.
		return []k8sCheck{{Name: k8sPreSubCA, Result: k8sFail, Detail: fmt.Sprintf("subCAIssuerRef is %s %s, the data plane's issuer (security.externalCA.issuerRef): %s", kind, iname, k8sSubCAUnderDataPlane)}}
	}
	spec, why := k8sGetIssuer(ctx, env, o.namespace, kind, iname)
	if why != "" {
		return []k8sCheck{{Name: k8sPreSubCA, Result: k8sFail, Detail: why + " (subCAIssuerRef)"}}
	}
	use := func(c k8sCheck) []k8sCheck { return []k8sCheck{c, k8sPreflightSubCAUse(ctx, env, o, r, kind, iname)} }
	if same := k8sSameCA(ctx, env, o.namespace, cas, dp, kind, iname, spec); same != "" {
		return use(k8sCheck{Name: k8sPreSubCA, Result: k8sFail, Detail: fmt.Sprintf("subCAIssuerRef is %s %s, which %s: %s", kind, iname, same, k8sSubCAUnderDataPlane)})
	}
	ch := cas.chain(kind, iname, spec)
	// The rule the pins enforce: no CA above the orchestrator's sub-CA
	// may be one the data plane's roles are pinned to.
	pins := k8sDataPlanePins(r)
	for _, c := range ch.certs {
		if pin := subcawire.KeyHash(c.RawSubjectPublicKeyInfo); slices.Contains(pins, pin) {
			return use(k8sCheck{Name: k8sPreSubCA, Result: k8sFail, Detail: fmt.Sprintf("subCAIssuerRef is %s %s, whose chain holds %q (%s), a CA on security.externalCA.rolePins.dataPlane (%s): %s", kind, iname, c.Subject.String(), ch.where, pin, k8sSubCAUnderDataPlane)})
		}
	}
	if o.rootCA != nil && slices.Contains(pins, subcawire.KeyHash(o.rootCA.RawSubjectPublicKeyInfo)) {
		return use(k8sCheck{Name: k8sPreSubCA, Result: k8sFail, Detail: fmt.Sprintf("the CA that signs the sub-CA (--root-ca, %q) is on security.externalCA.rolePins.dataPlane: %s", o.rootCA.Subject.String(), k8sSubCAUnderDataPlane)})
	}
	limits := k8sCANameLimits(k8sPreSubCA, kind+" "+iname, ch)
	if limits != nil && limits.Result == k8sFail {
		return use(*limits)
	}
	if o.rootCA != nil && k8sHasNameLimits(o.rootCA) {
		return use(k8sCheck{Name: k8sPreSubCA, Result: k8sFail, Detail: fmt.Sprintf("the CA that signs the sub-CA (--root-ca, %q) carries name limits. %s", o.rootCA.Subject.String(), k8sNameLimitsWhy)})
	}
	rule := k8sSubCAIssuerRule(kind, iname, spec, o.rootCA)
	// A pass must not stand for name limits nobody read: they stop every
	// node trusting every other, which no later check here catches.
	switch {
	case limits != nil:
		rule.Detail += ". Its CA's name limits were not checked: " + limits.Detail
	case !ch.ok && o.rootCA == nil:
		rule.Detail += ". Its CA's name limits were not checked: preflight reads the certificates of a cert-manager CA issuer's Secret only; --root-ca <the certificate of the CA that signs the sub-CA> checks them"
	default:
		return use(rule)
	}
	if rule.Result == k8sPass {
		rule.Result = k8sWarn
	}
	return use(rule)
}

// k8sSubCAUnderDataPlane is why the sub-CA's issuer may not sign with the
// data plane's CA: the role pins take a node for a role when any CA above
// its leaf is on that role's list, so under the data plane's CA every
// certificate the orchestrator's sub-CA signs would pass as a gateway's
// or a worker's.
const k8sSubCAUnderDataPlane = "the orchestrator's sub-CA would sit under your data-plane CA, and every node certificate Aerol's orchestrator signs would pass as a gateway's or a worker's. Have your root sign the sub-CA through an issuer with a CA of its own, beside the data-plane CA"

// k8sSameCA says how the sub-CA's issuer signs with the data plane's CA
// under another name, "" when it does not or that cannot be told: the
// same CA Secret, or, when both chains are read, a CA with the same key
// (a copy of the Secret).
func k8sSameCA(ctx context.Context, env k8sEnv, ns string, cas *k8sCAReader, dp map[string]any, kind, name string, spec map[string]any) string {
	// Only two CA issuers can share a CA; an unknown namespace proves
	// nothing either way.
	sns, ssecret, serr := cas.secretOf(kind, spec)
	if dp == nil || ssecret == "" || serr != nil {
		return ""
	}
	dkind, dname := cmp.Or(k8sDigStr(dp, "kind"), "ClusterIssuer"), k8sDigStr(dp, "name")
	dspec, _ := k8sGetIssuer(ctx, env, ns, dkind, dname)
	dns, dsecret, derr := cas.secretOf(dkind, dspec)
	if dsecret == "" || derr != nil {
		return ""
	}
	if dns == sns && dsecret == ssecret {
		return fmt.Sprintf("signs with Secret %s/%s, the CA of the data plane's issuer %s %s (security.externalCA.issuerRef)", sns, ssecret, dkind, dname)
	}
	sub, data := cas.chain(kind, name, spec), cas.chain(dkind, dname, dspec)
	if sub.err != nil || data.err != nil || len(sub.certs) == 0 || len(data.certs) == 0 {
		return ""
	}
	signer, dpCA := sub.certs[0], data.certs[0]
	dpIssuer := fmt.Sprintf("%q in %s, the CA of the data plane's issuer %s %s (security.externalCA.issuerRef)", dpCA.Subject.String(), data.where, dkind, dname)
	if bytes.Equal(signer.RawSubjectPublicKeyInfo, dpCA.RawSubjectPublicKeyInfo) {
		return fmt.Sprintf("signs with %q in %s, which has the key of %s", signer.Subject.String(), sub.where, dpIssuer)
	}
	// Under the data plane's CA is as bad as the CA itself: the pins look
	// at every CA above a node's leaf.
	for _, c := range sub.certs {
		if c.CheckSignatureFrom(dpCA) == nil {
			return fmt.Sprintf("signs with %q in %s, which sits under %s", signer.Subject.String(), sub.where, dpIssuer)
		}
	}
	return ""
}

// k8sRootPathLen is a root's path length: -1 for none. set is false
// without --root-ca.
func k8sRootPathLen(c *x509.Certificate) (n int, set bool) {
	switch {
	case c == nil:
		return 0, false
	case c.MaxPathLen > 0:
		return c.MaxPathLen, true
	case c.MaxPathLen == 0 && c.MaxPathLenZero:
		return 0, true
	}
	return -1, true
}

func k8sSubCAIssuerRule(kind, name string, spec map[string]any, root *x509.Certificate) k8sCheck {
	const rule = k8sPreSubCA
	who := kind + " " + name
	rootLen, rootSet := k8sRootPathLen(root)
	if rootSet && rootLen == 0 {
		return k8sCheck{Name: rule, Result: k8sFail, Detail: "the CA that signs the sub-CA has path length 0 (--root-ca): it can sign no CA, so it cannot sign the orchestrator's sub-CA"}
	}
	// A signing CA with path length 1 lets no CA sit below the sub-CA,
	// whatever the issuer wrote: every node's verifier refuses the deeper
	// chain. It need not be the root: under a root of path length 1, an
	// intermediate has path length 0 and fails above.
	pathLen := func(why string) k8sCheck {
		if rootSet && rootLen == 1 {
			return k8sCheck{Name: rule, Result: k8sPass, Detail: who + ": " + why + "; the CA that signs the sub-CA has path length 1 (--root-ca), so no CA can sit below the sub-CA"}
		}
		return k8sCheck{Name: rule, Result: k8sWarn, Detail: who + ": " + why +
			". The role pins still hold. To close it, sign the sub-CA with a CA of path length 1, or use an issuer that sets path length 0; --root-ca <that CA's certificate> checks it"}
	}
	switch {
	case strings.HasPrefix(kind, "AWSPCA"):
		tmpl := cmp.Or(k8sDigStr(spec, "pcaTemplate", "defaultTemplateName"), k8sPCADefaultTemplate)
		fix := "set spec.pcaTemplate.defaultTemplateName: " + k8sPCAPassthrough + " on an issuer that signs only CA certificates (the template applies to every certificate the issuer signs)"
		m := k8sPCAPathLen.FindStringSubmatch(tmpl)
		switch {
		case m == nil:
			return k8sCheck{Name: rule, Result: k8sFail, Detail: who + " signs with template " + tmpl + ", which does not make a CA certificate: " + fix}
		case !strings.Contains(tmpl, "CSRPassthrough"):
			return k8sCheck{Name: rule, Result: k8sFail, Detail: who + " signs a CA with template " + tmpl + ", which takes only the subject and names from the request and sets no extended key usage, so the sub-CA may be used for anything, and the operator refuses it as wider than the one it renews: " + fix}
		case m[1] != "0":
			return pathLen(fmt.Sprintf("template %s gives the sub-CA path length %s, so a CA below it could sign servers", tmpl, m[1]))
		}
		return k8sCheck{Name: rule, Result: k8sPass, Detail: who + ": template " + tmpl + " gives path length 0 and keeps the request's extended key usage. It sets key usage digital signature, certificate sign and CRL sign whatever the request asks, so a renewal of a sub-CA without digital signature comes back wider, and a person signs it"}
	case kind == "Issuer" || kind == "ClusterIssuer":
		switch {
		case spec["ca"] != nil:
			return pathLen("cert-manager's CA issuer drops the request's path length 0, so the sub-CA has no path length")
		case spec["selfSigned"] != nil:
			return k8sCheck{Name: rule, Result: k8sFail, Detail: who + " is self-signed: it signs with the request's own key, so the sub-CA would not be under your root"}
		case spec["acme"] != nil:
			return k8sCheck{Name: rule, Result: k8sFail, Detail: who + " is an ACME issuer, which cannot sign a CA"}
		case spec["vault"] != nil:
			return k8sCheck{Name: rule, Result: k8sWarn, Detail: who + ": Vault decides the sub-CA's path length (max_path_length) and its key usages; the operator refuses a sub-CA wider than the one it renews"}
		}
	}
	return k8sCheck{Name: rule, Result: k8sWarn, Detail: who + ": cannot tell from here what it does with a CA request's path length and key usages; the operator refuses a sub-CA wider than the one it renews"}
}

// k8sPreflightSubCAUse: an issuer that copies a request's extensions signs
// whatever limits the request asks for, so anyone whose CA request to it
// is approved gets a CA under your root. Only the operator, which makes
// the sub-CA's CertificateRequest itself, should get one approved. With
// cert-manager's own approval off, only approver-policy approves, so the
// row reads its CertificateRequestPolicies that let a CA request to the
// issuer through, and who may use them. Rules that grant every API group
// ("*") are cluster admins, who may do anything anyway, and not counted.
func k8sPreflightSubCAUse(ctx context.Context, env k8sEnv, o k8sPreflightOptions, r *k8sRendered, kind, name string) k8sCheck {
	const rule = k8sPreSubCAUse
	who := kind + " " + name
	sa := "system:serviceaccount:" + o.namespace + ":" + r.operatorSA
	fix := fmt.Sprintf("Turn off cert-manager's own approval (disableAutoApproval: true in its Helm values), and with approver-policy let only %s use a CertificateRequestPolicy that allows isCA for %s", sa, who)
	auto, err := k8sCertManagerApprovesAll(ctx, env)
	switch {
	case err != nil:
		return k8sCheck{Name: rule, Result: k8sWarn, Detail: "could not tell whether cert-manager approves every request itself: " + err.Error() + ". " + fix}
	case auto:
		return k8sCheck{Name: rule, Result: k8sWarn, Detail: "cert-manager approves every CertificateRequest itself, so anyone who may create one for " + who + " gets a CA under your root. " + fix}
	}
	policies, err := k8sCAPolicies(ctx, env, kind, name)
	if err != nil {
		return k8sCheck{Name: rule, Result: k8sWarn, Detail: err.Error() + ". " + fix}
	}
	if len(policies) == 0 {
		return k8sCheck{Name: rule, Result: k8sPass, Detail: "no CertificateRequestPolicy lets a CA request to " + who + " through: a person approves each one (cmctl approve)"}
	}
	users, err := k8sPolicyUsers(ctx, env, policies)
	if err != nil {
		return k8sCheck{Name: rule, Result: k8sWarn, Detail: "could not read who may use CertificateRequestPolicy " + strings.Join(policies, ", ") + ": " + err.Error()}
	}
	others := slices.DeleteFunc(users, func(u string) bool { return u == sa })
	if len(others) > 0 {
		return k8sCheck{Name: rule, Result: k8sWarn, Detail: fmt.Sprintf("%s may also use CertificateRequestPolicy %s, which lets a CA request to %s through, and so get a CA under your root: bind use on it only to %s",
			strings.Join(others, ", "), strings.Join(policies, ", "), who, sa)}
	}
	return k8sCheck{Name: rule, Result: k8sPass, Detail: fmt.Sprintf("only %s may use CertificateRequestPolicy %s (cluster admins not counted)", sa, strings.Join(policies, ", "))}
}

// k8sCertManagerApprovesAll says whether cert-manager's own approver is
// on: it approves every CertificateRequest before any policy is read.
// Its Helm value disableAutoApproval turns it off with
// --controllers=*,-certificaterequests-approver.
func k8sCertManagerApprovesAll(ctx context.Context, env k8sEnv) (bool, error) {
	args, err := k8sCertManagerArgs(ctx, env)
	if err != nil {
		return false, err
	}
	for _, a := range args {
		// One item of the list, by its whole name: turning off another
		// controller leaves the approver on.
		list, ok := strings.CutPrefix(a, "--controllers=")
		if ok && slices.Contains(strings.Split(list, ","), "-certificaterequests-approver") {
			return false, nil
		}
	}
	return true, nil
}

// k8sCertManagerArgs is the arguments of every container of cert-manager's
// controller Deployments, with each $(VAR) expanded as the kubelet does
// in the container (k8sExpandVars). A Deployment holds its arguments as
// written, and cert-manager's own chart writes
// --cluster-resource-namespace=$(POD_NAMESPACE), with POD_NAMESPACE from
// a fieldRef to metadata.namespace: the Deployment's own namespace, where
// its pods run. A variable from any other source stays as written.
func k8sCertManagerArgs(ctx context.Context, env k8sEnv) ([]string, error) {
	raw, err := env.kubectl(ctx, "get", "deployments", "-A", "-l", "app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller", "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Args []string `json:"args"`
							Env  []struct {
								Name      string  `json:"name"`
								Value     *string `json:"value"`
								ValueFrom *struct {
									FieldRef *struct {
										FieldPath string `json:"fieldPath"`
									} `json:"fieldRef"`
								} `json:"valueFrom"`
							} `json:"env"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	if len(list.Items) == 0 {
		return nil, errors.New("found no cert-manager controller Deployment (labels app.kubernetes.io/name=cert-manager, app.kubernetes.io/component=controller)")
	}
	var args []string
	for _, d := range list.Items {
		for _, c := range d.Spec.Template.Spec.Containers {
			// The kubelet expands each env value with the variables
			// defined before it, then the arguments with all of them.
			vars := map[string]string{}
			for _, e := range c.Env {
				switch {
				case e.Value != nil:
					vars[e.Name] = k8sExpandVars(*e.Value, vars)
				case e.ValueFrom != nil && e.ValueFrom.FieldRef != nil && e.ValueFrom.FieldRef.FieldPath == "metadata.namespace":
					vars[e.Name] = d.Metadata.Namespace
				default:
					delete(vars, e.Name)
				}
			}
			for _, a := range c.Args {
				args = append(args, k8sExpandVars(a, vars))
			}
		}
	}
	return args, nil
}

// k8sExpandVars expands $(VAR) in s as the kubelet does in a container's
// command, args and env: $(VAR) of a variable in vars becomes its value,
// $$ becomes $, and anything else, an unknown $(VAR) too, stays as
// written (k8s.io/kubernetes third_party/forked/golang/expansion).
func k8sExpandVars(s string, vars map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '$':
			b.WriteByte('$')
			i++
		case '(':
			end := strings.IndexByte(s[i+2:], ')')
			if end < 0 {
				b.WriteString("$(")
				i++
				continue
			}
			name := s[i+2 : i+2+end]
			if v, ok := vars[name]; ok {
				b.WriteString(v)
			} else {
				b.WriteString("$(" + name + ")")
			}
			i += 2 + end
		default:
			b.WriteByte('$')
		}
	}
	return b.String()
}

// k8sCertManagerClusterNS is cert-manager's cluster resource namespace,
// where a ClusterIssuer's Secret is: its controller's
// --cluster-resource-namespace (the last one given wins, as in pflag), or
// kube-system, cert-manager's own default, when none is given. It never
// returns a namespace it could not resolve: a $(VAR) left in the value,
// or no flag and a config file (--config) that may set it, is an error
// that quotes the flag as written.
func k8sCertManagerClusterNS(ctx context.Context, env k8sEnv) (string, error) {
	args, err := k8sCertManagerArgs(ctx, env)
	if err != nil {
		return "", err
	}
	ns, set, config := "kube-system", false, ""
	for i, a := range args {
		v, ok := strings.CutPrefix(a, "--cluster-resource-namespace=")
		if !ok && a == "--cluster-resource-namespace" && i+1 < len(args) {
			v, ok = args[i+1], true
		}
		if ok {
			ns, set = v, true
		}
		if a == "--config" || strings.HasPrefix(a, "--config=") {
			config = a
		}
	}
	switch {
	case ns == "":
		return "", errors.New("cert-manager's controller has an empty --cluster-resource-namespace")
	case strings.Contains(ns, "$("):
		return "", fmt.Errorf("cert-manager's controller has --cluster-resource-namespace=%s, which preflight cannot resolve: its env sets that variable from neither a value nor metadata.namespace", ns)
	case !set && config != "":
		return "", fmt.Errorf("cert-manager's controller has no --cluster-resource-namespace and reads a config file (%s), which may set it and which preflight does not read", config)
	}
	return ns, nil
}

// k8sCAPolicies are approver-policy's CertificateRequestPolicies that let
// a CA request to the issuer through: allowed.isCA, and a selector whose
// issuerRef matches (a field left out, or a wildcard, matches any). A
// cluster without approver-policy has none.
func k8sCAPolicies(ctx context.Context, env k8sEnv, kind, name string) ([]string, error) {
	raw, err := env.kubectl(ctx, "get", "certificaterequestpolicies.policy.cert-manager.io", "-o", "json")
	if err != nil {
		if strings.Contains(err.Error(), "doesn't have a resource type") {
			return nil, nil
		}
		return nil, err
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	group := "cert-manager.io"
	if strings.HasPrefix(kind, "AWSPCA") {
		group = "awspca.cert-manager.io"
	}
	match := func(pattern, s string) bool {
		ok, _ := path.Match(pattern, s)
		return pattern == "" || ok
	}
	var out []string
	for _, p := range list.Items {
		if k8sDig(p, "spec", "allowed", "isCA") != true {
			continue
		}
		sel, _ := k8sDig(p, "spec", "selector", "issuerRef").(map[string]any)
		if match(k8sDigStr(sel, "name"), name) && match(k8sDigStr(sel, "kind"), kind) && match(k8sDigStr(sel, "group"), group) {
			out = append(out, k8sDigStr(p, "metadata", "name"))
		}
	}
	slices.Sort(out)
	return out, nil
}

// k8sPolicyUsers is everyone a binding lets use one of the policies, by
// name ("system:serviceaccount:ns:name", "user x", "group y"), sorted.
func k8sPolicyUsers(ctx context.Context, env k8sEnv, policies []string) ([]string, error) {
	type named struct {
		Metadata struct{ Name, Namespace string } `json:"metadata"`
		k8sRole
	}
	read := func(args ...string) ([]named, error) {
		raw, err := env.kubectl(ctx, args...)
		if err != nil {
			return nil, err
		}
		var list struct {
			Items []named `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("kubectl output: %w", err)
		}
		return list.Items, nil
	}
	grants := func(r k8sRole) bool {
		for _, rule := range r.Rules {
			if slices.Contains(rule.APIGroups, "policy.cert-manager.io") &&
				(slices.Contains(rule.Resources, "certificaterequestpolicies") || slices.Contains(rule.Resources, "*")) &&
				(slices.Contains(rule.Verbs, "use") || slices.Contains(rule.Verbs, "*")) &&
				(len(rule.ResourceNames) == 0 || slices.ContainsFunc(policies, func(p string) bool { return slices.Contains(rule.ResourceNames, p) })) {
				return true
			}
		}
		return false
	}
	clusterRoles, err := read("get", "clusterroles", "-o", "json")
	if err != nil {
		return nil, err
	}
	roles, err := read("get", "roles", "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	using := map[string]bool{}
	for _, r := range clusterRoles {
		using["ClusterRole/"+r.Metadata.Name] = grants(r.k8sRole)
	}
	for _, r := range roles {
		using["Role/"+r.Metadata.Namespace+"/"+r.Metadata.Name] = grants(r.k8sRole)
	}
	users := map[string]bool{}
	for _, args := range [][]string{{"get", "clusterrolebindings", "-o", "json"}, {"get", "rolebindings", "-A", "-o", "json"}} {
		raw, err := env.kubectl(ctx, args...)
		if err != nil {
			return nil, err
		}
		var list k8sBindingList
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("kubectl output: %w", err)
		}
		for _, b := range list.Items {
			key := "ClusterRole/" + b.RoleRef.Name
			if b.RoleRef.Kind == "Role" {
				key = "Role/" + b.Metadata.Namespace + "/" + b.RoleRef.Name
			}
			if !using[key] {
				continue
			}
			for _, s := range b.Subjects {
				switch s.Kind {
				case "ServiceAccount":
					users["system:serviceaccount:"+cmp.Or(s.Namespace, b.Metadata.Namespace)+":"+s.Name] = true
				case "User":
					users["user "+s.Name] = true
				default:
					users["group "+s.Name] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(users)), nil
}

// k8sPreflightStorage checks the servers' disks (cluster mode with
// servers): their class must exist, and should bind where the pod lands.
func k8sPreflightStorage(ctx context.Context, env k8sEnv, r *k8sRendered) (k8sCheck, bool) {
	const name = k8sPreStorage
	if count, _ := k8sDig(r.cluster, "servers", "count").(int); count == 0 {
		return k8sCheck{}, false
	}
	class := k8sDigStr(r.cluster, "servers", "storage", "storageClassName")
	var sc map[string]any
	if class != "" {
		raw, err := env.kubectl(ctx, "get", "storageclass", class, "-o", "json")
		if err != nil {
			if k8sNotFound(err) {
				return k8sCheck{Name: name, Result: k8sFail, Detail: "StorageClass " + class + " not found (cluster.servers.storage.storageClassName)"}, true
			}
			return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}, true
		}
		if err := json.Unmarshal(raw, &sc); err != nil {
			return k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl output: " + err.Error()}, true
		}
	} else {
		raw, err := env.kubectl(ctx, "get", "storageclass", "-o", "json")
		if err != nil {
			return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}, true
		}
		var list struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl output: " + err.Error()}, true
		}
		for _, c := range list.Items {
			if k8sDigStr(c, "metadata", "annotations", "storageclass.kubernetes.io/is-default-class") == "true" {
				sc = c
			}
		}
		if sc == nil {
			return k8sCheck{Name: name, Result: k8sFail, Detail: "the cluster has no default StorageClass: set cluster.servers.storage.storageClassName"}, true
		}
		class = k8sDigStr(sc, "metadata", "name")
	}
	if mode := cmp.Or(k8sDigStr(sc, "volumeBindingMode"), "Immediate"); mode != "WaitForFirstConsumer" {
		return k8sCheck{Name: name, Result: k8sWarn, Detail: fmt.Sprintf("StorageClass %s binds %s: a server's disk can be made in another zone than its pod, which then cannot start. Use a class with volumeBindingMode WaitForFirstConsumer", class, mode)}, true
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: "StorageClass " + class + ", WaitForFirstConsumer"}, true
}

// helmRunner runs the helm on this machine. Its error carries helm's
// stderr, not the arguments: preflight passes every API kind the cluster
// serves, hundreds of them.
func helmRunner(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "helm", args...).Output()
	var ee *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return nil, errors.New("helm is not installed: preflight renders the chart with it, as helm install would")
	case errors.As(err, &ee):
		return nil, fmt.Errorf("helm %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
	}
	return out, err
}

// k8sReadRootCA reads --root-ca: one PEM CA certificate, public only.
func k8sReadRootCA(file string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			return nil, errors.New("no CERTIFICATE block")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if !c.IsCA {
			return nil, errors.New("the certificate is not a CA")
		}
		return c, nil
	}
}

// k8sValueFiles is -f, given once per values file, in helm's order.
type k8sValueFiles []string

func (v *k8sValueFiles) String() string { return strings.Join(*v, ",") }

func (v *k8sValueFiles) Set(s string) error {
	*v = append(*v, s)
	return nil
}

func runK8sPreflight(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("k8s preflight")
	var o k8sPreflightOptions
	var values k8sValueFiles
	var kubeContext, rootCA string
	fs.Var(&values, "f", "")
	fs.Var(&values, "values", "")
	fs.StringVar(&o.namespace, "namespace", "aerolvm", "")
	fs.StringVar(&o.release, "release", "aerolvm", "")
	fs.StringVar(&o.chart, "chart", k8sPreflightChart, "")
	fs.StringVar(&o.version, "version", "", "")
	fs.StringVar(&kubeContext, "kube-context", "", "")
	fs.StringVar(&rootCA, "root-ca", "", "")
	fs.BoolVar(&o.noProbes, "no-probes", false, "")
	fs.DurationVar(&o.probeTimeout, "probe-timeout", 3*time.Minute, "")
	cleanup := fs.Bool("cleanup", false, "")
	fs.BoolVar(&o.acceptUnenforcedNP, "accept-unenforced-network-policy", false, "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "k8s", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "k8s", "unexpected argument %q", pos[0])
	}
	if rootCA != "" {
		if o.rootCA, err = k8sReadRootCA(rootCA); err != nil {
			return a.usageError(c, "k8s", "--root-ca %s: %v", rootCA, err)
		}
	}
	if o.probeTimeout <= 0 {
		return a.usageError(c, "k8s", "--probe-timeout must be more than 0")
	}
	o.values = values
	env := k8sEnvFor(a, c, kubeContext)
	if *cleanup {
		out, err := k8sProbeCleanup(ctx, env)
		if err != nil {
			a.note("aerolvm: %v", err)
			return exitError
		}
		a.note("aerolvm: %s", k8sOr(out, "no probe namespace left"))
		return exitOK
	}
	o.probeNS = k8sProbeNamespace()
	// The first Ctrl-C stops the probes and still deletes their namespace
	// (k8sPreflightProbes); a second ends the process at once, and names
	// the namespace when its create has started, as the delete may not
	// have reached it.
	o.probeNSAsked = new(atomic.Bool)
	ctx = withSecondInterrupt(ctx, func(sig os.Signal) {
		left := ""
		if o.probeNSAsked.Load() {
			left = "; namespace " + o.probeNS + " may be left: aerolvm k8s preflight --cleanup deletes it"
		}
		a.note("aerolvm: k8s preflight stopped at once (%v)%s", sig, left)
		k8sExit(signalExit(sig))
	})
	ctx, received, stop := a.notifySignals(ctx)
	defer stop()
	checks := k8sPreflight(ctx, env, o)
	if sig := received(); sig != nil {
		a.note("aerolvm: stopped (%v)", sig)
		for _, ch := range checks {
			if ch.Name == k8sProbeLeft {
				a.note("aerolvm: %s", ch.Detail)
			}
		}
		return signalExit(sig)
	}
	failed := 0
	for _, ch := range checks {
		switch ch.Result {
		case k8sFail:
			failed++
		case k8sWarn:
			a.note("aerolvm: warning: %s: %s", ch.Name, ch.Detail)
		}
	}
	if c.json {
		a.printJSON(map[string]any{"ok": failed == 0, "checks": checks})
	} else {
		rows := make([][]string, 0, len(checks))
		for _, ch := range checks {
			rows = append(rows, []string{strings.ToUpper(ch.Result), ch.Name, ch.Detail})
		}
		table(a.stdout, "RESULT\tCHECK\tDETAIL", rows)
	}
	if failed > 0 {
		a.note("aerolvm: %d check(s) failed: fix them before you install", failed)
		return exitError
	}
	return exitOK
}

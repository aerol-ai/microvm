package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// The probe pods (plan Phase 6 item 5): what only a pod on your own nodes
// can see before the install. Each probe stands in for something the
// chart makes, on the nodes the chart puts it (its nodeSelector and
// tolerations), and runs the chart's own aerolvm image, so it also shows
// those nodes can pull it:
//
//   - the gateways dial the link endpoints and the join URL;
//   - the operator dials the API URL, checked against caBundleSecret or
//     the system roots, as the operator checks it; and, on a cell
//     installed from Aerol's console, the enrollment URL, against the
//     system roots, as the operator's trade does (pkg/enrollwire);
//   - each worker pool runs the worker pod's own preflight container (in
//     default mode: cgroup v2, the kernel, br_netfilter, KVM or Nitro, and
//     the runtimes it offers) and dials the join URL;
//   - in pod mode, one pod runs in each RuntimeClass.
//
// In default mode the worker pod, as the chart renders it, is also made as
// a server-side dry run, so Pod Security and any admission webhook
// (Kyverno, Gatekeeper) say now whether they refuse a privileged pod.
//
// These are preflight's only writes: a namespace of its own,
// aerolvm-preflight-<random>, labelled aerolvm.io/preflight=true and
// deleted at the end, on Ctrl-C too. --cleanup deletes any that a killed
// run left; --no-probes keeps preflight to reads.

const (
	k8sProbeLabel    = "aerolvm.io/preflight"
	k8sProbeLeft     = "the probe namespace"
	k8sClusterSNI    = "aerolvm-cluster-node"
	k8sProbeCABundle = "ca-bundle"
	k8sProbeCAPath   = "/ca"
	// k8sAerolOrg is the organization AerolVM's CAs name: the cluster CA
	// (cluster.GenerateClusterCA) and the cell's sub-CA. It is a hint,
	// not a trust check, as anyone can make a CA with that name. So a cell
	// that answers under another issuer only warns: before the trade
	// nothing here holds the cell's CA to check the chain with (ER20).
	k8sAerolOrg = "AerolVM"
)

// k8sProbePoll is how often preflight reads the probe pods; tests shorten
// it.
var k8sProbePoll = 2 * time.Second

// k8sProbeSAWait is how long a new namespace may take to get its default
// ServiceAccount, which Kubernetes needs before it takes a pod there.
var k8sProbeSAWait = 30 * time.Second

// k8sProbeNamespace is a fresh probe namespace name, so two runs at once,
// or a run after a killed one, never share one.
var k8sProbeNamespace = func() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "aerolvm-preflight-" + hex.EncodeToString(b)
}

// k8sPlace is where the chart puts something: its pods' nodeSelector and
// tolerations.
type k8sPlace struct {
	nodeSelector map[string]any
	tolerations  []any
}

func k8sPlaceOf(m any) k8sPlace {
	var p k8sPlace
	p.nodeSelector, _ = k8sDig(m, "nodeSelector").(map[string]any)
	p.tolerations, _ = k8sDig(m, "tolerations").([]any)
	return p
}

// Probe container roles.
const (
	k8sProbeMachine = "machine"
	k8sProbeLink    = "link"
	k8sProbeJoin    = "join"
	k8sProbeAPI     = "api"
	k8sProbeEnroll  = "enroll"
	k8sProbeClass   = "class"
)

// k8sProbePod is one probe pod: what it stands in for, where it goes, and
// its containers, each named by its role.
type k8sProbePod struct {
	name, what   string
	place        k8sPlace
	runtimeClass string
	containers   []map[string]any
	// runtimes is a worker pool's runtimes, for its offers row.
	runtimes []string
	caBundle bool
	// tradedCA is a cell whose operator takes the API URL's CA bundle
	// from the trade (an enrollment token and no caBundleSecret in the
	// values; orchestrator.go): before the trade, a certificate signed by
	// a root the system roots lack only warns.
	tradedCA bool
	// rootsWhy says why the API URL was checked against the system roots
	// though the values name a caBundleSecret: it gave no CA bundle.
	rootsWhy string
	// labels go on the pod, besides the probe label: the NetworkPolicy
	// probes' policies select their pods by them.
	labels map[string]any
	// affinity is the pod's affinity: the open NetworkPolicy probe shares
	// the shut one's node.
	affinity map[string]any
	// netpol is a NetworkPolicy probe (k8sNetpolPods), read on its own.
	netpol bool
}

// k8sUnknownAuthority is how Go's x509.UnknownAuthorityError starts, in
// the detail of sandboxd's dial check (internal/nodejoin): the one TLS
// failure a CA bundle can fix. Go checks the name and the dates first,
// so a certificate for the wrong name, or out of date, says so instead.
const k8sUnknownAuthority = "x509: certificate signed by unknown authority"

// k8sProbeReport is sandboxd preflight's JSON (internal/nodejoin Report),
// the part the probes read.
type k8sProbeReport struct {
	Checks     []k8sProbeCheck `json:"checks"`
	Offers     []string        `json:"offers"`
	NotOffered []struct {
		Runtime string `json:"runtime"`
		Why     string `json:"why"`
	} `json:"not_offered"`
}

// k8sProbePeer is who answered a dial (nodejoin.PeerCert).
type k8sProbePeer struct {
	Name       string   `json:"name"`
	Issuer     string   `json:"issuer"`
	IssuerDN   string   `json:"issuer_dn"`
	IssuerOrg  []string `json:"issuer_org"`
	SPKISHA256 string   `json:"spki_sha256"`
}

// k8sProbePods is the part of `kubectl get pods -o json` the probes read.
type k8sProbePods struct {
	Items []k8sProbeItem `json:"items"`
	// err is why the last list failed, when it did.
	err error
}

// k8sProbeCheck is one row of sandboxd preflight's JSON report.
type k8sProbeCheck struct {
	Name   string        `json:"name"`
	Status string        `json:"status"`
	Detail string        `json:"detail"`
	Fix    string        `json:"fix"`
	Stage  string        `json:"stage"`
	Peer   *k8sProbePeer `json:"peer"`
	Addr   string        `json:"addr"`
}

type k8sProbeItem struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"conditions"`
		ContainerStatuses []k8sProbeContainerStatus `json:"containerStatuses"`
	} `json:"status"`
}

type k8sProbeContainerStatus struct {
	Name  string `json:"name"`
	State struct {
		Waiting *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"waiting"`
		Terminated *struct {
			ExitCode int `json:"exitCode"`
		} `json:"terminated"`
	} `json:"state"`
	RestartCount int `json:"restartCount"`
}

// k8sURLHostPort is an https URL's host:port, "" for any other value.
func k8sURLHostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// k8sTemplateContainer is the container called name in the worker pod
// template's list (containers or initContainers), nil when there is none.
func k8sTemplateContainer(tmpl map[string]any, list, name string) map[string]any {
	cs, _ := k8sDig(tmpl, "spec", list).([]any)
	for _, c := range cs {
		if m, ok := c.(map[string]any); ok && m["name"] == name {
			return m
		}
	}
	return nil
}

// k8sProbeImage is the chart's aerolvm image: the worker's preflight
// container's, else the one the operator gives workers.
func k8sProbeImage(r *k8sRendered) string {
	if img := k8sDigStr(k8sTemplateContainer(r.workerTemplate, "initContainers", "preflight"), "image"); img != "" {
		return img
	}
	reg, ver := k8sDigStr(r.cluster, "images", "registry"), k8sDigStr(r.cluster, "version")
	if reg == "" || ver == "" {
		return ""
	}
	return reg + "/aerolvm:" + ver
}

// k8sProbeContainer is a restricted container that runs sandboxd with
// args.
func k8sProbeContainer(name, image string, args ...string) map[string]any {
	cmd := []any{"sandboxd"}
	for _, a := range args {
		cmd = append(cmd, a)
	}
	small := map[string]any{"cpu": "100m", "memory": "64Mi"}
	return map[string]any{
		"name": name, "image": image, "command": cmd,
		"securityContext": map[string]any{
			"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
			"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
			"capabilities": map[string]any{"drop": []any{"ALL"}},
		},
		"resources": map[string]any{"requests": small, "limits": small},
	}
}

// k8sDialTargets are the targets a probe container dials, from its
// command's --dial flags.
func k8sDialTargets(c map[string]any) []string {
	cmd, _ := c["command"].([]any)
	var out []string
	for i := 0; i+1 < len(cmd); i++ {
		if cmd[i] == "--dial" {
			if t, ok := cmd[i+1].(string); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

// k8sDialArgs is sandboxd preflight --dial for each target. A cell cannot
// be checked against its CA before the trade, so its dials name the
// cluster's server name and check no chain.
func k8sDialArgs(cell bool, targets ...string) []string {
	args := []string{"preflight"}
	for _, t := range targets {
		args = append(args, "--dial", t)
	}
	if cell {
		args = append(args, "--server-name", k8sClusterSNI, "--insecure")
	}
	return append(args, "-o", "json")
}

var k8sNotDNS = regexp.MustCompile(`[^a-z0-9-]+`)

func k8sProbeName(prefix, s string) string {
	n := prefix + "-" + strings.Trim(k8sNotDNS.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-")
	}
	return n
}

// k8sPlanProbes plans the probe pods for this render.
func k8sPlanProbes(r *k8sRendered, image string, caBundle bool) []k8sProbePod {
	remote := r.remote()
	join := k8sURLHostPort(k8sDigStr(remote, "joinURL"))
	api := k8sURLHostPort(k8sDigStr(remote, "apiURL"))
	enroll := ""
	if k8sDigStr(remote, "enrollmentTokenSecret", "name") != "" {
		enroll = k8sURLHostPort(k8sDigStr(remote, "enrollURL"))
	}
	// A probe that dials out takes the remote cell's proxy, as the nodes
	// and the operator it stands in for do.
	dialer := func(role string, args ...string) map[string]any {
		c := k8sProbeContainer(role, image, args...)
		if len(r.proxyEnv) > 0 {
			c["env"] = r.proxyEnv
		}
		return c
	}
	var link []string
	eps, _ := k8sDig(remote, "endpoints").([]any)
	for _, e := range eps {
		if s, _ := e.(string); s != "" {
			link = append(link, s)
		}
	}
	var pods []k8sProbePod
	if len(link) > 0 || join != "" {
		p := k8sProbePod{name: "gateways", what: "the gateways", place: k8sPlaceOf(k8sDig(r.cluster, "gateways"))}
		if len(link) > 0 {
			p.containers = append(p.containers, dialer(k8sProbeLink, k8sDialArgs(true, link...)...))
		}
		if join != "" {
			p.containers = append(p.containers, dialer(k8sProbeJoin, k8sDialArgs(true, join)...))
		}
		pods = append(pods, p)
	}
	if api != "" || enroll != "" {
		p := k8sProbePod{name: "operator", what: "the operator", place: r.operatorPlace, caBundle: caBundle && api != "",
			tradedCA: enroll != "" && k8sDigStr(remote, "caBundleSecret", "name") == ""}
		if api != "" {
			args := k8sDialArgs(false, api)
			if caBundle {
				args = append(args, "--ca-file", k8sProbeCAPath+"/ca.crt")
			}
			c := dialer(k8sProbeAPI, args...)
			if caBundle {
				c["volumeMounts"] = []any{map[string]any{"name": k8sProbeCABundle, "mountPath": k8sProbeCAPath, "readOnly": true}}
			}
			p.containers = append(p.containers, c)
		}
		if enroll != "" {
			// The system roots, as the trade checks them: no --ca-file.
			p.containers = append(p.containers, dialer(k8sProbeEnroll, k8sDialArgs(false, enroll)...))
		}
		pods = append(pods, p)
	}
	pre := k8sTemplateContainer(r.workerTemplate, "initContainers", "preflight")
	pools, _ := k8sDig(r.cluster, "workerPools").([]any)
	for _, pool := range pools {
		name := k8sDigStr(pool, "name")
		p := k8sProbePod{name: k8sProbeName("pool", name), what: "pool " + name, place: k8sPlaceOf(pool)}
		rts, _ := k8sDig(pool, "runtimes").([]any)
		var asked []string
		for _, rt := range rts {
			if s, _ := rt.(string); s != "" {
				asked = append(asked, s)
			}
		}
		// As the operator and sandboxd read the list: runc is docker, so
		// a pool that asks for runc is offered docker.
		p.runtimes = asked
		if list, _, err := runtimeoffer.PoolRuntimes(asked, ""); err == nil {
			p.runtimes = list
		}
		if pre != nil && !r.podMode {
			// The worker's own preflight container, as the chart renders
			// it, with its report in JSON.
			m := map[string]any{}
			for k, v := range pre {
				m[k] = v
			}
			cmd, _ := pre["command"].([]any)
			m["name"], m["command"] = k8sProbeMachine, append(slices.Clone(cmd), "-o", "json")
			p.containers = append(p.containers, m)
		}
		if join != "" {
			p.containers = append(p.containers, dialer(k8sProbeJoin, k8sDialArgs(true, join)...))
		}
		if len(p.containers) > 0 {
			pods = append(pods, p)
		}
	}
	if r.podMode {
		for _, class := range r.podClasses {
			pods = append(pods, k8sProbePod{name: k8sProbeName("class", class), what: "RuntimeClass " + class, runtimeClass: class,
				containers: []map[string]any{k8sProbeContainer(k8sProbeClass, image, "version")}})
		}
	}
	return pods
}

// k8sProbePodObject is p as a Pod in ns.
func k8sProbePodObject(ns string, p k8sProbePod, timeout time.Duration) map[string]any {
	cs := make([]any, len(p.containers))
	for i, c := range p.containers {
		cs[i] = c
	}
	spec := map[string]any{
		"restartPolicy": "Never", "automountServiceAccountToken": false, "enableServiceLinks": false,
		// A pod ends on its own soon after preflight stops waiting, even
		// when a killed run leaves its namespace.
		"terminationGracePeriodSeconds": 0, "activeDeadlineSeconds": int(timeout/time.Second) + 30,
		"securityContext": map[string]any{"runAsNonRoot": true, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
		"containers":      cs,
	}
	if p.place.nodeSelector != nil {
		spec["nodeSelector"] = p.place.nodeSelector
	}
	if p.place.tolerations != nil {
		spec["tolerations"] = p.place.tolerations
	}
	if p.affinity != nil {
		spec["affinity"] = p.affinity
	}
	if p.runtimeClass != "" {
		spec["runtimeClassName"] = p.runtimeClass
	}
	if p.caBundle {
		spec["volumes"] = []any{map[string]any{"name": k8sProbeCABundle, "configMap": map[string]any{"name": k8sProbeCABundle}}}
	}
	labels := map[string]any{k8sProbeLabel: "true"}
	for k, v := range p.labels {
		labels[k] = v
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": p.name, "namespace": ns, "labels": labels}, "spec": spec}
}

// k8sPreflightProbes makes the probe namespace and pods, waits for them,
// turns what they found into rows, and deletes the namespace.
func k8sPreflightProbes(ctx context.Context, env k8sEnv, o k8sPreflightOptions, r *k8sRendered) (checks []k8sCheck) {
	const name = "the probe pods"
	if r.cluster == nil || o.noProbes {
		return nil
	}
	image := k8sProbeImage(r)
	if image == "" {
		return []k8sCheck{{Name: name, Result: k8sWarn, Detail: "the render names no aerolvm image, so no probe ran"}}
	}
	remote := r.remote()
	var caPEM []byte
	rootsWhy := ""
	if s := k8sDigStr(remote, "caBundleSecret", "name"); s != "" && k8sURLHostPort(k8sDigStr(remote, "apiURL")) != "" {
		// ca.crt is a CA bundle, which is public.
		raw, err := env.kubectl(ctx, "get", "secret", s, "-n", o.namespace, "-o", `jsonpath={.data.ca\.crt}`)
		if err == nil {
			caPEM, err = base64.StdEncoding.DecodeString(string(raw))
		}
		// The Secrets row already fails on these; the API probe then
		// checks against the system roots and says why.
		switch {
		case err != nil:
			rootsWhy = fmt.Sprintf("Secret %s (caBundleSecret) could not be read: %v", s, err)
		case len(caPEM) == 0:
			rootsWhy = fmt.Sprintf("Secret %s (caBundleSecret) has an empty ca.crt", s)
		}
		if rootsWhy != "" {
			caPEM = nil
		}
	}
	pods := k8sPlanProbes(r, image, caPEM != nil)
	for i := range pods {
		if pods[i].name == "operator" {
			pods[i].rootsWhy = rootsWhy
		}
	}
	// In default mode, the NetworkPolicy probe (k8sNetpolStart).
	netpol := !r.podMode
	var np k8sNetpolRun
	dry := !r.podMode && r.workerTemplate != nil
	// The dry run goes in the worker namespace when it exists. Before the
	// install it does not, so the probe namespace stands in for it, with
	// its Pod Security labels from the render.
	dryNS, standIn := r.workerNS, false
	labels := map[string]any{k8sProbeLabel: "true"}
	if dry {
		if _, err := env.kubectl(ctx, "get", "namespace", dryNS, "-o", "name"); err != nil {
			dryNS, standIn = o.probeNS, true
			for k, v := range r.namespaces[r.workerNS] {
				if strings.HasPrefix(k, "pod-security.kubernetes.io/") {
					labels[k] = v
				}
			}
		}
	}
	items := []any{map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": o.probeNS, "labels": labels}}}
	if caPEM != nil {
		items = append(items, map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": k8sProbeCABundle, "namespace": o.probeNS}, "data": map[string]any{"ca.crt": string(caPEM)}})
	}
	// remove deletes the namespace, on Ctrl-C too: ctx is cancelled then,
	// so the delete gets its own. A namespace it cannot delete is named,
	// as the stopped run prints only that row.
	remove := func(args ...string) []k8sCheck {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if _, err := env.kubectl(dctx, append([]string{"delete", "namespace", o.probeNS, "--wait=false"}, args...)...); err != nil {
			return []k8sCheck{{Name: k8sProbeLeft, Result: k8sWarn,
				Detail: "namespace " + o.probeNS + " is left: " + err.Error() + ". aerolvm k8s preflight --cleanup deletes it"}}
		}
		return nil
	}
	raw, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items})
	if o.probeNSAsked != nil {
		o.probeNSAsked.Store(true)
	}
	if _, err := env.kubectlIn(ctx, raw, "create", "-f", "-"); err != nil {
		// kubectl makes the List's items one by one, so the namespace may
		// be there with its ConfigMap refused, or made just before a
		// Ctrl-C ended kubectl.
		what := "namespace " + o.probeNS
		if caPEM != nil {
			what += " and its ConfigMap " + k8sProbeCABundle
		}
		return append([]k8sCheck{{Name: name, Result: k8sFail, Detail: "cannot make " + what + ": " + err.Error() +
			". Preflight needs the rights `aerolvm k8s preflight --help` lists; or leave the probes out with --no-probes"}},
			remove("--ignore-not-found")...)
	}
	defer func() { checks = append(checks, remove()...) }()
	if err := k8sWaitServiceAccount(ctx, env, o.probeNS); err != nil {
		return []k8sCheck{{Name: name, Result: k8sFail, Detail: err.Error()}}
	}
	if dry {
		checks = append(checks, k8sPrivilegedDryRun(ctx, env, r, dryNS, standIn))
	}
	if netpol {
		np = k8sNetpolStart(ctx, env, o, image, k8sNetpolPlace(r))
		defer func() { checks = append(checks, np.remove(ctx, env)...) }()
	}
	var made []k8sProbePod
	create := func(p k8sProbePod) {
		raw, _ := json.Marshal(k8sProbePodObject(o.probeNS, p, o.probeTimeout))
		if _, err := env.kubectlIn(ctx, raw, "create", "-f", "-"); err != nil {
			if p.netpol {
				np.why = "the cluster refused its pod " + p.name + ": " + oneLine(err.Error())
				return
			}
			checks = append(checks, k8sCheck{Name: "the probe for " + p.what, Result: k8sFail,
				Detail: "the cluster refused its pod: " + err.Error() + ". A policy that refuses it may refuse the pods AerolVM makes there too"})
			return
		}
		made = append(made, p)
	}
	for _, p := range pods {
		create(p)
	}
	// The dialers start only once the listener takes connections, and the
	// other probes run meanwhile.
	if np.pods != nil {
		if np.why = k8sNetpolWaitTarget(ctx, env, o, np.ns); np.why == "" {
			for _, p := range np.pods {
				create(p)
			}
		}
	}
	list := k8sWaitProbes(ctx, env, o, len(made))
	var api *k8sProbePeer
	var cells []k8sCellDial
	var open, shut *k8sNetpolDial
	for _, p := range made {
		if p.netpol {
			d := k8sNetpolRead(ctx, env, o, np.target, p, list)
			if p.name == k8sNetpolOpen {
				open = &d
			} else {
				shut = &d
			}
			continue
		}
		rows, dials, peer := k8sProbeRows(ctx, env, o, image, p, list)
		checks = append(checks, rows...)
		cells = append(cells, dials...)
		if peer != nil {
			api = peer
		}
	}
	for _, c := range cells {
		checks = append(checks, k8sCellCheck(c, api, r.workerEgress))
	}
	if shut != nil && (shut.outcome == k8sNetpolDropped || shut.outcome == k8sNetpolRefused) {
		np.gone = k8sNetpolListenerGone(ctx, env, np.ns)
	}
	if netpol {
		checks = append(checks, k8sNetpolCheck(np, open, shut, o.acceptUnenforcedNP))
	}
	return checks
}

// k8sWaitServiceAccount waits for ns's default ServiceAccount: Kubernetes
// refuses a pod in a namespace until it has one.
func k8sWaitServiceAccount(ctx context.Context, env k8sEnv, ns string) error {
	deadline := time.Now().Add(k8sProbeSAWait)
	for {
		_, err := env.kubectl(ctx, "get", "serviceaccount", "default", "-n", ns, "-o", "name")
		if err == nil {
			return nil
		}
		if !k8sNotFound(err) {
			return fmt.Errorf("cannot read ServiceAccount default in namespace %s: %v", ns, err)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("namespace %s got no default ServiceAccount in %s, so it takes no pod: is kube-controller-manager running?", ns, k8sProbeSAWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(k8sProbePoll):
		}
	}
}

// k8sPrivilegedDryRun makes the worker pod as the chart renders it, as a
// server-side dry run in ns. In a stand-in namespace a refusal only warns:
// a policy that exempts the worker namespace by name refuses it there.
func k8sPrivilegedDryRun(ctx context.Context, env k8sEnv, r *k8sRendered, ns string, standIn bool) k8sCheck {
	name := "the worker namespace admits the worker pod"
	where := "namespace " + ns
	if standIn {
		where = "namespace " + ns + ", standing in for " + r.workerNS + " (not made yet) with its Pod Security labels"
	}
	// The PriorityClass and the ServiceAccount (with
	// audit.credentials.serviceAccount.create) are the chart's own, made by
	// the install: before it, admission would refuse the pod for either
	// alone, and the row would blame the namespace's policy.
	spec := map[string]any{}
	if s, ok := k8sDig(r.workerTemplate, "spec").(map[string]any); ok {
		for k, v := range s {
			spec[k] = v
		}
	}
	delete(spec, "priorityClassName")
	delete(spec, "serviceAccountName")
	delete(spec, "serviceAccount")
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"generateName": "aerolvm-preflight-worker-", "namespace": ns},
		"spec":     spec}
	raw, _ := json.Marshal(pod)
	_, err := env.kubectlIn(ctx, raw, "create", "--dry-run=server", "-f", "-")
	switch {
	case err == nil:
		return k8sCheck{Name: name, Result: k8sPass, Detail: "a dry run of the worker pod, privileged, passes admission in " + where}
	case strings.Contains(err.Error(), " is invalid"):
		return k8sCheck{Name: name, Result: k8sWarn, Detail: "not checked: the API found the worker pod invalid before admission: " + err.Error()}
	case standIn:
		return k8sCheck{Name: name, Result: k8sWarn, Detail: "a dry run of the worker pod, privileged, is refused in " + where + ": " + err.Error() +
			". If your policy exempts " + r.workerNS + " by name, this is expected; else exempt it, as its worker pods run privileged containers, or use install.mode: pod"}
	}
	return k8sCheck{Name: name, Result: k8sFail, Detail: "a dry run of the worker pod, privileged, is refused in " + where + ": " + err.Error() +
		". Exempt " + ns + " from that policy (Pod Security, Kyverno or Gatekeeper), as its worker pods run privileged containers, or use install.mode: pod"}
}

// k8sWaitProbes reads the probe pods until each has ended or cannot pull
// its image, or the timeout passes.
func k8sWaitProbes(ctx context.Context, env k8sEnv, o k8sPreflightOptions, want int) k8sProbePods {
	deadline := time.Now().Add(o.probeTimeout)
	var list k8sProbePods
	for want > 0 {
		var next k8sProbePods
		raw, err := env.kubectl(ctx, "get", "pods", "-n", o.probeNS, "-o", "json")
		if err == nil {
			err = json.Unmarshal(raw, &next)
		}
		list.err = err
		if err == nil {
			list = next
			if k8sProbesDone(list, want) {
				break
			}
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return list
		case <-time.After(k8sProbePoll):
		}
	}
	return list
}

func k8sProbesDone(list k8sProbePods, want int) bool {
	if len(list.Items) < want {
		return false
	}
	for _, p := range list.Items {
		if p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" && k8sPullFailure(p.Status.ContainerStatuses) == "" {
			return false
		}
	}
	return true
}

// k8sPullFailure is why the first container that cannot pull its image
// cannot, "" when none.
func k8sPullFailure(cs []k8sProbeContainerStatus) string {
	for _, c := range cs {
		w := c.State.Waiting
		if w != nil && (w.Reason == "ErrImagePull" || w.Reason == "ImagePullBackOff" || w.Reason == "InvalidImageName") {
			if w.Message != "" {
				return w.Message
			}
			return w.Reason
		}
	}
	return ""
}

// k8sCellDial is a dial of the cell (the link or the join), judged once
// the API URL's answer is known.
type k8sCellDial struct {
	row, what             string
	status, stage, detail string
	fix                   string
	peer                  *k8sProbePeer
	// addr is the IP and port the TCP dial reached; worker is set on a
	// worker pool's dial, which the chart's worker egress policy governs.
	addr   string
	worker bool
}

// k8sProbeRows reads one probe pod: its rows, its dials of the cell, and
// who answered at the API URL when it dialed it.
func k8sProbeRows(ctx context.Context, env k8sEnv, o k8sPreflightOptions, image string, p k8sProbePod, list k8sProbePods) ([]k8sCheck, []k8sCellDial, *k8sProbePeer) {
	probe := "the probe for " + p.what
	i := slices.IndexFunc(list.Items, func(it k8sProbeItem) bool { return it.Metadata.Name == p.name })
	if i < 0 && list.err != nil {
		return []k8sCheck{{Name: probe, Result: k8sFail, Detail: "cannot list the pods in namespace " + o.probeNS + ": " + list.err.Error()}}, nil, nil
	}
	if i < 0 {
		return []k8sCheck{{Name: probe, Result: k8sFail, Detail: "pod " + o.probeNS + "/" + p.name + " is gone"}}, nil, nil
	}
	st := list.Items[i].Status
	if msg := k8sPullFailure(st.ContainerStatuses); msg != "" {
		return []k8sCheck{{Name: probe, Result: k8sFail, Detail: "the nodes for " + p.what + " cannot pull " + image + ": " + msg +
			". Let those nodes reach the registry, or a mirror of it, with its pull secret if it is private"}}, nil, nil
	}
	for _, c := range st.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" {
			return []k8sCheck{{Name: probe, Result: k8sFail, Detail: fmt.Sprintf("no node took it in %s: %s. Check %s's nodeSelector and tolerations against your nodes' labels and taints, or let the node pool scale up and run preflight again",
				o.probeTimeout, k8sOr(c.Message, c.Reason), p.what)}}, nil, nil
		}
	}
	var rows []k8sCheck
	var cells []k8sCellDial
	var api *k8sProbePeer
	for _, c := range p.containers {
		role, _ := c["name"].(string)
		code, ended := 0, false
		for _, cs := range st.ContainerStatuses {
			if cs.Name == role && cs.State.Terminated != nil {
				code, ended = cs.State.Terminated.ExitCode, true
			}
		}
		if !ended {
			rows = append(rows, k8sCheck{Name: probe, Result: k8sFail, Detail: fmt.Sprintf("its %s check did not end in %s (pod %s)", role, o.probeTimeout, k8sOr(st.Phase, "not started"))})
			continue
		}
		logs, err := env.kubectl(ctx, "logs", "-n", o.probeNS, p.name, "-c", role)
		if role == k8sProbeClass {
			row := k8sCheck{Name: "a pod runs in " + p.what, Result: k8sPass, Detail: "a restricted pod ran to its end"}
			if code != 0 {
				row.Result, row.Detail = k8sFail, fmt.Sprintf("a restricted pod ended with exit code %d: %s. Install that RuntimeClass's handler on the nodes it schedules to, or change podMode.runtimeClasses", code, k8sFirstLine(logs))
			}
			rows = append(rows, row)
			continue
		}
		if err != nil {
			rows = append(rows, k8sCheck{Name: probe, Result: k8sFail, Detail: fmt.Sprintf("cannot read its %s check's log (exit code %d): %v", role, code, err)})
			continue
		}
		var rep k8sProbeReport
		if json.Unmarshal(logs, &rep) != nil {
			if code == 2 && strings.Contains(string(logs), "flag provided but not defined") {
				rows = append(rows, k8sCheck{Name: probe, Result: k8sWarn, Detail: "image " + image + " has no sandboxd preflight --dial, so its " + role + " check did not run: a later release has it"})
				continue
			}
			rows = append(rows, k8sCheck{Name: probe, Result: k8sFail, Detail: fmt.Sprintf("its %s check gave no report (exit code %d): %s", role, code, k8sFirstLine(logs))})
			continue
		}
		if len(rep.Checks) == 0 && role == k8sProbeMachine {
			rows = append(rows, k8sCheck{Name: probe, Result: k8sFail, Detail: fmt.Sprintf("its %s check gave an empty report (exit code %d)", role, code)})
		}
		// Each target dialed gets its row: one the report leaves out fails.
		for _, target := range k8sDialTargets(c) {
			if !slices.ContainsFunc(rep.Checks, func(ch k8sProbeCheck) bool { return ch.Name == "dial "+target }) {
				rep.Checks = append(rep.Checks, k8sProbeCheck{Name: "dial " + target, Status: "fail",
					Detail: fmt.Sprintf("the probe's report (exit code %d) names no dial of it", code)})
			}
		}
		for _, ch := range rep.Checks {
			target := strings.TrimPrefix(ch.Name, "dial ")
			switch role {
			case k8sProbeMachine:
				rows = append(rows, k8sCheck{Name: p.what + ": " + ch.Name, Result: k8sProbeResult(ch.Status), Detail: k8sWithFix(ch.Detail, k8sMachineFix(ch.Name, ch.Fix))})
			case k8sProbeAPI:
				row := k8sCheck{Name: "the operator reaches the API URL (" + target + ")", Result: k8sProbeResult(ch.Status)}
				// A certificate was shown and did not check: say what
				// it was checked against, before the fix.
				shown, note := row.Result == k8sFail && ch.Stage == "tls" && ch.Peer != nil, ""
				switch {
				case shown && p.tradedCA && strings.Contains(ch.Detail, k8sUnknownAuthority):
					// Only the roots it was checked against may be
					// wrong: the trade brings the CA bundle the operator
					// checks the API URL with.
					row.Result = k8sWarn
					note = ". It was checked against the system roots, as no caBundleSecret is set: the operator checks the API URL against the CA bundle the enrollment trade brings, which nothing here holds yet"
				case shown && p.tradedCA:
					note = ". The CA bundle the enrollment trade brings cannot fix this: it changes only which roots the certificate is checked against"
				case shown && p.rootsWhy != "":
					note = ". It was checked against the system roots, as " + p.rootsWhy
				}
				row.Detail = k8sWithFix(ch.Detail+note, ch.Fix)
				rows = append(rows, row)
				api = ch.Peer
			case k8sProbeEnroll:
				rows = append(rows, k8sCheck{Name: "the operator reaches the enrollment URL (" + target + ")", Result: k8sProbeResult(ch.Status),
					Detail: k8sWithFix(ch.Detail, ch.Fix)})
			case k8sProbeLink:
				cells = append(cells, k8sCellDial{row: "the gateways reach the link endpoint " + target, what: "link",
					status: ch.Status, stage: ch.Stage, detail: ch.Detail, fix: ch.Fix, peer: ch.Peer})
			case k8sProbeJoin:
				verb := " reaches"
				if p.name == "gateways" {
					verb = " reach"
				}
				cells = append(cells, k8sCellDial{row: p.what + verb + " the join URL (" + target + ")", what: "join",
					status: ch.Status, stage: ch.Stage, detail: ch.Detail, fix: ch.Fix, peer: ch.Peer, addr: ch.Addr, worker: p.name != "gateways"})
			}
		}
		// A report with no offers comes from a preflight given no settings
		// to read: it says nothing of the runtimes.
		if role == k8sProbeMachine && len(p.runtimes) > 0 && len(rep.Offers)+len(rep.NotOffered) > 0 {
			rows = append(rows, k8sOffersRow(p, rep))
		}
	}
	return rows, cells, api
}

// k8sOffersRow says whether a pool's machines offer each runtime the pool
// asks for.
func k8sOffersRow(p k8sProbePod, rep k8sProbeReport) k8sCheck {
	name := p.what + " offers its runtimes"
	var missing []string
	for _, rt := range p.runtimes {
		if slices.Contains(rep.Offers, rt) {
			continue
		}
		why := "not offered"
		for _, n := range rep.NotOffered {
			if n.Runtime == rt {
				why = n.Why
			}
		}
		missing = append(missing, rt+" ("+why+")")
	}
	if len(missing) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: "it asks for " + strings.Join(p.runtimes, ", ") + ", and its machines lack " + strings.Join(missing, "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(p.runtimes, ", ")}
}

// k8sCellCheck judges a dial of the cell before the install. A closed way
// out fails. No TLS answer yet only warns: the cell does not run before the
// trade (ER20). An answer that hints at a device ending TLS warns too.
func k8sCellCheck(c k8sCellDial, api *k8sProbePeer, egress *k8sEgress) k8sCheck {
	// The probe pod has none of the chart's NetworkPolicies, so its dial
	// can get through where a worker's will not.
	if c.worker && egress != nil {
		if ap, err := netip.ParseAddrPort(c.addr); err == nil && !egress.allows(ap) {
			return k8sCheck{Name: c.row, Result: k8sFail, Detail: "the probe reached " + c.addr + ", but the chart's worker egress NetworkPolicy (" + egress.name +
				") will not let a worker reach it: it lets workers reach public addresses and networkPolicy.extraEgressCIDRs, and " + ap.Addr().String() +
				" is neither. Add it to networkPolicy.extraEgressCIDRs, as " + netip.PrefixFrom(ap.Addr(), ap.Addr().BitLen()).String() + " or the range it is in"}
		}
	}
	after := "After the trade, each gateway checks the cell's real chain on every link dial, and the AerolCluster's Enrolled condition (reason Linked) shows the link holds: `aerolvm k8s verify` checks both"
	if c.what == "join" {
		after = "When a node joins, it checks the join port's certificate against the cell's CA"
	}
	switch {
	case c.status == "ok" && c.peer != nil:
		var why []string
		if !slices.Contains(c.peer.IssuerOrg, k8sAerolOrg) {
			why = append(why, "its issuer ("+c.peer.IssuerDN+") is not an AerolVM CA")
		}
		if api != nil && c.peer.SPKISHA256 != "" && c.peer.SPKISHA256 == api.SPKISHA256 {
			why = append(why, "it answers with the API URL's key")
		}
		if api != nil && c.peer.IssuerDN != "" && c.peer.IssuerDN == api.IssuerDN {
			why = append(why, "it answers under the API URL's issuer ("+api.IssuerDN+")")
		}
		if len(why) > 0 {
			return k8sCheck{Name: c.row, Result: k8sWarn, Detail: "a device may be terminating TLS; the " + c.what + " needs TLS passed through: " +
				strings.Join(why, ", and ") + ". The AerolVM name is a hint, not a trust check: anyone can make a CA with it. " + after}
		}
		return k8sCheck{Name: c.row, Result: k8sPass, Detail: strings.TrimSuffix(c.detail, " (not checked against a CA)") +
			". Not checked against a CA, as nothing here holds the cell's yet. " + after}
	case c.status == "ok":
		return k8sCheck{Name: c.row, Result: k8sPass, Detail: c.detail}
	case c.stage == "tls" && c.peer == nil:
		return k8sCheck{Name: c.row, Result: k8sWarn, Detail: "TCP connects, but the cell does not answer TLS yet: it runs only after the trade, or something on the way ends TLS (" + c.detail + "). " + after}
	}
	return k8sCheck{Name: c.row, Result: k8sProbeResult(c.status), Detail: k8sWithFix(c.detail, c.fix)}
}

func k8sProbeResult(status string) string {
	switch status {
	case "ok":
		return k8sPass
	case "warn":
		return k8sWarn
	}
	return k8sFail
}

// k8sWithFix is a sandboxd row's detail with its fix, as one sentence
// pair.
func k8sWithFix(detail, fix string) string {
	if fix == "" {
		return detail
	}
	return detail + ". " + strings.ToUpper(fix[:1]) + fix[1:]
}

func k8sFirstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return k8sOr(s, "no output")
}

func k8sOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// k8sEgress is the egress rules of the chart's worker NetworkPolicy that
// can let a worker reach an address outside the cluster: its ipBlock
// rules, each with the ports it opens (none is every port).
type k8sEgress struct {
	name  string
	rules []k8sEgressRule
}

type k8sEgressRule struct {
	cidr   netip.Prefix
	except []netip.Prefix
	ports  []k8sEgressPort
	// all is set for a rule with no "to": it opens every address.
	all bool
}

type k8sEgressPort struct {
	protocol      string
	port, endPort int
}

// k8sWorkerEgress reads a rendered NetworkPolicy, nil unless it is an
// egress policy on the worker pods.
func k8sWorkerEgress(doc map[string]any) *k8sEgress {
	types, _ := k8sDig(doc, "spec", "policyTypes").([]any)
	if k8sDigStr(doc, "spec", "podSelector", "matchLabels", k8sComponent) != "worker" || !slices.Contains(types, any("Egress")) {
		return nil
	}
	e := &k8sEgress{name: k8sDigStr(doc, "metadata", "name")}
	rules, _ := k8sDig(doc, "spec", "egress").([]any)
	for _, raw := range rules {
		var ports []k8sEgressPort
		ps, _ := k8sDig(raw, "ports").([]any)
		for _, p := range ps {
			port, _ := k8sDig(p, "port").(int)
			end, _ := k8sDig(p, "endPort").(int)
			ports = append(ports, k8sEgressPort{protocol: k8sOr(k8sDigStr(p, "protocol"), "TCP"), port: port, endPort: end})
		}
		to, _ := k8sDig(raw, "to").([]any)
		if len(to) == 0 {
			e.rules = append(e.rules, k8sEgressRule{all: true, ports: ports})
		}
		for _, peer := range to {
			cidr, err := netip.ParsePrefix(k8sDigStr(peer, "ipBlock", "cidr"))
			if err != nil {
				continue // a pod or namespace selector: inside the cluster
			}
			rule := k8sEgressRule{cidr: cidr.Masked(), ports: ports}
			ex, _ := k8sDig(peer, "ipBlock", "except").([]any)
			for _, x := range ex {
				if p, err := netip.ParsePrefix(fmt.Sprint(x)); err == nil {
					rule.except = append(rule.except, p.Masked())
				}
			}
			e.rules = append(e.rules, rule)
		}
	}
	return e
}

// allows says whether a worker may open a TCP connection to ap.
func (e *k8sEgress) allows(ap netip.AddrPort) bool {
	ip := ap.Addr().Unmap()
	for _, r := range e.rules {
		if !r.all && (!r.cidr.Contains(ip) || slices.ContainsFunc(r.except, func(x netip.Prefix) bool { return x.Contains(ip) })) {
			continue
		}
		if len(r.ports) == 0 {
			return true
		}
		for _, p := range r.ports {
			// A named port (a string) never matches here: no Service
			// names the cell's port.
			if p.protocol == "TCP" && (int(ap.Port()) == p.port || p.endPort > 0 && int(ap.Port()) >= p.port && int(ap.Port()) <= p.endPort) {
				return true
			}
		}
	}
	return false
}

// k8sProbeCleanup deletes every probe namespace a killed run left.
func k8sProbeCleanup(ctx context.Context, env k8sEnv) (string, error) {
	out, err := env.kubectl(ctx, "delete", "namespace", "-l", k8sProbeLabel+"=true", "--wait=false")
	return strings.TrimSpace(string(out)), err
}

// The NetworkPolicy probe (#2776). In default mode the chart's
// NetworkPolicies around the workers and the gateways are the second
// network wall, after sandboxd's own firewall in each worker. A network
// plugin that does not enforce NetworkPolicy ignores them without a word:
// the Amazon VPC CNI on its defaults, flannel on its own, k3s started with
// --disable-network-policy and no other enforcer.
//
// So two probe pods, on one node, dial a listener of the probe's own: one
// under a deny-all egress policy, which must not get through, and one
// under an allow-all egress policy, which must. The second shows the
// listener answers at all, and gets out on a plugin that shuts in a pod no
// policy lets out (the VPC CNI in strict mode). The listener is a target
// no cluster-wide policy allows by name (a cluster's own policies often
// let every pod reach the Kubernetes API): a pod in a second probe
// namespace, on a random high port, behind a Service, with an allow-all
// ingress policy for strict mode. Each dialer tries every 5 seconds for a
// minute, as a plugin may put a new pod's policy in place late: the shut
// pod fails the row only if its last try still connects.
const (
	k8sRuleNetpol   = "the network plugin enforces NetworkPolicy"
	k8sNetpolLabel  = "aerolvm.io/netpol-probe"
	k8sNetpolOpen   = "netpol-open"
	k8sNetpolShut   = "netpol-shut"
	k8sNetpolTarget = "netpol-target"
	k8sNetpolRole   = "dial"
	k8sNetpolAccept = "--accept-unenforced-network-policy"
	// k8sNetpolTries and k8sNetpolEvery: each dialer tries this many
	// times, this many seconds apart.
	k8sNetpolTries = 12
	k8sNetpolEvery = 5
	// k8sNetpolFix names the settings that turn enforcement on.
	k8sNetpolFix = `Turn on a plugin that enforces it: the Amazon VPC CNI with its network policy agent on (enableNetworkPolicy: "true"), Calico, or Cilium. k3s started with --disable-network-policy needs another enforcer, and flannel on its own enforces nothing. Or give ` + k8sNetpolAccept + ` to install anyway: the install record notes it`
)

// k8sNetpolPort is the listener's port, a random high one: no policy of
// the cluster's names it. Tests stand in for it.
var k8sNetpolPort = func() int {
	b := make([]byte, 2)
	_, _ = rand.Read(b)
	return 20000 + (int(b[0])<<8|int(b[1]))%40000
}

// What a NetworkPolicy probe's dial came to.
const (
	k8sNetpolConnected = "connected"
	k8sNetpolRefused   = "refused"
	k8sNetpolDropped   = "dropped"
	k8sNetpolUnknown   = "unknown"
)

type k8sNetpolDial struct{ outcome, detail string }

// k8sNetpolRun is the probe's state: the address the dialers try, why it
// cannot run (when it cannot), the target namespace it made, and the two
// dialer pods to make with the other probes.
type k8sNetpolRun struct {
	target, why, ns string
	pods            []k8sProbePod
	// gone is why the listener was not up for the whole run, read after
	// it: then a shut pod held back proves nothing.
	gone string
}

// k8sNetpolTargetNS is the listener's namespace, beside the probe one.
func k8sNetpolTargetNS(probeNS string) string { return probeNS + "-target" }

// k8sNetpolStart makes the target (its namespace, ingress policy, Service
// and listener pod) and the dialers' egress policies, and plans the two
// dialers on one node of place. A step that fails leaves why set, and the
// row "not proven".
func k8sNetpolStart(ctx context.Context, env k8sEnv, o k8sPreflightOptions, image string, place k8sPlace) k8sNetpolRun {
	tns := k8sNetpolTargetNS(o.probeNS)
	port := k8sNetpolPort()
	run := k8sNetpolRun{ns: tns}
	raw, _ := json.Marshal(k8sNetpolTargetObjects(tns, port))
	if _, err := env.kubectlIn(ctx, raw, "create", "-f", "-"); err != nil {
		run.why = "cannot make its target namespace " + tns + ", its Service and its ingress policy: " + oneLine(err.Error()) +
			". Preflight needs create on namespaces, services and networkpolicies"
		return run
	}
	if err := k8sWaitServiceAccount(ctx, env, tns); err != nil {
		run.why = oneLine(err.Error())
		return run
	}
	raw, _ = json.Marshal(k8sNetpolListener(tns, image, port, o.probeTimeout))
	if _, err := env.kubectlIn(ctx, raw, "create", "-f", "-"); err != nil {
		run.why = "the cluster refused its target pod: " + oneLine(err.Error())
		return run
	}
	out, err := env.kubectl(ctx, "get", "service", k8sNetpolTarget, "-n", tns, "-o", "jsonpath={.spec.clusterIP}")
	ip := strings.TrimSpace(string(out))
	switch {
	case err != nil:
		run.why = "cannot read its target Service's address: " + oneLine(err.Error())
		return run
	case net.ParseIP(ip) == nil:
		run.why = fmt.Sprintf("its target Service has no cluster IP (%q)", ip)
		return run
	}
	run.target = net.JoinHostPort(ip, fmt.Sprint(port))
	raw, _ = json.Marshal(k8sNetpolPolicies(o.probeNS))
	if _, err := env.kubectlIn(ctx, raw, "create", "-f", "-"); err != nil {
		run.why = "cannot make its NetworkPolicies in namespace " + o.probeNS + ": " + oneLine(err.Error()) + ". Preflight needs create on networkpolicies there"
		return run
	}
	run.pods = k8sNetpolPods(image, run.target, place)
	return run
}

// k8sNetpolWaitTarget waits, up to the probe timeout, until the listener
// pod is Ready (its readiness probe connected to it) and its Service's
// EndpointSlice has a ready address. Until then a dial to the Service is
// refused whatever the policy, and the shut pod, which stops at the first
// try held back, would pass a plugin that does not enforce. It is "" once
// the target is ready, else why the probe is not proven.
func k8sNetpolWaitTarget(ctx context.Context, env k8sEnv, o k8sPreflightOptions, ns string) string {
	deadline := time.Now().Add(o.probeTimeout)
	for {
		state, why := k8sNetpolTargetState(ctx, env, ns)
		if why != "" || state == "" {
			return why
		}
		if !time.Now().Before(deadline) {
			return fmt.Sprintf("its target pod did not take connections in %s (%s)", o.probeTimeout, state)
		}
		select {
		case <-ctx.Done():
			return "stopped before its target pod took connections: " + ctx.Err().Error()
		case <-time.After(k8sProbePoll):
		}
	}
}

// k8sNetpolTargetState reads the listener once. state is "" when it is
// ready, else what it is waiting on; why is set when it never will be,
// or cannot be read.
func k8sNetpolTargetState(ctx context.Context, env k8sEnv, ns string) (state, why string) {
	pod, err := k8sNetpolTargetPod(ctx, env, ns)
	if err != nil {
		return "", "cannot read its target pod: " + oneLine(err.Error()) + ". Preflight needs list on pods in namespace " + ns
	}
	if pod == nil {
		return "pod not seen yet", ""
	}
	st := pod.Status
	if msg := k8sPullFailure(st.ContainerStatuses); msg != "" {
		return "", "its target pod's image cannot be pulled: " + oneLine(msg)
	}
	if st.Phase == "Succeeded" || st.Phase == "Failed" {
		return "", "its target pod ended (" + st.Phase + ") before it took connections"
	}
	ready := false
	for _, c := range st.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" {
			return "pod " + k8sOr(st.Phase, "Pending") + ": " + oneLine(k8sOr(c.Message, c.Reason)), ""
		}
		ready = ready || (c.Type == "Ready" && c.Status == "True")
	}
	if !ready {
		return "pod " + k8sOr(st.Phase, "Pending") + ", not Ready", ""
	}
	raw, err := env.kubectl(ctx, "get", "endpointslices", "-n", ns, "-l", "kubernetes.io/service-name="+k8sNetpolTarget, "-o", "json")
	var slices struct {
		Items []struct {
			Endpoints []struct {
				Conditions struct {
					Ready *bool `json:"ready"`
				} `json:"conditions"`
			} `json:"endpoints"`
		} `json:"items"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &slices)
	}
	if err != nil {
		return "", "cannot read its target Service's EndpointSlices: " + oneLine(err.Error()) + ". Preflight needs list on endpointslices in namespace " + ns
	}
	for _, s := range slices.Items {
		for _, e := range s.Endpoints {
			// No ready field is an unknown state, which Kubernetes reads as ready.
			if e.Conditions.Ready == nil || *e.Conditions.Ready {
				return "", ""
			}
		}
	}
	return "pod Ready, but its Service has no ready endpoint yet", ""
}

// k8sNetpolTargetPod is the listener pod, nil when it is not there.
func k8sNetpolTargetPod(ctx context.Context, env k8sEnv, ns string) (*k8sProbeItem, error) {
	var pods k8sProbePods
	raw, err := env.kubectl(ctx, "get", "pods", "-n", ns, "-o", "json")
	if err == nil {
		err = json.Unmarshal(raw, &pods)
	}
	if err != nil {
		return nil, err
	}
	for i := range pods.Items {
		if pods.Items[i].Metadata.Name == k8sNetpolTarget {
			return &pods.Items[i], nil
		}
	}
	return nil, nil
}

// k8sNetpolListenerGone reads the listener after the dialers ended. It is
// why the listener was not up for their whole run: not Running, not
// Ready, or restarted. "" when it was. A listener that ended or restarted
// mid-run refuses the shut pod's tries whatever the policy.
func k8sNetpolListenerGone(ctx context.Context, env k8sEnv, ns string) string {
	pod, err := k8sNetpolTargetPod(ctx, env, ns)
	switch {
	case err != nil:
		return "cannot read it after the run: " + oneLine(err.Error())
	case pod == nil:
		return "it is gone"
	case pod.Status.Phase != "Running":
		return "it is " + k8sOr(pod.Status.Phase, "not running")
	}
	for _, c := range pod.Status.ContainerStatuses {
		if c.RestartCount > 0 {
			return fmt.Sprintf("its container restarted (restart count %d)", c.RestartCount)
		}
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == "Ready" && c.Status == "True" {
			return ""
		}
	}
	return "it is no longer Ready"
}

// remove deletes the target namespace, on Ctrl-C too.
func (run k8sNetpolRun) remove(ctx context.Context, env k8sEnv) []k8sCheck {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if _, err := env.kubectl(dctx, "delete", "namespace", run.ns, "--wait=false", "--ignore-not-found"); err != nil {
		return []k8sCheck{{Name: k8sProbeLeft, Result: k8sWarn,
			Detail: "namespace " + run.ns + " is left: " + err.Error() + ". aerolvm k8s preflight --cleanup deletes it"}}
	}
	return nil
}

// k8sNetpolTargetObjects are the target namespace (a probe namespace, so
// --cleanup finds it), the listener's Service, and an allow-all ingress
// policy for the listener.
func k8sNetpolTargetObjects(ns string, port int) map[string]any {
	sel := map[string]any{k8sNetpolLabel: "target"}
	return map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{
		map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns, "labels": map[string]any{k8sProbeLabel: "true"}}},
		map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": k8sNetpolTarget, "namespace": ns},
			"spec": map[string]any{"selector": sel, "ports": []any{map[string]any{"port": port, "targetPort": port, "protocol": "TCP"}}}},
		map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": map[string]any{"name": "aerolvm-netpol-target", "namespace": ns},
			"spec": map[string]any{"podSelector": map[string]any{"matchLabels": sel}, "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{}}}},
	}}
}

// k8sNetpolListener is the target: a restricted pod that accepts TCP on
// port and closes each connection. The aerolvm image has no listener of
// its own; Debian's perl-base, which every Debian image has, does.
func k8sNetpolListener(ns, image string, port int, timeout time.Duration) map[string]any {
	// Its life covers the wait for it (up to timeout), then the dialers'
	// run (up to timeout more), and their tries: 2×timeout+90s with the
	// pod's own 30s. A listener that ended mid-run would refuse the shut
	// pod's next try, whatever the policy.
	life := 2*timeout + k8sNetpolTries*k8sNetpolEvery*time.Second
	c := k8sProbeContainer("listen", image)
	c["command"] = []any{"perl", "-MIO::Socket::INET", "-e",
		fmt.Sprintf(`alarm %d; my $s = IO::Socket::INET->new(LocalPort => %d, Listen => 16, ReuseAddr => 1) or die "listen: $!"; while (1) { my $c = $s->accept or next; close $c }`,
			int(life/time.Second)+30, port)}
	c["ports"] = []any{map[string]any{"containerPort": port, "protocol": "TCP"}}
	// Ready means it listens: the dialers wait for it (k8sNetpolWaitTarget).
	c["readinessProbe"] = map[string]any{"tcpSocket": map[string]any{"port": port}, "periodSeconds": 1}
	p := k8sProbePod{name: k8sNetpolTarget, labels: map[string]any{k8sNetpolLabel: "target"}, containers: []map[string]any{c}}
	return k8sProbePodObject(ns, p, life)
}

// k8sNetpolPolicies are the two dialers' policies: deny-all egress for the
// shut pod, allow-all egress for the open one.
func k8sNetpolPolicies(ns string) map[string]any {
	pol := func(name, sel string, egress []any) any {
		spec := map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{k8sNetpolLabel: sel}}, "policyTypes": []any{"Egress"}}
		if egress != nil {
			spec["egress"] = egress
		}
		return map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": name, "namespace": ns, "labels": map[string]any{k8sProbeLabel: "true"}}, "spec": spec}
	}
	return map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{
		pol("aerolvm-netpol-deny", "shut", nil),
		pol("aerolvm-netpol-allow", "open", []any{map[string]any{}}),
	}}
}

// k8sNetpolDialScript dials target with sandboxd preflight up to
// k8sNetpolTries times, k8sNetpolEvery seconds apart, and prints the last
// report: the shut pod stops once two tries in a row are held back at
// TCP, the open pod once a try gets through (a TLS failure is a
// connection: the listener speaks no TLS). --insecure: the dial only asks
// who answered.
func k8sNetpolDialScript(target string, shut bool) string {
	// Two in a row: kube-proxy's "no endpoints" reject can outlast the
	// EndpointSlice's ready address for a moment.
	stop := `*'"tcp"'*) h=$((h+1)); [ "$h" -ge 2 ] && break ;; *) h=0 ;;`
	if !shut {
		stop = `*'"tcp"'*|*'"dns"'*) ;; *) break ;;`
	}
	return fmt.Sprintf(`i=0; h=0; while :; do sleep %d; i=$((i+1)); out=$(sandboxd preflight --dial %s --insecure -o json); case "$out" in %s esac; [ "$i" -ge %d ] && break; done; printf '%%s\n' "$out"`,
		k8sNetpolEvery, target, stop, k8sNetpolTries)
}

// k8sNetpolPods are the two dialers, on one node: the shut pod goes where
// place puts it (a worker pool's nodes, never a virtual node such as
// Fargate's), and the open pod must share its node.
func k8sNetpolPods(image, target string, place k8sPlace) []k8sProbePod {
	pod := func(name, sel, what string, shut bool) k8sProbePod {
		c := k8sProbeContainer(k8sNetpolRole, image)
		c["command"] = []any{"sh", "-c", k8sNetpolDialScript(target, shut)}
		return k8sProbePod{name: name, what: what, place: place, labels: map[string]any{k8sNetpolLabel: sel}, netpol: true, containers: []map[string]any{c}}
	}
	open := pod(k8sNetpolOpen, "open", "a pod allowed out", false)
	open.affinity = map[string]any{"podAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": []any{map[string]any{
		"labelSelector": map[string]any{"matchLabels": map[string]any{k8sNetpolLabel: "shut"}}, "topologyKey": "kubernetes.io/hostname"}}}}
	return []k8sProbePod{pod(k8sNetpolShut, "shut", "a pod under a deny-all policy", true), open}
}

// k8sNetpolPlace is where the dialers go: the first worker pool's nodes,
// as a worker's own traffic leaves from there.
func k8sNetpolPlace(r *k8sRendered) k8sPlace {
	pools, _ := k8sDig(r.cluster, "workerPools").([]any)
	if len(pools) == 0 {
		return k8sPlace{}
	}
	return k8sPlaceOf(pools[0])
}

// k8sNetpolRead is what probe p's dial of target came to.
func k8sNetpolRead(ctx context.Context, env k8sEnv, o k8sPreflightOptions, target string, p k8sProbePod, list k8sProbePods) k8sNetpolDial {
	unknown := func(why string) k8sNetpolDial { return k8sNetpolDial{outcome: k8sNetpolUnknown, detail: why} }
	i := slices.IndexFunc(list.Items, func(it k8sProbeItem) bool { return it.Metadata.Name == p.name })
	switch {
	case i < 0 && list.err != nil:
		return unknown("cannot list the pods in namespace " + o.probeNS + ": " + list.err.Error())
	case i < 0:
		return unknown("pod " + o.probeNS + "/" + p.name + " is gone")
	}
	st := list.Items[i].Status
	if msg := k8sPullFailure(st.ContainerStatuses); msg != "" {
		return unknown("its image cannot be pulled: " + msg)
	}
	for _, c := range st.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" {
			return unknown("no node took its pod: " + k8sOr(c.Message, c.Reason))
		}
	}
	code, ended := 0, false
	for _, cs := range st.ContainerStatuses {
		if cs.Name == k8sNetpolRole && cs.State.Terminated != nil {
			code, ended = cs.State.Terminated.ExitCode, true
		}
	}
	if !ended {
		return unknown(fmt.Sprintf("its dial did not end in %s (pod %s)", o.probeTimeout, k8sOr(st.Phase, "not started")))
	}
	logs, err := env.kubectl(ctx, "logs", "-n", o.probeNS, p.name, "-c", k8sNetpolRole)
	if err != nil {
		return unknown(fmt.Sprintf("cannot read its log (exit code %d): %v", code, err))
	}
	var rep k8sProbeReport
	if json.Unmarshal(logs, &rep) != nil {
		return unknown(fmt.Sprintf("it gave no report (exit code %d): %s", code, k8sFirstLine(logs)))
	}
	i = slices.IndexFunc(rep.Checks, func(ch k8sProbeCheck) bool { return ch.Name == "dial "+target })
	if i < 0 {
		return unknown(fmt.Sprintf("its report (exit code %d) names no dial of %s", code, target))
	}
	ch := rep.Checks[i]
	switch {
	case ch.Status == "ok", ch.Stage == "tls":
		// TCP connected; a TLS failure after it is still a connection.
		return k8sNetpolDial{outcome: k8sNetpolConnected, detail: ch.Detail}
	case ch.Stage == "tcp" && strings.Contains(ch.Detail, "refused"):
		return k8sNetpolDial{outcome: k8sNetpolRefused, detail: ch.Detail}
	case ch.Stage == "tcp" && strings.Contains(ch.Detail, "no answer"):
		return k8sNetpolDial{outcome: k8sNetpolDropped, detail: ch.Detail}
	}
	return unknown(ch.Detail)
}

// k8sNetpolCheck is the row the two dialers come to. A shut pod whose last
// try got through fails it, or warns with accept (--accept-unenforced-network-policy).
// A shut pod held back passes only when the open pod got through: else
// nothing is proven, as the listener may not answer at all.
func k8sNetpolCheck(np k8sNetpolRun, open, shut *k8sNetpolDial, accept bool) k8sCheck {
	const name = k8sRuleNetpol
	target, why := np.target, np.why
	notProven := func(d string) k8sCheck { return k8sCheck{Name: name, Result: k8sSkip, Detail: "not proven: " + d} }
	switch {
	case why != "":
		return notProven(why)
	case open == nil || shut == nil:
		return notProven("its dialer pods did not run")
	case shut.outcome == k8sNetpolConnected:
		detail := fmt.Sprintf("a pod under a deny-all egress NetworkPolicy still reached the probe's listener at %s on its last try, a minute after its first: this cluster's network plugin does not enforce NetworkPolicy, so the chart's policies around the workers and the gateways would hold nothing, and sandboxd's own firewall in each worker would be the only network wall", target)
		if accept {
			return k8sCheck{Name: name, Result: k8sWarn, Detail: detail + ". Accepted with " + k8sNetpolAccept + ": the install record notes it"}
		}
		return k8sCheck{Name: name, Result: k8sFail, Detail: detail + ". " + k8sNetpolFix}
	case shut.outcome == k8sNetpolUnknown:
		return notProven("the pod under a deny-all policy: " + shut.detail)
	case open.outcome != k8sNetpolConnected:
		return notProven(fmt.Sprintf("the pod allowed out did not reach the probe's listener at %s either (%s), so it is not known why the pod under a deny-all policy did not", target, open.detail))
	case np.gone != "":
		return notProven(fmt.Sprintf("the probe's listener was not up for the whole run (%s), so the pod under a deny-all policy being held back proves nothing", np.gone))
	}
	how := "its traffic was dropped"
	if shut.outcome == k8sNetpolRefused {
		how = "it was refused at once: the plugin rejects rather than drops"
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("a pod under a deny-all egress policy could not reach the probe's listener at %s (%s), and a pod allowed out could", target, how)}
}

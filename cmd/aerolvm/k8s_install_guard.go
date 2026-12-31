package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// What k8s install and uninstall do to a cluster they share: a
// customer's on-prem cluster runs their own apps next to the cell. The
// install takes nothing it did not make (a namespace, a node, a
// cert-manager object), and the uninstall removes only what it made.

// k8sDNSLabel is a Kubernetes name of one DNS label (RFC 1123): a
// namespace, a release, a cell. Each goes into YAML unquoted, so nothing
// else may.
var k8sDNSLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// k8sDNSSubdomain is a Kubernetes object name (RFC 1123 subdomain): an
// issuer.
var k8sDNSSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// k8sLabelValue is a label value, such as a zone.
var k8sLabelValue = regexp.MustCompile(`^([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?$`)

// k8sLabelKey is a label key: an optional DNS prefix and a name.
var k8sLabelKey = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)

// k8sDNSName is a public DNS name: the cell's domain.
var k8sDNSName = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.)+[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)

// k8sSystemNamespace is a namespace the cell never takes: Kubernetes' own,
// default, and cert-manager's.
func k8sSystemNamespace(ns string) bool {
	return strings.HasPrefix(ns, "kube-") || ns == "default" || ns == "cert-manager" || ns == k8sNodeSetupNS || ns == k8sCheckNS
}

// k8sCheckNames refuses a name that is not a Kubernetes name, before it
// reaches YAML or a command.
func k8sCheckNames(names map[string]string, re *regexp.Regexp, what string) error {
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, flag := range keys {
		if v := names[flag]; v != "" && (!re.MatchString(v) || len(v) > 253) {
			return fmt.Errorf("%s %q is not %s", flag, v, what)
		}
	}
	return nil
}

// k8sSelectorOK checks a node selector's keys and values.
func k8sSelectorOK(flag string, sel map[string]string) error {
	for k, v := range sel {
		if !k8sLabelKey.MatchString(k) || !k8sLabelValue.MatchString(v) {
			return fmt.Errorf("%s %s=%s is not a label", flag, k, v)
		}
	}
	return nil
}

// k8sNodePod is a pod as the guards read it.
type k8sNodePod struct {
	ns, name, node, phase string
	labels                map[string]string
	ownerKinds            []string
	cpuMilli, memMiB      int64 // requests, all containers
}

func (p k8sNodePod) daemonSet() bool { return slices.Contains(p.ownerKinds, "DaemonSet") }

func (p k8sNodePod) done() bool { return p.phase == "Succeeded" || p.phase == "Failed" }

// aerolvm is a pod of AerolVM's: the chart's, the operator's or the
// install's own.
func (p k8sNodePod) aerolvm() bool {
	return p.labels["app.kubernetes.io/name"] == "aerolvm" || p.labels["app.kubernetes.io/managed-by"] == "aerolvm-operator" ||
		p.labels["app.kubernetes.io/name"] == "aerolvm-ring-wrap" || p.labels["aerolvm.io/cluster"] != ""
}

// k8sReadPods reads pods: in ns, or every namespace when ns is "".
func k8sReadPods(ctx context.Context, env k8sEnv, ns string) ([]k8sNodePod, error) {
	args := []string{"get", "pods", "-A", "-o", "json"}
	if ns != "" {
		args = []string{"-n", ns, "get", "pods", "-o", "json"}
	}
	raw, err := env.kubectl(ctx, args...)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Namespace       string            `json:"namespace"`
				Name            string            `json:"name"`
				Labels          map[string]string `json:"labels"`
				OwnerReferences []struct {
					Kind string `json:"kind"`
				} `json:"ownerReferences"`
			} `json:"metadata"`
			Spec struct {
				NodeName       string            `json:"nodeName"`
				Containers     []k8sReqContainer `json:"containers"`
				InitContainers []k8sReqContainer `json:"initContainers"`
				Overhead       map[string]string `json:"overhead"`
			} `json:"spec"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("reading pods: %v", err)
	}
	pods := make([]k8sNodePod, 0, len(list.Items))
	for _, it := range list.Items {
		p := k8sNodePod{ns: it.Metadata.Namespace, name: it.Metadata.Name, node: it.Spec.NodeName, phase: it.Status.Phase, labels: it.Metadata.Labels}
		for _, o := range it.Metadata.OwnerReferences {
			p.ownerKinds = append(p.ownerKinds, o.Kind)
		}
		p.cpuMilli, p.memMiB = k8sPodRequests(it.Spec.Containers, it.Spec.InitContainers, it.Spec.Overhead)
		pods = append(pods, p)
	}
	return pods, nil
}

// k8sReqContainer is a container's requests, and an init container's
// restartPolicy (Always: a sidecar).
type k8sReqContainer struct {
	RestartPolicy string `json:"restartPolicy"`
	Resources     struct {
		Requests map[string]string `json:"requests"`
	} `json:"resources"`
}

func (c k8sReqContainer) requests() (milli, mib int64) {
	if q, ok := c.Resources.Requests["cpu"]; ok {
		milli = k8sQuantityMilli(q)
	}
	if q, ok := c.Resources.Requests["memory"]; ok {
		mib, _ = k8sQuantityMiB(q)
	}
	return milli, mib
}

// k8sPodRequests is what the scheduler holds for a pod on its node, per
// resource: the larger of its containers' sum (with its sidecars) and
// each init container's own request (with the sidecars started before
// it), plus the pod's overhead (its RuntimeClass's). Counting the
// containers alone would miss an init container that asks for more.
func k8sPodRequests(containers, inits []k8sReqContainer, overhead map[string]string) (milli, mib int64) {
	var sideM, sideB, initM, initB int64
	for _, c := range inits {
		m, b := c.requests()
		if c.RestartPolicy == "Always" {
			sideM, sideB = sideM+m, sideB+b
			initM, initB = max(initM, sideM), max(initB, sideB)
			continue
		}
		initM, initB = max(initM, sideM+m), max(initB, sideB+b)
	}
	var appM, appB int64
	for _, c := range containers {
		m, b := c.requests()
		appM, appB = appM+m, appB+b
	}
	milli, mib = max(initM, appM+sideM), max(initB, appB+sideB)
	if q, ok := overhead["cpu"]; ok {
		milli += k8sQuantityMilli(q)
	}
	if q, ok := overhead["memory"]; ok {
		m, _ := k8sQuantityMiB(q)
		mib += m
	}
	return milli, mib
}

// k8sQuantityMilli is a CPU quantity in millicores: "250m", "2", "0.5".
func k8sQuantityMilli(s string) int64 {
	s = strings.TrimSpace(s)
	if m, ok := strings.CutSuffix(s, "m"); ok {
		n, _ := k8sQuantityCPU(m)
		return n
	}
	var f float64
	if _, err := fmt.Sscanf(s, "%g", &f); err != nil || f < 0 {
		return 0
	}
	return int64(f * 1000)
}

// claimNamespace decides whether the install may use namespace ns, and
// records whether it made it (key in the record): a namespace it made is
// deleted by uninstall, and one it found stays. A namespace that holds a
// workload of someone else's is taken only with --adopt-namespace.
func (i *k8sInstaller) claimNamespace(ctx context.Context, ns, key string) (created bool, err error) {
	switch i.mark.data[key] {
	case "created":
		return true, nil
	case "found":
		return false, nil
	}
	raw, err := i.env.kubectl(ctx, "get", "namespace", ns, "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, fmt.Errorf("reading namespace %s: %w", ns, err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		// Recorded once made (namespaces), not now.
		return true, nil
	}
	pods, err := k8sReadPods(ctx, i.env, ns)
	if err != nil {
		return false, fmt.Errorf("reading namespace %s's pods: %w", ns, err)
	}
	var others []string
	for _, p := range pods {
		if !p.aerolvm() && !p.done() {
			others = append(others, p.name)
		}
	}
	if len(others) > 0 && !i.o.adoptNamespace {
		return false, fmt.Errorf("namespace %s is there already and runs pods that are not AerolVM's (%s): the cell takes a namespace of its own. Give another --namespace, or --adopt-namespace to share it (uninstall then leaves it, and deletes only AerolVM's objects in it)",
			ns, k8sNameList(others))
	}
	i.mark.data[key] = "found"
	return false, nil
}

// k8sNamespaceOwner is a namespace's name and the helm release that made
// it: "" when it is not there, and an empty release when helm did not
// make it.
func (i *k8sInstaller) k8sNamespaceOwner(ctx context.Context, ns string) (name, release, releaseNS string, err error) {
	raw, err := i.env.kubectl(ctx, "get", "namespace", ns, "--ignore-not-found", "-o", `jsonpath={.metadata.name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-namespace}`)
	if err != nil {
		return "", "", "", fmt.Errorf("reading namespace %s: %w", ns, err)
	}
	f := strings.Split(strings.TrimSpace(string(raw)), "\t")
	for len(f) < 3 {
		f = append(f, "")
	}
	return f[0], f[1], f[2], nil
}

// checkWorkerNamespace refuses a worker namespace that is there and is
// not this release's: the chart makes it (privileged pods run there),
// and helm takes over no namespace another release, or no release,
// made. One of this release's that runs someone else's pods is refused
// too. A new one is recorded only once helm has made it
// (recordWorkerNamespace): helm can still fail before then.
func (i *k8sInstaller) checkWorkerNamespace(ctx context.Context) error {
	ns := i.o.workerNamespace
	if i.mark.data["worker-namespace-made"] == "created" {
		return nil
	}
	name, rel, relNS, err := i.k8sNamespaceOwner(ctx, ns)
	if err != nil {
		return err
	}
	if name == "" {
		i.workerNSNew = true
		return nil
	}
	switch {
	case rel == "":
		return fmt.Errorf("namespace %s is there already, and no helm release made it: the chart makes the worker namespace (privileged pods run there). Give another --worker-namespace", ns)
	case rel != i.o.release || relNS != i.o.namespace:
		return fmt.Errorf("namespace %s is helm release %s's (in namespace %s): the chart makes the worker namespace (privileged pods run there), and takes none of another release's. Give another --worker-namespace", ns, rel, relNS)
	}
	pods, err := k8sReadPods(ctx, i.env, ns)
	if err != nil {
		return fmt.Errorf("reading namespace %s's pods: %w", ns, err)
	}
	var others []string
	for _, p := range pods {
		if !p.aerolvm() && !p.done() {
			others = append(others, p.name)
		}
	}
	if len(others) > 0 {
		return fmt.Errorf("namespace %s runs pods that are not AerolVM's (%s): the worker namespace runs privileged pods, so it is AerolVM's alone. Move them, or give another --worker-namespace", ns, k8sNameList(others))
	}
	// This release's, from a helm run outside this command: kept by
	// uninstall, as it does not know who made it.
	if i.mark.data["worker-namespace-made"] == "" {
		i.mark.data["worker-namespace-made"] = "found"
	}
	return nil
}

// recordWorkerNamespace records the worker namespace as made once helm
// has made it for this release.
func (i *k8sInstaller) recordWorkerNamespace(ctx context.Context) error {
	if i.o.dryRun {
		return nil
	}
	name, rel, relNS, err := i.k8sNamespaceOwner(ctx, i.o.workerNamespace)
	if err != nil {
		return err
	}
	if name == "" || rel != i.o.release || relNS != i.o.namespace {
		return nil
	}
	i.mark.data["worker-namespace-made"] = "created"
	return i.writeMarker(ctx)
}

// checkSharedNodes refuses worker nodes that run someone else's
// workloads: a worker pod takes its whole node, at a high priority, so
// the other pods there would be pushed off over time. DaemonSets stay;
// they run on every node.
func (i *k8sInstaller) checkSharedNodes(pods []k8sNodePod, nodes []string, all int) error {
	if i.o.allowSharedNodes {
		return nil
	}
	var others []string
	for _, p := range pods {
		if slices.Contains(nodes, p.node) && !p.daemonSet() && !p.done() && !p.aerolvm() &&
			p.ns != i.o.namespace && p.ns != i.o.workerNamespace {
			others = append(others, p.ns+"/"+p.name+" on "+p.node)
		}
	}
	if len(others) > 0 {
		sort.Strings(others)
		if all == 1 {
			return fmt.Errorf("this cluster has one node, and it runs other workloads (%s): give --allow-shared-nodes to run the worker beside them. The worker then takes only the room their requests leave, less --worker-headroom per cent; it still runs at a high priority, so a pod of theirs that grows may be the one pushed off. For production, keep nodes for AerolVM",
				k8sNameList(others))
		}
		return fmt.Errorf("the worker nodes run other workloads (%s): a worker pod takes its whole node, at a high priority, so those pods would be pushed off. Label nodes kept for AerolVM and give them in --worker-nodes, or --allow-shared-nodes to share them anyway",
			k8sNameList(others))
	}
	return nil
}

// k8sCMObject is a cert-manager or approver-policy object.
type k8sCMObject struct{ kind, ns, name, instance, managedBy string }

func (o k8sCMObject) String() string {
	if o.ns == "" {
		return o.kind + " " + o.name
	}
	return o.kind + " " + o.ns + "/" + o.name
}

// k8sCertManagerKinds are the kinds whose objects go with cert-manager's
// CRDs, and k8sApproverPolicyKind the one that goes with approver-policy's.
var k8sCertManagerKinds = []string{"certificates.cert-manager.io", "issuers.cert-manager.io", "clusterissuers.cert-manager.io"}

const k8sApproverPolicyKind = "certificaterequestpolicies.policy.cert-manager.io"

// foreignCMObjects lists the objects of kinds the install did not make.
// Deleting cert-manager (or approver-policy) deletes its CRDs, and every
// object of theirs in the cluster with them.
func (un *k8sUninstaller) foreignCMObjects(ctx context.Context, kinds []string) ([]string, error) {
	u := un.u
	caNS := cmpOrStr(un.mark.data["ca-namespace"], "cert-manager")
	ours := map[string]bool{}
	if un.mark.data["cas"] == "new" {
		for _, n := range []string{"ClusterIssuer aerolvm-root", "ClusterIssuer aerolvm-data-plane-ca", "ClusterIssuer aerolvm-selfsigned",
			"Certificate " + caNS + "/aerolvm-root", "Certificate " + caNS + "/aerolvm-data-plane-ca"} {
			ours[n] = true
		}
	}
	for _, n := range []string{"aerolvm-operator-sub-ca", "aerolvm-nodes", "aerolvm-operator-webhook-ca", "aerolvm-operator-webhook", "aerolvm-edge"} {
		ours["CertificateRequestPolicy "+n] = true
	}
	var foreign []string
	for _, kind := range kinds {
		if !k8sHasCRD(ctx, un.env, kind) {
			continue
		}
		raw, err := un.env.kubectl(ctx, "get", kind, "-A", "-o", "json")
		if err != nil {
			return nil, fmt.Errorf("listing %s: %w", kind, err)
		}
		if strings.TrimSpace(string(raw)) == "" {
			continue
		}
		var list struct {
			Items []struct {
				Kind     string `json:"kind"`
				Metadata struct {
					Namespace string            `json:"namespace"`
					Name      string            `json:"name"`
					Labels    map[string]string `json:"labels"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("listing %s: %v", kind, err)
		}
		for _, it := range list.Items {
			o := k8sCMObject{kind: it.Kind, ns: it.Metadata.Namespace, name: it.Metadata.Name,
				instance: it.Metadata.Labels["app.kubernetes.io/instance"], managedBy: it.Metadata.Labels["app.kubernetes.io/managed-by"]}
			// The chart's and the operator's, in the cell's namespaces.
			cell := (o.ns == u.namespace || o.ns == u.workerNamespace) && (o.instance == u.release || o.managedBy == "aerolvm-operator")
			if !ours[o.String()] && !cell {
				foreign = append(foreign, o.String())
			}
		}
	}
	sort.Strings(foreign)
	return foreign, nil
}

// k8sCMRequest is a CertificateRequest as the CA approval reads it.
type k8sCMRequest struct {
	Metadata struct {
		Name            string            `json:"name"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Username  string `json:"username"`
		IsCA      bool   `json:"isCA"`
		IssuerRef struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"issuerRef"`
	} `json:"spec"`
	Status struct {
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

// k8sTrialIssuer is the issuer each new CA's request must name.
var k8sTrialIssuer = map[string]string{"aerolvm-root": "aerolvm-selfsigned", "aerolvm-data-plane-ca": "aerolvm-root"}

// trialRequest says whether r is the request cert-manager made for the
// install's CA cert, and nothing else: asked by cert-manager's own
// account, for a CA, from the issuer the CA names, owned by the
// Certificate, and with no verdict yet.
func trialRequest(r k8sCMRequest, cert, cmAccount string) bool {
	if r.Metadata.Annotations["cert-manager.io/certificate-name"] != cert || r.Spec.Username != cmAccount || !r.Spec.IsCA ||
		r.Spec.IssuerRef.Name != k8sTrialIssuer[cert] || r.Spec.IssuerRef.Kind != "ClusterIssuer" {
		return false
	}
	owned := false
	for _, o := range r.Metadata.OwnerReferences {
		owned = owned || o.Kind == "Certificate" && o.Name == cert
	}
	for _, c := range r.Status.Conditions {
		if (c.Type == "Approved" || c.Type == "Denied") && c.Status == "True" {
			return false
		}
	}
	return owned
}

var errK8sCARenewal = errors.New("renewal")

// approveTrialCA approves the install's new CA's request, once: on the
// run that made the CA, and only a request cert-manager made for it. On
// any later run a request of that CA (a renewal, a new key) is a
// person's to approve; the install stops and says how.
func (i *k8sInstaller) approveTrialCA(ctx context.Context, ns, cert string) error {
	cmAccount := "system:serviceaccount:" + i.cmNamespace + ":" + i.cmAccount
	cond := func() string {
		return fmt.Sprintf(`{"type":"Approved","status":"True","reason":"AerolvmInstaller","message":"aerolvm k8s install approves this CA once","lastTransitionTime":%q}`,
			i.now().UTC().Format(time.RFC3339))
	}
	for try := 0; try < 60; try++ {
		ready, _ := i.env.kubectl(ctx, "-n", ns, "get", "certificate", cert, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
		if strings.TrimSpace(string(ready)) == "True" {
			return nil
		}
		raw, _ := i.env.kubectl(ctx, "-n", ns, "get", "certificaterequests", "-o", "json")
		var list struct {
			Items []k8sCMRequest `json:"items"`
		}
		_ = json.Unmarshal(raw, &list)
		for _, r := range list.Items {
			if !trialRequest(r, cert, cmAccount) {
				continue
			}
			if i.mark.data["cas-approved"] != "" {
				return fmt.Errorf("%w: the CA %s waits for a new certificate (CertificateRequest %s/%s): a renewal, or a new key. The install approves a CA once, on the run that made it. Check the request, then approve it yourself: cmctl approve -n %s %s",
					errK8sCARenewal, cert, ns, r.Metadata.Name, ns, r.Metadata.Name)
			}
			// Appended to its conditions; a request with none yet has no
			// list to append to. One that fails is tried again next round.
			if _, err := i.env.kubectl(ctx, "-n", ns, "patch", "certificaterequest", r.Metadata.Name, "--subresource=status", "--type=json",
				"-p", `[{"op":"add","path":"/status/conditions/-","value":`+cond()+`}]`); err != nil {
				if _, err := i.env.kubectl(ctx, "-n", ns, "patch", "certificaterequest", r.Metadata.Name, "--subresource=status", "--type=json",
					"-p", `[{"op":"add","path":"/status/conditions","value":[`+cond()+`]}]`); err != nil {
					i.step("CertificateRequest %s is not approved yet; trying again", r.Metadata.Name)
				}
			}
		}
		if err := i.sleep(ctx); err != nil {
			return err
		}
	}
	return fmt.Errorf("the CA %s in namespace %s did not become Ready", cert, ns)
}

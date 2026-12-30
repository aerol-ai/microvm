package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The one-click EKS stack's managed mode (packaging/eks/aerolvm-eks.yaml:
// its installer's /tmp/values.yaml, then /tmp/values-raft-log.yaml, then
// /tmp/values-managed.yaml) renders a remote cell the chart accepts: the
// enrollment token's Secret, the trial CAs, the data ring, and the IRSA
// role on exactly the accounts DataRingRole trusts. The release is
// aerolvm in aerolvm-system, as the installer installs it, so the
// accounts' names are the ones the role's trust names.
func TestChartEKSStackManagedValues(t *testing.T) {
	accounts := map[string]map[string]any{}
	var remote map[string]any
	for _, doc := range eksManagedRender(t) {
		meta := dig(doc, "metadata")
		switch doc["kind"] {
		case "ServiceAccount":
			ns, _ := meta["namespace"].(string)
			name, _ := meta["name"].(string)
			accounts[ns+":"+name] = dig(meta, "annotations")
		case "AerolCluster":
			remote = dig(doc, "spec", "orchestrator", "remote")
		}
	}
	if remote == nil {
		t.Fatal("the managed stack's values render no remote cell")
	}
	for key, want := range map[string]string{
		"apiURL": "https://api.cell-1.example", "joinURL": "https://join.cell-1.example:443",
		"enrollURL": "https://enroll.link.example",
	} {
		if remote[key] != want {
			t.Errorf("spec.orchestrator.remote.%s = %v, want %s", key, remote[key], want)
		}
	}
	for path, want := range map[string]string{
		"enrollmentTokenSecret.name": "aerolvm-enrollment-token", "dataPlaneCASecret.name": "aerolvm-data-plane-ca-chain",
		"dataRing.wrappedKeySecret.name": "aerolvm-data-ring", "dataRing.keyStoreSecret.name": "aerolvm-key-store",
		"dataRing.provider": "awskms", "subCAIssuerRef.kind": "ClusterIssuer", "subCAIssuerRef.name": "aerolvm-root",
	} {
		keys := strings.Split(path, ".")
		if got := dig(remote, keys[:len(keys)-1]...)[keys[len(keys)-1]]; got != want {
			t.Errorf("spec.orchestrator.remote.%s = %v, want %s", path, got, want)
		}
	}

	// DataRingRole's trust, read from the template: each account it names
	// must exist and carry the role. (The chart puts the same annotations
	// on the node account in aerolvm-system too, where a remote cell runs
	// no node: the role does not trust it, so it gets nothing.)
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// DataRingRole's AssumeRolePolicyDocument alone: other roles name
	// these accounts too (IssuerWriterRole trusts the gateways' for a
	// role of its own).
	trust := dataRingTrust(t, raw)
	trusted := regexp.MustCompile(`"system:serviceaccount:([a-z0-9-]+:[a-z0-9-]+)"`).FindAllStringSubmatch(trust, -1)
	if len(trusted) != 2 {
		t.Fatalf("DataRingRole's trust names %d accounts, want the nodes' and the gateways'", len(trusted))
	}
	const role = "arn:aws:iam::ACCOUNT:role/aerolvm-DataRingRole"
	for _, m := range trusted {
		ann, ok := accounts[m[1]]
		if !ok {
			t.Errorf("DataRingRole trusts %s, which the chart does not make", m[1])
			continue
		}
		if ann["eks.amazonaws.com/role-arn"] != role {
			t.Errorf("%s has no eks.amazonaws.com/role-arn %s: its pods cannot reach the data ring's key", m[1], role)
		}
	}
}

// dataRingTrust is the text of DataRingRole's AssumeRolePolicyDocument in
// the stack's template: a !Sub of the policy and its variables.
func dataRingTrust(t *testing.T, template []byte) string {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(template, &doc); err != nil {
		t.Fatal(err)
	}
	n := doc.Content[0]
	for _, key := range []string{"Resources", "DataRingRole", "Properties", "AssumeRolePolicyDocument"} {
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				next = n.Content[i+1]
			}
		}
		if next == nil {
			t.Fatalf("the template has no %s on the way to DataRingRole's trust", key)
		}
		n = next
	}
	if n.Tag != "!Sub" || n.Kind != yaml.SequenceNode || len(n.Content) != 2 {
		t.Fatalf("DataRingRole's trust is %s %v, want !Sub [policy, variables]", n.Tag, n.Kind)
	}
	return n.Content[0].Value
}

// eksManagedRender is the chart as a managed stack installs it.
func eksManagedRender(t *testing.T) []map[string]any {
	t.Helper()
	return eksStackRender(t, eksStackValuesFiles(t), "values.yaml", "values-raft-log.yaml", "values-managed.yaml")
}

// eksEdgeDomain is the Domain the edge's tests give the stack.
const eksEdgeDomain = "cell-1.edge.example"

// eksEdgeFiles is the installer's values files with /tmp/values-edge.yaml
// filled in as the installer does it (yaml_str quotes each value: JSON).
func eksEdgeFiles(t *testing.T) map[string]string {
	t.Helper()
	files := eksStackValuesFiles(t)
	body, ok := files["values-edge.yaml"]
	if !ok {
		t.Fatal("the stack's installer writes no /tmp/values-edge.yaml")
	}
	files["values-edge.yaml"] = strings.NewReplacer(`${q_domain}`, `"`+eksEdgeDomain+`"`,
		`${q_acme}`, `"https://acme.edge.example"`).Replace(body)
	if strings.Contains(files["values-edge.yaml"], "${") {
		t.Fatalf("values-edge.yaml has a variable this test does not fill in:\n%s", files["values-edge.yaml"])
	}
	return files
}

// The same with the edge (Domain and AcmeDnsHost from the launch link):
// the installer's /tmp/values-edge.yaml, given to helm last, renders a
// remote cell whose gateways sit behind an internet-facing Network Load
// Balancer that keeps the clients' addresses, with the edge's certificate
// through acme-dns. The edge makes no sandbox token issuer: one at
// https://<Domain> would be trusted through a certificate for a name in
// Aerol's zone.
func TestChartEKSStackEdgeValues(t *testing.T) {
	docs := eksStackRender(t, eksEdgeFiles(t), "values.yaml", "values-raft-log.yaml", "values-managed.yaml", "values-edge.yaml")
	var spec map[string]any
	issuers := map[string]bool{}
	for _, doc := range docs {
		if doc["kind"] == "AerolCluster" {
			spec = dig(doc, "spec")
		}
		walkEnv(doc, "SB_IDENTITY_ISSUER_URL", func(v any) { issuers[toString(v)] = true })
	}
	if spec == nil {
		t.Fatal("the edge's values render no AerolCluster")
	}
	if dig(spec, "orchestrator", "remote")["apiURL"] != "https://api.cell-1.example" {
		t.Error("with the edge the cell is no longer remote")
	}
	svc := dig(spec, "gateways", "service")
	if svc["type"] != "LoadBalancer" {
		t.Errorf("spec.gateways.service.type = %v, want LoadBalancer", svc["type"])
	}
	// The load balancer's targets are the pods (ip), so no NodePort for
	// 443 and 2220 on every machine (#2684).
	if v, ok := svc["allocateLoadBalancerNodePorts"]; !ok || v != false {
		t.Errorf("spec.gateways.service.allocateLoadBalancerNodePorts = %v (present %v), want false", v, ok)
	}
	ann := dig(svc, "annotations")
	for k, want := range map[string]string{
		"service.beta.kubernetes.io/aws-load-balancer-type":                    "external",
		"service.beta.kubernetes.io/aws-load-balancer-nlb-target-type":         "ip",
		"service.beta.kubernetes.io/aws-load-balancer-scheme":                  "internet-facing",
		"service.beta.kubernetes.io/aws-load-balancer-target-group-attributes": "preserve_client_ip.enabled=true",
	} {
		if ann[k] != want {
			t.Errorf("the gateways' Service annotation %s = %v, want %s", k, ann[k], want)
		}
	}
	edge := dig(spec, "edge")
	if edge["domain"] != "cell-1.edge.example" || edge["records"] != "aerol" {
		t.Errorf("spec.edge = %v, want domain cell-1.edge.example with records aerol", edge)
	}
	if len(issuers) != 0 {
		t.Errorf("the edge sets SB_IDENTITY_ISSUER_URL %v: no sandbox token issuer may be served at the edge's name", issuers)
	}
}

// walkEnv calls found with the value of every {name: <name>, value: ...}
// under v, and under any YAML text in it: the operator's pod templates are
// a ConfigMap's strings.
func walkEnv(v any, name string, found func(any)) {
	switch x := v.(type) {
	case string:
		var inner any
		if strings.Contains(x, name) && yaml.Unmarshal([]byte(x), &inner) == nil {
			if _, plain := inner.(string); !plain {
				walkEnv(inner, name, found)
			}
		}
	case map[string]any:
		if x["name"] == name {
			if val, ok := x["value"]; ok {
				found(val)
			}
		}
		for _, c := range x {
			walkEnv(c, name, found)
		}
	case []any:
		for _, c := range x {
			walkEnv(c, name, found)
		}
	}
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}

// eksStackRender is helm template of the chart with the named values
// files, in order, as the aerolvm release in aerolvm-system.
func eksStackRender(t *testing.T, files map[string]string, names ...string) []map[string]any {
	t.Helper()
	helm := chartHelm(t)
	dir := t.TempDir()
	var flags []string
	for _, name := range names {
		body, ok := files[name]
		if !ok {
			t.Fatalf("the stack's installer writes no /tmp/%s", name)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		flags = append(flags, "-f", path)
	}
	cmd := exec.Command(helm, append([]string{"template", "aerolvm", filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", "aerolvm-system"}, flags...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the chart refuses the managed stack's values: %v: %s", err, stderr.String())
	}
	return yamlStream(t, stdout.String())
}

func yamlStream(t *testing.T, s string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	dec := yaml.NewDecoder(strings.NewReader(s))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return docs
			}
			t.Fatal(err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
}

// A managed stack turns cert-manager's own approval off, so a request is
// signed only when one of the installer's CertificateRequestPolicies
// (approval_policies, and edge_approval_policy with a Domain) lets it
// through, cert-manager may use that policy, and approver-policy may
// approve for the request's issuer (approveSignerNames). Each certificate
// the chart makes must pass all three, or it waits unsigned: the
// operator never serves its webhook, or the edge never serves
// https://<Domain>. The chart itself grants no one the right to use a
// policy: who may is the installer's to say.
func TestChartEKSStackApprovalPoliciesFitTheChart(t *testing.T) {
	script := eksInstallerScript(t)
	heredoc := func(start string) string {
		t.Helper()
		i := strings.Index(script, start)
		if i < 0 {
			t.Fatalf("the installer has no %q", start)
		}
		body := script[i+len(start):]
		end := strings.Index(body, "\nEOF\n")
		if end < 0 {
			t.Fatalf("the here-document after %q has no EOF line", start)
		}
		return body[:end+1]
	}
	for _, tc := range []struct {
		name string
		edge bool
	}{
		{name: "a managed stack"},
		{name: "a managed stack with the edge", edge: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eksApprovalFits(t, tc.edge, heredoc)
		})
	}
}

func eksApprovalFits(t *testing.T, edge bool, heredoc func(string) string) {
	files := eksStackValuesFiles(t)
	names := []string{"values.yaml", "values-raft-log.yaml", "values-managed.yaml"}
	installed := heredoc("approval_policies() {\n  cat <<'EOF'\n")
	signerValues := files["values-approver-policy.yaml"]
	if edge {
		files = eksEdgeFiles(t)
		names = append(names, "values-edge.yaml")
		installed += strings.ReplaceAll(heredoc("edge_approval_policy() {\n  [ -n \"${DOMAIN:-}\" ] || return 0\n  cat <<EOF\n"),
			"${DOMAIN}", eksEdgeDomain)
		signerValues += heredoc("cat >> /tmp/values-approver-policy.yaml <<'EOF'\n")
	}
	var policies, rbac []map[string]any
	for _, d := range yamlStream(t, installed) {
		switch d["kind"] {
		case "CertificateRequestPolicy":
			policies = append(policies, d)
		case "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding":
			rbac = append(rbac, d)
		}
	}
	var approverValues map[string]any
	if err := yaml.Unmarshal([]byte(signerValues), &approverValues); err != nil {
		t.Fatalf("/tmp/values-approver-policy.yaml is not YAML: %v\n%s", err, signerValues)
	}
	glob := func(pattern, s string) bool {
		return regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$").MatchString(s)
	}
	strs := func(v any) []string {
		list, _ := v.([]any)
		var out []string
		for _, x := range list {
			s, _ := x.(string)
			out = append(out, s)
		}
		return out
	}
	// fits is approver-policy's check, for the fields these certificates
	// and policies use.
	fits := func(p, cert map[string]any, ns string) bool {
		spec, allowed, sel := dig(cert, "spec"), dig(p, "spec", "allowed"), dig(p, "spec", "selector")
		ref := dig(spec, "issuerRef")
		kind, _ := ref["kind"].(string)
		if kind == "" {
			kind = "Issuer"
		}
		// The request copies the Certificate's issuerRef as written: a
		// selector's group matches only a group the chart names.
		if s := dig(sel, "issuerRef"); s != nil && (s["name"] != ref["name"] || s["kind"] != kind ||
			(s["group"] != nil && s["group"] != ref["group"])) {
			return false
		}
		if names := strs(dig(sel, "namespace")["matchNames"]); len(names) > 0 && !slices.Contains(names, ns) {
			return false
		}
		if spec["isCA"] == true && allowed["isCA"] != true {
			return false
		}
		cn, _ := spec["commonName"].(string)
		if cn != "" {
			if want, _ := dig(allowed, "commonName")["value"].(string); !glob(want, cn) {
				return false
			}
		} else if dig(allowed, "commonName")["required"] == true {
			return false
		}
		for _, field := range []string{"dnsNames", "uris"} {
			got := strs(spec[field])
			if len(got) == 0 && dig(allowed, field)["required"] == true {
				return false
			}
			for _, v := range got {
				if !slices.ContainsFunc(strs(dig(allowed, field)["values"]), func(w string) bool { return glob(w, v) }) {
					return false
				}
			}
		}
		// A Certificate that names no usages asks for cert-manager's
		// defaults, and a CA's adds cert sign.
		usages := strs(spec["usages"])
		if len(usages) == 0 {
			usages = []string{"digital signature", "key encipherment"}
			if spec["isCA"] == true {
				usages = append(usages, "cert sign")
			}
		}
		for _, u := range usages {
			if !slices.Contains(strs(allowed["usages"]), u) {
				return false
			}
		}
		return true
	}
	// mayUse: cert-manager's account (it asks for a Certificate's
	// requests) has the use verb on the policy, in ns or cluster-wide.
	mayUse := func(policy, ns string) bool {
		for _, b := range rbac {
			bk := b["kind"]
			if bk != "RoleBinding" && bk != "ClusterRoleBinding" {
				continue
			}
			bns, _ := dig(b, "metadata")["namespace"].(string)
			if bk == "RoleBinding" && bns != ns {
				continue
			}
			subjects, _ := b["subjects"].([]any)
			if !slices.ContainsFunc(subjects, func(s any) bool {
				m, _ := s.(map[string]any)
				return m["kind"] == "ServiceAccount" && m["name"] == "cert-manager" && m["namespace"] == "cert-manager"
			}) {
				continue
			}
			roleRef := dig(b, "roleRef")
			for _, r := range rbac {
				rns, _ := dig(r, "metadata")["namespace"].(string)
				if r["kind"] != roleRef["kind"] || dig(r, "metadata")["name"] != roleRef["name"] || (r["kind"] == "Role" && rns != bns) {
					continue
				}
				rules, _ := r["rules"].([]any)
				for _, x := range rules {
					rule, _ := x.(map[string]any)
					if slices.Contains(strs(rule["apiGroups"]), "policy.cert-manager.io") &&
						slices.Contains(strs(rule["resources"]), "certificaterequestpolicies") &&
						slices.Contains(strs(rule["verbs"]), "use") &&
						(rule["resourceNames"] == nil || slices.Contains(strs(rule["resourceNames"]), policy)) {
						return true
					}
				}
			}
		}
		return false
	}
	signers := strs(dig(approverValues, "app")["approveSignerNames"])
	var certs []string
	for _, doc := range eksStackRender(t, files, names...) {
		switch doc["kind"] {
		case "Role", "ClusterRole":
			rules, _ := doc["rules"].([]any)
			for _, r := range rules {
				rule, _ := r.(map[string]any)
				if groups := strs(rule["apiGroups"]); slices.Contains(groups, "policy.cert-manager.io") || slices.Contains(groups, "*") {
					t.Errorf("%s %v grants rights on approver-policy's API (%v)", doc["kind"], dig(doc, "metadata")["name"], rule)
				}
			}
		case "Certificate":
			name, _ := dig(doc, "metadata")["name"].(string)
			certs = append(certs, name)
			ns, _ := dig(doc, "metadata")["namespace"].(string)
			if ns == "" {
				ns = "aerolvm-system"
			}
			ref := dig(doc, "spec", "issuerRef")
			if !slices.ContainsFunc(policies, func(p map[string]any) bool {
				policy, _ := dig(p, "metadata")["name"].(string)
				return fits(p, doc, ns) && mayUse(policy, ns)
			}) {
				t.Errorf("the chart's Certificate %s (issuer %v) fits none of the installer's CertificateRequestPolicies that cert-manager may use: its request would wait unsigned",
					name, ref)
			}
			signer := fmt.Sprintf("issuers.cert-manager.io/%s.%v", ns, ref["name"])
			if ref["kind"] == "ClusterIssuer" {
				signer = fmt.Sprintf("clusterissuers.cert-manager.io/%v", ref["name"])
			}
			if !slices.Contains(signers, signer) {
				t.Errorf("the chart's Certificate %s has issuer %s, which approver-policy may not approve for (approveSignerNames %v)", name, signer, signers)
			}
		}
	}
	if len(certs) == 0 {
		t.Fatal("the managed render makes no Certificate; the operator's webhook needs one")
	}
	if edge && !slices.Contains(certs, "aerolvm-edge") {
		t.Errorf("with the edge the render makes no Certificate aerolvm-edge (it makes %v)", certs)
	}
}

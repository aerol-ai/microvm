package daemon

import (
	"bytes"
	"errors"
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
	trusted := regexp.MustCompile(`"system:serviceaccount:([a-z0-9-]+:[a-z0-9-]+)"`).FindAllStringSubmatch(string(raw), -1)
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

// eksManagedRender is the chart as a managed stack installs it.
func eksManagedRender(t *testing.T) []map[string]any {
	t.Helper()
	return eksStackRender(t, eksStackValuesFiles(t), "values.yaml", "values-raft-log.yaml", "values-managed.yaml")
}

// The same with the edge (Domain and AcmeDnsHost from the launch link):
// the installer's /tmp/values-edge.yaml, given to helm last, renders a
// remote cell whose gateways sit behind an internet-facing Network Load
// Balancer, with the edge's certificate through acme-dns, and, with the
// sandboxes' issuer, every node told the issuer's address.
func TestChartEKSStackEdgeValues(t *testing.T) {
	for _, tc := range []struct {
		name, issuer string
	}{
		{name: "the edge and the sandboxes' issuer", issuer: "https://cell-1.edge.example"},
		{name: "the edge without the sandboxes' issuer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := eksStackValuesFiles(t)
			body, ok := files["values-edge.yaml"]
			if !ok {
				t.Fatal("the stack's installer writes no /tmp/values-edge.yaml")
			}
			// As the installer fills it in: yaml_str quotes each value (JSON).
			issuerValues := ""
			if tc.issuer != "" {
				issuerValues = `cloudIdentity: { issuerURL: "` + tc.issuer + `" }`
			}
			files["values-edge.yaml"] = strings.NewReplacer(`${q_domain}`, `"cell-1.edge.example"`,
				`${q_acme}`, `"https://acme.edge.example"`, `${issuer_values}`, issuerValues).Replace(body)
			if strings.Contains(files["values-edge.yaml"], "${") {
				t.Fatalf("values-edge.yaml has a variable this test does not fill in:\n%s", files["values-edge.yaml"])
			}
			docs := eksStackRender(t, files, "values.yaml", "values-raft-log.yaml", "values-managed.yaml", "values-edge.yaml")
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
			ann := dig(svc, "annotations")
			for k, want := range map[string]string{
				"service.beta.kubernetes.io/aws-load-balancer-type":            "external",
				"service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
				"service.beta.kubernetes.io/aws-load-balancer-scheme":          "internet-facing",
			} {
				if ann[k] != want {
					t.Errorf("the gateways' Service annotation %s = %v, want %s", k, ann[k], want)
				}
			}
			edge := dig(spec, "edge")
			if edge["domain"] != "cell-1.edge.example" || edge["records"] != "aerol" {
				t.Errorf("spec.edge = %v, want domain cell-1.edge.example with records aerol", edge)
			}
			switch {
			case tc.issuer == "" && len(issuers) != 0:
				t.Errorf("without the sandboxes' issuer the chart sets SB_IDENTITY_ISSUER_URL %v", issuers)
			case tc.issuer != "" && (len(issuers) != 1 || !issuers[tc.issuer]):
				t.Errorf("SB_IDENTITY_ISSUER_URL is %v, want only %s", issuers, tc.issuer)
			}
		})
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
// (approval_policies) lets it through. Each certificate the chart makes
// must fit one, or it waits unsigned and the operator never serves its
// webhook. The chart itself grants no one the right to use a policy: who
// may is the installer's to say.
func TestChartEKSStackApprovalPoliciesFitTheChart(t *testing.T) {
	const start = "approval_policies() {\n  cat <<'EOF'\n"
	script := eksInstallerScript(t)
	i := strings.Index(script, start)
	if i < 0 {
		t.Fatal("the installer writes no approval_policies")
	}
	body := script[i+len(start):]
	var policies []map[string]any
	for _, d := range yamlStream(t, body[:strings.Index(body, "\nEOF\n")+1]) {
		if d["kind"] == "CertificateRequestPolicy" {
			policies = append(policies, d)
		}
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
		if sel["issuerRef"] != nil && (dig(sel, "issuerRef")["name"] != ref["name"] || dig(sel, "issuerRef")["kind"] != kind) {
			return false
		}
		if names := strs(dig(sel, "namespace")["matchNames"]); len(names) > 0 && !slices.Contains(names, ns) {
			return false
		}
		if spec["isCA"] == true && allowed["isCA"] != true {
			return false
		}
		if cn, _ := spec["commonName"].(string); cn != "" {
			if want, _ := dig(allowed, "commonName")["value"].(string); !glob(want, cn) {
				return false
			}
		}
		for _, field := range []string{"dnsNames", "uris"} {
			for _, v := range strs(spec[field]) {
				if !slices.ContainsFunc(strs(dig(allowed, field)["values"]), func(w string) bool { return glob(w, v) }) {
					return false
				}
			}
		}
		for _, u := range strs(spec["usages"]) {
			if !slices.Contains(strs(allowed["usages"]), u) {
				return false
			}
		}
		return true
	}
	var certs int
	for _, doc := range eksManagedRender(t) {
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
			certs++
			ns, _ := dig(doc, "metadata")["namespace"].(string)
			if ns == "" {
				ns = "aerolvm-system"
			}
			if !slices.ContainsFunc(policies, func(p map[string]any) bool { return fits(p, doc, ns) }) {
				t.Errorf("the chart's Certificate %v (issuer %v) fits none of the installer's CertificateRequestPolicies: its request would wait unsigned",
					dig(doc, "metadata")["name"], dig(doc, "spec", "issuerRef"))
			}
		}
	}
	if certs == 0 {
		t.Fatal("the managed render makes no Certificate; the operator's webhook needs one")
	}
}

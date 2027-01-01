package safety

import (
	"cmp"
	"crypto/x509"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// A managed stack's issuer guard, which aerolvm k8s install --managed
// sets up (cmd/aerolvm/k8s_install.go and k8s_install_manifests.go): the
// stack runs the real CLI, so these read what it applied. The cell's root,
// ClusterIssuer aerolvm-root, signs the orchestrator's sub-CA, and a CA
// issuer signs any CA it is asked for. So cert-manager's own approval is
// off, and approver-policy approves by policy: only the operator may get a
// CA from the root. The trial CAs' two requests are approved once, by the
// installer, so no standing right lets anyone else get a CA under the root.

const (
	guardOperatorSA    = "system:serviceaccount:aerolvm-system:aerolvm-operator"
	guardCertManagerSA = "system:serviceaccount:cert-manager:cert-manager"
	guardSubCAPolicy   = "aerolvm-operator-sub-ca"
)

// guardInstall is a managed install's run: what its CLI applied.
func guardInstall(t *testing.T) eksInstallerRun {
	t.Helper()
	run, _ := managedRun(t, eksManagedInstallerEnv(), nil)
	if status, reason, _ := eksRunAnswer(run); status != "SUCCESS" {
		t.Fatalf("the installer answered %s: %s\n%s", status, reason, run.output)
	}
	return run
}

// eksApprovalPolicies is what the install applied for the guard: the
// CertificateRequestPolicies and the RBAC that says who may use them.
func eksApprovalPolicies(t *testing.T, run eksInstallerRun) []map[string]any {
	t.Helper()
	const call = " apply -f -\n"
	for rest := run.log; ; {
		i := strings.Index(rest, call)
		if i < 0 {
			break
		}
		body := rest[i+len(call):]
		end := strings.Index(body, "---- end\n")
		if end < 0 {
			break
		}
		if strings.Contains(body[:end], "kind: CertificateRequestPolicy") {
			var out []map[string]any
			for _, d := range yamlDocs(t, body[:end]) {
				if d != nil {
					out = append(out, d)
				}
			}
			return out
		}
		rest = body[end:]
	}
	t.Fatal("the install applied no CertificateRequestPolicy")
	return nil
}

// guardPin is a pin of the CLI's (k8s_install_manifests.go), by its name.
func guardPin(t *testing.T, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^\s*` + name + `\s*=\s*"([^"]*)"`).FindStringSubmatch(readRepoFile(t, "cmd", "aerolvm", "k8s_install_manifests.go"))
	if m == nil {
		t.Fatalf("the CLI has no %s", name)
	}
	return m[1]
}

func guardKind(objs []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, o := range objs {
		if o["kind"] == kind {
			out = append(out, o)
		}
	}
	return out
}

func guardStr(v any, keys ...string) string {
	s, _ := digAny(v, keys...).(string)
	return s
}

func guardStrs(v any, keys ...string) []string {
	var out []string
	list, _ := digAny(v, keys...).([]any)
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// guardSelects says whether policy p's selector takes a request to the
// issuer of kind and name, as approver-policy and aerolvm k8s preflight
// read it: a field left out, or a wildcard, matches any. A namespaced
// Issuer's requests have no group in the chart, so group "" is any.
func guardSelects(p map[string]any, kind, name, group string) bool {
	match := func(pattern, s string) bool {
		ok, _ := path.Match(pattern, s)
		return pattern == "" || s == "" || ok
	}
	sel := digAny(p, "spec", "selector", "issuerRef")
	return match(guardStr(sel, "name"), name) && match(guardStr(sel, "kind"), kind) && match(guardStr(sel, "group"), group)
}

// guardUsers is everyone the installer's RBAC lets use the policy.
func guardUsers(objs []map[string]any, policy string) []string {
	grants := func(r map[string]any) bool {
		rules, _ := r["rules"].([]any)
		for _, rule := range rules {
			names := guardStrs(rule, "resourceNames")
			if slices.Contains(guardStrs(rule, "apiGroups"), "policy.cert-manager.io") &&
				slices.ContainsFunc(guardStrs(rule, "resources"), func(s string) bool { return s == "certificaterequestpolicies" || s == "*" }) &&
				slices.ContainsFunc(guardStrs(rule, "verbs"), func(s string) bool { return s == "use" || s == "*" }) &&
				(len(names) == 0 || slices.Contains(names, policy)) {
				return true
			}
		}
		return false
	}
	using := map[string]bool{}
	for _, r := range guardKind(objs, "ClusterRole") {
		using["ClusterRole/"+guardStr(r, "metadata", "name")] = grants(r)
	}
	for _, r := range guardKind(objs, "Role") {
		using["Role/"+guardStr(r, "metadata", "namespace")+"/"+guardStr(r, "metadata", "name")] = grants(r)
	}
	var users []string
	for _, b := range append(guardKind(objs, "ClusterRoleBinding"), guardKind(objs, "RoleBinding")...) {
		ns := guardStr(b, "metadata", "namespace")
		key := "ClusterRole/" + guardStr(b, "roleRef", "name")
		if guardStr(b, "roleRef", "kind") == "Role" {
			key = "Role/" + ns + "/" + guardStr(b, "roleRef", "name")
		}
		if !using[key] {
			continue
		}
		subjects, _ := b["subjects"].([]any)
		for _, s := range subjects {
			users = append(users, "system:serviceaccount:"+cmp.Or(guardStr(s, "namespace"), ns)+":"+guardStr(s, "name"))
		}
	}
	slices.Sort(users)
	return slices.Compact(users)
}

// Only the operator's policy lets a CA request through the cell's root,
// and only the operator may use it. No policy lets a CA through the
// trial CAs' issuers, so nobody gets a CA under the root but the operator
// and the installer's one approval of each trial CA.
func TestEKSStackIssuerGuardPolicies(t *testing.T) {
	run := guardInstall(t)
	objs := eksApprovalPolicies(t, run)
	policies := guardKind(objs, "CertificateRequestPolicy")
	if len(policies) == 0 {
		t.Fatal("the installer writes no CertificateRequestPolicy")
	}
	caPolicies := func(kind, name string) []string {
		var out []string
		for _, p := range policies {
			if digAny(p, "spec", "allowed", "isCA") == true && guardSelects(p, kind, name, "cert-manager.io") {
				out = append(out, guardStr(p, "metadata", "name"))
			}
		}
		return out
	}
	// aerolvm-root is a CA issuer on the root Secret the CLI makes (#2799)
	// and still signs the operator's sub-CA: that policy alone. A new
	// install makes no aerolvm-selfsigned, but a cell installed before
	// v0.8.3 keeps it, so no policy may let a CA through it either.
	for issuer, want := range map[string][]string{
		"aerolvm-root":          {guardSubCAPolicy},
		"aerolvm-data-plane-ca": nil,
		"aerolvm-selfsigned":    nil,
	} {
		if got := caPolicies("ClusterIssuer", issuer); !slices.Equal(got, want) {
			t.Errorf("CertificateRequestPolicies that let a CA request to ClusterIssuer %s through: %v, want %v", issuer, got, want)
		}
	}
	if got := guardUsers(objs, guardSubCAPolicy); !slices.Equal(got, []string{guardOperatorSA}) {
		t.Errorf("%s may be used by %v, want the operator alone (%s)", guardSubCAPolicy, got, guardOperatorSA)
	}

	for _, p := range policies {
		name := guardStr(p, "metadata", "name")
		// Each policy names its issuer and the cell's namespaces outright,
		// so no issuer or namespace made later falls under it.
		if n := guardStr(p, "spec", "selector", "issuerRef", "name"); n == "" || strings.ContainsAny(n, "*?[") {
			t.Errorf("%s selects issuer %q; name one issuer", name, n)
		}
		ns := guardStrs(p, "spec", "selector", "namespace", "matchNames")
		if len(ns) == 0 || slices.ContainsFunc(ns, func(s string) bool { return s != "aerolvm-system" && s != "aerolvm-workers" }) {
			t.Errorf("%s selects namespaces %v; want only aerolvm-system and aerolvm-workers", name, ns)
		}
		users := guardUsers(objs, name)
		if len(users) == 0 {
			t.Errorf("nobody may use %s, so it approves nothing", name)
		}
		// cert-manager makes every Certificate's request, so a CA policy it
		// may use is a CA for anyone who may make a Certificate. The only
		// one is the operator webhook's CA, from its own self-signed Issuer.
		if slices.Contains(users, guardCertManagerSA) && digAny(p, "spec", "allowed", "isCA") == true &&
			(guardStr(p, "spec", "selector", "issuerRef", "kind") != "Issuer" || guardStr(p, "spec", "selector", "issuerRef", "name") != "aerolvm-operator-selfsigned") {
			t.Errorf("cert-manager may use %s, which allows a CA from %s", name, guardStr(p, "spec", "selector", "issuerRef", "name"))
		}
		// A remote cell runs no server, so no node certificate may say it is one.
		if uris := guardStrs(p, "spec", "allowed", "uris", "values"); slices.Contains(uris, "aerolvm-role:server") || slices.Contains(uris, "*") {
			t.Errorf("%s allows URIs %v; a remote cell's nodes are gateways (aerolvm-role:ingress) and workers", name, uris)
		}
	}
	// A use rule names its policies: a blanket one would take in any policy
	// made later.
	for _, r := range append(guardKind(objs, "ClusterRole"), guardKind(objs, "Role")...) {
		rules, _ := r["rules"].([]any)
		for _, rule := range rules {
			if len(guardStrs(rule, "resourceNames")) == 0 {
				t.Errorf("%s %s grants use on every CertificateRequestPolicy", r["kind"], guardStr(r, "metadata", "name"))
			}
		}
	}
	// approver-policy may approve for the issuers these policies select,
	// and no other.
	var signers []string
	for _, p := range policies {
		sel := digAny(p, "spec", "selector", "issuerRef")
		signer := "clusterissuers.cert-manager.io/" + guardStr(sel, "name")
		if guardStr(sel, "kind") == "Issuer" {
			signer = "issuers.cert-manager.io/aerolvm-system." + guardStr(sel, "name")
		}
		signers = append(signers, signer)
	}
	slices.Sort(signers)
	values := eksHelmValues(t, run.log, "/tmp/aerolvm-install/values-approver-policy.yaml")
	got := guardStrs(values, "app", "approveSignerNames")
	slices.Sort(got)
	if !slices.Equal(got, slices.Compact(signers)) {
		t.Errorf("approver-policy may approve for %v; the policies select %v", got, signers)
	}
}

// The sub-CA policy lets through what the operator asks for and no more:
// the shape pkg/enrollwire checks on every sub-CA CSR (organization
// AerolVM, its key and extended key usages), for the operator's sub-CA
// lifetime. Its path length 0, exact EKU and no name limits are checked by
// the operator before it asks (CheckCSR); approver-policy has no field for
// them.
func TestEKSStackSubCAPolicyFitsTheOperator(t *testing.T) {
	var p map[string]any
	for _, x := range guardKind(eksApprovalPolicies(t, guardInstall(t)), "CertificateRequestPolicy") {
		if guardStr(x, "metadata", "name") == guardSubCAPolicy {
			p = x
		}
	}
	if p == nil {
		t.Fatalf("no CertificateRequestPolicy %s", guardSubCAPolicy)
	}
	if got := guardStrs(p, "spec", "allowed", "subject", "organizations", "values"); !slices.Equal(got, []string{enrollwire.SubCAOrganization}) ||
		digAny(p, "spec", "allowed", "subject", "organizations", "required") != true {
		t.Errorf("organizations %v; want exactly %q, required", got, enrollwire.SubCAOrganization)
	}
	if digAny(p, "spec", "allowed", "commonName", "required") != true {
		t.Error("a sub-CA's CSR names a common name; the policy must require one")
	}
	if got := guardStrs(p, "spec", "selector", "namespace", "matchNames"); !slices.Equal(got, []string{"aerolvm-system"}) {
		t.Errorf("namespaces %v; the operator asks in aerolvm-system alone", got)
	}
	// cert-manager's names for the uses the CSR asks for.
	want := []string{"server auth", "client auth"}
	for bit, name := range map[x509.KeyUsage]string{x509.KeyUsageDigitalSignature: "digital signature", x509.KeyUsageCertSign: "cert sign", x509.KeyUsageCRLSign: "crl sign"} {
		if enrollwire.SubCAKeyUsage&bit != 0 {
			want = append(want, name)
		}
	}
	if len(enrollwire.SubCAExtKeyUsage) != 2 {
		t.Fatalf("enrollwire.SubCAExtKeyUsage is %v; give the policy its cert-manager names", enrollwire.SubCAExtKeyUsage)
	}
	got := guardStrs(p, "spec", "allowed", "usages")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("usages %v, want %v", got, want)
	}
	src := readRepoFile(t, "operator", "internal", "controller", "subca_renewal.go")
	if !regexp.MustCompile(`(?m)^\s*subCALifetime\s*=\s*365 \* 24 \* time\.Hour$`).MatchString(src) {
		t.Fatal("the operator's subCALifetime is no longer 365 * 24 * time.Hour: set the policy's maxDuration to it")
	}
	if got := guardStr(p, "spec", "constraints", "maxDuration"); got != "8760h" {
		t.Errorf("maxDuration %q, want 8760h, the operator's subCALifetime", got)
	}
}

// approver-policy is pinned by checksum and its image by digest, at the
// version the live approver-policy proof ran (fckind's externalca proof).
func TestEKSStackApproverPolicyPinMatchesTheLiveProof(t *testing.T) {
	got := []string{"", guardPin(t, "k8sApproverPolicyVersion")}
	harness := readRepoFile(t, "integration-tests", "k8s", "fckind", "userdata.sh")
	want := regexp.MustCompile(`(?m)^\s*for v in (\S+) \S+; do\n[^\n]*cert-manager-approver-policy`).FindStringSubmatch(harness)
	// got is a literal, never nil: only the live proof's pin can be missing.
	if want == nil {
		t.Fatalf("installer %v, live proof %v", got, want)
	}
	if got[1] != want[1] {
		t.Errorf("the installer pins approver-policy %s; the live proof ran %s", got[1], want[1])
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(guardPin(t, "k8sApproverPolicySHA256")) {
		t.Error("the CLI pins approver-policy's chart by no SHA-256")
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(guardPin(t, "k8sApproverPolicyImageDigest")) {
		t.Error("the CLI pins approver-policy's image by no digest")
	}
	// The stack downloads the cert-manager manifest the CLI pins, and the
	// CLI checks it again.
	script := eksInstallerScript(t, eksStack(t))
	for name, pin := range map[string]string{"CERT_MANAGER_VERSION": guardPin(t, "k8sCertManagerVersion"), "CERT_MANAGER_SHA256": guardPin(t, "k8sCertManagerSHA256")} {
		if !regexp.MustCompile(`(?m)^` + name + `=` + regexp.QuoteMeta(pin) + `$`).MatchString(script) {
			t.Errorf("the stack's %s is not the CLI's %s", name, pin)
		}
	}
}

// guardControllerArgs is the cert-manager controller's arguments in the
// manifest the run applied.
func guardControllerArgs(t *testing.T, run eksInstallerRun) []string {
	t.Helper()
	file := filepath.Join(run.work, "cert-manager.yaml")
	if _, err := os.Stat(filepath.Join(run.work, "aerolvm-install", "cert-manager.yaml")); err == nil {
		// A managed install applies the CLI's copy.
		file = filepath.Join(run.work, "aerolvm-install", "cert-manager.yaml")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range yamlDocs(t, string(raw)) {
		if d["kind"] != "Deployment" || guardStr(d, "metadata", "name") != "cert-manager" {
			continue
		}
		containers, _ := digAny(d, "spec", "template", "spec", "containers").([]any)
		for _, c := range containers {
			if guardStr(c, "name") == "cert-manager-controller" {
				return guardStrs(c, "args")
			}
		}
	}
	t.Fatal("the applied manifest has no cert-manager controller")
	return nil
}

// eksUpdateRecord is the install record of a cell installed before
// v0.8.3, as the stub's STUB_RECORD: its CAs made ("cas": "new") and
// approved once, on that first run.
const eksUpdateRecord = `{"data":{"cas":"new","ca-namespace":"cert-manager","cas-approved":"2026-12-01T00:00:00Z","cell-name":"aerolvm"}}`

// eksRootSecretMeta is the root Secret as the stub logs it: the document
// up to its data. The install's own document (k8sRootSecretDoc), so a
// root made in another namespace, of another type or without the label
// that aerolvm k8s root renew wants shows here.
const eksRootSecretMeta = `{"apiVersion":"v1","kind":"Secret","metadata":{"labels":{"app.kubernetes.io/managed-by":"aerolvm-install"},"name":"aerolvm-root-ca","namespace":"cert-manager"},"type":"kubernetes.io/tls"}`

// A managed install turns cert-manager's own approval off in the manifest
// before it is applied, installs approver-policy and its policies, then
// makes the cell's root on its own machine and creates it as Secret
// cert-manager/aerolvm-root-ca, create only (#2783, #2799: cert-manager
// cannot give a root the path length the cell needs). Then the CA
// issuers: ClusterIssuer aerolvm-root on that Secret, and the data-plane
// CA's Certificate under it, whose one request the installer approves,
// all before the chart. No cert-manager Certificate or SelfSigned issuer
// makes the root any more, so there is no root request to approve. A
// default install leaves cert-manager as released.
func TestEKSStackIssuerGuardInstall(t *testing.T) {
	const flag = "--controllers=*,-certificaterequests-approver"
	run := guardInstall(t)
	args := guardControllerArgs(t, run)
	if !strings.Contains(run.log, " apply --server-side --force-conflicts -f /tmp/aerolvm-install/cert-manager.yaml\n") {
		t.Error("the install did not apply the manifest with approval off")
	}
	if n := slices.Index(args, flag); n < 0 || n != len(args)-1 || slices.Contains(args[:n], flag) {
		t.Errorf("cert-manager's controller runs with %v; want %s once, last", args, flag)
	}
	order := []string{
		"helm pull oci://quay.io/jetstack/charts/cert-manager-approver-policy --version v0.29.0 -d /tmp/aerolvm-install\n",
		"helm upgrade --install cert-manager-approver-policy /tmp/aerolvm-install/cert-manager-approver-policy-v0.29.0.tgz --namespace cert-manager -f /tmp/aerolvm-install/values-approver-policy.yaml --wait --timeout 5m ",
		"kind: CertificateRequestPolicy\n",
		" -n cert-manager get secret aerolvm-root-ca --ignore-not-found -o name\n",
		" create -f -\n<a Secret; its data not shown>\n" + eksRootSecretMeta + "\n",
		"kind: ClusterIssuer\nmetadata: { name: aerolvm-root }\nspec: { ca: { secretName: aerolvm-root-ca } }\n",
		"metadata: { name: aerolvm-data-plane-ca, namespace: cert-manager }\n",
		" -n cert-manager patch certificaterequest aerolvm-data-plane-ca-1 --subresource=status --type=json -p ",
		"helm upgrade --install aerolvm ",
	}
	last := -1
	for _, s := range order {
		i := strings.Index(run.log, s)
		if i < 0 || i < last {
			t.Fatalf("the install does not run %q after %q", s, order[max(0, slices.Index(order, s)-1)])
		}
		last = i
	}
	if n := strings.Count(run.log, "patch certificaterequest"); n != 1 {
		t.Errorf("the installer approved %d requests, want the data-plane CA's once", n)
	}
	// The root is made once and only created: nothing makes it through
	// cert-manager, and its key is in no log line.
	for _, no := range []string{"selfSigned", "name: aerolvm-selfsigned", "metadata: { name: aerolvm-root, namespace: cert-manager }", "PRIVATE KEY", "replace -f -"} {
		if strings.Contains(run.log, no) {
			t.Errorf("a managed install ran %q", no)
		}
	}
	if n := strings.Count(run.log, eksRootSecretMeta); n != 1 {
		t.Errorf("the installer sent the root's Secret %d times, want once", n)
	}
	// Where the root goes and how it is marked, not its data (#2807): in
	// cert-manager's namespace, where ClusterIssuer aerolvm-root reads it,
	// as kubernetes.io/tls, with the label aerolvm k8s root renew wants.
	if strings.Contains(run.log, `"tls.key":"`) || strings.Contains(run.log, `"tls.crt":"`) {
		t.Error("the log holds the root Secret's data")
	}
	if !strings.Contains(run.log, `"type":"Approved","status":"True","reason":"AerolvmInstaller"`) {
		t.Error("the installer's approval is not an Approved condition it names itself in")
	}
	if v := eksHelmValues(t, run.log, "/tmp/aerolvm-install/values-approver-policy.yaml"); guardStr(v, "image", "digest") != guardPin(t, "k8sApproverPolicyImageDigest") {
		t.Errorf("approver-policy's image is not pinned by digest: %v", v)
	}

	def := runEKSInstaller(t, eksInstallerScript(t, eksStack(t)), eksInstallerEnv(), eksChartValues(t), nil)
	if def.err != nil {
		t.Fatalf("the default install failed: %v\n%s", def.err, def.output)
	}
	if args := guardControllerArgs(t, def); slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--controllers") }) {
		t.Errorf("a default install changed cert-manager's controllers: %v", args)
	}
	for _, s := range []string{"approver-policy", "CertificateRequestPolicy", "patch certificaterequest"} {
		if strings.Contains(def.log, s) {
			t.Errorf("a default install ran %q", s)
		}
	}
}

// What the guard does when a request, the approval or the manifest is not
// as it should be.
func TestEKSStackIssuerGuardCases(t *testing.T) {
	fixture := readRepoFile(t, "integration-tests", "safety", "testdata", "eks_stack", "cert-manager-controller.yaml")
	const anchor = "          - --max-concurrent-challenges=60\n"
	if strings.Count(fixture, anchor) != 1 {
		t.Fatalf("the cert-manager fixture has %d %q lines, want 1", strings.Count(fixture, anchor), anchor)
	}
	manifest := func(t *testing.T, body string) string {
		p := filepath.Join(t.TempDir(), "cert-manager.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	requests := eksCertRequests([3]string{"aerolvm-root-0", "aerolvm-root", "Denied"}, [3]string{"other-1", "other", ""}, [3]string{"aerolvm-root-1", "aerolvm-root", ""},
		[3]string{"aerolvm-data-plane-ca-2", "aerolvm-data-plane-ca", "Approved"}, [3]string{"aerolvm-data-plane-ca-3", "aerolvm-data-plane-ca", ""})
	for _, tc := range []struct {
		name     string
		requests string
		patch    bool
		manifest string
		reason   string
		// extra is more of the stub's settings.
		extra map[string]string
		// patched are the requests the installer approved.
		patched []string
		// has and lacks are in and not in the call log.
		has, lacks []string
	}{
		{
			// The data-plane CA's undecided request alone. The undecided
			// aerolvm-root-1 has no Certificate aerolvm-root behind it (a
			// foreign request): a new install makes its root itself, so it
			// is not the install's to approve.
			name: "only the data-plane CA's undecided request is approved", requests: requests,
			patched: []string{"aerolvm-data-plane-ca-3"},
			has:     []string{eksRootSecretMeta},
		},
		{
			// A first run of this CLI on a cluster where cert-manager made
			// the root already (Certificate aerolvm-root, from ClusterIssuer
			// aerolvm-selfsigned, and its Secret), with no install record:
			// say the record was lost. The install keeps that root as
			// cert-manager's: it applies the same SelfSigned issuer and
			// root Certificate, makes no root of its own, and, as no record
			// says it approved before, approves the root's undecided
			// request once, with the data-plane CA's.
			name: "a first run on a root cert-manager made", requests: requests,
			extra:   map[string]string{"STUB_CM_ROOT": "1", "STUB_ROOT_EXISTS": "1"},
			patched: []string{"aerolvm-data-plane-ca-3", "aerolvm-root-1"},
			has: []string{"metadata: { name: aerolvm-selfsigned }\nspec: { selfSigned: {} }",
				"metadata: { name: aerolvm-root, namespace: cert-manager }", "issuerRef: { kind: ClusterIssuer, name: aerolvm-selfsigned }",
				"wait certificate/aerolvm-root certificate/aerolvm-data-plane-ca "},
			lacks: []string{`"name":"aerolvm-root-ca"`},
		},
		{
			// The real update of a cell installed before v0.8.3: its record
			// says the install made the CAs and approved them once
			// (cas-approved), and their Certificates are Ready. The install
			// keeps cert-manager's root, applies its issuer and Certificate
			// again, makes no root, and approves nothing (approveTrialCA:
			// Ready, or a renewal for a person to approve).
			name: "an update of a cell whose root cert-manager made (before v0.8.3)", requests: requests,
			extra: map[string]string{"STUB_CM_ROOT": "1", "STUB_ROOT_EXISTS": "1", "STUB_CAS_READY": "1", "STUB_RECORD": eksUpdateRecord},
			// The record's approval time is kept: this run approved none.
			has: []string{"metadata: { name: aerolvm-selfsigned }\nspec: { selfSigned: {} }",
				"metadata: { name: aerolvm-root, namespace: cert-manager }",
				"wait certificate/aerolvm-root certificate/aerolvm-data-plane-ca ", `cas-approved: "2026-12-01T00:00:00Z"`},
			lacks: []string{`"name":"aerolvm-root-ca"`, "patch certificaterequest"},
		},
		{
			// The same update while cert-manager renews the root: its new
			// request waits, the record says the CAs were approved once,
			// so the install approves nothing and stops, naming the request
			// for a person to check and approve (I12).
			name: "an update while cert-manager renews the root", requests: requests,
			extra:  map[string]string{"STUB_CM_ROOT": "1", "STUB_ROOT_EXISTS": "1", "STUB_RECORD": eksUpdateRecord},
			reason: "the CA aerolvm-root waits for a new certificate (CertificateRequest cert-manager/aerolvm-root-1)",
		},
		{
			name: "the approval is refused", patch: true,
			reason: "the CA aerolvm-data-plane-ca in namespace cert-manager did not become Ready",
		},
		{
			// Any other manifest is refused by its checksum before it is
			// changed: the CLI's tests cover the flag's place in it.
			name: "a manifest with nowhere to put the flag", manifest: strings.Replace(fixture, anchor, "          - --max-concurrent-challenges=50\n", 1),
			reason: "not the pinned",
		},
		{
			name: "a manifest with two places for it", manifest: fixture + "---\n" + fixture,
			reason: "not the pinned",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]string{}
			for k, v := range tc.extra {
				extra[k] = v
			}
			if tc.requests != "" {
				extra["STUB_CERT_REQUESTS"] = tc.requests
			}
			if tc.patch {
				extra["STUB_PATCH_FAIL"] = "1"
			}
			if tc.manifest != "" {
				extra["STUB_CERT_MANAGER"] = manifest(t, tc.manifest)
			}
			run, _ := managedRun(t, eksManagedInstallerEnv(), extra)
			status, reason, _ := eksRunAnswer(run)
			if tc.reason == "" {
				if status != "SUCCESS" {
					t.Fatalf("the installer answered %s: %s\n%s", status, reason, run.output)
				}
			} else {
				if status != "FAILED" || !strings.Contains(reason, tc.reason) {
					t.Fatalf("the installer answered %s %q, want FAILED with %q\n%s", status, reason, tc.reason, run.output)
				}
				if strings.Contains(run.log, "helm upgrade --install aerolvm ") {
					t.Error("the chart was installed after the guard failed")
				}
				return
			}
			var patched []string
			for _, m := range regexp.MustCompile(`patch certificaterequest (\S+) `).FindAllStringSubmatch(run.log, -1) {
				patched = append(patched, m[1])
			}
			slices.Sort(patched)
			if !slices.Equal(patched, tc.patched) {
				t.Errorf("the installer approved %v, want %v", patched, tc.patched)
			}
			for _, w := range tc.has {
				if !strings.Contains(run.log, w) {
					t.Errorf("the install did not run %q", w)
				}
			}
			for _, w := range tc.lacks {
				if strings.Contains(run.log, w) {
					t.Errorf("the install ran %q", w)
				}
			}
		})
	}
}

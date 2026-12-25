package safety

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Managed mode (plans/managed-sandbox-plane.md Phase 6 item 1): Aerol runs
// the orchestrator, and the stack makes the AWS parts the customer's cell
// needs: its own key for secrets at rest, the enrollment token's Secret,
// the cluster's IAM OIDC provider for IRSA, and the data ring's role and
// key. A stack without ApiUrl must make none of them, and the token must
// never leave its Secret: the Install resource's properties reach CodeBuild
// as plain environment variables.

// managedParts is every resource that exists only in managed mode, and
// what each must be. A new managed resource fails
// TestEKSStackManagedPartsOnlyInManagedMode until it has a row here.
var managedParts = map[string]struct {
	typ   string
	check func(t *testing.T, stack, r *yaml.Node)
}{
	"SecretsKey": {"AWS::KMS::Key", func(t *testing.T, stack, r *yaml.Node) {
		// Like any key the account makes: its IAM policies govern it. The
		// cluster role seals Kubernetes Secrets with it (EKS envelope
		// encryption) and no one else is named.
		checkManagedKey(t, "SecretsKey", r, map[string]keyStatement{
			"TheAccountsIamPolicies":    {accountRoot, []string{"kms:*"}},
			"TheClusterSealsItsSecrets": {"${ClusterRole.Arn}", []string{"kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:ListGrants"}},
		})
		dependsOn(t, "SecretsKey", r, "InputCheck")
	}},
	"EnrollmentTokenSecret": {"AWS::SecretsManager::Secret", func(t *testing.T, stack, r *yaml.Node) {
		// A refused stack never stores the token.
		dependsOn(t, "EnrollmentTokenSecret", r, "InputCheck")
		if v := node(r, "Properties", "SecretString"); v == nil || v.Tag != "!Ref" || v.Value != "EnrollmentToken" {
			t.Errorf("EnrollmentTokenSecret's SecretString must be !Ref EnrollmentToken, not %s", shown(v))
		}
		if v := node(r, "Properties", "KmsKeyId"); v == nil || v.Tag != "!GetAtt" || v.Value != "SecretsKey.Arn" {
			t.Errorf("EnrollmentTokenSecret must be sealed with the customer's key (!GetAtt SecretsKey.Arn), not %s", shown(v))
		}
		// A fixed name would clash with a deleted stack's secret, which
		// Secrets Manager keeps for 7 to 30 days.
		if node(r, "Properties", "Name") != nil {
			t.Error("EnrollmentTokenSecret must not set Name: let CloudFormation make one")
		}
	}},
	"ClusterOidcProvider": {"AWS::IAM::OIDCProvider", func(t *testing.T, stack, r *yaml.Node) {
		if v := node(r, "Properties", "Url"); v == nil || v.Tag != "!GetAtt" || v.Value != "Cluster.OpenIdConnectIssuerUrl" {
			t.Errorf("ClusterOidcProvider's Url must be the cluster's own issuer (!GetAtt Cluster.OpenIdConnectIssuerUrl), not %s", shown(v))
		}
		if got := scalars(node(r, "Properties", "ClientIdList")); !slices.Equal(got, []string{"sts.amazonaws.com"}) {
			t.Errorf("ClusterOidcProvider's ClientIdList is %v, want [sts.amazonaws.com]", got)
		}
	}},
	"DataRingRole": {"AWS::IAM::Role", func(t *testing.T, stack, r *yaml.Node) {
		// The key policy grants the use; the role itself holds nothing.
		for _, k := range []string{"ManagedPolicyArns", "Policies", "PermissionsBoundary"} {
			if node(r, "Properties", k) != nil {
				t.Errorf("DataRingRole must not have %s: the data ring's key policy is its only right", k)
			}
		}
		trust := subJSON(t, node(r, "Properties", "AssumeRolePolicyDocument"))
		sts, _ := trust["Statement"].([]any)
		if len(sts) != 1 {
			t.Fatalf("DataRingRole's trust has %d statements, want 1", len(sts))
		}
		st, _ := sts[0].(map[string]any)
		if p, _ := st["Principal"].(map[string]any); p == nil || p["Federated"] != "${ClusterOidcProvider}" {
			t.Errorf("DataRingRole must trust only ClusterOidcProvider, not %v", st["Principal"])
		}
		if st["Action"] != "sts:AssumeRoleWithWebIdentity" || st["Effect"] != "Allow" {
			t.Errorf("DataRingRole's trust is %v %v, want Allow sts:AssumeRoleWithWebIdentity", st["Effect"], st["Action"])
		}
		cond, _ := st["Condition"].(map[string]any)
		eq, _ := cond["StringEquals"].(map[string]any)
		if len(cond) != 1 || len(eq) != 2 || eq["${Issuer}:aud"] != "sts.amazonaws.com" {
			t.Errorf("DataRingRole's trust must have StringEquals on aud (sts.amazonaws.com) and sub only: %v", cond)
		}
		var subs []string
		for _, s := range asList(eq["${Issuer}:sub"]) {
			subs = append(subs, s.(string))
		}
		if want := chartNodeAccounts(t, stack); !slices.Equal(subs, want) {
			t.Errorf("DataRingRole trusts %v, want exactly the chart's node and gateway accounts %v", subs, want)
		}
	}},
	"DataRingKey": {"AWS::KMS::Key", func(t *testing.T, stack, r *yaml.Node) {
		// Only the gateways and workers may use the key, for exactly what
		// sandboxd's awskms provider calls (pkg/secrets/awskms.go). The
		// account may only manage it (nil: no action that uses the key), so
		// it is never locked out, and any other use needs a key policy
		// change, which CloudTrail records.
		checkManagedKey(t, "DataRingKey", r, map[string]keyStatement{
			"TheAccountManagesTheKey":        {accountRoot, nil},
			"OnlyTheGatewaysAndWorkersUseIt": {"${DataRingRole.Arn}", []string{"kms:Decrypt", "kms:DescribeKey", "kms:Encrypt"}},
		})
	}},
}

// accountRoot is the key policy principal that hands a key to the account's
// IAM policies.
const accountRoot = "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"

// keyStatement is one statement a managed key's policy must have: who, and
// exactly which actions. nil actions: only actions that manage the key,
// none that uses it (kmsActionUsesTheKey).
type keyStatement struct {
	principal string
	actions   []string
}

// checkManagedKey: rotation on, the longest deletion window, a replacement
// keeps the old key (a ring wrapped with it would be lost), and a key
// policy of exactly the statements in want. Each is a plain Allow of named
// actions to one named AWS principal on the key itself: NotAction,
// NotPrincipal and NotResource each turn a list into "everything else",
// which the checks here could not see.
func checkManagedKey(t *testing.T, name string, r *yaml.Node, want map[string]keyStatement) {
	t.Helper()
	pol := subJSON(t, node(r, "Properties", "KeyPolicy"))
	sts, _ := pol["Statement"].([]any)
	seen := map[string]bool{}
	for _, s := range sts {
		st, _ := s.(map[string]any)
		sid, _ := st["Sid"].(string)
		for k := range st {
			if !slices.Contains([]string{"Sid", "Effect", "Principal", "Action", "Resource"}, k) {
				t.Errorf("%s's statement %q has %s; keep to Sid, Effect, Principal, Action and Resource", name, sid, k)
			}
		}
		w, ok := want[sid]
		if !ok || seen[sid] {
			t.Errorf("%s's policy has a statement %q (%v %v to %v) that is not one of %v", name, sid, st["Effect"], st["Action"], st["Principal"], slices.Sorted(maps.Keys(want)))
			continue
		}
		seen[sid] = true
		if st["Effect"] != "Allow" || st["Resource"] != "*" {
			t.Errorf("%s's statement %s is %v on %v, want Allow on * (the key itself)", name, sid, st["Effect"], st["Resource"])
		}
		if p, _ := st["Principal"].(map[string]any); len(p) != 1 || p["AWS"] != w.principal {
			t.Errorf("%s's statement %s is for %v, want exactly {AWS: %s}", name, sid, st["Principal"], w.principal)
		}
		var actions []string
		for _, a := range asList(st["Action"]) {
			s, _ := a.(string)
			actions = append(actions, s)
		}
		slices.Sort(actions)
		switch {
		case w.actions != nil && !slices.Equal(actions, w.actions):
			t.Errorf("%s's statement %s allows %v, want exactly %v", name, sid, actions, w.actions)
		case w.actions == nil:
			if len(actions) == 0 {
				t.Errorf("%s's statement %s allows nothing", name, sid)
			}
			for _, a := range actions {
				if kmsActionUsesTheKey(a) {
					t.Errorf("%s's statement %s lets %s %s; it may only manage the key", name, sid, w.principal, a)
				}
			}
		}
	}
	for sid := range want {
		if !seen[sid] {
			t.Errorf("%s's policy has no statement %s", name, sid)
		}
	}
	for k, value := range map[string]string{"EnableKeyRotation": "true", "PendingWindowInDays": "30"} {
		if v := node(r, "Properties", k); v == nil || v.Value != value {
			t.Errorf("%s's %s must be %s, not %s", name, k, value, shown(v))
		}
	}
	if v := node(r, "UpdateReplacePolicy"); v == nil || v.Value != "Retain" {
		t.Errorf("%s must keep its old key on a replacement (UpdateReplacePolicy: Retain)", name)
	}
	if v := node(r, "DeletionPolicy"); v == nil || v.Value != "Delete" {
		t.Errorf("%s must be scheduled for deletion with the stack (DeletionPolicy: Delete), so a delete leaves nothing", name)
	}
}

// kmsActionUsesTheKey: an action, or a wildcard, that encrypts, decrypts or
// hands the key's use to someone else.
func kmsActionUsesTheKey(a string) bool {
	if a == "*" || a == "kms:*" {
		return true
	}
	for _, use := range []string{"kms:Encrypt", "kms:Decrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo",
		"kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:GenerateDataKeyPair",
		"kms:CreateGrant", "kms:Sign", "kms:GenerateMac"} {
		pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(a), `\*`, ".*") + "$"
		if regexp.MustCompile(pattern).MatchString(use) {
			return true
		}
	}
	return false
}

func TestEKSStackManagedPartsOnlyInManagedMode(t *testing.T) {
	stack := eksStack(t)
	if c := node(stack, "Conditions", "Managed"); c == nil || c.Tag != "!Not" {
		t.Fatal(`the Managed condition must be !Not [!Equals [!Ref ApiUrl, ""]]`)
	}
	res := node(stack, "Resources")
	for _, name := range mappingKeys(res) {
		r := node(res, name)
		cond := node(r, "Condition")
		want, ok := managedParts[name]
		switch {
		case !ok && cond != nil && cond.Value == "Managed":
			t.Errorf("%s exists only in managed mode; give it a row in managedParts", name)
		case ok && (cond == nil || cond.Value != "Managed"):
			t.Errorf("%s must have Condition: Managed: a stack without ApiUrl makes none of managed mode's parts", name)
		case ok:
			if typ := node(r, "Type"); typ == nil || typ.Value != want.typ {
				t.Errorf("%s is %s, want %s", name, shown(typ), want.typ)
			}
			t.Run(name, func(t *testing.T) { want.check(t, stack, r) })
		}
	}
	for name := range managedParts {
		if node(res, name) == nil {
			t.Errorf("managedParts names %s, which the stack does not have", name)
		}
	}
	// EKS sets a cluster's Secrets key only when it makes the cluster, so
	// a stack without managed mode must leave the property out entirely.
	enc := node(res, "Cluster", "Properties", "EncryptionConfig")
	if enc == nil || enc.Tag != "!If" || len(enc.Content) != 3 || enc.Content[0].Value != "Managed" ||
		enc.Content[2].Tag != "!Ref" || enc.Content[2].Value != "AWS::NoValue" ||
		!strings.Contains(nodeText(enc.Content[1]), "SecretsKey.Arn") {
		t.Error("Cluster's EncryptionConfig must be !If [Managed, [... SecretsKey.Arn ...], !Ref AWS::NoValue]")
	}
}

// A stack without managed mode renders every resource it had before the
// mode came. Install matters most: a changed property, even an empty one,
// re-runs the whole installer on the next update of every stack. So outside
// managed mode's own resources, the mode shows only as !If [<a condition
// on its inputs>, x, !Ref AWS::NoValue], and no resource but InputCheck
// (which must see every parameter) reads one of its inputs.
func TestEKSStackManagedModeLeavesADefaultStackAsItWas(t *testing.T) {
	stack := eksStack(t)
	res := node(stack, "Resources")
	skip := func(name string) bool {
		_, managed := managedParts[name]
		return managed || name == "InputCheck"
	}
	for _, p := range managedInputNames {
		for _, at := range refsTo(stack, p) {
			name, _, _ := strings.Cut(strings.TrimPrefix(at, "Resources."), ".")
			if strings.HasPrefix(at, "Resources.") && !skip(name) {
				t.Errorf("%s reads %s at %s; only managed mode's resources and InputCheck may", name, p, at)
			}
		}
	}
	// The conditions that turn with managed mode's inputs, directly or
	// through another such condition.
	conds := map[string]bool{}
	for grew := true; grew; {
		grew = false
		for _, c := range mappingKeys(node(stack, "Conditions")) {
			def := node(stack, "Conditions", c)
			uses := slices.ContainsFunc(refNames(def), func(r string) bool { return slices.Contains(managedInputNames, r) })
			if !conds[c] && (uses || slices.ContainsFunc(conditionNames(def), func(o string) bool { return conds[o] })) {
				conds[c], grew = true, true
			}
		}
	}
	if !conds["Managed"] {
		t.Fatal("the Managed condition does not read ApiUrl")
	}
	for _, name := range mappingKeys(res) {
		if skip(name) {
			continue
		}
		var walk func(n *yaml.Node)
		walk = func(n *yaml.Node) {
			if n.Tag == "!If" && len(n.Content) == 3 && conds[n.Content[0].Value] {
				if e := n.Content[2]; e.Tag != "!Ref" || e.Value != "AWS::NoValue" {
					t.Errorf("%s has !If [%s, ..., %s]; without managed mode it must be !Ref AWS::NoValue, so %s renders as before",
						name, n.Content[0].Value, shown(e), name)
				}
			}
			for _, c := range n.Content {
				walk(c)
			}
		}
		walk(node(res, name))
	}
	// The two that exist today, named, so the walk above is known to see them.
	for _, k := range []string{"ENROLLMENT_TOKEN_SECRET_ARN", "DATA_RING_KEY_ARN"} {
		v := node(res, "Install", "Properties", k)
		if v == nil || v.Tag != "!If" || len(v.Content) != 3 || v.Content[0].Value != "Managed" || v.Content[2].Value != "AWS::NoValue" {
			t.Errorf("Install's %s must be !If [Managed, <the ARN>, !Ref AWS::NoValue], not %s", k, shown(v))
		}
	}
}

// conditionNames is every condition a !Condition under n names.
func conditionNames(n *yaml.Node) []string {
	var out []string
	if n == nil {
		return out
	}
	if n.Tag == "!Condition" && n.Kind == yaml.ScalarNode {
		out = append(out, n.Value)
	}
	for _, c := range n.Content {
		out = append(out, conditionNames(c)...)
	}
	return out
}

// Each NoEcho parameter goes to one place only. CloudFormation masks it in
// the console and the API, but not once it is a property of a resource
// that copies it: the Install resource's properties become plain CodeBuild
// environment variables (the Helper's start_installer), and a custom
// resource's Lambda gets its properties unmasked. Conditions and rules only
// test it.
func TestEKSStackEnrollmentTokenStaysInItsSecret(t *testing.T) {
	stack := eksStack(t)
	allowed := map[string][]string{
		"EnrollmentToken": {"Resources.EnrollmentTokenSecret.Properties.SecretString"},
	}
	params := node(stack, "Parameters")
	for _, p := range mappingKeys(params) {
		if v := node(params, p, "NoEcho"); v == nil || v.Value != "true" {
			continue
		}
		where, ok := allowed[p]
		if !ok {
			t.Errorf("%s is NoEcho; name the one place it may go in this test", p)
			continue
		}
		for _, at := range refsTo(stack, p) {
			if strings.HasPrefix(at, "Conditions.") || strings.HasPrefix(at, "Rules.") || slices.Contains(where, at) {
				continue
			}
			t.Errorf("%s is read at %s; it may go only to %v (and Conditions and Rules)", p, at, where)
		}
	}
	if v := node(params, "EnrollmentToken", "NoEcho"); v == nil || v.Value != "true" {
		t.Error("EnrollmentToken must be NoEcho")
	}
	// The input check learns only whether the token is set.
	in := node(stack, "Resources", "InputCheck", "Properties", "EnrollmentToken")
	if in == nil || in.Tag != "!If" || len(in.Content) != 3 || in.Content[0].Value != "HasEnrollmentToken" ||
		in.Content[1].Value != "set" || in.Content[2].Value != "" {
		t.Error(`InputCheck's EnrollmentToken must be !If [HasEnrollmentToken, set, ""]`)
	}
}

// managedInputNames is managed mode's inputs in the form's order: the
// chart's three remote addresses and the enrollment trade's address
// (remote.enrollURL), which the Aerol console's launch link fills in, and
// the one-time token, which the customer pastes: it never rides in the
// link, since a URL lands in browser history, proxy logs and screenshots.
var managedInputNames = []string{"ApiUrl", "JoinUrl", "LinkEndpoints", "EnrollUrl", "EnrollmentToken"}

// Every place that lists the managed inputs names the same ones. One
// missing from the rule or the input check would let a stack start with
// part of them, and one missing from the form's group would show the
// customer a launch-link input among their own.
func TestEKSStackManagedInputsAgree(t *testing.T) {
	stack := eksStack(t)
	var group []string
	for _, g := range node(stack, "Metadata", "AWS::CloudFormation::Interface", "ParameterGroups").Content {
		if l := node(g, "Label", "default"); l != nil && strings.HasPrefix(l.Value, "Managed by Aerol") {
			group = scalars(node(g, "Parameters"))
		}
	}
	if !slices.Equal(group, managedInputNames) {
		t.Errorf(`the form's group "Managed by Aerol" is %v, want %v in that order`, group, managedInputNames)
	}
	var said []string
	params := node(stack, "Parameters")
	for _, p := range mappingKeys(params) {
		if d := node(params, p, "Description"); d != nil && strings.HasPrefix(d.Value, "Managed by Aerol only.") {
			said = append(said, p)
		}
	}
	rule := node(stack, "Rules", "ManagedModeHasAllItsInputs")
	var keys struct {
		Managed        []string `json:"managed"`
		ManagedChecked []string `json:"managed_checked"`
	}
	runInputCheck(t, stack, "keys", nil, &keys)
	for where, got := range map[string][]string{
		`the parameters described "Managed by Aerol only."`: said,
		"rule ManagedModeHasAllItsInputs":                   refNames(rule),
		"the input check's MANAGED_INPUTS":                  keys.Managed,
		"the INPUT_CHECKS entries that use check_managed":   keys.ManagedChecked,
	} {
		got = slices.Compact(slices.Sorted(slices.Values(got)))
		if want := slices.Sorted(slices.Values(managedInputNames)); !slices.Equal(got, want) {
			t.Errorf("%s names %v, want %v", where, got, want)
		}
	}
	if !slices.Contains(refNames(node(rule, "RuleCondition")), "ApiUrl") {
		t.Error("rule ManagedModeHasAllItsInputs must apply when ApiUrl is set: ApiUrl is what turns managed mode on")
	}
}

// refNames is every parameter a !Ref under n names.
func refNames(n *yaml.Node) []string {
	var out []string
	if n == nil {
		return out
	}
	if n.Tag == "!Ref" && n.Kind == yaml.ScalarNode {
		out = append(out, n.Value)
	}
	for _, c := range n.Content {
		out = append(out, refNames(c)...)
	}
	return out
}

// The template passes cfn-lint (packaging/eks/requirements-cfn-lint.txt
// pins it). The installer-and-harness CI job installs it and sets
// AEROLVM_REQUIRE_CFN_LINT, so there it must run.
func TestEKSStackPassesCfnLint(t *testing.T) {
	if _, err := exec.LookPath("cfn-lint"); err != nil {
		if os.Getenv("AEROLVM_REQUIRE_CFN_LINT") != "" {
			t.Fatal("cfn-lint is not installed, and AEROLVM_REQUIRE_CFN_LINT is set")
		}
		t.Skip("cfn-lint is not installed (pip install --require-hashes -r packaging/eks/requirements-cfn-lint.txt)")
	}
	cmd := exec.Command("cfn-lint", "packaging/eks/aerolvm-eks.yaml")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cfn-lint packaging/eks/aerolvm-eks.yaml: %v\n%s", err, out)
	}
}

// chartNodeAccounts is what IRSA's sub is for each account a remote cell's
// gateways and workers run under, as the stack installs it: the release's
// node account in the worker namespace (the workers, and the operator's
// rewrap Job, which takes the worker template's account there), and the
// gateways' account, <cluster.name>-gateway, in the release namespace. The
// node account in the release namespace is the servers', and a remote cell
// runs none.
func chartNodeAccounts(t *testing.T, stack *yaml.Node) []string {
	t.Helper()
	m := regexp.MustCompile(`helm upgrade --install (\S+) oci://ghcr.io/aerol-ai/charts/aerolvm \\\n\s+--version "\$AEROLVM_VERSION" --namespace (\S+)`).
		FindStringSubmatch(eksInstallerScript(t, stack))
	if m == nil {
		t.Fatal("the installer's helm upgrade --install of the chart was not found")
	}
	release, ns := m[1], m[2]
	var values struct {
		Cluster struct {
			Name            string `yaml:"name"`
			WorkerNamespace string `yaml:"workerNamespace"`
		} `yaml:"cluster"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "charts", "aerolvm", "values.yaml")), &values); err != nil {
		t.Fatal(err)
	}
	// The chart names the accounts so; a rename there must change the trust.
	pod := readRepoFile(t, "charts", "aerolvm", "templates", "_controlpod.tpl")
	if !strings.Contains(pod, "{{- $signer := and $gateway (include \"aerolvm.remoteCell\" $root) -}}") ||
		!strings.Contains(pod, "serviceAccountName: {{ $root.Values.cluster.name }}-gateway") {
		t.Fatal("_controlpod.tpl no longer runs a remote cell's gateways as <cluster.name>-gateway; trust what it runs them as")
	}
	if rewrap := readRepoFile(t, "operator", "internal", "controller", "rewrap.go"); !strings.Contains(rewrap, "ServiceAccountName:           tpl.Spec.ServiceAccountName,") ||
		!strings.Contains(rewrap, "ns := r.workerNamespace(c)") {
		t.Fatal("rewrap.go no longer runs the rewrap Job as the worker template's account in the worker namespace; trust what it runs as")
	}
	sa := func(ns, name string) string { return "system:serviceaccount:" + ns + ":" + name }
	return []string{
		sa(values.Cluster.WorkerNamespace, release+"-node"),
		sa(ns, values.Cluster.Name+"-gateway"),
	}
}

// refsTo lists where the template reads a parameter, as dotted paths:
// !Ref, Ref, and ${Name} in !Sub or Fn::Sub.
func refsTo(stack *yaml.Node, param string) []string {
	var at []string
	sub := regexp.MustCompile(`\$\{` + regexp.QuoteMeta(param) + `\}`)
	var walk func(n *yaml.Node, path []string)
	walk = func(n *yaml.Node, path []string) {
		if n == nil {
			return
		}
		if n.Kind == yaml.DocumentNode {
			walk(n.Content[0], path)
			return
		}
		here := strings.Join(path, ".")
		switch {
		case n.Tag == "!Ref" && n.Value == param:
			at = append(at, here)
		case n.Tag == "!Sub" && n.Kind == yaml.ScalarNode && sub.MatchString(n.Value):
			at = append(at, here)
		case n.Tag == "!Sub" && n.Kind == yaml.SequenceNode && len(n.Content) > 0 && sub.MatchString(n.Content[0].Value):
			at = append(at, here)
		}
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i].Value, n.Content[i+1]
				if (k == "Ref" && v.Value == param) || (k == "Fn::Sub" && sub.MatchString(nodeText(v))) {
					at = append(at, here)
				}
				// The parameter's own definition is not a read.
				if len(path) == 1 && path[0] == "Parameters" {
					continue
				}
				walk(v, append(slices.Clone(path), k))
			}
		case yaml.SequenceNode:
			for i, c := range n.Content {
				walk(c, append(slices.Clone(path), "["+strconv.Itoa(i)+"]"))
			}
		}
	}
	walk(stack, nil)
	return at
}

// subJSON parses a !Sub JSON policy, its ${...} left as they are.
func subJSON(t *testing.T, n *yaml.Node) map[string]any {
	t.Helper()
	if n == nil || n.Tag != "!Sub" {
		t.Fatalf("want a !Sub JSON policy, got %v", n)
	}
	s := n.Value
	if n.Kind == yaml.SequenceNode {
		s = n.Content[0].Value
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatalf("the policy is not JSON: %v\n%s", err, s)
	}
	return out
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	if v == nil {
		return nil
	}
	return []any{v}
}

func dependsOn(t *testing.T, name string, r *yaml.Node, want string) {
	t.Helper()
	d := node(r, "DependsOn")
	if d == nil || (d.Value != want && !slices.Contains(scalars(d), want)) {
		t.Errorf("%s must DependsOn %s directly", name, want)
	}
}

func scalars(n *yaml.Node) []string {
	var out []string
	if n != nil {
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
	}
	return out
}

// shown is a node as the template writes it, for a failure message.
func shown(n *yaml.Node) string {
	if n == nil {
		return "nothing"
	}
	return strings.TrimSpace(nodeText(n))
}

func nodeText(n *yaml.Node) string {
	b, _ := yaml.Marshal(n)
	return string(b)
}

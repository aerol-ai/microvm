package safety

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// A managed stack's edge (packaging/eks/aerolvm-eks.yaml, Domain and
// AcmeDnsHost from the launch link): the AWS Load Balancer Controller puts
// an internet-facing Network Load Balancer in front of the gateways, and the
// chart serves https://<Domain> behind it. With SandboxCloudIdentity, the
// stack also registers that address with IAM as the sandboxes' token
// issuer. Without a Domain none of it exists.

// edgeInputNames is the edge's inputs, after managedInputNames in the
// form's group.
var edgeInputNames = []string{"Domain", "AcmeDnsHost", "SandboxCloudIdentity"}

// edgeParts is every resource the edge makes, with its type and condition.
// Each condition holds only with Managed (offOnADefaultStack), so a
// default stack makes none of them.
var edgeParts = map[string]struct{ typ, cond string }{
	"LoadBalancerControllerRole":     {"AWS::IAM::Role", "HasEdge"},
	"LoadBalancerControllerIdentity": {"AWS::EKS::PodIdentityAssociation", "HasEdge"},
	"SandboxIssuerProvider":          {"AWS::IAM::OIDCProvider", "CloudIdentity"},
}

// installEdgeProps are Install's edge properties: each is
// !If [<condition>, <value>, !Ref AWS::NoValue].
var installEdgeProps = map[string][2]string{
	"DOMAIN":                  {"HasEdge", "!Ref Domain"},
	"ACME_DNS_HOST":           {"HasEdge", "!Ref AcmeDnsHost"},
	"VPC_ID":                  {"HasEdge", "!Ref Vpc"},
	"LB_CONTROLLER_IDENTITY":  {"HasEdge", "!GetAtt LoadBalancerControllerIdentity.AssociationArn"},
	"CLOUD_IDENTITY_ISSUER":   {"CloudIdentity", `!Sub "https://${Domain}"`},
	"SANDBOX_ISSUER_PROVIDER": {"CloudIdentity", "!Ref SandboxIssuerProvider"},
}

func TestEKSStackEdgePartsOnlyWithTheEdge(t *testing.T) {
	stack := eksStack(t)
	// The edge needs managed mode and a Domain; the issuer needs the edge.
	for c, want := range map[string]string{
		"HasEdge":            `!And [!Condition Managed, !Not [!Equals [!Ref Domain, ""]]]`,
		"CloudIdentity":      `!And [!Condition HasEdge, !Equals [!Ref SandboxCloudIdentity, Enabled]]`,
		"ManagedWithoutEdge": `!And [!Condition Managed, !Equals [!Ref Domain, ""]]`,
	} {
		if got := shown(node(stack, "Conditions", c)); got != want {
			t.Errorf("the %s condition is %s, want %s", c, got, want)
		}
	}
	off := offOnADefaultStack(stack)
	res := node(stack, "Resources")
	for _, name := range mappingKeys(res) {
		cond := node(res, name, "Condition")
		want, ok := edgeParts[name]
		switch {
		case !ok && cond != nil && cond.Value != "Managed" && off[cond.Value]:
			t.Errorf("%s exists only in managed mode, on %s; give it a row in edgeParts", name, cond.Value)
		case ok && (cond == nil || cond.Value != want.cond):
			t.Errorf("%s must have Condition: %s, not %s", name, want.cond, shown(cond))
		case ok:
			if typ := node(res, name, "Type"); typ == nil || typ.Value != want.typ {
				t.Errorf("%s is %s, want %s", name, shown(typ), want.typ)
			}
		}
	}
	for name, want := range edgeParts {
		if node(res, name) == nil {
			t.Errorf("edgeParts names %s, which the stack does not have", name)
		}
		if !off[want.cond] {
			t.Errorf("%s's condition %s can hold without Managed, so a default stack could make it", name, want.cond)
		}
	}
	// What the stack tells the customer.
	for name, want := range map[string][2]string{
		"Edge":                     {"HasEdge", "!Sub https://${Domain}"},
		"NoEdge":                   {"ManagedWithoutEdge", "none"},
		"SandboxIssuerUrl":         {"CloudIdentity", "!Sub https://${Domain}"},
		"SandboxIssuerProviderArn": {"CloudIdentity", "!Ref SandboxIssuerProvider"},
	} {
		out := node(stack, "Outputs", name)
		if out == nil {
			t.Errorf("the stack has no output %s", name)
			continue
		}
		if c := node(out, "Condition"); c == nil || c.Value != want[0] {
			t.Errorf("output %s must have Condition: %s, not %s", name, want[0], shown(c))
		}
		if v := shown(node(out, "Value")); v != want[1] {
			t.Errorf("output %s is %s, want %s", name, v, want[1])
		}
	}
}

// The form refuses a Domain or an AcmeDnsHost the chart or the installer
// could not take: the installer quotes both, but a name with a scheme, an
// upper-case letter or a path would make a certificate for the wrong name.
func TestEKSStackEdgeInputsTheFormTakes(t *testing.T) {
	stack := eksStack(t)
	for _, tc := range []struct {
		param, value string
		ok           bool
	}{
		{"Domain", "", true},
		{"Domain", "cell-1.edge.example", true},
		{"Domain", "a.b-c.edge.example", true},
		{"Domain", "edge", false},
		{"Domain", "Cell-1.edge.example", false},
		{"Domain", "-cell.edge.example", false},
		{"Domain", "cell-.edge.example", false},
		{"Domain", "cell..edge.example", false},
		{"Domain", "cell-1.edge.example.", false},
		{"Domain", "*.edge.example", false},
		{"Domain", "cell-1.edge.example/x", false},
		{"Domain", "https://cell-1.edge.example", false},
		{"Domain", "cell-1.edge.example:443", false},
		{"Domain", "cell 1.edge.example", false},
		{"Domain", "cell-1.edge.9", false},
		{"AcmeDnsHost", "", true},
		{"AcmeDnsHost", "https://acme.edge.example", true},
		{"AcmeDnsHost", "https://acme.edge.example/", true},
		{"AcmeDnsHost", "https://acme.edge.example:8443", true},
		{"AcmeDnsHost", "http://acme.edge.example", false},
		{"AcmeDnsHost", "acme.edge.example", false},
		{"AcmeDnsHost", "https://", false},
		{"AcmeDnsHost", "https://acme.edge.example/register", false},
		{"AcmeDnsHost", "https://user@acme.edge.example", false},
		{"AcmeDnsHost", "https://acme.edge.example?x=1", false},
		{"AcmeDnsHost", "https://acme.edge.example#x", false},
		{"AcmeDnsHost", "https://acme edge.example", false},
	} {
		pattern := node(stack, "Parameters", tc.param, "AllowedPattern")
		if pattern == nil {
			t.Fatalf("%s has no AllowedPattern", tc.param)
		}
		if got := regexp.MustCompile(pattern.Value).MatchString(tc.value); got != tc.ok {
			t.Errorf("%s %q: the form takes it: %v, want %v", tc.param, tc.value, got, tc.ok)
		}
	}
	p := node(stack, "Parameters", "SandboxCloudIdentity")
	if d := node(p, "Default"); d == nil || d.Value != "Enabled" {
		t.Errorf("SandboxCloudIdentity's default is %s, want Enabled", shown(d))
	}
	if v := scalars(node(p, "AllowedValues")); !slices.Equal(v, []string{"Enabled", "Disabled"}) {
		t.Errorf("SandboxCloudIdentity takes %v, want [Enabled Disabled]", v)
	}
	for _, name := range []string{"Domain", "AcmeDnsHost"} {
		if d := node(stack, "Parameters", name, "Description"); d == nil || !strings.HasPrefix(d.Value, "Managed by Aerol only.") {
			t.Errorf(`%s's description must start "Managed by Aerol only.": the launch link fills it in`, name)
		}
	}
}

// lbControllerPolicySHA256 is the upstream policy's, as published with the
// controller (docs/install/iam_policy.json at the release's tag). A new
// controller release: download its policy into testdata/eks_stack under
// its version, set this to the file's sha256, and rewrite
// LoadBalancerControllerRole's policy as narrowLBControllerPolicy makes it.
const lbControllerPolicySHA256 = "9b0312b44e72f940570984b72d4f28b964dc8526cbb5ddd58033a5e8541a6b3d"

// The controller's role holds the upstream policy, narrowed to this stack:
// what it makes and changes must carry this cluster's tag
// (elbv2.k8s.aws/cluster = the stack's name, which is the cluster's), not
// any cluster's, and its ARNs are this account's and region's.
func TestEKSStackLoadBalancerControllerPolicy(t *testing.T) {
	stack := eksStack(t)
	script := eksInstallerScript(t, stack)
	version := scriptPin(t, script, "LB_CONTROLLER_VERSION")
	if chart := scriptPin(t, script, "LB_CONTROLLER_CHART_VERSION"); "v"+chart != version {
		t.Errorf("LB_CONTROLLER_CHART_VERSION is %s and LB_CONTROLLER_VERSION %s: the chart and the controller are released together, with one version", chart, version)
	}
	if sum := scriptPin(t, script, "LB_CONTROLLER_SHA256"); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sum) {
		t.Errorf("LB_CONTROLLER_SHA256 %q is not a sha256", sum)
	}
	if digest := scriptPin(t, script, "LB_CONTROLLER_IMAGE_DIGEST"); !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(digest) {
		t.Errorf("LB_CONTROLLER_IMAGE_DIGEST %q is not an image digest: the controller's image must be pinned by digest", digest)
	}
	if !strings.Contains(script, "  tag: ${LB_CONTROLLER_VERSION}@${LB_CONTROLLER_IMAGE_DIGEST}\n") {
		t.Error("the controller's values must set image.tag to ${LB_CONTROLLER_VERSION}@${LB_CONTROLLER_IMAGE_DIGEST}, so the image is pulled by digest")
	}

	// The upstream policy, for the pinned version.
	name := "aws-load-balancer-controller-iam-policy-" + version + ".json"
	raw, err := os.ReadFile(filepath.Join("testdata", "eks_stack", name))
	if err != nil {
		t.Fatalf("testdata/eks_stack has no upstream policy for the pinned controller %s: %v", version, err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != lbControllerPolicySHA256 {
		t.Fatalf("testdata/eks_stack/%s has sha256 %s, want %s (the policy upstream published)", name, hex.EncodeToString(sum[:]), lbControllerPolicySHA256)
	}
	want := narrowLBControllerPolicy(t, raw)

	role := node(stack, "Resources", "LoadBalancerControllerRole")
	pols := node(role, "Properties", "Policies")
	if pols == nil || len(pols.Content) != 1 || shown(node(pols.Content[0], "PolicyName")) != "aws-load-balancer-controller" {
		t.Fatalf("LoadBalancerControllerRole must hold one policy, aws-load-balancer-controller: %s", shown(pols))
	}
	if m := node(role, "Properties", "ManagedPolicyArns"); m != nil {
		t.Errorf("LoadBalancerControllerRole must hold no managed policy: %s", shown(m))
	}
	got := subJSON(t, node(pols.Content[0], "PolicyDocument"))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("LoadBalancerControllerRole's policy is not the upstream %s narrowed to this stack.\ngot:\n%s\nwant:\n%s", version, shownJSON(got), shownJSON(want))
	}
	// What the narrowing is for, said plainly, so a hand edit of the
	// function above cannot loosen it unseen.
	text := shownJSON(got)
	for _, loose := range []string{`"arn:aws:`, `:*:*:`, `"false"`} {
		if strings.Contains(text, loose) {
			t.Errorf("LoadBalancerControllerRole's policy has %s: any partition, region, account or cluster", loose)
		}
	}

	// Only the controller's pods take the role, through Pod Identity.
	var trust any
	if err := node(role, "Properties", "AssumeRolePolicyDocument").Decode(&trust); err != nil {
		t.Fatal(err)
	}
	wantTrust := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
		"Action": []any{"sts:AssumeRole", "sts:TagSession"},
	}}}
	if !reflect.DeepEqual(trust, wantTrust) {
		t.Errorf("LoadBalancerControllerRole trusts %s, want only pods.eks.amazonaws.com", shownJSON(trust))
	}
	id := node(stack, "Resources", "LoadBalancerControllerIdentity")
	dependsOn(t, "LoadBalancerControllerIdentity", id, "PodIdentityAddon")
	for k, v := range map[string]string{
		"ClusterName": "!Ref Cluster", "Namespace": "kube-system", "ServiceAccount": "aws-load-balancer-controller",
		"RoleArn": "!GetAtt LoadBalancerControllerRole.Arn",
	} {
		if got := shown(node(id, "Properties", k)); got != v {
			t.Errorf("LoadBalancerControllerIdentity's %s is %s, want %s", k, got, v)
		}
	}
	// The installer puts the controller where the identity points.
	for _, s := range []string{
		"helm upgrade --install aws-load-balancer-controller \"$chart\" --namespace kube-system",
		"serviceAccount:\n  name: aws-load-balancer-controller\n",
	} {
		if !strings.Contains(script, s) {
			t.Errorf("the installer's lb_controller lacks %q: the controller would run outside kube-system/aws-load-balancer-controller, which LoadBalancerControllerIdentity names", s)
		}
	}
}

// narrowLBControllerPolicy is the upstream policy with its cluster tag
// tied to this stack and its ARNs to this partition, region and account:
//   - a Null "false" on aws:RequestTag/ or aws:ResourceTag/elbv2.k8s.aws/cluster
//     (any cluster's tag) becomes StringEquals ${AWS::StackName}, merged
//     into the statement's StringEquals; a Null "true" stays;
//   - arn:aws:<svc>:*:*: becomes arn:${AWS::Partition}:<svc>:${AWS::Region}:${AWS::AccountId}:;
//   - ingress on any security group ("*") becomes this account's groups
//     in this region.
func narrowLBControllerPolicy(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	if strings.Contains(string(raw), "${") {
		t.Fatal("the upstream policy has ${...} in it, which !Sub would read as a reference")
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	const tag = "elbv2.k8s.aws/cluster"
	arn := func(r any) any {
		s, _ := r.(string)
		if s == "*" {
			return s
		}
		p := strings.Split(s, ":")
		if len(p) < 6 {
			t.Fatalf("the upstream policy names %q, which is not an ARN", s)
		}
		p[1] = "${AWS::Partition}"
		if p[3] == "*" {
			p[3] = "${AWS::Region}"
		}
		if p[4] == "*" {
			p[4] = "${AWS::AccountId}"
		}
		return strings.Join(p, ":")
	}
	for _, s := range asList(doc["Statement"]) {
		st := s.(map[string]any)
		if list, ok := st["Resource"].([]any); ok {
			for i, r := range list {
				list[i] = arn(r)
			}
		} else {
			st["Resource"] = arn(st["Resource"])
		}
		if st["Resource"] == "*" && asList(st["Action"])[0] == "ec2:AuthorizeSecurityGroupIngress" {
			st["Resource"] = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:security-group/*"
		}
		c, ok := st["Condition"].(map[string]any)
		if !ok {
			continue
		}
		null, _ := c["Null"].(map[string]any)
		eq, _ := c["StringEquals"].(map[string]any)
		if eq == nil {
			eq = map[string]any{}
		}
		for _, k := range []string{"aws:RequestTag/" + tag, "aws:ResourceTag/" + tag} {
			if null[k] == "false" {
				delete(null, k)
				eq[k] = "${AWS::StackName}"
			}
		}
		if len(eq) > 0 {
			c["StringEquals"] = eq
		}
		if _, has := c["Null"]; has && len(null) == 0 {
			delete(c, "Null")
		}
	}
	return doc
}

// scriptPin is NAME=value in the installer script.
func scriptPin(t *testing.T, script, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^\s*` + name + `=(\S+)\s*$`).FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("the installer sets no %s", name)
	}
	return m[1]
}

// The sandboxes' issuer: IAM trusts tokens from https://<Domain> for STS.
// The thumbprint is the placeholder the lab check
// (integration-tests/k8s/m2/oidc_root.py) proves STS accepts for an
// issuer whose certificate a public CA signed.
func TestEKSStackSandboxIssuerProvider(t *testing.T) {
	stack := eksStack(t)
	p := node(stack, "Resources", "SandboxIssuerProvider")
	if p == nil {
		t.Fatal("the stack has no SandboxIssuerProvider")
	}
	dependsOn(t, "SandboxIssuerProvider", p, "InputCheck")
	if got := shown(node(p, "Properties", "Url")); got != "!Sub https://${Domain}" {
		t.Errorf("SandboxIssuerProvider's Url is %s, want !Sub https://${Domain}: the chart's cloudIdentity.issuerURL", got)
	}
	if got := scalars(node(p, "Properties", "ClientIdList")); !slices.Equal(got, []string{"sts.amazonaws.com"}) {
		t.Errorf("SandboxIssuerProvider's ClientIdList is %v, want only sts.amazonaws.com", got)
	}
	m := regexp.MustCompile(`(?m)^PLACEHOLDER_THUMBPRINT = "([0-9a-f])" \* ([0-9]+)$`).FindStringSubmatch(readRepoFile(t, "integration-tests", "k8s", "m2", "oidc_root.py"))
	if m == nil || m[2] != "40" {
		t.Fatalf("integration-tests/k8s/m2/oidc_root.py sets no PLACEHOLDER_THUMBPRINT of 40 hex digits: %v", m)
	}
	if got := scalars(node(p, "Properties", "ThumbprintList")); !slices.Equal(got, []string{strings.Repeat(m[1], 40)}) {
		t.Errorf("SandboxIssuerProvider's ThumbprintList is %v, want [%s], the one the lab check proves", got, strings.Repeat(m[1], 40))
	}
	// The issuer the chart gets is the provider's address.
	if got := installEdgeProps["CLOUD_IDENTITY_ISSUER"][1]; got != `!Sub "https://${Domain}"` {
		t.Errorf("Install's CLOUD_IDENTITY_ISSUER is %s, not the provider's address", got)
	}
}

// The installer's own right on the edge: find what the controller left,
// and remove only this cluster's load balancers and target groups. The
// input check may list the account's OIDC providers.
func TestEKSStackInstallerEdgePolicy(t *testing.T) {
	stack := eksStack(t)
	pols := node(stack, "Resources", "InstallerRole", "Properties", "Policies")
	if pols == nil || len(pols.Content) != 3 || len(pols.Content[2].Content) != 3 {
		t.Fatalf("InstallerRole has no edge policy: %s", shown(pols))
	}
	p := pols.Content[2].Content[1]
	if got := shown(node(p, "PolicyName")); got != "aerolvm-installer-edge" {
		t.Errorf("InstallerRole's edge policy is %s, want aerolvm-installer-edge", got)
	}
	got := subJSON(t, node(p, "PolicyDocument"))
	want := map[string]any{"Version": "2012-10-17", "Statement": []any{
		map[string]any{"Sid": "FindTheEdgesLeftovers", "Effect": "Allow",
			"Action": []any{"tag:GetResources", "elasticloadbalancing:DescribeLoadBalancers"}, "Resource": "*"},
		map[string]any{"Sid": "RemoveOnlyThisClustersLoadBalancers", "Effect": "Allow",
			"Action": []any{"elasticloadbalancing:DeleteLoadBalancer", "elasticloadbalancing:DeleteTargetGroup"},
			"Resource": []any{
				"arn:${AWS::Partition}:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:loadbalancer/*",
				"arn:${AWS::Partition}:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:targetgroup/*/*",
			},
			"Condition": map[string]any{"StringEquals": map[string]any{"aws:ResourceTag/elbv2.k8s.aws/cluster": "${AWS::StackName}"}}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("InstallerRole's edge policy is\n%s\nwant\n%s", shownJSON(got), shownJSON(want))
	}
	// Each AWS call the delete makes for the edge is one the policy
	// allows: the tagging API, the waiter's describe, and the deletes.
	script := eksInstallerScript(t, stack)
	for call, action := range map[string]string{
		"aws resourcegroupstaggingapi get-resources": "tag:GetResources",
		"aws elbv2 wait load-balancers-deleted":      "elasticloadbalancing:DescribeLoadBalancers",
		"aws elbv2 delete-load-balancer":             "elasticloadbalancing:DeleteLoadBalancer",
		"aws elbv2 delete-target-group":              "elasticloadbalancing:DeleteTargetGroup",
	} {
		if !strings.Contains(script, call) {
			t.Errorf("the installer no longer runs %s; drop %s from aerolvm-installer-edge", call, action)
		}
	}
	// The input check's right to see whether the issuer's address is free.
	var found bool
	var stmts []any
	for _, pol := range node(stack, "Resources", "InputCheckRole", "Properties", "Policies").Content {
		stmts = append(stmts, asList(subJSON(t, node(pol, "PolicyDocument"))["Statement"])...)
	}
	for _, s := range stmts {
		st := s.(map[string]any)
		if st["Sid"] == "CheckTheEdgeIssuerIsFree" {
			found = true
			if !reflect.DeepEqual(st["Action"], []any{"iam:ListOpenIDConnectProviders"}) || st["Resource"] != "*" || st["Condition"] != nil {
				t.Errorf("InputCheckRole's CheckTheEdgeIssuerIsFree is %s, want only iam:ListOpenIDConnectProviders on *", shownJSON(st))
			}
		}
	}
	if !found {
		t.Error("InputCheckRole has no CheckTheEdgeIssuerIsFree: the input check cannot list the account's OIDC providers")
	}
}

// The Helper's clean_network removes, after the cluster, the security
// groups in the stack's VPC that EKS and the controller tagged for this
// cluster. (The Helper's Python has no harness of its own; the delete it
// makes is the one the HelperRole allows in the VPC only.)
func TestEKSStackCleanNetworkTakesTheEdgesSecurityGroups(t *testing.T) {
	stack := eksStack(t)
	code := node(stack, "Resources", "Helper", "Properties", "Code", "ZipFile")
	if code == nil {
		t.Fatal("Helper has no inline code")
	}
	start := strings.Index(code.Value, "def clean_network(")
	if start < 0 {
		t.Fatal("Helper has no clean_network")
	}
	body := code.Value[start:]
	if end := strings.Index(body[1:], "\ndef "); end >= 0 {
		body = body[:end+1]
	}
	for _, s := range []string{
		`for tag in ("aws:eks:cluster-name", "elbv2.k8s.aws/cluster"):`,
		`{"Name": "vpc-id", "Values": [vpc]}`,
		`{"Name": "tag:" + tag, "Values": [props["ClusterName"]]}`,
		`ec2.delete_security_group(GroupId=g["GroupId"])`,
		`!= "InvalidGroup.NotFound"`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("clean_network lacks %s", s)
		}
	}
	// The tag's value is the cluster's name, which is the stack's, as the
	// controller is given it.
	if got := shown(node(stack, "Resources", "NetworkCleanup", "Properties", "ClusterName")); got != "!Ref AWS::StackName" {
		t.Errorf("NetworkCleanup's ClusterName is %s, want !Ref AWS::StackName", got)
	}
	if !strings.Contains(eksInstallerScript(t, stack), "clusterName: \"${CLUSTER_NAME}\"\n") {
		t.Error("the controller's clusterName must be the cluster's name, which its groups are tagged with")
	}
}

// edgeInstallerEnv is a managed stack's Install properties with the edge
// and the sandboxes' issuer.
func edgeInstallerEnv() map[string]string {
	env := eksManagedInstallerEnv()
	for k, v := range map[string]string{
		"DOMAIN": "cell-1.edge.example", "ACME_DNS_HOST": "https://acme.edge.example", "VPC_ID": "vpc-0a1b2c3d4e5f6a7b8",
		"LB_CONTROLLER_IDENTITY": "arn:aws:eks:us-east-1:ACCOUNT:podidentityassociation/aerolvm/a-0a1b2c3d4e5f6a7b8",
		"CLOUD_IDENTITY_ISSUER":  "https://cell-1.edge.example",
	} {
		env[k] = v
	}
	return env
}

// A managed stack with the edge installs the controller (its pinned chart,
// checksummed) before AerolVM, and gives helm the edge's values last.
func TestEKSStackEdgeInstallCases(t *testing.T) {
	stack := eksStack(t)
	script := eksInstallerScript(t, stack)
	chartVersion := scriptPin(t, script, "LB_CONTROLLER_CHART_VERSION")
	chart := "/tmp/aws-load-balancer-controller-" + chartVersion + ".tgz"
	download := "curl -fsSL --retry 5 -o " + chart + " https://aws.github.io/eks-charts/aws-load-balancer-controller-" + chartVersion + ".tgz"
	check := "sha256sum --check --quiet --strict - <<< " + scriptPin(t, script, "LB_CONTROLLER_SHA256") + "  " + chart
	install := "helm upgrade --install aws-load-balancer-controller " + chart + " --namespace kube-system -f /tmp/values-lb-controller.yaml --wait --timeout 5m"
	loginSecret := regexp.MustCompile(`DefaultACMEDNSLoginSecret\s*=\s*"([^"]+)"`).FindStringSubmatch(readRepoFile(t, "operator", "internal", "controller", "enroll.go"))
	if loginSecret == nil {
		t.Fatal("operator/internal/controller/enroll.go names no DefaultACMEDNSLoginSecret")
	}
	without := func(keys ...string) map[string]string {
		env := edgeInstallerEnv()
		for _, k := range keys {
			delete(env, k)
		}
		return env
	}
	nearEnd := edgeInstallerEnv()
	nearEnd["CODEBUILD_START_TIME"] = strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)
	const (
		edgeSigner = "issuers.cert-manager.io/aerolvm-system.aerolvm-edge"
		edgeWait   = "kubectl -n aerolvm-system wait certificate/aerolvm-edge --for=condition=Ready --timeout="
		edgeAt     = "Issuing: Issuing certificate as Secret does not exist"
	)
	for _, tc := range []struct {
		name  string
		env   map[string]string
		extra map[string]string
		// status is the answer, and reason is in its reason.
		status, reason string
		// edge: the controller and the edge's values are installed;
		// issuer: the values carry cloudIdentity.issuerURL.
		edge, issuer bool
		has, lacks   []string
	}{
		{name: "the edge and the sandboxes' issuer", env: edgeInstallerEnv(), status: "SUCCESS", edge: true, issuer: true,
			has: []string{edgeWait + "600s"}},
		{name: "the edge without the sandboxes' issuer", env: without("CLOUD_IDENTITY_ISSUER"), status: "SUCCESS", edge: true},
		{name: "a managed stack without the edge", env: eksManagedInstallerEnv(), status: "SUCCESS",
			lacks: []string{"aws-load-balancer-controller", "eks-charts", "values-edge.yaml", "cloudIdentity",
				edgeSigner, "certificate/aerolvm-edge", "name: aerolvm-edge"}},
		// A chart that is not the pinned one is never installed.
		{name: "the controller's chart fails its checksum", env: edgeInstallerEnv(),
			extra:  map[string]string{"STUB_BAD_SUM": "aws-load-balancer-controller"},
			status: "FAILED", reason: "installing the AWS Load Balancer Controller " + scriptPin(t, script, "LB_CONTROLLER_VERSION"),
			lacks: []string{install, "helm upgrade --install aerolvm", "values-edge.yaml"}},
		// A dead edge never answers SUCCESS: https://<Domain> would serve
		// nothing, and no one could read the sandboxes' issuer.
		{name: "the edge's certificate is not ready", env: edgeInstallerEnv(),
			extra:  map[string]string{"STUB_EDGE_NOT_READY": "1", "STUB_EDGE_CERT_AT": edgeAt},
			status: "FAILED", reason: "waiting for the edge's certificate: after 600 s it is at " + edgeAt,
			has: []string{edgeWait + "600s"}, lacks: []string{"aerolvm k8s verify"}},
		{name: "the edge's certificate has no condition yet", env: edgeInstallerEnv(),
			extra:  map[string]string{"STUB_EDGE_NOT_READY": "1"},
			status: "FAILED", reason: "waiting for the edge's certificate: after 600 s it is at no Ready condition yet"},
		// The steps before used up the build: one look, no wait.
		{name: "the edge's certificate, the build near its end", env: nearEnd,
			extra:  map[string]string{"STUB_EDGE_NOT_READY": "1", "STUB_EDGE_CERT_AT": edgeAt},
			status: "FAILED", reason: "waiting for the edge's certificate: after 0 s it is at " + edgeAt,
			has: []string{edgeWait + "0s"}, lacks: []string{edgeWait + "600s"}},
		{name: "a ready edge, the build near its end", env: nearEnd, status: "SUCCESS", edge: true, issuer: true,
			has: []string{edgeWait + "0s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, _ := managedRun(t, tc.env, tc.extra)
			status, reason, _ := eksRunAnswer(run)
			if status != tc.status || !strings.Contains(reason, tc.reason) {
				t.Fatalf("the installer answered %s %q, want %s with %q\n%s", status, reason, tc.status, tc.reason, run.output)
			}
			for _, s := range tc.has {
				if !strings.Contains(run.log, s) {
					t.Errorf("the installer did not run %q", s)
				}
			}
			for _, s := range tc.lacks {
				if strings.Contains(run.log, s) {
					t.Errorf("the installer ran %q", s)
				}
			}
			if !tc.edge {
				return
			}
			// The edge's certificate is approved by its own policy, for the
			// Domain and the names under it, which cert-manager may use;
			// and approver-policy may approve for its Issuer.
			signers := guardStrs(loggedValues(t, run.log, "/tmp/values-approver-policy.yaml"), "app", "approveSignerNames")
			if !slices.Contains(signers, edgeSigner) {
				t.Errorf("approver-policy may approve for %v, not the edge's Issuer %s", signers, edgeSigner)
			}
			var edgePolicy map[string]any
			var applied []map[string]any
			for _, body := range regexp.MustCompile(`(?ms)^kubectl apply -f -\n(.*?)^---- end$`).FindAllStringSubmatch(run.log, -1) {
				applied = append(applied, yamlDocs(t, body[1])...)
			}
			for _, d := range guardKind(applied, "CertificateRequestPolicy") {
				if guardStr(d, "metadata", "name") == "aerolvm-edge" {
					edgePolicy = d
				}
			}
			if edgePolicy == nil {
				t.Fatal("the installer applies no CertificateRequestPolicy aerolvm-edge")
			}
			if !guardSelects(edgePolicy, "Issuer", "aerolvm-edge", "cert-manager.io") ||
				!slices.Equal(guardStrs(edgePolicy, "spec", "selector", "namespace", "matchNames"), []string{"aerolvm-system"}) {
				t.Errorf("the edge's policy selects %v", digAny(edgePolicy, "spec", "selector"))
			}
			if got := guardStrs(edgePolicy, "spec", "allowed", "dnsNames", "values"); !slices.Equal(got, []string{tc.env["DOMAIN"], "*." + tc.env["DOMAIN"]}) {
				t.Errorf("the edge's policy allows the names %v, want the Domain and the names under it", got)
			}
			if digAny(edgePolicy, "spec", "allowed", "isCA") != false {
				t.Errorf("the edge's policy allows isCA %v, want false", digAny(edgePolicy, "spec", "allowed", "isCA"))
			}
			if users := guardUsers(applied, "aerolvm-edge"); !slices.Equal(users, []string{"system:serviceaccount:cert-manager:cert-manager"}) {
				t.Errorf("the edge's policy may be used by %v, want cert-manager's account alone", users)
			}
			// Downloaded, checked, installed, then AerolVM.
			at := -1
			for _, s := range []string{download, check, install, "helm upgrade --install aerolvm "} {
				i := strings.Index(run.log, s)
				if i < 0 {
					t.Fatalf("the installer did not run %q\n%s", s, run.log)
				}
				if i < at {
					t.Errorf("the installer ran %q too early: the controller's chart is downloaded, checked and installed, then AerolVM", s)
				}
				at = i
			}
			lbc := loggedValues(t, run.log, "/tmp/values-lb-controller.yaml")
			wantLBC := map[string]any{
				"clusterName": tc.env["CLUSTER_NAME"], "region": tc.env["AWS_REGION"], "vpcId": tc.env["VPC_ID"],
				"image":                       map[string]any{"tag": scriptPin(t, script, "LB_CONTROLLER_VERSION") + "@" + scriptPin(t, script, "LB_CONTROLLER_IMAGE_DIGEST")},
				"serviceAccount":              map[string]any{"name": "aws-load-balancer-controller"},
				"enableServiceMutatorWebhook": false,
				"nodeSelector":                map[string]any{"aerolvm.io/role": "system"},
			}
			if !reflect.DeepEqual(lbc, wantLBC) {
				t.Errorf("the controller's values are\n%s\nwant\n%s", shownJSON(lbc), shownJSON(wantLBC))
			}
			edge := loggedValues(t, run.log, "/tmp/values-edge.yaml")
			want := map[string]any{
				"edge": map[string]any{"enabled": true, "domain": tc.env["DOMAIN"], "records": "aerol",
					"acmeDNS": map[string]any{"host": tc.env["ACME_DNS_HOST"], "loginSecret": loginSecret[1]}},
				"cluster": map[string]any{"gateways": map[string]any{"service": map[string]any{
					"type": "LoadBalancer",
					"annotations": map[string]any{
						"service.beta.kubernetes.io/aws-load-balancer-type":            "external",
						"service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
						"service.beta.kubernetes.io/aws-load-balancer-scheme":          "internet-facing",
					},
				}}},
			}
			if tc.issuer {
				want["cloudIdentity"] = map[string]any{"issuerURL": tc.env["CLOUD_IDENTITY_ISSUER"]}
			}
			if !reflect.DeepEqual(edge, want) {
				t.Errorf("the edge's values are\n%s\nwant\n%s", shownJSON(edge), shownJSON(want))
			}
			// The edge's values come last, after the managed ones.
			line := helmLine(run.log, "helm upgrade --install aerolvm ")
			m, e := strings.Index(line, " -f /tmp/values-managed.yaml"), strings.Index(line, " -f /tmp/values-edge.yaml")
			if m < 0 || e < m || strings.Count(line, " -f ") != strings.Count(line[:e], " -f ")+1 {
				t.Errorf("helm must get -f /tmp/values-edge.yaml last, after -f /tmp/values-managed.yaml: %s", line)
			}
		})
	}
}

// The delete of a stack with the edge removes the controller only after
// AerolVM's namespaces (the gateways' Service, whose finalizer the
// controller runs, removes the load balancer), and then whatever load
// balancers and target groups still carry this cluster's tag.
func TestEKSStackEdgeDeleteCases(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	const (
		lb1 = "arn:aws:elasticloadbalancing:us-east-1:ACCOUNT:loadbalancer/net/k8s-aerolvms-aerolvmg-0a1b/0a1b2c3d"
		lb2 = "arn:aws:elasticloadbalancing:us-east-1:ACCOUNT:loadbalancer/net/k8s-aerolvms-aerolvmg-4e5f/4e5f6a7b"
		tg1 = "arn:aws:elasticloadbalancing:us-east-1:ACCOUNT:targetgroup/k8s-aerolvms-aerolvmg-0a1b/8c9d0e1f"
	)
	uninstall := "helm uninstall aws-load-balancer-controller --namespace kube-system --wait --timeout 5m"
	lbs := "aws resourcegroupstaggingapi get-resources --region us-east-1 --tag-filters Key=elbv2.k8s.aws/cluster,Values=aerolvm --resource-type-filters elasticloadbalancing:loadbalancer"
	tgs := "aws resourcegroupstaggingapi get-resources --region us-east-1 --tag-filters Key=elbv2.k8s.aws/cluster,Values=aerolvm --resource-type-filters elasticloadbalancing:targetgroup"
	for _, tc := range []struct {
		name  string
		env   map[string]string
		extra map[string]string
		// in order, in the stub log
		order []string
		lacks []string
		// in the answer's reason (WARNINGS)
		warns []string
	}{
		{
			name: "the edge, with leftovers", env: edgeInstallerEnv(),
			extra: map[string]string{"STUB_EDGE_LBS": lb1 + "\t" + lb2, "STUB_EDGE_TGS": tg1},
			order: []string{
				"kubectl delete namespace aerolvm-workers aerolvm-system", uninstall, "kubectl delete nodepools.karpenter.sh",
				"aws iam list-instance-profiles-for-role", lbs,
				"aws elbv2 delete-load-balancer --region us-east-1 --load-balancer-arn " + lb1,
				"aws elbv2 delete-load-balancer --region us-east-1 --load-balancer-arn " + lb2,
				"aws elbv2 wait load-balancers-deleted --region us-east-1 --load-balancer-arns " + lb1 + " " + lb2,
				tgs, "aws elbv2 delete-target-group --region us-east-1 --target-group-arn " + tg1,
			},
		},
		// The lookup can still list a load balancer that is gone, and the
		// tag-scoped delete is then refused: a warning, and the delete goes
		// on, never a failed stack delete.
		{
			name: "the edge, deletes refused", env: edgeInstallerEnv(),
			extra: map[string]string{"STUB_EDGE_LBS": lb1, "STUB_EDGE_TGS": tg1, "STUB_EDGE_REFUSED": "1"},
			order: []string{
				lbs, "aws elbv2 delete-load-balancer --region us-east-1 --load-balancer-arn " + lb1,
				"aws elbv2 wait load-balancers-deleted", tgs,
				"aws elbv2 delete-target-group --region us-east-1 --target-group-arn " + tg1,
			},
			warns: []string{"load balancer " + lb1 + " was not deleted", "the edge's load balancers were not gone in time", "target group " + tg1 + " was not deleted"},
		},
		{
			name: "the edge, nothing left", env: edgeInstallerEnv(),
			order: []string{"kubectl delete namespace aerolvm-workers aerolvm-system", uninstall, lbs, tgs},
			lacks: []string{"delete-load-balancer", "load-balancers-deleted", "delete-target-group"},
		},
		{
			name: "a managed stack without the edge", env: eksManagedInstallerEnv(),
			order: []string{"kubectl delete namespace aerolvm-workers aerolvm-system"},
			lacks: []string{"aws-load-balancer-controller", "resourcegroupstaggingapi", "elbv2"},
		},
		{
			name: "a default stack", env: eksInstallerEnv(),
			order: []string{"kubectl delete namespace aerolvm-workers aerolvm-system"},
			lacks: []string{"aws-load-balancer-controller", "resourcegroupstaggingapi", "elbv2"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]string{"ACTION": "Delete"}
			for k, v := range tc.extra {
				extra[k] = v
			}
			run := runEKSInstaller(t, script, tc.env, eksChartValues(t), extra)
			status, reason, _ := eksRunAnswer(run)
			if run.err != nil || status != "SUCCESS" {
				t.Fatalf("the delete answered %s (%s), err %v\n%s", status, reason, run.err, run.output)
			}
			at := -1
			for _, s := range tc.order {
				i := strings.Index(run.log, s)
				if i < 0 {
					t.Fatalf("the delete did not run %q\n%s", s, run.log)
				}
				if i < at {
					t.Errorf("the delete ran %q too early\n%s", s, run.log)
				}
				at = i
			}
			for _, s := range tc.lacks {
				if strings.Contains(run.log, s) {
					t.Errorf("the delete ran %q", s)
				}
			}
			for _, s := range tc.warns {
				if !strings.Contains(reason, s) {
					t.Errorf("the delete's answer %q does not warn %q", reason, s)
				}
			}
			if len(tc.warns) == 0 && strings.Contains(reason, "Warnings:") {
				t.Errorf("the delete warned: %s", reason)
			}
		})
	}
}

// loggedValues is the one values file at path the stub helm logged, as
// YAML.
func loggedValues(t *testing.T, log, path string) map[string]any {
	t.Helper()
	head := "---- values " + path + "\n"
	if n := strings.Count(log, head); n != 1 {
		t.Fatalf("helm got %s %d times, want once", path, n)
	}
	body := log[strings.Index(log, head)+len(head):]
	body = body[:strings.Index(body, "---- end\n")]
	var out map[string]any
	if err := yaml.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%s is not YAML: %v\n%s", path, err, body)
	}
	return out
}

// helmLine is the first log line that starts with prefix.
func helmLine(log, prefix string) string {
	for _, l := range strings.Split(log, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

package safety

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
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
		// ${Issuer} is the issuer without https://, as IAM names its keys.
		const issuer = `!Select [1, !Split ["//", !GetAtt Cluster.OpenIdConnectIssuerUrl]]`
		var got *yaml.Node
		if doc := node(r, "Properties", "AssumeRolePolicyDocument"); doc != nil && len(doc.Content) == 2 {
			got = node(doc.Content[1], "Issuer")
		}
		if shown(got) != issuer {
			t.Errorf("DataRingRole's Issuer must be %s, not %s", issuer, shown(got))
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
		// KMS refuses a key policy that names a role IAM has not spread yet.
		dependsOn(t, "DataRingKey", r, "SystemNodes")
	}},
	// The token's fingerprint (#2565): the one piece of code besides the
	// Secret that sees the token holds no AWS right but its logs.
	"EnrollmentTokenFingerprintRole": {"AWS::IAM::Role", func(t *testing.T, stack, r *yaml.Node) {
		for _, k := range []string{"ManagedPolicyArns", "PermissionsBoundary"} {
			if node(r, "Properties", k) != nil {
				t.Errorf("EnrollmentTokenFingerprintRole must not have %s: the function needs no AWS right but its logs", k)
			}
		}
		// One policy, one statement: write its log lines to the installer's
		// log group, where LoggingConfig sends them. Not even CreateLogGroup.
		pols := node(r, "Properties", "Policies")
		if pols == nil || len(pols.Content) != 1 {
			t.Fatalf("EnrollmentTokenFingerprintRole has the policies %s, want exactly one", shown(pols))
		}
		doc := subJSON(t, node(pols.Content[0], "PolicyDocument"))
		sts := asList(doc["Statement"])
		if len(sts) != 1 {
			t.Fatalf("EnrollmentTokenFingerprintRole's policy has %d statements, want 1: %s", len(sts), shownJSON(doc))
		}
		st0 := sts[0].(map[string]any)
		acts := asList(st0["Action"])
		if st0["Effect"] != "Allow" || st0["Resource"] != "${InstallerLogs.Arn}" || st0["Condition"] != nil ||
			len(acts) != 2 || acts[0] != "logs:CreateLogStream" || acts[1] != "logs:PutLogEvents" {
			t.Errorf("EnrollmentTokenFingerprintRole may do %s, want only logs:CreateLogStream and logs:PutLogEvents on the installer's log group", shownJSON(st0))
		}
		if v := node(stack, "Resources", "EnrollmentTokenFingerprintFunction", "Properties", "LoggingConfig", "LogGroup"); v == nil || v.Tag != "!Ref" || v.Value != "InstallerLogs" {
			t.Errorf("EnrollmentTokenFingerprintFunction must log to InstallerLogs, the group its role may write: %s", shown(v))
		}
		st := node(r, "Properties", "AssumeRolePolicyDocument", "Statement")
		var who *yaml.Node
		if st != nil && len(st.Content) == 1 {
			who = node(st.Content[0], "Principal")
		}
		if who == nil || len(who.Content) != 2 || who.Content[0].Value != "Service" || who.Content[1].Value != "lambda.amazonaws.com" {
			t.Errorf("EnrollmentTokenFingerprintRole must trust only Lambda, not %s", shown(st))
		}
	}},
	"EnrollmentTokenFingerprintFunction": {"AWS::Lambda::Function", func(t *testing.T, stack, r *yaml.Node) {
		if v := node(r, "Properties", "Role"); v == nil || v.Tag != "!GetAtt" || v.Value != "EnrollmentTokenFingerprintRole.Arn" {
			t.Errorf("EnrollmentTokenFingerprintFunction must run as EnrollmentTokenFingerprintRole, not %s", shown(v))
		}
		// A dead-letter queue or a destination would keep a failed call's
		// event, the token in it; environment and layers are code or data
		// that could reach it.
		for _, k := range []string{"DeadLetterConfig", "Environment", "Layers", "VpcConfig", "TracingConfig"} {
			if node(r, "Properties", k) != nil {
				t.Errorf("EnrollmentTokenFingerprintFunction must not have %s", k)
			}
		}
	}},
	"EnrollmentTokenFingerprint": {"Custom::AerolvmTokenFingerprint", func(t *testing.T, stack, r *yaml.Node) {
		// A refused stack never sends the token anywhere.
		dependsOn(t, "EnrollmentTokenFingerprint", r, "InputCheck")
		props := node(r, "Properties")
		if got := mappingKeys(props); !slices.Equal(got, []string{"ServiceToken", "ServiceTimeout", "Token"}) {
			t.Errorf("EnrollmentTokenFingerprint's properties are %v, want ServiceToken, ServiceTimeout and Token", got)
		}
		if v := node(props, "ServiceToken"); v == nil || v.Tag != "!GetAtt" || v.Value != "EnrollmentTokenFingerprintFunction.Arn" {
			t.Errorf("EnrollmentTokenFingerprint must use EnrollmentTokenFingerprintFunction, not %s", shown(v))
		}
		if v := node(props, "Token"); v == nil || v.Tag != "!Ref" || v.Value != "EnrollmentToken" {
			t.Errorf("EnrollmentTokenFingerprint's Token must be !Ref EnrollmentToken, not %s", shown(v))
		}
	}},
}

// installManagedProps are Install's managed-mode properties, each
// !If [Managed, <value>, !Ref AWS::NoValue], with the value each must be.
var installManagedProps = map[string]string{
	"ENROLLMENT_TOKEN_SECRET_ARN":  "!Ref EnrollmentTokenSecret",
	"DATA_RING_KEY_ARN":            "!GetAtt DataRingKey.Arn",
	"DATA_RING_ROLE_ARN":           "!GetAtt DataRingRole.Arn",
	"API_URL":                      "!Ref ApiUrl",
	"JOIN_URL":                     "!Ref JoinUrl",
	"LINK_ENDPOINTS":               "!Ref LinkEndpoints",
	"ENROLL_URL":                   "!Ref EnrollUrl",
	"ENROLLMENT_TOKEN_FINGERPRINT": "!GetAtt EnrollmentTokenFingerprint.Fingerprint",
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
	// IAM matches action names in any case, with * and ? wildcards.
	a = strings.ToLower(a)
	if a == "*" || a == "kms:*" {
		return true
	}
	wild := strings.NewReplacer(`\*`, ".*", `\?`, ".")
	for _, use := range []string{"kms:Encrypt", "kms:Decrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo",
		"kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:GenerateDataKeyPair",
		"kms:CreateGrant", "kms:Sign", "kms:GenerateMac"} {
		pattern := "^" + wild.Replace(regexp.QuoteMeta(a)) + "$"
		if regexp.MustCompile(pattern).MatchString(strings.ToLower(use)) {
			return true
		}
	}
	return false
}

func TestEKSStackManagedPartsOnlyInManagedMode(t *testing.T) {
	stack := eksStack(t)
	// Managed mode is on exactly when ApiUrl is set: a looser Managed makes
	// every default stack's managed parts and EncryptionConfig. The input
	// check hears "set" exactly when the token is.
	for c, want := range map[string]string{
		"Managed":            `!Not [!Equals [!Ref ApiUrl, ""]]`,
		"HasEnrollmentToken": `!Not [!Equals [!Ref EnrollmentToken, ""]]`,
	} {
		if got := shown(node(stack, "Conditions", c)); got != want {
			t.Errorf("the %s condition is %s, want %s", c, got, want)
		}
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
// (which must see every parameter) reads one of its inputs, but Install in
// that form: the installer's addresses (#2565).
func TestEKSStackManagedModeLeavesADefaultStackAsItWas(t *testing.T) {
	stack := eksStack(t)
	res := node(stack, "Resources")
	skip := func(name string) bool {
		_, managed := managedParts[name]
		_, edge := edgeParts[name]
		_, issuer := issuerParts[name]
		return managed || edge || issuer || name == "InputCheck"
	}
	for _, p := range slices.Concat(managedInputNames, identityInputNames, edgeInputNames, issuerInputNames) {
		for _, at := range refsTo(stack, p) {
			name, _, _ := strings.Cut(strings.TrimPrefix(at, "Resources."), ".")
			if !strings.HasPrefix(at, "Resources.") || skip(name) {
				continue
			}
			// Install's !If [Managed, !Ref <input>, !Ref AWS::NoValue] (or an
			// edge property's, on HasEdge, or the identity file's, on
			// HasIdentityFile): the read's path is that property's, then [1].
			prop, isInstall := strings.CutPrefix(at, "Resources.Install.Properties.")
			prop, inIf := strings.CutSuffix(prop, ".[1]")
			if isInstall && inIf && (installManagedProps[prop] == "!Ref "+p || strings.Contains(installEdgeProps[prop][1], p) ||
				installIdentityProps[prop][1] == "!Ref "+p) {
				continue
			}
			// The installer's identity policy, the Policies list's fifth item,
			// which TestEKSStackIdentityFileParts pins as
			// !If [HasIdentityFile, ..., !Ref AWS::NoValue], and the input
			// check's, its second (TestEKSStackInputCheckMayCallWhatItCalls).
			if slices.Contains(identityInputNames, p) && (strings.HasPrefix(at, "Resources.InstallerRole.Properties.Policies.[4].[1].") ||
				strings.HasPrefix(at, "Resources.InputCheckRole.Properties.Policies.[1].[1].")) {
				continue
			}
			t.Errorf("%s reads %s at %s; only managed mode's resources, InputCheck and Install's managed properties may", name, p, at)
		}
	}
	// The conditions that turn with managed mode's inputs, directly or
	// through another such condition.
	conds := map[string]bool{}
	for grew := true; grew; {
		grew = false
		for _, c := range mappingKeys(node(stack, "Conditions")) {
			def := node(stack, "Conditions", c)
			uses := slices.ContainsFunc(refNames(def), func(r string) bool {
				return slices.Contains(managedInputNames, r) || slices.Contains(identityInputNames, r) || slices.Contains(edgeInputNames, r) || slices.Contains(issuerInputNames, r)
			})
			if !conds[c] && (uses || slices.ContainsFunc(conditionNames(def), func(o string) bool { return conds[o] })) {
				conds[c], grew = true, true
			}
		}
	}
	if !conds["Managed"] {
		t.Fatal("the Managed condition does not read ApiUrl")
	}
	off := offOnADefaultStack(stack)
	for _, name := range mappingKeys(res) {
		if skip(name) {
			continue
		}
		var walk func(n *yaml.Node)
		walk = func(n *yaml.Node) {
			// !If [c, x, y], or its long form {Fn::If: [c, x, y]}. Only Managed
			// is known to be false on a default stack (pinned above); a
			// condition that is true there, such as one on ApiUrl being
			// empty, would render x.
			args := n
			if n.Kind == yaml.MappingNode && len(n.Content) == 2 && n.Content[0].Value == "Fn::If" {
				args = n.Content[1]
			} else if n.Tag != "!If" {
				args = nil
			}
			if args != nil && len(args.Content) == 3 && conds[args.Content[0].Value] {
				c, e := args.Content[0].Value, args.Content[2]
				noValue := (e.Tag == "!Ref" && e.Value == "AWS::NoValue") ||
					(e.Kind == yaml.MappingNode && len(e.Content) == 2 && e.Content[0].Value == "Ref" && e.Content[1].Value == "AWS::NoValue")
				if !off[c] || !noValue {
					t.Errorf("%s has an If on %s with %s for the other case; outside managed mode's own parts it must be !If [Managed, ..., !Ref AWS::NoValue] (or on a condition that holds only with Managed), so %s renders as before",
						name, c, shown(e), name)
				}
			}
			for _, c := range n.Content {
				walk(c)
			}
		}
		walk(node(res, name))
	}
	// The ones that exist today, named, so the walk above is known to see
	// them, and each with the value the installer takes it for.
	for k, want := range installManagedProps {
		v := node(res, "Install", "Properties", k)
		if v == nil || v.Tag != "!If" || len(v.Content) != 3 || v.Content[0].Value != "Managed" || v.Content[2].Value != "AWS::NoValue" ||
			shown(v.Content[1]) != want {
			t.Errorf("Install's %s must be !If [Managed, %s, !Ref AWS::NoValue], not %s", k, want, shown(v))
		}
	}
	for k, want := range installEdgeProps {
		v := node(res, "Install", "Properties", k)
		if v == nil || v.Tag != "!If" || len(v.Content) != 3 || v.Content[0].Value != want[0] || v.Content[2].Value != "AWS::NoValue" ||
			shown(v.Content[1]) != want[1] {
			t.Errorf("Install's %s must be !If [%s, %s, !Ref AWS::NoValue], not %s", k, want[0], want[1], shown(v))
		}
	}
	// The installer's role, too: its managed policy is the list's second
	// item, as !If [Managed, ..., !Ref AWS::NoValue], and its edge policy
	// the third, as !If [HasEdge, ..., !Ref AWS::NoValue], its issuer
	// policy the fourth, as !If [CloudIdentity, ..., !Ref AWS::NoValue], and
	// its identity file policy the fifth, as !If [HasIdentityFile, ...].
	pols := node(res, "InstallerRole", "Properties", "Policies")
	if pols == nil || len(pols.Content) != 5 {
		t.Fatalf("InstallerRole's Policies must be its own policy, the managed one, the edge one, the issuer one and the identity file one: %s", shown(pols))
	}
	for i, c := range map[int]string{1: "Managed", 2: "HasEdge", 3: "CloudIdentity", 4: "HasIdentityFile"} {
		p := pols.Content[i]
		if p.Tag != "!If" || len(p.Content) != 3 || p.Content[0].Value != c || p.Content[2].Value != "AWS::NoValue" {
			t.Errorf("InstallerRole's Policies item %d must be !If [%s, <its policy>, !Ref AWS::NoValue]: %s", i, c, shown(p))
		}
	}
}

// offOnADefaultStack is the conditions false on every stack without
// ApiUrl: Managed, and each !And that holds one of them.
func offOnADefaultStack(stack *yaml.Node) map[string]bool {
	off := map[string]bool{"Managed": true}
	for grew := true; grew; {
		grew = false
		for _, c := range mappingKeys(node(stack, "Conditions")) {
			def := node(stack, "Conditions", c)
			if off[c] || def.Tag != "!And" {
				continue
			}
			for _, a := range def.Content {
				if a.Tag == "!Condition" && off[a.Value] {
					off[c], grew = true, true
					break
				}
			}
		}
	}
	return off
}

// In managed mode the installer reads the enrollment token, and nothing
// else of managed mode's: one GetSecretValue on the token's Secret, opened
// with its key only through Secrets Manager. It holds no right on the data
// ring's key (the ring is wrapped in a pod under DataRingRole).
func TestEKSStackInstallerReadsOnlyTheToken(t *testing.T) {
	stack := eksStack(t)
	pols := node(stack, "Resources", "InstallerRole", "Properties", "Policies")
	if pols == nil || len(pols.Content) < 2 || len(pols.Content[1].Content) != 3 {
		t.Fatal("InstallerRole has no managed policy (TestEKSStackManagedModeLeavesADefaultStackAsItWas says why)")
	}
	pol := subJSON(t, node(pols.Content[1].Content[1], "PolicyDocument"))
	type stmt struct {
		Sid, Effect, Resource string
		Action                any
		Condition             map[string]map[string]string
	}
	raw, _ := json.Marshal(pol["Statement"])
	var got []stmt
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []stmt{
		{Sid: "ReadTheEnrollmentToken", Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: "${EnrollmentTokenSecret}"},
		{Sid: "OpenItThroughSecretsManager", Effect: "Allow", Action: "kms:Decrypt", Resource: "${SecretsKey.Arn}",
			Condition: map[string]map[string]string{"StringEquals": {"kms:ViaService": "secretsmanager.${AWS::Region}.amazonaws.com"}}},
	}
	if a, b := shownJSON(got), shownJSON(want); a != b {
		t.Errorf("InstallerRole's managed policy is\n%s\nwant\n%s", a, b)
	}
	if strings.Contains(nodeText(node(stack, "Resources", "InstallerRole")), "DataRingKey") {
		t.Error("InstallerRole names DataRingKey; the installer must hold no right on the data ring's key")
	}
}

func shownJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// EnrollmentTokenFingerprintFunction, run under python3 with a fake
// CloudFormation: it answers the first 16 hex digits of the token's
// SHA-256, the same for the same token, and never prints the token, nor
// puts it in a failure's reason.
func TestEKSStackTokenFingerprintFunction(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("python3 is not installed; CI must run the stack's Lambda tests")
		}
		t.Skip("python3 is not installed")
	}
	code := node(eksStack(t), "Resources", "EnrollmentTokenFingerprintFunction", "Properties", "Code", "ZipFile")
	if code == nil {
		t.Fatal("EnrollmentTokenFingerprintFunction has no inline code")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.py"), []byte(code.Value), 0o600); err != nil {
		t.Fatal(err)
	}
	// The runner puts each answer the function sends after the line it
	// printed, so a print of the token shows.
	const runner = `import io, json, sys, urllib.request
sys.path.insert(0, sys.argv[1])
import index
answers = []
class Sent:
    def __init__(self, req, timeout=None):
        answers.append(json.loads(req.data))
urllib.request.urlopen = Sent
out = []
for event in json.load(sys.stdin):
    sys.stdout = io.StringIO()
    index.handler(event, None)
    printed, sys.stdout = sys.stdout.getvalue(), sys.__stdout__
    out.append({"printed": printed, "answer": answers.pop()})
print(json.dumps(out))
`
	if err := os.WriteFile(filepath.Join(dir, "runner.py"), []byte(runner), 0o600); err != nil {
		t.Fatal(err)
	}
	event := func(req string, props map[string]string) map[string]any {
		return map[string]any{"RequestType": req, "ResponseURL": "https://cloudformation.example/response",
			"StackId": "arn:aws:cloudformation:us-east-1:ACCOUNT:stack/aerolvm/0f1e2d3c", "RequestId": "r",
			"LogicalResourceId": "EnrollmentTokenFingerprint", "ResourceProperties": props}
	}
	const other = "aet_Another-token"
	events := []map[string]any{
		event("Create", map[string]string{"Token": testEnrollmentToken}),
		event("Update", map[string]string{"Token": other}),
		event("Delete", map[string]string{"Token": other}),
		event("Create", map[string]string{"Tokens": testEnrollmentToken}),
	}
	in, _ := json.Marshal(events)
	cmd := exec.Command("python3", "-I", filepath.Join(dir, "runner.py"), dir)
	cmd.Stdin = strings.NewReader(string(in))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("the runner: %v\n%s", err, stderr.String())
	}
	var got []struct {
		Printed string
		Answer  struct {
			Status, Reason, PhysicalResourceId string
			Data                               map[string]string
		}
	}
	if err := json.Unmarshal(raw, &got); err != nil || len(got) != len(events) {
		t.Fatalf("the runner's answer %q: %v", raw, err)
	}
	for i, want := range []struct {
		status      string
		fingerprint string
	}{
		{"SUCCESS", tokenFingerprint(testEnrollmentToken)},
		{"SUCCESS", tokenFingerprint(other)},
		{"SUCCESS", ""},
		{"FAILED", ""},
	} {
		a := got[i].Answer
		if a.Status != want.status || a.Data["Fingerprint"] != want.fingerprint {
			t.Errorf("event %d: answered %s %v, want %s with fingerprint %q", i, a.Status, a.Data, want.status, want.fingerprint)
		}
		if a.PhysicalResourceId != "EnrollmentTokenFingerprint-0f1e2d3c" {
			t.Errorf("event %d: physical id %q; it must stay the same, or an update replaces the resource", i, a.PhysicalResourceId)
		}
		for _, tok := range []string{testEnrollmentToken, other} {
			if strings.Contains(got[i].Printed, tok) || strings.Contains(a.Reason, tok) {
				t.Errorf("event %d: the token is in what the function printed or its reason", i)
			}
		}
	}
	if got[3].Answer.Reason != "The token's fingerprint failed: KeyError" {
		t.Errorf("a failure says %q; it must name the error's type only", got[3].Answer.Reason)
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

// Each NoEcho parameter goes only where this test names. CloudFormation
// masks it in the console and the API, but not once it is a property of a
// resource that copies it: the Install resource's properties become plain
// CodeBuild environment variables (the Helper's start_installer), and a
// custom resource's Lambda gets its properties unmasked. The token goes to
// its Secret, and to the one function that answers its fingerprint, which
// holds no AWS right (managedParts). Conditions and rules only test it.
func TestEKSStackEnrollmentTokenStaysInItsSecret(t *testing.T) {
	stack := eksStack(t)
	allowed := map[string][]string{
		"EnrollmentToken": {"Resources.EnrollmentTokenSecret.Properties.SecretString", "Resources.EnrollmentTokenFingerprint.Properties.Token"},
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
	// The stack takes only what the operator will send: a cut-off paste
	// fails at create, not 30 minutes later in the cluster. The token's
	// fingerprint is public (Install's properties), so the floor also
	// keeps it from being the shortcut to a short token.
	if v := node(params, "EnrollmentToken", "AllowedPattern"); v == nil ||
		v.Value != fmt.Sprintf("^$|^[!-~]{%d,%d}$", enrollwire.MinTokenLen, enrollwire.MaxTokenLen) {
		t.Errorf("EnrollmentToken's AllowedPattern is %s, want empty or enrollwire's %d to %d printable characters", shown(v), enrollwire.MinTokenLen, enrollwire.MaxTokenLen)
	}
	// Nor may the token come back out of its secret. A dynamic reference
	// resolves the value into the property that holds it: a CodeBuild
	// PLAINTEXT variable then shows it in codebuild:BatchGetProjects. Install
	// gets only the secret's ARN, and the installer's role the right to read
	// it, which the installer pipes into the cluster.
	if strings.Contains(readRepoFile(t, "packaging", "eks", "aerolvm-eks.yaml"), "{{resolve:") {
		t.Error("the template has a dynamic reference ({{resolve:...}}); never read the token's secret back into a property")
	}
	for _, at := range refsTo(stack, "EnrollmentTokenSecret") {
		if at != "Resources.Install.Properties.ENROLLMENT_TOKEN_SECRET_ARN.[1]" && at != "Resources.InstallerRole.Properties.Policies.[1].[1].PolicyDocument" {
			t.Errorf("EnrollmentTokenSecret is read at %s; only Install's ENROLLMENT_TOKEN_SECRET_ARN and the installer's managed policy may name it", at)
		}
	}
	// The fingerprint goes to Install alone.
	if n := strings.Count(readRepoFile(t, "packaging", "eks", "aerolvm-eks.yaml"), "EnrollmentTokenFingerprint.Fingerprint"); n != 1 {
		t.Errorf("the template reads the token's fingerprint %d times; only Install's ENROLLMENT_TOKEN_FINGERPRINT may", n)
	}
	// The input check learns only whether the token is set.
	in := node(stack, "Resources", "InputCheck", "Properties", "EnrollmentToken")
	if in == nil || in.Tag != "!If" || len(in.Content) != 3 || in.Content[0].Value != "HasEnrollmentToken" ||
		in.Content[1].Value != "set" || in.Content[2].Value != "" {
		t.Error(`InputCheck's EnrollmentToken must be !If [HasEnrollmentToken, set, ""]`)
	}
}

// eksAddressPattern is the form's pattern for an https address input:
// empty, or https://, a host with an optional port, and an optional "/".
// No path, user, query or fragment: the installer puts each address in
// the chart's values as it is.
const eksAddressPattern = `^$|^https://[^/\s?#@]+/?$`

// The four https address inputs each take exactly eksAddressPattern. They
// share the text, so a change to the first of them (ApiUrl) must fail as
// surely as a change to AcmeDnsHost: each is pinned by its own name, and
// each pattern is run on the same cases.
func TestEKSStackAddressInputsTheFormTakes(t *testing.T) {
	stack := eksStack(t)
	cases := []struct {
		value string
		ok    bool
	}{
		{"", true},
		{"https://api.cell-1.example", true},
		{"https://api.cell-1.example/", true},
		{"https://join.cell-1.example:443", true},
		{"http://api.cell-1.example", false},
		{"api.cell-1.example", false},
		{"https://", false},
		{"https://enroll.link.example/v1/enroll", false},
		{"https://user@acme.edge.example", false},
		{"https://acme.edge.example?x=1", false},
		{"https://acme.edge.example#x", false},
		{"https://acme edge.example", false},
		{" https://api.cell-1.example", false},
		{"https://api.cell-1.example\n", false},
	}
	for _, param := range []string{"ApiUrl", "JoinUrl", "EnrollUrl", "AcmeDnsHost"} {
		pattern := node(stack, "Parameters", param, "AllowedPattern")
		if pattern == nil {
			t.Errorf("%s has no AllowedPattern", param)
			continue
		}
		if pattern.Value != eksAddressPattern {
			t.Errorf("%s's AllowedPattern is %q, want %q", param, pattern.Value, eksAddressPattern)
		}
		re := regexp.MustCompile(pattern.Value)
		for _, c := range cases {
			if got := re.MatchString(c.value); got != c.ok {
				t.Errorf("%s %q: the form takes it: %v, want %v", param, c.value, got, c.ok)
			}
		}
	}
}

// managedInputNames is managed mode's inputs in the form's order: the
// chart's three remote addresses and the enrollment trade's address
// (remote.enrollURL), which Aerol gives with the token, and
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
	// The customer's identity file comes next, then the edge's inputs:
	// Aerol gives Domain and AcmeDnsHost, or leaves both empty.
	if want := slices.Concat(managedInputNames, identityInputNames, edgeInputNames, issuerInputNames); !slices.Equal(group, want) {
		t.Errorf(`the form's group "Managed by Aerol" is %v, want %v in that order`, group, want)
	}
	var said []string
	params := node(stack, "Parameters")
	for _, p := range mappingKeys(params) {
		if d := node(params, p, "Description"); d != nil && strings.HasPrefix(d.Value, "Managed by Aerol only.") &&
			!slices.Contains(identityInputNames, p) && !slices.Contains(edgeInputNames, p) && !slices.Contains(issuerInputNames, p) {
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
	// With ApiUrl set, any one of the other four empty refuses the stack.
	var asserts []string
	for _, a := range node(rule, "Assertions").Content {
		asserts = append(asserts, shown(node(a, "Assert")))
	}
	if want := `!Not [!Or [!Equals [!Ref JoinUrl, ""], !Equals [!Ref LinkEndpoints, ""], !Equals [!Ref EnrollUrl, ""], !Equals [!Ref EnrollmentToken, ""]]]`; !slices.Equal(asserts, []string{want}) {
		t.Errorf("rule ManagedModeHasAllItsInputs asserts %v, want [%s]", asserts, want)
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
	// A remote cell's gateway is a signer, so its account is the one in the
	// {{- if $signer }} branch. The agent-sandbox API branch sets the same
	// line, so a match anywhere in the file would miss a rename here.
	pod := readRepoFile(t, "charts", "aerolvm", "templates", "_controlpod.tpl")
	const signer = "{{- $signer := and $gateway (include \"aerolvm.remoteCell\" $root) -}}\n{{- if $signer }}\n"
	if strings.Count(pod, signer) != 1 {
		t.Fatal("_controlpod.tpl no longer picks a remote cell's gateway account in {{- if $signer }} right after $signer; trust what it runs them as")
	}
	branch := tplBranch(t, pod[strings.Index(pod, signer)+len(signer):])
	if got := regexp.MustCompile(`(?m)^\s*serviceAccountName:.*$`).FindAllString(branch, -1); len(got) != 1 ||
		strings.TrimSpace(got[0]) != "serviceAccountName: {{ $root.Values.cluster.name }}-gateway" {
		t.Fatalf("_controlpod.tpl's {{- if $signer }} branch sets %q, want only serviceAccountName: {{ $root.Values.cluster.name }}-gateway; trust what it runs a remote cell's gateways as", got)
	}
	// The workers take the node account (aerolvm.nodeServiceAccountName),
	// <aerolvm.name>-node, and aerolvm.name is the release name cut to 50.
	helpers := readRepoFile(t, "charts", "aerolvm", "templates", "_helpers.tpl")
	if !strings.Contains(helpers, "{{- define \"aerolvm.nodeServiceAccount\" -}}\n{{- printf \"%s-node\" (include \"aerolvm.name\" .) -}}\n{{- end -}}") ||
		!strings.Contains(helpers, "{{- define \"aerolvm.name\" -}}\n{{- .Release.Name | trunc 50 | trimSuffix \"-\" -}}\n{{- end -}}") ||
		!strings.Contains(helpers, "{{- if $sa.create }}{{ include \"aerolvm.nodeServiceAccount\" . }}{{ end }}") ||
		!regexp.MustCompile(`\{\{- with include "aerolvm.nodeServiceAccountName" \$root \}\}\n(#.*\n)*serviceAccountName: \{\{ \. \}\}\n`).
			MatchString(readRepoFile(t, "charts", "aerolvm", "templates", "_workerpod.tpl")) {
		t.Fatal("the chart no longer runs the workers as <release>-node (aerolvm.nodeServiceAccount in _helpers.tpl, used by _workerpod.tpl); trust what it runs them as")
	}
	if rewrap := readRepoFile(t, "operator", "internal", "controller", "rewrap.go"); !strings.Contains(rewrap, "ServiceAccountName:           tpl.Spec.ServiceAccountName,") ||
		!strings.Contains(rewrap, "ns := r.workerNamespace(c)") {
		t.Fatal("rewrap.go no longer runs the rewrap Job as the worker template's account in the worker namespace; trust what it runs as")
	}
	chartName := release
	if len(chartName) > 50 {
		chartName = chartName[:50]
	}
	chartName = strings.TrimSuffix(chartName, "-")
	sa := func(ns, name string) string { return "system:serviceaccount:" + ns + ":" + name }
	return []string{
		sa(values.Cluster.WorkerNamespace, chartName+"-node"),
		sa(ns, values.Cluster.Name+"-gateway"),
	}
}

// tplBranch is the body of the Go template branch that s starts inside:
// everything up to the else or end at the branch's own depth.
func tplBranch(t *testing.T, s string) string {
	t.Helper()
	depth := 0
	for _, m := range regexp.MustCompile(`\{\{-?\s*(if|with|range|block|define|else|end)\b`).FindAllStringSubmatchIndex(s, -1) {
		switch s[m[2]:m[3]] {
		case "else":
			if depth == 0 {
				return s[:m[0]]
			}
		case "end":
			if depth == 0 {
				return s[:m[0]]
			}
			depth--
		default:
			depth++
		}
	}
	t.Fatal("the template branch never ends")
	return ""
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

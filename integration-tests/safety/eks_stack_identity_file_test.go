package safety

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// A managed stack's identity file (packaging/eks/aerolvm-eks.yaml,
// IdentityFileS3Uri, #2819): the identity providers the cell's people
// sign in with, and which of their groups get which role. On a remote
// cell only the customer's gateways make API tokens, and only for
// someone who signed in or has a token already, so with no file nobody
// can sign in or make the cell's first token. The stack reads the file
// from S3 and hands it to aerolvm k8s install --identity-file; without
// one, an output says nobody can sign in.

// identityInputNames is the identity file's input, after the managed
// inputs in the form's group.
var identityInputNames = []string{"IdentityFileS3Uri"}

// installIdentityProps are Install's identity-file properties: each is
// !If [<condition>, <value>, !Ref AWS::NoValue].
var installIdentityProps = map[string][2]string{
	"IDENTITY_FILE_S3_URI": {"HasIdentityFile", "!Ref IdentityFileS3Uri"},
}

// stackIdentityFile is an identity file a remote cell can use: the docs'
// example (#2820), with an issuer to sign in with and an admin binding.
const stackIdentityFile = `version: 1
issuers:
  - name: corp
    display_name: Example SSO
    url: https://sso.example.com
    audiences: [aerolvm-cli]
    clients: { cli: aerolvm-cli }
    claims: { username: email, groups: groups }
bindings:
  - { issuer: corp, group: aerolvm-admins, role: admin, team: "*" }
  - { issuer: corp, group: payments-devs, role: runner, team: payments }
`

// The stack's parts for the identity file: its conditions hold only in
// managed mode, Install hears the URI only with a file, the installer may
// read that one object and open it only through S3, and the outputs tell
// people to sign in at their own gateway, or that nobody can.
func TestEKSStackIdentityFileParts(t *testing.T) {
	stack := eksStack(t)
	off := offOnADefaultStack(stack)
	for c, want := range map[string]string{
		"HasIdentityFile":            `!And [!Condition Managed, !Not [!Equals [!Ref IdentityFileS3Uri, ""]]]`,
		"ManagedWithoutIdentityFile": `!And [!Condition Managed, !Equals [!Ref IdentityFileS3Uri, ""]]`,
	} {
		if got := shown(node(stack, "Conditions", c)); got != want {
			t.Errorf("the %s condition is %s, want %s", c, got, want)
		}
		if !off[c] {
			t.Errorf("%s can hold without Managed, so a default stack could have it", c)
		}
	}
	for k, want := range installIdentityProps {
		v := node(stack, "Resources", "Install", "Properties", k)
		if v == nil || v.Tag != "!If" || len(v.Content) != 3 || v.Content[0].Value != want[0] || v.Content[2].Value != "AWS::NoValue" ||
			shown(v.Content[1]) != want[1] {
			t.Errorf("Install's %s must be !If [%s, %s, !Ref AWS::NoValue], not %s", k, want[0], want[1], shown(v))
		}
	}
	if d := node(stack, "Parameters", "IdentityFileS3Uri", "Description"); d == nil || !strings.HasPrefix(d.Value, "Managed by Aerol only.") ||
		!strings.Contains(d.Value, "Empty: nobody can sign in to the cell") {
		t.Errorf(`IdentityFileS3Uri's description must start "Managed by Aerol only." and say that with none nobody can sign in: %s`, shown(d))
	}

	// The installer's right: GetObject on the one object, and Decrypt only
	// through S3 and only for that object or its bucket (S3 Bucket Keys).
	pols := node(stack, "Resources", "InstallerRole", "Properties", "Policies")
	if pols == nil || len(pols.Content) != 5 {
		t.Fatalf("InstallerRole has no identity file policy: %s", shown(pols))
	}
	p := pols.Content[4]
	if p.Tag != "!If" || len(p.Content) != 3 || p.Content[0].Value != "HasIdentityFile" || p.Content[2].Value != "AWS::NoValue" {
		t.Fatalf("InstallerRole's identity file policy must be !If [HasIdentityFile, ..., !Ref AWS::NoValue]: %s", shown(p))
	}
	if got := shown(node(p.Content[1], "PolicyName")); got != "aerolvm-installer-identity" {
		t.Errorf("the identity file policy is %s, want aerolvm-installer-identity", got)
	}
	doc := node(p.Content[1], "PolicyDocument")
	got := subJSON(t, doc)
	want := map[string]any{"Version": "2012-10-17", "Statement": []any{
		map[string]any{"Sid": "ReadTheIdentityFile", "Effect": "Allow", "Action": "s3:GetObject",
			"Resource": "arn:${AWS::Partition}:s3:::${Object}"},
		map[string]any{"Sid": "OpenItThroughS3", "Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*",
			"Condition": map[string]any{
				"StringLike": map[string]any{"kms:ViaService": "s3.*.${AWS::URLSuffix}"},
				"StringEquals": map[string]any{"kms:EncryptionContext:aws:s3:arn": []any{
					"arn:${AWS::Partition}:s3:::${Object}", "arn:${AWS::Partition}:s3:::${Bucket}"}},
			}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("InstallerRole's identity file policy is\n%s\nwant\n%s", shownJSON(got), shownJSON(want))
	}
	if len(doc.Content) != 2 {
		t.Fatalf("the identity file policy must be !Sub [<policy>, {Object, Bucket}]: %s", shown(doc))
	}
	for name, want := range map[string]string{
		"Object": `!Select [1, !Split ["s3://", !Ref IdentityFileS3Uri]]`,
		"Bucket": `!Select [0, !Split ["/", !Select [1, !Split ["s3://", !Ref IdentityFileS3Uri]]]]`,
	} {
		if got := shown(node(doc.Content[1], name)); got != want {
			t.Errorf("the policy's %s is %s, want %s", name, got, want)
		}
	}
	// What the installer runs: the copy with that right, before the
	// cluster is touched, and the flag.
	script := eksInstallerScript(t, stack)
	for _, s := range []string{
		`aws s3 cp --only-show-errors "$IDENTITY_FILE_S3_URI" /tmp/identity.yaml`,
		`args+=(--identity-file /tmp/identity.yaml)`,
		`[[ "$k8s_help" == *"--identity-file"* ]]`,
	} {
		if !strings.Contains(script, s) {
			t.Errorf("the installer does not run %s", s)
		}
	}
	// The installer puts verify's sign-in warning first in InstallCheck by
	// the start of its rule's name, which is the CLI's k8sRuleIdentity.
	const signin = "a remote cell's gateways have an identity file"
	if !strings.Contains(script, `signin="`+signin+`"`) {
		t.Errorf("the installer no longer picks out verify's warning %q", signin)
	}
	if !strings.Contains(readRepoFile(t, "cmd", "aerolvm", "k8s_identity.go"), `k8sRuleIdentity = "`+signin) {
		t.Errorf("the CLI's k8sRuleIdentity no longer starts %q: the installer would not put its warning first", signin)
	}

	// The outputs: sign in at your own gateway, never at Aerol's side.
	outs := node(stack, "Outputs")
	login := node(outs, "Step2Login")
	if c := node(login, "Condition"); c == nil || c.Value != "Managed" {
		t.Errorf("Step2Login must have Condition: Managed, not %s", shown(c))
	}
	if v := shown(node(login, "Value")); v != "!Sub aerolvm login http://127.0.0.1:21212 --name ${AWS::StackName}" {
		t.Errorf("Step2Login is %s; a managed cell's people sign in at their own gateway, through Step3Api's port-forward", v)
	}
	if d := node(login, "Description"); d == nil || !strings.Contains(d.Value, "Step3Api's port-forward") || !strings.Contains(d.Value, "the gateway makes your API tokens") {
		t.Errorf("Step2Login's description must say to run Step3Api's port-forward first and that the gateway makes the tokens: %s", shown(d))
	}
	for _, name := range mappingKeys(outs) {
		text := nodeText(node(outs, name))
		if strings.Contains(text, "orchestrator") || strings.Contains(text, "${ApiUrl}") {
			t.Errorf("output %s sends people to Aerol's orchestrator; a managed cell's people sign in at their own gateway:\n%s", name, text)
		}
	}
	no := node(outs, "NoSignIn")
	if c := node(no, "Condition"); c == nil || c.Value != "ManagedWithoutIdentityFile" {
		t.Errorf("NoSignIn must have Condition: ManagedWithoutIdentityFile, not %s", shown(c))
	}
	if v := shown(node(no, "Value")); v != "nobody can sign in to this cell" {
		t.Errorf("NoSignIn is %s, want: nobody can sign in to this cell", v)
	}
	// The same words as the install's warning (cmd/aerolvm,
	// k8sNoSignIn and k8sIdentityRemake), and where the file goes.
	d := node(no, "Description")
	for _, s := range []string{"no identity provider to sign in with", "no gateway will make its first", "IdentityFileS3Uri",
		"delete the gateway pods one at a time, each after the last one's replacement says Serving", "a gateway reads the identity file only when its pod is made"} {
		if d == nil || !strings.Contains(strings.Join(strings.Fields(d.Value), " "), s) {
			t.Errorf("NoSignIn's description must say %q: %s", s, shown(d))
		}
	}
}

// The form takes the s3:// URI of one object and nothing the installer's
// policy would read as more: a wildcard, a policy variable, or a quote
// that breaks the policy's JSON.
func TestEKSStackIdentityFileTheFormTakes(t *testing.T) {
	stack := eksStack(t)
	pattern := node(stack, "Parameters", "IdentityFileS3Uri", "AllowedPattern")
	if pattern == nil {
		t.Fatal("IdentityFileS3Uri has no AllowedPattern")
	}
	re := regexp.MustCompile(pattern.Value)
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"", true},
		{"s3://my-bucket/aerolvm/identity.yaml", true},
		{"s3://my.bucket-1/identity.yaml", true},
		{"s3://abc/x", true},
		{"s3://ab/x", false},
		{"s3://my-bucket", false},
		{"s3://my-bucket/", false},
		{"s3://My-Bucket/identity.yaml", false},
		{"https://my-bucket.s3.amazonaws.com/identity.yaml", false},
		{"my-bucket/identity.yaml", false},
		{"s3://my-bucket/*", false},
		{"s3://my-bucket/identity?.yaml", false},
		{"s3://my-bucket/${aws:username}.yaml", false},
		{`s3://my-bucket/a"b.yaml`, false},
		{`s3://my-bucket/a\b.yaml`, false},
		{"s3://my-bucket/my identity.yaml", false},
		{" s3://my-bucket/identity.yaml", false},
		// A second s3:// would cut the policy's !Split in the wrong place.
		{"s3://my-bucket/a/s3://other/identity.yaml", false},
		{"s3://my-bucket/a:b.yaml", false},
	} {
		if got := re.MatchString(tc.value); got != tc.ok {
			t.Errorf("IdentityFileS3Uri %q: the form takes it: %v, want %v", tc.value, got, tc.ok)
		}
	}
	// The key goes into two roles' policies, which IAM caps in size.
	if m := node(stack, "Parameters", "IdentityFileS3Uri", "MaxLength"); m == nil || m.Value != "512" {
		t.Errorf("IdentityFileS3Uri's MaxLength is %s, want 512", shown(m))
	}
}

// TestEKSStackManagedInstallWithIdentityFileIsPinned pins a managed
// stack's install with an identity file, byte for byte
// (testdata/eks_stack/managed_install_identity.golden): the copy from S3,
// the flag, and the file in the chart values. Beside managed_install.golden
// it differs in those lines only.
func TestEKSStackManagedInstallWithIdentityFileIsPinned(t *testing.T) {
	env := eksManagedInstallerEnv()
	env["IDENTITY_FILE_S3_URI"] = "s3://my-bucket/aerolvm/identity.yaml"
	pinManagedInstall(t, env, map[string]string{"STUB_IDENTITY_FILE": stackIdentityFile}, "managed_install_identity.golden")
}

// The installer with an identity file: it copies the object before it
// touches the cluster, and the real CLI puts the file in the chart values.
// A missing object, or a CLI without --identity-file, stops it there; a
// file the CLI refuses stops the install with the CLI's reason.
func TestEKSStackIdentityFileInstallCases(t *testing.T) {
	const uri = "s3://my-bucket/aerolvm/identity.yaml"
	noAdmin := strings.Replace(stackIdentityFile, "role: admin, team: \"*\"", "role: runner, team: payments", 1)
	for _, tc := range []struct {
		name          string
		env, extra    map[string]string
		status        string
		reason        string
		has, lacks    []string
		copiedFirstOf string
		// verify is InstallCheck's answer, or the part of it that must be
		// there; "" takes the plain one.
		verify string
	}{
		{
			name: "an identity file", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra:  map[string]string{"STUB_IDENTITY_FILE": stackIdentityFile},
			status: "SUCCESS",
			has: []string{"aws s3 cp --only-show-errors " + uri + " /tmp/identity.yaml\n", "--identity-file /tmp/identity.yaml",
				// The CLI writes it in the values as one quoted scalar.
				`  file:` + "\n" + `    content: "version: 1\nissuers:\n  - name: corp\n`},
			copiedFirstOf: "kubectl wait --for=condition=Ready nodes",
		},
		{
			name: "no identity file", status: "SUCCESS",
			lacks: []string{"aws s3 cp", "--identity-file", "  file:\n    content:"},
		},
		{
			name: "the object cannot be read", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra:  map[string]string{"STUB_S3_MISSING": "1"},
			status: "FAILED", reason: "reading the identity file " + uri + " (IdentityFileS3Uri)",
			lacks: []string{"kubectl wait --for=condition=Ready nodes", "helm upgrade --install aerolvm", "--identity-file /tmp/identity.yaml"},
		},
		{
			name: "a CLI without --identity-file", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra:  map[string]string{"STUB_IDENTITY_FILE": stackIdentityFile, "STUB_CLI_NO_IDENTITY_FILE": "1"},
			status: "FAILED", reason: "has k8s install --identity-file (IdentityFileS3Uri needs a release that has it)",
			lacks: []string{"aws s3 cp", "kubectl wait --for=condition=Ready nodes", "helm upgrade --install aerolvm"},
		},
		{
			name: "a file the install refuses", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra:  map[string]string{"STUB_IDENTITY_FILE": noAdmin},
			status: "FAILED", reason: "as a managed cell: --identity-file: /tmp/identity.yaml: no binding gives the admin role",
			has:   []string{"aws s3 cp --only-show-errors " + uri},
			lacks: []string{"helm upgrade --install aerolvm"},
		},
		{
			// An update that gives a cell made with no file one: NoSignIn
			// is gone, and verify's warning, naming the gateways made
			// before the file and the step, is in InstallCheck instead.
			name: "verify warns: InstallCheck says so", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra: map[string]string{"STUB_IDENTITY_FILE": stackIdentityFile,
				"STUB_VERIFY_WARN": "a remote cell's gateways have an identity file, so people can sign in: aerolvm-gateway-abc: made before the identity file"},
			status: "SUCCESS",
			verify: "passed, without probe sandboxes: run aerolvm k8s verify after aerolvm login at a gateway to test the sandboxes' walls. " +
				"Warnings: a remote cell's gateways have an identity file, so people can sign in: aerolvm-gateway-abc: made before the identity file",
		},
		{
			// Verify lists the sign-in rule after others. InstallCheck keeps
			// three warnings, the sign-in one first, then the others in order.
			name: "verify warns more than three times: the sign-in warning first", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra: map[string]string{"STUB_IDENTITY_FILE": stackIdentityFile,
				"STUB_VERIFY_WARN": "rule one: a|rule two: b|rule three: c|rule four: d|rule five: e|" +
					"a remote cell's gateways have an identity file, so people can sign in: gw-1: made before the identity file"},
			status: "SUCCESS",
			verify: "passed, without probe sandboxes: run aerolvm k8s verify after aerolvm login at a gateway to test the sandboxes' walls. " +
				"Warnings: a remote cell's gateways have an identity file, so people can sign in: gw-1: made before the identity file rule one: a rule two: b",
		},
		{
			name: "verify warns more than three times, none of sign-in", env: map[string]string{"IDENTITY_FILE_S3_URI": uri},
			extra: map[string]string{"STUB_IDENTITY_FILE": stackIdentityFile,
				"STUB_VERIFY_WARN": "rule one: a|rule two: b|rule three: c|rule four: d"},
			status: "SUCCESS",
			verify: "passed, without probe sandboxes: run aerolvm k8s verify after aerolvm login at a gateway to test the sandboxes' walls. " +
				"Warnings: rule one: a rule two: b rule three: c",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := eksManagedInstallerEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			run, _ := managedRun(t, env, tc.extra)
			status, reason, verify := eksRunAnswer(run)
			// The run's folder stands for the build's /tmp.
			reason = strings.ReplaceAll(reason, run.work, "/tmp")
			if status != tc.status || !strings.Contains(reason, tc.reason) {
				t.Fatalf("the installer answered %s %q, want %s with %q\n%s", status, reason, tc.status, tc.reason, run.output)
			}
			if tc.status == "SUCCESS" {
				want := tc.verify
				if want == "" {
					want = "passed, without probe sandboxes: run aerolvm k8s verify after aerolvm login at a gateway to test the sandboxes' walls"
				}
				if strings.TrimSpace(verify) != want {
					t.Errorf("InstallCheck says %q, want %q", verify, want)
				}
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
			if tc.copiedFirstOf != "" {
				cp, later := strings.Index(run.log, "aws s3 cp "), strings.Index(run.log, tc.copiedFirstOf)
				if cp < 0 || later < 0 || cp > later {
					t.Errorf("the identity file must be copied before %q (at %d and %d)", tc.copiedFirstOf, cp, later)
				}
			}
		})
	}
}

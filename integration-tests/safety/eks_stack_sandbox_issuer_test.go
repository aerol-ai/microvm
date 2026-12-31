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
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// A managed stack's sandbox issuer (packaging/eks/aerolvm-eks.yaml,
// SandboxCloudIdentity, on by default): an S3 bucket of the customer's
// account holds the issuer's discovery document and JWKS, which the
// gateways write, and an IAM OIDC provider lets AWS STS take the
// sandboxes' tokens against them. Without managed mode, or with the input
// Disabled, none of it exists.

// issuerInputNames is the issuer's input, after edgeInputNames in the
// form's group.
var issuerInputNames = []string{"SandboxCloudIdentity"}

// issuerParts is every resource the issuer makes, with its type. Each has
// Condition: CloudIdentity, which holds only with Managed.
var issuerParts = map[string]struct{ typ string }{
	"IssuerBucket":          {"AWS::S3::Bucket"},
	"IssuerBucketPolicy":    {"AWS::S3::BucketPolicy"},
	"IssuerSeedRole":        {"AWS::IAM::Role"},
	"IssuerSeedFunction":    {"AWS::Lambda::Function"},
	"IssuerSeed":            {"Custom::AerolvmIssuerSeed"},
	"SandboxIssuerProvider": {"AWS::IAM::OIDCProvider"},
	"IssuerWriterRole":      {"AWS::IAM::Role"},
}

// issuerURL is the issuer: the bucket's regional address, which is what
// IAM, the seed, the installer and the chart are all given.
const issuerURL = "!Sub https://${IssuerBucket}.s3.${AWS::Region}.${AWS::URLSuffix}"

// installIssuerProps are Install's issuer properties: each is
// !If [CloudIdentity, <value>, !Ref AWS::NoValue].
var installIssuerProps = map[string]string{
	"ISSUER_URL":             issuerURL,
	"ISSUER_BUCKET":          "!Ref IssuerBucket",
	"ISSUER_WRITER_ROLE_ARN": "!GetAtt IssuerWriterRole.Arn",
	// Not read by the installer: named so Install waits for the provider,
	// and a delete removes it only after AerolVM.
	"ISSUER_PROVIDER_ARN": "!Ref SandboxIssuerProvider",
}

// issuerKeys are the bucket's two documents, as policy resources.
var issuerKeys = []string{
	"arn:${AWS::Partition}:s3:::${IssuerBucket}/.well-known/openid-configuration",
	"arn:${AWS::Partition}:s3:::${IssuerBucket}/.well-known/jwks.json",
}

func TestEKSStackIssuerPartsOnlyWithTheIssuer(t *testing.T) {
	stack := eksStack(t)
	if got, want := shown(node(stack, "Conditions", "CloudIdentity")), `!And [!Condition Managed, !Equals [!Ref SandboxCloudIdentity, Enabled]]`; got != want {
		t.Errorf("the CloudIdentity condition is %s, want %s", got, want)
	}
	if !offOnADefaultStack(stack)["CloudIdentity"] {
		t.Error("CloudIdentity can hold without Managed, so a default stack could make the issuer")
	}
	if got := shown(node(stack, "Parameters", "SandboxCloudIdentity", "Default")); got != "Enabled" {
		t.Errorf("SandboxCloudIdentity's default is %s, want Enabled: a managed cell's sandboxes take AWS roles with no stored keys", got)
	}
	res := node(stack, "Resources")
	for _, name := range mappingKeys(res) {
		cond := node(res, name, "Condition")
		want, ok := issuerParts[name]
		switch {
		case !ok && cond != nil && cond.Value == "CloudIdentity":
			t.Errorf("%s exists only with the issuer; give it a row in issuerParts", name)
		case ok && (cond == nil || cond.Value != "CloudIdentity"):
			t.Errorf("%s must have Condition: CloudIdentity, not %s", name, shown(cond))
		case ok:
			if typ := node(res, name, "Type"); typ == nil || typ.Value != want.typ {
				t.Errorf("%s is %s, want %s", name, shown(typ), want.typ)
			}
		}
	}
	for name := range issuerParts {
		if node(res, name) == nil {
			t.Errorf("issuerParts names %s, which the stack does not have", name)
		}
	}
	for k, want := range installIssuerProps {
		v := node(res, "Install", "Properties", k)
		if v == nil || v.Tag != "!If" || len(v.Content) != 3 || v.Content[0].Value != "CloudIdentity" || v.Content[2].Value != "AWS::NoValue" ||
			plain(v.Content[1]) != want {
			t.Errorf("Install's %s must be !If [CloudIdentity, %s, !Ref AWS::NoValue], not %s", k, want, shown(v))
		}
	}
	for name, want := range map[string]string{"SandboxIssuerUrl": issuerURL, "SandboxIssuerProviderArn": "!Ref SandboxIssuerProvider"} {
		out := node(stack, "Outputs", name)
		if c := node(out, "Condition"); c == nil || c.Value != "CloudIdentity" {
			t.Errorf("output %s must have Condition: CloudIdentity, not %s", name, shown(c))
		}
		if v := plain(node(out, "Value")); v != want {
			t.Errorf("output %s is %s, want %s", name, v, want)
		}
	}
}

// The bucket: a name no one can take first (the stack's own random id),
// ACLs off, and a policy that lets anyone read the two documents, and
// nothing else, over TLS 1.2 or later. AWS STS reads them with no
// credential.
func TestEKSStackIssuerBucket(t *testing.T) {
	stack := eksStack(t)
	b := node(stack, "Resources", "IssuerBucket")
	if got := shown(node(b, "DependsOn")); got != "InputCheck" {
		t.Errorf("IssuerBucket DependsOn %s, want InputCheck", got)
	}
	name := node(b, "Properties", "BucketName")
	if name == nil || name.Tag != "!Sub" || len(name.Content) != 2 || name.Content[0].Value != "aerolvm-issuer-${Id}" ||
		plain(name.Content[1]) != stackIDPart {
		t.Errorf("IssuerBucket's name is %s, want aerolvm-issuer-<the stack's own id>", shown(name))
	}
	for path, want := range map[string]string{
		"OwnershipControls":              "map[Rules:[map[ObjectOwnership:BucketOwnerEnforced]]]",
		"PublicAccessBlockConfiguration": "map[BlockPublicAcls:true BlockPublicPolicy:false IgnorePublicAcls:true RestrictPublicBuckets:false]",
		"BucketEncryption":               "map[ServerSideEncryptionConfiguration:[map[ServerSideEncryptionByDefault:map[SSEAlgorithm:AES256]]]]",
	} {
		if got := decoded(t, node(b, "Properties", path)); got != want {
			t.Errorf("IssuerBucket's %s is %s, want %s", path, got, want)
		}
	}
	pol := subJSON(t, node(stack, "Resources", "IssuerBucketPolicy", "Properties", "PolicyDocument"))
	stmts := asList(pol["Statement"])
	if len(stmts) != 5 {
		t.Fatalf("the bucket policy has %d statements, want the public read, the two TLS denies, the writers' deny and the deleters' deny", len(stmts))
	}
	// Whoever writes the documents can forge any sandbox's identity, and in
	// one account an identity policy alone grants a write. So every write
	// of an object is denied to all but the two roles that write one, and
	// every delete to all but the installer, matched by exact ARN: no role
	// may both blank the JWKS and write its own.
	for i, want := range []struct{ sid, actions, roles, what string }{
		{"OnlyTheIssuerRolesWrite", "[s3:PutObject s3:ReplicateObject]", "[${IssuerWriterRole.Arn} ${IssuerSeedRole.Arn}]", "PutObject and ReplicateObject to all but IssuerWriterRole and IssuerSeedRole"},
		{"OnlyTheInstallerDeletes", "[s3:DeleteObject s3:DeleteObjectVersion s3:ReplicateDelete]", "[${InstallerRole.Arn}]", "DeleteObject, DeleteObjectVersion and ReplicateDelete to all but InstallerRole"},
	} {
		d := stmts[3+i].(map[string]any)
		if d["Sid"] != want.sid || d["Effect"] != "Deny" || d["Principal"] != "*" || len(d) != 6 ||
			shownAny(d["Action"]) != want.actions ||
			d["Resource"] != "arn:${AWS::Partition}:s3:::${IssuerBucket}/*" ||
			shownAny(d["Condition"]) != "map[ArnNotEquals:map[aws:PrincipalArn:"+want.roles+"]]" {
			t.Errorf("the bucket policy's statement %d is %v; want %s, a Deny of %s on every object", 3+i, d, want.sid, want.what)
		}
	}
	read := stmts[0].(map[string]any)
	if read["Effect"] != "Allow" || read["Principal"] != "*" || !slices.Equal(strs(read["Action"]), []string{"s3:GetObject"}) ||
		!slices.Equal(strs(read["Resource"]), issuerKeys) || read["Condition"] != nil {
		t.Errorf("the bucket's public statement is %v; anyone may only GetObject the two documents", read)
	}
	whole := []string{"arn:${AWS::Partition}:s3:::${IssuerBucket}", "arn:${AWS::Partition}:s3:::${IssuerBucket}/*"}
	for i, cond := range map[int]string{1: "map[Bool:map[aws:SecureTransport:false]]", 2: "map[NumericLessThan:map[s3:TlsVersion:1.2]]"} {
		d := stmts[i].(map[string]any)
		if d["Effect"] != "Deny" || d["Principal"] != "*" || !slices.Equal(strs(d["Action"]), []string{"s3:*"}) ||
			!slices.Equal(strs(d["Resource"]), whole) || shownAny(d["Condition"]) != cond {
			t.Errorf("the bucket policy's statement %d is %v, want a Deny of s3:* on the bucket with %s", i, d, cond)
		}
	}
}

// The seed may only create the two documents (s3:if-none-match), never
// overwrite one; the gateways' writer role is the gateways' account's
// alone, on the two documents; the installer may only delete them.
func TestEKSStackIssuerRoles(t *testing.T) {
	stack := eksStack(t)
	res := node(stack, "Resources")
	seed := subJSON(t, node(node(res, "IssuerSeedRole", "Properties", "Policies").Content[0], "PolicyDocument"))
	if n := len(node(res, "IssuerSeedRole", "Properties", "Policies").Content); n != 1 {
		t.Errorf("IssuerSeedRole has %d policies, want 1", n)
	}
	ss := asList(seed["Statement"])
	if len(ss) != 2 {
		t.Fatalf("IssuerSeedRole's policy has %d statements, want the create and its logs", len(ss))
	}
	put := ss[0].(map[string]any)
	if put["Effect"] != "Allow" || !slices.Equal(strs(put["Action"]), []string{"s3:PutObject"}) || !slices.Equal(strs(put["Resource"]), issuerKeys) ||
		shownAny(put["Condition"]) != "map[Null:map[s3:if-none-match:false]]" {
		t.Errorf("IssuerSeedRole may %v on %v under %v; want s3:PutObject on the two documents, with If-None-Match only", put["Action"], put["Resource"], put["Condition"])
	}
	if logs := ss[1].(map[string]any); !slices.Equal(strs(logs["Action"]), []string{"logs:CreateLogStream", "logs:PutLogEvents"}) || logs["Resource"] != "${InstallerLogs.Arn}" {
		t.Errorf("IssuerSeedRole's second statement is %v, want its logs in InstallerLogs", logs)
	}

	trust := subJSON(t, node(res, "IssuerWriterRole", "Properties", "AssumeRolePolicyDocument"))
	ts := asList(trust["Statement"])
	if len(ts) != 1 {
		t.Fatalf("IssuerWriterRole's trust has %d statements, want 1", len(ts))
	}
	tr := ts[0].(map[string]any)
	// The whole condition, exactly: StringEquals on the audience and on the
	// one account's subject, so no StringLike, no wildcard and no other
	// namespace or account can match.
	if tr["Effect"] != "Allow" || len(tr) != 4 || shownAny(tr["Principal"]) != "map[Federated:${ClusterOidcProvider}]" || tr["Action"] != "sts:AssumeRoleWithWebIdentity" ||
		shownAny(tr["Condition"]) != "map[StringEquals:map[${Issuer}:aud:sts.amazonaws.com ${Issuer}:sub:system:serviceaccount:aerolvm-system:aerolvm-gateway]]" {
		t.Errorf("IssuerWriterRole trusts %v; only the gateways' account (aerolvm-gateway) may take it: the workers share DataRingRole's", tr)
	}
	writer := subJSON(t, node(node(res, "IssuerWriterRole", "Properties", "Policies").Content[0], "PolicyDocument"))
	ws := asList(writer["Statement"])
	if len(ws) != 2 {
		t.Fatalf("IssuerWriterRole's policy has %d statements, want the documents and the list", len(ws))
	}
	if d := ws[0].(map[string]any); !slices.Equal(strs(d["Action"]), []string{"s3:GetObject", "s3:PutObject"}) || !slices.Equal(strs(d["Resource"]), issuerKeys) || d["Condition"] != nil {
		t.Errorf("IssuerWriterRole may %v on %v; want Get and Put on the two documents", d["Action"], d["Resource"])
	}
	// With no condition: S3 decides 404 or 403 for a missing document on
	// the GET or HEAD itself, which has no s3:prefix to match.
	if d := ws[1].(map[string]any); !slices.Equal(strs(d["Action"]), []string{"s3:ListBucket"}) || d["Resource"] != "arn:${AWS::Partition}:s3:::${IssuerBucket}" || d["Condition"] != nil {
		t.Errorf("IssuerWriterRole's second statement is %v, want ListBucket on the bucket, with no condition", d)
	}
	// The one write is PutObject, on the two documents: no delete, no ACL,
	// no bucket policy or settings, no wildcard, and no Deny to lean on.
	// GetObject is public already; ListBucket only makes a missing
	// document read as missing (404, not 403).
	for i, s := range ws {
		d := s.(map[string]any)
		if d["Effect"] != "Allow" || d["NotAction"] != nil || d["NotResource"] != nil {
			t.Errorf("IssuerWriterRole's statement %d is %v; want a plain Allow", i, d)
		}
		for _, a := range strs(d["Action"]) {
			if strings.Contains(a, "*") || strings.Contains(a, "Delete") || strings.Contains(a, "Acl") || strings.Contains(a, "Policy") ||
				(strings.HasPrefix(a, "s3:Put") && a != "s3:PutObject") {
				t.Errorf("IssuerWriterRole may %s", a)
			}
		}
	}
	if n := len(node(res, "IssuerWriterRole", "Properties", "Policies").Content); n != 1 || node(res, "IssuerWriterRole", "Properties", "ManagedPolicyArns") != nil {
		t.Errorf("IssuerWriterRole has %d inline policies and managed ones %s; want the one above alone", n, shown(node(res, "IssuerWriterRole", "Properties", "ManagedPolicyArns")))
	}

	pols := node(res, "InstallerRole", "Properties", "Policies")
	inst := subJSON(t, node(pols.Content[3].Content[1], "PolicyDocument"))
	is := asList(inst["Statement"])
	want := []string{
		"arn:${AWS::Partition}:s3:::aerolvm-issuer-${Id}/.well-known/openid-configuration",
		"arn:${AWS::Partition}:s3:::aerolvm-issuer-${Id}/.well-known/jwks.json",
	}
	// An Allow: the same statement as a Deny would still pass the checks
	// on its action and resources, and the stack's delete would then stop
	// at the bucket that is not empty.
	if len(is) != 1 {
		t.Fatalf("the installer's issuer policy has %d statements, want 1", len(is))
	}
	if d := is[0].(map[string]any); d["Sid"] != "EmptyTheIssuerBucketOnDelete" || d["Effect"] != "Allow" || len(d) != 4 ||
		!slices.Equal(strs(d["Action"]), []string{"s3:DeleteObject"}) || !slices.Equal(strs(d["Resource"]), want) {
		t.Errorf("the installer's issuer policy is %v, want an Allow of s3:DeleteObject on the two documents only", is)
	}
	// The bucket's name, as the installer's policy spells it, is the
	// bucket's own.
	if got := plain(node(pols.Content[3].Content[1], "PolicyDocument").Content[1]); got != stackIDPart {
		t.Errorf("the installer's issuer policy names the bucket with %s, not the bucket's own id", got)
	}
}

// IAM reads the discovery document as it makes the provider, so the
// provider waits for the seed and the public policy; and every part is
// given the same issuer.
func TestEKSStackIssuerProviderWaitsForItsDocuments(t *testing.T) {
	stack := eksStack(t)
	res := node(stack, "Resources")
	p := node(res, "SandboxIssuerProvider")
	if got := scalars(node(p, "DependsOn")); !slices.Contains(got, "IssuerSeed") || !slices.Contains(got, "IssuerBucketPolicy") {
		t.Errorf("SandboxIssuerProvider DependsOn %v; IAM reads the discovery document, so it waits for IssuerSeed and IssuerBucketPolicy", got)
	}
	for path, want := range map[string]string{
		"SandboxIssuerProvider.Properties.Url":                           issuerURL,
		"SandboxIssuerProvider.Properties.ClientIdList":                  "[sts.amazonaws.com]",
		"IssuerSeed.Properties.Bucket":                                   "!Ref IssuerBucket",
		"IssuerSeedFunction.Properties.Role":                             "!GetAtt IssuerSeedRole.Arn",
		"IssuerSeedFunction.Properties.Environment.Variables.BUCKET":     "!Ref IssuerBucket",
		"IssuerSeedFunction.Properties.Environment.Variables.URL_SUFFIX": "!Ref AWS::URLSuffix",
	} {
		if got := shown(node(res, strings.Split(path, ".")...)); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	if node(p, "Properties", "ThumbprintList") != nil {
		t.Error("SandboxIssuerProvider has a ThumbprintList; IAM checks S3's certificate itself")
	}
	// The seed builds the provider's URL from its own bucket and region:
	// the function runs in the stack's region, so AWS_REGION is
	// AWS::Region.
	code := node(res, "IssuerSeedFunction", "Properties", "Code", "ZipFile").Value
	if !strings.Contains(code, `issuer = "https://%s.s3.%s.%s" % (bucket, os.environ["AWS_REGION"], os.environ["URL_SUFFIX"])`) {
		t.Error("IssuerSeedFunction does not build the issuer as SandboxIssuerProvider's Url: https://<bucket>.s3.<region>.<URL suffix>")
	}
}

// The seed writes the two documents once, when its resource is made, and
// only where none is: a stack update, a replaced IssuerSeed or a delete
// never blanks the JWKS STS reads. It writes the bucket and the issuer of
// its own environment, never the event's: whoever may invoke the function
// could send one.
func TestEKSStackIssuerSeed(t *testing.T) {
	stack := eksStack(t)
	const (
		bucket = "aerolvm-issuer-0f1e2d3c"
		issuer = "https://" + bucket + ".s3.us-east-1.amazonaws.com"
		jwks   = `{"keys":[{"kty":"RSA","kid":"k1"}]}`
		disc   = ".well-known/openid-configuration"
		keys   = ".well-known/jwks.json"
	)
	want, err := cloudidentity.Discovery(issuer)
	if err != nil {
		t.Fatal(err)
	}
	live := map[string]string{disc: string(want), keys: jwks}
	// The function's environment, as the template sets it.
	vars := node(stack, "Resources", "IssuerSeedFunction", "Properties", "Environment", "Variables")
	if got := shown(vars); got != "BUCKET: !Ref IssuerBucket\nURL_SUFFIX: !Ref AWS::URLSuffix" {
		t.Errorf("IssuerSeedFunction's environment is %q, want its bucket and the partition's URL suffix", got)
	}
	if got := mappingKeys(node(stack, "Resources", "IssuerSeed", "Properties")); !slices.Equal(got, []string{"ServiceToken", "ServiceTimeout", "Bucket"}) {
		t.Errorf("IssuerSeed's properties are %v; the function takes no issuer from the event", got)
	}
	env := map[string]string{"BUCKET": bucket, "AWS_REGION": "us-east-1", "URL_SUFFIX": "amazonaws.com"}
	type event struct {
		RequestType        string            `json:"RequestType"`
		StackID            string            `json:"StackId"`
		RequestID          string            `json:"RequestId"`
		LogicalResourceID  string            `json:"LogicalResourceId"`
		ResponseURL        string            `json:"ResponseURL"`
		PhysicalResourceID string            `json:"PhysicalResourceId,omitempty"`
		ResourceProperties map[string]string `json:"ResourceProperties"`
	}
	type run struct {
		Event event             `json:"event"`
		AWS   map[string]any    `json:"aws"`
		Env   map[string]string `json:"env"`
	}
	type put struct {
		Bucket, Key, IfNoneMatch, ContentType, CacheControl string
	}
	cases := []struct {
		name, request string
		aws           map[string]any
		status        string
		reason        string
		clients       []string
		puts          []string // keys, in order
		objects       map[string]string
		slept         float64
		props         map[string]string
		url           string            // the answer's address; empty: CloudFormation's, in us-east-1
		env           map[string]string // over env
	}{
		{name: "a new bucket", request: "Create", status: "SUCCESS", clients: []string{"s3"},
			puts: []string{disc, keys}, objects: map[string]string{disc: string(want), keys: `{"keys":[]}`}},
		// The gateways wrote first (a create retried after a timeout):
		// both stay.
		{name: "a create where the documents are there", request: "Create", aws: map[string]any{"objects": live}, status: "SUCCESS",
			clients: []string{"s3"}, puts: []string{disc, keys}, objects: live},
		{name: "an update where the documents are there", request: "Update", aws: map[string]any{"objects": live}, status: "SUCCESS", objects: live},
		{name: "an update of an empty bucket writes nothing", request: "Update", status: "SUCCESS", objects: map[string]string{}},
		{name: "a delete", request: "Delete", aws: map[string]any{"objects": live}, status: "SUCCESS", objects: live},
		{name: "a refused write", request: "Create", aws: map[string]any{"s3_denied": true}, status: "FAILED", clients: []string{"s3"},
			reason: "The sandboxes' issuer documents could not be put in the bucket: An error occurred (AccessDenied)", puts: []string{disc}, objects: map[string]string{}},
		{name: "a conflicting write, twice", request: "Create", aws: map[string]any{"s3_conflicts": 2}, status: "SUCCESS", clients: []string{"s3"},
			puts: []string{disc, disc, disc, keys}, objects: map[string]string{disc: string(want), keys: `{"keys":[]}`}, slept: 2},
		{name: "a conflicting write, three times", request: "Create", aws: map[string]any{"s3_conflicts": 3}, status: "FAILED", clients: []string{"s3"},
			reason: "ConditionalRequestConflict", puts: []string{disc, disc, disc}, objects: map[string]string{}, slept: 2},
		// An event that names another bucket and another issuer: the seed
		// still writes its own bucket, with its own issuer.
		{name: "an event that names another bucket and issuer", request: "Create", status: "SUCCESS", clients: []string{"s3"},
			props: map[string]string{"Bucket": "someone-elses", "Issuer": "https://issuer.example"},
			puts:  []string{disc, keys}, objects: map[string]string{disc: string(want), keys: `{"keys":[]}`}},
		// CloudFormation answers at its own S3 address for the region, in
		// any of the forms it has used, and in other partitions too.
		{name: "an answer address with the region after s3.", request: "Delete", status: "SUCCESS",
			url: "https://cloudformation-custom-resource-response-useast1.s3.us-east-1.amazonaws.com/a?X-Amz-Signature=b"},
		{name: "an answer address with the region after s3-", request: "Delete", status: "SUCCESS",
			url: "https://cloudformation-custom-resource-response-useast1.s3-us-east-1.amazonaws.com/a?X-Amz-Signature=b"},
		{name: "an answer address in another partition", request: "Delete", status: "SUCCESS",
			env: map[string]string{"AWS_REGION": "cn-north-1", "URL_SUFFIX": "amazonaws.com.cn"},
			url: "https://cloudformation-custom-resource-response-cnnorth1.s3.cn-north-1.amazonaws.com.cn/a?X-Amz-Signature=b"},
		// Any other address is not CloudFormation's: no write, no answer.
		{name: "an answer address that is not CloudFormation's", request: "Create", url: "https://responses.example/a"},
		{name: "CloudFormation's answer address for another region", request: "Create",
			url: "https://cloudformation-custom-resource-response-euwest1.s3.eu-west-1.amazonaws.com/a"},
		{name: "CloudFormation's answer bucket for another region", request: "Create",
			url: "https://cloudformation-custom-resource-response-euwest1.s3.amazonaws.com/a"},
		{name: "this region's answer bucket at another region's address", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1.s3.eu-west-1.amazonaws.com/a"},
		{name: "another partition's answer address", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com.cn/a"},
		{name: "a bucket whose name starts with CloudFormation's", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1x.s3.amazonaws.com/a"},
		{name: "CloudFormation's address inside another host", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com.responses.example/a"},
		{name: "CloudFormation's address over http", request: "Create",
			url: "http://cloudformation-custom-resource-response-useast1.s3.amazonaws.com/a"},
		{name: "CloudFormation's address with a user", request: "Create",
			url: "https://someone@cloudformation-custom-resource-response-useast1.s3.amazonaws.com/a"},
		{name: "CloudFormation's address with a port", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com:8443/a"},
		{name: "CloudFormation's address with a line break", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com\n/a"},
		{name: "CloudFormation's address with a port that is not a number", request: "Create",
			url: "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com:x/a"},
		{name: "no answer address", request: "Create", url: "-"},
	}
	var runs []run
	for _, c := range cases {
		aws := map[string]any{}
		for k, v := range c.aws {
			aws[k] = v
		}
		ev := event{RequestType: c.request, StackID: "arn:aws:cloudformation:us-east-1:" + strings.Repeat("1", 12) + ":stack/aerolvm/0f1e2d3c",
			RequestID: "request-1", LogicalResourceID: "IssuerSeed", ResourceProperties: map[string]string{"Bucket": bucket}}
		if c.props != nil {
			ev.ResourceProperties = c.props
		}
		if c.request != "Create" {
			ev.PhysicalResourceID = "IssuerSeed-0f1e2d3c"
		}
		switch c.url {
		case "":
			ev.ResponseURL = "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com/a?X-Amz-Signature=b"
		case "-":
			// None.
		default:
			ev.ResponseURL = c.url
			if c.status == "" {
				// Presigned, as CloudFormation's are: the log must not show it.
				ev.ResponseURL += "?X-Amz-Signature=presigned"
			}
		}
		runEnv := maps.Clone(env)
		maps.Copy(runEnv, c.env)
		runs = append(runs, run{Event: ev, AWS: aws, Env: runEnv})
	}
	var got []struct {
		Sent    [][]string        `json:"sent"`
		Clients []string          `json:"clients"`
		Slept   float64           `json:"slept"`
		Puts    []put             `json:"puts"`
		Objects map[string]string `json:"objects"`
		Printed string            `json:"printed"`
	}
	runLambda(t, stack, "IssuerSeedFunction", "seed", runs, &got)
	if len(got) != len(cases) {
		t.Fatalf("the seed answered %d runs, want %d", len(got), len(cases))
	}
	for i, c := range cases {
		g := got[i]
		switch {
		case c.status == "" && len(g.Sent) != 0:
			t.Errorf("%s: answered %v, want no answer", c.name, g.Sent)
		case c.status != "" && (len(g.Sent) != 1 || g.Sent[0][0] != c.status || !strings.Contains(g.Sent[0][1], c.reason)):
			t.Errorf("%s: answered %v, want %s with %q", c.name, g.Sent, c.status, c.reason)
		}
		// A refusal logs the host alone: never the presigned rest, which
		// lets whoever reads it answer for the stack.
		host, _ := json.Marshal(urlsplitHost(c.url))
		refused := "refused: the ResponseURL's host is not CloudFormation's response address in this region: " + string(host) + "\n"
		switch {
		case c.status == "" && !strings.Contains(g.Printed, refused):
			t.Errorf("%s: logged %q, want the line %q", c.name, g.Printed, refused)
		case c.status == "" && (strings.Contains(g.Printed, "/a") || strings.Contains(g.Printed, "someone@")):
			t.Errorf("%s: logged more of the address than its host: %q", c.name, g.Printed)
		case c.status != "" && strings.Contains(g.Printed, "refused"):
			t.Errorf("%s: logged a refusal: %q", c.name, g.Printed)
		}
		// Every run's address is presigned: no run, answered or not, logs
		// its signature.
		if strings.Contains(g.Printed, "X-Amz-Signature") {
			t.Errorf("%s: logged the presigned address: %q", c.name, g.Printed)
		}
		if !slices.Equal(g.Clients, c.clients) {
			t.Errorf("%s: used AWS clients %v, want %v", c.name, g.Clients, c.clients)
		}
		var keysPut []string
		for _, p := range g.Puts {
			keysPut = append(keysPut, p.Key)
			cache := map[string]string{disc: "max-age=300", keys: "no-store"}[p.Key]
			if p.Bucket != bucket {
				t.Errorf("%s: put %s in bucket %q, want its own, %s", c.name, p.Key, p.Bucket, bucket)
			}
			if p.IfNoneMatch != "*" || p.ContentType != "application/json" || p.CacheControl != cache {
				t.Errorf("%s: put %s with If-None-Match %q, Content-Type %q and Cache-Control %q; want *, application/json and %s",
					c.name, p.Key, p.IfNoneMatch, p.ContentType, p.CacheControl, cache)
			}
		}
		if !slices.Equal(keysPut, c.puts) {
			t.Errorf("%s: put %v, want %v", c.name, keysPut, c.puts)
		}
		if len(g.Objects) != len(c.objects) {
			t.Errorf("%s: the bucket holds %v, want %v", c.name, g.Objects, c.objects)
		}
		for k, v := range c.objects {
			if g.Objects[k] != v {
				t.Errorf("%s: the bucket's %s is %q, want %q", c.name, k, g.Objects[k], v)
			}
		}
		if g.Slept != c.slept {
			t.Errorf("%s: slept %v s, want %v", c.name, g.Slept, c.slept)
		}
	}
}

// urlsplitHost is the host Python's urllib.parse.urlsplit reads from url,
// or nil with none: tabs and line breaks dropped, no user, no port, in
// lower case.
func urlsplitHost(url string) any {
	url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	_, rest, ok := strings.Cut(url, "://")
	if !ok {
		return nil
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}

// issuerInstallerEnv is a managed stack's Install properties with the
// sandboxes' issuer.
func issuerInstallerEnv(base map[string]string) map[string]string {
	env := map[string]string{}
	for k, v := range base {
		env[k] = v
	}
	env["ISSUER_BUCKET"] = "aerolvm-issuer-0f1e2d3c"
	env["ISSUER_URL"] = "https://aerolvm-issuer-0f1e2d3c.s3.us-east-1.amazonaws.com"
	// Twelve digits, as an account has: the chart refuses any other role ARN.
	env["ISSUER_WRITER_ROLE_ARN"] = "arn:aws:iam::" + strings.Repeat("1", 12) + ":role/aerolvm-IssuerWriterRole"
	return env
}

// A managed stack with the issuer gives helm the issuer's values (after
// managed mode's, before the edge's), and answers SUCCESS only once the
// bucket serves a key, read as AWS STS reads it.
func TestEKSStackIssuerInstallCases(t *testing.T) {
	env := issuerInstallerEnv(eksManagedInstallerEnv())
	discovery, err := cloudidentity.Discovery(env["ISSUER_URL"])
	if err != nil {
		t.Fatal(err)
	}
	other, err := cloudidentity.Discovery("https://aerolvm-issuer-other.s3.us-east-1.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	ready := map[string]string{"STUB_ISSUER_DISCOVERY": string(discovery), "STUB_ISSUER_JWKS": `{"keys":[{"kty":"RSA","kid":"k1"}]}`}
	with := func(changes map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range ready {
			out[k] = v
		}
		for k, v := range changes {
			out[k] = v
		}
		return out
	}
	startedAgo := func(base map[string]string, d time.Duration) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		out["CODEBUILD_START_TIME"] = strconv.FormatInt(time.Now().Add(-d).UnixMilli(), 10)
		return out
	}
	read := func(doc string) string {
		return "curl -fsS --tlsv1.2 --max-time 10 -o /tmp/issuer-" + doc + " " + env["ISSUER_URL"] + "/.well-known/"
	}
	const at = "waiting for the sandboxes' issuer at https://aerolvm-issuer-0f1e2d3c.s3.us-east-1.amazonaws.com: after "
	enrollWait := regexp.MustCompile(`wait aerolcluster/aerolvm --for=condition=Enrolled --timeout=([0-9]+)s`)
	for _, tc := range []struct {
		name   string
		env    map[string]string
		extra  map[string]string
		status string
		reason string
		// files: the values files helm is given, in order.
		files []string
		// looks: the times the issuer's discovery document is read.
		looks    int
		enrollBy *[2]int
	}{
		{name: "the issuer", env: env, extra: ready, status: "SUCCESS", looks: 1,
			files: []string{"/tmp/values.yaml", "/tmp/values-raft-log.yaml", "/tmp/values-issuer.yaml", "/tmp/aerolvm-install/values-managed.yaml"}},
		{name: "the issuer and the edge", env: issuerInstallerEnv(edgeInstallerEnv()), extra: ready, status: "SUCCESS", looks: 1,
			files: []string{"/tmp/values.yaml", "/tmp/values-raft-log.yaml", "/tmp/values-issuer.yaml", "/tmp/values-edge.yaml", "/tmp/aerolvm-install/values-managed.yaml"}},
		{name: "a managed stack without the issuer", env: eksManagedInstallerEnv(), extra: ready, status: "SUCCESS",
			files: []string{"/tmp/values.yaml", "/tmp/values-raft-log.yaml", "/tmp/aerolvm-install/values-managed.yaml"}},
		// With the issuer the enrollment wait ends at 40 minutes.
		{name: "the enrollment wait ends at minute 40", env: startedAgo(env, 30*time.Minute), extra: ready, status: "SUCCESS", looks: 1,
			enrollBy: &[2]int{570, 600}},
		{name: "a JWKS with no key", env: env, extra: with(map[string]string{"STUB_ISSUER_JWKS": `{"keys":[]}`}), status: "FAILED", looks: 31,
			reason: at + "300 s its JWKS has no key yet: the gateways write it once the cell has linked"},
		{name: "a bucket that refuses the read", env: env, extra: with(map[string]string{"STUB_ISSUER_DOWN": "1"}), status: "FAILED", looks: 31,
			reason: at + "300 s its discovery document could not be read: curl: (22) The requested URL returned error: 403"},
		{name: "a discovery document of another issuer", env: env, extra: with(map[string]string{"STUB_ISSUER_DISCOVERY": string(other)}), status: "FAILED", looks: 31,
			reason: at + "300 s its discovery document names another issuer"},
		{name: "a discovery document that is not JSON", env: env, extra: with(map[string]string{"STUB_ISSUER_DISCOVERY": "<Error/>"}), status: "FAILED", looks: 31,
			reason: at + "300 s "},
		// Early in the build the time left is far more than 300 s: the wait
		// still ends at 300 s.
		{name: "a JWKS with no key, early in the build", env: startedAgo(env, time.Minute), extra: with(map[string]string{"STUB_ISSUER_JWKS": `{"keys":[]}`}),
			status: "FAILED", looks: 31, reason: at + "300 s its JWKS has no key yet"},
		// The steps before used up the build: one look, no wait.
		{name: "the issuer, the build near its end", env: startedAgo(env, time.Hour), extra: with(map[string]string{"STUB_ISSUER_JWKS": `{"keys":[]}`}),
			status: "FAILED", looks: 1, reason: at + "0 s its JWKS has no key yet"},
		{name: "a ready issuer, the build near its end", env: startedAgo(env, time.Hour), extra: ready, status: "SUCCESS", looks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, _ := managedRun(t, tc.env, tc.extra)
			status, reason, _ := eksRunAnswer(run)
			if status != tc.status || !strings.Contains(reason, tc.reason) {
				t.Fatalf("the installer answered %s %q, want %s with %q\n%s", status, reason, tc.status, tc.reason, run.output)
			}
			if n := strings.Count(run.log, read("discovery.json")); n != tc.looks {
				t.Errorf("the installer read the issuer's discovery document %d times, want %d\n%s", n, tc.looks, run.log)
			}
			if tc.status == "SUCCESS" && tc.looks > 0 && !strings.Contains(run.log, read("jwks.json")) {
				t.Error("the installer did not read the issuer's JWKS")
			}
			if tc.enrollBy != nil {
				m := enrollWait.FindStringSubmatch(run.log)
				if m == nil {
					t.Fatalf("the installer did not wait for the enrollment\n%s", run.log)
				}
				if s, _ := strconv.Atoi(m[1]); s < tc.enrollBy[0] || s > tc.enrollBy[1] {
					t.Errorf("the installer waited %d s for the enrollment, want %d to %d: with the issuer the wait ends at minute 40", s, tc.enrollBy[0], tc.enrollBy[1])
				}
			}
			if tc.files == nil {
				return
			}
			upgrade := helmLine(run.log, "helm upgrade --install aerolvm ")
			var files []string
			for _, m := range regexp.MustCompile(`-f (/tmp/[a-z/-]+\.yaml)`).FindAllStringSubmatch(upgrade, -1) {
				files = append(files, m[1])
			}
			if !slices.Equal(files, tc.files) {
				t.Errorf("helm upgrade is given %v, want %v", files, tc.files)
			}
			if !slices.Contains(tc.files, "/tmp/values-issuer.yaml") {
				return
			}
			got := loggedValues(t, run.log, "/tmp/values-issuer.yaml")
			want := map[string]any{"cloudIdentity": map[string]any{
				"issuerURL": env["ISSUER_URL"], "issuerBucket": env["ISSUER_BUCKET"], "issuerBucketRoleARN": env["ISSUER_WRITER_ROLE_ARN"],
			}}
			if shownAny(got) != shownAny(want) {
				t.Errorf("values-issuer.yaml is %v, want %v", got, want)
			}
		})
	}
}

// The chart takes the values the installer writes, with managed mode's:
// a real Helm renders the chart with every values file helm was given.
func TestEKSStackIssuerValuesRender(t *testing.T) {
	helm := realHelm(t)
	ready := map[string]string{"STUB_ISSUER_JWKS": `{"keys":[{"kty":"RSA"}]}`}
	env := issuerInstallerEnv(eksManagedInstallerEnv())
	d, err := cloudidentity.Discovery(env["ISSUER_URL"])
	if err != nil {
		t.Fatal(err)
	}
	ready["STUB_ISSUER_DISCOVERY"] = string(d)
	run, _ := managedRun(t, env, ready)
	if status, reason, _ := eksRunAnswer(run); status != "SUCCESS" {
		t.Fatalf("the installer answered %s %q\n%s", status, reason, run.output)
	}
	dir := t.TempDir()
	args := []string{"template", "aerolvm", filepath.Join(repoRoot(t), "charts", "aerolvm"), "--namespace", "aerolvm-system"}
	for _, m := range regexp.MustCompile(`-f (/tmp/[a-z/-]+\.yaml)`).FindAllStringSubmatch(helmLine(run.log, "helm upgrade --install aerolvm "), -1) {
		body := regexp.MustCompile(`(?ms)^---- values ` + regexp.QuoteMeta(m[1]) + `\n(.*?)^---- end$`).FindStringSubmatch(run.log)
		if body == nil {
			t.Fatalf("the run did not log %s", m[1])
		}
		p := filepath.Join(dir, filepath.Base(m[1]))
		if err := os.WriteFile(p, []byte(body[1]), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-f", p)
	}
	out, err := exec.Command(helm, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("the chart does not render with the installer's values: %v\n%s", err, firstLines(string(out), 20))
	}
	// Every node gets them, as it gets the issuer; only the gateways'
	// account may take the role (TestEKSStackIssuerRoles).
	for _, want := range []string{
		`{ name: SB_IDENTITY_ISSUER_URL, value: "` + env["ISSUER_URL"] + `" }`,
		`{ name: SB_IDENTITY_ISSUER_BUCKET, value: "` + env["ISSUER_BUCKET"] + `" }`,
		`{ name: SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN, value: "` + env["ISSUER_WRITER_ROLE_ARN"] + `" }`,
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the render has no %s", want)
		}
	}

	// IssuerWriterRole trusts the gateways' account in aerolvm-system
	// alone. Only the gateway template runs as it: the operator stamps
	// each pod with its template's account (TestStampKeepsTheTemplates
	// ServiceAccount), and no workload of the chart names it. Its AWS token
	// skips the edge (Caddy) and setup containers.
	const gatewayAcct = "aerolvm-gateway"
	for _, doc := range yamlDocs(t, string(out)) {
		kind, _ := doc["kind"].(string)
		name, _ := at(doc, "metadata", "name").(string)
		if kind == "ConfigMap" && strings.HasSuffix(name, "-pod-templates") {
			data, _ := doc["data"].(map[string]any)
			for role, body := range data {
				var tmpl map[string]any
				if err := yaml.Unmarshal([]byte(body.(string)), &tmpl); err != nil {
					t.Fatalf("%s template: %v", role, err)
				}
				acct, _ := at(tmpl, "spec", "serviceAccountName").(string)
				switch {
				case role == "gateway" && acct != gatewayAcct:
					t.Errorf("the gateway template runs as %q, want %s", acct, gatewayAcct)
				case role == "gateway":
					if skip, _ := at(tmpl, "metadata", "annotations", "eks.amazonaws.com/skip-containers").(string); skip != "edge,setup" {
						t.Errorf("the gateway's AWS token reaches containers %q skips; want it to skip edge,setup", skip)
					}
				case acct == gatewayAcct:
					t.Errorf("the %s template runs as the gateways' account", role)
				}
			}
			continue
		}
		for _, path := range [][]string{{"spec", "template", "spec"}, {"spec", "jobTemplate", "spec", "template", "spec"}, {"spec"}} {
			if acct, _ := at(doc, append(path, "serviceAccountName")...).(string); acct == gatewayAcct {
				t.Errorf("%s %s runs as the gateways' account", kind, name)
			}
		}
	}
}

// A delete empties the bucket, which S3 deletes only empty, after the
// gateways that wrote it are gone; a refused delete is a warning, as the
// stack's own delete of the bucket then says what is left.
func TestEKSStackIssuerDeleteCases(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	del := func(key string) string {
		return "aws s3api delete-object --region us-east-1 --bucket aerolvm-issuer-0f1e2d3c --key .well-known/" + key + "\n"
	}
	for _, tc := range []struct {
		name  string
		env   map[string]string
		extra map[string]string
		warns []string
		empty bool
	}{
		{name: "the issuer", env: issuerInstallerEnv(eksManagedInstallerEnv()), empty: true},
		{name: "the issuer, the deletes refused", env: issuerInstallerEnv(eksManagedInstallerEnv()), extra: map[string]string{"STUB_ISSUER_DELETE_REFUSED": "1"}, empty: true,
			warns: []string{"s3://aerolvm-issuer-0f1e2d3c/.well-known/openid-configuration was not deleted, so the stack cannot delete its bucket",
				"s3://aerolvm-issuer-0f1e2d3c/.well-known/jwks.json was not deleted"}},
		{name: "a managed stack without the issuer", env: eksManagedInstallerEnv()},
		{name: "a default stack", env: eksInstallerEnv()},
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
			if !tc.empty {
				if strings.Contains(run.log, "s3api") {
					t.Errorf("the delete touched S3:\n%s", run.log)
				}
				return
			}
			ns := strings.Index(run.log, "kubectl delete namespace aerolvm-workers aerolvm-system")
			a, b := strings.Index(run.log, del("openid-configuration")), strings.Index(run.log, del("jwks.json"))
			if ns < 0 || a < ns || b < a {
				t.Errorf("the delete must remove the gateways, then the discovery document, then the JWKS\n%s", run.log)
			}
			for _, w := range tc.warns {
				if !strings.Contains(reason, w) {
					t.Errorf("the delete's answer %q does not warn %q", reason, w)
				}
			}
			if len(tc.warns) == 0 && strings.Contains(reason, "Warnings:") {
				t.Errorf("the delete warned: %s", reason)
			}
		})
	}
}

// shownAny prints a decoded JSON or YAML value with sorted map keys, so two
// equal values print the same.
func shownAny(v any) string {
	return fmt.Sprint(v)
}

// stackIDPart is the !Sub variable that names the issuer bucket: the
// stack's own random id, as plain prints it.
const stackIDPart = "Id: !Select [2, !Split [/, !Ref AWS::StackId]]"

// plain is shown without YAML's quotes, so a quoted and a plain scalar of
// the same text compare equal.
func plain(n *yaml.Node) string {
	return strings.NewReplacer(`"`, "", `'`, "").Replace(shown(n))
}

// decoded prints a node with no CloudFormation tags as its Go value, map
// keys sorted, so the YAML's layout does not matter.
func decoded(t *testing.T, n *yaml.Node) string {
	t.Helper()
	if n == nil {
		return "nothing"
	}
	var v any
	if err := n.Decode(&v); err != nil {
		t.Fatalf("%s: %v", shown(n), err)
	}
	return fmt.Sprint(v)
}

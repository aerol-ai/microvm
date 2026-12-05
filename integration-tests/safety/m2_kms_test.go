package safety

import (
	"archive/tar"
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The Nitro live check's sandboxd-kms step (k8s/m2 spb_kms.py, and
// spb_kms_aws.py for its AWS pieces). These tests keep, off the machine
// and with no AWS call: the AWS script's dry run prints every call it
// would make, and its key policy pins exactly PCR0 (the release's),
// PCR17 (the sealed profile), PCR19 (computed here with pkg/confidential),
// no PCR20 (a document made before the hand-off: a document lists only
// locked PCRs, and the init locks PCR20 at the hand-off) and the
// encryption context, with no wildcard principal; its up and down
// against a fake boto3 (an account that forbids a public bucket, pieces
// already gone, pieces of another run); spb.sh's dry run makes and removes
// the pieces around the machine and ships kms.env in the kit; and the
// step's verdict against a stand-in sandboxd passes only when each check
// holds.

const (
	kmsDryAccount = "111122223333"
	kmsDryKeyARN  = "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000"
	// The env key's dry-run ARN, and the public key every dry-run
	// GetPublicKey answers with: a valid P-256 SubjectPublicKeyInfo
	// (pkg/envbox's test vectors' env key).
	kmsDryEnvKeyARN = "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001"
	kmsDryPublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ=="
	// The sealed profile's PCR17, as the task and the key policy name it.
	kmsSealedPCR17 = "b82b77b15e4652aa81235a45addf7c7909ca2090967a8d45d5dc9947ccf7e5b2411374f76cfc78660650f1ecd92d34a3"
)

// kmsAWSHarness runs spb_kms_aws.py in this process with boto3 replaced:
// "dry" makes any import of boto3 or botocore fail (a dry run must import
// neither); the other cases hand it a fake boto3 whose answers the case
// names, and write the calls it made to calls.json.
const kmsAWSHarness = `
import json, os, runpy, sys, time, types
script, case, work = sys.argv[1], sys.argv[2], sys.argv[3]
args = sys.argv[4:]
calls = []
RUN = "m2t-fake"
ACCT = "123456789012"
KEY = "1234abcd-12ab-34cd-56ef-1234567890ab"
KEY_ARN = "arn:aws:kms:us-east-1:%s:key/%s" % (ACCT, KEY)

class Err(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.response = {"Error": {"Code": code, "Message": code}}

present = {"bucket", "role", "provider", "key"} if case in ("down-present", "down-other-run", "down-untagged", "down-role-fails") else set()
state = {"policy_tries": 0, "objects": 2, "put": set()}
run_tag = "other-run" if case == "down-other-run" else RUN
# Keys by alias (the disk key's, the spike's two), each key's state, and
# the keys create_key made, in order.
KEYS = [KEY, "2234abcd-12ab-34cd-56ef-1234567890ab", "3234abcd-12ab-34cd-56ef-1234567890ab", "4234abcd-12ab-34cd-56ef-1234567890ab"]
aliases = {}
if "key" in present:
    aliases = {"alias/aerol-itest-kms-" + RUN: KEYS[0], "alias/aerol-itest-ecdh-" + RUN: KEYS[1], "alias/aerol-itest-rsa-" + RUN: KEYS[2],
               "alias/aerol-itest-env-" + RUN: KEYS[3]}
# The env key's public key, a P-256 SubjectPublicKeyInfo ("env-" cases;
# the spike's tests take any bytes), and the secret a policy that does not
# refuse a call with no attestation hands out ("env-answers").
import base64
SPKI = base64.b64decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==") if case.startswith("env-") else b"fake spki"
SECRET = b"fake-shared-secret-never-printed"
key_state = {}
made = []

def arn(kid):
    return "arn:aws:kms:us-east-1:%s:key/%s" % (ACCT, kid)

def tagsv():
    if case == "down-untagged":
        # Named like the run's pieces, with no run tag: not provably ours.
        return [{"Key": "owner", "Value": "aerolvm-spike"}]
    return [{"Key": "owner", "Value": "aerolvm-spike"}, {"Key": "aerol:run", "Value": run_tag}]

def handle(svc, op, kw):
    if (svc, op) == ("sts", "get_caller_identity"):
        return {"Account": ACCT}
    if (svc, op) == ("s3control", "get_public_access_block"):
        if case == "account-block":
            return {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                                       "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}
        raise Err("NoSuchPublicAccessBlockConfiguration")
    if svc == "s3":
        if op == "generate_presigned_url":
            return "https://b.s3.us-east-1.amazonaws.com/%s?X-Amz-Signature=fake" % kw["Params"]["Key"]
        if op == "create_bucket":
            present.add("bucket")
            return {}
        if "bucket" not in present:
            raise Err("404" if op == "head_bucket" else "NoSuchBucket")
        if op == "get_bucket_tagging":
            return {"TagSet": tagsv()}
        if op == "put_object":
            state["put"].add(kw["Key"])
        if op == "list_object_versions":
            return {"Versions": [{"Key": "k%d" % i, "VersionId": "null"} for i in range(state["objects"])], "IsTruncated": False}
        if op == "delete_objects":
            state["objects"] = 0
        if op == "delete_bucket":
            present.discard("bucket")
        return {}
    if svc == "iam":
        if op == "create_open_id_connect_provider":
            # IAM reads the issuer's discovery document as it creates the
            # provider, and refuses one it cannot read (run m2-kms-1203b).
            if ".well-known/openid-configuration" not in state["put"]:
                raise Err("InvalidInput")
            present.add("provider")
            return {"OpenIDConnectProviderArn": "arn:aws:iam::%s:oidc-provider/%s" % (ACCT, kw["Url"][len("https://"):])}
        if op == "create_role":
            present.add("role")
            return {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (ACCT, kw["RoleName"])}}
        if op in ("delete_open_id_connect_provider", "get_open_id_connect_provider"):
            if "provider" not in present:
                raise Err("NoSuchEntity")
            if op.startswith("delete"):
                present.discard("provider")
                return {}
            return {"Url": "https://b", "Tags": tagsv()}
        if "role" not in present:
            raise Err("NoSuchEntity")
        if op == "get_role":
            return {"Role": {"Arn": "arn:aws:iam::%s:role/r" % ACCT, "Tags": tagsv()}}
        if op == "list_role_policies":
            return {"PolicyNames": []}
        if op == "list_attached_role_policies":
            return {"AttachedPolicies": []}
        if op == "delete_role":
            if case == "down-role-fails":
                raise Err("DeleteConflict")
            present.discard("role")
        return {}
    if svc == "kms":
        if op == "describe_key":
            kid = aliases.get(kw["KeyId"])
            if kid is None and (kw["KeyId"] in aliases.values() or kw["KeyId"] in made):
                kid = kw["KeyId"]
            if kid is None:
                raise Err("NotFoundException")
            return {"KeyMetadata": {"KeyId": kid, "Arn": arn(kid), "KeyState": key_state.get(kid, "Enabled")}}
        if op == "list_keys":
            return {"Keys": [], "Truncated": False}
        if op == "list_resource_tags":
            return {"Tags": [{"TagKey": t["Key"], "TagValue": t["Value"]} for t in tagsv()]}
        if op == "create_key":
            present.add("key")
            kid = KEYS[len(made)]
            made.append(kid)
            return {"KeyMetadata": {"KeyId": kid, "Arn": arn(kid)}}
        if op == "create_alias":
            aliases[kw["AliasName"]] = kw["TargetKeyId"]
        if op == "put_key_policy":
            # The first try fails as IAM's eventual consistency does.
            state["policy_tries"] += 1
            if state["policy_tries"] == 1:
                raise Err("MalformedPolicyDocumentException")
        if op == "schedule_key_deletion":
            key_state[kw["KeyId"]] = "PendingDeletion"
        if op == "get_public_key":
            return {"PublicKey": SPKI, "KeySpec": "ECC_NIST_P256"}
        if op == "derive_shared_secret":
            # A new policy takes a moment: the first call is answered.
            state["derive"] = state.get("derive", 0) + 1
            if case == "env-answers" or state["derive"] == 1:
                return {"SharedSecret": SECRET, "KeyId": kw["KeyId"]}
            raise Err("AccessDeniedException")
        if op == "encrypt":
            return {"CiphertextBlob": b"fake ciphertext", "KeyId": kw["KeyId"]}
        return {}
    raise SystemExit("unexpected call %s.%s" % (svc, op))

class Client:
    def __init__(self, svc):
        self.svc = svc
    def __getattr__(self, op):
        def f(**kw):
            calls.append([self.svc, op, kw])
            return handle(self.svc, op, kw)
        return f

if case == "dry":
    sys.modules["boto3"] = None
    sys.modules["botocore"] = None
    sys.modules["botocore.config"] = None
else:
    boto3 = types.ModuleType("boto3")
    boto3.client = lambda svc, **kw: Client(svc)
    botocore = types.ModuleType("botocore")
    cfg = types.ModuleType("botocore.config")
    cfg.Config = lambda **kw: kw
    botocore.config = cfg
    sys.modules.update({"boto3": boto3, "botocore": botocore, "botocore.config": cfg})
    time.sleep = lambda s: None
sys.argv = [script] + args
try:
    runpy.run_path(script, run_name="__main__")
    code = 0
except SystemExit as e:
    code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
json.dump({"code": code, "calls": calls}, open(os.path.join(work, "calls.json"), "w"), default=str)
print("HARNESS EXIT %d" % code)
`

// runKMSAWS runs the harness; it returns the output, the script's exit code
// and the calls the fake boto3 saw.
func runKMSAWS(t *testing.T, harnessCase string, args ...string) (string, int, [][]any) {
	t.Helper()
	work := t.TempDir()
	script := filepath.Join(t.TempDir(), "harness.py")
	mustWrite(t, script, kmsAWSHarness)
	cmd := exec.Command("python3", append([]string{"-I", "-B", script, k8sFile(t, "m2", "spb_kms_aws.py"), harnessCase, work}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, out)
	}
	var got struct {
		Code  int     `json:"code"`
		Calls [][]any `json:"calls"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(work, "calls.json")), &got); err != nil {
		t.Fatalf("calls.json: %v\n%s", err, out)
	}
	return string(out), got.Code, got.Calls
}

// dryCall is one "dry-run: <service>.<operation> <JSON>" line.
type dryCall struct {
	op   string
	args map[string]any
}

var dryCallRE = regexp.MustCompile(`(?m)^dry-run: ([a-z0-9]+\.[a-z_]+) (\{.*\})$`)

func dryCalls(t *testing.T, out string) []dryCall {
	t.Helper()
	var calls []dryCall
	for _, m := range dryCallRE.FindAllStringSubmatch(out, -1) {
		var args map[string]any
		if err := json.Unmarshal([]byte(m[2]), &args); err != nil {
			t.Fatalf("%s: %v", m[0], err)
		}
		calls = append(calls, dryCall{m[1], args})
	}
	return calls
}

func findCall(t *testing.T, calls []dryCall, op string) (int, map[string]any) {
	t.Helper()
	for i, c := range calls {
		if c.op == op {
			return i, c.args
		}
	}
	t.Fatalf("no %s call among %v", op, calls)
	return -1, nil
}

// jsonField parses a policy that travels as a JSON string in a call.
func jsonField(t *testing.T, args map[string]any, name string) map[string]any {
	t.Helper()
	raw, _ := args[name].(string)
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("%s is not a JSON policy: %v (%q)", name, err, raw)
	}
	return doc
}

// principals walks a policy's statements and returns every principal
// value it names.
// principals lists the principals of doc's statements with this effect: a
// wildcard in a Deny takes away from everyone, which is the point of one.
func principals(doc map[string]any, effect string) []string {
	var out []string
	stmts, _ := doc["Statement"].([]any)
	for _, s := range stmts {
		if s.(map[string]any)["Effect"] != effect {
			continue
		}
		p := s.(map[string]any)["Principal"]
		switch v := p.(type) {
		case string:
			out = append(out, v)
		case map[string]any:
			for _, x := range v {
				switch y := x.(type) {
				case string:
					out = append(out, y)
				case []any:
					for _, z := range y {
						out = append(out, fmt.Sprint(z))
					}
				}
			}
		}
	}
	return out
}

func kmsPCRsFixture(t *testing.T) (string, string) {
	t.Helper()
	pcr0 := strings.Repeat("a1", 48)
	path := filepath.Join(t.TempDir(), "nitro-guest_x86_64.pcrs.json")
	mustWrite(t, path, fmt.Sprintf(`{"HashAlgorithm":"SHA384","PCR0":"%s","PCR1":"%s"}`, pcr0, strings.Repeat("b", 96)))
	return path, pcr0
}

// checkKMSUpCalls checks a dry run of up: the calls in order, the bucket
// open to reads of .well-known/* only, the links, the provider, the trust
// policy and the key policy, whose PCR19 is computed here and whose PCR17
// is profile's (sealed for spb.sh, open for spb-move.sh's test key).
func checkKMSUpCalls(t *testing.T, out, run, pcr0, profile string) {
	t.Helper()
	calls := dryCalls(t, out)
	bucket := "aerol-itest-issuer-" + run
	host := bucket + ".s3.us-east-1.amazonaws.com"
	issuer := "https://" + host
	roleARN := "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-" + run
	providerARN := "arn:aws:iam::" + kmsDryAccount + ":oidc-provider/" + host

	// Every call, in this order; the account's own block is read before
	// anything is made.
	last := -1
	for _, op := range []string{"sts.get_caller_identity", "s3control.get_public_access_block", "s3.create_bucket", "s3.put_bucket_tagging",
		"s3.put_public_access_block", "s3.put_bucket_policy", "s3.put_object", "s3.generate_presigned_url", "iam.create_open_id_connect_provider",
		"iam.create_role", "kms.describe_key", "kms.create_key", "kms.create_alias", "kms.put_key_policy"} {
		i, _ := findCall(t, calls, op)
		if i < last {
			t.Errorf("%s comes before an earlier step", op)
		}
		last = i
	}
	if _, a := findCall(t, calls, "s3.create_bucket"); a["Bucket"] != bucket {
		t.Errorf("bucket %v, want %s", a["Bucket"], bucket)
	}
	_, pab := findCall(t, calls, "s3.put_public_access_block")
	if want := map[string]any{"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}; !reflect.DeepEqual(pab["PublicAccessBlockConfiguration"], want) {
		t.Errorf("bucket's Block Public Access %v, want %v (off for policies only)", pab["PublicAccessBlockConfiguration"], want)
	}
	_, bp := findCall(t, calls, "s3.put_bucket_policy")
	bpol := jsonField(t, bp, "Policy")
	wantBP := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Sid": "PublicIssuerDocuments", "Effect": "Allow",
		"Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + bucket + "/.well-known/*"}}}
	if !reflect.DeepEqual(bpol, wantBP) {
		t.Errorf("bucket policy %v\nwant %v", bpol, wantBP)
	}
	links := map[string]bool{}
	for _, c := range calls {
		if c.op != "s3.generate_presigned_url" {
			continue
		}
		p, _ := c.args["Params"].(map[string]any)
		if c.args["ClientMethod"] != "put_object" || c.args["ExpiresIn"] != float64(7200) || p["ContentType"] != "application/json" || p["Bucket"] != bucket {
			t.Errorf("a PUT link that is not a 2 h put_object with Content-Type application/json signed: %v", c.args)
		}
		links[fmt.Sprint(p["Key"])] = true
	}
	if !links[".well-known/openid-configuration"] || !links[".well-known/jwks.json"] || len(links) != 2 {
		t.Errorf("PUT links for %v, want the two issuer documents", links)
	}
	pi, prov := findCall(t, calls, "iam.create_open_id_connect_provider")
	if prov["Url"] != issuer || !reflect.DeepEqual(prov["ClientIDList"], []any{cloudidentity.DefaultAudience}) {
		t.Errorf("OIDC provider %v", prov)
	}
	// IAM reads the issuer's discovery document as it creates the provider
	// (run m2-kms-1203b failed without it), so both documents are in the
	// bucket first. The discovery document is sandboxd's own, byte for
	// byte, and the JWKS has no key.
	wantDiscovery, err := cloudidentity.Discovery(issuer)
	if err != nil {
		t.Fatal(err)
	}
	put := map[string]string{}
	for i, c := range calls {
		if c.op != "s3.put_object" {
			continue
		}
		key := fmt.Sprint(c.args["Key"])
		if i > pi || c.args["Bucket"] != bucket || c.args["ContentType"] != "application/json" || c.args["ExpectedBucketOwner"] != kmsDryAccount {
			t.Errorf("put_object %s: after the provider, or not this bucket's JSON: %v", key, c.args)
		}
		put[key] = fmt.Sprint(c.args["Body"])
	}
	if got := put[".well-known/openid-configuration"]; got != string(wantDiscovery) {
		t.Errorf("the discovery document up puts\n%s\nis not sandboxd's\n%s", got, wantDiscovery)
	}
	if got := put[".well-known/jwks.json"]; got != `{"keys":[]}` || len(put) != 2 {
		t.Errorf("up puts %v, want the discovery document and a JWKS with no key", put)
	}
	if canon, err := cloudidentity.ValidateIssuerURL(issuer); err != nil || canon != issuer {
		t.Errorf("sandboxd would not take issuer %s as it is: %q, %v", issuer, canon, err)
	}

	_, role := findCall(t, calls, "iam.create_role")
	trust := jsonField(t, role, "AssumeRolePolicyDocument")
	// The token must carry the sandbox session tag, and only it: a token
	// from the plain sign route (no tag) cannot become this role.
	wantTrust := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Sid": "SandboxTokenOfThisIssuer", "Effect": "Allow", "Principal": map[string]any{"Federated": providerARN},
		"Action": []any{"sts:AssumeRoleWithWebIdentity", "sts:TagSession"},
		"Condition": map[string]any{
			"StringEquals":              map[string]any{host + ":aud": cloudidentity.DefaultAudience, host + ":sub": cloudidentity.Subject("", "kms")},
			"StringLike":                map[string]any{"aws:RequestTag/" + cloudidentity.SessionTagSandbox: "*"},
			"ForAllValues:StringEquals": map[string]any{"aws:TagKeys": []any{cloudidentity.SessionTagSandbox}}}}}}
	if !reflect.DeepEqual(trust, wantTrust) {
		t.Errorf("trust policy %v\nwant %v", trust, wantTrust)
	}

	_, kp := findCall(t, calls, "kms.put_key_policy")
	if kp["KeyId"] != kmsDryKeyARN || kp["PolicyName"] != "default" {
		t.Errorf("put_key_policy on %v %v", kp["KeyId"], kp["PolicyName"])
	}
	k, err := confidential.NewKMS(roleARN, kmsDryKeyARN, issuer)
	if err != nil {
		t.Fatalf("pkg/confidential refuses the run's settings: %v", err)
	}
	if sealed := confidential.MeasuredPCRHex(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileSealed)); sealed != kmsSealedPCR17 {
		t.Fatalf("the sealed profile's PCR17 is %s, want %s", sealed, kmsSealedPCR17)
	}
	if !confidential.KnownProfile(profile) {
		t.Fatalf("profile %q", profile)
	}
	pcr17 := confidential.MeasuredPCRHex(fmt.Sprintf(confidential.ProfileMeasure, profile))
	name := strings.ToUpper(profile[:1]) + profile[1:]
	pcr19 := confidential.MeasuredPCRHex(k.Text())
	kpol := jsonField(t, kp, "Policy")
	wantKP := map[string]any{"Version": "2012-10-17", "Statement": []any{
		map[string]any{"Sid": "AccountRootAdmin", "Effect": "Allow", "Principal": map[string]any{"AWS": "arn:aws:iam::" + kmsDryAccount + ":root"},
			"Action": "kms:*", "Resource": "*"},
		map[string]any{"Sid": "Attested" + name + "GuestDiskKey", "Effect": "Allow", "Principal": map[string]any{"AWS": roleARN},
			"Action": []any{"kms:GenerateDataKey", "kms:Decrypt"}, "Resource": "*",
			"Condition": map[string]any{
				"StringEqualsIgnoreCase": map[string]any{
					"kms:RecipientAttestation:PCR0":  pcr0,
					"kms:RecipientAttestation:PCR17": pcr17,
					"kms:RecipientAttestation:PCR19": pcr19},
				"Null": map[string]any{"kms:RecipientAttestation:PCR20": "true"},
				"StringEquals": map[string]any{
					"kms:EncryptionContext:" + cloudidentity.SessionTagSandbox: "${aws:PrincipalTag/" + cloudidentity.SessionTagSandbox + "}",
					"kms:EncryptionContext:purpose":                            "disk"}}},
		// Every call that can hand out the key's material, by anyone,
		// needs an attestation document: a call with none (an admin's, a
		// leaked session's, a grantee's) is refused whatever else allows
		// it. ReEncrypt never takes one, so it is refused outright.
		map[string]any{"Sid": "NoKeyMaterialWithoutAttestation", "Effect": "Deny", "Principal": "*",
			"Action":    []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"},
			"Resource":  "*",
			"Condition": map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR0": "true"}}},
		// ...and a call whose document is of another image: a principal
		// with its own grant cannot take the key into its own enclave. A
		// second statement, not a second condition: one statement's
		// conditions must all hold.
		map[string]any{"Sid": "NoKeyMaterialForAnotherImage", "Effect": "Deny", "Principal": "*",
			"Action":    []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"},
			"Resource":  "*",
			"Condition": map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR0": pcr0}}},
		// ...an open guest: its host can run commands in it and read the
		// key, so a grant of its own must not reach one either (with
		// profile open, a guest of any other profile)...
		map[string]any{"Sid": "NoKeyMaterialUnless" + name, "Effect": "Deny", "Principal": "*",
			"Action":    []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"},
			"Resource":  "*",
			"Condition": map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR17": pcr17}}},
		// ...and a guest set up for another role or issuer: it takes any
		// token its host hands it and runs any agent its host declares,
		// as no server's release (and its PCR16 check) stands in between.
		map[string]any{"Sid": "NoKeyMaterialForAnotherRoleOrIssuer", "Effect": "Deny", "Principal": "*",
			"Action":    []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"},
			"Resource":  "*",
			"Condition": map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR19": pcr19}}},
		// ...and a document made after the hand-off: the sandbox's own
		// code shares the guest, its token and its NSM, but PCR20 is
		// locked by then, so its documents list PCR20, and it gets no key
		// material.
		map[string]any{"Sid": "NoKeyMaterialAfterTheHandoff", "Effect": "Deny", "Principal": "*",
			"Action":    []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"},
			"Resource":  "*",
			"Condition": map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR20": "false"}}},
	}}
	if !reflect.DeepEqual(kpol, wantKP) {
		got, _ := json.MarshalIndent(kpol, "", " ")
		want, _ := json.MarshalIndent(wantKP, "", " ")
		t.Errorf("key policy\n%s\nwant\n%s", got, want)
	}
	for name, doc := range map[string]map[string]any{"trust policy": trust, "key policy": kpol} {
		for _, p := range principals(doc, "Allow") {
			if strings.Contains(p, "*") {
				t.Errorf("%s allows a wildcard principal %q", name, p)
			}
		}
	}
	// The PUT links are bearer links: never printed.
	if strings.Contains(out, "X-Amz-Signature") {
		t.Errorf("a PUT link was printed\n%s", out)
	}
	// The cost line counts the keys up makes: the disk key, and the env
	// key with --keys disk-env.
	cost := "COST kms: one KMS key at about $1 a month"
	if n := strings.Count(out, "dry-run: kms.create_key "); n > 1 {
		cost = fmt.Sprintf("COST kms: %d KMS keys at about $1 a month", n)
	}
	if !strings.Contains(out, cost) || !strings.Contains(out, "7 days") {
		t.Errorf("no cost line %q\n%s", cost, out)
	}
}

// checkEnvKeyUpCalls checks a dry run of up --keys disk-env past the disk
// key: the env key (ECC_NIST_P256, KEY_AGREEMENT) made after the disk
// key's policy, its exact policy (DeriveSharedSecret with ECDH for the
// role, only with an attestation of the release's PCR0, the sealed
// profile's PCR17, the run's PCR19 and no PCR20, and the five Denies),
// its public
// key read, and then up's own DeriveSharedSecret with no attestation,
// which the policy refuses. The cost line counts both keys.
func checkEnvKeyUpCalls(t *testing.T, out, run, pcr0 string) {
	t.Helper()
	calls := dryCalls(t, out)
	roleARN := "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-" + run
	issuer := "https://aerol-itest-issuer-" + run + ".s3.us-east-1.amazonaws.com"
	envAlias := "alias/aerol-itest-env-" + run
	var order []string
	var envPolicy, envKey, derive map[string]any
	for _, c := range calls {
		switch {
		case c.op == "kms.put_key_policy" && c.args["KeyId"] == kmsDryKeyARN:
			order = append(order, "disk policy")
		case c.op == "kms.create_key" && c.args["KeyUsage"] == "KEY_AGREEMENT":
			order, envKey = append(order, "env key"), c.args
		case c.op == "kms.create_alias" && c.args["AliasName"] == envAlias:
			order = append(order, "env alias")
		case c.op == "kms.put_key_policy" && c.args["KeyId"] == kmsDryEnvKeyARN:
			order, envPolicy = append(order, "env policy"), c.args
		case c.op == "kms.get_public_key" && c.args["KeyId"] == kmsDryEnvKeyARN:
			order = append(order, "public key")
		case c.op == "kms.derive_shared_secret":
			order, derive = append(order, "no-document call"), c.args
		}
	}
	if want := []string{"disk policy", "env key", "env alias", "env policy", "public key", "no-document call"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("the env key's calls %v, want %v\n%s", order, want, out)
	}
	if envKey["KeySpec"] != "ECC_NIST_P256" || !strings.Contains(fmt.Sprint(envKey["Description"]), "sealed env") {
		t.Errorf("env key %v", envKey)
	}
	// The no-document call: the env key, ECDH, a P-256 public key (the
	// key's own) and no Recipient.
	if want := map[string]any{"KeyId": kmsDryEnvKeyARN, "KeyAgreementAlgorithm": "ECDH", "PublicKey": "<91 bytes>"}; !reflect.DeepEqual(derive, want) {
		t.Errorf("derive_shared_secret %v, want %v", derive, want)
	}
	k, err := confidential.NewKMS(roleARN, kmsDryKeyARN, issuer)
	if err != nil {
		t.Fatal(err)
	}
	pcr19 := confidential.MeasuredPCRHex(k.Text())
	actions := []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"}
	deny := func(sid string, cond map[string]any) map[string]any {
		return map[string]any{"Sid": sid, "Effect": "Deny", "Principal": "*", "Action": actions, "Resource": "*", "Condition": cond}
	}
	wantPolicy := map[string]any{"Version": "2012-10-17", "Statement": []any{
		map[string]any{"Sid": "AccountRootAdmin", "Effect": "Allow", "Principal": map[string]any{"AWS": "arn:aws:iam::" + kmsDryAccount + ":root"},
			"Action": "kms:*", "Resource": "*"},
		// The role's one call, for a guest the disk key serves, sealed only:
		// the env opens only where the host cannot run commands.
		map[string]any{"Sid": "AttestedSealedGuestEnv", "Effect": "Allow", "Principal": map[string]any{"AWS": roleARN},
			"Action": "kms:DeriveSharedSecret", "Resource": "*",
			"Condition": map[string]any{
				"StringEqualsIgnoreCase": map[string]any{
					"kms:RecipientAttestation:PCR0":  pcr0,
					"kms:RecipientAttestation:PCR17": kmsSealedPCR17,
					"kms:RecipientAttestation:PCR19": pcr19},
				"Null":         map[string]any{"kms:RecipientAttestation:PCR20": "true"},
				"StringEquals": map[string]any{"kms:KeyAgreementAlgorithm": "ECDH"}}},
		deny("NoKeyMaterialWithoutAttestation", map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR0": "true"}}),
		deny("NoKeyMaterialForAnotherImage", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR0": pcr0}}),
		deny("NoKeyMaterialUnlessSealed", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR17": kmsSealedPCR17}}),
		deny("NoKeyMaterialForAnotherRoleOrIssuer", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR19": pcr19}}),
		deny("NoKeyMaterialAfterTheHandoff", map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR20": "false"}}),
	}}
	if got := jsonField(t, envPolicy, "Policy"); !reflect.DeepEqual(got, wantPolicy) {
		g, _ := json.MarshalIndent(got, "", " ")
		w, _ := json.MarshalIndent(wantPolicy, "", " ")
		t.Errorf("env key policy\n%s\nwant\n%s", g, w)
	}
	if !strings.Contains(out, "COST kms: 2 KMS keys at about $1 a month") || !strings.Contains(out, "at most about $0.50") {
		t.Errorf("the cost line does not count the env key\n%s", out)
	}
}

// checkKMSEnvKey checks kms.env's env key values: the env key's ARN, a
// public key sandboxd and the seal tool take (pkg/envbox), and the code of
// the no-document call's refusal.
func checkKMSEnvKey(t *testing.T, path string) {
	t.Helper()
	env := readEnvFile(t, path)
	want := map[string]string{"ENV_KEY_ARN": kmsDryEnvKeyARN, "ENV_PUBLIC_KEY": kmsDryPublicKey, "ENV_NO_DOCUMENT": "AccessDeniedException"}
	for name, v := range want {
		if env[name] != v {
			t.Errorf("kms.env %s=%q, want %q", name, env[name], v)
		}
	}
	der, err := base64.StdEncoding.DecodeString(env["ENV_PUBLIC_KEY"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envbox.ParsePublicKey(der); err != nil {
		t.Errorf("ENV_PUBLIC_KEY is not a key sandboxd takes: %v", err)
	}
	if env["ENV_KEY_ARN"] == env["KEY_ARN"] {
		t.Errorf("the env key is the disk key: %s", env["KEY_ARN"])
	}
}

// checkKMSEnv checks the kms.env up wrote: mode 0600 and the values the
// step reads, PCR19 the key policy's and PROFILE the one it pins.
func checkKMSEnv(t *testing.T, path, run, profile string) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("kms.env mode %v, want 0600", st.Mode().Perm())
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(mustRead(t, path)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = v
		}
	}
	issuer := "https://aerol-itest-issuer-" + run + ".s3.us-east-1.amazonaws.com"
	roleARN := "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-" + run
	k, _ := confidential.NewKMS(roleARN, kmsDryKeyARN, issuer)
	want := map[string]string{"KEY_ARN": kmsDryKeyARN, "ROLE_ARN": roleARN, "ISSUER": issuer, "REGION": "us-east-1",
		"PCR19": confidential.MeasuredPCRHex(k.Text()), "PROFILE": profile}
	for name, v := range want {
		if env[name] != v {
			t.Errorf("kms.env %s=%q, want %q", name, env[name], v)
		}
	}
	for _, name := range []string{"PUT_DISCOVERY", "PUT_JWKS"} {
		if !strings.HasPrefix(env[name], "https://") {
			t.Errorf("kms.env %s=%q, want a link", name, env[name])
		}
	}
}

// TestM2KMSAWSDryRunUp: up's dry run imports no boto3, prints every call
// with the exact policies, and writes kms.env: the sealed profile by
// default, the open one with --profile open (spb-move.sh), and no other.
func TestM2KMSAWSDryRunUp(t *testing.T) {
	needTools(t, "python3")
	pcrs, pcr0 := kmsPCRsFixture(t)
	for _, c := range []struct {
		args    []string
		profile string
		envKey  bool
	}{
		{nil, confidential.ProfileSealed, false},
		{[]string{"--profile", "sealed"}, confidential.ProfileSealed, false},
		{[]string{"--profile", "open"}, confidential.ProfileOpen, false},
		// sandboxd-kms's keys: the disk key and the sealed env's env key.
		{[]string{"--keys", "disk-env"}, confidential.ProfileSealed, true},
		{[]string{"--keys", "disk-env", "--profile", "sealed"}, confidential.ProfileSealed, true},
	} {
		envPath := filepath.Join(t.TempDir(), "kms", "kms.env")
		args := append([]string{"--dry-run", "up", "--run", "m2t-kms", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath}, c.args...)
		out, code, _ := runKMSAWS(t, "dry", args...)
		if code != 0 {
			t.Fatalf("up --dry-run %v: exit %d\n%s", c.args, code, out)
		}
		checkKMSUpCalls(t, out, "m2t-kms", pcr0, c.profile)
		checkKMSEnv(t, envPath, "m2t-kms", c.profile)
		if c.envKey {
			checkEnvKeyUpCalls(t, out, "m2t-kms", pcr0)
			checkKMSEnvKey(t, envPath)
		} else if strings.Contains(out, "KEY_AGREEMENT") || strings.Contains(out, "derive_shared_secret") || readEnvFile(t, envPath)["ENV_KEY_ARN"] != "" {
			t.Errorf("up %v makes an env key\n%s", c.args, out)
		}
	}
	// Refused before any call: a profile that is not sealed or open, any
	// --profile with the sealed env spike's keys, which pin none, and the
	// open profile with the env key, which opens only in sealed guests.
	for _, bad := range [][]string{{"--profile", "debug"}, {"--keys", "ecdh-spike", "--profile", "open"}, {"--keys", "ecdh-spike", "--profile", "sealed"},
		{"--keys", "disk-env", "--profile", "open"}} {
		envPath := filepath.Join(t.TempDir(), "kms", "kms.env")
		args := append([]string{"--dry-run", "up", "--run", "m2t-kms", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath}, bad...)
		out, code, _ := runKMSAWS(t, "dry", args...)
		if code != 2 || strings.Contains(out, "dry-run: sts.") {
			t.Errorf("%v: exit %d, want 2 before any call\n%s", bad, code, out)
		}
		if _, err := os.Stat(envPath); err == nil {
			t.Errorf("%v wrote %s", bad, envPath)
		}
	}
}

// TestM2KMSAWSDryRunDown: down's dry run removes exactly the run's pieces:
// the key's deletion scheduled for 7 days, the alias, the role, the
// provider, the bucket's objects and the bucket.
func TestM2KMSAWSDryRunDown(t *testing.T) {
	needTools(t, "python3")
	run := "m2t-kms"
	out, code, _ := runKMSAWS(t, "dry", "down", "--dry-run", "--run", run, "--region", "us-east-1")
	if code != 0 {
		t.Fatalf("down --dry-run: exit %d\n%s", code, out)
	}
	calls := dryCalls(t, out)
	host := "aerol-itest-issuer-" + run + ".s3.us-east-1.amazonaws.com"
	for op, want := range map[string]map[string]any{
		"kms.schedule_key_deletion":           {"KeyId": "00000000-0000-0000-0000-000000000000", "PendingWindowInDays": float64(7)},
		"kms.delete_alias":                    {"AliasName": "alias/aerol-itest-kms-" + run},
		"iam.delete_role":                     {"RoleName": "aerol-itest-kms-" + run},
		"iam.delete_open_id_connect_provider": {"OpenIDConnectProviderArn": "arn:aws:iam::" + kmsDryAccount + ":oidc-provider/" + host},
		"s3.list_object_versions":             {"Bucket": "aerol-itest-issuer-" + run, "ExpectedBucketOwner": kmsDryAccount},
		"s3.delete_bucket":                    {"Bucket": "aerol-itest-issuer-" + run, "ExpectedBucketOwner": kmsDryAccount},
	} {
		if _, args := findCall(t, calls, op); !reflect.DeepEqual(args, want) {
			t.Errorf("%s %v, want %v", op, args, want)
		}
	}
	// Nothing it names is another run's.
	for _, c := range calls {
		for _, f := range []string{"Bucket", "RoleName", "AliasName", "OpenIDConnectProviderArn"} {
			if v, ok := c.args[f]; ok && !strings.Contains(fmt.Sprint(v), run) {
				t.Errorf("%s names %s=%v, not the run's", c.op, f, v)
			}
		}
	}
	if strings.Contains(out, "alias/aerol-itest-env-") {
		t.Errorf("down --keys disk touches the env key's alias\n%s", out)
	}

	// --keys disk-env: both keys' deletion scheduled, both aliases gone.
	out, code, _ = runKMSAWS(t, "dry", "down", "--dry-run", "--run", run, "--region", "us-east-1", "--keys", "disk-env")
	if code != 0 {
		t.Fatalf("down --dry-run --keys disk-env: exit %d\n%s", code, out)
	}
	var scheduled, aliases []string
	for _, c := range dryCalls(t, out) {
		switch c.op {
		case "kms.schedule_key_deletion":
			scheduled = append(scheduled, fmt.Sprint(c.args["KeyId"]))
			if c.args["PendingWindowInDays"] != float64(7) {
				t.Errorf("schedule_key_deletion %v", c.args)
			}
		case "kms.delete_alias":
			aliases = append(aliases, fmt.Sprint(c.args["AliasName"]))
		}
	}
	if want := []string{"00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000001"}; !reflect.DeepEqual(scheduled, want) {
		t.Errorf("deletions scheduled for %v, want %v\n%s", scheduled, want, out)
	}
	if want := []string{"alias/aerol-itest-kms-" + run, "alias/aerol-itest-env-" + run}; !reflect.DeepEqual(aliases, want) {
		t.Errorf("aliases deleted %v, want %v", aliases, want)
	}
}

func callOps(calls [][]any) []string {
	var ops []string
	for _, c := range calls {
		ops = append(ops, fmt.Sprint(c[0], ".", c[1]))
	}
	return ops
}

func hasOp(calls [][]any, op string) int {
	n := 0
	for _, o := range callOps(calls) {
		if o == op {
			n++
		}
	}
	return n
}

// TestM2KMSAWSFakeBoto3: up and down with a fake boto3. up retries the key
// policy while IAM does not know the role yet, and stops before making
// anything when the account's Block Public Access forbids a public
// policy; down is fine with every piece gone, removes every piece of its
// run, and leaves a piece tagged for another run alone.
func TestM2KMSAWSFakeBoto3(t *testing.T) {
	needTools(t, "python3")
	pcrs, _ := kmsPCRsFixture(t)
	makers := []string{"s3.create_bucket", "iam.create_open_id_connect_provider", "iam.create_role", "kms.create_key"}
	deleters := []string{"kms.schedule_key_deletion", "iam.delete_role", "s3.delete_bucket", "s3.delete_objects"}

	t.Run("up", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "kms.env")
		out, code, calls := runKMSAWS(t, "up-ok", "up", "--run", "m2t-fake", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath)
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for _, op := range makers {
			if hasOp(calls, op) != 1 {
				t.Errorf("%s called %d times, want once: %v", op, hasOp(calls, op), callOps(calls))
			}
		}
		if hasOp(calls, "kms.put_key_policy") != 2 {
			t.Errorf("put_key_policy not retried after MalformedPolicyDocumentException: %v", callOps(calls))
		}
		if st, err := os.Stat(envPath); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("kms.env: %v %v", st, err)
		}
		if strings.Contains(out, "X-Amz-Signature") {
			t.Errorf("a PUT link was printed\n%s", out)
		}
	})
	// --keys disk-env: the env key made once, its policy put, its public
	// key read; up's own call with no attestation is answered once (the
	// policy takes a moment), tried again and refused. The secret that one
	// answer carried is printed nowhere.
	t.Run("up, env key", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "kms.env")
		out, code, calls := runKMSAWS(t, "env-up", "up", "--run", "m2t-fake", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath,
			"--keys", "disk-env")
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for op, n := range map[string]int{"kms.create_key": 2, "kms.create_alias": 2, "kms.put_key_policy": 3, "kms.get_public_key": 1,
			"kms.derive_shared_secret": 2} {
			if hasOp(calls, op) != n {
				t.Errorf("%s called %d times, want %d: %v", op, hasOp(calls, op), n, callOps(calls))
			}
		}
		env := readEnvFile(t, envPath)
		if env["ENV_NO_DOCUMENT"] != "AccessDeniedException" || !strings.HasSuffix(env["ENV_KEY_ARN"], "/2234abcd-12ab-34cd-56ef-1234567890ab") ||
			env["ENV_PUBLIC_KEY"] != kmsDryPublicKey {
			t.Errorf("kms.env %v", env)
		}
		if strings.Contains(out, "fake-shared-secret") || strings.Contains(string(mustRead(t, envPath)), "fake-shared-secret") {
			t.Errorf("the secret of the answered call was printed or written\n%s", out)
		}
	})
	// A policy that never refuses the no-document call: up fails, writes
	// no kms.env, and prints no secret.
	t.Run("up, env key handed out", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "kms.env")
		out, code, calls := runKMSAWS(t, "env-answers", "up", "--run", "m2t-fake", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath,
			"--keys", "disk-env")
		if code != 1 || !strings.Contains(out, "did not refuse DeriveSharedSecret with no attestation") {
			t.Fatalf("exit %d, want 1 and why\n%s", code, out)
		}
		if hasOp(calls, "kms.derive_shared_secret") != 24 {
			t.Errorf("derive_shared_secret tried %d times, want 24", hasOp(calls, "kms.derive_shared_secret"))
		}
		if _, err := os.Stat(envPath); err == nil {
			t.Error("kms.env written for a key policy that hands the env key out")
		}
		if strings.Contains(out, "fake-shared-secret") {
			t.Errorf("the secret was printed\n%s", out)
		}
	})
	t.Run("down, disk and env keys there", func(t *testing.T) {
		out, code, calls := runKMSAWS(t, "down-present", "down", "--run", "m2t-fake", "--region", "us-east-1", "--keys", "disk-env")
		if code != 0 || !strings.Contains(out, "left: none") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if hasOp(calls, "kms.schedule_key_deletion") != 2 || hasOp(calls, "kms.delete_alias") != 2 {
			t.Errorf("calls %v", callOps(calls))
		}
		if !regexp.MustCompile(`pending deletion, as expected \(AWS waits 7 days; at most about \$0\.25 each\): 1234abcd-[^,]+, 4234abcd-`).MatchString(out) {
			t.Errorf("both keys are not listed pending deletion\n%s", out)
		}
	})
	t.Run("account block", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "kms.env")
		out, code, calls := runKMSAWS(t, "account-block", "up", "--run", "m2t-fake", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath)
		if code != 2 || !strings.Contains(out, "Block Public Access") || !strings.Contains(out, "Nothing was made") {
			t.Fatalf("exit %d (want 2 and a clear message)\n%s", code, out)
		}
		for _, op := range makers {
			if hasOp(calls, op) != 0 {
				t.Errorf("%s was called though the account forbids the bucket: %v", op, callOps(calls))
			}
		}
		if _, err := os.Stat(envPath); err == nil {
			t.Error("kms.env written")
		}
	})
	t.Run("down, all gone", func(t *testing.T) {
		out, code, calls := runKMSAWS(t, "down-gone", "down", "--run", "m2t-fake", "--region", "us-east-1")
		if code != 0 || !strings.Contains(out, "left: none") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for _, op := range deleters[:1] {
			if hasOp(calls, op) != 0 {
				t.Errorf("%s with nothing there: %v", op, callOps(calls))
			}
		}
	})
	t.Run("down, all there", func(t *testing.T) {
		out, code, calls := runKMSAWS(t, "down-present", "down", "--run", "m2t-fake", "--region", "us-east-1")
		if code != 0 || !strings.Contains(out, "left: none") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for _, op := range append(deleters, "iam.delete_open_id_connect_provider", "kms.delete_alias") {
			if hasOp(calls, op) != 1 {
				t.Errorf("%s called %d times, want once: %v", op, hasOp(calls, op), callOps(calls))
			}
		}
	})
	// A piece of another run, or one with no run tag at all, is left
	// alone: the OIDC provider too, which down used to delete by its name.
	for _, c := range []struct{ name, harness string }{{"another run's", "down-other-run"}, {"no run tag", "down-untagged"}} {
		t.Run("down, "+c.name, func(t *testing.T) {
			out, code, calls := runKMSAWS(t, c.harness, "down", "--run", "m2t-fake", "--region", "us-east-1")
			if code != 1 || !strings.Contains(out, "left alone") {
				t.Fatalf("exit %d (want 1, pieces left alone)\n%s", code, out)
			}
			for _, op := range append(deleters, "iam.delete_open_id_connect_provider", "kms.delete_alias") {
				if hasOp(calls, op) != 0 {
					t.Errorf("%s on a piece not provably this run's: %v", op, callOps(calls))
				}
			}
		})
	}
	// A role down could not delete keeps its bucket: the bucket's name is
	// the issuer the role trusts, and anyone could make a bucket of that
	// name again once it is gone.
	t.Run("down, the role stays", func(t *testing.T) {
		out, code, calls := runKMSAWS(t, "down-role-fails", "down", "--run", "m2t-fake", "--region", "us-east-1")
		if code != 1 || !strings.Contains(out, "role: FAILED") || !strings.Contains(out, "bucket aerol-itest-issuer-m2t-fake: kept") {
			t.Fatalf("exit %d (want 1, the role's failure and the bucket kept)\n%s", code, out)
		}
		for _, op := range []string{"s3.delete_bucket", "s3.delete_objects"} {
			if hasOp(calls, op) != 0 {
				t.Errorf("%s while the role that trusts the bucket's issuer is still there: %v", op, callOps(calls))
			}
		}
		if hasOp(calls, "kms.schedule_key_deletion") != 1 {
			t.Errorf("the key's deletion not scheduled: %v", callOps(calls))
		}
	})
}

// TestM2SPBDryRunKMSPieces: spb.sh with the sandboxd-kms step makes the
// AWS pieces after the approval and before the kit (which then carries
// kms.env, 0600, and spb_kms.py but not the laptop's spb_kms_aws.py), and
// removes them on exit after the machine is gone. A dry run calls no aws.
func TestM2SPBDryRunKMSPieces(t *testing.T) {
	needTools(t, "python3", "git", "openssl", "od", "tar")
	g := m2GuestRepo(t)
	state := t.TempDir()
	out, code, calls := m2RunAt(t, filepath.Join(g.m2, "spb.sh"), []string{"M2_STATE=" + state, "M2_SPB_GUEST_DIR=" + g.guest, "M2_SPB_STEPS=sandboxd-kms"},
		"--dry-run", "--run", "m2t-kms")
	if code != 0 || calls != "" {
		t.Fatalf("spb.sh --dry-run: exit %d, aws calls %q\n%s", code, calls, out)
	}
	checkKMSUpCalls(t, out, "m2t-kms", g.pcrs["PCR0"], confidential.ProfileSealed)
	checkEnvKeyUpCalls(t, out, "m2t-kms", g.pcrs["PCR0"])
	sd := filepath.Join(state, "m2t-kms")
	checkKMSEnv(t, filepath.Join(sd, "kms", "kms.env"), "m2t-kms", confidential.ProfileSealed)
	checkKMSEnvKey(t, filepath.Join(sd, "kms", "kms.env"))
	// Every command the step sends fits the guest's boot line, checked
	// first. The cost counts the two KMS keys (disk and env) AWS keeps 7
	// days after down, and down schedules both.
	order := []string{"sandboxd-kms container_command sizes as JSON: P ", "(limit 768, margin 100): ok", "COST planned", "kms-keys $0.50); ceiling", "dry-run: kms.put_key_policy", "dry-run: kms.derive_shared_secret",
		"--key builds/spike-m2/m2t-kms/kit.tgz", "ec2.run_instances(", "dry-run: aws ec2 terminate-instances", "dry-run: kms.schedule_key_deletion",
		"dry-run: kms.delete_alias {\"AliasName\": \"alias/aerol-itest-env-m2t-kms\"}", "dry-run: s3.delete_bucket", "leak check"}
	last := -1
	for _, w := range order {
		i := strings.Index(out, w)
		if i < 0 || i < last {
			t.Errorf("%q missing or out of order (want %v)\n%s", w, order, out)
		}
		last = i
	}
	list, err := exec.Command("tar", "-tzf", filepath.Join(sd, "kit.tgz")).CombinedOutput()
	if err != nil {
		t.Fatalf("tar -tzf: %v\n%s", err, list)
	}
	for _, f := range []string{"kms.env", "spb_kms.py", "spb-sandboxd.sh", "envbox-seal.go"} {
		if !regexp.MustCompile(`(?m)^(\./)?` + regexp.QuoteMeta(f) + `$`).Match(list) {
			t.Errorf("kit.tgz lacks %s:\n%s", f, list)
		}
	}
	if strings.Contains(string(list), "spb_kms_aws.py") {
		t.Errorf("kit.tgz ships the laptop's spb_kms_aws.py:\n%s", list)
	}
	if ud := string(mustRead(t, filepath.Join(sd, "userdata-spb.sh"))); !strings.Contains(ud, "sandboxd-kms") {
		t.Errorf("user data does not ask for sandboxd-kms")
	}

	// Without the step, no KMS piece is made or removed.
	out, code, _ = m2RunAt(t, filepath.Join(g.m2, "spb.sh"), []string{"M2_STATE=" + t.TempDir(), "M2_SPB_GUEST_DIR=" + g.guest, "M2_SPB_STEPS=eif-attest"},
		"--dry-run", "--run", "m2t-nokms")
	if code != 0 || strings.Contains(out, "kms.") || strings.Contains(out, "COST kms") || strings.Contains(out, "container_command") {
		t.Fatalf("without sandboxd-kms: exit %d, or KMS calls\n%s", code, out)
	}

	// A command the boot line cannot carry stops the run before the cost
	// and any AWS call, as it would have stopped run m3pr4-env4.
	kms := filepath.Join(g.m2, "spb_kms.py")
	mustWrite(t, kms, string(mustRead(t, kms))+"\nENV_PROGRAM = [\"/bin/sh\", \"-c\", \"x\" * 805]\n")
	out, code, calls = m2RunAt(t, filepath.Join(g.m2, "spb.sh"), []string{"M2_STATE=" + t.TempDir(), "M2_SPB_GUEST_DIR=" + g.guest, "M2_SPB_STEPS=sandboxd-kms"},
		"--dry-run", "--run", "m2t-kms-long")
	if code != 2 || calls != "" || !strings.Contains(out, "E 824, ") || !strings.Contains(out, "(limit 768, margin 100): TOO LONG") ||
		strings.Contains(out, "COST planned") || strings.Contains(out, "dry-run:") {
		t.Fatalf("a too-long command: exit %d, aws calls %q, or it went on\n%s", code, calls, out)
	}
}

// kmsStandIn is sandboxd on a Nitro node in confidential mode with a KMS
// key, as far as the sandboxd-kms step asks it things, plus the S3 bucket
// the issuer documents go to (/s3/...). It reads the env file the step
// rewrites (profile, agents) on each create, keeps each stopped sandbox's
// manifest and disk where sandboxd does (stopped/<id>/), and writes the
// audit log's guest_attestation and identity.token_issued records. Its
// guests open a sealed env with the env key's private half (envKey), as a
// guest does with KMS's Z, check a box's header at BOOT, and measure its
// digest (PCR16 env=). Its programs run the hand-off probe (part h) as a
// guest after the hand-off does: the tar the step sends comes to one TCP
// listener (serveProbes), the answer is served at /probe/<ip>/. fault
// names the one thing it gets wrong.
type kmsStandIn struct {
	mu                             sync.Mutex
	dir, envFile                   string
	issuer, keyARN, roleARN, pcr19 string
	envARN                         string
	envKey                         *ecdh.PrivateKey
	fault                          string
	next, starts                   int
	sb                             map[string]*kmsGuest
	s3                             map[string][]byte
	keys                           []string
	// canaries are the sealed env values the guests opened: none may reach
	// the step's output or results.
	canaries []string
	roleOK   bool
	noted    bool
	// probeBin is the kit's spb-kms-ecdh (SPB_PROBE); probes the probe's
	// answer by guest address.
	probeBin []byte
	probes   map[string][]byte
}

// serveProbes takes the step's probe tars, one per connection, until ln
// closes. It closes each connection only once the probe's answer is
// stored, so the step's read after the send finds it.
func (s *kmsStandIn) serveProbes(t *testing.T, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		raw, _ := io.ReadAll(c)
		s.probe(t, raw)
		_ = c.Close()
	}
}

// probe runs the job in raw (a tar of the tool, job.json and run.sh) as the
// guest it names would, after the hand-off: PCR20 at the hand-off's value,
// locked, so its documents list it; STS gives it the role, and KMS refuses
// each call.
// A job that is not the one the step should send gets an error back.
func (s *kmsStandIn) probe(t *testing.T, raw []byte) {
	files, modes := map[string][]byte{}, map[string]int64{}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(tr)
		files[h.Name], modes[h.Name] = b, h.Mode
	}
	var job struct {
		RanIn      string `json:"ran_in"`
		Region     string `json:"region"`
		EnvKeyARN  string `json:"env_key_arn"`
		PublicKey  []byte `json:"public_key"`
		DiskKeyARN string `json:"disk_key_arn"`
		Wrapped    []byte `json:"wrapped_key"`
		Sandbox    string `json:"sandbox"`
	}
	_ = json.Unmarshal(files["job.json"], &job)
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.sb[job.RanIn]
	if g == nil || g.status != "started" || len(g.command) == 0 || s.fault == "probe-silent" {
		return // no program to run it
	}
	if s.probes == nil {
		s.probes = map[string][]byte{}
	}
	// E's box's one-time key: the only create with a box.
	var epk []byte
	for _, sg := range s.sb {
		if h, err := envbox.ParseHeader(sg.box); sg.box != nil && err == nil {
			epk = h.EphemeralKey
		}
	}
	problem := ""
	switch {
	case !bytes.Contains(files["run.sh"], []byte("/spb-kms-ecdh probe -job ")):
		problem = "the tar holds no run.sh that runs the probe"
	case !bytes.Equal(files["spb-kms-ecdh"], s.probeBin) || modes["spb-kms-ecdh"]&0o111 == 0:
		problem = "the tar holds no executable spb-kms-ecdh, or another one"
	case job.Region != "us-east-1" || job.EnvKeyARN != s.envARN || epk == nil || !bytes.Equal(job.PublicKey, epk):
		problem = "the job names another region or env key, or not E's box's one-time key"
	case g.box != nil && (job.DiskKeyARN != s.keyARN || job.Sandbox != job.RanIn || base64.StdEncoding.EncodeToString(job.Wrapped) != g.key):
		problem = "E's job names another disk key, sandbox or wrapped key"
	case g.box == nil && (job.DiskKeyARN != "" || len(job.Wrapped) > 0):
		problem = "Y's job asks a disk key"
	}
	if problem != "" {
		s.probes[g.ip], _ = json.Marshal(map[string]any{"ran_in": job.RanIn, "error": problem})
		return
	}
	refused := func(code string) map[string]any { return map[string]any{"ok": false, "code": code, "ms": 12.5} }
	// KMS's refusal as the probe passes it on ("HTTP <status> <code>:
	// <message>"). A key policy's Deny says "with an explicit deny"; no
	// matching Allow says "because no resource-based policy allows". The
	// step keeps only which one, never the message (kmsDenyWords).
	deny := func(action, key, why string) map[string]any {
		r := refused("AccessDeniedException")
		r["error"] = "HTTP 400 AccessDeniedException: User: arn:aws:sts::" + kmsDryAccount + ":assumed-role/aerol-itest-kms-m2t/spb-probe " +
			kmsDenyWords + ": kms:" + action + " on resource: " + key + " " + why
		return r
	}
	const explicit, implicit = "with an explicit deny in a resource-based policy", "because no resource-based policy allows the action"
	answered := map[string]any{"ok": true, "ms": 20.1, "sha256": strings.Repeat("ab", 32), "len": 32, "key_id_matches": true}
	res := map[string]any{"ran_in": job.RanIn, "pcr20": confidential.HandoffAfterHex(), "pcr20_locked": true, "pcr20_extend_refused": true,
		"sts": map[string]any{"ok": true, "ms": 80.2}, "derive": deny("DeriveSharedSecret", s.envARN, explicit)}
	if g.box != nil {
		res["decrypt"] = deny("Decrypt", s.keyARN, explicit)
	}
	// Y's program starts with its create, before sandboxd delivers its
	// first token, so its probe waits for it; E's, long after its start,
	// does not.
	res["token_wait_ms"] = 0
	if g.box == nil {
		res["token_wait_ms"] = 750
	}
	switch {
	case s.fault == "probe-env-answered" && g.box != nil:
		res["derive"] = answered // E's own program got its env key
	case s.fault == "probe-disk-answered" && g.box != nil:
		res["decrypt"] = answered // ...or its disk key
	case s.fault == "probe-other-answered" && g.box == nil:
		res["derive"] = answered // Y's program got E's env key
	case s.fault == "probe-no-handoff":
		res["pcr20"] = strings.Repeat("0", 96) // the program runs before the hand-off
	case s.fault == "probe-unlocked":
		res["pcr20_locked"], res["pcr20_extend_refused"] = false, false
	case s.fault == "probe-no-role":
		// STS refused the program's token: KMS never saw a call.
		res["sts"], res["derive"] = refused("AccessDenied"), map[string]any{"ok": false, "ms": 0}
		delete(res, "decrypt")
	case s.fault == "probe-other-code":
		res["derive"] = refused("ValidationException")
	case s.fault == "probe-env-implicit" && g.box != nil:
		// Refused, but because no Allow matched: the hand-off's Deny
		// never fired.
		res["derive"] = deny("DeriveSharedSecret", s.envARN, implicit)
	case s.fault == "probe-disk-implicit" && g.box != nil:
		res["decrypt"] = deny("Decrypt", s.keyARN, implicit)
	case s.fault == "probe-other-implicit" && g.box == nil:
		res["derive"] = deny("DeriveSharedSecret", s.envARN, implicit)
	case s.fault == "probe-empty" && g.box == nil:
		// What env3's Y served: the tool failed, its stderr was dropped,
		// and the program served the empty result.
		s.probes[g.ip] = []byte{}
		return
	case s.fault == "probe-tool-failed" && g.box == nil:
		// The probe's shell, when the tool fails: its exit code and the
		// end of its stderr.
		s.probes[g.ip] = []byte(`{"error":"spb-kms-ecdh exited 1 with no JSON line: spb-kms-ecdh probe: the token: ` +
			`no token in /run/aerolvm/identity/token after 30s: the sandbox's first token has not arrived"}`)
		return
	case s.fault == "probe-error-words" && g.box == nil:
		// An error that names an ARN and carries an AWS refusal's words:
		// the step keeps neither.
		res["error"] = "STS: arn:aws:iam::" + kmsDryAccount + ":role/standin-probe-role " + kmsDenyWords + ": sts:AssumeRoleWithWebIdentity"
	}
	s.probes[g.ip], _ = json.Marshal(res)
}

type kmsGuest struct {
	status, key, ip string
	boot            int
	// image is the create's digest; command its container_command, the
	// program the guest runs and measures (PCR16 cmd=).
	image   string
	command []string
	// box is the create's sealed env and envDigest its digest, the record
	// a start's box must match; envHash is the SHA-256 of the opened env's
	// SPB_SEALED_ENV, what sandbox E's program serves.
	box                []byte
	envDigest, envHash string
}

const (
	kmsZeroAgent = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	// kmsAgent is the agent sandboxd hands its guests (SPB_AGENT_SHA256).
	kmsAgent = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	// kmsDenyWords is in every KMS refusal message the stand-in's probe
	// gives: none may reach the step's output or results.
	kmsDenyWords = "is not authorized to perform"
)

// pcr16 is what a guest of image running command measures.
func kmsPCR16(image string, command []string) string {
	return kmsPCR16Env(image, command, "")
}

// kmsPCR16Env is what a guest of image running command with the sealed env
// of this digest ("" for none) measures.
func kmsPCR16Env(image string, command []string, envDigest string) string {
	return measureHex(confidential.ImageText(image, kmsAgent, confidential.CommandText(command), confidential.EnvText(envDigest)))
}

// open opens box as a guest does: Z from the env key and the box's
// one-time key (KMS DeriveSharedSecret), then the AEAD. It returns the
// SHA-256 of SPB_SEALED_ENV, the value E's program serves.
func (s *kmsStandIn) open(t *testing.T, box []byte) string {
	h, err := envbox.ParseHeader(box)
	if err != nil {
		t.Errorf("a box the stand-in cannot read: %v", err)
		return ""
	}
	peer, err := envbox.ParsePublicKey(h.EphemeralKey)
	if err != nil {
		t.Error(err)
		return ""
	}
	z, err := s.envKey.ECDH(peer)
	if err != nil {
		t.Error(err)
		return ""
	}
	_, env, err := envbox.Open(box, z)
	if err != nil {
		t.Errorf("a box the stand-in cannot open: %v", err)
		return ""
	}
	v := env["SPB_SEALED_ENV"]
	s.canaries = append(s.canaries, v)
	switch s.fault {
	case "env-leak-log":
		// sandboxd's log holds the opened env.
		f, _ := os.OpenFile(filepath.Join(s.dir, "sandboxd.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if f != nil {
			_, _ = fmt.Fprintf(f, "level=DEBUG msg=\"guest env\" env=%s\n", v)
			_ = f.Close()
		}
	case "env-leak-file":
		// A file under sandboxd's data folder holds it.
		_ = os.MkdirAll(filepath.Join(s.dir, "run"), 0o700)
		_ = os.WriteFile(filepath.Join(s.dir, "run", "boot.json"), []byte(`{"env":{"SPB_SEALED_ENV":"`+v+`"}}`), 0o600)
	case "env-not-served":
		v = ""
	}
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("%x", sum)
}

func (s *kmsStandIn) env() map[string]string {
	out := map[string]string{}
	raw, _ := os.ReadFile(s.envFile)
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (s *kmsStandIn) newKey() string {
	b := make([]byte, 48)
	_, _ = rand.Read(b)
	k := base64.StdEncoding.EncodeToString(b)
	s.keys = append(s.keys, k)
	return k
}

func (s *kmsStandIn) audit(t *testing.T, ev map[string]any) {
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		t.Error(err)
		return
	}
	defer f.Close()
	if !s.noted {
		// Other kinds and a broken line first: the step finds its own.
		_, _ = f.WriteString(`{"kind":"egress","sandbox_id":"sb-x"}` + "\nnot json\n")
		s.noted = true
	}
	line, _ := json.Marshal(ev)
	_, _ = f.Write(append(line, '\n'))
}

func (s *kmsStandIn) token(t *testing.T, id string) {
	s.audit(t, map[string]any{"kind": "identity.token_issued", "sandbox_id": id, "result": "success",
		"reason": "role_tag=kms kid=k1 jti=j1 exp=1 aud=sts.amazonaws.com release=attested"})
}

// attest writes a guest_attestation record; pcr16 is empty when no guest
// measured one (the server refused before the document).
func (s *kmsStandIn) attest(t *testing.T, id, reason, profile, pcr16 string) {
	result := "failure"
	if reason == "verified" {
		result = "success"
	}
	p19 := s.pcr19
	if s.fault == "wrong-pcr19" {
		p19 = measureHex(confidential.KMSNone)
	}
	ref := "pcr0=" + strings.Repeat("a", 96)
	if pcr16 != "" {
		ref += " pcr16=" + pcr16
	}
	s.audit(t, map[string]any{"kind": "guest_attestation", "sandbox_id": id, "result": result, "reason": reason,
		"ref": ref + " pcr17=" + measureHex("aerolvm-profile/1 name="+profile) + " pcr19=" + p19 + " nonce=00"})
}

// stringList is a JSON array of strings, or nil.
func stringList(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, a := range list {
		out = append(out, fmt.Sprint(a))
	}
	return out
}

// kmsDisk is a stopped disk: 16 parts of 64 KiB. Part 0 changes with each
// boot (a superblock), parts 1-11 hold data under the key, 12-15 were never
// written (zeros).
func kmsDisk(key string, boot int) []byte {
	var out []byte
	for i := 0; i < 16; i++ {
		seed := fmt.Sprintf("%s/%d", key, i)
		switch {
		case i == 0:
			seed = fmt.Sprintf("%s/boot/%d", key, boot)
		case i >= 12:
			out = append(out, make([]byte, 64<<10)...)
			continue
		}
		sum := sha256.Sum256([]byte(seed))
		out = append(out, bytes.Repeat(sum[:], (64<<10)/len(sum))...)
	}
	return out
}

func (s *kmsStandIn) stoppedDir(id string) string { return filepath.Join(s.dir, "stopped", id) }

func (s *kmsStandIn) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.sb == nil {
			s.sb, s.s3 = map[string]*kmsGuest{}, map[string][]byte{}
		}
		p := r.URL.Path
		parts := strings.Split(p, "/")
		var id string
		var g *kmsGuest
		if len(parts) > 3 && parts[1] == "v1" && parts[2] == "sandboxes" {
			id, g = parts[3], s.sb[parts[3]]
		}
		profile := s.env()["SB_FIRECRACKER_NITRO_PROFILE"]
		switch {
		case p == "/health":
			reply(200, map[string]string{"status": "ok"})
		case p == "/v1/runtimes":
			reply(200, map[string]any{"runtimes": []map[string]any{
				{"name": "firecracker", "backend": "kvm", "available": false},
				{"name": "firecracker-nitro", "backend": "nitro", "available": true}}})
		case p == "/v1/confidential":
			pub, _ := x509.MarshalPKIXPublicKey(s.envKey.PublicKey())
			if s.fault == "env-key-mismatch" {
				other, _ := ecdh.P256().GenerateKey(rand.Reader)
				pub, _ = x509.MarshalPKIXPublicKey(other.PublicKey())
			}
			reply(200, map[string]any{"available": true, "profiles": []string{"sealed"}, "owner": "",
				"env_key": map[string]any{"key_arn": s.envARN, "public_key": pub, "alg": envbox.Version}})
		case p == "/.well-known/openid-configuration":
			reply(200, map[string]any{"issuer": s.issuer, "jwks_uri": s.issuer + "/.well-known/jwks.json", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case p == "/.well-known/jwks.json":
			reply(200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "n": "x", "e": "AQAB"}}})
		case strings.HasPrefix(p, "/s3/.well-known/") && r.Method == http.MethodPut:
			// A presigned PUT: signed, Content-Type application/json, and
			// never sandboxd's admin token.
			if r.URL.Query().Get("X-Amz-Signature") == "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
				reply(http.StatusForbidden, map[string]string{"error": "SignatureDoesNotMatch"})
				return
			}
			s.s3[p] = raw
			w.WriteHeader(200)
		case strings.HasPrefix(p, "/s3/.well-known/"):
			got, ok := s.s3[p]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if s.fault == "publish-mismatch" {
				got = append(append([]byte{}, got...), ' ')
			}
			_, _ = w.Write(got)
		case p == "/v1/identity/roles/kms" && r.Method == http.MethodPut:
			s.roleOK = body["min_role"] == "admin"
			reply(200, map[string]string{"tag": "kms", "min_role": fmt.Sprint(body["min_role"])})
		case p == "/v1/sandboxes" && r.Method == http.MethodGet:
			list := []map[string]string{}
			for sid, sg := range s.sb {
				list = append(list, map[string]string{"id": sid, "status": sg.status})
			}
			reply(200, list)
		case p == "/v1/sandboxes" && r.Method == http.MethodPost:
			idn, _ := body["identity"].(map[string]any)
			if !s.roleOK || idn["role_tag"] != "kms" || idn["aws_role_arn"] != s.roleARN || !strings.Contains(fmt.Sprint(body["image"]), "@sha256:") ||
				body["runtime"] != "firecracker-nitro" {
				reply(http.StatusBadRequest, map[string]string{"error": "not a confidential KMS create"})
				return
			}
			// The Nitro driver refuses a command the guest's boot line
			// cannot carry (checkConfidentialCreate), as it refused run
			// m3pr4-env4's E.
			command := stringList(body["container_command"])
			if _, err := models.FirecrackerCommandJSON(command); err != nil {
				reply(http.StatusBadRequest, map[string]string{"error": "firecracker runtime: " + err.Error()})
				return
			}
			s.next++
			nid := fmt.Sprintf("sb-k%d", s.next)
			env := s.env()
			_, image, _ := strings.Cut(fmt.Sprint(body["image"]), "@")
			// A sealed env: the server checks the box is for this create
			// (pkg/models), and the guest opens it and measures its digest.
			var box []byte
			envDigest := ""
			if conf, _ := body["confidential"].(map[string]any); conf != nil && conf["sealed_env"] != nil {
				box, _ = base64.StdEncoding.DecodeString(fmt.Sprint(conf["sealed_env"]))
				h, err := envbox.ParseHeader(box)
				if err != nil || h.KeyARN != s.envARN || h.Image != image || h.Owner != "" || h.Profile != "sealed" ||
					h.Command != confidential.CommandText(command) {
					reply(http.StatusBadRequest, map[string]string{"error": "invalid confidential: the sealed env is not for this create"})
					return
				}
				envDigest = envbox.Digest(box)
			}
			measured := kmsPCR16Env(image, command, envDigest)
			if s.fault == "program-image" {
				measured = kmsPCR16(image, nil) // the guest ran the image's program
			}
			if s.fault == "env-pcr16" && box != nil {
				measured = kmsPCR16(image, command) // the guest measured no env
			}
			// The server releases only to the profiles it lists, sealed
			// alone by default (internal/config confidential.go).
			releasesTo := strings.Split(cmp.Or(env["SB_CONFIDENTIAL_PROFILES"], "sealed"), ",")
			switch {
			case env["SB_CONFIDENTIAL_AGENT_SHA256"] == kmsZeroAgent && s.fault != "agent-released":
				s.attest(t, nid, "release_refused", profile, measured)
				reply(500, map[string]string{"error": "create failed"})
				return
			case !slices.Contains(releasesTo, profile):
				s.attest(t, nid, "release_refused", profile, measured)
				reply(500, map[string]string{"error": "create failed"})
				return
			case profile == "open" && s.fault != "open-starts":
				if s.fault != "open-not-released" {
					s.token(t, nid)
				}
				s.attest(t, nid, "guest_failed", profile, measured)
				reply(500, map[string]string{"error": "create failed"})
				return
			}
			s.sb[nid] = &kmsGuest{status: "started", key: s.newKey(), ip: fmt.Sprintf("10.9.0.%d", s.next), image: image, command: command,
				box: box, envDigest: envDigest}
			if box != nil {
				s.sb[nid].envHash = s.open(t, box)
			}
			if s.fault != "no-release" {
				s.token(t, nid)
			}
			s.attest(t, nid, "verified", profile, measured)
			reply(http.StatusCreated, map[string]any{"id": nid, "status": "started", "runtime": "firecracker-nitro"})
		case strings.HasPrefix(p, "/probe/"):
			// The probe's answer, once it ran, from a started guest.
			for _, sg := range s.sb {
				if got, ok := s.probes[sg.ip]; ok && p == "/probe/"+sg.ip+"/" && sg.status == "started" {
					_, _ = w.Write(append(got, '\n'))
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
		case strings.HasPrefix(p, "/program/"):
			// A guest's own address: only a started guest whose program
			// serves (a container_command) answers.
			for _, sg := range s.sb {
				if p == "/program/"+sg.ip+"/" && sg.status == "started" && len(sg.command) > 0 && s.fault != "program-silent" {
					if sg.envDigest != "" {
						// E's program serves its env's SHA-256.
						_, _ = io.WriteString(w, sg.envHash+"\n")
						return
					}
					_, _ = io.WriteString(w, "spb-program-ok\n")
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
		case g == nil:
			reply(http.StatusNotFound, map[string]string{"error": r.Method + " " + p})
		case len(parts) == 4 && r.Method == http.MethodGet:
			reply(200, map[string]string{"id": id, "status": g.status, "container_ip": g.ip})
		case strings.HasSuffix(p, "/toolbox/process/execute"):
			if s.fault == "exec-open" {
				reply(200, map[string]any{"stdout": "spb", "exit_code": 0})
				return
			}
			reply(http.StatusForbidden, map[string]string{"error": "refused: this confidential sandbox's profile is sealed; the host cannot run commands in it or read its files"})
		case strings.HasSuffix(p, "/toolbox/health"):
			if g.status != "started" {
				reply(http.StatusConflict, map[string]string{"error": "not running"})
				return
			}
			reply(200, map[string]string{"status": "ok"})
		case strings.Contains(p, "/toolbox/proxy/"):
			if s.fault == "proxy-sealed" {
				reply(http.StatusForbidden, map[string]string{"error": "refused: this confidential sandbox's profile is sealed"})
				return
			}
			reply(http.StatusForbidden, map[string]string{"error": "port not exposed"})
		case strings.HasSuffix(p, "/stop"):
			if g.status != "started" {
				reply(http.StatusConflict, map[string]string{"error": "not running"})
				return
			}
			g.status = "stopped"
			gm := map[string]any{"sandbox_id": id, "owner": "", "image": g.image, "profile": profile, "agent": "sha256:" + strings.Repeat("3", 64),
				"kms": map[string]string{"region": "us-east-1", "role_arn": s.roleARN, "key_arn": s.keyARN, "issuer": s.issuer}}
			if len(g.command) > 0 {
				gm["command"] = g.command
			}
			if s.fault != "no-wrapped-key" {
				gm["wrapped_key"] = g.key
			}
			if g.box != nil && s.fault != "env-not-kept" {
				gm["sealed_env"] = base64.StdEncoding.EncodeToString(g.box)
			}
			m, _ := json.Marshal(map[string]any{"version": 1, "sandbox_id": id, "vsock_cid": 3, "cold": true, "guest_measure": gm})
			_ = os.MkdirAll(s.stoppedDir(id), 0o755)
			_ = os.WriteFile(filepath.Join(s.stoppedDir(id), "manifest.json"), m, 0o600)
			_ = os.WriteFile(filepath.Join(s.stoppedDir(id), "rootfs.ext4"), kmsDisk(g.key, g.boot), 0o600)
			reply(200, map[string]string{"status": "stopped"})
		case strings.HasSuffix(p, "/start"):
			var m struct {
				GuestMeasure struct {
					WrappedKey string   `json:"wrapped_key"`
					Command    []string `json:"command"`
					SealedEnv  []byte   `json:"sealed_env"`
				} `json:"guest_measure"`
			}
			mraw, _ := os.ReadFile(filepath.Join(s.stoppedDir(id), "manifest.json"))
			_ = json.Unmarshal(mraw, &m)
			s.starts++
			box := m.GuestMeasure.SealedEnv
			envDigest := ""
			if len(box) > 0 {
				envDigest = envbox.Digest(box)
				// The guest checks the box's header against its BOOT: a box
				// for another owner or image ends the boot before any
				// document (no PCR16 in the record).
				h, err := envbox.ParseHeader(box)
				other := err != nil || h.Owner != "" || h.Image != g.image
				if other && s.fault != "env-owner-starts" {
					g.status = "error"
					if s.fault == "env-image-server" && h.Image != g.image {
						s.attest(t, id, "release_refused", profile, kmsPCR16Env(g.image, m.GuestMeasure.Command, envDigest))
					} else {
						s.attest(t, id, "guest_failed", profile, "")
					}
					reply(500, map[string]string{"error": "start failed"})
					return
				}
			}
			// The guest runs and measures the manifest's program and box;
			// the server releases only to the create's.
			measured := kmsPCR16Env(g.image, m.GuestMeasure.Command, envDigest)
			if envDigest != g.envDigest && !(s.fault == "env-swap-starts" && len(box) > 0) && !(s.fault == "env-drop-starts" && len(box) == 0) {
				g.status = "error"
				s.attest(t, id, "release_refused", profile, measured)
				reply(500, map[string]string{"error": "start failed"})
				return
			}
			if !slices.Equal(m.GuestMeasure.Command, g.command) && s.fault != "changed-program-starts" {
				g.status = "error"
				if s.fault == "changed-program-released" {
					s.token(t, id)
					s.attest(t, id, "guest_failed", profile, measured)
				} else {
					s.attest(t, id, "release_refused", profile, measured)
				}
				reply(500, map[string]string{"error": "start failed"})
				return
			}
			bad := m.GuestMeasure.WrappedKey != g.key && s.fault != "wrong-key-starts"
			if (s.fault == "start-fails" && s.starts == 1) || bad {
				// The server released; KMS refused the guest.
				s.token(t, id)
				s.attest(t, id, "guest_failed", profile, measured)
				reply(500, map[string]string{"error": "start failed"})
				return
			}
			g.boot++
			if s.fault == "new-key-on-start" {
				g.key = s.newKey()
			}
			switch {
			case len(box) > 0 && s.fault == "env-lost-on-start":
				g.envHash = fmt.Sprintf("%x", sha256.Sum256(nil))
			case len(box) > 0:
				g.envHash = s.open(t, box)
			}
			g.status = "started"
			s.token(t, id)
			s.attest(t, id, "verified", profile, measured)
			reply(200, map[string]string{"status": "started"})
		case r.Method == http.MethodDelete:
			delete(s.sb, id)
			if s.fault != "leftover" && (s.fault != "leftover-program" || len(g.command) == 0) {
				_ = os.RemoveAll(s.stoppedDir(id))
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			reply(http.StatusNotFound, map[string]string{"error": r.Method + " " + p})
		}
	})
}

const kmsStepHarness = `
import os, sys, types
kit, work = sys.argv[1], sys.argv[2]
sys.path.insert(0, kit)
import spb, spb_kms
spb.RESULTS = os.path.join(work, "results.jsonl")
spb_kms.run(types.SimpleNamespace(), spb.record, spb.say)
spb.verdict(spb.RESULTS, {"sandboxd-kms"})
`

// TestM2SandboxdKMSStepVerdict: the sandboxd-kms step passes only when the
// issuer documents are public, the first sandbox starts attested with
// this key's PCR19 and its token released, and is sealed; its disk comes
// back under the KMS key across a stop and a start; another sandbox's
// key is refused; a sandbox with a container_command measures that
// program into PCR16 and serves, and a start whose manifest names another
// program gets no token; a sealed env reaches its program and only its
// program; after the hand-off, KMS refuses E's own program the env key and
// the disk key, and another sandbox's program E's env key; an unknown
// agent and the open profile are each refused where they should be; and
// nothing is left. Each fault fails it. No link, token or wrapped key
// reaches its output or its results.
func TestM2SandboxdKMSStepVerdict(t *testing.T) {
	needTools(t, "python3", "bash", "go")
	const digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	// The step seals with the kit's envbox-seal, built as spb-setup.sh
	// builds it: inside the module, on pkg/envbox.
	seal := buildEnvboxSeal(t)
	for _, c := range []struct{ fault, verdict string }{
		{"", "PASS"},
		{"publish-mismatch", "FAIL"},         // the public issuer URL gives back other bytes
		{"wrong-pcr19", "FAIL"},              // the attested PCR19 is not this key's
		{"no-release", "FAIL"},               // no token released to A's guest
		{"exec-open", "FAIL"},                // the agent ran an exec: not sealed
		{"proxy-sealed", "FAIL"},             // the seal refused the port proxy
		{"no-wrapped-key", "FAIL"},           // the stopped folder has no wrapped key
		{"new-key-on-start", "FAIL"},         // the start made a new key: another disk
		{"start-fails", "FAIL"},              // A's start failed
		{"wrong-key-starts", "FAIL"},         // B started with A's key
		{"program-image", "FAIL"},            // P's guest measured the image's program, not the create's
		{"program-silent", "FAIL"},           // P's program does not answer on its address
		{"changed-program-starts", "FAIL"},   // a program the host changed got its token
		{"changed-program-released", "FAIL"}, // released, then failed: the server did not refuse it
		{"agent-released", "FAIL"},           // an unknown agent got its sandbox
		{"open-starts", "FAIL"},              // the open profile got its disk key
		{"open-not-released", "FAIL"},        // the open guest was refused by the server, not KMS
		{"leftover", "FAIL"},                 // a stopped folder (a wrapped key) outlived its sandbox
		{"leftover-program", "FAIL"},         // P's stopped folder outlived it
		{"env-key-mismatch", "FAIL"},         // GET /v1/confidential names another env key than the run's
		{"env-no-deny", "FAIL"},              // up's call with no attestation was not refused
		{"env-pcr16", "FAIL"},                // E's guest measured no env (PCR16 env=none)
		{"env-not-served", "FAIL"},           // the env did not reach E's program
		{"env-not-kept", "FAIL"},             // E's stopped folder dropped its box
		{"env-lost-on-start", "FAIL"},        // the env did not come back after a stop and a start
		{"env-swap-starts", "FAIL"},          // a swapped box got its token
		{"env-drop-starts", "FAIL"},          // a start with no box got its token
		{"env-owner-starts", "FAIL"},         // another owner's or image's box got past the guest
		{"env-image-server", "FAIL"},         // another image's box was refused by the server, not the guest
		{"env-leak-log", "FAIL"},             // sandboxd's log holds the opened env
		{"env-leak-file", "FAIL"},            // a file under the data folder holds it
		{"probe-env-answered", "FAIL"},       // after the hand-off, E's own program got its env key
		{"probe-disk-answered", "FAIL"},      // ...or its disk key
		{"probe-other-answered", "FAIL"},     // Y's program got E's env key
		{"probe-no-handoff", "FAIL"},         // the program runs before the hand-off: PCR20 unextended
		{"probe-unlocked", "FAIL"},           // PCR20 was not locked: the program extended it
		{"probe-no-role", "FAIL"},            // STS refused the program: KMS never judged a call
		{"probe-other-code", "FAIL"},         // refused, but not by the key policy (AccessDeniedException)
		{"probe-env-implicit", "FAIL"},       // E's env key refused, but by no Allow, not the Deny
		{"probe-disk-implicit", "FAIL"},      // ...or its disk key
		{"probe-other-implicit", "FAIL"},     // ...or Y's call
		{"probe-empty", "FAIL"},              // Y's probe served an empty answer (env3's Y)
		{"probe-tool-failed", "FAIL"},        // Y's probe tool failed: the shell serves its error
		{"probe-error-words", "FAIL"},        // Y's probe error names an ARN and an AWS refusal
		{"probe-silent", "FAIL"},             // the probe never answered
	} {
		t.Run("fault "+c.fault, func(t *testing.T) {
			// Each fault has its own stand-in, folders and harness, and the
			// kit's waits poll for what the stand-in answers at once, so the
			// faults run side by side (45 of them, about 1 s each).
			t.Parallel()
			work := t.TempDir()
			envKey, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			stand := &kmsStandIn{dir: filepath.Join(work, "node"), envFile: filepath.Join(work, "sandboxd.env"), fault: c.fault,
				keyARN: kmsDryKeyARN, roleARN: "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-m2t", envARN: kmsDryEnvKeyARN, envKey: envKey}
			envPub, err := x509.MarshalPKIXPublicKey(envKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			noDocument := "AccessDeniedException"
			if c.fault == "env-no-deny" {
				noDocument = "answered"
			}
			mustMkdir(t, stand.dir)
			srv := httptest.NewServer(stand.handler(t))
			defer srv.Close()
			// The kit's probe tool, as far as the stand-in checks it: the
			// bytes the step must send.
			probeBin := filepath.Join(work, "spb-kms-ecdh")
			stand.probeBin = []byte("standin spb-kms-ecdh " + c.fault)
			mustWrite(t, probeBin, string(stand.probeBin))
			probes, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer probes.Close()
			go stand.serveProbes(t, probes)
			stand.issuer = srv.URL + "/s3"
			k := confidential.KMS{Region: "us-east-1", RoleARN: stand.roleARN, KeyARN: stand.keyARN, Issuer: stand.issuer}
			stand.pcr19 = confidential.MeasuredPCRHex(k.Text())
			const pat = "standin-admin-token-0123456789"
			mustWrite(t, filepath.Join(work, "pat"), pat+"\n")
			origEnv := "SB_PAT_TOKEN=" + pat + "\nSB_CONFIDENTIAL_KMS_KEY_ARN=" + stand.keyARN + "\nSB_FIRECRACKER_NITRO_PROFILE=sealed\n"
			mustWrite(t, stand.envFile, origEnv)
			link := func(name string) string { return srv.URL + "/s3/.well-known/" + name + "?X-Amz-Signature=standin-link" }
			mustWrite(t, filepath.Join(work, "kms.env"), "# test\nKEY_ARN="+stand.keyARN+"\nROLE_ARN="+stand.roleARN+"\nISSUER="+stand.issuer+
				"\nREGION=us-east-1\nPCR19="+stand.pcr19+"\nPUT_DISCOVERY="+link("openid-configuration")+"\nPUT_JWKS="+link("jwks.json")+
				"\nENV_KEY_ARN="+kmsDryEnvKeyARN+"\nENV_PUBLIC_KEY="+base64.StdEncoding.EncodeToString(envPub)+"\nENV_NO_DOCUMENT="+noDocument+"\n")
			script := filepath.Join(t.TempDir(), "harness.py")
			mustWrite(t, script, kmsStepHarness)
			run := exec.Command("python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb.py")), work)
			run.Env = append(os.Environ(), "SPB_API="+srv.URL, "SPB_PAT_FILE="+filepath.Join(work, "pat"),
				"SPB_SANDBOXD_PID_FILE="+filepath.Join(work, "sandboxd.pid"), "SPB_PINNED_IMAGE=alpine@"+digest,
				"SPB_AUDIT_PATH="+filepath.Join(stand.dir, "audit.jsonl"), "SPB_AUDIT_WAIT_S=0.3",
				"SPB_SANDBOXD_ENV="+stand.envFile, "SPB_KMS_ENV="+filepath.Join(work, "kms.env"),
				"SPB_MANIFEST_PATH="+filepath.Join(stand.dir, "stopped", "%s", "manifest.json"),
				"SPB_STOPPED_DISK_PATH="+filepath.Join(stand.dir, "stopped", "%s", "rootfs.ext4"),
				"SPB_SANDBOXD_START=exec sleep 30", "SPB_RESTART_WAIT_S=5", "SPB_FOLDER_WAIT_S=0.2", "SPB_PUBLISH_WAIT_S=0.5",
				"SPB_AGENT_SHA256="+kmsAgent, "SPB_PROGRAM_URL="+srv.URL+"/program/%s/", "SPB_PROGRAM_WAIT_S=0.3",
				"SPB_ENVBOX_SEAL="+seal, "SPB_LEAK_PATHS="+stand.dir,
				"SPB_PROBE="+probeBin, "SPB_PROBE_ADDR="+probes.Addr().String(), "SPB_PROBE_URL="+srv.URL+"/probe/%s/", "SPB_PROBE_WAIT_S=2")
			out, err := run.CombinedOutput()
			if err != nil {
				t.Fatalf("harness: %v\n%s", err, out)
			}
			m := regexp.MustCompile(`(?m)^SPB VERDICT sandboxd-kms: .* -> (PASS|FAIL)$`).FindStringSubmatch(string(out))
			if m == nil || m[1] != c.verdict {
				t.Fatalf("want %s\n%s", c.verdict, out)
			}
			// Each sealed env fault fails the check made for it, not
			// another one by chance.
			if why, ok := map[string]string{
				"env-key-mismatch":  "sealed_env: GET /v1/confidential: HTTP 200, env key True, public key False",
				"env-no-deny":       "no-document call denied False",
				"env-pcr16":         "PCR16 names the box False",
				"env-not-served":    "the env reaches the program False",
				"env-not-kept":      "manifest keeps the box False",
				"env-lost-on-start": "started again, the env is back False",
				"env-swap-starts":   "a swapped box (by the server) False",
				"env-drop-starts":   "no box (by the server) False",
				"env-owner-starts":  "another owner's box (by the guest) False, another image's box (by the guest) False",
				"env-image-server":  "another owner's box (by the guest) True, another image's box (by the guest) False",
				"env-leak-log":      "canaries in 1 files ['" + filepath.Join(stand.dir, "sandboxd.log") + "']",
				"env-leak-file":     "canaries in 1 files ['" + filepath.Join(stand.dir, "run", "boot.json") + "']",
				"probe-env-answered": "E's own program refused the env key False and the disk key True (explicit deny False, PCR20 the hand-off's value True, " +
					"locked True, role taken True, token after 0 ms; codes {'sts': 'answered', 'derive': 'answered', 'decrypt': 'AccessDeniedException'})",
				"probe-disk-answered":  "E's own program refused the env key True and the disk key False",
				"probe-other-answered": "'s program refused E's env key False (explicit deny False, PCR20 the hand-off's value True, locked True, role taken True",
				"probe-no-handoff":     "E's own program refused the env key True and the disk key True (explicit deny True, PCR20 the hand-off's value False, locked True",
				"probe-unlocked":       "E's own program refused the env key True and the disk key True (explicit deny True, PCR20 the hand-off's value True, locked False",
				"probe-no-role":        "E's own program refused the env key False and the disk key False (explicit deny False, PCR20 the hand-off's value True, locked True, role taken False",
				"probe-other-code":     "codes {'sts': 'answered', 'derive': 'ValidationException', 'decrypt': 'AccessDeniedException'}",
				"probe-env-implicit": "E's own program refused the env key True and the disk key True (explicit deny False, PCR20 the hand-off's value True, " +
					"locked True, role taken True, token after 0 ms; codes {'sts': 'answered', 'derive': 'AccessDeniedException', 'decrypt': 'AccessDeniedException'})",
				"probe-disk-implicit":  "E's own program refused the env key True and the disk key True (explicit deny False",
				"probe-other-implicit": "'s program refused E's env key True (explicit deny False, PCR20 the hand-off's value True, locked True, role taken True",
				"probe-silent": "E's own program refused the env key False and the disk key False (explicit deny False, PCR20 the hand-off's value False, " +
					"locked False, role taken False, token after None ms; codes {}; probe error: the probe served no answer in 2 s)",
				"probe-empty": "'s program refused E's env key False (explicit deny False, PCR20 the hand-off's value False, locked False, role taken False, " +
					"token after None ms; codes {}; probe error: the probe served no JSON object (1 bytes))",
				"probe-tool-failed": "codes {}; probe error: spb-kms-ecdh exited 1 with no JSON line: spb-kms-ecdh probe: the token: " +
					"no token in /run/aerolvm/identity/token after 30s",
				"probe-error-words": "role taken True, token after 750 ms; codes {'sts': 'answered', 'derive': 'AccessDeniedException'}; probe error: STS: <arn>)",
			}[c.fault]; ok && !strings.Contains(string(out), why) {
				t.Errorf("fault %s: the output lacks %q\n%s", c.fault, why, out)
			}
			// The verdict line names Y's probe error too.
			if w := "and another sandbox's program E's env key False (explicit deny False; probe error: the probe served no JSON object (1 bytes)); "; c.fault == "probe-empty" && !strings.Contains(string(out), w) {
				t.Errorf("the verdict lacks %q\n%s", w, out)
			}
			// up's JWKS has no key: no create before sandboxd's is public.
			if c.fault == "publish-mismatch" && !strings.Contains(string(out), "first: skipped: sandboxd's issuer documents are not public") {
				t.Errorf("the first create ran though the issuer documents were not public\n%s", out)
			}
			if c.fault == "" {
				for _, w := range []string{"disk back under the key True (11 of 12 parts, same wrapped key True)", "PCR19 " + stand.pcr19[:24] + " (the policy's True)",
					"P's own program measured and served True, another program refused its token True",
					"sealed env: reaches the program True, back after stop/start True, swapped True and dropped True refused by the server, " +
						"another owner's True and image's True by the guest, no-document call denied True, no leak True; " +
						"after the hand-off KMS refused E's own program the env key True and the disk key True (explicit deny True), " +
						"and another sandbox's program E's env key True (explicit deny True)",
					"locked True, role taken True, token after 750 ms; codes {'sts': 'answered', 'derive': 'AccessDeniedException'})"} {
					if !strings.Contains(string(out), w) {
						t.Errorf("the verdict lacks %q\n%s", w, out)
					}
				}
			}
			// The restarts put sandboxd's settings back as they were.
			if got := string(mustRead(t, stand.envFile)); c.fault == "" && got != origEnv {
				t.Errorf("sandboxd's env file not restored:\n%s", got)
			}
			stand.mu.Lock()
			canaries := slices.Clone(stand.canaries)
			stand.mu.Unlock()
			// The guests opened E's box (twice at least: the create and a
			// start) and the swapped one.
			if c.fault == "" && len(canaries) < 3 {
				t.Errorf("the guests opened %d sealed envs, want 3 or more", len(canaries))
			}
			// No link, admin token, wrapped key, sealed env value or KMS
			// refusal message in the output or results.
			results, _ := os.ReadFile(filepath.Join(work, "results.jsonl"))
			for _, secret := range append(append([]string{"standin-link", pat, kmsDenyWords, "standin-probe-role"}, stand.keys...), canaries...) {
				if secret == "" {
					continue
				}
				if strings.Contains(string(out), secret) || bytes.Contains(results, []byte(secret)) {
					t.Errorf("%q reached the output or the results", secret[:min(len(secret), 12)])
				}
			}
		})
	}
}

// buildEnvboxSeal builds the kit's envbox-seal.go (its ignore tag keeps
// it out of the module's own builds; go build of the named file reads it).
func buildEnvboxSeal(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "envbox-seal")
	cmd := exec.Command("go", "build", "-o", bin, k8sFile(t, "m2", "envbox-seal.go"))
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build envbox-seal.go: %v\n%s", err, out)
	}
	return bin
}

// TestM2EnvboxSeal: the kit's seal tool seals the env on its stdin into a
// box pkg/envbox opens with the env key, for the image, owner, profile
// and command it is told; the env is in no argument and not in its
// output; and it refuses a public key that is not P-256 or an env that
// is not one JSON object, saying neither.
func TestM2EnvboxSeal(t *testing.T) {
	needTools(t, "go")
	seal := buildEnvboxSeal(t)
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	image := "sha256:" + strings.Repeat("ab", 32)
	argv := []string{"/bin/sh", "-c", "serve"}
	run := func(env string, args ...string) (string, string, error) {
		cmd := exec.Command(seal, args...)
		cmd.Stdin = strings.NewReader(env)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		return out.String(), errb.String(), err
	}
	command, _ := json.Marshal(argv)
	args := []string{"-public-key", base64.StdEncoding.EncodeToString(spki), "-key-arn", kmsDryEnvKeyARN, "-image", image, "-owner", "team:a",
		"-command", string(command)}
	out, stderr, err := run(`{"SPB_SEALED_ENV":"seal-canary-1"}`, args...)
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	if strings.Contains(out, "seal-canary-1") {
		t.Fatal("the box shows the env")
	}
	box, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		t.Fatal(err)
	}
	h, err := envbox.ParseHeader(box)
	if err != nil {
		t.Fatal(err)
	}
	if want := (envbox.Header{KeyARN: kmsDryEnvKeyARN, EphemeralKey: h.EphemeralKey, Image: image, Profile: "sealed", Owner: "team:a",
		Command: confidential.CommandText(argv)}); !reflect.DeepEqual(h, want) {
		t.Fatalf("header %+v, want %+v", h, want)
	}
	peer, err := envbox.ParsePublicKey(h.EphemeralKey)
	if err != nil {
		t.Fatal(err)
	}
	z, err := priv.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	if _, env, err := envbox.Open(box, z); err != nil || env["SPB_SEALED_ENV"] != "seal-canary-1" || len(env) != 1 {
		t.Fatalf("open: %v %v", env, err)
	}
	// No -command: the image's own program.
	out, _, err = run(`{"K":"v"}`, args[:len(args)-2]...)
	if err != nil {
		t.Fatal(err)
	}
	box, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if h, err := envbox.ParseHeader(box); err != nil || h.Command != confidential.CommandImage {
		t.Fatalf("no -command: %+v %v", h, err)
	}
	for _, c := range []struct {
		name, env string
		args      []string
	}{
		{"not one JSON object", `["seal-canary-2"]`, args},
		{"an RSA-sized key", `{"K":"seal-canary-2"}`, append([]string{"-public-key", "AAAA"}, args[2:]...)},
		{"a name AerolVM keeps", `{"SB_X":"seal-canary-2"}`, args},
	} {
		out, stderr, err := run(c.env, c.args...)
		if err == nil || out != "" || strings.Contains(stderr, "seal-canary-2") {
			t.Errorf("%s: err %v, out %q, stderr %q", c.name, err, out, stderr)
		}
	}
}

// TestM2SPBKMSNeedsBoto3: with an AEROL_PYTHON whose "-I" cannot import
// boto3 (a pip --user install, run m2-kms-1203a), the sandboxd-kms step
// stops with a clear message before any AWS call. The stand-in Python
// fails every call and the stand-in aws records them, so nothing here can
// reach AWS even if the check were gone.
func TestM2SPBKMSNeedsBoto3(t *testing.T) {
	bin := t.TempDir()
	pyCalls := filepath.Join(t.TempDir(), "python-calls")
	py := filepath.Join(bin, "nob3python")
	mustWrite(t, py, "#!/bin/sh\necho \"$*\" >> \""+pyCalls+"\"\nexit 1\n")
	if err := os.Chmod(py, 0o755); err != nil {
		t.Fatal(err)
	}
	out, code, calls := m2RunAt(t, k8sFile(t, "m2", "spb.sh"), []string{"AEROL_PYTHON=" + py, "M2_SPB_GUEST_DIR=" + t.TempDir(),
		"M2_SPB_STEPS=sandboxd-kms"}, "--i-have-owner-approval", "--run", "m2t-noboto3")
	if code != 2 || !strings.Contains(out, "sandboxd-kms needs boto3") || !strings.Contains(out, "AEROL_PYTHON") {
		t.Fatalf("exit %d, want 2 and a clear message\n%s", code, out)
	}
	if calls != "" {
		t.Errorf("aws called: %q", calls)
	}
	if got := strings.TrimSpace(string(mustRead(t, pyCalls))); got != "-I -c import boto3" {
		t.Errorf("python ran %q, want only the boto3 check", got)
	}
}

// TestM2KMSKitCompiles: the KMS steps' kit files (spb_move.py and
// spb_ecdh.py too) are valid Python (compiled in memory, no .pyc written).
func TestM2KMSKitCompiles(t *testing.T) {
	needTools(t, "python3")
	out, err := exec.Command("python3", "-I", "-B", "-c", "import sys; [compile(open(f).read(), f, 'exec') for f in sys.argv[1:]]",
		k8sFile(t, "m2", "spb_kms.py"), k8sFile(t, "m2", "spb_kms_aws.py"), k8sFile(t, "m2", "spb.py"),
		k8sFile(t, "m2", "spb_move.py"), k8sFile(t, "m2", "spb_ecdh.py")).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

package safety

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// oidcRootHarness runs k8s/m2/oidc_root.py against a fake boto3. Its S3
// refuses a conditional write of a key it holds (412), as S3 does. Its STS
// checks a token as AWS STS does for a provider it trusts: the signature
// against the JWKS the run put at the issuer (openssl), and the issuer,
// audience and subject against the role's trust policy. So a token the
// real STS would refuse for its shape fails here first, before a paid run.
const oidcRootHarness = `
import base64, datetime, json, os, runpy, signal, subprocess, sys, tempfile, time, types
script, case, work = sys.argv[1], sys.argv[2], sys.argv[3]
args = sys.argv[4:]
calls = []
ACCT = "acct-fake"
RUN = "m2t-oidc"
BUCKET = "aerol-itest-issuer-" + RUN
other = case == "down-other-run"
present = set()
if case in ("down-present", "down-other-run", "down-role-stuck"):
    present = {"bucket", "role", "provider"}
elif case.startswith("down-untagged"):
    present = {"bucket"}
objects = {}
state = {"trust": None, "tagged": case in ("down-present", "down-other-run", "down-role-stuck"),
         "made": time.time() - (3 * 86400 if case == "down-untagged-old" else 3600)}

class Err(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.response = {"Error": {"Code": code, "Message": code + " (fake)"}}

def tagsv():
    return [{"Key": "owner", "Value": "aerolvm-p6i1"}, {"Key": "aerol:run", "Value": "other-run" if other else RUN}]

def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def der(tag, body):
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body

def der_int(b):
    return der(0x02, (b"\0" + b) if b[0] & 0x80 else b)

def public_pem(jwk):
    rsa = der(0x30, der_int(b64d(jwk["n"])) + der_int(b64d(jwk["e"])))
    alg = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    spki = der(0x30, alg + der(0x03, b"\0" + rsa))
    return "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki).decode() + "-----END PUBLIC KEY-----\n"

def sts_check(kw):
    """AWS STS's checks, as far as this run can need them."""
    if case == "interrupt":
        raise KeyboardInterrupt()
    if case == "sigterm":
        os.kill(os.getpid(), signal.SIGTERM)
    if case == "sts-refused":
        raise Err("InvalidIdentityToken")
    if case == "control-taken" and kw["RoleSessionName"] == "control-other-key":
        return {"AssumedRoleUser": {"Arn": "arn:aws:sts::%s:assumed-role/r/control-other-key" % ACCT},
                "Credentials": {"AccessKeyId": "AKIAFAKE", "SecretAccessKey": "fake-secret-never-printed", "SessionToken": "fake-session"}}
    head_b, claims_b, sig_b = kw["WebIdentityToken"].split(".")
    head, claims = json.loads(b64d(head_b)), json.loads(b64d(claims_b))
    host = BUCKET + ".s3.us-east-1.amazonaws.com"
    jwks = json.loads(objects.get(".well-known/jwks.json", '{"keys":[]}'))
    keys = [k for k in jwks["keys"] if k.get("kid") == head.get("kid")]
    if head.get("alg") != "RS256" or not keys or claims.get("iss") != "https://" + host:
        raise Err("InvalidIdentityToken")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "pub.pem"), "w") as f:
            f.write(public_pem(keys[0]))
        with open(os.path.join(d, "sig"), "wb") as f:
            f.write(b64d(sig_b))
        ok = subprocess.run(["openssl", "dgst", "-sha256", "-verify", os.path.join(d, "pub.pem"), "-signature",
                             os.path.join(d, "sig")], input=(head_b + "." + claims_b).encode(), capture_output=True).returncode == 0
    now = time.time()
    if not ok or not claims["nbf"] <= now < claims["exp"]:
        raise Err("InvalidIdentityToken")
    cond = state["trust"]["Statement"][0]["Condition"]["StringEquals"]
    if cond.get(host + ":aud") != claims.get("aud") or cond.get(host + ":sub") != claims.get("sub"):
        raise Err("InvalidIdentityToken")
    return {"AssumedRoleUser": {"Arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (ACCT, kw["RoleArn"].split("/")[-1], kw["RoleSessionName"])},
            "Credentials": {"AccessKeyId": "AKIAFAKE", "SecretAccessKey": "fake-secret-never-printed", "SessionToken": "fake-session"}}

def handle(svc, op, kw):
    if (svc, op) == ("sts", "get_caller_identity"):
        # An operator in a role session: S3 matches the role (with its
        # path), which the session ARN does not name.
        return {"Account": ACCT, "Arn": "arn:aws:sts::%s:assumed-role/ops-admin/laptop" % ACCT}
    if (svc, op) == ("iam", "get_role") and kw["RoleName"] == "ops-admin":
        return {"Role": {"Arn": "arn:aws:iam::%s:role/ops/ops-admin" % ACCT}}
    if (svc, op) == ("s3control", "get_public_access_block"):
        if case == "account-block":
            return {"PublicAccessBlockConfiguration": {"BlockPublicPolicy": True, "RestrictPublicBuckets": True}}
        raise Err("NoSuchPublicAccessBlockConfiguration")
    if (svc, op) == ("sts", "assume_role_with_web_identity"):
        return sts_check(kw)
    if svc == "s3":
        if op == "create_bucket":
            present.add("bucket")
            state["made"] = time.time()
            return {}
        if op == "list_buckets":
            made = datetime.datetime.fromtimestamp(state["made"], datetime.timezone.utc)
            return {"Buckets": [{"Name": BUCKET, "CreationDate": made}] if "bucket" in present and BUCKET.startswith(kw.get("Prefix", "")) else []}
        if "bucket" not in present:
            raise Err("404" if op == "head_bucket" else "NoSuchBucket")
        if op == "put_bucket_tagging":
            if case == "crash-before-tag":
                raise Err("AccessDenied")
            state["tagged"] = True
        if op == "get_bucket_tagging":
            if not state["tagged"]:
                raise Err("NoSuchTagSet")
            return {"TagSet": tagsv()}
        if op == "put_bucket_policy" and case == "crash":
            raise Err("AccessDenied")
        if op == "put_object":
            if kw.get("IfNoneMatch") == "*" and kw["Key"] in objects and case != "overwrite-taken":
                raise Err("PreconditionFailed")
            objects[kw["Key"]] = kw["Body"]
        if op == "delete_object":
            objects.pop(kw["Key"], None)
        if op == "delete_bucket":
            if objects:
                raise Err("BucketNotEmpty")
            present.discard("bucket")
        return {}
    if svc == "iam":
        if op == "create_open_id_connect_provider":
            # IAM reads the issuer as it makes the provider.
            if ".well-known/openid-configuration" not in objects:
                raise Err("InvalidInput")
            if case == "provider-refused" and not json.loads(objects.get(".well-known/jwks.json", "{}")).get("keys"):
                raise Err("InvalidInput")
            present.add("provider")
            return {"OpenIDConnectProviderArn": "arn:aws:iam::%s:oidc-provider/%s" % (ACCT, kw["Url"][len("https://"):])}
        if op in ("get_open_id_connect_provider", "delete_open_id_connect_provider"):
            if "provider" not in present:
                raise Err("NoSuchEntity")
            if op == "delete_open_id_connect_provider":
                present.discard("provider")
                return {}
            return {"Url": kw["OpenIDConnectProviderArn"].split("oidc-provider/", 1)[1], "Tags": tagsv()}
        if op == "create_role":
            state["trust"] = json.loads(kw["AssumeRolePolicyDocument"])
            present.add("role")
            return {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (ACCT, kw["RoleName"])}}
        if "role" not in present:
            raise Err("NoSuchEntity")
        if op == "get_role":
            return {"Role": {"Tags": tagsv()}}
        if op == "delete_role":
            if case == "down-role-stuck":
                raise Err("DeleteConflict")
            present.discard("role")
        return {}
    raise Err("Unexpected:%s.%s" % (svc, op))

class Client:
    def __init__(self, svc):
        self.svc = svc
    def __getattr__(self, op):
        def call(**kw):
            calls.append([self.svc, op, kw])
            return handle(self.svc, op, kw)
        return call

boto3 = types.ModuleType("boto3")
boto3.client = lambda svc, **kw: Client(svc)
botocore = types.ModuleType("botocore")
botocore.UNSIGNED = object()
config = types.ModuleType("botocore.config")
config.Config = lambda **kw: None
botocore.config = config
sys.modules.update({"boto3": boto3, "botocore": botocore, "botocore.config": config})
time.sleep = lambda s: None
sys.argv = [script] + args
code = 0
try:
    runpy.run_path(script, run_name="__main__")
except SystemExit as e:
    code = e.code or 0
left = sorted(present)
with open(os.path.join(work, "calls.json"), "w") as f:
    json.dump({"code": code, "calls": calls, "left": left}, f, default=str)
`

func runOIDCRoot(t *testing.T, harnessCase string, args ...string) (string, int, [][]any, []string) {
	t.Helper()
	work := t.TempDir()
	script := filepath.Join(t.TempDir(), "harness.py")
	mustWrite(t, script, oidcRootHarness)
	cmd := exec.Command("python3", append([]string{"-I", "-B", script, k8sFile(t, "m2", "oidc_root.py"), harnessCase, work}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, out)
	}
	var got struct {
		Code  int      `json:"code"`
		Calls [][]any  `json:"calls"`
		Left  []string `json:"left"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(work, "calls.json")), &got); err != nil {
		t.Fatalf("calls.json: %v\n%s", err, out)
	}
	return string(out), got.Code, got.Calls, got.Left
}

// jwtRE matches a JWT's first two parts: base64url JSON starts "eyJ".
var jwtRE = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ`)

// The lab check behind the stack's sandbox issuer makes no machine, and
// each piece goes on every exit. Its dry run prints every call, in the
// stack's order: the bucket with the stack's own policy, the two seeded
// documents (If-None-Match), the provider with no thumbprint, and then the
// gateways' JWKS.
func TestM2OIDCRootDryRun(t *testing.T) {
	cmd := exec.Command("python3", "-I", "-B", k8sFile(t, "m2", "oidc_root.py"), "--dry-run", "run", "--run", "m2t-oidc", "--region", "us-east-1")
	raw, err := cmd.CombinedOutput()
	out := string(raw)
	if err != nil || !strings.Contains(out, "RESULT PASS") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	calls := dryCalls(t, out)
	var ops []string
	for _, c := range calls {
		ops = append(ops, c.op)
	}
	const bucket = "aerol-itest-issuer-m2t-oidc"
	issuer := "https://" + bucket + ".s3.us-east-1.amazonaws.com"

	// The bucket policy is the stack's IssuerBucketPolicy, for this bucket,
	// with the run's own principal (a user in a dry run) as the one writer
	// and the one deleter, in place of the stack's two writer roles and its
	// installer's role.
	_, pol := findCall(t, calls, "s3.put_bucket_policy")
	got := jsonField(t, pol, "Policy")
	writer := ""
	if st := asList(got["Statement"]); len(st) == 5 {
		cond, _ := st[3].(map[string]any)["Condition"].(map[string]any)
		arns, _ := cond["ArnNotEquals"].(map[string]any)
		if w := strs(arns["aws:PrincipalArn"]); len(w) == 1 {
			writer = w[0]
		}
	}
	if !strings.HasPrefix(writer, "arn:aws:iam::") || !strings.HasSuffix(writer, ":user/dry-run") {
		t.Fatalf("the kit's writers' statement names %q, want the dry run's caller alone", writer)
	}
	stackPol, err := json.Marshal(subJSON(t, node(eksStack(t), "Resources", "IssuerBucketPolicy", "Properties", "PolicyDocument")))
	if err != nil {
		t.Fatal(err)
	}
	const stackWriters, stackDeleters = `["${IssuerWriterRole.Arn}","${IssuerSeedRole.Arn}"]`, `["${InstallerRole.Arn}"]`
	for _, roles := range []string{stackWriters, stackDeleters} {
		if n := strings.Count(string(stackPol), roles); n != 1 {
			t.Fatalf("the stack's bucket policy names %s %d times, want once", roles, n)
		}
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(strings.NewReplacer("${AWS::Partition}", "aws", "${IssuerBucket}", bucket,
		stackWriters, `["`+writer+`"]`, stackDeleters, `["`+writer+`"]`).Replace(string(stackPol))), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the kit's bucket policy is not the stack's:\n got %v\nwant %v", got, want)
	}
	// down may run as another principal than run's: the policy goes before
	// the documents.
	if p, d := slices.Index(ops, "s3.delete_bucket_policy"), slices.Index(ops, "s3.delete_object"); p < 0 || d < 0 || p > d {
		t.Errorf("the bucket policy is deleted at call %d and the first document at %d; want the policy first", p, d)
	}

	// The seed, as IssuerSeed writes it; then the provider; then the
	// gateways' JWKS.
	disc, err := cloudidentity.Discovery(issuer)
	if err != nil {
		t.Fatal(err)
	}
	var puts []dryCall
	for _, c := range calls {
		if c.op == "s3.put_object" {
			puts = append(puts, c)
		}
	}
	if len(puts) != 4 {
		t.Fatalf("%d documents written, want the seed's two, a second conditional one and the gateways' JWKS", len(puts))
	}
	for i, w := range []struct{ key, body, cache, ifNoneMatch string }{
		{".well-known/openid-configuration", string(disc), "max-age=300", "*"},
		{".well-known/jwks.json", `{"keys":[]}`, "no-store", "*"},
		{".well-known/jwks.json", `{"keys":[]}`, "no-store", "*"},
	} {
		a := puts[i].args
		if a["Key"] != w.key || a["Body"] != w.body || a["CacheControl"] != w.cache || a["IfNoneMatch"] != w.ifNoneMatch || a["ContentType"] != "application/json" {
			t.Errorf("write %d is %v, want %s with %q, %s, If-None-Match %s", i, a, w.key, w.body, w.cache, w.ifNoneMatch)
		}
	}
	if a := puts[3].args; a["Key"] != ".well-known/jwks.json" || a["IfNoneMatch"] != nil || !strings.Contains(a["Body"].(string), `"kty":"RSA"`) {
		t.Errorf("the gateways' write is %v, want the run's key over the seed's JWKS", a)
	}
	at, prov := findCall(t, calls, "iam.create_open_id_connect_provider")
	if _, ok := prov["ThumbprintList"]; ok {
		t.Errorf("the provider is made with a thumbprint (%v); the stack makes it with none", prov["ThumbprintList"])
	}
	if ids, _ := prov["ClientIDList"].([]any); prov["Url"] != issuer || len(ids) != 1 || ids[0] != "sts.amazonaws.com" {
		t.Errorf("the provider is %v", prov)
	}
	if n := strings.Count(strings.Join(ops, " "), "iam.create_open_id_connect_provider"); n != 1 {
		t.Errorf("%d providers made, want 1", n)
	}
	var putAt []int
	for i, op := range ops {
		if op == "s3.put_object" {
			putAt = append(putAt, i)
		}
	}
	if at < putAt[1] || at > putAt[3] {
		t.Errorf("the provider is made at call %d, the seed at %v and the gateways' JWKS at %d: the stack makes it after the seed, before the gateways write",
			at, putAt[:2], putAt[3])
	}

	_, role := findCall(t, calls, "iam.create_role")
	trust := jsonField(t, role, "AssumeRolePolicyDocument")
	st := trust["Statement"].([]any)[0].(map[string]any)
	cond, _ := json.Marshal(st["Condition"])
	for _, w := range []string{`"` + bucket + `.s3.us-east-1.amazonaws.com:aud":"sts.amazonaws.com"`, `.amazonaws.com:sub":"operator:role:oidc-root"`} {
		if !strings.Contains(string(cond), w) {
			t.Errorf("trust condition %s lacks %s", cond, w)
		}
	}
	if _, ok := st["Principal"].(map[string]any)["Federated"]; !ok || st["Action"] != "sts:AssumeRoleWithWebIdentity" {
		t.Errorf("trust statement %v", st)
	}
	for _, op := range []string{"iam.put_role_policy", "iam.attach_role_policy"} {
		if slices.Contains(ops, op) {
			t.Errorf("the role gets rights (%s)", op)
		}
	}
	if n := strings.Count(out, `"WebIdentityToken": "<token>"`); n != 3 {
		t.Errorf("%d STS calls print the token as <token>, want 3", n)
	}
	if jwtRE.MatchString(out) {
		t.Error("a token is printed")
	}
	// The bucket goes last, after the role and the provider that trust its
	// name.
	if last := ops[len(ops)-1]; last != "s3.delete_bucket" {
		t.Errorf("the last call is %s, want s3.delete_bucket", last)
	}
	for _, op := range []string{"iam.delete_role", "iam.delete_open_id_connect_provider"} {
		if i := slices.Index(ops, op); i < 0 || i > slices.Index(ops, "s3.delete_bucket") {
			t.Errorf("%s is not before the bucket's delete", op)
		}
	}

	bad := exec.Command("python3", "-I", "-B", k8sFile(t, "m2", "oidc_root.py"), "--dry-run", "run", "--run", "Bad_Run", "--region", "us-east-1")
	if raw, err := bad.CombinedOutput(); err == nil || strings.Contains(string(raw), "dry-run: ") {
		t.Errorf("a bad --run: %v\n%s", err, raw)
	}
}

func TestM2OIDCRootFakeAWS(t *testing.T) {
	run := []string{"run", "--run", "m2t-oidc", "--region", "us-east-1"}
	down := []string{"down", "--run", "m2t-oidc", "--region", "us-east-1"}
	const kept = "LEFT bucket aerol-itest-issuer-m2t-oidc (kept: a role or a provider that trusts its name is still there)"
	for _, c := range []struct {
		name, harness string
		args          []string
		code          int
		want          []string
		left          []string
	}{
		{name: "every check passes", harness: "pass", args: run,
			want: []string{"RESULT PASS", "CALLS: iam 9, s3 14, s3control 1, sts 4 (only the S3 requests are billed)",
				"seed: the two documents went up with If-None-Match",
				"no-overwrite: S3 refused a second conditional write: PreconditionFailed",
				"provider: IAM made the issuer's provider with no thumbprint, the JWKS holding no key",
				"sts: STS took the token: assumed-role aerol-itest-oidc-m2t-oidc/oidc-root-m2t-oidc",
				"control other-key: refused: InvalidIdentityToken", "control other-audience: refused: InvalidIdentityToken"}},
		// The stack's order would not work: it would need the gateways'
		// key before the provider.
		{name: "IAM refuses a JWKS with no key", harness: "provider-refused", args: run, code: 1,
			want: []string{"provider: IAM refused the provider: InvalidInput", "RESULT FAIL"}},
		{name: "S3 takes a second conditional write", harness: "overwrite-taken", args: run, code: 1,
			want: []string{"no-overwrite: S3 took a second conditional write of the JWKS", "RESULT FAIL"}},
		{name: "STS refuses the token", harness: "sts-refused", args: run, code: 1,
			want: []string{"sts: STS refused the token: InvalidIdentityToken", "RESULT FAIL"}},
		{name: "STS takes a token of another key", harness: "control-taken", args: run, code: 1,
			want: []string{"control other-key: STS took it", "RESULT FAIL"}},
		{name: "a failure part way", harness: "crash", args: run, code: 1,
			want: []string{"FAILED: AccessDenied", "RESULT FAIL"}},
		// The bucket is made but never tagged: down still knows it as the
		// run's by its name and its age.
		{name: "a failure before the bucket is tagged", harness: "crash-before-tag", args: run, code: 1,
			want: []string{"FAILED: AccessDenied", "bucket aerol-itest-issuer-m2t-oidc has no tags; it was made 0 minutes ago, so it is this run's", "RESULT FAIL"}},
		// A stop part way still removes the role and the provider, and AWS
		// is asked again for each.
		{name: "Ctrl-C part way", harness: "interrupt", args: run, code: 1,
			want: []string{"STOPPED: stopped (interrupt); removing what was made", "RESULT FAIL"}},
		{name: "a TERM part way", harness: "sigterm", args: run, code: 1,
			want: []string{"STOPPED: stopped (signal 15); removing what was made", "RESULT FAIL"}},
		{name: "an account that cannot hold a public issuer", harness: "account-block", args: run, code: 2},
		{name: "down removes the run's pieces", harness: "down-present", args: down},
		{name: "down leaves another run's pieces", harness: "down-other-run", args: down, code: 1,
			want: []string{"LEFT role aerol-itest-oidc-m2t-oidc (tagged for another run, left alone)", kept},
			left: []string{"bucket", "provider", "role"}},
		// A role IAM will not delete still trusts the bucket's name, so the
		// bucket stays: no one else can make a bucket of that name.
		{name: "down keeps the bucket while a role trusts it", harness: "down-role-stuck", args: down, code: 1,
			want: []string{"LEFT role aerol-itest-oidc-m2t-oidc: DeleteConflict", kept},
			left: []string{"bucket", "role"}},
		{name: "down removes an untagged bucket of the run made today", harness: "down-untagged-recent", args: down,
			want: []string{"has no tags; it was made 60 minutes ago, so it is this run's"}},
		{name: "down leaves an old untagged bucket", harness: "down-untagged-old", args: down, code: 1,
			want: []string{"LEFT bucket aerol-itest-issuer-m2t-oidc (no tags, and not made in the last 24 hours: left alone)"},
			left: []string{"bucket"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, code, calls, left := runOIDCRoot(t, c.harness, c.args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q\n%s", w, out)
				}
			}
			if !slices.Equal(left, c.left) && !(len(left) == 0 && len(c.left) == 0) {
				t.Errorf("left %v, want %v\n%s", left, c.left, out)
			}
			for _, secret := range []string{"fake-secret-never-printed", "fake-session", "AKIAFAKE", "acct-fake"} {
				if strings.Contains(out, secret) {
					t.Errorf("the output holds %q", secret)
				}
			}
			if jwtRE.MatchString(out) {
				t.Error("a token is printed")
			}
			ops := callOps(calls)
			if c.harness == "pass" {
				// The one writer and deleter is the operator's role, path and
				// all: S3 matches aws:PrincipalArn to it, not to the session.
				i := slices.Index(ops, "s3.put_bucket_policy")
				if i < 0 {
					t.Fatalf("no bucket policy: %v", ops)
				}
				kw, _ := calls[i][2].(map[string]any)
				pol := jsonField(t, kw, "Policy")
				st := asList(pol["Statement"])
				if len(st) != 5 {
					t.Fatalf("the bucket policy has %d statements, want 5: %v", len(st), pol)
				}
				for _, s := range st[3:] {
					if shownAny(s.(map[string]any)["Condition"]) != "map[ArnNotEquals:map[aws:PrincipalArn:[arn:aws:iam::acct-fake:role/ops/ops-admin]]]" {
						t.Errorf("the bucket policy's writers or deleters are %v, want the operator's role alone", s)
					}
				}
			}
			if c.harness == "account-block" {
				if slices.ContainsFunc(ops, func(op string) bool { return strings.Contains(op, "create") }) {
					t.Errorf("a blocked account still got %v", ops)
				}
				return
			}
			del := slices.Index(ops, "s3.delete_bucket")
			if slices.Contains(c.left, "bucket") {
				if del >= 0 {
					t.Errorf("the bucket was deleted, want it left: %v", ops)
				}
				return
			}
			if del < 0 {
				t.Fatalf("the bucket was never deleted: %v", ops)
			}
			// Before the bucket goes, AWS is asked again for the role and
			// the provider; after it, for the bucket.
			last := func(op string) int {
				for i := del - 1; i >= 0; i-- {
					if ops[i] == op {
						return i
					}
				}
				return -1
			}
			if last("iam.get_role") < 0 || last("iam.get_open_id_connect_provider") < 0 {
				t.Errorf("the bucket went before AWS was asked again for the role and the provider: %v", ops)
			}
			if !slices.Contains(ops[del+1:], "s3.head_bucket") {
				t.Errorf("after the bucket's delete, AWS is not asked for it again: %v", ops[del+1:])
			}
		})
	}
}

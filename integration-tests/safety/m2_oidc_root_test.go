package safety

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// oidcRootHarness runs k8s/m2/oidc_root.py against a fake boto3. Its STS
// checks a token as AWS STS does for a provider it trusts: the signature
// against the JWKS the run put at the issuer (openssl), and the issuer,
// audience and subject against the role's trust policy. So a token the
// real STS would refuse for its shape fails here first, before a paid run.
const oidcRootHarness = `
import base64, json, os, runpy, signal, subprocess, sys, tempfile, time, types
script, case, work = sys.argv[1], sys.argv[2], sys.argv[3]
args = sys.argv[4:]
calls = []
ACCT = "acct-fake"
RUN = "m2t-oidc"
other = case == "down-other-run"
present = {"bucket", "role", "provider"} if case.startswith("down-") else set()
objects = {}
state = {"trust": None, "thumbprints": {}}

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
    if case == "thumbprint-enforced":
        raise Err("InvalidIdentityToken")
    if case == "control-taken" and kw["RoleSessionName"] == "control-other-key":
        return {"AssumedRoleUser": {"Arn": "arn:aws:sts::%s:assumed-role/r/control-other-key" % ACCT},
                "Credentials": {"AccessKeyId": "AKIAFAKE", "SecretAccessKey": "fake-secret-never-printed", "SessionToken": "fake-session"}}
    head_b, claims_b, sig_b = kw["WebIdentityToken"].split(".")
    head, claims = json.loads(b64d(head_b)), json.loads(b64d(claims_b))
    host = "aerol-itest-issuer-%s.s3.us-east-1.amazonaws.com" % RUN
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
        return {"Account": ACCT}
    if (svc, op) == ("s3control", "get_public_access_block"):
        if case == "account-block":
            return {"PublicAccessBlockConfiguration": {"BlockPublicPolicy": True, "RestrictPublicBuckets": True}}
        raise Err("NoSuchPublicAccessBlockConfiguration")
    if (svc, op) == ("sts", "assume_role_with_web_identity"):
        return sts_check(kw)
    if svc == "s3":
        if op == "create_bucket":
            present.add("bucket")
            return {}
        if "bucket" not in present:
            raise Err("404" if op == "head_bucket" else "NoSuchBucket")
        if op == "get_bucket_tagging":
            return {"TagSet": tagsv()}
        if op == "put_bucket_policy" and case == "crash":
            raise Err("AccessDenied")
        if op == "put_object":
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
            if case == "early-refused" and ".well-known/openid-configuration" not in objects:
                raise Err("InvalidInput")
            if case == "unborn-refused" and kw["Url"].endswith(".invalid"):
                raise Err("InvalidInput")
            host = kw["Url"][len("https://"):]
            state["thumbprints"][host] = kw.get("ThumbprintList")
            present.add("provider:" + host)
            return {"OpenIDConnectProviderArn": "arn:aws:iam::%s:oidc-provider/%s" % (ACCT, host)}
        if op in ("get_open_id_connect_provider", "delete_open_id_connect_provider"):
            host = kw["OpenIDConnectProviderArn"].split("oidc-provider/", 1)[1]
            if "provider:" + host not in present and not ("provider" in present and ".s3." in host):
                raise Err("NoSuchEntity")
            if op == "delete_open_id_connect_provider":
                present.discard("provider:" + host)
                present.discard("provider")
                return {}
            return {"Url": host, "ThumbprintList": state["thumbprints"].get(host, ["0" * 40]), "Tags": tagsv()}
        if op == "create_role":
            state["trust"] = json.loads(kw["AssumeRolePolicyDocument"])
            present.add("role")
            return {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (ACCT, kw["RoleName"])}}
        if "role" not in present:
            raise Err("NoSuchEntity")
        if op == "get_role":
            return {"Role": {"Tags": tagsv()}}
        if op == "delete_role":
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

// The lab check behind the stack's sandbox issuer provider (P6i1 PR 3)
// makes no machine, and each piece goes on every exit. Its dry run prints
// every call, and the order of the claim it checks: the issuer's provider
// is made, with a placeholder thumbprint, before the issuer serves a
// document.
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
	issuer := "https://aerol-itest-issuer-m2t-oidc.s3.us-east-1.amazonaws.com"
	firstPut := slices.Index(ops, "s3.put_object")
	providers := 0
	for i, c := range calls {
		if c.op != "iam.create_open_id_connect_provider" {
			continue
		}
		providers++
		tp, _ := c.args["ThumbprintList"].([]any)
		if len(tp) != 1 || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(tp[0].(string)) {
			t.Errorf("provider %v: ThumbprintList %v, want one placeholder of 40 hex digits", c.args["Url"], tp)
		}
		if ids, _ := c.args["ClientIDList"].([]any); len(ids) != 1 || ids[0] != "sts.amazonaws.com" {
			t.Errorf("provider %v: ClientIDList %v", c.args["Url"], ids)
		}
		if c.args["Url"] == issuer && (firstPut < 0 || i > firstPut) {
			t.Errorf("the issuer's provider is made at call %d, after the first document (call %d)", i, firstPut)
		}
	}
	if providers != 2 {
		t.Errorf("%d providers made, want 2 (the unborn host's and the issuer's)", providers)
	}
	_, role := findCall(t, calls, "iam.create_role")
	trust := jsonField(t, role, "AssumeRolePolicyDocument")
	st := trust["Statement"].([]any)[0].(map[string]any)
	cond, _ := json.Marshal(st["Condition"])
	for _, w := range []string{`"aerol-itest-issuer-m2t-oidc.s3.us-east-1.amazonaws.com:aud":"sts.amazonaws.com"`, `.amazonaws.com:sub":"operator:role:oidc-root"`} {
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
	// The bucket goes last, after the role that trusts its name.
	if last := ops[len(ops)-1]; last != "s3.delete_bucket" {
		t.Errorf("the last call is %s, want s3.delete_bucket", last)
	}
	if slices.Index(ops, "iam.delete_role") > slices.Index(ops, "s3.delete_bucket") {
		t.Error("the bucket goes before the role that trusts it")
	}

	bad := exec.Command("python3", "-I", "-B", k8sFile(t, "m2", "oidc_root.py"), "--dry-run", "run", "--run", "Bad_Run", "--region", "us-east-1")
	if raw, err := bad.CombinedOutput(); err == nil || strings.Contains(string(raw), "dry-run: ") {
		t.Errorf("a bad --run: %v\n%s", err, raw)
	}
}

func TestM2OIDCRootFakeAWS(t *testing.T) {
	run := []string{"run", "--run", "m2t-oidc", "--region", "us-east-1"}
	for _, c := range []struct {
		name, harness string
		args          []string
		code          int
		want          []string
		left          []string
	}{
		{name: "every check passes", harness: "pass", args: run,
			want: []string{"RESULT PASS", "CALLS: iam 13, s3 11, s3control 1, sts 4 (only the S3 requests are billed)",
				"unborn: IAM made the provider", "early: IAM made the issuer's provider before",
				"sts: STS took the token: assumed-role aerol-itest-oidc-m2t-oidc/oidc-root-m2t-oidc",
				"thumbprint: the provider's thumbprint list is still the placeholder",
				"control other-key: refused: InvalidIdentityToken", "control other-audience: refused: InvalidIdentityToken"}},
		{name: "IAM reads the issuer at create time", harness: "early-refused", args: run, code: 1,
			want: []string{"early: IAM refused before the documents: InvalidInput", "sts: STS took the token", "RESULT FAIL"}},
		{name: "IAM refuses a host that does not resolve", harness: "unborn-refused", args: run, code: 1,
			want: []string{"unborn: IAM refused: InvalidInput", "RESULT FAIL"}},
		{name: "STS holds to the thumbprint", harness: "thumbprint-enforced", args: run, code: 1,
			want: []string{"sts: STS refused the token: InvalidIdentityToken", "RESULT FAIL"}},
		{name: "STS takes a token of another key", harness: "control-taken", args: run, code: 1,
			want: []string{"control other-key: STS took it", "RESULT FAIL"}},
		{name: "a failure part way", harness: "crash", args: run, code: 1,
			want: []string{"FAILED: AccessDenied", "RESULT FAIL"}},
		// A stop part way still removes the role and both providers, and
		// AWS is asked again for each.
		{name: "Ctrl-C part way", harness: "interrupt", args: run, code: 1,
			want: []string{"STOPPED: stopped (interrupt); removing what was made", "RESULT FAIL"}},
		{name: "a TERM part way", harness: "sigterm", args: run, code: 1,
			want: []string{"STOPPED: stopped (signal 15); removing what was made", "RESULT FAIL"}},
		{name: "an account that cannot hold a public issuer", harness: "account-block", args: run, code: 2},
		{name: "down removes the run's pieces", harness: "down-present", args: []string{"down", "--run", "m2t-oidc", "--region", "us-east-1"}},
		{name: "down leaves another run's pieces", harness: "down-other-run", args: []string{"down", "--run", "m2t-oidc", "--region", "us-east-1"},
			code: 1, want: []string{"LEFT role aerol-itest-oidc-m2t-oidc (tagged for another run, left alone)"},
			left: []string{"bucket", "provider", "role"}},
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
			if c.harness == "account-block" && slices.ContainsFunc(ops, func(op string) bool { return strings.Contains(op, "create") }) {
				t.Errorf("a blocked account still got %v", ops)
			}
			if c.args[0] == "run" && c.harness != "account-block" {
				// After its last delete, the run asks AWS again for every
				// piece it may have made, the unborn provider too.
				end := slices.Index(ops, "s3.delete_bucket")
				if end < 0 {
					t.Fatalf("the bucket was never deleted: %v", ops)
				}
				var after []string
				for _, call := range calls[end+1:] {
					op := fmt.Sprint(call[0], ".", call[1])
					if kw, ok := call[2].(map[string]any); ok {
						if arn, ok := kw["OpenIDConnectProviderArn"].(string); ok {
							op += " " + arn[strings.LastIndex(arn, "/")+1:]
						}
					}
					after = append(after, op)
				}
				for _, w := range []string{"iam.get_role", "s3.head_bucket",
					"iam.get_open_id_connect_provider aerol-itest-issuer-m2t-oidc.s3.us-east-1.amazonaws.com",
					"iam.get_open_id_connect_provider aerol-itest-unborn-m2t-oidc.invalid"} {
					if !slices.Contains(after, w) {
						t.Errorf("after the deletes, AWS is not asked %q: %v", w, after)
					}
				}
			}
		})
	}
}

package safety

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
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
)

// The Nitro live check's kms-ecdh-spike step (k8s/m2 spb_ecdh.py, its tool
// kms-ecdh-spike.go and init spb-ecdh-init.sh, and spb_kms_aws.py --keys
// ecdh-spike for its AWS pieces): the sealed env spike, M3 PR 0. These
// tests keep, off the machine and with no AWS call: the AWS script makes
// the two spike keys with exact policies (PCR16 pinned, no attestation
// denied, no wildcard Allow) and removes both; spb.sh makes and removes
// them around the machine and ships the tool and its init, and refuses the
// step together with sandboxd-kms; the leak check lists a key pending
// deletion as expected; the step's verdict passes only when each check
// holds; and the tool, built the way spb-setup.sh builds it, passes its own
// tests, signs a token cloudidentity verifies as sandboxd's shape, and
// computes the SDK's Z.

const ecdhRun = "m2t-ecdh"

func spikePCR16(run string) string {
	return confidential.MeasuredPCRHex("aerolvm-spike/1 kms-ecdh run=" + run)
}

func spikeKeyPolicy(roleARN, pcr16, action string, cond map[string]any) map[string]any {
	deny := func(sid string, c map[string]any) map[string]any {
		return map[string]any{"Sid": sid, "Effect": "Deny", "Principal": "*",
			"Action":   []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"},
			"Resource": "*", "Condition": c}
	}
	return map[string]any{"Version": "2012-10-17", "Statement": []any{
		map[string]any{"Sid": "AccountRootAdmin", "Effect": "Allow", "Principal": map[string]any{"AWS": "arn:aws:iam::" + kmsDryAccount + ":root"},
			"Action": "kms:*", "Resource": "*"},
		map[string]any{"Sid": "AttestedSpikeGuest", "Effect": "Allow", "Principal": map[string]any{"AWS": roleARN},
			"Action": action, "Resource": "*",
			"Condition": map[string]any{"StringEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR16": pcr16}, "StringEquals": cond}},
		deny("NoKeyMaterialWithoutAttestation", map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR0": "true"}}),
		deny("NoKeyMaterialForAnotherGuest", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR16": pcr16}}),
	}}
}

// checkECDHUpCalls checks a dry run of up --keys ecdh-spike: the issuer,
// provider and role as for the disk key, then the two spike keys, their
// policies, the public key and the RSA ciphertext, and no disk key.
func checkECDHUpCalls(t *testing.T, out, run string) {
	t.Helper()
	calls := dryCalls(t, out)
	roleARN := "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-" + run
	var ops []string
	var keys, policies []map[string]any
	for _, c := range calls {
		ops = append(ops, c.op)
		switch c.op {
		case "kms.create_key":
			keys = append(keys, c.args)
		case "kms.put_key_policy":
			if c.args["KeyId"] != kmsDryKeyARN || c.args["PolicyName"] != "default" {
				t.Errorf("put_key_policy on %v %v", c.args["KeyId"], c.args["PolicyName"])
			}
			policies = append(policies, jsonField(t, c.args, "Policy"))
		}
	}
	kmsOps := regexp.MustCompile(`kms\.[a-z_]+`)
	got := strings.Join(kmsOps.FindAllString(strings.Join(ops, " "), -1), " ")
	if i := strings.Index(got, "kms.encrypt"); i >= 0 {
		// spb.sh's dry run goes on to the down calls; its test checks those.
		got = got[:i+len("kms.encrypt")]
	}
	want := "kms.describe_key kms.create_key kms.create_alias kms.put_key_policy kms.get_public_key " +
		"kms.describe_key kms.create_key kms.create_alias kms.put_key_policy kms.encrypt"
	if got != want {
		t.Errorf("KMS calls\n%s\nwant\n%s", got, want)
	}
	if _, i := findCall(t, calls, "iam.create_role"); i == nil {
		t.Error("no role")
	}
	tags := []any{map[string]any{"TagKey": "owner", "TagValue": "aerolvm-spike"}, map[string]any{"TagKey": "aerol:run", "TagValue": run},
		map[string]any{"TagKey": "itest", "TagValue": "true"}}
	for i, w := range []struct{ usage, spec string }{{"KEY_AGREEMENT", "ECC_NIST_P256"}, {"ENCRYPT_DECRYPT", "RSA_3072"}} {
		if i >= len(keys) {
			t.Fatalf("keys made: %v", keys)
		}
		if keys[i]["KeyUsage"] != w.usage || keys[i]["KeySpec"] != w.spec || !reflect.DeepEqual(keys[i]["Tags"], tags) {
			t.Errorf("key %d: %v, want %s %s tagged for the run", i, keys[i], w.usage, w.spec)
		}
	}
	var aliases []string
	for _, c := range calls {
		if c.op == "kms.create_alias" {
			aliases = append(aliases, c.args["AliasName"].(string))
		}
	}
	if !reflect.DeepEqual(aliases, []string{"alias/aerol-itest-ecdh-" + run, "alias/aerol-itest-rsa-" + run}) {
		t.Errorf("aliases %v", aliases)
	}
	pcr16 := spikePCR16(run)
	for i, w := range []map[string]any{
		spikeKeyPolicy(roleARN, pcr16, "kms:DeriveSharedSecret", map[string]any{"kms:KeyAgreementAlgorithm": "ECDH"}),
		spikeKeyPolicy(roleARN, pcr16, "kms:Decrypt", map[string]any{"kms:EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}),
	} {
		if i >= len(policies) || !reflect.DeepEqual(policies[i], w) {
			g, _ := json.MarshalIndent(policies, "", " ")
			x, _ := json.MarshalIndent(w, "", " ")
			t.Errorf("key policy %d\n%s\nwant\n%s", i, g, x)
			continue
		}
		for _, p := range principals(policies[i], "Allow") {
			if strings.Contains(p, "*") {
				t.Errorf("policy %d allows a wildcard principal %q", i, p)
			}
		}
	}
	if _, a := findCall(t, calls, "kms.encrypt"); !reflect.DeepEqual(a, map[string]any{"KeyId": kmsDryKeyARN, "Plaintext": "<32 bytes>",
		"EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}) {
		t.Errorf("encrypt %v (want the RSA key, OAEP SHA-256, 32 bytes never printed)", a)
	}
	if _, a := findCall(t, calls, "kms.get_public_key"); a["KeyId"] != kmsDryKeyARN {
		t.Errorf("get_public_key %v", a)
	}
	if strings.Contains(out, "SYMMETRIC_DEFAULT") || strings.Contains(out, "X-Amz-Signature") {
		t.Errorf("a disk key, or a PUT link printed\n%s", out)
	}
	if !strings.Contains(out, "COST kms: 2 KMS keys at about $1 a month each") || !strings.Contains(out, "$0.50") {
		t.Errorf("no cost line for two keys\n%s", out)
	}
}

func readEnvFile(t *testing.T, path string) map[string]string {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("%s mode %v, want 0600", path, st.Mode().Perm())
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(mustRead(t, path)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = v
		}
	}
	return env
}

func checkECDHEnv(t *testing.T, path, run string) {
	t.Helper()
	env := readEnvFile(t, path)
	want := map[string]string{"ECDH_KEY_ARN": kmsDryKeyARN, "RSA_KEY_ARN": kmsDryKeyARN,
		"ECDH_PUBLIC_KEY": base64.StdEncoding.EncodeToString([]byte("dry-run public key")),
		"RSA_CIPHERTEXT":  base64.StdEncoding.EncodeToString([]byte("dry-run ciphertext")),
		"ROLE_ARN":        "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-" + run,
		"ISSUER":          "https://aerol-itest-issuer-" + run + ".s3.us-east-1.amazonaws.com", "REGION": "us-east-1",
		"PCR16_TEXT": "aerolvm-spike/1 kms-ecdh run=" + run, "PCR16": spikePCR16(run)}
	for name, v := range want {
		if env[name] != v {
			t.Errorf("kms.env %s=%q, want %q", name, env[name], v)
		}
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(env["RSA_PLAINTEXT_SHA256"]) {
		t.Errorf("RSA_PLAINTEXT_SHA256=%q", env["RSA_PLAINTEXT_SHA256"])
	}
	for _, name := range []string{"PUT_DISCOVERY", "PUT_JWKS"} {
		if !strings.HasPrefix(env[name], "https://") {
			t.Errorf("kms.env %s=%q, want a link", name, env[name])
		}
	}
	if _, ok := env["KEY_ARN"]; ok {
		t.Error("kms.env names a disk key")
	}
}

// TestM2ECDHAWSDryRunUp: up --keys ecdh-spike's dry run imports no boto3,
// prints every call with the exact policies, and writes kms.env.
func TestM2ECDHAWSDryRunUp(t *testing.T) {
	needTools(t, "python3")
	pcrs, _ := kmsPCRsFixture(t)
	envPath := filepath.Join(t.TempDir(), "kms", "kms.env")
	out, code, _ := runKMSAWS(t, "dry", "--dry-run", "up", "--run", ecdhRun, "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath,
		"--keys", "ecdh-spike")
	if code != 0 {
		t.Fatalf("up --dry-run: exit %d\n%s", code, out)
	}
	checkECDHUpCalls(t, out, ecdhRun)
	checkECDHEnv(t, envPath, ecdhRun)
}

// TestM2ECDHAWSDryRunDown: down --keys ecdh-spike schedules both keys'
// deletion (7 days) and removes both aliases, naming nothing of another run.
func TestM2ECDHAWSDryRunDown(t *testing.T) {
	needTools(t, "python3")
	out, code, _ := runKMSAWS(t, "dry", "down", "--dry-run", "--run", ecdhRun, "--region", "us-east-1", "--keys", "ecdh-spike")
	if code != 0 {
		t.Fatalf("down --dry-run: exit %d\n%s", code, out)
	}
	var described, deleted []string
	scheduled := 0
	for _, c := range dryCalls(t, out) {
		switch c.op {
		case "kms.describe_key":
			described = append(described, c.args["KeyId"].(string))
		case "kms.delete_alias":
			deleted = append(deleted, c.args["AliasName"].(string))
		case "kms.schedule_key_deletion":
			scheduled++
			if c.args["PendingWindowInDays"] != float64(7) {
				t.Errorf("schedule_key_deletion %v", c.args)
			}
		}
		for _, f := range []string{"Bucket", "RoleName", "AliasName", "OpenIDConnectProviderArn"} {
			if v, ok := c.args[f]; ok && !strings.Contains(v.(string), ecdhRun) {
				t.Errorf("%s names %s=%v, not the run's", c.op, f, v)
			}
		}
	}
	both := []string{"alias/aerol-itest-ecdh-" + ecdhRun, "alias/aerol-itest-rsa-" + ecdhRun}
	if !reflect.DeepEqual(described, both) || !reflect.DeepEqual(deleted, both) || scheduled != 1 {
		// The dry run's placeholder answers give both aliases one key ID,
		// so one deletion is scheduled.
		t.Errorf("described %v, aliases deleted %v, deletions %d\n%s", described, deleted, scheduled, out)
	}
	if strings.Contains(out, "alias/aerol-itest-kms-") {
		t.Errorf("down --keys ecdh-spike touches the disk key's alias\n%s", out)
	}
}

// TestM2ECDHAWSFakeBoto3: up --keys ecdh-spike against a fake boto3 makes
// each key once, reads the public key and encrypts once; down removes both
// keys and lists them pending deletion as expected, not left.
func TestM2ECDHAWSFakeBoto3(t *testing.T) {
	needTools(t, "python3")
	pcrs, _ := kmsPCRsFixture(t)
	t.Run("up", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "kms.env")
		out, code, calls := runKMSAWS(t, "up-ok", "up", "--run", "m2t-fake", "--region", "us-east-1", "--pcrs", pcrs, "--out", envPath,
			"--keys", "ecdh-spike")
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for op, n := range map[string]int{"kms.create_key": 2, "kms.create_alias": 2, "kms.get_public_key": 1, "kms.encrypt": 1,
			"iam.create_role": 1, "s3.create_bucket": 1} {
			if hasOp(calls, op) != n {
				t.Errorf("%s called %d times, want %d: %v", op, hasOp(calls, op), n, callOps(calls))
			}
		}
		env := readEnvFile(t, envPath)
		if !strings.HasSuffix(env["ECDH_KEY_ARN"], "/1234abcd-12ab-34cd-56ef-1234567890ab") ||
			!strings.HasSuffix(env["RSA_KEY_ARN"], "/2234abcd-12ab-34cd-56ef-1234567890ab") {
			t.Errorf("one key for both: %v", env)
		}
		if env["ECDH_PUBLIC_KEY"] != base64.StdEncoding.EncodeToString([]byte("fake spki")) {
			t.Errorf("ECDH_PUBLIC_KEY=%q", env["ECDH_PUBLIC_KEY"])
		}
	})
	t.Run("down, both keys there", func(t *testing.T) {
		out, code, calls := runKMSAWS(t, "down-present", "down", "--run", "m2t-fake", "--region", "us-east-1", "--keys", "ecdh-spike")
		if code != 0 || !strings.Contains(out, "left: none") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if hasOp(calls, "kms.schedule_key_deletion") != 2 || hasOp(calls, "kms.delete_alias") != 2 {
			t.Errorf("calls %v", callOps(calls))
		}
		if !regexp.MustCompile(`pending deletion, as expected \(AWS waits 7 days; at most about \$0\.25 each\): 2234abcd-[^,]+, 3234abcd-`).MatchString(out) {
			t.Errorf("the keys pending deletion are not listed as expected\n%s", out)
		}
	})
	t.Run("down, the disk key's run", func(t *testing.T) {
		// --keys disk (the default) touches the disk key only.
		out, code, calls := runKMSAWS(t, "down-present", "down", "--run", "m2t-fake", "--region", "us-east-1")
		if code != 0 || hasOp(calls, "kms.schedule_key_deletion") != 1 || !strings.Contains(out, "1234abcd-") || strings.Contains(out, "2234abcd-") {
			t.Fatalf("exit %d, calls %v\n%s", code, callOps(calls), out)
		}
	})
}

// TestM2SPBDryRunECDHSpike: spb.sh with the kms-ecdh-spike step makes the
// spike keys after the approval and before the kit (which carries kms.env,
// the step, the tool's source and its init), and removes them on exit
// after the machine is gone. It refuses the step together with
// sandboxd-kms before any AWS call.
func TestM2SPBDryRunECDHSpike(t *testing.T) {
	needTools(t, "python3", "git", "openssl", "od", "tar")
	g := m2GuestRepo(t)
	state := t.TempDir()
	out, code, calls := m2RunAt(t, filepath.Join(g.m2, "spb.sh"), []string{"M2_STATE=" + state, "M2_SPB_GUEST_DIR=" + g.guest, "M2_SPB_STEPS=kms-ecdh-spike"},
		"--dry-run", "--run", ecdhRun)
	if code != 0 || calls != "" {
		t.Fatalf("spb.sh --dry-run: exit %d, aws calls %q\n%s", code, calls, out)
	}
	checkECDHUpCalls(t, out, ecdhRun)
	// The gate counts both keys' 7 days pending deletion.
	if !strings.Contains(out, "; kms-keys $0.50); ceiling") {
		t.Errorf("the COST line does not count the spike's two keys\n%s", out)
	}
	sd := filepath.Join(state, ecdhRun)
	checkECDHEnv(t, filepath.Join(sd, "kms", "kms.env"), ecdhRun)
	order := []string{"COST planned", "dry-run: kms.encrypt", "--key builds/spike-m2/" + ecdhRun + "/kit.tgz", "ec2.run_instances(",
		"dry-run: aws ec2 terminate-instances", "dry-run: kms.schedule_key_deletion",
		`dry-run: kms.delete_alias {"AliasName": "alias/aerol-itest-rsa-` + ecdhRun, "dry-run: s3.delete_bucket",
		"leak check KMS keys: aws resourcegroupstaggingapi get-resources"}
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
	for _, f := range []string{"kms.env", "spb_ecdh.py", "kms-ecdh-spike.go", "spb-ecdh-init.sh", "spb_kms.py"} {
		if !regexp.MustCompile(`(?m)^(\./)?` + regexp.QuoteMeta(f) + `$`).Match(list) {
			t.Errorf("kit.tgz lacks %s:\n%s", f, list)
		}
	}
	if strings.Contains(string(list), "spb_kms_aws.py") {
		t.Errorf("kit.tgz ships the laptop's spb_kms_aws.py:\n%s", list)
	}
	if ud := string(mustRead(t, filepath.Join(sd, "userdata-spb.sh"))); !strings.Contains(ud, "kms-ecdh-spike") {
		t.Errorf("user data does not ask for kms-ecdh-spike")
	}
	// The leak check names the run's KMS keys by its tags.
	if !strings.Contains(out, "--tag-filters Key=owner,Values=aerolvm-spike Key=aerol:run,Values="+ecdhRun) {
		t.Errorf("the KMS leak check does not filter on the run's tags\n%s", out)
	}

	// Both KMS steps in one run: each would publish its own issuer key.
	out, code, calls = m2RunAt(t, filepath.Join(g.m2, "spb.sh"), []string{"M2_STATE=" + t.TempDir(), "M2_SPB_GUEST_DIR=" + g.guest,
		"M2_SPB_STEPS=sandboxd-kms kms-ecdh-spike"}, "--dry-run", "--run", "m2t-both")
	if code != 2 || calls != "" || !strings.Contains(out, "run them in separate runs") || strings.Contains(out, "dry-run: kms.") {
		t.Fatalf("both KMS steps: exit %d (want 2), aws calls %q\n%s", code, calls, out)
	}
	// The kernel is needed: no guest files, no run.
	out, code, _ = m2RunAt(t, filepath.Join(g.m2, "spb.sh"), []string{"M2_STATE=" + t.TempDir(), "M2_SPB_STEPS=kms-ecdh-spike"},
		"--dry-run", "--run", "m2t-noguest")
	if code != 2 || !strings.Contains(out, "set M2_SPB_GUEST_DIR") {
		t.Fatalf("no guest files: exit %d (want 2)\n%s", code, out)
	}
}

// TestM2LeakCheckListsKeysPendingDeletionAsExpected: the leak check's KMS
// line counts a key pending deletion as expected and any other key as
// left.
func TestM2LeakCheckListsKeysPendingDeletionAsExpected(t *testing.T) {
	bin := t.TempDir()
	mustWrite(t, filepath.Join(bin, "aws"), `#!/bin/sh
case "$1 $2" in
"resourcegroupstaggingapi get-resources") printf '%s\n' "$FAKE_ARNS" ;;
"kms describe-key")
  case "$*" in *k-pending*) echo PendingDeletion ;; *) echo Enabled ;; esac ;;
*) exit 99 ;;
esac
`)
	if err := os.Chmod(filepath.Join(bin, "aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ arns, left, line, pending string }{
		{"arn:aws:kms:us-east-1:1:key/k-pending-1\tarn:aws:kms:us-east-1:1:key/k-pending-2", "0", "leak check KMS keys: none",
			"pending deletion, as expected (AWS waits 7 days; at most about $0.25 each): k-pending-1 k-pending-2"},
		{"arn:aws:kms:us-east-1:1:key/k-pending-1\tarn:aws:kms:us-east-1:1:key/k-live", "1", "leak check KMS keys: k-live(Enabled)",
			"as expected (AWS waits 7 days; at most about $0.25 each): k-pending-1"},
		{"None", "0", "leak check KMS keys: none", ""},
	} {
		cmd := exec.Command("bash", "-c", `set -euo pipefail; . "$1"; dry=0; report="$2"; run=m2t-leak; m2_leak_left=0
m2_leak_kms Key=owner,Values=aerolvm-spike "Key=aerol:run,Values=m2t-leak"; echo "left=$m2_leak_left"`, "_",
			k8sFile(t, "m2", "lib.sh"), filepath.Join(t.TempDir(), "report"))
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_ARNS="+c.arns)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		s := string(out)
		if !strings.Contains(s, "left="+c.left) || !strings.Contains(s, c.line) || (c.pending != "" && !strings.Contains(s, c.pending)) ||
			(c.pending == "" && strings.Contains(s, "pending deletion")) {
			t.Errorf("ARNs %q: want left=%s, %q and %q\n%s", c.arns, c.left, c.line, c.pending, s)
		}
	}
}

// ecdhStepHarness runs spb_ecdh.run off the machine: the tool is a
// stand-in (SPB_ECDH_TOOL), the guest's boot answers as the case says, and
// the document check is stood in for (it needs AWS's root).
const ecdhStepHarness = `
import base64, json, os, sys, time, types
kit, work, case, z, pcr16, rsa_sha = sys.argv[1:7]
sys.path.insert(0, kit)
import spb, spb_attest, spb_ecdh, spb_guest
spb.RESULTS = os.path.join(work, "results.jsonl")
spb_guest.DOC_DIR = work
seen = {}

def boot(job, k):
    seen["job"] = job
    if case == "no-boot":
        return False, None, "jailer/firecracker exited 1 before its API socket", {}
    with open(os.path.join(work, "job.json"), "w") as f:
        json.dump(job, f)
    res = {"pcr16": pcr16, "doc": "ZG9j", "sts": {"ok": True, "ms": 300.0},
           "ecdh": {"ok": True, "key_id_matches": True, "sha256": z, "len": 32, "algorithm": "ECDH", "key_origin": "AWS_KMS", "ms": 40.0},
           "ecdh_no_recipient": {"ok": False, "code": "AccessDeniedException", "error": "denied"},
           "rsa": {"ok": True, "key_id_matches": True, "sha256": rsa_sha, "len": 32, "ms": 35.0}, "total_ms": 900.0}
    if case == "z-mismatch":
        res["ecdh"]["sha256"] = "0" * 64
    if case == "secret-in-answer":
        res["ecdh"]["secret_in_answer"] = True
    if case == "no-recipient-answered":
        res["ecdh_no_recipient"] = {"ok": True, "secret_in_answer": True}
    if case == "sts-fails":
        res["sts"] = {"ok": False, "code": "AccessDenied"}
        res["ecdh"] = res["ecdh_no_recipient"] = res["rsa"] = {}
    if case == "rsa-fails":
        res["rsa"] = {"ok": False, "code": "InvalidKeyUsageException", "error": "not supported with a Recipient"}
    if case == "guest-error":
        res = {"error": "extend PCR16: the NSM answered error ReadOnlyIndex", "sts": {}, "ecdh": {}, "ecdh_no_recipient": {}, "rsa": {}}
    return True, res, None, {"instance_start_ms": 50.0}

def verify(b64):
    nonce = base64.b64decode(seen["job"]["nonce"]).hex()
    p16 = "1" * 96 if case == "pcr16-wrong" else pcr16
    return {"ok": case != "doc-unverified", "chain_verified": 3, "cose_signature_verified": True, "nonce_hex": nonce,
            "digest": "SHA384", "timestamp": time.time() * 1000, "pcrs_full": {"0": "a" * 96, "16": p16}}

spb_ecdh.boot_guest = boot
spb_attest.verify = verify
spb_ecdh.run(types.SimpleNamespace(), spb)
spb.verdict(spb.RESULTS, {"kms-ecdh-spike"})
`

// ecdhToolStandIn is spb-kms-ecdh off the machine: issuer writes a JWKS
// and a token, sdk prints a public key and Z's SHA-256.
const ecdhToolStandIn = `#!/usr/bin/env python3
import json, os, sys
cmd, args = sys.argv[1], sys.argv[2:]
opt = dict(zip(args[::2], args[1::2]))
if cmd == "issuer":
    open(os.path.join(opt["-out"], "jwks.json"), "w").write('{"keys":[{"kty":"RSA","kid":"spike"}]}')
    open(os.path.join(opt["-out"], "token"), "w").write(os.environ["STANDIN_TOKEN"])
    print("kid=spike")
elif cmd == "sdk":
    print(json.dumps({"public_key": "c2RrLXB1Yg==", "z_sha256": os.environ["STANDIN_Z"], "z_len": 32}))
else:
    sys.exit(2)
`

// ecdhS3 is the run's issuer bucket: presigned PUTs and public GETs.
type ecdhS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	fault   string
	issuer  string
}

func (s *ecdhS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if r.Method == http.MethodPut {
		if r.URL.Query().Get("X-Amz-Signature") == "" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		s.objects[r.URL.Path] = body
		return
	}
	got, ok := s.objects[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if s.fault == "publish-mismatch" && strings.HasSuffix(r.URL.Path, "jwks.json") {
		got = append(append([]byte{}, got...), ' ')
	}
	_, _ = w.Write(got)
}

// TestM2ECDHSpikeStepVerdict: the step passes only when the step's JWKS is
// public, the guest booted, STS took the token, DeriveSharedSecret with a
// Recipient gave the SDK's Z with no plain secret beside it, the call
// without one was refused, and the document checks with the policy's
// PCR16. The RSA fallback's answer is reported apart and never fails it.
// The guest got the token, the SDK's key and the PCR16 text; the token
// never reaches the output or the results.
func TestM2ECDHSpikeStepVerdict(t *testing.T) {
	needTools(t, "python3")
	z := strings.Repeat("ab", 32)
	rsaSHA := strings.Repeat("cd", 32)
	text := "aerolvm-spike/1 kms-ecdh run=m2t"
	pcr16 := confidential.MeasuredPCRHex(text)
	const token = "standin-token-eyJhbGciOiJSUzI1NiJ9"
	for _, c := range []struct{ fault, verdict, rsa string }{
		{"", "PASS", "works"},
		{"rsa-fails", "PASS", "does not work: InvalidKeyUsageException"},
		{"z-mismatch", "FAIL", "works"},
		{"secret-in-answer", "FAIL", "works"},
		{"no-recipient-answered", "FAIL", "works"},
		{"sts-fails", "FAIL", "not tried"},
		{"pcr16-wrong", "FAIL", "works"},
		{"doc-unverified", "FAIL", "works"},
		{"publish-mismatch", "FAIL", "not tried"},
		{"no-boot", "FAIL", "not tried"},
		{"guest-error", "FAIL", "not tried"},
		{"bad-env", "FAIL", "not tried"},
	} {
		t.Run("fault "+c.fault, func(t *testing.T) {
			work := t.TempDir()
			s3 := &ecdhS3{objects: map[string][]byte{}, fault: c.fault}
			srv := httptest.NewServer(s3)
			defer srv.Close()
			issuer := srv.URL + "/b"
			s3.objects["/b/.well-known/openid-configuration"] = []byte(`{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/.well-known/jwks.json"}`)
			envPCR16 := pcr16
			if c.fault == "bad-env" {
				envPCR16 = ""
			}
			mustWrite(t, filepath.Join(work, "kms.env"), "# test\nECDH_KEY_ARN=arn:aws:kms:us-east-1:1:key/e\nECDH_PUBLIC_KEY=a21zLXB1Yg==\n"+
				"RSA_KEY_ARN=arn:aws:kms:us-east-1:1:key/r\nRSA_CIPHERTEXT=Y3Q=\nRSA_PLAINTEXT_SHA256="+rsaSHA+"\nROLE_ARN=arn:aws:iam::1:role/aerol-itest-kms-m2t\n"+
				"ISSUER="+issuer+"\nREGION=us-east-1\nPCR16_TEXT="+text+"\nPCR16="+envPCR16+"\n"+
				"PUT_DISCOVERY="+issuer+"/.well-known/openid-configuration?X-Amz-Signature=standin-link\n"+
				"PUT_JWKS="+issuer+"/.well-known/jwks.json?X-Amz-Signature=standin-link\n")
			tool := filepath.Join(t.TempDir(), "spb-kms-ecdh")
			mustWrite(t, tool, ecdhToolStandIn)
			if err := os.Chmod(tool, 0o755); err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(t.TempDir(), "harness.py")
			mustWrite(t, script, ecdhStepHarness)
			run := exec.Command("python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb.py")), work, c.fault, z, pcr16, rsaSHA)
			run.Env = append(os.Environ(), "SPB_KMS_ENV="+filepath.Join(work, "kms.env"), "SPB_ECDH_TOOL="+tool, "SPB_ECDH_WORK="+work,
				"SPB_PUBLISH_WAIT_S=0.5", "STANDIN_TOKEN="+token, "STANDIN_Z="+z)
			out, err := run.CombinedOutput()
			if err != nil {
				t.Fatalf("harness: %v\n%s", err, out)
			}
			m := regexp.MustCompile(`(?m)^SPB VERDICT kms-ecdh-spike: .* -> (PASS|FAIL)$`).FindStringSubmatch(string(out))
			if m == nil || m[1] != c.verdict {
				t.Fatalf("want %s\n%s", c.verdict, out)
			}
			if !strings.Contains(string(out), "RSA fallback (information): Decrypt RSAES_OAEP_SHA_256 with a Recipient on RSA_3072 "+c.rsa) {
				t.Errorf("the RSA finding does not say %q\n%s", c.rsa, out)
			}
			results, _ := os.ReadFile(filepath.Join(work, "results.jsonl"))
			for _, secret := range []string{token, "standin-link"} {
				if strings.Contains(string(out), secret) || strings.Contains(string(results), secret) {
					t.Errorf("%q reached the output or the results", secret[:12])
				}
			}
			if c.fault != "" {
				return
			}
			// The job the guest got: the token, the SDK's key, the run's
			// PCR16 text and a nonce, the two keys and the ciphertext.
			var job map[string]any
			if err := json.Unmarshal(mustRead(t, filepath.Join(work, "job.json")), &job); err != nil {
				t.Fatal(err)
			}
			ec, _ := job["ecdh"].(map[string]any)
			rs, _ := job["rsa"].(map[string]any)
			nonce, _ := base64.StdEncoding.DecodeString(job["nonce"].(string))
			if job["token"] != token || job["pcr16_text"] != text || len(nonce) != 32 || ec["public_key"] != "c2RrLXB1Yg==" ||
				ec["key_arn"] != "arn:aws:kms:us-east-1:1:key/e" || rs["ciphertext"] != "Y3Q=" || job["region"] != "us-east-1" {
				t.Errorf("job %v", job)
			}
			if got := s3.objects["/b/.well-known/jwks.json"]; string(got) != `{"keys":[{"kty":"RSA","kid":"spike"}]}` {
				t.Errorf("JWKS put %q", got)
			}
			// The work folder (the token) is gone.
			if left, _ := filepath.Glob(filepath.Join(work, "spb-ecdh-*")); len(left) != 0 {
				t.Errorf("left %v", left)
			}
		})
	}
}

// TestM2ECDHSpikeGuestBootLine: the spike guest is spb.py's own VM in
// confidential mode with AerolVM's guest kernel, its TAP's ip= kept, and
// spb-ecdh-init in place of toolboxd-init; a boot line without
// toolboxd-init to replace is refused rather than booting toolboxd.
func TestM2ECDHSpikeGuestBootLine(t *testing.T) {
	needTools(t, "python3")
	script := filepath.Join(t.TempDir(), "harness.py")
	mustWrite(t, script, `
import sys, types
sys.path.insert(0, sys.argv[1])
import spb, spb_ecdh
spb.pwd.getpwnam = lambda name: types.SimpleNamespace(pw_uid=1, pw_gid=1)
vm = spb_ecdh.guest_vm(spb)
print("VM %s %s %s" % (vm.mode, vm.kernel, vm.idx))
print("ARGS " + vm.boot_args)
class K:
    def VM(self, idx, mode, kernel):
        return types.SimpleNamespace(boot_args="console=ttyS0 init=/sbin/init")
try:
    spb_ecdh.guest_vm(K())
    print("NOT REFUSED")
except RuntimeError as e:
    print("REFUSED %s" % e)
`)
	out, err := exec.Command("python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb.py"))).CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, out)
	}
	s := string(out)
	args := regexp.MustCompile(`(?m)^ARGS (.*)$`).FindStringSubmatch(s)
	if !strings.Contains(s, "VM confidential nitro-bzImage 0\n") || args == nil {
		t.Fatalf("want VM 0, confidential, nitro-bzImage\n%s", s)
	}
	fields := strings.Fields(args[1])
	if !slices.Contains(fields, "init=/usr/local/bin/spb-ecdh-init") || strings.Contains(args[1], "toolboxd-init") ||
		!slices.Contains(fields, "ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off") {
		t.Errorf("boot line %q", args[1])
	}
	if !strings.Contains(s, "REFUSED the spike guest's boot line has no init=/usr/local/bin/spb-ecdh-init") {
		t.Errorf("a boot line without toolboxd-init is not refused\n%s", s)
	}
}

// TestM2ECDHSpikeTool: the spike's tool, built the way spb-setup.sh builds
// it (a module of its own: the init's files without main.go, and the
// tool), compiles for the Nitro guest and passes its own tests (with the
// init's aws_test.go and cms_test.go for their test CA and CMS builder);
// its issuer signs a token cloudidentity verifies, in the shape sandboxd
// releases; its sdk computes Z as ECDH with the given public key and
// prints only Z's SHA-256.
func TestM2ECDHSpikeTool(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a Go module")
	}
	dir := t.TempDir()
	initDir := filepath.Join(repoRoot(t), "cmd", "aerolvm-guest-init")
	files, err := filepath.Glob(filepath.Join(initDir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no init files: %v", err)
	}
	for _, f := range files {
		base := filepath.Base(f)
		if base == "main.go" || (strings.HasSuffix(base, "_test.go") && base != "aws_test.go" && base != "cms_test.go") {
			continue
		}
		mustWrite(t, filepath.Join(dir, base), string(mustRead(t, f)))
	}
	drop := func(name string) string {
		src := string(mustRead(t, k8sFile(t, "m2", name)))
		if !strings.HasPrefix(src, "//go:build ignore\n") {
			t.Fatalf("%s does not start with the ignore tag spb-setup.sh drops", name)
		}
		return strings.TrimPrefix(src, "//go:build ignore\n")
	}
	mustWrite(t, filepath.Join(dir, "main.go"), drop("kms-ecdh-spike.go"))
	mustWrite(t, filepath.Join(dir, "spike_test.go"), drop("kms-ecdh-spike_test.go"))
	gov := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(string(mustRead(t, filepath.Join(repoRoot(t), "go.mod"))))
	if gov == nil {
		t.Fatal("go.mod has no go line")
	}
	mustWrite(t, filepath.Join(dir, "go.mod"), "module spbkmsecdh\n\ngo "+gov[1]+"\n")
	gocmd := func(env []string, args ...string) string {
		t.Helper()
		cmd := exec.Command("go", args...)
		cmd.Dir = dir
		cmd.Env = append(append(os.Environ(), "GOFLAGS=", "GOWORK=off", "CGO_ENABLED=0"), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	gocmd([]string{"GOOS=linux", "GOARCH=amd64"}, "vet", ".")
	gocmd(nil, "test", "-count=1", "-run", "^TestSpike", ".")
	bin := filepath.Join(t.TempDir(), "spb-kms-ecdh")
	gocmd(nil, "build", "-o", bin, ".")

	out := t.TempDir()
	const issuer, sandbox = "https://aerol-itest-issuer-m2t.s3.us-east-1.amazonaws.com", "spike-ecdh-0123abcd"
	if o, err := exec.Command(bin, "issuer", "-issuer", issuer, "-sandbox", sandbox, "-out", out).CombinedOutput(); err != nil {
		t.Fatalf("issuer: %v\n%s", err, o)
	}
	token := strings.TrimSpace(string(mustRead(t, filepath.Join(out, "token"))))
	if st, _ := os.Stat(filepath.Join(out, "token")); st == nil || st.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %v, want 0600", st)
	}
	got, err := cloudidentity.Verify(token, mustRead(t, filepath.Join(out, "jwks.json")), time.Now())
	if err != nil {
		t.Fatalf("cloudidentity does not verify the spike's token: %v", err)
	}
	// What sandboxd's Signer.Issue writes for a confidential guest of the
	// operator namespace with role tag kms, but for the times and the jti.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ref, err := cloudidentity.Signer{KeyID: "k", Key: key}.Issue(cloudidentity.IssueRequest{Issuer: issuer, SandboxID: sandbox, RoleTag: "kms",
		Audience: cloudidentity.DefaultAudience, Now: time.Now(), SandboxSessionTag: true})
	if err != nil {
		t.Fatal(err)
	}
	want := ref.Claims
	want.IssuedAt, want.NotBefore, want.Expiry, want.ID = got.IssuedAt, got.NotBefore, got.Expiry, got.ID
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claims %+v\nwant %+v", got, want)
	}
	if got.Expiry-got.IssuedAt != 900 || got.IssuedAt-got.NotBefore != 60 {
		t.Errorf("token times iat %d nbf %d exp %d", got.IssuedAt, got.NotBefore, got.Expiry)
	}

	kmsKey, _ := ecdh.P256().GenerateKey(rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(kmsKey.PublicKey())
	o, err := exec.Command(bin, "sdk", "-public-key", base64.StdEncoding.EncodeToString(spki)).Output()
	if err != nil {
		t.Fatalf("sdk: %v", err)
	}
	var sdk struct {
		PublicKey string `json:"public_key"`
		ZSHA256   string `json:"z_sha256"`
		ZLen      int    `json:"z_len"`
	}
	if err := json.Unmarshal(o, &sdk); err != nil {
		t.Fatalf("sdk printed %q: %v", o, err)
	}
	der, _ := base64.StdEncoding.DecodeString(sdk.PublicKey)
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	type ecdhKey interface {
		ECDH() (*ecdh.PublicKey, error)
	}
	pub, err := parsed.(ecdhKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	zz, _ := kmsKey.ECDH(pub)
	sum := sha256.Sum256(zz)
	if sdk.ZSHA256 != hex.EncodeToString(sum[:]) || sdk.ZLen != 32 || strings.Contains(string(o), hex.EncodeToString(zz)) {
		t.Errorf("sdk %s, want Z's SHA-256 %x and never Z", o, sum)
	}
}

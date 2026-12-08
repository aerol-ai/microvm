package safety

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// The two-machine live proof of disk-only moves for KMS confidential
// sandboxes (k8s/m2 spb-move.sh and spb_move.py; plan D19). These tests
// keep, off any machine and with no AWS call: the dry run prints every call
// and makes none (the KMS pieces with the open profile, a kit carrying
// kms.env and move.env, one group whose only inbound source is itself, two
// machines, and a cleanup and leak check over both); the script refuses
// without approval, past its ceiling, and without the guest files or boto3;
// both machines' sides run against a stand-in cluster and S3 mailbox, and
// A's verdict passes only when every claim of the proof holds.

const moveRun = "m2t-move"

// moveRunInstances is each "dry-run: ec2.run_instances({...})" line's JSON.
var moveRunInstancesRE = regexp.MustCompile(`(?m)^dry-run: ec2\.run_instances\((\{.*\})\)$`)

// TestM2SPBMoveDryRun: spb-move.sh --dry-run calls no aws and prints, in
// order, the cost, the guest check, the KMS pieces (open profile), the kit,
// a group that lets in only itself, two Nitro Enclaves machines, then the
// teardown of both, the KMS pieces' removal and a leak check over both
// machines' IDs. move.env (0600, in the kit only) holds a join token of
// sandboxd's shape and the mailbox's four links, and no secret is printed.
func TestM2SPBMoveDryRun(t *testing.T) {
	needTools(t, "python3", "git", "openssl", "od", "tar")
	g := m2GuestRepo(t)
	state := t.TempDir()
	out, code, calls := m2RunAt(t, filepath.Join(g.m2, "spb-move.sh"), []string{"M2_STATE=" + state, "M2_SPB_GUEST_DIR=" + g.guest},
		"--dry-run", "--run", moveRun)
	if code != 0 || calls != "" {
		t.Fatalf("spb-move.sh --dry-run: exit %d, aws calls %q\n%s", code, calls, out)
	}
	checkKMSUpCalls(t, out, moveRun, g.pcrs["PCR0"], confidential.ProfileOpen)
	sd := filepath.Join(state, moveRun)
	checkKMSEnv(t, filepath.Join(sd, "kms", "kms.env"), moveRun, confidential.ProfileOpen)

	bucket := "aerol-itest-artifacts-" + kmsDryAccount
	order := []string{
		"COST planned $0.67; worst $1.37 (every machine to its ttl, plus 10 min to end; kms-key $0.25); ceiling $2.00",
		"guest files: the files match the pins", "dry-run: kms.put_key_policy",
		"--key builds/spike-m2/" + moveRun + "/kit.tgz", "--key builds/spike-m2/" + moveRun + "/guest.tgz",
		"create-security-group", "authorize-security-group-ingress --region us-east-1 --group-id sg-dry",
		"dry-run: ec2.run_instances(", "--instance-id i-dry-move-a", "--instance-id i-dry-move-b",
		"s3://" + bucket + "/spike-m2/" + moveRun + "/move-a-results.tgz", "s3://" + bucket + "/spike-m2/" + moveRun + "/move-b-results.tgz",
		"dry-run: aws ec2 terminate-instances --region us-east-1 --instance-ids i-dry-move-a i-dry-move-b",
		"delete-security-group", "dry-run: kms.schedule_key_deletion", "dry-run: s3.delete_bucket",
		"leak check machines by ID: aws ec2 describe-instances --region us-east-1 --instance-ids i-dry-move-a i-dry-move-b",
	}
	last := -1
	for _, w := range order {
		i := strings.Index(out, w)
		if i < 0 || i < last {
			t.Errorf("%q missing or out of order (want %v)\n%s", w, order, out)
		}
		last = i
	}
	// The one inbound rule's source is the group itself: no address range
	// (the dry run prints it shell-quoted, so its commas come escaped).
	rule := regexp.MustCompile(`(?m)^dry-run: aws ec2 authorize-security-group-ingress .*$`).FindAllString(out, -1)
	if len(rule) != 1 || !strings.Contains(rule[0], "UserIdGroupPairs=") || !strings.Contains(rule[0], "GroupId=sg-dry") ||
		!strings.Contains(rule[0], "this-runs-machines-only") || strings.Contains(out, "CidrIp") || strings.Contains(out, "0.0.0.0/0") {
		t.Errorf("the group's inbound rule is not the group itself only: %q", rule)
	}
	// Its description says so (not the other kits' "no inbound rule").
	sg := regexp.MustCompile(`(?m)^dry-run: aws ec2 create-security-group .*$`).FindString(out)
	if !strings.Contains(sg, `--description M2\ spike\ `+moveRun+`:\ inbound\ only\ from\ this\ group`) || strings.Contains(sg, "no\\ inbound") {
		t.Errorf("the group's description: %q", sg)
	}

	// Every PUT link is SigV4 (boto3's default in us-east-1 is SigV2, and
	// S3 refuses a SigV2 link's PUT whose Content-Type it did not sign);
	// the mailbox's are signed for application/json, the results' for no
	// type (curl -T sends none).
	presigned := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^dry-run: s3\.generate_presigned_url\(put_object, Params=(\{.*\}), ExpiresIn=14400\) signed with s3v4$`).FindAllStringSubmatch(out, -1) {
		var p map[string]string
		if err := json.Unmarshal([]byte(m[1]), &p); err != nil || p["Bucket"] != bucket {
			t.Fatalf("presign params %s: %v", m[1], err)
		}
		presigned[p["Key"]] = p["ContentType"]
	}
	wantLinks := map[string]string{"spike-m2/" + moveRun + "/mail/a.json": "application/json", "spike-m2/" + moveRun + "/mail/b.json": "application/json",
		"spike-m2/" + moveRun + "/move-a-results.tgz": "", "spike-m2/" + moveRun + "/move-b-results.tgz": ""}
	if strings.Count(out, "generate_presigned_url(put_object") != len(presigned) || !maps.Equal(presigned, wantLinks) {
		t.Errorf("PUT links %v, want %v, all SigV4\n%s", presigned, wantLinks, out)
	}

	// Two machines, both m7i.xlarge with Nitro Enclaves, in the group, each
	// tagged for its leg, the run and a ttl, powering off to terminate.
	runs := moveRunInstancesRE.FindAllStringSubmatch(out, -1)
	if len(runs) != 2 {
		t.Fatalf("%d run_instances calls, want 2\n%s", len(runs), out)
	}
	for i, leg := range []string{"move-a", "move-b"} {
		var kw map[string]any
		if err := json.Unmarshal([]byte(runs[i][1]), &kw); err != nil {
			t.Fatalf("run_instances %d: %v", i, err)
		}
		enc, _ := json.Marshal(kw)
		for _, w := range []string{`"InstanceType":"m7i.xlarge"`, `"EnclaveOptions":{"Enabled":true}`, `"SecurityGroupIds":["sg-dry"]`,
			`"InstanceInitiatedShutdownBehavior":"terminate"`, `{"Key":"aerol:leg","Value":"` + leg + `"}`,
			`{"Key":"aerol:run","Value":"` + moveRun + `"}`, `{"Key":"owner","Value":"aerolvm-spike"}`, `{"Key":"ttl","Value":"3"}`} {
			if !strings.Contains(string(enc), w) {
				t.Errorf("%s's run_instances lacks %s: %s", leg, w, enc)
			}
		}
	}

	// move.env: 0600, a token sandboxd init and join take, the run's nonce,
	// and the mailbox's links (one object per machine, PUT and GET).
	movePath := filepath.Join(sd, "kms", "move.env")
	st, err := os.Stat(movePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("move.env mode %v, want 0600", st.Mode().Perm())
	}
	mv := map[string]string{}
	for _, line := range strings.Split(string(mustRead(t, movePath)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(k, "#") {
			mv[k] = v
		}
	}
	if !regexp.MustCompile(`^[a-z0-9]{6}\.[a-z0-9]{32}$`).MatchString(mv["TOKEN"]) {
		t.Errorf("TOKEN %q is not of sandboxd's join-token shape", mv["TOKEN"])
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(mv["NONCE"]) {
		t.Errorf("NONCE %q", mv["NONCE"])
	}
	for k, obj := range map[string]string{"A_PUT": "a.json", "A_GET": "a.json", "B_PUT": "b.json", "B_GET": "b.json"} {
		want := "https://" + bucket + ".s3.amazonaws.com/spike-m2/" + moveRun + "/mail/" + obj + "?X-Amz-Signature="
		if !strings.HasPrefix(mv[k], want) {
			t.Errorf("%s=%q, want a link to %s", k, mv[k], want)
		}
	}
	if mv["TOKEN"] == "" || strings.Contains(out, mv["TOKEN"]) {
		t.Errorf("the join token was printed (or is empty)\n%s", out)
	}

	// The kit: both env files, every module the steps import, not the
	// operator's spb_kms_aws.py; its move.env is the one above.
	kit := filepath.Join(sd, "kit.tgz")
	for _, f := range []string{kit, filepath.Join(sd, "userdata-move-a.sh"), filepath.Join(sd, "userdata-move-b.sh")} {
		if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, want mode 0600 (it carries links or the token)", filepath.Base(f), err)
		}
	}
	list, err := exec.Command("tar", "-tzf", kit).CombinedOutput()
	if err != nil {
		t.Fatalf("tar -tzf: %v\n%s", err, list)
	}
	for _, f := range []string{"kms.env", "move.env", "spb_move.py", "spb_kms.py", "spb.py", "spb-run.sh", "spb-sandboxd.sh"} {
		if !regexp.MustCompile(`(?m)^(\./)?` + regexp.QuoteMeta(f) + `$`).Match(list) {
			t.Errorf("kit.tgz lacks %s:\n%s", f, list)
		}
	}
	if strings.Contains(string(list), "spb_kms_aws.py") {
		t.Errorf("kit.tgz ships the laptop's spb_kms_aws.py:\n%s", list)
	}
	if got, err := exec.Command("tar", "-xzOf", kit, "move.env").Output(); err != nil || string(got) != string(mustRead(t, movePath)) {
		t.Errorf("the kit's move.env is not the run's: %v", err)
	}

	// Each machine's user data asks for its own step, sends its own
	// results, and can tell the other through its own mailbox object if
	// its first boot stops; neither carries the token (only the kit does).
	for _, leg := range []string{"move-a", "move-b"} {
		ud := string(mustRead(t, filepath.Join(sd, "userdata-"+leg+".sh")))
		other := map[string]string{"move-a": "move-b", "move-b": "move-a"}[leg]
		own, others := mv["A_PUT"], mv["B_PUT"]
		if leg == "move-b" {
			own, others = others, own
		}
		if !strings.Contains(ud, "printf '%s\\n' '"+leg+"' >/opt/spb/steps") || !strings.Contains(ud, "/"+leg+"-results.tgz?") ||
			strings.Contains(ud, other) || strings.Contains(ud, mv["TOKEN"]) {
			t.Errorf("%s's user data does not ask for its step alone, or carries the token", leg)
		}
		if !strings.Contains(ud, "local mail_put='"+own+"'\n") || !strings.Contains(ud, "'"+leg[len(leg)-1:]+"' '"+mv["NONCE"]+"' \"$1\"") ||
			strings.Contains(ud, others) || !strings.Contains(ud, `stop() { say "$*"; tell "$*";`) {
			t.Errorf("%s's user data does not tell the other machine through its own mailbox object when its first boot stops", leg)
		}
	}

	// Guest files that are not the pinned ones stop it after the cost,
	// before any AWS call.
	mustWrite(t, filepath.Join(g.kdir, "nitro-guest-kernel_x86_64.config"), "CONFIG_NSM=n\n")
	out, code, calls = m2RunAt(t, filepath.Join(g.m2, "spb-move.sh"), []string{"M2_STATE=" + t.TempDir(), "M2_SPB_GUEST_DIR=" + g.guest},
		"--dry-run", "--run", "m2t-move2")
	if code != 2 || calls != "" || !strings.Contains(out, "are not the ones commit") || strings.Contains(out, "kms.") {
		t.Fatalf("changed guest files: exit %d (want 2), aws calls %q\n%s", code, calls, out)
	}
}

// TestM2SPBMoveRefuses: with no approval (4), past the ceiling (3), with
// --legs, with no guest files, or with no boto3 (2), spb-move.sh stops
// before any AWS call. The stand-in Python passes only the boto3 check (or
// none) and records what ran; the stand-in aws records every call.
func TestM2SPBMoveRefuses(t *testing.T) {
	needTools(t, "python3", "git")
	for _, c := range []struct {
		name  string
		boto3 bool
		guest bool
		args  []string
		code  int
		says  string
	}{
		{"no approval", true, true, []string{"--run", "m2t-mv-noapp"}, 4, "REFUSED: this run spends real AWS money"},
		{"past the ceiling", true, true, []string{"--i-have-owner-approval", "--run", "m2t-mv-ceil", "--ceiling", "1"}, 3, "passes the ceiling $1.00"},
		{"legs", true, true, []string{"--dry-run", "--run", "m2t-mv-legs", "--legs", "x"}, 2, "two fixed legs"},
		{"no guest files", true, false, []string{"--i-have-owner-approval", "--run", "m2t-mv-noguest"}, 2, "set M2_SPB_GUEST_DIR"},
		{"no boto3", false, true, []string{"--i-have-owner-approval", "--run", "m2t-mv-nob3"}, 2, "spb-move.sh needs boto3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			pyCalls := filepath.Join(t.TempDir(), "python-calls")
			ok := "exit 1"
			if c.boto3 {
				ok = `[ "$*" = "-I -c import boto3" ] && exit 0; exit 1`
			}
			py := filepath.Join(bin, "stand-in-python")
			mustWrite(t, py, "#!/bin/sh\necho \"$*\" >> \""+pyCalls+"\"\n"+ok+"\n")
			if err := os.Chmod(py, 0o755); err != nil {
				t.Fatal(err)
			}
			env := []string{"AEROL_PYTHON=" + py}
			if c.guest {
				env = append(env, "M2_SPB_GUEST_DIR="+t.TempDir())
			} else {
				env = append(env, "M2_SPB_GUEST_DIR=")
			}
			out, code, calls := m2RunAt(t, k8sFile(t, "m2", "spb-move.sh"), env, c.args...)
			if code != c.code || !strings.Contains(out, c.says) {
				t.Fatalf("exit %d (want %d), output lacks %q\n%s", code, c.code, c.says, out)
			}
			if calls != "" {
				t.Errorf("aws called: %q", calls)
			}
			ran, _ := os.ReadFile(pyCalls)
			if got := strings.TrimSpace(string(ran)); got != "" && got != "-I -c import boto3" {
				t.Errorf("python ran %q, want at most the boto3 check", got)
			}
		})
	}
}

// TestM2SPBMoveRunTellsTheOtherMachine: when this machine's tool setup or
// sandboxd setup fails, spb-run.sh still runs its side with
// --setup-failed, which tells the other machine through the mailbox
// (TestM2SPBMoveProofStandIn's setup-failed cases) instead of leaving it to
// wait out its time on the owner's money. The step gets most of the
// machine's ttl (6000 s of 150 min), not the 20 minutes other steps get.
func TestM2SPBMoveRunTellsTheOtherMachine(t *testing.T) {
	run := string(mustRead(t, k8sFile(t, "m2", "spb-run.sh")))
	setup := run[strings.Index(run, "spb-setup.sh /opt/spb/src"):strings.Index(run, `say "setup done in`)]
	for _, w := range []string{`move-a | move-b) (cd /opt/spb/kit && timeout 600 python3 spb.py "$step" --setup-failed`, "exit 0"} {
		if !strings.Contains(setup, w) {
			t.Errorf("spb-run.sh's tool-setup failure lacks %q:\n%s", w, setup)
		}
	}
	for _, w := range []string{"spb-sandboxd.sh /opt/spb/src /opt/spb/kit move", `SPB_STEP_TIMEOUT=6000 spb "$step"`,
		`SPB_STEP_TIMEOUT=120 spb "$step" --setup-failed`} {
		if !strings.Contains(run, w) {
			t.Errorf("spb-run.sh lacks %q", w)
		}
	}
	m := regexp.MustCompile(`(?m)^ttl=([0-9]+) plan=[0-9]+ disk=[0-9]+$`).FindStringSubmatch(string(mustRead(t, k8sFile(t, "m2", "spb-move.sh"))))
	if m == nil {
		t.Fatal("spb-move.sh has no ttl= plan= disk= line")
	}
	if ttl, _ := strconv.Atoi(m[1]); 6000+25*60 > ttl*60 {
		t.Errorf("the step's 6000 s and about 25 min of setup do not fit in spb-move.sh's ttl of %d min", ttl)
	}
}

// moveLinksHarness posts to the mailbox through each PUT link it is given
// (spb_move.Mailbox.post, which sends application/json), then reads back
// through the GET link.
const moveLinksHarness = `
import json, sys
sys.path.insert(0, sys.argv[1])
import spb_move
links = json.loads(sys.argv[2])
out = {}
for name, put in sorted(links["puts"].items()):
    out[name] = spb_move.Mailbox(put, links["get"], "a", "n1").post("ready", {"name": name})
out["read"] = spb_move.Mailbox("", links["get"], "b", "n1").read()
print(json.dumps(out))
`

// TestM2SPBMoveMailboxLinks: S3 takes a PUT on a presigned link only with
// the Content-Type the link signed. Mailbox.post sends application/json,
// so a SigV2 link made with no type (boto3's default in us-east-1, what
// launch.py presign-put made before) is refused, and so is a link signed
// for another type; a SigV4 link signed for application/json (what
// spb-move.sh makes now) or for the host only is taken. A results upload
// (curl -T, which sends no type) is taken on a host-only SigV4 link (what
// every results link is now) and was on a SigV2 one.
func TestM2SPBMoveMailboxLinks(t *testing.T) {
	needTools(t, "python3", "curl")
	stand := &moveStandIn{s3: map[string][]byte{}}
	srv := httptest.NewServer(stand)
	defer srv.Close()
	links, _ := json.Marshal(map[string]any{
		"puts": map[string]string{
			"v2-no-type":   stand.link(srv.URL, "mail/a.json", "v2"),
			"v4-host-only": stand.link(srv.URL, "mail/a.json", "v4"),
			"v4-json":      stand.link(srv.URL, "mail/a.json", "v4:application/json"),
			"v4-text":      stand.link(srv.URL, "mail/a.json", "v4:text/plain"),
		},
		"get": stand.link(srv.URL, "mail/a.json", "v4"),
	})
	script := filepath.Join(t.TempDir(), "links.py")
	mustWrite(t, script, moveLinksHarness)
	cmd := exec.Command("python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb_move.py")), string(links))
	cmd.Env = append(os.Environ(), "SPB_MOVE_POLL_S=0.01")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, raw)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	for name, ok := range map[string]bool{"v2-no-type": false, "v4-host-only": true, "v4-json": true, "v4-text": false} {
		if got[name] != ok {
			t.Errorf("Mailbox.post on a %s link: %v, want %v", name, got[name], ok)
		}
	}
	// The last post taken (sorted: v4-json) is what the other machine reads.
	if read, _ := json.Marshal(got["read"]); string(read) != `{"ready":{"name":"v4-json"}}` {
		t.Errorf("read back %s", read)
	}

	f := filepath.Join(t.TempDir(), "results.tgz")
	mustWrite(t, f, "results")
	for how, ok := range map[string]bool{"v4": true, "v2": true, "v4:application/json": false} {
		err := exec.Command("curl", "-fsS", "-X", "PUT", "-T", f, stand.link(srv.URL, "s3/spike-m2/r/results.tgz", how), "-o", os.DevNull).Run()
		if (err == nil) != ok {
			t.Errorf("curl -T on a %s link: %v, want taken %v", how, err, ok)
		}
	}
}

// launchPresignHarness runs launch.py presign-put with a stand-in boto3
// that records the client it is asked for and the link's Params.
const launchPresignHarness = `
import contextlib, io, json, sys, types
seen = {"clients": [], "presigned": []}
class Config:
    def __init__(self, **kw):
        self.kw = kw
class Client:
    def generate_presigned_url(self, method, Params=None, ExpiresIn=None):
        seen["presigned"].append({"method": method, "params": Params, "expires": ExpiresIn})
        return "https://standin/link"
def client(svc, region_name=None, config=None):
    seen["clients"].append({"svc": svc, "region": region_name, "config": config.kw if config else None})
    return Client()
boto3 = types.ModuleType("boto3")
boto3.client = client
botocore = types.ModuleType("botocore")
botocore.config = types.ModuleType("botocore.config")
botocore.config.Config = Config
sys.modules.update({"boto3": boto3, "botocore": botocore, "botocore.config": botocore.config})
sys.path.insert(0, sys.argv[1])
import launch
for args in json.loads(sys.argv[2]):
    with contextlib.redirect_stdout(io.StringIO()):
        launch.main(args)
print(json.dumps(seen))
`

// TestM2LaunchPresignPutSignsV4: launch.py presign-put asks boto3 for a
// SigV4 client (its S3 default in us-east-1 is SigV2) and puts
// --content-type in the link's Params only when given. With a real boto3
// (AEROL_PYTHON, or python3, when it has one), the links it makes are
// SigV4 and sign content-type only for a typed link. Presigning is local:
// no network, and stand-in credentials only.
func TestM2LaunchPresignPutSignsV4(t *testing.T) {
	needTools(t, "python3")
	dir := filepath.Dir(k8sFile(t, "m2", "launch.py"))
	script := filepath.Join(t.TempDir(), "presign.py")
	mustWrite(t, script, launchPresignHarness)
	args, _ := json.Marshal([][]string{
		{"presign-put", "--bucket", "b", "--key", "spike-m2/r/move-a-results.tgz"},
		{"presign-put", "--bucket", "b", "--key", "spike-m2/r/mail/a.json", "--content-type", "application/json"},
	})
	raw, err := exec.Command("python3", "-I", "-B", script, dir, string(args)).CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, raw)
	}
	var seen struct {
		Clients []struct {
			Svc, Region string
			Config      map[string]any
		}
		Presigned []struct {
			Method  string
			Params  map[string]string
			Expires int
		}
	}
	if err := json.Unmarshal(raw, &seen); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if len(seen.Clients) != 2 || len(seen.Presigned) != 2 {
		t.Fatalf("%d clients, %d links, want 2 and 2\n%s", len(seen.Clients), len(seen.Presigned), raw)
	}
	for _, c := range seen.Clients {
		if c.Svc != "s3" || c.Region != "us-east-1" || c.Config["signature_version"] != "s3v4" {
			t.Errorf("client %+v, want s3 in us-east-1 signing with s3v4", c)
		}
	}
	wantParams := []map[string]string{{"Bucket": "b", "Key": "spike-m2/r/move-a-results.tgz"},
		{"Bucket": "b", "Key": "spike-m2/r/mail/a.json", "ContentType": "application/json"}}
	for i, p := range seen.Presigned {
		if p.Method != "put_object" || p.Expires != 14400 || !maps.Equal(p.Params, wantParams[i]) {
			t.Errorf("link %d: %+v, want put_object, 14400 s, %v", i, p, wantParams[i])
		}
	}

	py := os.Getenv("AEROL_PYTHON")
	if py == "" {
		py = "python3"
	}
	if exec.Command(py, "-I", "-c", "import boto3").Run() != nil {
		t.Skipf("%s has no boto3: the stand-in check above is the one that ran", py)
	}
	env := []string{"AWS_ACCESS_KEY_ID=AKIASTANDIN0000000000", "AWS_SECRET_ACCESS_KEY=standin", "AWS_EC2_METADATA_DISABLED=true",
		"AWS_CONFIG_FILE=" + filepath.Join(t.TempDir(), "none"), "AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(t.TempDir(), "none")}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "AWS_") {
			env = append(env, kv)
		}
	}
	for ctype, signed := range map[string]string{"": "host", "application/json": "content-type;host"} {
		cmd := exec.Command(py, "-I", filepath.Join(dir, "launch.py"), "presign-put", "--bucket", "aerol-itest-artifacts-111122223333",
			"--key", "spike-m2/r/mail/a.json", "--content-type", ctype)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("presign-put --content-type %q: %v", ctype, err)
		}
		u, err := url.Parse(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || q.Get("X-Amz-SignedHeaders") != signed || q.Has("Signature") {
			t.Errorf("presign-put --content-type %q: algorithm %q, signed headers %q (want SigV4, %q)", ctype,
				q.Get("X-Amz-Algorithm"), q.Get("X-Amz-SignedHeaders"), signed)
		}
	}
}

// TestM2CostFixedRows: cost.py counts a --fixed row (the KMS key's) in
// planned and worst, so the ceiling sees it, and refuses a bad one.
func TestM2CostFixedRows(t *testing.T) {
	needTools(t, "python3")
	cost := k8sFile(t, "m2", "cost.py")
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"--ceiling", "2", "--leg", "a:m7i.xlarge:60:150:30", "--fixed", "kms-key:0.25"}, 0,
			"COST planned $0.46; worst $0.81 (every machine to its ttl, plus 10 min to end; kms-key $0.25); ceiling $2.00"},
		{[]string{"--ceiling", "0.7", "--leg", "a:m7i.xlarge:60:150:30", "--fixed", "kms-key:0.25"}, 3, "REFUSED: the worst case $0.81 passes the ceiling $0.70"},
		{[]string{"--ceiling", "2", "--leg", "a:m7i.xlarge:60:150:30", "--fixed", "kms-key"}, 2, "fixed 'kms-key': want name:dollars"},
		{[]string{"--ceiling", "2", "--leg", "a:m7i.xlarge:60:150:30", "--fixed", "kms-key:-1"}, 2, "want name:dollars"},
		{[]string{"--ceiling", "2", "--leg", "a:m7i.xlarge:60:150:30", "--fixed", ":1"}, 2, "want name:dollars"},
	} {
		out, err := exec.Command("python3", append([]string{"-I", cost}, c.args...)...).CombinedOutput()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != c.code || !strings.Contains(string(out), c.says) {
			t.Errorf("cost.py %v: exit %d (want %d), output lacks %q\n%s", c.args, code, c.code, c.says, out)
		}
	}
}

// moveStandIn is the two machines' sandboxd as one cluster, as far as
// spb_move.py asks it things through either machine's API (/a/..., /b/...),
// plus the S3 objects the two read and write through presigned links: the
// issuer documents (/s3/...) and the mailbox (/mail/...). Each machine's
// files (stopped folders, jails, rows, audit and sandboxd logs, env file)
// are in its own folder, where the step looks for them. A is the leader.
// fault names the one thing it gets wrong. S3 checks each presigned link
// the way it was signed (links).
type moveStandIn struct {
	mu                             sync.Mutex
	work, fault                    string
	issuer, keyARN, roleARN, pcr19 string
	cordoned                       map[string]bool
	s3                             map[string][]byte
	links                          map[string]standInLink
	g                              *moveGuest
	keys                           []string
	errs                           []string
	bootReads                      int
}

// bootID is the guest's answer to a boot_id read: a UUID that changes on
// each boot, exit code 0. The boot-id-* faults break it on A only, after
// the create on B read a good one, so a harness that trusts the answer
// sees a new boot after the move:
//   - boot-id-error-text: the cat fails (exit 1) with error text for its
//     output;
//   - boot-id-exit-code: exit 1 with a fresh UUID-shaped output;
//   - boot-id-not-uuid: exit 0 with output that differs on each boot but
//     is no UUID.
func (s *moveStandIn) bootID(g *moveGuest) (string, int) {
	s.bootReads++
	if g.owner != "move-a" {
		return fmt.Sprintf("0b5e55ed-0000-4000-8000-%012x", g.boot), 0
	}
	switch s.fault {
	case "boot-id-error-text":
		return fmt.Sprintf("cat: /proc/sys/kernel/random/boot_id: Input/output error (read %d)", s.bootReads), 1
	case "boot-id-exit-code":
		return fmt.Sprintf("0b5e55ed-0000-4000-8000-%012x", 1000+s.bootReads), 1
	case "boot-id-not-uuid":
		return fmt.Sprintf("boot-%d", g.boot), 0
	}
	return fmt.Sprintf("0b5e55ed-0000-4000-8000-%012x", g.boot), 0
}

// standInLink is how a presigned link was signed, as S3 checks it. A
// SigV2 link's signature always covers the request's Content-Type ("" when
// the link was made with none: boto3's default in us-east-1). A SigV4
// link's covers it only when content-type is one of its signed headers.
type standInLink struct {
	v2    bool
	ctype string
}

// link makes a presigned link to key on the stand-in S3. how is "v2",
// "v4" (the host only: aws s3 presign, a results link) or "v4:<type>" (a
// Content-Type too: spb-move.sh's mailbox PUTs, the issuer documents').
func (s *moveStandIn) link(base, key, how string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.links == nil {
		s.links = map[string]standInLink{}
	}
	sig := fmt.Sprintf("standin-link-%d", len(s.links)+1)
	u := base + "/" + key + "?"
	switch ctype, typed := strings.CutPrefix(how, "v4:"); {
	case how == "v2":
		s.links[sig] = standInLink{v2: true}
		return u + "AWSAccessKeyId=AKIASTANDIN&Expires=1&Signature=" + sig
	case typed:
		s.links[sig] = standInLink{ctype: ctype}
		return u + "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=content-type%3Bhost&X-Amz-Signature=" + sig
	default:
		s.links[sig] = standInLink{}
		return u + "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host&X-Amz-Signature=" + sig
	}
}

// signed is S3's check of a request on a presigned link: no credential, a
// signature it made, of the link's own kind, and the Content-Type that
// signature covers.
func (s *moveStandIn) signed(r *http.Request) bool {
	q := r.URL.Query()
	if r.Header.Get("Authorization") != "" {
		return false
	}
	sig, v2 := q.Get("X-Amz-Signature"), false
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" {
		sig, v2 = q.Get("Signature"), true
	}
	l, ok := s.links[sig]
	if !ok || l.v2 != v2 {
		return false
	}
	if v2 || slices.Contains(strings.Split(q.Get("X-Amz-SignedHeaders"), ";"), "content-type") {
		return r.Header.Get("Content-Type") == l.ctype
	}
	return true
}

type moveGuest struct {
	id, owner, status, wrapped, marker string
	boot                               int
}

func moveNodeDir(node string) string { return map[string]string{"move-a": "a", "move-b": "b"}[node] }

func (s *moveStandIn) dir(node string) string { return filepath.Join(s.work, moveNodeDir(node)) }

func (s *moveStandIn) env(node string) map[string]string {
	out := map[string]string{}
	raw, _ := os.ReadFile(filepath.Join(s.dir(node), "sandboxd.env"))
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (s *moveStandIn) fail(format string, args ...any) {
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
}

func (s *moveStandIn) appendTo(path string, line []byte) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		s.fail("%v", err)
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func (s *moveStandIn) audit(node string, ev map[string]any) {
	line, _ := json.Marshal(ev)
	s.appendTo(filepath.Join(s.dir(node), "audit.jsonl"), line)
}

// boot is a start of the sandbox on node: attested there (the open
// profile's PCR17, this key's PCR19), its token released by a server (A).
func (s *moveStandIn) boot(node string) {
	g := s.g
	g.owner, g.status = node, "started"
	g.boot++
	if err := os.MkdirAll(filepath.Join(s.dir(node), "jail", g.id), 0o755); err != nil {
		s.fail("%v", err)
	}
	s.rows(node, 1)
	s.audit(node, map[string]any{"kind": "guest_attestation", "sandbox_id": g.id, "result": "success", "reason": "verified",
		"ref": "pcr0=" + strings.Repeat("a", 96) + " pcr17=" + measureHex("aerolvm-profile/1 name=open") + " pcr19=" + s.pcr19 + " nonce=00"})
	s.audit("move-a", map[string]any{"kind": "identity.token_issued", "sandbox_id": g.id, "result": "success",
		"reason": "role_tag=kms kid=k1 jti=j1 exp=1 aud=sts.amazonaws.com release=attested"})
}

func (s *moveStandIn) rows(node string, n int) {
	d := filepath.Join(s.dir(node), "rows")
	if err := os.MkdirAll(d, 0o755); err != nil {
		s.fail("%v", err)
	}
	if err := os.WriteFile(filepath.Join(d, s.g.id), []byte(fmt.Sprint(n)), 0o644); err != nil {
		s.fail("%v", err)
	}
}

func (s *moveStandIn) folder(node string) string {
	return filepath.Join(s.dir(node), "stopped", s.g.id)
}

// stop keeps the sandbox's disk and manifest on its node (stopNitro), and
// its jail goes.
func (s *moveStandIn) stop() {
	g := s.g
	g.status = "stopped"
	d := s.folder(g.owner)
	if err := os.MkdirAll(d, 0o755); err != nil {
		s.fail("%v", err)
	}
	m, _ := json.Marshal(map[string]any{"guest_measure": map[string]any{"sandbox_id": g.id, "profile": "open", "wrapped_key": g.wrapped,
		"kms": map[string]string{"key_arn": s.keyARN, "role_arn": s.roleARN, "issuer": s.issuer}}})
	if err := os.WriteFile(filepath.Join(d, "manifest.json"), m, 0o600); err != nil {
		s.fail("%v", err)
	}
	if err := os.WriteFile(filepath.Join(d, "rootfs.ext4"), kmsDisk(g.wrapped, g.boot), 0o600); err != nil {
		s.fail("%v", err)
	}
	_ = os.Remove(filepath.Join(s.dir(g.owner), "jail", g.id))
}

// gone is what the source's stale sweep does after a move: its row, its
// jail and its stopped folder go.
func (s *moveStandIn) gone(node string) {
	_ = os.RemoveAll(s.folder(node))
	_ = os.Remove(filepath.Join(s.dir(node), "jail", s.g.id))
	s.rows(node, 0)
}

// evacuate is one decommission pass over node (the leader's): the
// sandbox's stopped disk moves to the other node, which first checks it
// could start it there (its KMS key is the manifest's).
func (s *moveStandIn) evacuate(node string) (int, map[string]any) {
	g := s.g
	res := map[string]any{"node_id": node, "moved": []string{}, "failed": map[string]string{}, "remaining_movable": 0, "remaining": 0, "done": true}
	if !s.cordoned[node] {
		return http.StatusConflict, map[string]any{"error": "node " + node + " is not drained"}
	}
	if g == nil || g.owner != node {
		return http.StatusOK, res
	}
	target := map[string]string{"move-a": "move-b", "move-b": "move-a"}[node]
	if s.cordoned[target] {
		res["failed"], res["done"] = map[string]string{g.id: "snapshot move: no worker fits"}, false
		return http.StatusOK, res
	}
	if g.status == "started" {
		s.stop() // the source's release
	}
	if have := s.env(target)["SB_CONFIDENTIAL_KMS_KEY_ARN"]; have != s.keyARN && s.fault != "accepts-other-key" {
		why := fmt.Sprintf("firecracker runtime: start %s: confidential_unavailable: its disk key is wrapped by KMS key %s for issuer %s, and this node uses another KMS key or issuer: "+
			"start it where SB_CONFIDENTIAL_KMS_KEY_ARN and SB_IDENTITY_ISSUER_URL are the create's", g.id, s.keyARN, s.issuer)
		// The target's own line for a failed import (service ImportMove).
		s.appendTo(filepath.Join(s.dir(target), "sandboxd.log"), []byte(`level=WARN msg="cluster: a sandbox moving here was not imported" sandbox_id=`+
			g.id+` lifetime=inc-standin source=`+node+` err="`+why+`"`))
		res["failed"], res["done"], res["remaining_movable"], res["remaining"] = map[string]string{g.id: "import on " + target + ": " + why}, false, 1, 1
		// The fence lapses (5 minutes on a machine) and the source starts
		// it again: a new boot. never-stopped answers "started" on the
		// same boot (a sandbox the pass never released).
		switch s.fault {
		case "no-resume":
		case "never-stopped":
			g.status = "started"
		default:
			s.boot(node)
		}
		return http.StatusOK, res
	}
	src, dst := s.folder(node), s.folder(target)
	if err := os.MkdirAll(dst, 0o755); err != nil {
		s.fail("%v", err)
	}
	for _, f := range []string{"manifest.json", "rootfs.ext4"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			s.fail("%v", err)
		}
		if f == "rootfs.ext4" && s.fault == "disk-differs" && len(b) > 3<<16 {
			b[3<<16+7] ^= 0xff
		}
		if err := os.WriteFile(filepath.Join(dst, f), b, 0o600); err != nil {
			s.fail("%v", err)
		}
	}
	if s.fault != "b-keeps" {
		s.gone(node)
	}
	if s.fault == "lose-data" {
		g.marker = ""
	}
	if s.fault == "placement-gone" {
		// The cluster loses it after the swap: the target removes its
		// copy and the placement, and the source has dropped its own.
		_ = os.RemoveAll(dst)
		s.rows(target, 0)
		s.g = nil
		res["moved"] = []string{g.id}
		return http.StatusOK, res
	}
	// The target starts it from copies: its stopped folder stays as it came.
	s.boot(target)
	res["moved"] = []string{g.id}
	return http.StatusOK, res
}

func (s *moveStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	p := r.URL.Path

	// The S3 objects. The issuer documents are public to read; every other
	// call is a presigned link and carries no credential.
	if strings.HasPrefix(p, "/mail/") || strings.HasPrefix(p, "/s3/") {
		key := strings.TrimPrefix(p, "/")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/s3/"):
			if b, ok := s.s3[key]; ok {
				_, _ = w.Write(b)
				return
			}
			reply(http.StatusNotFound, map[string]string{"error": "NoSuchKey"})
		case !s.signed(r):
			reply(http.StatusForbidden, map[string]string{"error": "SignatureDoesNotMatch"})
		case r.Method == http.MethodPut:
			s.s3[key] = raw
			reply(http.StatusOK, map[string]string{})
		case r.Method == http.MethodGet:
			if b, ok := s.s3[key]; ok {
				_, _ = w.Write(b)
				return
			}
			reply(http.StatusNotFound, map[string]string{"error": "NoSuchKey"})
		default:
			reply(http.StatusForbidden, map[string]string{"error": "SignatureDoesNotMatch"})
		}
		return
	}

	short, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	self := map[string]string{"a": "move-a", "b": "move-b"}[short]
	if self == "" {
		reply(http.StatusNotFound, map[string]string{"error": p})
		return
	}
	p = "/" + rest
	switch p {
	case "/health":
		if _, err := os.Stat(filepath.Join(s.dir(self), "down")); err == nil {
			reply(http.StatusServiceUnavailable, map[string]string{"status": "down"})
			return
		}
		reply(http.StatusOK, map[string]string{"status": "ok"})
		return
	case "/.well-known/openid-configuration":
		reply(http.StatusOK, map[string]any{"issuer": s.issuer, "jwks_uri": s.issuer + "/.well-known/jwks.json"})
		return
	case "/.well-known/jwks.json":
		reply(http.StatusOK, map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "n": "x", "e": "AQAB"}}})
		return
	}
	// The node's admin token as its env file has it now (init gives A a
	// new one).
	if r.Header.Get("Authorization") != "Bearer "+s.env(self)["SB_PAT_TOKEN"] {
		reply(http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	g := s.g
	var id string
	if len(parts) > 2 && parts[1] == "sandboxes" {
		id = parts[2]
		if g == nil || g.id != id {
			reply(http.StatusNotFound, map[string]string{"error": "sandbox not found"})
			return
		}
	}
	switch {
	case p == "/v1/cluster/members":
		ms := []map[string]any{{"node_id": "move-a", "alive": true, "drained": s.cordoned["move-a"]}}
		if _, err := os.Stat(filepath.Join(s.work, "b-joined")); err == nil {
			ms = append(ms, map[string]any{"node_id": "move-b", "alive": true, "drained": s.cordoned["move-b"]})
		}
		reply(http.StatusOK, map[string]any{"members": ms})
	case p == "/v1/cluster/upgrade/signing":
		v := 23
		if s.fault == "version-22" {
			v = 22
		}
		reply(http.StatusOK, map[string]any{"on": v >= 22, "active_fsm_ops_version": v, "needs_fsm_ops_version": 22, "waiting": []string{}, "blocked": ""})
	case p == "/v1/identity/roles/kms" && r.Method == http.MethodPut:
		reply(http.StatusOK, map[string]any{"tag": "kms", "min_role": body["min_role"]})
	case len(parts) == 5 && parts[1] == "cluster" && parts[2] == "nodes" && r.Method == http.MethodPost:
		node, op := parts[3], parts[4]
		switch op {
		case "cordon", "uncordon":
			s.cordoned[node] = op == "cordon"
			reply(http.StatusOK, map[string]any{"node_id": node, "drained": s.cordoned[node]})
		case "evacuate":
			if self != "move-a" {
				reply(http.StatusServiceUnavailable, map[string]string{"error": "not the leader"})
				return
			}
			reply(s.evacuate(node))
		default:
			reply(http.StatusNotFound, map[string]string{"error": op})
		}
	case len(parts) == 4 && parts[1] == "cluster" && parts[2] == "placements":
		if g == nil || g.id != parts[3] {
			reply(http.StatusNotFound, map[string]string{"error": "no placement"})
			return
		}
		reply(http.StatusOK, map[string]any{"sandbox_id": g.id, "owner": map[string]string{"node_id": g.owner}})
	case p == "/v1/sandboxes" && r.Method == http.MethodPost:
		if g != nil || body["runtime"] != "firecracker-nitro" {
			reply(http.StatusBadRequest, map[string]string{"error": "one firecracker-nitro sandbox only"})
			return
		}
		node := "move-a"
		if s.cordoned[node] {
			node = "move-b"
		}
		key := make([]byte, 48)
		_, _ = rand.Read(key)
		s.g = &moveGuest{id: "sb-move-1", wrapped: base64.StdEncoding.EncodeToString(key)}
		s.keys = append(s.keys, s.g.wrapped)
		s.boot(node)
		reply(http.StatusCreated, map[string]any{"id": s.g.id, "status": "started"})
	case p == "/v1/sandboxes" && r.Method == http.MethodGet:
		list := []map[string]string{}
		if g != nil {
			list = append(list, map[string]string{"id": g.id, "status": g.status})
		}
		reply(http.StatusOK, list)
	case id != "" && len(parts) == 3 && r.Method == http.MethodGet:
		reply(http.StatusOK, map[string]string{"id": g.id, "status": g.status})
	case id != "" && len(parts) == 3 && r.Method == http.MethodDelete:
		for _, n := range []string{"move-a", "move-b"} {
			_ = os.RemoveAll(s.folder(n))
			_ = os.Remove(filepath.Join(s.dir(n), "jail", g.id))
			s.rows(n, 0)
		}
		s.g = nil
		reply(http.StatusNoContent, nil)
	case id != "" && len(parts) == 4 && parts[3] == "stop" && r.Method == http.MethodPost:
		s.stop()
		reply(http.StatusOK, map[string]string{"id": g.id, "status": g.status})
	case id != "" && len(parts) == 6 && parts[3] == "toolbox" && parts[5] == "execute":
		if g.status != "started" {
			reply(http.StatusConflict, map[string]string{"error": "not started"})
			return
		}
		cmd, _ := body["command"].(string)
		out, code := "", 0
		switch {
		case strings.HasPrefix(cmd, "printf %s spb-move-") && strings.HasSuffix(cmd, " && sync && cat /root/spb-move-marker"):
			g.marker = strings.Fields(cmd)[2]
			out = g.marker
		case cmd == "cat /root/spb-move-marker":
			out = g.marker
		case cmd == "cat /proc/sys/kernel/random/boot_id":
			out, code = s.bootID(g)
		default:
			s.fail("unexpected command %q", cmd)
		}
		// toolboxd's answer (models.ExecResult) through sandboxd's proxy.
		reply(http.StatusOK, map[string]any{"stdout": out, "stderr": "", "exit_code": code, "duration_ms": 1})
	default:
		s.fail("unexpected call %s %s", r.Method, p)
		reply(http.StatusNotFound, map[string]string{"error": r.Method + " " + p})
	}
}

// moveSideHarness runs one machine's side (spb_move.run) and its verdict.
// The stand-in keeps each node's rows as plain files (it has no SQLite), so
// db_rows reads those; TestM2SPBMoveVerdictClaims checks the real one.
const moveSideHarness = `
import os, sys, types
kit, work, step, setup_failed = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
sys.path.insert(0, kit)
import spb, spb_move
spb.RESULTS = os.path.join(work, "results.jsonl")
rows = os.path.join(work, "rows")
def db_rows(sid):
    try:
        return int(open(os.path.join(rows, sid)).read())
    except OSError:
        return 0
spb_move.db_rows = db_rows
spb_move.run(step, types.SimpleNamespace(setup_failed=setup_failed), spb.record, spb.say)
spb.verdict(spb.RESULTS, {step})
`

const (
	moveToken = "tok123.0123456789abcdefghijklmnopqrstuv"
	moveNonce = "0123456789abcdef0123456789abcdef"
	moveAgent = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
)

// moveFirstBootTell is spb-userdata.sh's tell, filled as spb-move.sh fills
// it for one machine, after a stand-in say: what a first boot that stops
// sends the other machine.
func moveFirstBootTell(t *testing.T, put, role, nonce string) string {
	t.Helper()
	ud := string(mustRead(t, k8sFile(t, "m2", "spb-userdata.sh")))
	i := strings.Index(ud, "\ntell() {\n")
	if i < 0 {
		t.Fatal("spb-userdata.sh has no tell()")
	}
	j := strings.Index(ud[i:], "\n}\n")
	fn := strings.NewReplacer("@MAIL_PUT@", put, "@MAIL_ROLE@", role, "@MAIL_NONCE@", nonce).Replace(ud[i+1 : i+j+3])
	return "say() { echo \"SPB $*\"; }\n" + fn
}

var movePATs = map[string]string{"a": strings.Repeat("a1", 24), "a2": strings.Repeat("a2", 24), "b": strings.Repeat("b1", 24)}

type moveSide struct {
	out     string
	results string
	err     error
}

// runMoveProof runs both machines' sides at once against a stand-in with
// fault, and returns each side's output and results file.
func runMoveProof(t *testing.T, fault string) (map[string]moveSide, *moveStandIn) {
	t.Helper()
	work := t.TempDir()
	stand := &moveStandIn{work: work, fault: fault, keyARN: kmsDryKeyARN, roleARN: "arn:aws:iam::" + kmsDryAccount + ":role/aerol-itest-kms-m2t",
		cordoned: map[string]bool{}, s3: map[string][]byte{}}
	srv := httptest.NewServer(stand)
	defer srv.Close()
	stand.issuer = srv.URL + "/s3"
	k := confidential.KMS{Region: "us-east-1", RoleARN: stand.roleARN, KeyARN: stand.keyARN, Issuer: stand.issuer}
	stand.pcr19 = confidential.MeasuredPCRHex(k.Text())
	// Signed as the run signs them: the issuer documents' and the
	// mailbox's PUT links for application/json (spb_kms_aws.py,
	// spb-move.sh), the GET links for the host only (aws s3 presign).
	asJSON := "v4:application/json"
	puts := map[string]string{"a": stand.link(srv.URL, "mail/a.json", asJSON), "b": stand.link(srv.URL, "mail/b.json", asJSON)}
	mustWrite(t, filepath.Join(work, "kms.env"), "# test\nKEY_ARN="+stand.keyARN+"\nROLE_ARN="+stand.roleARN+"\nISSUER="+stand.issuer+
		"\nREGION=us-east-1\nPCR19="+stand.pcr19+"\nPROFILE=open\nPUT_DISCOVERY="+stand.link(srv.URL, "s3/.well-known/openid-configuration", asJSON)+
		"\nPUT_JWKS="+stand.link(srv.URL, "s3/.well-known/jwks.json", asJSON)+"\n")
	mustWrite(t, filepath.Join(work, "move.env"), "# test\nTOKEN="+moveToken+"\nNONCE="+moveNonce+"\nA_PUT="+puts["a"]+
		"\nA_GET="+stand.link(srv.URL, "mail/a.json", "v4")+"\nB_PUT="+puts["b"]+"\nB_GET="+stand.link(srv.URL, "mail/b.json", "v4")+"\n")
	// A run of the same name left its objects: another nonce, every phase.
	stale := `{"role":"x","nonce":"stale","phases":{"ready":{"join_url":"https://10.9.9.9:7003"},"joined":{"ok":true},"stopped":{"sid":"sb-old"},"abort":{"why":"old"},"done":{}}}`
	stand.s3["mail/a.json"], stand.s3["mail/b.json"] = []byte(stale), []byte(stale)

	for _, n := range []string{"a", "b"} {
		d := filepath.Join(work, n)
		mustMkdir(t, filepath.Join(d, "bin"))
		envFile := filepath.Join(d, "sandboxd.env")
		mustWrite(t, envFile, "SB_PAT_TOKEN="+movePATs[n]+"\nSB_CONFIDENTIAL_KMS_KEY_ARN="+stand.keyARN+"\nSB_API_HOST=0.0.0.0\n")
		// A machine whose setup failed may have stopped before it wrote
		// its admin token file: its side must still tell the other.
		if fault != n+"-setup-failed" {
			mustWrite(t, filepath.Join(d, "pat"), movePATs[n]+"\n")
		}
		// sandboxd init and join as far as the step sees them: they print
		// their arguments (the join token among them); init gives A a new
		// admin token, join makes B a member (or fails).
		stub := "#!/bin/sh\necho \"sandboxd $*\"\n"
		switch {
		case n == "a":
			stub += "printf 'SB_PAT_TOKEN=%s\\nSB_CONFIDENTIAL_KMS_KEY_ARN=%s\\nSB_API_HOST=0.0.0.0\\n' '" + movePATs["a2"] + "' '" + stand.keyARN + "' > '" + envFile + "'\n"
		case fault == "join-fails":
			stub += "exit 1\n"
		default:
			stub += "touch '" + filepath.Join(work, "b-joined") + "'\n"
		}
		bin := filepath.Join(d, "bin", "sandboxd")
		mustWrite(t, bin, stub)
		if err := os.Chmod(bin, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	sides := map[string]moveSide{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	script := filepath.Join(t.TempDir(), "harness.py")
	mustWrite(t, script, moveSideHarness)
	for _, n := range []string{"a", "b"} {
		d := filepath.Join(work, n)
		step := "move-" + n
		failed := "0"
		if fault == n+"-setup-failed" {
			failed = "1"
		}
		ip := map[string]string{"a": "10.0.0.1", "b": "10.0.0.2"}[n]
		wg.Add(1)
		// A first boot that stopped (a download, a checksum, grubby) never
		// runs its step: it only tells the other machine.
		tell := ""
		if fault == n+"-first-boot-failed" {
			tell = moveFirstBootTell(t, puts[n], n, moveNonce) + "tell 'staging download FAILED or checksum wrong'\n"
		}
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if tell != "" {
				out, err := exec.CommandContext(ctx, "bash", "-c", tell).CombinedOutput()
				mu.Lock()
				sides[step] = moveSide{out: string(out), results: filepath.Join(d, "results.jsonl"), err: err}
				mu.Unlock()
				return
			}
			cmd := exec.CommandContext(ctx, "python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb.py")), d, step, failed)
			cmd.Env = append(os.Environ(), "SPB_API="+srv.URL+"/"+n, "SPB_PAT_FILE="+filepath.Join(d, "pat"),
				"SPB_SANDBOXD_ENV="+filepath.Join(d, "sandboxd.env"), "SPB_KMS_ENV="+filepath.Join(work, "kms.env"),
				"SPB_MOVE_ENV="+filepath.Join(work, "move.env"), "SPB_SANDBOXD_BIN="+filepath.Join(d, "bin", "sandboxd"),
				"SPB_SANDBOXD_RESTART=true", "SPB_SANDBOXD_STOP=touch '"+filepath.Join(d, "down")+"'",
				"SPB_JAIL_PATH="+filepath.Join(d, "jail", "%s"), "SPB_DB_PATH="+filepath.Join(d, "state.db"),
				"SPB_SANDBOXD_LOG="+filepath.Join(d, "sandboxd.log"), "SPB_ADVERTISE="+ip,
				"SPB_MANIFEST_PATH="+filepath.Join(d, "stopped", "%s", "manifest.json"),
				"SPB_STOPPED_DISK_PATH="+filepath.Join(d, "stopped", "%s", "rootfs.ext4"),
				"SPB_AUDIT_PATH="+filepath.Join(d, "audit.jsonl"), "SPB_AUDIT_WAIT_S=0.3", "SPB_AGENT_SHA256="+moveAgent,
				"SPB_PINNED_IMAGE=alpine@sha256:2222222222222222222222222222222222222222222222222222222222222222",
				"SPB_PUBLISH_WAIT_S=0.5", "SPB_MOVE_POLL_S=0.05", "SPB_MOVE_PEER_S=30", "SPB_MOVE_PHASE_S=30", "SPB_MOVE_SIGNING_S=1",
				"SPB_MOVE_HEALTH_S=3", "SPB_MOVE_MOVE_S=2", "SPB_MOVE_PASS_PAUSE_S=0.05", "SPB_MOVE_SETTLE_S=2", "SPB_MOVE_EMPTY_S=2",
				"SPB_MOVE_RESUME_S=2", "SPB_MOVE_FOLDER_S=0.5", "SPB_MOVE_DONE_S=30")
			if fault == "placement-gone" {
				// A wait for a lost sandbox ends at once: one that ran out
				// this time instead would take the run past its 25 s.
				cmd.Env = append(cmd.Env, "SPB_MOVE_SETTLE_S=600")
			}
			out, err := cmd.CombinedOutput()
			mu.Lock()
			sides[step] = moveSide{out: string(out), results: filepath.Join(d, "results.jsonl"), err: err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	for step, s := range sides {
		if s.err != nil {
			t.Fatalf("%s: %v\n%s", step, s.err, s.out)
		}
	}
	stand.mu.Lock()
	defer stand.mu.Unlock()
	for _, e := range stand.errs {
		t.Errorf("stand-in: %s", e)
	}
	return sides, stand
}

var moveVerdictRE = regexp.MustCompile(`(?m)^SPB VERDICT (move-[ab]): (.*) -> (PASS|FAIL)$`)

// TestM2SPBMoveProofStandIn: both machines' sides, run at once against a
// stand-in cluster and mailbox (objects a run of the same name left there
// first), pass only when the stand-in behaves. Each fault fails A's
// verdict on the claim it breaks (and B's when B could not answer), both
// sides end on their own (no wait runs out its time), and no join token,
// admin token, link or wrapped key reaches an output, a results file or
// the mailbox.
func TestM2SPBMoveProofStandIn(t *testing.T) {
	needTools(t, "python3", "sh")
	const startedAgain = "started again on A (new boot), data present, B empty"
	const movedNewBoot = "attested again on A, released, new boot"
	for _, c := range []struct {
		fault   string
		a, b    string // a side's verdict; "" for none (its first boot stopped)
		failing string // a claim A's verdict names as failed
	}{
		{"", "PASS", "PASS", ""},
		{"disk-differs", "FAIL", "PASS", "disk byte-identical"},
		{"b-keeps", "FAIL", "PASS", "B empty after the move"},
		{"lose-data", "FAIL", "PASS", "data present on A"},
		// The placement and the sandbox are gone after the move: A says
		// so at once, and B hears why.
		{"placement-gone", "FAIL", "FAIL", "moved to A, running"},
		{"accepts-other-key", "FAIL", "PASS", "B on another key refused the import"},
		{"no-resume", "FAIL", "PASS", startedAgain},
		{"never-stopped", "FAIL", "PASS", startedAgain},
		// A boot_id read on A that is no boot ID: neither "new boot" holds.
		{"boot-id-error-text", "FAIL", "PASS", movedNewBoot},
		{"boot-id-exit-code", "FAIL", "PASS", movedNewBoot},
		{"boot-id-not-uuid", "FAIL", "PASS", movedNewBoot},
		{"version-22", "FAIL", "FAIL", "servers sign at version 23+"},
		{"join-fails", "FAIL", "FAIL", "cluster"},
		{"a-setup-failed", "FAIL", "FAIL", "cluster"},
		{"b-setup-failed", "FAIL", "FAIL", "cluster"},
		{"a-first-boot-failed", "", "FAIL", ""},
		{"b-first-boot-failed", "FAIL", "", "cluster"},
	} {
		t.Run("fault "+c.fault, func(t *testing.T) {
			t.Parallel()
			t0 := time.Now()
			sides, stand := runMoveProof(t, c.fault)
			// The longest waits here are 30 s (a peer, a phase, done): a
			// side that runs one out has missed the other's word.
			if d := time.Since(t0); d > 25*time.Second {
				t.Errorf("the run took %s: a side waited out a timeout", d)
			}
			want := map[string]string{"move-a": c.a, "move-b": c.b}
			for step, s := range sides {
				if want[step] == "" {
					// Its first boot stopped: no step, no verdict; the
					// other machine heard why, through the mailbox.
					other := map[string]string{"move-a": "move-b", "move-b": "move-a"}[step]
					if strings.Contains(s.out, "SPB VERDICT") || strings.Contains(s.out, "could not tell") ||
						!strings.Contains(sides[other].out, "first boot: staging download FAILED or checksum wrong") {
						t.Errorf("%s's first boot stopped, and the other did not hear why:\n%s\n%s:\n%s", step, s.out, other, sides[other].out)
					}
					continue
				}
				m := moveVerdictRE.FindStringSubmatch(s.out)
				if m == nil || m[1] != step || m[3] != want[step] {
					t.Fatalf("%s: want %s\n%s", step, want[step], s.out)
				}
				if step == "move-a" && c.failing != "" && !regexp.MustCompile(`FAILED: [^;]*`+regexp.QuoteMeta(c.failing)).MatchString(m[2]) {
					t.Errorf("A's verdict does not name %q as failed: %s", c.failing, m[2])
				}
			}
			if c.fault == "placement-gone" {
				const lost = "the cluster lost it: its placement and its sandbox answer 404"
				for step, w := range map[string]string{"move-a": "move: " + lost, "move-b": "the sandbox did not move to A; why: " + lost} {
					if !strings.Contains(sides[step].out, w) {
						t.Errorf("%s does not say %q\n%s", step, w, sides[step].out)
					}
				}
			}
			if c.fault == "" {
				for _, w := range []string{"15 of 15 claims hold", "disk 12 of 12 parts identical",
					"refusal: import on move-b: firecracker runtime: start sb-move-1: confidential_unavailable: its disk key is wrapped by KMS key arn:aws:kms:"} {
					if !strings.Contains(sides["move-a"].out, w) {
						t.Errorf("A's verdict lacks %q\n%s", w, sides["move-a"].out)
					}
				}
				if !strings.Contains(sides["move-b"].out, "move: B after the refusal: ") || !strings.Contains(sides["move-b"].out, "'refusal_logged': True") {
					t.Errorf("B did not see its refusal in its log\n%s", sides["move-b"].out)
				}
			}
			// No secret anywhere the run leaves: outputs, results, mailbox.
			var all bytes.Buffer
			for _, s := range sides {
				all.WriteString(s.out)
				res, _ := os.ReadFile(s.results)
				all.Write(res)
			}
			all.Write(stand.s3["mail/a.json"])
			all.Write(stand.s3["mail/b.json"])
			secrets := append([]string{moveToken, "standin-link", movePATs["a"], movePATs["a2"], movePATs["b"]}, stand.keys...)
			for _, secret := range secrets {
				if strings.Contains(all.String(), secret) {
					t.Errorf("%q reached an output, a results file or the mailbox", secret[:12])
				}
			}
			// Both sides told the other they ended.
			for _, obj := range []string{"mail/a.json", "mail/b.json"} {
				var box struct {
					Nonce  string         `json:"nonce"`
					Phases map[string]any `json:"phases"`
				}
				if err := json.Unmarshal(stand.s3[obj], &box); err != nil || box.Nonce != moveNonce || box.Phases["done"] == nil {
					t.Errorf("%s: %v, nonce %q, phases %v", obj, err, box.Nonce, box.Phases)
				}
			}
		})
	}
}

// moveClaimsHarness takes the passing records of a stand-in run and
// breaks one fact at a time: A's verdict must fail on exactly the claim
// that fact backs. Then B's verdict on broken records, both on none, and
// the real db_rows and mask on their own.
const moveClaimsHarness = `
import copy, json, os, sqlite3, sys, tempfile
kit, a_path, b_path = sys.argv[1:4]
sys.path.insert(0, kit)
import spb_move

def last(path, step):
    rec = None
    for line in open(path):
        r = json.loads(line)
        if r.get("step") == step:
            rec = r
    return rec

def setp(r, path, value):
    for p in path[:-1]:
        r = r[p]
    if value is DELETE:
        del r[path[-1]]
    else:
        r[path[-1]] = value

DELETE = object()
a, b = last(a_path, "move-a"), last(b_path, "move-b")
out = {"claims": [n for n, _ in spb_move.checks_a(a)], "a_ok": spb_move.verdict_a(a)[0], "b_ok": spb_move.verdict_b(b)[0], "a": [], "b": []}
for claim, path, value in [
    ("cluster", ["joined", "member_alive"], False),
    ("cluster", ["agents_same"], False),
    ("cluster", ["pcr19_is_the_policys"], False),
    ("servers sign at version 23+", ["signing", "active_fsm_ops_version"], 22),
    ("servers sign at version 23+", ["signing", "on"], False),
    ("issuer public, role allowed", ["role_allowed"], False),
    ("issuer public, role allowed", ["publish", "ok"], False),
    ("created on B, attested, released", ["create", "on_b"], False),
    ("created on B, attested, released", ["create", "attestation", "pcr19_ok"], False),
    ("created on B, attested, released", ["create", "attestation", "released"], 0),
    ("data written, stopped", ["create", "marker_written"], False),
    ("data written, stopped", ["create", "stopped"], False),
    ("B kept a wrapped key and the disk", ["b_stopped", "wrapped_key"], False),
    ("B kept a wrapped key and the disk", ["b_stopped", "parts"], 0),
    ("B kept a wrapped key and the disk", ["b_stopped", "manifest", "key"], False),
    ("moved to A, running", ["move", "moved"], False),
    ("moved to A, running", ["move", "on_a"], False),
    ("attested again on A, released, new boot", ["move", "attestation", "pcr17_open"], False),
    ("attested again on A, released, new boot", ["move", "attestation", "released"], 0),
    ("attested again on A, released, new boot", ["move", "new_boot"], False),
    ("same wrapped key", ["move", "same_wrapped_key"], False),
    ("same wrapped key", ["move", "manifest", "profile"], False),
    ("disk byte-identical", ["move", "disk", "identical"], False),
    ("data present on A", ["move", "marker_there"], False),
    ("B empty after the move", ["b_after_move", "jail"], True),
    ("B empty after the move", ["b_after_move", "row"], -1),
    ("B empty after the move", ["b_after_move", "stopped_folder"], True),
    ("B on another key refused the import", ["refusal", "refused_by_b"], False),
    ("B on another key refused the import", ["refusal", "rekeyed", "key_changed"], False),
    ("started again on A (new boot), data present, B empty", ["refusal", "started_again_on_a"], False),
    ("started again on A (new boot), data present, B empty", ["refusal", "new_boot"], False),
    ("started again on A (new boot), data present, B empty", ["refusal", "new_boot"], DELETE),
    ("started again on A (new boot), data present, B empty", ["refusal", "marker_there"], False),
    ("started again on A (new boot), data present, B empty", ["refusal", "b", "row"], 1),
    ("cleanup", ["cleanup", "deleted"], False),
    ("cleanup", ["cleanup", "folder_left"], True),
    ("cleanup", ["cleanup", "sandboxd_stop", "stopped"], False),
    ("cleanup", ["cleanup", "leftovers", "sandbox_taps"], 1),
    ("cleanup", ["cleanup", "b", "sandboxd_stopped"], False),
    ("cleanup", ["cleanup", "b", "leftovers", "firecracker_processes"], 1),
]:
    r = copy.deepcopy(a)
    setp(r, path, value)
    failed = [n for n, ok in spb_move.checks_a(r) if not ok]
    out["a"].append({"claim": claim, "path": path, "ok": spb_move.verdict_a(r)[0], "failed": failed})
for path, value in [(["env_ok"], False), (["join", "ok"], False), (["early"], "the other machine stopped"), (["refused"], DELETE),
                    (["cleanup", "a_done"], False), (["cleanup", "sandboxd_stop", "stopped"], False),
                    (["cleanup", "leftovers", "sandbox_taps"], 1)]:
    r = copy.deepcopy(b)
    setp(r, path, value)
    out["b"].append({"path": path, "ok": spb_move.verdict_b(r)[0]})
out["none"] = [spb_move.verdict_a(None)[0], spb_move.verdict_b(None)[0], spb_move.verdict_a({})[0], spb_move.verdict_b({})[0]]

d = tempfile.mkdtemp()
spb_move.DB_PATH = os.path.join(d, "state.db")
missing = spb_move.db_rows("sb-1")
con = sqlite3.connect(spb_move.DB_PATH)
con.execute("CREATE TABLE sandboxes (id TEXT PRIMARY KEY)")
con.execute("INSERT INTO sandboxes VALUES ('sb-1')")
con.commit()
con.close()
out["db_rows"] = [missing, spb_move.db_rows("sb-1"), spb_move.db_rows("sb-2")]
out["mask"] = spb_move.mask("join with --token abc123.0123456789abcdefghijklmnopqrstuv, admin " + "ab" * 24 + ", link https://x/y?sig=zz",
                            ["https://x/y?sig=zz"])
print(json.dumps(out))
`

// TestM2SPBMoveVerdictClaims: A's verdict fails on exactly the claim each
// broken fact backs, every one of the 15 claims is broken at least once,
// B's verdict fails on each of its own, a missing record fails both, and
// the real db_rows and mask do what the stand-in run takes on trust.
func TestM2SPBMoveVerdictClaims(t *testing.T) {
	needTools(t, "python3", "sh")
	sides, _ := runMoveProof(t, "")
	script := filepath.Join(t.TempDir(), "claims.py")
	mustWrite(t, script, moveClaimsHarness)
	raw, err := exec.Command("python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb.py")),
		sides["move-a"].results, sides["move-b"].results).CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, raw)
	}
	var got struct {
		Claims []string `json:"claims"`
		AOK    bool     `json:"a_ok"`
		BOK    bool     `json:"b_ok"`
		A      []struct {
			Claim  string   `json:"claim"`
			Path   []string `json:"path"`
			OK     bool     `json:"ok"`
			Failed []string `json:"failed"`
		} `json:"a"`
		B []struct {
			Path []string `json:"path"`
			OK   bool     `json:"ok"`
		} `json:"b"`
		None   []bool `json:"none"`
		DBRows []int  `json:"db_rows"`
		Mask   string `json:"mask"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if !got.AOK || !got.BOK || len(got.Claims) != 15 {
		t.Fatalf("the passing records: A %v, B %v, %d claims (want 15)", got.AOK, got.BOK, len(got.Claims))
	}
	broken := map[string]bool{}
	for _, c := range got.A {
		if c.OK || !slices.Equal(c.Failed, []string{c.Claim}) {
			t.Errorf("A with %v broken: ok %v, failed %v, want only %q", c.Path, c.OK, c.Failed, c.Claim)
		}
		broken[c.Claim] = true
	}
	for _, claim := range got.Claims {
		if !broken[claim] {
			t.Errorf("no case breaks claim %q", claim)
		}
	}
	for _, c := range got.B {
		if c.OK {
			t.Errorf("B with %v broken still passes", c.Path)
		}
	}
	if !slices.Equal(got.None, []bool{false, false, false, false}) {
		t.Errorf("a missing record passes: %v", got.None)
	}
	if !slices.Equal(got.DBRows, []int{-1, 1, 0}) {
		t.Errorf("db_rows: %v, want -1 (no database), 1, 0", got.DBRows)
	}
	if want := "join with --token <token>, admin <pat>, link <secret>"; got.Mask != want {
		t.Errorf("mask: %q, want %q", got.Mask, want)
	}
}

// moveCmdHarness gives spb_move.cmd and boot_id canned execute answers
// (spb_sandboxd.call replaced) and prints what each made of them.
const moveCmdHarness = `import json, sys
sys.path.insert(0, sys.argv[1])
import spb_sandboxd, spb_move
out = []
for c in json.loads(sys.argv[2]):
    spb_sandboxd.call = lambda *a, c=c, **k: (c["status"], c["answer"], 1.0)
    ran, _ = spb_move.cmd("sb-1", "cat /proc/sys/kernel/random/boot_id")
    out.append({"ran": ran, "boot_id": spb_move.boot_id("sb-1")})
print(json.dumps(out))
`

// TestM2SPBMoveCmdChecksExitCode: a guest command counts as run only for
// a 200 answer whose exit code (toolboxd's exit_code, or the Daytona
// shape's exitCode) is the integer 0, and a boot ID only when it is a
// lower-case UUID: a failed cat's error text, or any other output, is
// never one.
func TestM2SPBMoveCmdChecksExitCode(t *testing.T) {
	needTools(t, "python3")
	const id = "8d3a1c52-6f0e-4b7a-9c21-3e5f7a9b0c1d"
	cases := []struct {
		name   string
		status int
		answer any
		ran    bool
		bootID string
	}{
		{"toolboxd answer", 200, map[string]any{"stdout": id + "\n", "stderr": "", "exit_code": 0}, true, id},
		{"Daytona answer", 200, map[string]any{"exitCode": 0, "result": id}, true, id},
		{"failed cat, error text", 200, map[string]any{"exitCode": 1, "result": "cat: /proc/sys/kernel/random/boot_id: No such file or directory"}, false, ""},
		{"exit 1, UUID output", 200, map[string]any{"exit_code": 1, "stdout": id}, false, ""},
		{"no exit code", 200, map[string]any{"stdout": id}, false, ""},
		{"exit code false", 200, map[string]any{"exit_code": false, "stdout": id}, false, ""},
		{"exit code a string", 200, map[string]any{"exit_code": "0", "stdout": id}, false, ""},
		{"not a UUID", 200, map[string]any{"exit_code": 0, "stdout": "boot-1"}, true, ""},
		{"upper-case UUID", 200, map[string]any{"exit_code": 0, "stdout": strings.ToUpper(id)}, true, ""},
		{"UUID and more", 200, map[string]any{"exit_code": 0, "stdout": id + " extra"}, true, ""},
		{"500 answer", 500, map[string]any{"exit_code": 0, "stdout": id}, false, ""},
		{"no JSON", 200, nil, false, ""},
	}
	in := make([]map[string]any, len(cases))
	for i, c := range cases {
		in[i] = map[string]any{"status": c.status, "answer": c.answer}
	}
	arg, _ := json.Marshal(in)
	script := filepath.Join(t.TempDir(), "cmd.py")
	mustWrite(t, script, moveCmdHarness)
	raw, err := exec.Command("python3", "-I", "-B", script, filepath.Dir(k8sFile(t, "m2", "spb_move.py")), string(arg)).CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, raw)
	}
	var got []struct {
		Ran    bool   `json:"ran"`
		BootID string `json:"boot_id"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || len(got) != len(cases) {
		t.Fatalf("%v: %d answers for %d cases\n%s", err, len(got), len(cases), raw)
	}
	for i, c := range cases {
		if got[i].Ran != c.ran || got[i].BootID != c.bootID {
			t.Errorf("%s: ran %v, boot ID %q; want %v, %q", c.name, got[i].Ran, got[i].BootID, c.ran, c.bootID)
		}
	}
}
